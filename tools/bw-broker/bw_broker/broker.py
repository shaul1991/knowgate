"""Blind-Fill execution engine for CLI (`exec`) and ego-browser (`fill-browser`)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from bw_broker.cache import ApprovalPermissionCache
from bw_broker.policy import BrokerPolicy, normalize_domain
from bw_broker.relay import ApprovalRelayClient
from bw_broker.vault import BitwardenVault, VaultItem

_STRIPPED_CHILD_ENV_VARS = frozenset(
    {"BW_SESSION", "BW_BROKER_RELAY_TOKEN", "KNOWGATE_API_TOKEN", "RESEND_API_KEY"}
)


class BrokerError(RuntimeError):
    """Fail-closed operational error (denied, expired, out of scope, or unreachable)."""


def scrub_secrets(text: str, secrets_list: list[str]) -> str:
    """Replace exact secret values (and common encoded forms) with [REDACTED]."""
    if not text or not secrets_list:
        return text
    variants: set[str] = set()
    for secret in secrets_list:
        if not secret:
            continue
        variants.add(secret)
        if len(secret) >= 6:
            variants.add(urllib.parse.quote(secret, safe=""))
            variants.add(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
    result = text
    for needle in sorted(variants, key=len, reverse=True):
        if needle:
            result = result.replace(needle, "[REDACTED]")
    return result


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _authorize_action(
    *,
    policy: BrokerPolicy,
    cache: ApprovalPermissionCache,
    relay: ApprovalRelayClient,
    item_name: str,
    target: str,
    mode: str,
    reason: str,
    domain: str | None = None,
    now_fn: Callable[[], datetime] | None = None,
) -> str:
    """Enforce policy (`deny`|`auto`|`ask`) and scoped 10m cache. Returns decision kind."""
    now = now_fn() if now_fn is not None else datetime.now(timezone.utc)
    decision_policy = policy.evaluate(item_name=item_name, domain=domain)
    if decision_policy == "deny":
        raise BrokerError(f"Policy denied credential use for item '{item_name}' (target '{target}')")

    if decision_policy == "auto":
        return "auto"

    cached = cache.has_valid_grant(item_name=item_name, target=target, now=now)
    if cached is not None:
        return "cached_10m"

    created = relay.create_approval(
        item_name=item_name,
        requester=policy.requester,
        target=target,
        mode=mode,
        reason=reason,
        ttl_seconds=policy.approval_ttl_seconds,
    )
    approval_id = str(created.get("id") or "")
    if not approval_id:
        raise BrokerError("Approval Relay returned invalid approval ID")

    outcome = relay.wait_for_approval(
        approval_id,
        total_timeout_seconds=policy.approval_ttl_seconds,
    )
    status = str(outcome.get("status") or "expired")
    if status == "approved_once":
        return "approved_once"
    if status == "approved_10m":
        grant_exp = _parse_iso_dt(outcome.get("grant_expires_at")) or (now + timedelta(minutes=10))
        cache.record_grant(
            approval_id=approval_id,
            item_name=item_name,
            target=target,
            expires_at=grant_exp,
            now=now,
        )
        return "approved_10m"
    raise BrokerError(f"Credential request not approved (status={status})")


def _load_scoped_item(
    *,
    policy: BrokerPolicy,
    vault: BitwardenVault,
    item_name: str,
    include_totp: bool,
) -> VaultItem:
    item = vault.get_item(item_name, include_totp=include_totp)
    if not policy.is_item_in_scope(collection_ids=list(item.collection_ids), folder_id=item.folder_id):
        raise BrokerError(
            f"Bitwarden item '{item_name}' is outside allowed_collection_ids/allowed_folder_ids scope"
        )
    return item


def run_exec_with_credentials(
    *,
    policy: BrokerPolicy,
    cache: ApprovalPermissionCache,
    relay: ApprovalRelayClient,
    vault: BitwardenVault,
    item_name: str,
    target: str,
    command: list[str],
    env_user: str | None = None,
    env_pass: str | None = None,
    env_totp: str | None = None,
    reason: str = "",
    now_fn: Callable[[], datetime] | None = None,
) -> tuple[int, str, str]:
    """Execute child command with blind-filled env vars and scrubbed stdout/stderr."""
    if not command:
        raise BrokerError("No command provided after `--`")

    # Fast-fail policy check before touching vault or relay.
    if policy.evaluate(item_name=item_name) == "deny":
        raise BrokerError(f"Policy denied credential use for item '{item_name}'")

    item = _load_scoped_item(
        policy=policy,
        vault=vault,
        item_name=item_name,
        include_totp=bool(env_totp),
    )

    auth_mode = _authorize_action(
        policy=policy,
        cache=cache,
        relay=relay,
        item_name=item_name,
        target=target,
        mode="cli",
        reason=reason,
        now_fn=now_fn,
    )

    child_env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_CHILD_ENV_VARS}
    if env_user:
        child_env[env_user] = item.credentials.username
    if env_pass:
        child_env[env_pass] = item.credentials.password
    if env_totp:
        child_env[env_totp] = item.credentials.totp

    proc = subprocess.run(
        command,
        env=child_env,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    secrets_to_scrub = item.credentials.secret_values()
    clean_stdout = scrub_secrets(proc.stdout, secrets_to_scrub)
    clean_stderr = scrub_secrets(proc.stderr, secrets_to_scrub)

    if auth_mode == "auto":
        # Post-use audit notification (metadata only, fail-closed if relay unreachable).
        relay.send_notice(
            item_name=item_name,
            requester=policy.requester,
            target=target,
            mode="cli",
            reason=reason,
        )

    return proc.returncode, clean_stdout, clean_stderr


def find_ego_browser_bin() -> str:
    found = shutil.which("ego-browser")
    if found:
        return found
    fallback = Path.home() / ".local" / "bin" / "ego-browser"
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return str(fallback)
    raise BrokerError("ego-browser binary not found in PATH or ~/.local/bin/ego-browser")


def build_ego_fill_script(
    *,
    domain: str,
    username: str,
    password: str,
    totp: str,
    user_selector: str | None,
    pass_selector: str | None,
    totp_selector: str | None,
    submit_selector: str | None,
    space_name: str | None,
    page_label: str,
) -> str:
    """Build an in-memory Node.js ES module script for `ego-browser nodejs` (passed via stdin)."""
    cfg = {
        "domain": normalize_domain(domain),
        "username": username,
        "password": password,
        "totp": totp,
        "userSelector": user_selector or "",
        "passSelector": pass_selector or "",
        "totpSelector": totp_selector or "",
        "submitSelector": submit_selector or "",
        "spaceName": space_name or "",
        "pageLabel": page_label or "p1",
    }
    cfg_json = json.dumps(cfg)
    return (
        f"const cfg = {cfg_json};\n"
        "let task;\n"
        "if (cfg.spaceName) {\n"
        "  task = await useTaskSpace(cfg.spaceName);\n"
        "} else {\n"
        "  const spaces = await listTaskSpaces();\n"
        "  const ready = spaces.find((s) => s.state === 'ready');\n"
        "  if (!ready) { throw new Error('No ready ego-browser task space found (pass --space)'); }\n"
        "  task = await useTaskSpace(ready.name || ready.id);\n"
        "}\n"
        "const page = task.page(cfg.pageLabel);\n"
        "const currentUrl = await page.url();\n"
        "const currentHost = new URL(currentUrl).hostname.toLowerCase().replace(/\\.$/, '');\n"
        "if (currentHost !== cfg.domain) {\n"
        "  throw new Error(`Browser domain mismatch: expected ${cfg.domain}, got ${currentHost}`);\n"
        "}\n"
        "if (cfg.userSelector && cfg.username) {\n"
        "  await page.fill(cfg.userSelector, cfg.username);\n"
        "}\n"
        "if (cfg.passSelector && cfg.password) {\n"
        "  await page.fill(cfg.passSelector, cfg.password);\n"
        "}\n"
        "if (cfg.totpSelector && cfg.totp) {\n"
        "  await page.fill(cfg.totpSelector, cfg.totp);\n"
        "}\n"
        "if (cfg.submitSelector) {\n"
        "  await page.click(cfg.submitSelector);\n"
        "}\n"
        "console.log(JSON.stringify({ filled: true, domain: currentHost }));\n"
    )


def fill_browser_with_credentials(
    *,
    policy: BrokerPolicy,
    cache: ApprovalPermissionCache,
    relay: ApprovalRelayClient,
    vault: BitwardenVault,
    item_name: str,
    domain: str,
    user_selector: str | None = None,
    pass_selector: str | None = 'input[type="password"]',
    totp_selector: str | None = None,
    submit_selector: str | None = None,
    space_name: str | None = None,
    page_label: str = "p1",
    reason: str = "",
    ego_bin: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    now_fn: Callable[[], datetime] | None = None,
) -> dict[str, Any]:
    """Blind-fill credentials directly into ego-browser via stdin pipe (zero credential output)."""
    norm_domain = normalize_domain(domain)
    if not norm_domain:
        raise BrokerError("Invalid target --domain")

    if policy.evaluate(item_name=item_name, domain=norm_domain) == "deny":
        raise BrokerError(f"Policy denied browser fill for item '{item_name}' on domain '{norm_domain}'")

    item = _load_scoped_item(
        policy=policy,
        vault=vault,
        item_name=item_name,
        include_totp=bool(totp_selector),
    )

    if not policy.is_domain_allowed(
        item_name=item_name,
        domain=norm_domain,
        vault_uris=list(item.uris),
    ):
        raise BrokerError(
            f"Domain '{norm_domain}' is not allowed for Bitwarden item '{item_name}'"
        )

    auth_mode = _authorize_action(
        policy=policy,
        cache=cache,
        relay=relay,
        item_name=item_name,
        target=norm_domain,
        mode="browser",
        reason=reason,
        domain=norm_domain,
        now_fn=now_fn,
    )

    binary = ego_bin or find_ego_browser_bin()
    script = build_ego_fill_script(
        domain=norm_domain,
        username=item.credentials.username,
        password=item.credentials.password,
        totp=item.credentials.totp,
        user_selector=user_selector,
        pass_selector=pass_selector,
        totp_selector=totp_selector,
        submit_selector=submit_selector,
        space_name=space_name,
        page_label=page_label,
    )

    proc = runner(
        [binary, "nodejs"],
        input=script,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    secrets_to_scrub = item.credentials.secret_values()
    if proc.returncode != 0:
        err = scrub_secrets((proc.stderr or proc.stdout or "").strip(), secrets_to_scrub)
        raise BrokerError(f"ego-browser fill failed (exit {proc.returncode}): {err}")

    if auth_mode == "auto":
        relay.send_notice(
            item_name=item_name,
            requester=policy.requester,
            target=norm_domain,
            mode="browser",
            reason=reason,
        )

    return {
        "filled": True,
        "item_name": item_name,
        "domain": norm_domain,
        "auth_mode": auth_mode,
    }
