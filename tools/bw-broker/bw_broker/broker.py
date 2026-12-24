"""Blind-Fill execution engine for CLI (`exec`) and ego-browser (`fill-browser`)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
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


def _sanitized_child_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _STRIPPED_CHILD_ENV_VARS}


def scrub_secrets(
    text: str,
    secrets_list: list[str],
    *,
    username: str = "",
) -> str:
    """Replace exact secret values, Basic Auth base64, and common encoded forms with [REDACTED]."""
    if not text or not secrets_list:
        return text
    variants: set[str] = set()
    for secret in secrets_list:
        if not secret:
            continue
        variants.add(secret)
        if len(secret) >= 6:
            variants.add(urllib.parse.quote(secret, safe=""))
            variants.add(urllib.parse.quote_plus(secret))
            json_escaped = json.dumps(secret)[1:-1]
            if json_escaped != secret:
                variants.add(json_escaped)
            variants.add(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
        if username:
            basic = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
            variants.add(basic)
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


def _delivery(response: Any) -> tuple[bool, str]:
    """Return whether any notification channel accepted the message, plus per-channel details."""
    raw = response.get("notifications") if isinstance(response, dict) else None
    results = [n for n in raw if isinstance(n, dict)] if isinstance(raw, list) else []
    details = ", ".join(f"{n.get('channel', '?')}:{n.get('detail', 'failed')}" for n in results)
    return any(n.get("sent") is True for n in results), details or "no channel reported"


def _relay_confirms_grant(
    record: Any,
    *,
    approval_id: str,
    item_name: str,
    requester: str,
    target: str,
    mode: str,
    now: datetime,
) -> bool:
    """Check a locally cached 10m grant against the relay's own record of that approval."""
    if not isinstance(record, dict) or record.get("status") != "approved_10m":
        return False
    expected = {
        "id": approval_id,
        "item_name": item_name,
        "requester": requester,
        "target": target,
        "mode": mode,
    }
    # The relay collapses whitespace in metadata before storing it.
    if any(record.get(key) != " ".join(val.split()) for key, val in expected.items()):
        return False
    grant_exp = _parse_iso_dt(record.get("grant_expires_at"))
    return grant_exp is not None and grant_exp > now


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
    """Enforce policy (`deny`|`auto`|`ask`), relay-confirmed 10m grants, and fail-closed auditability."""
    clock = now_fn if now_fn is not None else (lambda: datetime.now(timezone.utc))
    now = clock()
    decision_policy = policy.evaluate(item_name=item_name, domain=domain)
    if decision_policy == "deny":
        raise BrokerError(f"Policy denied credential use for item '{item_name}' (target '{target}')")

    if decision_policy == "auto":
        # Notify BEFORE reading secrets so relay and notification outages both fail closed.
        notice = relay.send_notice(
            item_name=item_name,
            requester=policy.requester,
            target=target,
            mode=mode,
            reason=reason,
        )
        delivered, details = _delivery(notice)
        if not delivered:
            raise BrokerError(
                f"Automatic use stopped: no notification channel accepted the notice ({details}). "
                "The credential was not used."
            )
        return "auto"

    cached = cache.has_valid_grant(mode=mode, item_name=item_name, target=target, now=now)
    if cached is not None:
        cached_id = str(cached.get("approval_id") or "")
        record = relay.fetch_approval(cached_id)
        if _relay_confirms_grant(
            record,
            approval_id=cached_id,
            item_name=item_name,
            requester=policy.requester,
            target=target,
            mode=mode,
            now=clock(),
        ):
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

    delivered, details = _delivery(created)
    if created.get("notifications") and not delivered:
        print(
            f"bw-broker warning: no approval notification channel delivered ({details})",
            file=sys.stderr,
        )
        raise BrokerError(f"No approval notification channel delivered ({details})")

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
            mode=mode,
            item_name=item_name,
            target=target,
            expires_at=grant_exp,
            now=now,
        )
        return "approved_10m"
    raise BrokerError(f"Credential request not approved (status={status})")


def _validate_item_scope(policy: BrokerPolicy, item: VaultItem) -> None:
    if not policy.is_item_in_scope(collection_ids=list(item.collection_ids), folder_id=item.folder_id):
        raise BrokerError(
            f"Bitwarden item '{item.name}' is outside allowed_collection_ids/allowed_folder_ids scope"
        )


def _validate_exec_domains(policy: BrokerPolicy, item: VaultItem) -> None:
    """Refuse `exec` when an address registered on the vault item is covered by a `deny` domain rule."""
    host = policy.denied_vault_host(list(item.uris), has_regex_uri=item.has_regex_uri)
    if host is not None:
        raise BrokerError(
            f"Policy denied credential use for item '{item.name}' (registered address '{host}')"
        )


def _preflight_item_meta(
    *,
    policy: BrokerPolicy,
    vault: BitwardenVault,
    item_name: str,
) -> VaultItem:
    """Validate item existence and collection/folder scope BEFORE blocking for human approval."""
    get_meta = getattr(vault, "get_item_metadata", None)
    if callable(get_meta):
        meta = get_meta(item_name)
    else:
        meta = vault.get_item(item_name, include_totp=False)
    _validate_item_scope(policy, meta)
    return meta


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

    # 1. Preflight existence, scope & denied domains WITHOUT reading TOTP or keeping secrets.
    # `target` is free text chosen by the caller, so it is never used for the domain check.
    meta = _preflight_item_meta(policy=policy, vault=vault, item_name=item_name)
    _validate_exec_domains(policy, meta)

    # 2. Enforce approval / relay-confirmed 10m grant / pre-use auto notice.
    _authorize_action(
        policy=policy,
        cache=cache,
        relay=relay,
        item_name=item_name,
        target=target,
        mode="cli",
        reason=reason,
        now_fn=now_fn,
    )

    # 3. Fetch fresh credentials (including fresh 30s TOTP) AFTER approval succeeds.
    item = vault.get_item(item_name, include_totp=bool(env_totp))
    _validate_item_scope(policy, item)
    _validate_exec_domains(policy, item)

    child_env = _sanitized_child_env()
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
    clean_stdout = scrub_secrets(proc.stdout, secrets_to_scrub, username=item.credentials.username)
    clean_stderr = scrub_secrets(proc.stderr, secrets_to_scrub, username=item.credentials.username)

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
        "  const ready = spaces.find((s) => s.ownership === 'agent' || s.state === 'ready');\n"
        "  if (!ready) { throw new Error('No ready ego-browser task space found (pass --space)'); }\n"
        "  task = await useTaskSpace(ready.name || ready.id);\n"
        "}\n"
        "const page = task.page(cfg.pageLabel);\n"
        "const currentUrl = await page.url();\n"
        "const parsedUrl = new URL(currentUrl);\n"
        "const currentHost = parsedUrl.hostname.toLowerCase().replace(/\\.$/, '');\n"
        "const isLoopback = currentHost === 'localhost' || currentHost === '127.0.0.1' || currentHost === '::1' || currentHost === '[::1]';\n"
        "if (parsedUrl.protocol !== 'https:' && !(parsedUrl.protocol === 'http:' && isLoopback)) {\n"
        "  throw new Error(`Refusing insecure scheme for browser fill: ${parsedUrl.protocol} on ${currentHost}`);\n"
        "}\n"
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

    # 1. Preflight existence, scope, and domain allowlist WITHOUT reading TOTP/secrets.
    meta = _preflight_item_meta(policy=policy, vault=vault, item_name=item_name)
    if not policy.is_domain_allowed(
        item_name=item_name,
        domain=norm_domain,
        vault_uris=list(meta.uris),
    ):
        raise BrokerError(
            f"Domain '{norm_domain}' is not allowed for Bitwarden item '{item_name}'"
        )

    # 2. Enforce approval / relay-confirmed 10m grant / pre-use auto notice.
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

    # 3. Fetch fresh credentials (including fresh 30s TOTP) AFTER approval succeeds.
    item = vault.get_item(item_name, include_totp=bool(totp_selector))
    _validate_item_scope(policy, item)
    if not policy.is_domain_allowed(
        item_name=item_name,
        domain=norm_domain,
        vault_uris=list(item.uris),
    ):
        raise BrokerError(
            f"Domain '{norm_domain}' is not allowed for Bitwarden item '{item_name}'"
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
        env=_sanitized_child_env(),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=30.0,
        check=False,
    )
    secrets_to_scrub = item.credentials.secret_values()
    if proc.returncode != 0:
        err = scrub_secrets(
            (proc.stderr or proc.stdout or "").strip(),
            secrets_to_scrub,
            username=item.credentials.username,
        )
        raise BrokerError(f"ego-browser fill failed (exit {proc.returncode}): {err}")

    return {
        "filled": True,
        "item_name": item_name,
        "domain": norm_domain,
        "auth_mode": auth_mode,
    }
