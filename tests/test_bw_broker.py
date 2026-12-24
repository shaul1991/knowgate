from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

_BROKER_ROOT = Path(__file__).resolve().parents[1] / "tools" / "bw-broker"
if str(_BROKER_ROOT) not in sys.path:
    sys.path.insert(0, str(_BROKER_ROOT))

from bw_broker.broker import (  # noqa: E402
    BrokerError,
    build_ego_fill_script,
    fill_browser_with_credentials,
    run_exec_with_credentials,
    scrub_secrets,
)
from bw_broker.cache import ApprovalPermissionCache  # noqa: E402
from bw_broker.cli import main as broker_main  # noqa: E402
from bw_broker.keychain import (  # noqa: E402
    KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE,
    KeychainError,
    delete_keychain_session,
    get_keychain_session,
    set_keychain_session,
)
from bw_broker.policy import (  # noqa: E402
    BrokerPolicy,
    ItemRule,
    PolicyError,
    _parse_simple_yaml,
    load_policy,
)
from bw_broker.relay import ApprovalRelayClient, RelayError, validate_relay_url  # noqa: E402
from bw_broker.vault import BitwardenVault, CredentialBundle, VaultError, VaultItem  # noqa: E402


class FakeVault:
    def __init__(self, items: dict[str, VaultItem], *, locked: bool = False) -> None:
        self._items = items
        self._locked = locked
        self.events: list[str] = []

    def status(self) -> dict[str, Any]:
        return {"installed": True, "status": "locked" if self._locked else "unlocked"}

    def get_item_metadata(self, item_name: str) -> VaultItem:
        self.events.append(f"meta:{item_name}")
        if self._locked:
            raise VaultError("Bitwarden vault is not unlocked (status=locked)")
        if item_name not in self._items:
            raise VaultError(f"Item not found: {item_name}")
        full = self._items[item_name]
        return VaultItem(
            id=full.id,
            name=full.name,
            collection_ids=full.collection_ids,
            folder_id=full.folder_id,
            uris=full.uris,
            credentials=CredentialBundle(item_name=full.name),
        )

    def get_item(self, item_name: str, *, include_totp: bool = False) -> VaultItem:
        self.events.append(f"get:{item_name}:totp={include_totp}")
        if self._locked:
            raise VaultError("Bitwarden vault is not unlocked (status=locked)")
        if item_name not in self._items:
            raise VaultError(f"Item not found: {item_name}")
        return self._items[item_name]


class FakeRelay:
    def __init__(
        self,
        *,
        decision_status: str = "approved_once",
        grant_minutes: int = 10,
        raise_on_create: Exception | None = None,
        raise_on_notice: Exception | None = None,
        raise_on_fetch: Exception | None = None,
        notifications: list[dict[str, Any]] | None = None,
        notice_response: dict[str, Any] | None = None,
        events: list[str] | None = None,
    ) -> None:
        self.decision_status = decision_status
        self.grant_minutes = grant_minutes
        self.raise_on_create = raise_on_create
        self.raise_on_notice = raise_on_notice
        self.raise_on_fetch = raise_on_fetch
        self.notice_response = (
            notice_response
            if notice_response is not None
            else {"notifications": [{"channel": "resend_email", "sent": True}]}
        )
        self.records: dict[str, dict[str, Any]] = {}
        self.notifications = notifications
        self.events = events if events is not None else []
        self.created: list[dict[str, Any]] = []
        self.notices: list[dict[str, Any]] = []

    def create_approval(self, **kwargs: Any) -> dict[str, Any]:
        self.events.append(f"create:{kwargs.get('mode')}")
        if self.raise_on_create is not None:
            raise self.raise_on_create
        self.created.append(kwargs)
        resp: dict[str, Any] = {"id": f"apr-{len(self.created)}", "status": "pending"}
        if self.notifications is not None:
            resp["notifications"] = self.notifications
        return resp

    def wait_for_approval(self, approval_id: str, *, total_timeout_seconds: int = 120) -> dict[str, Any]:
        del total_timeout_seconds
        self.events.append(f"wait:{approval_id}")
        grant_exp = (
            (datetime.now(timezone.utc) + timedelta(minutes=self.grant_minutes)).isoformat()
            if self.decision_status == "approved_10m"
            else None
        )
        request = self.created[int(approval_id.removeprefix("apr-")) - 1]
        self.records[approval_id] = {
            **request,
            "id": approval_id,
            "status": self.decision_status,
            "approved": self.decision_status in ("approved_once", "approved_10m"),
            "grant_expires_at": grant_exp,
        }
        return self.records[approval_id]

    def fetch_approval(self, approval_id: str) -> dict[str, Any] | None:
        self.events.append(f"fetch:{approval_id}")
        if self.raise_on_fetch is not None:
            raise self.raise_on_fetch
        return self.records.get(approval_id)

    def send_notice(self, **kwargs: Any) -> dict[str, Any]:
        self.events.append(f"notice:{kwargs.get('mode')}")
        if self.raise_on_notice is not None:
            raise self.raise_on_notice
        self.notices.append(kwargs)
        return {"id": f"notice-{len(self.notices)}", "status": "auto_notified", **self.notice_response}


def _write_0600(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sample_item(
    name: str = "github-bot",
    *,
    collection_ids: tuple[str, ...] = ("col-allowed",),
    folder_id: str | None = None,
    uris: tuple[str, ...] = ("https://github.com/login",),
    password: str = "Sup3r!Secret#Pass42",
    totp: str = "654321",
) -> VaultItem:
    return VaultItem(
        id="item-uuid-1",
        name=name,
        collection_ids=collection_ids,
        folder_id=folder_id,
        uris=uris,
        credentials=CredentialBundle(
            item_name=name,
            username="bot-user",
            password=password,
            totp=totp,
        ),
    )


def test_policy_file_0600_enforcement_and_stdlib_yaml_fallback(tmp_path: Path) -> None:
    example_text = (_BROKER_ROOT / "policy.example.yaml").read_text(encoding="utf-8")
    # Pure stdlib fallback parser must parse the shipped example cleanly
    parsed_fallback = _parse_simple_yaml(example_text)
    assert parsed_fallback["default_policy"] == "ask"
    assert parsed_fallback["items"]["prod-root-account"]["policy"] == "deny"
    assert parsed_fallback["allowed_collection_ids"] == ["00000000-0000-0000-0000-000000000001"]

    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(example_text, encoding="utf-8")
    os.chmod(policy_file, 0o644)
    with pytest.raises(PolicyError, match="0600"):
        load_policy(policy_file)

    os.chmod(policy_file, 0o600)
    pol = load_policy(policy_file)
    assert pol.default_policy == "ask"
    assert pol.evaluate(item_name="staging-api-readonly") == "auto"
    assert pol.evaluate(item_name="github-deploy-bot") == "ask"
    assert pol.evaluate(item_name="prod-root-account") == "deny"
    assert pol.evaluate(item_name="unknown-item") == "ask"
    # Stricter domain policy overrides item auto policy
    assert pol.evaluate(item_name="staging-api-readonly", domain="prod.example.com") == "deny"


def test_collection_and_folder_scope_enforcement() -> None:
    pol = BrokerPolicy(
        allowed_collection_ids=("col-1",),
        allowed_folder_ids=("fld-1",),
    )
    assert pol.is_item_in_scope(collection_ids=["col-1"], folder_id=None) is True
    assert pol.is_item_in_scope(collection_ids=[], folder_id="fld-1") is True
    assert pol.is_item_in_scope(collection_ids=["col-other"], folder_id="fld-other") is False
    assert pol.is_item_in_scope(collection_ids=[], folder_id=None) is False

    # Unconfigured scope allows all
    unscoped = BrokerPolicy()
    assert unscoped.is_item_in_scope(collection_ids=[], folder_id=None) is True


def test_approval_permission_cache_ttl_scoping_and_zero_secrets(tmp_path: Path) -> None:
    cache_path = tmp_path / "approval-cache.json"
    cache = ApprovalPermissionCache(cache_path)
    t0 = datetime(2026, 12, 23, 1, 0, 0, tzinfo=timezone.utc)

    cache.record_grant(
        approval_id="apr-1",
        mode="browser",
        item_name="github-bot",
        target="github.com",
        expires_at=t0 + timedelta(minutes=10),
        now=t0,
    )

    # File permissions must be 0600 and contain zero secret keys
    assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600
    raw = cache_path.read_text(encoding="utf-8")
    assert "password" not in raw.lower()
    assert "totp" not in raw.lower()

    # Exact (mode, item, target) hit before expiry
    assert (
        cache.has_valid_grant(mode="browser", item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=9))
        is not None
    )
    # Cross-mode isolation: browser grant MUST NOT satisfy cli mode
    assert (
        cache.has_valid_grant(mode="cli", item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=1))
        is None
    )
    # Different target or different item is a miss
    assert (
        cache.has_valid_grant(mode="browser", item_name="github-bot", target="other.com", now=t0 + timedelta(minutes=1))
        is None
    )
    assert (
        cache.has_valid_grant(mode="browser", item_name="other-bot", target="github.com", now=t0 + timedelta(minutes=1))
        is None
    )
    # Expired after 10 minutes
    assert (
        cache.has_valid_grant(
            mode="browser", item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=10, seconds=1)
        )
        is None
    )

    # Loose permissions on cache file fail closed (treated as cache miss)
    os.chmod(cache_path, 0o644)
    assert (
        cache.has_valid_grant(mode="browser", item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=1))
        is None
    )


def test_cross_mode_browser_10m_grant_never_satisfies_cli_exec(tmp_path: Path) -> None:
    policy = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
        items={"github-bot": ItemRule(policy="ask", allowed_domains=("github.com",))},
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    relay_browser = FakeRelay(decision_status="approved_10m")
    vault = FakeVault({"github-bot": _sample_item(uris=("https://github.com/login",))})

    def ok_runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='{"filled": true}\n', stderr="")

    fill_browser_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay_browser,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        domain="github.com",
        ego_bin="/usr/local/bin/ego-browser",
        runner=ok_runner,
    )
    assert len(relay_browser.created) == 1

    # Subsequent CLI exec for the exact same (item_name, target) MUST NOT reuse browser grant
    relay_cli = FakeRelay(decision_status="denied")
    with pytest.raises(BrokerError, match="status=denied"):
        run_exec_with_credentials(
            policy=policy,
            cache=cache,
            relay=relay_cli,  # type: ignore[arg-type]
            vault=vault,  # type: ignore[arg-type]
            item_name="github-bot",
            target="github.com",
            command=[sys.executable, "-c", "print('must not run')"],
            env_pass="P",
        )
    assert len(relay_cli.created) == 1


def test_simple_yaml_fail_closed_on_indentation_quoted_colon_and_unknown_keys(tmp_path: Path) -> None:
    # 1. Misaligned indentation MUST raise PolicyError (never silently truncate)
    bad_indent = (
        "default_policy: ask\n"
        " items:\n"
        '  "prod-root": deny\n'
    )
    with pytest.raises(PolicyError):
        _parse_simple_yaml(bad_indent)

    bad_mid_indent = (
        "default_policy: ask\n"
        "items:\n"
        '  "ok-item": ask\n'
        ' "misaligned-deny": deny\n'
    )
    with pytest.raises(PolicyError):
        _parse_simple_yaml(bad_mid_indent)

    # 2. Quoted keys containing ':' parse without splitting inside quotes
    quoted_colon = (
        "default_policy: ask\n"
        "items:\n"
        '  "aws:prod-root": deny\n'
        "  'db:staging':\n"
        "    policy: auto\n"
    )
    parsed = _parse_simple_yaml(quoted_colon)
    assert parsed["items"]["aws:prod-root"] == "deny"
    assert parsed["items"]["db:staging"]["policy"] == "auto"

    # 3. Unknown keys at top-level, item-level, and domain-level fail closed in load_policy
    for bad_yaml in (
        "default_policy: ask\nallowed_collections:\n  - col-1\n",
        'default_policy: ask\nitems:\n  "a":\n    policy: ask\n    allowed_domain:\n      - example.com\n',
        'default_policy: ask\ndomains:\n  "example.com":\n    policy: deny\n    typo_key: true\n',
    ):
        p = _write_0600(tmp_path / "bad.yaml", bad_yaml)
        with pytest.raises(PolicyError, match="Unknown key"):
            load_policy(p)


def test_scrub_secrets_redacts_basic_auth_quote_plus_and_json_escaped() -> None:
    username = "bot-user"
    secret = 'P@ss w0rd "quote" \\slash'
    basic_auth = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
    encoded_url = urllib.parse.quote(secret, safe="")
    encoded_plus = urllib.parse.quote_plus(secret)
    encoded_json = json.dumps(secret)[1:-1]
    encoded_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")

    raw = (
        f"Authorization: Basic {basic_auth}\n"
        f"plain={secret} url={encoded_url} plus={encoded_plus} json={encoded_json} b64={encoded_b64} ok=visible"
    )
    cleaned = scrub_secrets(raw, [secret], username=username)
    for leaked in (basic_auth, secret, encoded_url, encoded_plus, encoded_json, encoded_b64):
        assert leaked not in cleaned
    assert "ok=visible" in cleaned


def test_exec_fetches_totp_after_approval_and_auto_notice_runs_before_exec(tmp_path: Path) -> None:
    # 1. TOTP and secrets fetched AFTER approval succeeds (and never if denied)
    events: list[str] = []
    policy_ask = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    vault = FakeVault({"github-bot": _sample_item()})
    vault.events = events
    relay = FakeRelay(decision_status="approved_once", events=events)

    rc, _, _ = run_exec_with_credentials(
        policy=policy_ask,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        target="deploy",
        command=[sys.executable, "-c", "print('ok')"],
        env_pass="P",
        env_totp="T",
    )
    assert rc == 0
    assert events == [
        "meta:github-bot",
        "create:cli",
        "wait:apr-1",
        "get:github-bot:totp=True",
    ]

    # If denied, vault.get_item(include_totp=True) is NEVER called
    denied_events: list[str] = []
    vault_denied = FakeVault({"github-bot": _sample_item()})
    vault_denied.events = denied_events
    relay_denied = FakeRelay(decision_status="denied", events=denied_events)
    with pytest.raises(BrokerError, match="status=denied"):
        run_exec_with_credentials(
            policy=policy_ask,
            cache=cache,
            relay=relay_denied,  # type: ignore[arg-type]
            vault=vault_denied,  # type: ignore[arg-type]
            item_name="github-bot",
            target="deploy",
            command=[sys.executable, "-c", "print('nope')"],
            env_totp="T",
        )
    assert denied_events == ["meta:github-bot", "create:cli", "wait:apr-1"]

    # 2. auto policy sends audit notice BEFORE execution (relay failure blocks execution)
    marker = tmp_path / "ran.txt"
    policy_auto = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        items={"github-bot": ItemRule(policy="auto")},
        allowed_collection_ids=("col-allowed",),
    )
    relay_down = FakeRelay(raise_on_notice=RelayError("Approval Relay unreachable"))
    with pytest.raises(RelayError, match="unreachable"):
        run_exec_with_credentials(
            policy=policy_auto,
            cache=cache,
            relay=relay_down,  # type: ignore[arg-type]
            vault=FakeVault({"github-bot": _sample_item()}),  # type: ignore[arg-type]
            item_name="github-bot",
            target="staging",
            command=[sys.executable, "-c", f"open({str(marker)!r}, 'w').write('ran')"],
            env_pass="P",
        )
    assert not marker.exists()

    # 3. Zero delivered notifications fails fast without hanging for TTL
    relay_undelivered = FakeRelay(
        notifications=[
            {"channel": "resend_email", "sent": False, "detail": "unconfigured"},
            {"channel": "expo_push", "sent": False, "detail": "disabled"},
        ]
    )
    with pytest.raises(BrokerError, match="No approval notification channel delivered"):
        run_exec_with_credentials(
            policy=policy_ask,
            cache=cache,
            relay=relay_undelivered,  # type: ignore[arg-type]
            vault=FakeVault({"github-bot": _sample_item()}),  # type: ignore[arg-type]
            item_name="github-bot",
            target="deploy",
            command=[sys.executable, "-c", "print('nope')"],
        )


def test_fill_browser_rejects_http_downgrade_and_strips_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BW_SESSION", "secret_bw_session")
    monkeypatch.setenv("BW_BROKER_RELAY_TOKEN", "secret_relay_tok")

    script = build_ego_fill_script(
        domain="github.com",
        username="u",
        password="p",
        totp="",
        user_selector="#u",
        pass_selector="#p",
        totp_selector=None,
        submit_selector=None,
        space_name=None,
        page_label="p1",
    )
    assert "parsedUrl.protocol !== 'https:'" in script
    assert "s.ownership === 'agent' || s.state === 'ready'" in script

    # Execute generated JS against mocked ego-browser globals via node if available
    import shutil

    node_bin = shutil.which("node")
    if node_bin:
        def _run_js_with_url(target_domain: str, page_url: str) -> subprocess.CompletedProcess[str]:
            gen = build_ego_fill_script(
                domain=target_domain,
                username="bot",
                password="secret",
                totp="",
                user_selector="#u",
                pass_selector="#p",
                totp_selector=None,
                submit_selector=None,
                space_name=None,
                page_label="p1",
            )
            harness = (
                "async function listTaskSpaces() { return [{ id: 1, name: 'work', ownership: 'agent' }]; }\n"
                "async function useTaskSpace() {\n"
                "  return { page: () => ({ url: async () => " + json.dumps(page_url) + ", fill: async () => {}, click: async () => {} }) };\n"
                "}\n"
                + gen
            )
            return subprocess.run(
                [node_bin, "--input-type=module"],
                input=harness,
                capture_output=True,
                text=True,
                check=False,
            )

        assert _run_js_with_url("github.com", "http://github.com/login").returncode != 0
        assert _run_js_with_url("github.com", "https://github.com/login").returncode == 0
        assert _run_js_with_url("localhost", "http://localhost:3000/login").returncode == 0

    # Verify fill_browser strips broker env vars and passes errors="replace"
    policy = BrokerPolicy(
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
        items={"github-bot": ItemRule(policy="ask", allowed_domains=("github.com",))},
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    relay = FakeRelay(decision_status="approved_once")
    vault = FakeVault({"github-bot": _sample_item(uris=("https://github.com/login",))})
    seen: dict[str, Any] = {}

    def spy_runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["env"] = kwargs.get("env")
        seen["errors"] = kwargs.get("errors")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='{"filled": true}\n', stderr="")

    fill_browser_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        domain="github.com",
        ego_bin="/usr/local/bin/ego-browser",
        runner=spy_runner,
    )
    assert seen["env"] is not None
    assert "BW_SESSION" not in seen["env"]
    assert "BW_BROKER_RELAY_TOKEN" not in seen["env"]
    assert seen["errors"] == "replace"


def test_vault_uses_equals_search_flag_against_option_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BW_SESSION", "env-test-session")
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        calls.append(cmd)
        if cmd[1] == "status":
            return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"unlocked"}', stderr="")
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps([{"id": "1", "name": "--weird-name", "login": {"username": "u", "password": "p"}}]),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    vault = BitwardenVault(bw_bin="/usr/local/bin/bw")
    meta = vault.get_item_metadata("--weird-name")
    assert meta.name == "--weird-name"
    assert calls[1] == ["/usr/local/bin/bw", "list", "items", "--search=--weird-name"]


def test_exec_blind_fill_scrubs_stdout_stderr_and_strips_broker_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BW_SESSION", "leak_bw_session_token")
    monkeypatch.setenv("BW_BROKER_RELAY_TOKEN", "leak_relay_token")

    secret_pw = "UltraSecretPass!789"
    secret_totp = "918273"
    policy = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    relay = FakeRelay(decision_status="approved_10m")
    vault = FakeVault({"github-bot": _sample_item(password=secret_pw, totp=secret_totp)})

    # Child prints credentials to BOTH stdout and stderr, and checks BW_SESSION is stripped
    child_py = (
        "import os, sys; "
        "assert 'BW_SESSION' not in os.environ; "
        "assert 'BW_BROKER_RELAY_TOKEN' not in os.environ; "
        "print('u=' + os.environ['MY_USER'] + ' p=' + os.environ['MY_PASS'] + ' t=' + os.environ['MY_TOTP']); "
        "print('err_p=' + os.environ['MY_PASS'], file=sys.stderr)"
    )
    rc, out, err = run_exec_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        target="deploy-prod",
        command=[sys.executable, "-c", child_py],
        env_user="MY_USER",
        env_pass="MY_PASS",
        env_totp="MY_TOTP",
        reason="deploy",
    )
    assert rc == 0
    assert "u=bot-user" in out
    assert secret_pw not in out
    assert secret_totp not in out
    assert secret_pw not in err
    assert "[REDACTED]" in out
    assert "[REDACTED]" in err
    assert len(relay.created) == 1

    # Second call within 10m uses cached approval without requesting a new one
    rc2, _, _ = run_exec_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        target="deploy-prod",
        command=[sys.executable, "-c", "print('second ok')"],
        env_pass="MY_PASS",
    )
    assert rc2 == 0
    assert len(relay.created) == 1  # Cache hit!


def test_exec_auto_policy_sends_notice(tmp_path: Path) -> None:
    policy = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
        items={"staging-ro": ItemRule(policy="auto")},
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    relay = FakeRelay()
    vault = FakeVault({"staging-ro": _sample_item(name="staging-ro")})

    rc, out, _ = run_exec_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="staging-ro",
        target="staging-api",
        command=[sys.executable, "-c", "print('ran ok')"],
        env_pass="API_PASS",
    )
    assert rc == 0
    assert "ran ok" in out
    assert len(relay.created) == 0  # No blocking approval requested
    assert len(relay.notices) == 1
    assert relay.notices[0]["item_name"] == "staging-ro"


def test_exec_fail_closed_on_deny_out_of_scope_locked_denied_timeout_and_unreachable(
    tmp_path: Path,
) -> None:
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    cmd = [sys.executable, "-c", "print('SHOULD_NOT_RUN')"]

    # 1. Policy deny
    pol_deny = BrokerPolicy(default_policy="deny")
    with pytest.raises(BrokerError, match="Policy denied"):
        run_exec_with_credentials(
            policy=pol_deny,
            cache=cache,
            relay=FakeRelay(),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x")}),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )

    # 2. Out-of-scope collection
    pol_scoped = BrokerPolicy(default_policy="ask", allowed_collection_ids=("col-allowed",))
    with pytest.raises(BrokerError, match="outside allowed_collection_ids"):
        run_exec_with_credentials(
            policy=pol_scoped,
            cache=cache,
            relay=FakeRelay(),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x", collection_ids=("col-personal",))}),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )

    # 3. Vault locked
    with pytest.raises(VaultError, match="not unlocked"):
        run_exec_with_credentials(
            policy=pol_scoped,
            cache=cache,
            relay=FakeRelay(),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x")}, locked=True),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )

    # 4. Remote denied
    with pytest.raises(BrokerError, match="status=denied"):
        run_exec_with_credentials(
            policy=pol_scoped,
            cache=cache,
            relay=FakeRelay(decision_status="denied"),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x")}),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )

    # 5. Remote expired / timeout
    with pytest.raises(BrokerError, match="status=expired"):
        run_exec_with_credentials(
            policy=pol_scoped,
            cache=cache,
            relay=FakeRelay(decision_status="expired"),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x")}),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )

    # 6. Relay unreachable
    with pytest.raises(RelayError, match="unreachable"):
        run_exec_with_credentials(
            policy=pol_scoped,
            cache=cache,
            relay=FakeRelay(raise_on_create=RelayError("Approval Relay unreachable")),  # type: ignore[arg-type]
            vault=FakeVault({"x": _sample_item(name="x")}),  # type: ignore[arg-type]
            item_name="x",
            target="t",
            command=cmd,
        )


def test_fill_browser_domain_match_and_stdin_pipe_without_cli_secret_leak(tmp_path: Path) -> None:
    secret_pw = "BrowserSecret#456"
    policy = BrokerPolicy(
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
        items={"github-bot": ItemRule(policy="ask", allowed_domains=("github.com",))},
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    relay = FakeRelay(decision_status="approved_once")
    vault = FakeVault({"github-bot": _sample_item(password=secret_pw, uris=("https://github.com/login",))})

    captured: dict[str, Any] = {}

    def fake_runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["args"] = args
        captured["input"] = kwargs.get("input", "")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='{"filled": true}\n', stderr="")

    # Domain mismatch fails closed without calling ego-browser
    with pytest.raises(BrokerError, match="not allowed"):
        fill_browser_with_credentials(
            policy=policy,
            cache=cache,
            relay=relay,  # type: ignore[arg-type]
            vault=vault,  # type: ignore[arg-type]
            item_name="github-bot",
            domain="evil-phishing.example.com",
            ego_bin="/usr/local/bin/ego-browser",
            runner=fake_runner,
        )
    assert not captured

    # Matching domain passes credentials via stdin ONLY (never CLI args)
    res = fill_browser_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,  # type: ignore[arg-type]
        vault=vault,  # type: ignore[arg-type]
        item_name="github-bot",
        domain="github.com",
        user_selector="#login_field",
        pass_selector="#password",
        submit_selector='input[type="submit"]',
        ego_bin="/usr/local/bin/ego-browser",
        runner=fake_runner,
    )
    assert res["filled"] is True
    assert res["domain"] == "github.com"
    assert captured["args"] == ["/usr/local/bin/ego-browser", "nodejs"]
    assert secret_pw not in " ".join(captured["args"])
    assert "currentHost !== cfg.domain" in captured["input"]
    assert "#login_field" in captured["input"]


def test_validate_relay_url_and_cli_policy_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert validate_relay_url("https://knowgate.example.com/") == "https://knowgate.example.com"
    assert validate_relay_url("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    with pytest.raises(RelayError, match="https://"):
        validate_relay_url("http://knowgate.example.com")

    pol_path = _write_0600(
        tmp_path / "policy.yaml",
        (_BROKER_ROOT / "policy.example.yaml").read_text(encoding="utf-8"),
    )
    rc = broker_main(["--policy", str(pol_path), "policy", "list"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["default_policy"] == "ask"
    assert "prod-root-account" in out["items"]


def test_relay_client_sends_explicit_user_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_requests: list[urllib.request.Request] = []

    class _FakeResponse:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._raw = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeResponse:
        del timeout
        captured_requests.append(req)
        if req.full_url.endswith("/health"):
            return _FakeResponse({"status": "ok"})
        if "/approvals/requester" in req.full_url:
            return _FakeResponse({"authenticated": True})
        return _FakeResponse({"id": "apr-1", "status": "pending"})

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    client = ApprovalRelayClient(base_url="https://knowgate.example.com", bearer_token="test-token")
    health = client.check_health()
    assert health == {"reachable": True, "health_status": "ok", "approvals_authenticated": True}

    created = client.create_approval(
        item_name="github-bot",
        requester="agent",
        target="github.com",
        mode="cli",
    )
    assert created["id"] == "apr-1"

    assert len(captured_requests) == 3
    for req in captured_requests:
        user_agent = req.get_header("User-agent")
        assert user_agent is not None
        assert user_agent.startswith("bw-broker/")
        assert "Python-urllib" not in user_agent


def test_keychain_set_passes_secret_via_stdin_never_argv_and_validates_control_chars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    secret_session = "BwSession+Token/With=Chars123=="
    seen: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append({"cmd": list(cmd), "input": kwargs.get("input")})
        if cmd[1] == "-i":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[1] == "find-generic-password":
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{secret_session}\n", stderr="")
        if cmd[1] == "delete-generic-password":
            return subprocess.CompletedProcess(cmd, 44, stdout="", stderr="The specified item could not be found.")
        raise AssertionError(f"Unexpected security command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    set_keychain_session(secret_session)
    assert seen[0]["cmd"] == ["/usr/bin/security", "-i"]
    assert secret_session not in " ".join(seen[0]["cmd"])
    assert seen[0]["input"] == (
        f'add-generic-password -U -s "{KEYCHAIN_SERVICE}" -a "{KEYCHAIN_ACCOUNT}" -w "{secret_session}"\n'
    )

    assert get_keychain_session() == secret_session
    assert seen[1]["cmd"] == [
        "/usr/bin/security",
        "find-generic-password",
        "-s",
        KEYCHAIN_SERVICE,
        "-a",
        KEYCHAIN_ACCOUNT,
        "-w",
    ]

    # Idempotent delete returns False cleanly when entry is absent (exit 44)
    assert delete_keychain_session() is False

    # Reject newlines and control characters before invoking security
    for bad_token in ("", "line1\nline2", "has\rcr", "has\x00nul", "has\ttab"):
        with pytest.raises(KeychainError):
            set_keychain_session(bad_token)

    # Non-darwin returns None on get, False on delete, raises on set
    monkeypatch.setattr(sys, "platform", "linux")
    assert get_keychain_session() is None
    assert delete_keychain_session() is False
    with pytest.raises(KeychainError, match="macOS"):
        set_keychain_session(secret_session)


def test_vault_session_precedence_env_over_keychain_and_never_mutates_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kc_secret = "keychain-session-secret-xyz"
    env_secret = "env-session-secret-abc"
    seen_envs: list[dict[str, str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_envs.append(dict(kwargs.get("env") or {}))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"unlocked","serverUrl":""}', stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    # 1. Env takes precedence over Keychain
    monkeypatch.setenv("BW_SESSION", env_secret)
    vault_env = BitwardenVault(bw_bin="/usr/local/bin/bw", keychain_get=lambda: kc_secret)
    st_env = vault_env.status()
    assert st_env["status"] == "unlocked"
    assert st_env["session_source"] == "env"
    assert env_secret not in json.dumps(st_env)
    assert kc_secret not in json.dumps(st_env)
    assert seen_envs[-1]["BW_SESSION"] == env_secret

    # 2. Falls back to macOS Keychain when env BW_SESSION is unset; never mutates os.environ
    monkeypatch.delenv("BW_SESSION", raising=False)
    vault_kc = BitwardenVault(bw_bin="/usr/local/bin/bw", keychain_get=lambda: kc_secret)
    st_kc = vault_kc.status()
    assert st_kc["status"] == "unlocked"
    assert st_kc["session_source"] == "macos_keychain"
    assert kc_secret not in json.dumps(st_kc)
    assert seen_envs[-1]["BW_SESSION"] == kc_secret
    assert "BW_SESSION" not in os.environ

    # 3. Reports "none" when neither env nor Keychain has a session
    vault_none = BitwardenVault(bw_bin="/usr/local/bin/bw", keychain_get=lambda: None)
    st_none = vault_none.status()
    assert st_none["session_source"] == "none"
    assert "BW_SESSION" not in seen_envs[-1]


def test_cli_unlock_and_lock_safe_json_and_zero_token_leakage(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_session = "SuperSecretKeychainSessionToken999=="
    stored: dict[str, str] = {}
    bw_calls: list[list[str]] = []

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    monkeypatch.delenv("BW_SESSION", raising=False)

    import bw_broker.vault as vault_mod

    monkeypatch.setattr(vault_mod.shutil, "which", lambda name: "/usr/local/bin/bw" if name == "bw" else None)

    def fake_set(token: str) -> None:
        stored["BW_SESSION"] = token

    def fake_delete() -> bool:
        return stored.pop("BW_SESSION", None) is not None

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        bw_calls.append(list(cmd))
        if cmd[1:] == ["unlock", "--raw"]:
            assert kwargs.get("stdin") is None
            assert kwargs.get("stderr") is None
            assert kwargs.get("stdout") == subprocess.PIPE
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{secret_session}\n", stderr="")
        if cmd[1:] == ["lock"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="Your vault is locked.\n", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(vault_mod, "set_keychain_session", fake_set)
    monkeypatch.setattr(vault_mod, "delete_keychain_session", fake_delete)
    monkeypatch.setattr(subprocess, "run", fake_run)

    # Unlock stores token in Keychain and NEVER prints it to stdout or stderr
    rc_unlock = broker_main(["unlock"])
    cap_unlock = capsys.readouterr()
    assert rc_unlock == 0
    assert secret_session not in cap_unlock.out
    assert secret_session not in cap_unlock.err
    assert json.loads(cap_unlock.out) == {"unlocked": True, "session_stored": "macos_keychain"}
    assert stored["BW_SESSION"] == secret_session

    # Lock clears Keychain and runs `bw lock`
    rc_lock1 = broker_main(["lock"])
    cap_lock1 = capsys.readouterr()
    assert rc_lock1 == 0
    assert secret_session not in cap_lock1.out
    assert secret_session not in cap_lock1.err
    assert json.loads(cap_lock1.out) == {"locked": True, "keychain_cleared": True}
    assert "BW_SESSION" not in stored

    # Second lock is idempotent (keychain_cleared=False)
    rc_lock2 = broker_main(["lock"])
    cap_lock2 = capsys.readouterr()
    assert rc_lock2 == 0
    assert json.loads(cap_lock2.out) == {"locked": True, "keychain_cleared": False}
    assert bw_calls == [
        ["/usr/local/bin/bw", "unlock", "--raw"],
        ["/usr/local/bin/bw", "lock"],
        ["/usr/local/bin/bw", "lock"],
    ]

    # Fails cleanly if non-interactive TTY
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    rc_notty = broker_main(["unlock"])
    cap_notty = capsys.readouterr()
    assert rc_notty == 1
    assert "interactive terminal" in cap_notty.err

    # Fails cleanly on non-macOS
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    rc_linux = broker_main(["unlock"])
    cap_linux = capsys.readouterr()
    assert rc_linux == 1
    assert "macOS" in cap_linux.err


def test_keychain_session_injected_only_into_bw_and_never_exec_or_ego_browser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BW_SESSION", raising=False)
    kc_secret = "KeychainOnlyBwSessionToken777=="
    item_pw = "VaultItemSecret!123"
    bw_seen_sessions: list[str | None] = []
    real_run = subprocess.run

    def patched_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd and cmd[0] == "/usr/local/bin/bw":
            env = kwargs.get("env") or {}
            bw_seen_sessions.append(env.get("BW_SESSION"))
            if cmd[1:] == ["status"]:
                return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"unlocked","serverUrl":""}', stderr="")
            if cmd[1:3] == ["list", "items"]:
                payload = [
                    {
                        "id": "item-1",
                        "name": "github-bot",
                        "collectionIds": ["col-allowed"],
                        "folderId": None,
                        "login": {
                            "username": "bot-user",
                            "password": item_pw,
                            "uris": [{"uri": "https://github.com/login"}],
                        },
                    }
                ]
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
            raise AssertionError(f"Unexpected bw cmd: {cmd}")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", patched_run)

    vault = BitwardenVault(bw_bin="/usr/local/bin/bw", keychain_get=lambda: kc_secret)
    policy = BrokerPolicy(
        relay_url="https://knowgate.example.com",
        default_policy="ask",
        allowed_collection_ids=("col-allowed",),
        items={"github-bot": ItemRule(policy="ask", allowed_domains=("github.com",))},
    )
    cache = ApprovalPermissionCache(tmp_path / "cache.json")

    # 1. `exec` child process never receives BW_SESSION
    rc, out, err = run_exec_with_credentials(
        policy=policy,
        cache=cache,
        relay=FakeRelay(decision_status="approved_once"),  # type: ignore[arg-type]
        vault=vault,
        item_name="github-bot",
        target="deploy",
        command=[
            sys.executable,
            "-c",
            "import os; assert 'BW_SESSION' not in os.environ; print('ok_exec:' + os.environ['MY_PASS'])",
        ],
        env_pass="MY_PASS",
    )
    assert rc == 0
    assert "ok_exec:[REDACTED]" in out
    assert kc_secret not in out
    assert kc_secret not in err
    assert "BW_SESSION" not in os.environ
    assert bw_seen_sessions and all(s == kc_secret for s in bw_seen_sessions)

    # 2. `fill-browser` ego-browser subprocess never receives BW_SESSION
    ego_seen_env: dict[str, str] = {}

    def spy_ego_runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ego_seen_env.update(kwargs.get("env") or {})
        assert kc_secret not in kwargs.get("input", "")
        return subprocess.CompletedProcess(args=args, returncode=0, stdout='{"filled": true}\n', stderr="")

    res = fill_browser_with_credentials(
        policy=policy,
        cache=cache,
        relay=FakeRelay(decision_status="approved_once"),  # type: ignore[arg-type]
        vault=vault,
        item_name="github-bot",
        domain="github.com",
        ego_bin="/usr/local/bin/ego-browser",
        runner=spy_ego_runner,
    )
    assert res["filled"] is True
    assert "BW_SESSION" not in ego_seen_env
    assert "BW_SESSION" not in os.environ
    assert all(s == kc_secret for s in bw_seen_sessions)


_GRANT_POLICY = BrokerPolicy(
    requester="agent",
    allowed_collection_ids=("col-allowed",),
    items={"github-bot": ItemRule(policy="ask", allowed_domains=("github.com",))},
)


def _use_credential(mode: str, **kwargs: Any) -> None:
    """Run either entry point with a harmless child process."""
    if mode == "cli":
        run_exec_with_credentials(
            item_name="github-bot",
            target="github.com",
            command=[sys.executable, "-c", "pass"],
            env_pass="P",
            **kwargs,
        )
        return
    fill_browser_with_credentials(
        item_name="github-bot",
        domain="github.com",
        ego_bin="/usr/local/bin/ego-browser",
        runner=lambda args, **kw: subprocess.CompletedProcess(args, 0, stdout="", stderr=""),
        **kwargs,
    )


def _cached_grant(tmp_path: Path, mode: str) -> tuple[ApprovalPermissionCache, dict[str, Any]]:
    """Cache a grant locally and return the relay record that would confirm it."""
    cache = ApprovalPermissionCache(tmp_path / "cache.json")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=9)
    cache.record_grant(
        approval_id="apr-cached",
        mode=mode,
        item_name="github-bot",
        target="github.com",
        expires_at=expires_at,
    )
    return cache, {
        "id": "apr-cached",
        "status": "approved_10m",
        "item_name": "github-bot",
        "requester": "agent",
        "target": "github.com",
        "mode": mode,
        "grant_expires_at": expires_at.isoformat(),
    }


@pytest.mark.parametrize("mode", ["cli", "browser"])
def test_cached_grant_confirmed_by_relay_is_reused(tmp_path: Path, mode: str) -> None:
    cache, record = _cached_grant(tmp_path, mode)
    relay = FakeRelay()
    relay.records["apr-cached"] = record
    vault = FakeVault({"github-bot": _sample_item()})
    vault.events = relay.events
    _use_credential(mode, policy=_GRANT_POLICY, cache=cache, relay=relay, vault=vault)
    assert relay.events == ["meta:github-bot", "fetch:apr-cached", "get:github-bot:totp=False"]


@pytest.mark.parametrize("mode", ["cli", "browser"])
@pytest.mark.parametrize(
    "change",
    [
        None,
        {"id": "apr-other"},
        {"status": "approved_once"},
        {"status": "denied"},
        {"status": "pending"},
        {"item_name": "other-bot"},
        {"requester": "other-agent"},
        {"target": "other.example.com"},
        {"mode": "other"},
        {"grant_expires_at": None},
        {"grant_expires_at": "2020-01-01T00:00:00+00:00"},
    ],
)
def test_cached_grant_not_confirmed_by_relay_needs_new_approval(
    tmp_path: Path, mode: str, change: dict[str, Any] | None
) -> None:
    cache, record = _cached_grant(tmp_path, mode)
    relay = FakeRelay(decision_status="denied")
    if change is not None:
        relay.records["apr-cached"] = {**record, **change}
    vault = FakeVault({"github-bot": _sample_item()})
    vault.events = relay.events
    with pytest.raises(BrokerError, match="status=denied"):
        _use_credential(mode, policy=_GRANT_POLICY, cache=cache, relay=relay, vault=vault)
    assert relay.events == ["meta:github-bot", "fetch:apr-cached", f"create:{mode}", "wait:apr-1"]


def test_cached_grant_stops_when_relay_cannot_be_asked(tmp_path: Path) -> None:
    cache, _ = _cached_grant(tmp_path, "cli")
    relay = FakeRelay(raise_on_fetch=RelayError("Approval Relay unreachable"))
    vault = FakeVault({"github-bot": _sample_item()})
    with pytest.raises(RelayError, match="unreachable"):
        _use_credential("cli", policy=_GRANT_POLICY, cache=cache, relay=relay, vault=vault)
    assert vault.events == ["meta:github-bot"]


@pytest.mark.parametrize("mode", ["cli", "browser"])
@pytest.mark.parametrize(
    ("response", "runs"),
    [
        ({"notifications": [{"channel": "a", "sent": False}, {"channel": "b", "sent": False}]}, False),
        ({"notifications": []}, False),
        ({}, False),
        ({"notifications": [{"channel": "a", "sent": "true"}]}, False),
        ({"notifications": [{"channel": "a", "sent": False}, {"channel": "b", "sent": True}]}, True),
    ],
)
def test_auto_use_needs_one_accepted_notice(
    tmp_path: Path, mode: str, response: dict[str, Any], runs: bool
) -> None:
    policy = BrokerPolicy(items={"github-bot": ItemRule(policy="auto")})
    relay = FakeRelay(notice_response=response)
    vault = FakeVault({"github-bot": _sample_item()})
    use = {
        "policy": policy,
        "cache": ApprovalPermissionCache(tmp_path / "cache.json"),
        "relay": relay,
        "vault": vault,
    }
    if runs:
        _use_credential(mode, **use)
        assert vault.events == ["meta:github-bot", "get:github-bot:totp=False"]
        return
    with pytest.raises(BrokerError, match="Automatic use stopped"):
        _use_credential(mode, **use)
    assert vault.events == ["meta:github-bot"]


@pytest.mark.parametrize("item_policy", ["auto", "ask"])
@pytest.mark.parametrize(
    ("uris", "blocked"),
    [
        (("https://prod.example.com/login",), True),
        (("https://ok.example.org", "PROD.example.com:8443"), True),
        (("https://db.internal.example.com",), True),
        (("http://[broken",), True),
        (("^https://.*$",), True),
        ((r".*\.example\.com",), True),
        ((r"https://[a-z]+\.internal\.example\.com",), True),
        ((r"[a-z]+\.internal\.example\.com",), True),
        ((r"https://prod[0-9]\.example\.com",), True),
        (("https:/prod.example.com",), True),
        (("https:\\\\prod.example.com",), True),
        (("https://ok.example.org, https://prod.example.com",), True),
        ((r"https://apis?\.example\.com",), True),
        (("https://ok.example.org/.*|https://prod.example.com/.*",), True),
        (("https://ok.example.org/, https://prod.example.com/",), True),
        (("https://ok.example.org/,https://prod.example.com/",), True),
        (("https://user@prod.example.com./?a=1",), True),
        (("https://[::1]:80/", "https://ok.example.org/?a[]=1", "localhost:3000", "androidapp://org.example"), False),
        (("https://ok.example.org",), False),
        ((), False),
    ],
)
def test_exec_applies_denied_domains_to_registered_addresses(
    tmp_path: Path, item_policy: Any, uris: tuple[str, ...], blocked: bool
) -> None:
    relay = FakeRelay()
    vault = FakeVault({"github-bot": _sample_item(uris=uris)})
    use = {
        "policy": BrokerPolicy(
            items={"github-bot": ItemRule(policy=item_policy)},
            domains={"prod.example.com": "deny", "*.internal.example.com": "deny"},
        ),
        "cache": ApprovalPermissionCache(tmp_path / "cache.json"),
        "relay": relay,
        "vault": vault,
    }
    if not blocked:
        _use_credential("cli", **use)
        assert vault.events[-1] == "get:github-bot:totp=False"
        return
    with pytest.raises(BrokerError, match="registered address"):
        _use_credential("cli", **use)
    assert vault.events == ["meta:github-bot"]
    assert relay.events == []


def test_exec_ignores_ask_domains_and_unreadable_addresses_without_deny_rules(tmp_path: Path) -> None:
    vault = FakeVault({"github-bot": _sample_item(uris=("https://prod.example.com", "^https://.*$"))})
    _use_credential(
        "cli",
        policy=BrokerPolicy(
            items={"github-bot": ItemRule(policy="auto")}, domains={"prod.example.com": "ask"}
        ),
        cache=ApprovalPermissionCache(tmp_path / "cache.json"),
        relay=FakeRelay(),
        vault=vault,
    )
    assert vault.events[-1] == "get:github-bot:totp=False"


def test_exec_stops_on_vault_uri_marked_as_regular_expression(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("BW_SESSION", "env-test-session")
    match: int | None = 4

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        if cmd[0] != "/usr/local/bin/bw":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[1] == "status":
            return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"unlocked"}', stderr="")
        uris = [{"uri": "https://ok.example.org", "match": match}]
        item = {"id": "1", "name": "github-bot", "login": {"username": "u", "password": "p", "uris": uris}}
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([item]), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    relay = FakeRelay()

    def use() -> None:
        _use_credential(
            "cli",
            policy=BrokerPolicy(
                items={"github-bot": ItemRule(policy="auto")}, domains={"prod.example.com": "deny"}
            ),
            cache=ApprovalPermissionCache(tmp_path / "cache.json"),
            relay=relay,
            vault=BitwardenVault(bw_bin="/usr/local/bin/bw"),
        )

    with pytest.raises(BrokerError, match="regular expression"):
        use()
    assert relay.events == []
    for match in (None, 0, 1, 3):
        use()


def test_exec_checks_denied_domains_again_after_approval(tmp_path: Path) -> None:
    items = {"github-bot": _sample_item(uris=())}

    class EditedDuringApproval(FakeRelay):
        def wait_for_approval(self, approval_id: str, *, total_timeout_seconds: int = 120) -> dict[str, Any]:
            items["github-bot"] = _sample_item(uris=("https://prod.example.com",))
            return super().wait_for_approval(approval_id, total_timeout_seconds=total_timeout_seconds)

    marker = tmp_path / "ran.txt"
    with pytest.raises(BrokerError, match="registered address"):
        run_exec_with_credentials(
            policy=BrokerPolicy(domains={"prod.example.com": "deny"}),
            cache=ApprovalPermissionCache(tmp_path / "cache.json"),
            relay=EditedDuringApproval(),  # type: ignore[arg-type]
            vault=FakeVault(items),  # type: ignore[arg-type]
            item_name="github-bot",
            target="t",
            command=[sys.executable, "-c", f"open({str(marker)!r}, 'w')"],
        )
    assert not marker.exists()


def test_fetch_approval_treats_only_http_404_as_no_record(monkeypatch: pytest.MonkeyPatch) -> None:
    status = 404

    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> Any:
        raise urllib.error.HTTPError(req.full_url, status, "", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = ApprovalRelayClient(base_url="https://knowgate.example.com", bearer_token="test-token")
    approval_id = "550e8400-e29b-41d4-a716-446655440000"
    assert client.fetch_approval(approval_id) is None
    for status in (401, 403, 500):
        with pytest.raises(RelayError, match=str(status)):
            client.fetch_approval(approval_id)


def test_default_policy_auto_is_rejected(tmp_path: Path) -> None:
    path = _write_0600(tmp_path / "policy.yaml", "default_policy: auto\n")
    with pytest.raises(PolicyError, match="must be ask or deny"):
        load_policy(path)
    _write_0600(path, 'default_policy: ask\nitems:\n  "a": auto\n  "b": {}\n')
    policy = load_policy(path)
    assert [policy.evaluate(item_name=n) for n in ("a", "b", "unlisted")] == ["auto", "ask", "ask"]
