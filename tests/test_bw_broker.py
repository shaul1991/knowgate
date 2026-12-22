from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

_BROKER_ROOT = Path(__file__).resolve().parents[1] / "tools" / "bw-broker"
if str(_BROKER_ROOT) not in sys.path:
    sys.path.insert(0, str(_BROKER_ROOT))

from bw_broker.broker import (  # noqa: E402
    BrokerError,
    fill_browser_with_credentials,
    run_exec_with_credentials,
    scrub_secrets,
)
from bw_broker.cache import ApprovalPermissionCache  # noqa: E402
from bw_broker.cli import main as broker_main  # noqa: E402
from bw_broker.policy import (  # noqa: E402
    BrokerPolicy,
    ItemRule,
    PolicyError,
    _parse_simple_yaml,
    load_policy,
)
from bw_broker.relay import ApprovalRelayClient, RelayError, validate_relay_url  # noqa: E402
from bw_broker.vault import CredentialBundle, VaultError, VaultItem  # noqa: E402


class FakeVault:
    def __init__(self, items: dict[str, VaultItem], *, locked: bool = False) -> None:
        self._items = items
        self._locked = locked

    def status(self) -> dict[str, Any]:
        return {"installed": True, "status": "locked" if self._locked else "unlocked"}

    def get_item(self, item_name: str, *, include_totp: bool = False) -> VaultItem:
        del include_totp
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
    ) -> None:
        self.decision_status = decision_status
        self.grant_minutes = grant_minutes
        self.raise_on_create = raise_on_create
        self.created: list[dict[str, Any]] = []
        self.notices: list[dict[str, Any]] = []

    def create_approval(self, **kwargs: Any) -> dict[str, Any]:
        if self.raise_on_create is not None:
            raise self.raise_on_create
        self.created.append(kwargs)
        return {"id": f"apr-{len(self.created)}", "status": "pending"}

    def wait_for_approval(self, approval_id: str, *, total_timeout_seconds: int = 120) -> dict[str, Any]:
        del total_timeout_seconds
        grant_exp = (
            (datetime.now(timezone.utc) + timedelta(minutes=self.grant_minutes)).isoformat()
            if self.decision_status == "approved_10m"
            else None
        )
        return {
            "id": approval_id,
            "status": self.decision_status,
            "approved": self.decision_status in ("approved_once", "approved_10m"),
            "grant_expires_at": grant_exp,
        }

    def send_notice(self, **kwargs: Any) -> dict[str, Any]:
        self.notices.append(kwargs)
        return {"id": f"notice-{len(self.notices)}", "status": "auto_notified"}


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

    # Exact (item, target) hit before expiry
    assert cache.has_valid_grant(item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=9)) is not None
    # Different target or different item is a miss
    assert cache.has_valid_grant(item_name="github-bot", target="other.com", now=t0 + timedelta(minutes=1)) is None
    assert cache.has_valid_grant(item_name="other-bot", target="github.com", now=t0 + timedelta(minutes=1)) is None
    # Expired after 10 minutes
    assert cache.has_valid_grant(item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=10, seconds=1)) is None

    # Loose permissions on cache file fail closed (treated as cache miss)
    os.chmod(cache_path, 0o644)
    assert cache.has_valid_grant(item_name="github-bot", target="github.com", now=t0 + timedelta(minutes=1)) is None


def test_scrub_secrets_redacts_plain_urlencoded_and_base64() -> None:
    secret = "P@ssw0rd!99/secret"
    encoded_url = urllib.parse.quote(secret, safe="")
    encoded_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    raw = f"plain={secret} url={encoded_url} b64={encoded_b64} ok=visible"
    cleaned = scrub_secrets(raw, [secret])
    assert secret not in cleaned
    assert encoded_url not in cleaned
    assert encoded_b64 not in cleaned
    assert "ok=visible" in cleaned
    assert cleaned.count("[REDACTED]") == 3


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

    # Second call within 10m uses cached approval without calling relay again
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


def test_exec_auto_policy_sends_post_use_notice(tmp_path: Path) -> None:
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
