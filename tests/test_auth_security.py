"""이메일 인증 설정과 서버 모드 기동 검사(knowgate.security) 규칙 검증. DB·SMTP 접속 없음."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
from auth_helpers import PEPPER, SMTP_PASSWORD
from pydantic import ValidationError

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.security import RuntimeSecurityError, collect_runtime_violations, validate_runtime_settings

_STATIC = json.dumps({"static-token-synthetic-value-0000000001": {"user_id": "ops", "roles": ["sec_admin"]}})
# server 모드 HTTP 서버가 믿을 리버스 프록시 주소(문서용 예시 대역)
_PROXY_ENV = {"FORWARDED_ALLOW_IPS": "192.0.2.0/24"}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith(("KNOWGATE_", "PG")) or key == "FORWARDED_ALLOW_IPS":
            monkeypatch.delenv(key, raising=False)


@pytest.fixture()
def proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in _PROXY_ENV.items():
        monkeypatch.setenv(key, value)


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


_EMAIL_OK: dict[str, Any] = {
    "knowgate_auth_email_enabled": True,
    "knowgate_auth_email_domains": "example.com",
    "knowgate_auth_pepper": PEPPER,
    "knowgate_public_base_url": "https://knowgate.example.com",
    "knowgate_smtp_host": "smtp.example.com",
    "knowgate_smtp_username": "mailer@example.com",
    "knowgate_smtp_password": SMTP_PASSWORD,
    "knowgate_smtp_from": "no-reply@example.com",
}


def _server_email(**overrides: Any) -> Settings:
    base: dict[str, Any] = {"knowgate_deployment": "server", "knowgate_auth_mode": "token", "knowgate_api_tokens": "{}"}
    base.update(_EMAIL_OK)
    base.update(overrides)
    return _settings(**base)


def _v(cfg: Settings, *, http: bool = True) -> list[str]:
    return collect_runtime_violations(cfg, env=dict(_PROXY_ENV), http=http)


def _has(violations: list[str], needle: str) -> bool:
    return any(needle in v for v in violations)


# ---------------------------------------------------------------------------
# 설정 필드
# ---------------------------------------------------------------------------


def test_email_auth_settings_defaults_keep_existing_behavior() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.knowgate_auth_email_enabled is False
    assert cfg.knowgate_auth_email_domains == ""
    assert cfg.knowgate_auth_token_ttl_days == 90
    assert cfg.knowgate_auth_code_ttl_minutes == 10
    assert cfg.knowgate_auth_code_max_attempts == 5
    assert cfg.knowgate_auth_rate_per_email_hour == 5
    assert cfg.knowgate_auth_rate_per_ip_hour == 20
    assert cfg.knowgate_auth_verify_failures_per_ip_hour == 20
    assert cfg.knowgate_auth_global_verify_failures_per_hour == 50
    assert cfg.knowgate_auth_global_codes_per_hour == 100
    assert cfg.knowgate_smtp_port == 587
    assert cfg.knowgate_smtp_security == "starttls"
    assert cfg.knowgate_smtp_from_name == "KnowGate"
    assert cfg.knowgate_smtp_timeout == 20
    assert cfg.knowgate_auth_pepper.get_secret_value() == ""
    # 기본 설정은 로그인 경로를 만들지 않는다
    assert create_app(_settings(knowgate_auth_mode="demo")).state.auth_service is None


def test_email_auth_settings_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KNOWGATE_AUTH_EMAIL_ENABLED", "true")
    monkeypatch.setenv("KNOWGATE_AUTH_EMAIL_DOMAINS", "Example.com, team.example.com")
    monkeypatch.setenv("KNOWGATE_AUTH_TOKEN_TTL_DAYS", "30")
    monkeypatch.setenv("KNOWGATE_AUTH_TOKEN_ROLES", " dev_general , , sec_admin ")
    monkeypatch.setenv("KNOWGATE_SMTP_SECURITY", " SSL ")
    monkeypatch.setenv("KNOWGATE_SMTP_PORT", "465")
    monkeypatch.setenv("KNOWGATE_AUTH_PEPPER", PEPPER)
    cfg = Settings(_env_file=None)
    assert cfg.knowgate_auth_email_enabled is True
    assert cfg.knowgate_auth_token_ttl_days == 30
    assert cfg.auth_token_roles_list() == ["dev_general", "sec_admin"]
    assert cfg.knowgate_smtp_security == "ssl" and cfg.knowgate_smtp_port == 465
    assert PEPPER not in repr(cfg)


@pytest.mark.parametrize(
    "field, value",
    [
        ("knowgate_auth_token_ttl_days", 0),
        ("knowgate_auth_token_ttl_days", 366),
        ("knowgate_auth_code_ttl_minutes", 0),
        ("knowgate_auth_code_max_attempts", 0),
        ("knowgate_auth_rate_per_email_hour", 0),
        ("knowgate_auth_rate_per_ip_hour", 0),
        ("knowgate_auth_verify_failures_per_ip_hour", 0),
        ("knowgate_auth_global_verify_failures_per_hour", 0),
        ("knowgate_auth_global_codes_per_hour", 0),
        ("knowgate_smtp_security", "plain"),
        ("knowgate_smtp_port", 0),
        ("knowgate_smtp_timeout", 0),
    ],
)
def test_email_auth_settings_reject_out_of_range(field: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})


def test_token_roles_fall_back_to_default_roles() -> None:
    assert Settings(_env_file=None, knowgate_default_roles="a,b").auth_token_roles_list() == ["a", "b"]
    assert Settings(_env_file=None, knowgate_auth_token_roles="c").auth_token_roles_list() == ["c"]


# ---------------------------------------------------------------------------
# server 모드: 정적 토큰 또는 이메일 인증
# ---------------------------------------------------------------------------


def test_server_mode_passes_with_email_auth_only(proxy_env: None) -> None:
    assert _v(_server_email()) == []
    app = create_app(_server_email())  # SMTP 발송기는 만들기만 하고 접속하지 않는다
    assert app.state.auth_service is not None


@pytest.mark.parametrize("tokens", ["", "   ", "{ }"])
def test_server_mode_email_only_starts_with_blank_static_tokens(tokens: str, proxy_env: None) -> None:
    cfg = _server_email(knowgate_api_tokens=tokens)
    assert _v(cfg) == []
    assert create_app(cfg).state.auth_service is not None


def test_server_mode_passes_with_static_tokens_only() -> None:
    cfg = _settings(knowgate_deployment="server", knowgate_auth_mode="token", knowgate_api_tokens=_STATIC)
    assert _v(cfg) == []


def test_server_mode_passes_with_both_methods() -> None:
    assert _v(_server_email(knowgate_api_tokens=_STATIC)) == []


@pytest.mark.parametrize("tokens", ["{}", "", "  ", "{ }"])
def test_server_mode_requires_some_token_method(tokens: str) -> None:
    violations = _v(_settings(knowgate_deployment="server", knowgate_auth_mode="token", knowgate_api_tokens=tokens))
    assert len(violations) == 1
    assert _has(violations, "token 인증 수단") and _has(violations, "KNOWGATE_AUTH_EMAIL_ENABLED")


def test_configured_static_tokens_are_still_checked_with_email_auth() -> None:
    short = json.dumps({"tok_short": {"user_id": "ops"}})
    assert _has(_v(_server_email(knowgate_api_tokens=short)), "32자보다 짧다")
    assert _has(_v(_server_email(knowgate_api_tokens="not-json")), "올바른 JSON이 아니다")
    assert _has(_v(_server_email(knowgate_api_tokens="[]")), "비어 있지 않은 JSON 객체")


@pytest.mark.parametrize(
    "overrides, needle",
    [
        ({"knowgate_auth_email_domains": ""}, "KNOWGATE_AUTH_EMAIL_DOMAINS"),
        ({"knowgate_auth_email_domains": "example.com, not a domain"}, "도메인 형식"),
        ({"knowgate_auth_pepper": ""}, "KNOWGATE_AUTH_PEPPER"),
        ({"knowgate_auth_pepper": "x" * 31}, "32자보다 짧다"),
        ({"knowgate_smtp_host": ""}, "KNOWGATE_SMTP_HOST"),
        ({"knowgate_smtp_from": ""}, "KNOWGATE_SMTP_FROM"),
        ({"knowgate_smtp_from": "KnowGate"}, "KNOWGATE_SMTP_FROM이 이메일"),
        ({"knowgate_smtp_username": ""}, "KNOWGATE_SMTP_USERNAME"),
        ({"knowgate_smtp_password": ""}, "KNOWGATE_SMTP_PASSWORD"),
        ({"knowgate_public_base_url": ""}, "KNOWGATE_PUBLIC_BASE_URL"),
        ({"knowgate_public_base_url": "http://knowgate.example.com"}, "https"),
        ({"knowgate_public_base_url": "https://user:pw@knowgate.example.com"}, "KNOWGATE_PUBLIC_BASE_URL"),
        ({"knowgate_public_base_url": "knowgate.example.com"}, "KNOWGATE_PUBLIC_BASE_URL"),
    ],
)
def test_server_mode_rejects_incomplete_email_auth(overrides: dict[str, Any], needle: str, proxy_env: None) -> None:
    violations = _v(_server_email(**overrides))
    assert _has(violations, needle), violations
    with pytest.raises(RuntimeSecurityError):
        create_app(_server_email(**overrides))


def test_server_mode_email_auth_with_demo_mode_is_rejected_once() -> None:
    violations = _v(_server_email(knowgate_auth_mode="demo"))
    assert sum("KNOWGATE_AUTH_MODE" in v for v in violations) == 1


def test_server_mode_email_auth_requires_forwarded_allow_ips() -> None:
    cfg = _server_email()
    violations = collect_runtime_violations(cfg, env={})
    assert len(violations) == 1 and _has(violations, "FORWARDED_ALLOW_IPS"), violations
    assert collect_runtime_violations(cfg, env={"FORWARDED_ALLOW_IPS": "  "}) == violations
    assert collect_runtime_violations(cfg, env={"FORWARDED_ALLOW_IPS": "*"}) == []
    # HTTP를 받지 않는 stdio와 정적 토큰만 쓰는 서버에는 요구하지 않는다
    assert collect_runtime_violations(cfg, env={}, http=False) == []
    static_only = _settings(knowgate_deployment="server", knowgate_auth_mode="token", knowgate_api_tokens=_STATIC)
    assert collect_runtime_violations(static_only, env={}) == []
    with pytest.raises(RuntimeSecurityError) as excinfo:
        create_app(cfg)  # os.environ에 FORWARDED_ALLOW_IPS 없음
    assert _has(excinfo.value.violations, "FORWARDED_ALLOW_IPS")


@pytest.mark.parametrize(
    "overrides, source",
    [
        ({"knowgate_auth_token_roles": "dev_general, sec_admin"}, "KNOWGATE_AUTH_TOKEN_ROLES"),
        ({"knowgate_auth_token_roles": "", "knowgate_default_roles": "sec_admin"}, "KNOWGATE_DEFAULT_ROLES"),
    ],
)
def test_server_mode_rejects_admin_role_for_email_tokens(overrides: dict[str, Any], source: str) -> None:
    violations = _v(_server_email(**overrides))
    assert len(violations) == 1 and _has(violations, "sec_admin") and _has(violations, source), violations
    # 정적 토큰의 관리자 역할은 그대로 허용하고, local 모드도 발급 토큰의 관리자 역할은 거부한다
    assert _v(_server_email(knowgate_api_tokens=_STATIC)) == []
    local = _v(_local_email(**overrides))
    assert len(local) == 1 and _has(local, "sec_admin") and _has(local, source), local


def test_violation_messages_hide_secrets() -> None:
    violations = _v(
        _server_email(
            knowgate_auth_pepper="short-secret-pepper",
            knowgate_public_base_url="http://knowgate.example.com",
            knowgate_smtp_username="",
        )
    )
    assert violations
    text = "\n".join(violations)
    assert "short-secret-pepper" not in text and SMTP_PASSWORD not in text


# ---------------------------------------------------------------------------
# local 모드
# ---------------------------------------------------------------------------


def _local_email(**overrides: Any) -> Settings:
    base = dict(_EMAIL_OK)
    base.update({"knowgate_auth_mode": "token"})
    base.update(overrides)
    return _settings(**base)


def test_local_mode_email_auth_minimum_requirements() -> None:
    # local 모드는 SMTP 계정·https·긴 pepper를 강제하지 않는다
    relaxed = _local_email(
        knowgate_smtp_username="",
        knowgate_smtp_password="",
        knowgate_public_base_url="http://localhost:8000",
        knowgate_auth_pepper="dev-pepper",
    )
    assert _v(relaxed) == []
    assert _v(_local_email(knowgate_public_base_url="")) == []  # 화면은 현재 주소로 대체


@pytest.mark.parametrize(
    "overrides, needle",
    [
        ({"knowgate_auth_mode": "demo"}, "KNOWGATE_AUTH_MODE=token"),
        ({"knowgate_auth_pepper": ""}, "KNOWGATE_AUTH_PEPPER"),
        ({"knowgate_auth_email_domains": " , "}, "KNOWGATE_AUTH_EMAIL_DOMAINS"),
        ({"knowgate_smtp_host": ""}, "KNOWGATE_SMTP_HOST"),
        ({"knowgate_smtp_from": ""}, "KNOWGATE_SMTP_FROM"),
        ({"knowgate_public_base_url": "ftp://knowgate.example.com"}, "KNOWGATE_PUBLIC_BASE_URL"),
    ],
)
def test_local_mode_email_auth_rejects_missing_essentials(overrides: dict[str, Any], needle: str) -> None:
    with pytest.raises(RuntimeSecurityError) as excinfo:
        validate_runtime_settings(_local_email(**overrides), env={})
    assert _has(excinfo.value.violations, needle), excinfo.value.violations


def test_local_mode_stdio_does_not_need_smtp() -> None:
    no_smtp = _local_email(knowgate_smtp_host="", knowgate_smtp_from="")
    assert _v(no_smtp, http=False) == []
    http_violations = _v(no_smtp)
    assert _has(http_violations, "KNOWGATE_SMTP_HOST") and _has(http_violations, "KNOWGATE_SMTP_FROM")
    # 형식이 틀린 보내는 주소는 stdio에서도 알린다
    assert _has(_v(_local_email(knowgate_smtp_from="KnowGate"), http=False), "KNOWGATE_SMTP_FROM이 이메일")


def test_local_mode_without_email_auth_is_unchanged() -> None:
    # 이메일 인증 설정값이 비어 있어도 꺼져 있으면 기존과 같이 통과
    assert _v(_settings()) == []
    assert _v(_settings(knowgate_auth_mode="demo", knowgate_auth_email_domains="")) == []
