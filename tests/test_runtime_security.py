"""기동 보안 검사(knowgate.security)와 배포 설정(KNOWGATE_DEPLOYMENT·KNOWGATE_MCP_ALLOWED_ORIGINS·KNOWGATE_DB_POOL_MAX) 검증.

DB 접속 없이 설정만 검사한다(원격 호스트는 연결하지 않는 예시 도메인).
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from knowgate.api.app import create_app
from knowgate.config import ENV_FILE_VAR, Settings
from knowgate.security import RuntimeSecurityError, collect_runtime_violations, validate_runtime_settings

_ENV_KEYS = (
    ENV_FILE_VAR,
    "KNOWGATE_DEPLOYMENT",
    "KNOWGATE_MCP_ALLOWED_ORIGINS",
    "KNOWGATE_DB_POOL_MAX",
    "KNOWGATE_AUTH_MODE",
    "KNOWGATE_API_TOKENS",
    "KNOWGATE_STORAGE_BACKEND",
    "KNOWGATE_DATABASE_URL",
    "KNOWGATE_DEFAULT_TENANT",
    "KNOWGATE_DEFAULT_WORKSPACE",
    "KNOWGATE_DEFAULT_USER",
    "KNOWGATE_DEFAULT_ROLES",
    "PGHOST",
    "PGHOSTADDR",
    "PGUSER",
    "PGPASSWORD",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSERVICE",
    "KNOWGATE_STDIO_TOKEN",
)

_STRONG_PW = "s3cret-Not-Default-7731"
_REMOTE_OK = f"postgresql://knowgate_app:{_STRONG_PW}@db.example.com:5432/knowgate?sslmode=verify-full"
# server 모드 토큰은 32자 이상(합성값)
_TOK_ALICE = "tok_alice_9f2c_synthetic_test_value_0001"
_TOK_X = "tok_x_synthetic_test_value_000000000002"
_TOKENS = json.dumps({_TOK_ALICE: {"user_id": "alice", "roles": ["dev_general"], "tenant_id": "acme"}})


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        # 외부 API 호출 차단(셸 환경변수에 키가 있어도 무시)
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


def _pg(url: str, **overrides: Any) -> Settings:
    return _settings(knowgate_storage_backend="postgres", knowgate_database_url=url, **overrides)


def _server(**overrides: Any) -> Settings:
    base: dict[str, Any] = {"knowgate_deployment": "server", "knowgate_auth_mode": "token", "knowgate_api_tokens": _TOKENS}
    base.update(overrides)
    return _settings(**base)


def _v(cfg: Settings, env: dict[str, str] | None = None) -> list[str]:
    return collect_runtime_violations(cfg, env={} if env is None else env)


def _has(violations: list[str], needle: str) -> bool:
    return any(needle in v for v in violations)


# ---------------------------------------------------------------------------
# 설정 필드
# ---------------------------------------------------------------------------


def test_deployment_settings_defaults() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.knowgate_deployment == "local"
    assert cfg.knowgate_mcp_allowed_origins == ""
    assert cfg.mcp_allowed_origins_list() == []
    assert cfg.knowgate_db_pool_max == 5


def test_deployment_settings_normalize_and_validate(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings(_env_file=None, knowgate_deployment=" SERVER ").knowgate_deployment == "server"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, knowgate_deployment="prod")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, knowgate_db_pool_max=0)

    monkeypatch.setenv("KNOWGATE_DEPLOYMENT", "server")
    monkeypatch.setenv("KNOWGATE_DB_POOL_MAX", "12")
    monkeypatch.setenv("KNOWGATE_MCP_ALLOWED_ORIGINS", " https://App.Example.com/ , ,http://localhost:6274")
    cfg = Settings(_env_file=None)
    assert cfg.knowgate_deployment == "server"
    assert cfg.knowgate_db_pool_max == 12
    assert cfg.mcp_allowed_origins_list() == ["https://app.example.com", "http://localhost:6274"]


# ---------------------------------------------------------------------------
# local 모드: 기존 개발 흐름은 그대로 통과
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cfg_kwargs",
    [
        {},  # 메모리 + token(토큰 없음) 기본값
        {"knowgate_auth_mode": "demo"},
        {"knowgate_auto_seed": True},
    ],
)
def test_local_memory_mode_passes(cfg_kwargs: dict[str, Any]) -> None:
    assert _v(_settings(**cfg_kwargs)) == []


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://knowgate_app:knowgate_app@localhost:5439/knowgate",  # 기본 개발 DB
        "postgresql://knowgate_app:knowgate_app@postgres:5432/knowgate",  # compose 서비스명
        "postgresql://knowgate_app:knowgate_app@127.0.0.1:5439/knowgate",
        "postgresql://knowgate_app:knowgate_app@[::1]:5439/knowgate",
        "postgresql://knowgate_app:knowgate_app@/knowgate?host=/var/run/postgresql",  # 유닉스 소켓
        "postgresql:///knowgate",  # 호스트 생략 = 기본 유닉스 소켓
        "postgresql://knowgate:knowgate@localhost:5439/knowgate",  # compose 부트스트랩 계정
        "postgresql://postgres:postgres@localhost:5432/postgres",
    ],
)
def test_local_mode_local_db_passes(url: str) -> None:
    assert _v(_pg(url)) == []
    assert _v(_pg(url, knowgate_auth_mode="demo")) == []


def test_default_settings_pass_and_create_app_works() -> None:
    assert _v(Settings(_env_file=None)) == []
    validate_runtime_settings(_settings(knowgate_auth_mode="demo"))  # 예외 없음
    assert create_app(_settings(knowgate_auth_mode="demo")) is not None


# ---------------------------------------------------------------------------
# server 모드 인증
# ---------------------------------------------------------------------------


def test_server_mode_rejects_demo_auth() -> None:
    violations = _v(_server(knowgate_auth_mode="demo"))
    assert _has(violations, "KNOWGATE_AUTH_MODE=token")


def test_server_mode_with_valid_tokens_passes() -> None:
    assert _v(_server()) == []
    assert create_app(_server()) is not None


@pytest.mark.parametrize(
    "tokens, needle",
    [
        ("{}", "비어 있지 않은 JSON 객체"),
        ("", "비어 있지 않은 JSON 객체"),
        ("   ", "비어 있지 않은 JSON 객체"),
        ("[]", "비어 있지 않은 JSON 객체"),
        ('["tok"]', "비어 있지 않은 JSON 객체"),
        ("not-json", "올바른 JSON이 아니다"),
        ('{"tok_x": {"roles": ["dev_general"]}}', "user_id가 없다"),
        ('{"tok_x": {"user_id": "   "}}', "user_id가 없다"),
        ('{"tok_x": "alice"}', "JSON 객체가 아니다"),
        ('{"  ": {"user_id": "alice"}}', "토큰 값이 비어 있다"),
        ('{"tok_x": {"user_id": "alice", "roles": "sec_admin"}}', "roles는 문자열 목록"),
        ('{"tok_x": {"user_id": "alice", "tenant_id": ""}}', "tenant_id는"),
    ],
)
def test_server_mode_rejects_invalid_tokens(tokens: str, needle: str) -> None:
    violations = _v(_server(knowgate_api_tokens=tokens))
    assert _has(violations, needle), violations


def test_server_token_entry_without_tenant_is_allowed() -> None:
    # tenant_id 생략은 인스턴스 기본 tenant로 대체되므로 허용
    assert _v(_server(knowgate_api_tokens=json.dumps({_TOK_X: {"user_id": "alice"}}))) == []


@pytest.mark.parametrize("token", ["q1", "tok_x", "x" * 31, " " + "y" * 30 + " "])
def test_server_mode_rejects_short_tokens(token: str) -> None:
    violations = _v(_server(knowgate_api_tokens=json.dumps({token: {"user_id": "alice"}})))
    assert _has(violations, "32자보다 짧다"), violations
    assert all(token.strip() not in v for v in violations)


def test_server_mode_accepts_32_char_token_and_local_mode_keeps_short_tokens() -> None:
    assert _v(_server(knowgate_api_tokens=json.dumps({"x" * 32: {"user_id": "alice"}}))) == []
    # local 모드는 기존 개발 흐름 유지(토큰 길이 검사 없음)
    assert _v(_settings(knowgate_api_tokens='{"tok_x": {"user_id": "alice"}}')) == []


def test_server_violation_messages_hide_token_values() -> None:
    secret_token = "tok_very_secret_value_123"
    violations = _v(_server(knowgate_api_tokens=json.dumps({secret_token: {"roles": []}})))
    assert violations
    assert all(secret_token not in v for v in violations)


def test_local_mode_does_not_require_tokens() -> None:
    # local 모드는 기존 동작 유지(토큰 없는 token 모드는 요청 단계에서 401)
    assert _v(_settings(knowgate_api_tokens="{}")) == []


# ---------------------------------------------------------------------------
# 원격 PostgreSQL
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sslmode", [None, "disable", "allow", "prefer", "require"])
def test_remote_db_requires_verified_tls(sslmode: str | None) -> None:
    url = f"postgresql://knowgate_app:{_STRONG_PW}@db.example.com:5432/knowgate"
    if sslmode:
        url += f"?sslmode={sslmode}"
    violations = _v(_pg(url))
    assert _has(violations, "sslmode=verify-full 또는 verify-ca"), violations
    assert _has(violations, "db.example.com")


@pytest.mark.parametrize("sslmode", ["verify-full", "verify-ca", "VERIFY-FULL"])
def test_remote_db_with_verified_tls_passes(sslmode: str) -> None:
    url = f"postgresql://knowgate_app:{_STRONG_PW}@db.example.com:5432/knowgate?sslmode={sslmode.lower()}"
    assert _v(_pg(url)) == []
    assert _v(_pg(url, **{"knowgate_deployment": "server", "knowgate_api_tokens": _TOKENS})) == []


@pytest.mark.parametrize(
    "user", ["postgres", "postgres.abcdefghijklmnop", "POSTGRES", "supabase_admin", "supabase_admin.abcdefghijklmnop"]
)
def test_remote_db_rejects_admin_users(user: str) -> None:
    url = f"postgresql://{user}:{_STRONG_PW}@aws-0-ap-northeast-2.pooler.supabase.com:6543/postgres?sslmode=verify-full"
    violations = _v(_pg(url))
    assert _has(violations, "관리자 계정"), violations


@pytest.mark.parametrize("password", ["knowgate_app", "knowgate", "postgres", "Knowgate_App", "POSTGRES"])
def test_remote_db_rejects_known_default_passwords(password: str) -> None:
    url = f"postgresql://knowgate_app:{password}@db.example.com:5432/knowgate?sslmode=verify-full"
    violations = _v(_pg(url))
    assert _has(violations, "기본 비밀번호"), violations


def test_remote_db_collects_all_violations_and_hides_password() -> None:
    url = "postgresql://postgres.ref123:knowgate@db.example.com:5432/postgres?sslmode=require"
    with pytest.raises(RuntimeSecurityError) as excinfo:
        validate_runtime_settings(_pg(url), env={})
    err = excinfo.value
    assert isinstance(err, RuntimeError)
    assert len(err.violations) == 3
    assert "3건" in str(err)
    assert "ref123:knowgate" not in str(err)

    strong = f"postgresql://postgres:{_STRONG_PW}@db.example.com/postgres"
    assert all(_STRONG_PW not in v for v in _v(_pg(strong)))


def test_remote_detection_covers_multi_host_and_hostaddr() -> None:
    multi = f"postgresql://knowgate_app:{_STRONG_PW}@localhost:5432,db.example.com:5432/knowgate"
    assert _has(_v(_pg(multi)), "sslmode=verify-full")
    # host가 localhost여도 hostaddr가 원격이면 실제 접속 대상은 원격
    hostaddr = f"postgresql://knowgate_app:{_STRONG_PW}@localhost/knowgate?hostaddr=10.20.30.40"
    assert _has(_v(_pg(hostaddr)), "10.20.30.40")
    keyword_dsn = f"host=db.example.com user=knowgate_app password={_STRONG_PW} dbname=knowgate sslmode=verify-full"
    assert _v(_pg(keyword_dsn)) == []


def test_remote_detection_uses_libpq_env_fallback() -> None:
    url = "postgresql:///knowgate"
    assert _has(_v(_pg(url), env={"PGHOST": "db.example.com"}), "sslmode=verify-full")
    ok_env = {"PGHOST": "db.example.com", "PGSSLMODE": "verify-full", "PGUSER": "knowgate_app", "PGPASSWORD": _STRONG_PW}
    assert _v(_pg(url), env=ok_env) == []
    assert _has(_v(_pg(url), env={**ok_env, "PGPASSWORD": "knowgate_app"}), "기본 비밀번호")
    assert _has(_v(_pg(url), env={**ok_env, "PGUSER": "postgres"}), "관리자 계정")


def test_app_role_names_are_not_treated_as_admin() -> None:
    for user in ("knowgate_app", "postgresql_user", "app.supabase_admin"):
        url = f"postgresql://{user}:{_STRONG_PW}@db.example.com:5432/knowgate?sslmode=verify-full"
        assert _v(_pg(url)) == [], user


def test_sslrootcert_system_implies_verify_full_on_libpq16() -> None:
    from psycopg import pq

    url = f"postgresql://knowgate_app:{_STRONG_PW}@db.example.com:5432/knowgate?sslrootcert=system"
    env_url = f"postgresql://knowgate_app:{_STRONG_PW}@db.example.com:5432/knowgate"
    if pq.version() >= 160000:
        # libpq 16+: sslrootcert=system이고 sslmode가 없으면 verify-full이 기본값
        assert _v(_pg(url)) == []
        assert _v(_pg(env_url), env={"PGSSLROOTCERT": "system"}) == []
    else:
        assert _has(_v(_pg(url)), "sslmode=verify-full")
    # sslmode를 명시하면 그 값을 따른다
    assert _has(_v(_pg(url + "&sslmode=require")), "현재 require")
    # sslrootcert가 파일 경로면 기본값은 prefer
    assert _has(_v(_pg(env_url + "?sslrootcert=/etc/ssl/ca.pem")), "현재 prefer")


def test_server_mode_rejects_pg_service() -> None:
    url = "postgresql:///knowgate?service=prod"
    assert _has(_v(_pg(url, knowgate_deployment="server", knowgate_api_tokens=_TOKENS)), "pg_service.conf")
    plain = f"postgresql://knowgate_app:{_STRONG_PW}@localhost/knowgate"
    violations = _v(_pg(plain, knowgate_deployment="server", knowgate_api_tokens=_TOKENS), env={"PGSERVICE": "prod"})
    assert _has(violations, "pg_service.conf")
    # local 모드는 기존 동작 유지
    assert _v(_pg(url)) == []


def test_unparsable_database_url_is_rejected_without_leaking() -> None:
    violations = _v(_pg("postgresql://u:%zzsecretpw@db.example.com/knowgate"))
    assert _has(violations, "해석할 수 없다")
    assert all("secretpw" not in v for v in violations)


def test_memory_backend_ignores_database_url() -> None:
    # 메모리 모드는 DB를 쓰지 않으므로 DB 규칙을 적용하지 않는다
    assert _v(_settings(knowgate_database_url="postgresql://postgres:postgres@db.example.com/x")) == []


# ---------------------------------------------------------------------------
# server 모드 + 로컬 DB
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("password", ["knowgate_app", "knowgate", "postgres"])
def test_server_mode_rejects_default_password_on_local_db(password: str) -> None:
    url = f"postgresql://knowgate_app:{password}@postgres:5432/knowgate"
    violations = _v(_pg(url, knowgate_deployment="server", knowgate_api_tokens=_TOKENS))
    assert _has(violations, "기본 비밀번호"), violations
    assert not _has(violations, "sslmode")  # 로컬 DB는 TLS를 요구하지 않는다


def test_server_mode_rejects_admin_user_on_local_db() -> None:
    url = f"postgresql://postgres:{_STRONG_PW}@localhost:5432/knowgate"
    violations = _v(_pg(url, knowgate_deployment="server", knowgate_api_tokens=_TOKENS))
    assert _has(violations, "관리자 계정")


def test_server_mode_local_db_with_app_role_passes() -> None:
    url = f"postgresql://knowgate_app:{_STRONG_PW}@postgres:5432/knowgate"
    assert _v(_pg(url, knowgate_deployment="server", knowgate_api_tokens=_TOKENS)) == []


# ---------------------------------------------------------------------------
# 기동 경로: create_app·stdio가 위반 시 거부
# ---------------------------------------------------------------------------


def test_create_app_refuses_server_demo() -> None:
    with pytest.raises(RuntimeError) as excinfo:
        create_app(_server(knowgate_auth_mode="demo"))
    assert isinstance(excinfo.value, RuntimeSecurityError)
    assert _has(excinfo.value.violations, "KNOWGATE_AUTH_MODE=token")


def test_create_app_refuses_insecure_remote_db_before_connecting() -> None:
    cfg = _pg("postgresql://knowgate_app:knowgate_app@db.example.invalid:5432/knowgate")
    with pytest.raises(RuntimeSecurityError) as excinfo:
        create_app(cfg)
    assert len(excinfo.value.violations) == 2  # sslmode + 기본 비밀번호


class _StartupRepo:
    """기동 검사 확인용 저장소 대역: open()만 기록하고 지정한 예외를 낸다."""

    def __init__(self, error: BaseException | None = None) -> None:
        self.error = error
        self.open_calls = 0

    def open(self) -> None:
        self.open_calls += 1
        if self.error is not None:
            raise self.error


def _server_pg() -> Settings:
    return _pg(
        f"postgresql://knowgate_app:{_STRONG_PW}@postgres:5432/knowgate",
        knowgate_deployment="server",
        knowgate_api_tokens=_TOKENS,
    )


def test_server_startup_refuses_privileged_db_role() -> None:
    from fastapi.testclient import TestClient

    from knowgate.adapters.storage.postgres_repo import PrivilegedDatabaseRoleError

    stub = _StartupRepo(PrivilegedDatabaseRoleError("접속 롤 x(BYPASSRLS)"))
    with patch("knowgate.api.app._build_postgres_repo", return_value=stub):
        app = create_app(_server_pg())
    with pytest.raises(PrivilegedDatabaseRoleError, match="BYPASSRLS"):
        with TestClient(app):
            pass
    assert stub.open_calls == 1


def test_server_startup_continues_when_db_unreachable(caplog: pytest.LogCaptureFixture) -> None:
    from fastapi.testclient import TestClient

    stub = _StartupRepo(RuntimeError("PostgreSQL에 접속하지 못했습니다"))
    with patch("knowgate.api.app._build_postgres_repo", return_value=stub):
        app = create_app(_server_pg())
    with caplog.at_level("WARNING", logger="knowgate.api.app"):
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
    assert stub.open_calls == 1
    assert "기동 시 DB 확인 실패" in caplog.text


@pytest.mark.parametrize("deployment", ["local", "server"])
def test_startup_db_check_runs_only_for_server_http(deployment: str) -> None:
    from fastapi.testclient import TestClient

    stub = _StartupRepo()
    cfg = _server_pg() if deployment == "server" else _pg(f"postgresql://knowgate_app:{_STRONG_PW}@postgres:5432/knowgate")
    with patch("knowgate.api.app._build_postgres_repo", return_value=stub):
        app = create_app(cfg)
        stdio_app = create_app(cfg, serve_http=False)
    with TestClient(app):
        pass
    with TestClient(stdio_app):
        pass
    assert stub.open_calls == (1 if deployment == "server" else 0)


def test_server_stdio_refuses_privileged_db_role(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.adapters.storage.postgres_repo import PrivilegedDatabaseRoleError
    from knowgate.mcp.server import run_stdio

    stub = _StartupRepo(PrivilegedDatabaseRoleError("접속 롤 x(SUPERUSER)"))
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", _TOK_ALICE)
    out = io.StringIO()
    with patch("knowgate.config.get_settings", return_value=_server_pg()), patch(
        "knowgate.api.app._build_postgres_repo", return_value=stub
    ), patch("sys.stdin", io.StringIO('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')), patch("sys.stdout", out):
        with pytest.raises(PrivilegedDatabaseRoleError):
            run_stdio()
    assert stub.open_calls == 1 and out.getvalue() == ""


@pytest.mark.parametrize("deployment", ["local", "server"])
def test_api_docs_are_disabled_in_server_mode(deployment: str) -> None:
    from fastapi.testclient import TestClient

    cfg = _server_pg() if deployment == "server" else _pg(f"postgresql://knowgate_app:{_STRONG_PW}@postgres:5432/knowgate")
    with patch("knowgate.api.app._build_postgres_repo", return_value=_StartupRepo()):
        app = create_app(cfg)
    client = TestClient(app)  # 기동 훅 없이 경로만 확인
    expected = 404 if deployment == "server" else 200
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == expected, path
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize("deployment", ["local", "server"])
def test_health_hides_configuration_in_server_mode(deployment: str) -> None:
    from fastapi.testclient import TestClient

    cfg = _server_pg() if deployment == "server" else _pg(f"postgresql://knowgate_app:{_STRONG_PW}@postgres:5432/knowgate")
    with patch("knowgate.api.app._build_postgres_repo", return_value=_StartupRepo()):
        app = create_app(cfg)
    resp = TestClient(app).get("/health")
    assert resp.status_code == 200
    if deployment == "server":
        assert resp.json() == {"status": "ok"}
    else:
        assert {"status", "storage", "embed_model", "chat_provider", "chat_model"} <= set(resp.json())


def _server_client():  # type: ignore[no-untyped-def]
    from fastapi.testclient import TestClient

    with patch("knowgate.api.app._build_postgres_repo", return_value=_StartupRepo()):
        app = create_app(_server_pg())
    return TestClient(app)  # 기동 훅 없이 경로만 확인


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/mcp", "[]"),
        ("post", "/mcp", "{not json"),
        ("post", "/api/v1/ask", "{}"),
        ("post", "/api/v1/ask", '{"query": 1, "context": "x"}'),
        ("post", "/api/v1/documents", "{}"),
        ("post", "/api/v1/classify/document-recommendation", "{}"),
        ("patch", "/api/v1/documents/not-a-uuid", "{}"),
        ("post", "/api/v1/traces/not-a-uuid/feedback", "[]"),
    ],
)
@pytest.mark.parametrize("token", [None, _TOK_X])
def test_unauthenticated_invalid_request_gets_401_not_schema(
    method: str, path: str, body: str, token: str | None
) -> None:
    client = _server_client()
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    resp = client.request(method.upper(), path, content=body, headers=headers)
    assert resp.status_code == 401, (path, resp.status_code)
    www = resp.headers.get("www-authenticate", "")
    assert www.startswith("Bearer ")
    assert ('error="invalid_token"' in www) is (token is not None)
    # 검증 오류 상세(필드 위치·허용 값)가 응답에 없어야 한다
    text = resp.text
    assert '"loc"' not in text and "query" not in text and "Field required" not in text


def test_authenticated_invalid_request_keeps_validation_detail() -> None:
    client = _server_client()
    resp = client.post(
        "/api/v1/ask",
        content="{}",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {_TOK_ALICE}"},
    )
    assert resp.status_code == 422
    assert any(err.get("loc") == ["body", "query"] for err in resp.json()["detail"])


def test_unauthenticated_401_has_www_authenticate() -> None:
    client = _server_client()
    missing = client.get("/api/v1/documents")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == 'Bearer realm="knowgate"'
    wrong = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Authorization": f"Bearer {_TOK_X}"})
    assert wrong.status_code == 401
    assert wrong.headers["www-authenticate"] == 'Bearer realm="knowgate", error="invalid_token"'


def test_demo_mode_validation_errors_are_unchanged() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app(_settings(knowgate_auth_mode="demo")))
    resp = client.post("/api/v1/ask", content="{}", headers={"Content-Type": "application/json"})
    assert resp.status_code == 422


def test_storage_backend_is_normalized_and_validated() -> None:
    assert Settings(_env_file=None, knowgate_storage_backend=" Postgres ").knowgate_storage_backend == "postgres"
    assert Settings(_env_file=None, knowgate_storage_backend="MEMORY").knowgate_storage_backend == "memory"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, knowgate_storage_backend="postgress")


def test_run_stdio_refuses_server_demo_without_output() -> None:
    from knowgate.mcp.server import run_stdio

    out = io.StringIO()
    stdin = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
    with patch("knowgate.config.get_settings", return_value=_server(knowgate_auth_mode="demo")), patch(
        "sys.stdin", io.StringIO(stdin)
    ), patch("sys.stdout", out):
        with pytest.raises(RuntimeSecurityError):
            run_stdio()
    assert out.getvalue() == ""


def test_stdio_process_refuses_server_demo(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KNOWGATE_", "GEMINI_", "JEV_", "TYPESAFE_", "PG"))}
    env.update(
        {
            "GEMINI_API_KEY": "",
            "JEV_API_KEY": "",
            "TYPESAFE_API_KEY": "",
            "KNOWGATE_DEPLOYMENT": "server",
            "KNOWGATE_AUTH_MODE": "demo",
            "KNOWGATE_STORAGE_BACKEND": "memory",
            "KNOWGATE_EMBED_PROVIDER": "deterministic",
            "KNOWGATE_CHAT_PROVIDER": "deterministic",
            "KNOWGATE_AUTO_SEED": "false",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-m", "knowgate.mcp.server"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n",
        text=True,
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert proc.returncode != 0
    assert proc.stdout.strip() == ""
    assert "KNOWGATE_AUTH_MODE=token" in proc.stderr
