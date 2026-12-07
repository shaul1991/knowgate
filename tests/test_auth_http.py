"""이메일 인증 로그인 HTTP·stdio·관리자 CLI 검증(memory 백엔드, 메모리 발송기, 외부 접속 없음).

- /login 화면·스크립트의 CSP와 보안 헤더, request 202·429, verify 200·400·429
- 잘못된 본문도 202/400(422 없음)과 보안 헤더, 다른 사이트 요청(Content-Type·Sec-Fetch-Site·Origin) 거부
- 발급 토큰으로 /mcp·/api/v1/documents 접근, 회수·만료 토큰 401, 정적 토큰 공존
- stdio KNOWGATE_STDIO_TOKEN의 발급 토큰 확인
- knowgate tokens list / revoke / issue
"""

from __future__ import annotations

import io
import json
import os
import re
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from auth_helpers import PEPPER, SMTP_PASSWORD, FakeClock, last_code
from fastapi import FastAPI
from fastapi.testclient import TestClient

import knowgate.api.app as app_mod
from knowgate.api.app import create_app
from knowgate.auth.factory import build_email_auth_service
from knowgate.auth.mailer import MemoryEmailSender
from knowgate.auth.service import EmailAuthService, utc_now
from knowgate.auth.store import InMemoryAuthStore
from knowgate.cli import main as cli_main
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier

BASE_URL = "https://knowgate.example.com"
STATIC_TOKEN = "static-token-synthetic-value-0000000001"
_DOC = "팀 배포 절차"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith(("KNOWGATE_", "PG")):
            monkeypatch.delenv(key, raising=False)


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        "knowgate_auth_mode": "token",
        "knowgate_api_tokens": json.dumps({STATIC_TOKEN: {"user_id": "ops", "roles": ["sec_admin"]}}),
        "knowgate_default_tenant": "acme",
        "knowgate_default_workspace": "main",
        "knowgate_default_user": "alice",
        "knowgate_default_roles": "dev_general",
        "knowgate_auth_email_enabled": True,
        "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER,
        "knowgate_public_base_url": BASE_URL,
        "knowgate_smtp_host": "smtp.example.com",
        "knowgate_smtp_username": "mailer@example.com",
        "knowgate_smtp_password": SMTP_PASSWORD,
        "knowgate_smtp_from": "no-reply@example.com",
        # 외부 API 호출 차단(셸 환경변수에 키가 있어도 무시)
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


class _Env:
    def __init__(self, **overrides: Any) -> None:
        self.cfg = _settings(**overrides)
        self.clock = FakeClock()
        self.sender = MemoryEmailSender()
        self.store = InMemoryAuthStore()
        self.service: EmailAuthService = build_email_auth_service(
            self.cfg, store=self.store, sender=self.sender, clock=self.clock
        )
        self.app: FastAPI = create_app(self.cfg, email_auth=self.service)
        self.client = TestClient(self.app)
        self.app.state.knowledge_service.ingest_document(
            DocumentCreateRequest(
                title=_DOC,
                content="# 배포\n배포 전에 체크리스트를 확인합니다.",
                tier=KnowledgeTier.COMPANY,
                tenant_id="acme",
                workspace_id="main",
                source_filename="deploy.md",
            )
        )

    def login(self, email: str = "alice@example.com") -> dict[str, Any]:
        assert self.client.post("/auth/login/request", json={"email": email}).status_code == 202
        resp = self.client.post("/auth/login/verify", json={"email": email, "code": last_code(self.sender)})
        assert resp.status_code == 200, resp.text
        return resp.json()


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _list_docs_rpc() -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}}


# ---------------------------------------------------------------------------
# 등록 조건
# ---------------------------------------------------------------------------


def test_login_routes_are_absent_when_email_auth_disabled() -> None:
    client = TestClient(create_app(_settings(knowgate_auth_email_enabled=False)))
    assert client.get("/login").status_code == 404
    assert client.get("/login.js").status_code == 404
    assert client.post("/auth/login/request", json={"email": "alice@example.com"}).status_code == 404
    assert client.post("/auth/login/verify", json={"email": "a@example.com", "code": "123456"}).status_code == 404
    assert client.app.state.auth_service is None  # type: ignore[attr-defined]


def test_issued_tokens_are_ignored_when_email_auth_disabled() -> None:
    env = _Env()
    token = env.login()["token"]
    # 같은 저장소의 토큰이라도 이메일 인증을 끈 앱은 확인하지 않는다(기존 정적 토큰 동작 그대로)
    disabled = TestClient(create_app(_settings(knowgate_auth_email_enabled=False), email_auth=env.service))
    assert disabled.get("/api/v1/documents", headers=_bearer(token)).status_code == 401
    assert disabled.get("/api/v1/documents", headers=_bearer(STATIC_TOKEN)).status_code == 200


# ---------------------------------------------------------------------------
# 로그인 화면
# ---------------------------------------------------------------------------


def _assert_security_headers(resp: Any) -> None:
    csp = resp.headers["content-security-policy"]
    for directive in ("default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"):
        assert directive in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert resp.headers["cache-control"] == "no-store"


def test_login_page_is_self_contained_with_csp() -> None:
    env = _Env()
    resp = env.client.get("/login")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    _assert_security_headers(resp)
    page = resp.text
    assert '<html lang="ko">' in page and "이메일" in page and "인증 코드" in page
    # 인라인 스크립트·스타일·외부 리소스 없음(스크립트·스타일은 같은 출처의 별도 경로)
    assert re.findall(r"<script[^>]*>", page) == ['<script src="login.js" defer>']
    assert "<style" not in page and "style=" not in page and " on" + "click=" not in page
    assert re.findall(r"(?:src|href)=\"([^\"]+)\"", page) == ["login.css", "login.js"]
    assert f'data-base-url="{BASE_URL}"' in page
    assert 'data-mcp-name="knowgate"' in page
    assert "평문" in page  # 토큰이 설정 파일에 평문 저장될 수 있다는 주의

    js = env.client.get("/login.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    _assert_security_headers(js)
    for needle in (
        "claude mcp add --transport http",
        "codex mcp add",
        "--bearer-token-env-var",
        "agy mcp add --type http --header",
        "Authorization: Bearer ",
        "/mcp",
        "auth/login/request",
        "auth/login/verify",
    ):
        assert needle in js.text
    assert "innerHTML" not in js.text  # 토큰·주소는 textContent로만 넣는다
    css = env.client.get("/login.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")


def test_login_page_uses_mcp_server_name_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KNOWGATE_MCP_SERVER_NAME", "knowgate-company")
    page = _Env().client.get("/login").text
    assert 'data-mcp-name="knowgate-company"' in page
    assert 'data-codex-env="KNOWGATE_TOKEN"' in page


def test_login_page_escapes_public_base_url() -> None:
    env = _Env(knowgate_public_base_url='https://knowgate.example.com/x"><script>alert(1)</script>')
    page = env.client.get("/login").text
    assert "<script>alert(1)</script>" not in page
    assert "&quot;&gt;&lt;script&gt;" in page


# ---------------------------------------------------------------------------
# 코드 요청·검증
# ---------------------------------------------------------------------------


def test_request_always_returns_same_202() -> None:
    env = _Env()
    responses = [
        env.client.post("/auth/login/request", json={"email": email})
        for email in ("alice@example.com", "mallory@other.test", "bob@team.example.com", "not-an-email", "")
    ]
    assert {r.status_code for r in responses} == {202}
    assert {r.text for r in responses} == {json.dumps({"status": "sent_if_allowed"}, separators=(",", ":"))}
    assert [m.to for m in env.sender.sent] == ["alice@example.com"]
    _assert_security_headers(responses[0])


def test_request_ip_limit_returns_429_with_retry_after() -> None:
    env = _Env(knowgate_auth_rate_per_ip_hour=2)
    assert env.client.post("/auth/login/request", json={"email": "alice@example.com"}).status_code == 202
    assert env.client.post("/auth/login/request", json={"email": "x@other.test"}).status_code == 202
    resp = env.client.post("/auth/login/request", json={"email": "bob@example.com"})
    assert resp.status_code == 429
    assert resp.json() == {"detail": "too many requests"}
    assert 0 < int(resp.headers["retry-after"]) <= 3600


def test_request_email_limit_stays_202() -> None:
    env = _Env(knowgate_auth_rate_per_email_hour=1)
    for _ in range(3):
        assert env.client.post("/auth/login/request", json={"email": "alice@example.com"}).status_code == 202
    assert len(env.sender.sent) == 1


def test_verify_success_and_generic_failure() -> None:
    env = _Env()
    env.client.post("/auth/login/request", json={"email": "Alice@Example.com"})
    code = last_code(env.sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    bad = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": wrong})
    assert bad.status_code == 400
    assert bad.json() == {"detail": "invalid or expired code"}

    ok = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code})
    assert ok.status_code == 200
    _assert_security_headers(ok)
    body = ok.json()
    assert set(body) == {"token", "token_id", "expires_at", "email", "session", "session_expires_at"}
    assert body["session"].startswith("kgs_")
    assert body["token"].startswith("kg_")
    assert body["email"] == "alice@example.com"
    assert body["expires_at"] == (env.clock.now + timedelta(days=90)).isoformat()

    reused = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code})
    assert reused.status_code == 400 and reused.json() == {"detail": "invalid or expired code"}
    for payload in ({"email": "nobody@example.com", "code": code}, {"email": "x@other.test", "code": "123456"}, {}):
        resp = env.client.post("/auth/login/verify", json=payload)
        assert resp.status_code == 400 and resp.json() == {"detail": "invalid or expired code"}


@pytest.mark.parametrize("path", ["/auth/login/request", "/auth/login/verify"])
@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data", None])
def test_auth_endpoints_require_json_content_type(path: str, content_type: str | None) -> None:
    env = _Env()
    headers = {"Content-Type": content_type} if content_type else {}
    body = json.dumps({"email": "alice@example.com", "code": "123456"})
    resp = env.client.post(path, content=body, headers=headers)
    # 다른 사이트가 사전 확인 없이 보낼 수 있는 단순 요청(폼·text/plain)으로는 호출되지 않는다
    assert resp.status_code == 415
    _assert_security_headers(resp)
    assert env.sender.sent == []
    assert env.store._events == {}  # noqa: SLF001 - 거부한 요청은 한도 기록도 남기지 않는다


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://attacker.example.net"},
        {"Origin": "null"},
        {"Origin": "https://knowgate.example.com.attacker.example.net"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Origin": "https://knowgate.example.com", "Sec-Fetch-Site": "cross-site"},
    ],
)
def test_cross_site_requests_are_rejected(headers: dict[str, str]) -> None:
    env = _Env()
    for path, payload in (
        ("/auth/login/request", {"email": "alice@example.com"}),
        ("/auth/login/verify", {"email": "alice@example.com", "code": "123456"}),
    ):
        resp = env.client.post(path, json=payload, headers=headers)
        assert resp.status_code == 403, (path, headers)
        assert resp.json() == {"detail": "cross-site request rejected"}
        _assert_security_headers(resp)
    assert env.sender.sent == []


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": BASE_URL, "Sec-Fetch-Site": "same-origin"},  # 공개 주소의 로그인 화면
        {"Origin": "http://testserver"},  # 요청 Host와 같은 출처(PUBLIC_BASE_URL이 다르거나 비어 있을 때)
        {"Sec-Fetch-Site": "none"},
        {},  # Origin을 보내지 않는 CLI
    ],
)
def test_same_origin_requests_are_accepted(headers: dict[str, str]) -> None:
    env = _Env()
    resp = env.client.post("/auth/login/request", json={"email": "alice@example.com"}, headers=headers)
    assert resp.status_code == 202
    code = last_code(env.sender)
    ok = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code}, headers=headers)
    assert ok.status_code == 200


@pytest.mark.parametrize(
    "body",
    [b"", b"not json", b"[1, 2]", b'"alice@example.com"', b'{"email": 123}', b'{"email": ["a@example.com"]}',
     b'{"email": "' + b"a" * 5000 + b'@example.com"}', b"\xff\xfe"],
)
def test_malformed_bodies_get_the_normal_responses(body: bytes) -> None:
    env = _Env()
    headers = {"Content-Type": "application/json"}
    req = env.client.post("/auth/login/request", content=body, headers=headers)
    assert req.status_code == 202 and req.json() == {"status": "sent_if_allowed"}
    _assert_security_headers(req)
    ver = env.client.post("/auth/login/verify", content=body, headers=headers)
    assert ver.status_code == 400 and ver.json() == {"detail": "invalid or expired code"}
    _assert_security_headers(ver)
    assert env.sender.sent == []


def test_verify_does_not_echo_wrongly_typed_input() -> None:
    env = _Env()
    resp = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": 987654})
    assert resp.status_code == 400 and resp.json() == {"detail": "invalid or expired code"}
    assert "987654" not in resp.text


def test_verify_failure_limit_returns_429_with_retry_after() -> None:
    env = _Env(knowgate_auth_verify_failures_per_ip_hour=2)
    env.client.post("/auth/login/request", json={"email": "alice@example.com"})
    code = last_code(env.sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    for _ in range(2):
        assert env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": wrong}).status_code == 400
    resp = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code})
    assert resp.status_code == 429 and resp.json() == {"detail": "too many requests"}
    assert 0 < int(resp.headers["retry-after"]) <= 3600
    _assert_security_headers(resp)
    assert "429" in env.client.get("/login.js").text  # 화면도 한도 초과를 따로 안내한다


# ---------------------------------------------------------------------------
# 발급 토큰으로 접근
# ---------------------------------------------------------------------------


def test_issued_token_accesses_mcp_and_documents_with_bound_identity() -> None:
    env = _Env()
    token = env.login("alice@example.com")["token"]

    resp = env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(token))
    assert resp.status_code == 200, resp.text
    docs = json.loads(resp.json()["result"]["content"][0]["text"])["documents"]
    assert [d["title"] for d in docs] == [_DOC]

    listed = env.client.get("/api/v1/documents", headers=_bearer(token))
    assert listed.status_code == 200 and [d["title"] for d in listed.json()] == [_DOC]

    # 신원은 토큰에 묶인 이메일·역할·tenant: 개인 문서 소유자는 이메일, 공유 문서 발행은 sec_admin이 없어 거부
    created = env.client.post(
        "/api/v1/documents",
        json={"title": "내 메모", "content": "# 메모\n개인 메모", "tier": "personal", "source_filename": "memo.md"},
        headers=_bearer(token),
    )
    assert created.status_code == 200, created.text
    assert created.json()["document"]["owner_id"] == "alice@example.com"
    assert created.json()["document"]["tenant_id"] == "acme"
    shared = env.client.post(
        "/api/v1/documents",
        json={"title": "공지", "content": "# 공지\n내용", "tier": "company", "source_filename": "n.md"},
        headers=_bearer(token),
    )
    assert shared.status_code == 403


def test_revoked_and_expired_tokens_get_401() -> None:
    env = _Env()
    revoked = env.login("alice@example.com")["token"]
    expiring = env.login("bob@example.com")["token"]
    assert env.client.get("/api/v1/documents", headers=_bearer(revoked)).status_code == 200

    env.service.revoke(email="alice@example.com")
    assert env.client.get("/api/v1/documents", headers=_bearer(revoked)).status_code == 401
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(revoked)).status_code == 401
    assert env.client.get("/api/v1/documents", headers=_bearer(expiring)).status_code == 200

    env.clock.advance(days=90)
    assert env.client.get("/api/v1/documents", headers=_bearer(expiring)).status_code == 401
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(expiring)).status_code == 401


def test_static_tokens_keep_working_and_unknown_tokens_fail() -> None:
    env = _Env()
    assert env.client.get("/api/v1/traces", headers=_bearer(STATIC_TOKEN)).status_code == 200  # sec_admin
    for bad in ("kg_not_issued", "random", ""):
        assert env.client.get("/api/v1/documents", headers=_bearer(bad)).status_code == 401
    assert env.client.get("/api/v1/documents").status_code == 401


def test_token_roles_setting_controls_issued_roles() -> None:
    env = _Env(knowgate_auth_token_roles="ops_oncall, dev_general")
    token = env.login()["token"]
    identity = env.service.resolve_token(token)
    assert identity is not None and identity.roles == ("ops_oncall", "dev_general")
    # 발급 토큰에는 관리자 역할이 없으므로 관리 API는 거부된다
    assert env.client.get("/api/v1/traces", headers=_bearer(token)).status_code == 403


def test_admin_role_for_issued_tokens_is_refused_at_startup_in_local_mode() -> None:
    from knowgate.security import RuntimeSecurityError

    with pytest.raises(RuntimeSecurityError) as excinfo:
        _Env(knowgate_auth_token_roles="sec_admin, dev_general")
    assert any("sec_admin" in v for v in excinfo.value.violations)


# ---------------------------------------------------------------------------
# stdio
# ---------------------------------------------------------------------------


def _run_stdio_with(cfg: Settings, store: InMemoryAuthStore, token: str, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from knowgate.mcp.server import run_stdio

    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)
    original_create_app = app_mod.create_app

    def _create_and_seed(settings: Settings | None = None, **kwargs: Any) -> FastAPI:
        app = original_create_app(settings, **kwargs)
        app.state.knowledge_service.ingest_document(
            DocumentCreateRequest(
                title="앨리스 개인 메모",
                content="# 메모\n앨리스만 보는 메모",
                tier=KnowledgeTier.PERSONAL,
                owner_id="alice@example.com",
                tenant_id="acme",
                workspace_id="main",
                source_filename="alice.md",
            )
        )
        return app

    out = io.StringIO()
    with patch("knowgate.config.get_settings", return_value=cfg), patch(
        "knowgate.auth.factory.build_auth_store", return_value=store
    ), patch.object(app_mod, "create_app", _create_and_seed), patch(
        "sys.stdin", io.StringIO(json.dumps(_list_docs_rpc()) + "\n")
    ), patch("sys.stdout", out):
        run_stdio()
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


def test_stdio_accepts_issued_token(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _Env()
    env.clock.now = utc_now()  # stdio는 실제 시계로 만료를 확인한다
    token = env.login("alice@example.com")["token"]
    [resp] = _run_stdio_with(env.cfg, env.store, token, monkeypatch)
    docs = json.loads(resp["result"]["content"][0]["text"])["documents"]
    assert [d["title"] for d in docs] == ["앨리스 개인 메모"]  # 토큰의 이메일이 질의자 신원


def test_stdio_rejects_revoked_issued_token_before_building_app(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.mcp.server import run_stdio

    env = _Env()
    env.clock.now = utc_now()
    token = env.login("alice@example.com")["token"]
    env.service.revoke(email="alice@example.com")
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)

    def _no_app(*_: Any, **__: Any) -> FastAPI:
        raise AssertionError("create_app must not run for a revoked token")

    with patch("knowgate.config.get_settings", return_value=env.cfg), patch(
        "knowgate.auth.factory.build_auth_store", return_value=env.store
    ), patch.object(app_mod, "create_app", _no_app), patch("sys.stdin", io.StringIO("")):
        with pytest.raises(PermissionError) as excinfo:
            run_stdio()
    assert token not in str(excinfo.value)


def test_stdio_accepts_issued_token_without_smtp_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # stdio는 메일을 보내지 않으므로 local 모드에서는 SMTP 설정 없이 발급 토큰을 확인할 수 있다
    env = _Env()
    env.clock.now = utc_now()
    token = env.login("alice@example.com")["token"]
    stdio_cfg = _settings(knowgate_smtp_host="", knowgate_smtp_from="", knowgate_smtp_username="", knowgate_smtp_password="")
    [resp] = _run_stdio_with(stdio_cfg, env.store, token, monkeypatch)
    docs = json.loads(resp["result"]["content"][0]["text"])["documents"]
    assert [d["title"] for d in docs] == ["앨리스 개인 메모"]


def test_stdio_rechecks_issued_token_on_every_request(monkeypatch: pytest.MonkeyPatch) -> None:
    # 기동 뒤 회수된 토큰은 다음 요청부터 거부된다(기동 시 1회 확인한 신원을 계속 쓰지 않는다)
    from knowgate.mcp.server import run_stdio

    env = _Env()
    env.clock.now = utc_now()
    token = env.login("alice@example.com")["token"]
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)

    first = dict(_list_docs_rpc(), id=1)
    second = dict(_list_docs_rpc(), id=2)
    notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}

    class _RevokeAfterFirst:
        def __iter__(self):  # type: ignore[no-untyped-def]
            yield json.dumps(first) + "\n"
            env.service.revoke(email="alice@example.com")
            yield json.dumps(notification) + "\n"
            yield json.dumps(second) + "\n"

    out = io.StringIO()
    with patch("knowgate.config.get_settings", return_value=env.cfg), patch(
        "knowgate.auth.factory.build_auth_store", return_value=env.store
    ), patch("sys.stdin", _RevokeAfterFirst()), patch("sys.stdout", out):
        run_stdio()
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert [r["id"] for r in responses] == [1, 2]  # 알림에는 응답하지 않는다
    assert "result" in responses[0]
    assert responses[1]["error"]["code"] == -32001 and "result" not in responses[1]
    assert token not in out.getvalue()


def test_stdio_survives_transient_token_check_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    # 요청별 토큰 재확인 중 DB 순단이 나면 그 요청만 거부하고 세션은 계속된다(이전 신원 재사용 없음)
    from knowgate.mcp.server import run_stdio

    env = _Env()
    env.clock.now = utc_now()
    token = env.login("alice@example.com")["token"]
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)

    real_get = env.store.get_token_by_hash
    calls = {"n": 0}

    def flaky_get(token_hash: str):  # type: ignore[no-untyped-def]
        calls["n"] += 1
        if calls["n"] == 3:  # 1: 기동 확인, 2: id=1, 3: id=2(실패), 4: id=3
            raise RuntimeError("PostgreSQL에 접속하지 못했습니다")
        return real_get(token_hash)

    monkeypatch.setattr(env.store, "get_token_by_hash", flaky_get)
    lines = "".join(json.dumps(dict(_list_docs_rpc(), id=i)) + "\n" for i in (1, 2, 3))
    out = io.StringIO()
    with patch("knowgate.config.get_settings", return_value=env.cfg), patch(
        "knowgate.auth.factory.build_auth_store", return_value=env.store
    ), patch("sys.stdin", io.StringIO(lines)), patch("sys.stdout", out):
        run_stdio()
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert "result" in responses[0] and "result" in responses[2]
    assert responses[1]["error"]["code"] == -32603 and "result" not in responses[1]
    assert token not in out.getvalue()


def test_stdio_ignores_issued_tokens_when_email_auth_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.mcp.server import run_stdio

    env = _Env()
    env.clock.now = utc_now()  # 유효한 토큰이어도 이메일 인증을 끄면 확인하지 않는다
    token = env.login("alice@example.com")["token"]
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)
    with patch("knowgate.config.get_settings", return_value=_settings(knowgate_auth_email_enabled=False)), patch(
        "knowgate.auth.factory.build_auth_store", return_value=env.store
    ), patch("sys.stdin", io.StringIO("")):
        with pytest.raises(PermissionError):
            run_stdio()


# ---------------------------------------------------------------------------
# 관리자 CLI
# ---------------------------------------------------------------------------


@pytest.fixture()
def cli_store(monkeypatch: pytest.MonkeyPatch) -> InMemoryAuthStore:
    store = InMemoryAuthStore()
    monkeypatch.setattr("knowgate.cli._build_auth_store", lambda _cfg: store)
    return store


def test_cli_issue_refuses_admin_role(cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["tokens", "issue", "--email", "alice@example.com", "--roles", "dev_general,sec_admin"], settings=_settings())
    out, err = capsys.readouterr()
    assert rc == 2 and out == "" and "sec_admin" in err
    assert cli_store.list_tokens() == []


def test_cli_issue_prints_token_once_and_it_resolves(
    cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _settings()
    rc = cli_main(["tokens", "issue", "--email", "Alice@Example.com", "--roles", "ops_oncall", "--ttl-days", "7"], settings=cfg)
    out, err = capsys.readouterr()
    assert rc == 0
    token = out.strip()
    assert token.startswith("kg_") and "\n" not in token  # stdout에는 토큰만
    assert "[ISSUED]" in err and "alice@example.com" in err and token not in err

    service = build_email_auth_service(cfg, store=cli_store, sender=MemoryEmailSender())
    identity = service.resolve_token(token)
    assert identity is not None and identity.roles == ("ops_oncall",) and identity.tenant_id == "acme"
    [record] = cli_store.list_tokens()
    assert record.label == "cli-issued"
    assert record.expires_at - record.created_at == timedelta(days=7)
    assert token not in repr(record)


def test_cli_issue_json_and_default_roles(cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["tokens", "issue", "--email", "bob@example.com", "--label", "초기 설정", "--json"], settings=_settings())
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["token"].startswith("kg_") and data["roles"] == ["dev_general"] and data["label"] == "초기 설정"
    assert data["status"] == "active"


def test_cli_issue_rejects_non_allowed_domain_and_missing_pepper(
    cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli_main(["tokens", "issue", "--email", "bob@team.example.com"], settings=_settings()) == 2
    assert "허용 도메인" in capsys.readouterr().err
    assert cli_main(["tokens", "issue", "--email", "bob@example.com"], settings=_settings(knowgate_auth_pepper="")) == 2
    assert "KNOWGATE_AUTH_PEPPER" in capsys.readouterr().err
    assert cli_store.list_tokens(include_revoked=True) == []


def test_cli_issue_warns_when_email_auth_disabled(cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["tokens", "issue", "--email", "bob@example.com"], settings=_settings(knowgate_auth_email_enabled=False))
    assert rc == 0
    assert "KNOWGATE_AUTH_EMAIL_ENABLED=false" in capsys.readouterr().err


def test_cli_list_and_revoke(cli_store: InMemoryAuthStore, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _settings()
    for email in ("alice@example.com", "alice@example.com", "bob@example.com"):
        assert cli_main(["tokens", "issue", "--email", email], settings=cfg) == 0
    tokens = [line for line in capsys.readouterr().out.splitlines() if line.startswith("kg_")]
    assert len(tokens) == 3

    assert cli_main(["tokens", "list", "--json"], settings=cfg) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 3
    raw = json.dumps(listed)
    assert all(t not in raw for t in tokens) and "token_hash" not in raw  # 원문·해시는 출력하지 않는다

    assert cli_main(["tokens", "list", "--email", "ALICE@example.com"], settings=cfg) == 0
    text = capsys.readouterr().out
    assert text.count("alice@example.com") == 2 and "bob@example.com" not in text and "active" in text

    assert cli_main(["tokens", "revoke", "--email", "alice@example.com"], settings=cfg) == 0
    assert "[REVOKED] 2건" in capsys.readouterr().out
    bob_id = next(r["id"] for r in listed if r["email"] == "bob@example.com")
    assert cli_main(["tokens", "revoke", "--id", bob_id, "--json"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["revoked"] == 1

    assert cli_main(["tokens", "list", "--json"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli_main(["tokens", "list", "--include-revoked", "--json"], settings=cfg) == 0
    assert {r["status"] for r in json.loads(capsys.readouterr().out)} == {"revoked"}

    service = build_email_auth_service(cfg, store=cli_store, sender=MemoryEmailSender())
    assert all(service.resolve_token(t) is None for t in tokens)


def test_cli_tokens_argument_validation(cli_store: InMemoryAuthStore) -> None:
    cfg = _settings()
    for argv in (
        ["tokens", "issue", "--email", "bob@example.com", "--ttl-days", "0"],
        ["tokens", "issue", "--email", "bob@example.com", "--ttl-days", "366"],
        ["tokens", "issue", "--email", "not-an-email"],
        ["tokens", "revoke"],
        ["tokens", "revoke", "--email", "a@example.com", "--id", "00000000-0000-0000-0000-000000000000"],
        ["tokens", "revoke", "--id", "not-a-uuid"],
    ):
        with pytest.raises(SystemExit) as excinfo:
            cli_main(argv, settings=cfg)
        assert excinfo.value.code == 2


def test_cli_tokens_require_postgres_backend(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["tokens", "list"], settings=_settings()) == 2
    assert "postgres" in capsys.readouterr().err


def test_membership_roles_follow_the_workspace_in_rest_and_mcp():
    from knowgate.auth.membership import MembershipService

    env = _Env(knowgate_authz_mode="membership")
    membership = MembershipService(env.service.membership_store, env.service.policy.allowed_domains)
    change = dict(tenant_id="acme", email="alice@example.com", actor="ops@example.com", reason="test policy")
    membership.change(action="add", **change)
    membership.change(action="grant", roles=("dev",), workspace_id="main", **change)
    membership.change(action="grant", roles=("design",), workspace_id="lab", **change)
    for workspace in ("main", "lab", "archive"):
        for role in ("dev", "design"):
            env.app.state.knowledge_service.ingest_document(DocumentCreateRequest(
                title=f"{workspace}-{role}", content=f"Document for {role}", tenant_id="acme",
                workspace_id=workspace, tier=KnowledgeTier.GROUP, allowed_roles=[role],
            ))
    headers = _bearer(env.login()["token"])
    for workspace, role in (("main", "dev"), ("lab", "design")):
        response = env.client.get("/api/v1/documents", params={"workspace_id": workspace}, headers=headers)
        assert response.status_code == 200
        assert [doc["title"] for doc in response.json() if doc["tier"] == "group"] == [f"{workspace}-{role}"]
        payload = _list_docs_rpc()
        payload["params"]["arguments"]["workspace_id"] = workspace
        result = env.client.post("/mcp", json=payload, headers=headers).json()["result"]
        assert not result["isError"]
        assert [doc["title"] for doc in json.loads(result["content"][0]["text"])["documents"]
                if doc["tier"] == "group"] == [f"{workspace}-{role}"]

    assert env.client.post("/api/v1/ask", json={"workspace_id": "archive", "query": "Find the guide"},
                           headers=headers).status_code == 403
    assert env.client.get("/api/v1/documents", params={"workspace_id": "archive"}, headers=headers).status_code == 403
    payload = _list_docs_rpc()
    payload["params"]["arguments"]["workspace_id"] = "archive"
    assert env.client.post("/mcp", json=payload, headers=headers).json()["result"]["isError"]

    created = env.client.post("/api/v1/documents", json={
        "title": "My note", "content": "My workspace note", "workspace_id": "lab", "tier": "personal",
    }, headers=headers)
    assert created.status_code == 200, created.text
    doc_id = created.json()["document"]["id"]
    answer = env.client.post("/api/v1/ask", json={"workspace_id": "lab", "query": "Find the guide"}, headers=headers)
    assert answer.status_code == 200
    trace_id = answer.json()["trace_id"]
    membership.change(action="revoke", roles=("design",), workspace_id="lab", **change)
    assert env.client.patch(f"/api/v1/documents/{doc_id}", json={"title": "Updated"}, headers=headers).status_code == 403
    assert env.client.get(f"/api/v1/traces/{trace_id}", headers=headers).status_code == 403
    assert env.client.post(f"/api/v1/traces/{trace_id}/feedback", json={"feedback": "down"},
                           headers=headers).status_code == 403
    assert env.client.get("/api/v1/documents", headers=headers).status_code == 200


def test_stdio_membership_uses_scope_and_reloads_grants(monkeypatch):
    from knowgate.auth.membership import MembershipService
    from knowgate.mcp.server import run_stdio

    env = _Env(knowgate_authz_mode="membership")
    membership = MembershipService(env.service.membership_store, env.service.policy.allowed_domains)
    change = dict(tenant_id="acme", email="alice@example.com", actor="ops@example.com", reason="test policy")
    membership.change(action="add", **change)
    membership.change(action="grant", roles=("dev",), workspace_id="main", **change)
    token = env.login()["token"]
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)

    def requests():
        yield json.dumps(_list_docs_rpc())
        membership.change(action="revoke", roles=("dev",), workspace_id="main", **change)
        yield json.dumps(_list_docs_rpc())

    stdout = io.StringIO()
    with patch("knowgate.config.get_settings", return_value=env.cfg), patch(
        "knowgate.api.app.create_app", return_value=env.app
    ), patch("knowgate.auth.factory.resolve_token_once", return_value=env.service.resolve_token(token)), patch(
        "knowgate.auth.factory.build_token_resolver", return_value=env.service
    ), patch("sys.stdin", requests()), patch("sys.stdout", stdout):
        run_stdio()

    before, after = [json.loads(line)["result"] for line in stdout.getvalue().splitlines()]
    assert not before["isError"]
    assert after["isError"]
