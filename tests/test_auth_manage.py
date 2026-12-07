"""이메일 인증 뒤 본인 토큰 관리(/auth/tokens/list·revoke)와 관리 세션 검증(memory 백엔드, 외부 접속 없음).

- 토큰 발급 verify는 관리 세션을 함께 주고, purpose=manage는 토큰 없이 세션만 준다(코드는 한 번만 쓸 수 있다)
- 관리 세션은 본인 이메일 토큰만 보고 회수한다(다른 사람 토큰은 0건, 존재 여부를 드러내지 않음)
- 세션 위조·만료·다른 tenant·허용 목록에서 빠진 도메인은 401, 세션은 MCP·API 인증에 쓸 수 없다
- 발급 토큰은 관리 세션으로 쓸 수 없다, 응답에 해시·역할이 없다, CSRF 검사는 로그인 경로와 같다
"""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from typing import Any
from uuid import uuid4

import pytest
from auth_helpers import last_code, make_service
from test_auth_http import _Env, _assert_security_headers, _bearer, _list_docs_rpc


def _manage_login(env: _Env, email: str = "alice@example.com") -> dict[str, Any]:
    assert env.client.post("/auth/login/request", json={"email": email}).status_code == 202
    resp = env.client.post(
        "/auth/login/verify", json={"email": email, "code": last_code(env.sender), "purpose": "manage"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _list(env: _Env, session: str) -> Any:
    return env.client.post("/auth/tokens/list", json={}, headers=_bearer(session))


def _revoke(env: _Env, session: str, body: dict[str, Any]) -> Any:
    return env.client.post("/auth/tokens/revoke", json=body, headers=_bearer(session))


def test_token_login_returns_session_that_lists_own_tokens() -> None:
    env = _Env()
    first = env.login()
    env.clock.advance(minutes=1)
    second = env.login()
    assert second["session"].startswith("kgs_") and second["token_id"]
    resp = _list(env, second["session"])
    assert resp.status_code == 200
    _assert_security_headers(resp)
    body = resp.json()
    assert body["email"] == "alice@example.com"
    ids = [t["id"] for t in body["tokens"]]
    assert ids == [second["token_id"], first["token_id"]]  # 최근 순
    for t in body["tokens"]:
        assert set(t) == {"id", "label", "status", "created_at", "expires_at", "last_used_at", "revoked_at"}
        assert t["status"] == "active" and t["label"] == "email-login"
    # 해시·역할·tenant·토큰 원문은 응답에 없다
    assert "hash" not in resp.text and "roles" not in resp.text and first["token"] not in resp.text


def test_manage_purpose_issues_no_token_and_consumes_code() -> None:
    env = _Env()
    before = len(env.store.list_tokens(include_revoked=True))
    assert env.client.post("/auth/login/request", json={"email": "alice@example.com"}).status_code == 202
    code = last_code(env.sender)
    resp = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code, "purpose": "manage"})
    assert resp.status_code == 200
    body = resp.json()
    assert set(body) == {"email", "session", "session_expires_at"}
    assert len(env.store.list_tokens(include_revoked=True)) == before
    # 같은 코드로 다시 토큰을 받을 수 없다
    again = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": code})
    assert again.status_code == 400 and again.json() == {"detail": "invalid or expired code"}


def test_manage_purpose_rejects_wrong_code_like_token_path() -> None:
    env = _Env()
    env.client.post("/auth/login/request", json={"email": "alice@example.com"})
    code = last_code(env.sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    resp = env.client.post("/auth/login/verify", json={"email": "alice@example.com", "code": wrong, "purpose": "manage"})
    assert resp.status_code == 400 and resp.json() == {"detail": "invalid or expired code"}


def test_revoke_one_own_token_takes_effect_immediately() -> None:
    env = _Env()
    old = env.login()
    new = env.login()
    resp = _revoke(env, new["session"], {"id": old["token_id"]})
    assert resp.status_code == 200 and resp.json() == {"revoked": 1}
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(old["token"])).status_code == 401
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(new["token"])).status_code == 200
    statuses = {t["id"]: t["status"] for t in _list(env, new["session"]).json()["tokens"]}
    assert statuses == {new["token_id"]: "active", old["token_id"]: "revoked"}
    # 이미 회수한 토큰은 0건
    assert _revoke(env, new["session"], {"id": old["token_id"]}).json() == {"revoked": 0}


def test_cannot_see_or_revoke_other_users_tokens() -> None:
    env = _Env()
    bob = env.login("bob@example.com")
    alice = _manage_login(env, "alice@example.com")
    listed = _list(env, alice["session"]).json()
    assert listed["tokens"] == []
    resp = _revoke(env, alice["session"], {"id": bob["token_id"]})
    assert resp.status_code == 200 and resp.json() == {"revoked": 0}
    assert _revoke(env, alice["session"], {"id": str(uuid4())}).json() == {"revoked": 0}
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(bob["token"])).status_code == 200


def test_revoke_all_only_own_tokens() -> None:
    env = _Env()
    a1 = env.login("alice@example.com")
    a2 = env.login("alice@example.com")
    bob = env.login("bob@example.com")
    resp = _revoke(env, a2["session"], {"all": True})
    assert resp.status_code == 200 and resp.json() == {"revoked": 2}
    for tok in (a1, a2):
        assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(tok["token"])).status_code == 401
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(bob["token"])).status_code == 200
    # 세션은 토큰과 별개라 회수 뒤에도 목록을 볼 수 있다
    assert {t["status"] for t in _list(env, a2["session"]).json()["tokens"]} == {"revoked"}


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"id": "not-a-uuid"},
        {"all": "true"},
        {"all": False},
        {"id": 5},
        {"id": "not-a-uuid", "all": True},
        {"all": True, "extra": 1},
        [],
    ],
)
def test_revoke_requires_exactly_one_valid_target(body: Any) -> None:
    env = _Env()
    login = env.login()
    resp = _revoke(env, login["session"], body)
    assert resp.status_code == 400
    _assert_security_headers(resp)
    # 잘못된 요청은 아무것도 회수하지 않는다
    assert env.service.resolve_token(login["token"]) is not None


def test_revoke_with_both_valid_id_and_all_is_rejected() -> None:
    env = _Env()
    first = env.login()
    second = env.login()
    resp = _revoke(env, second["session"], {"id": first["token_id"], "all": True})
    assert resp.status_code == 400
    assert env.service.resolve_token(first["token"]) is not None
    assert env.service.resolve_token(second["token"]) is not None


def test_session_is_required_and_issued_token_is_not_a_session() -> None:
    env = _Env()
    login = env.login()
    for headers in ({}, _bearer("kgs_bogus.deadbeef"), _bearer(login["token"]), {"Authorization": login["session"]}):
        for path in ("/auth/tokens/list", "/auth/tokens/revoke"):
            resp = env.client.post(path, json={"all": True}, headers=headers)
            assert resp.status_code == 401, (path, headers)
            assert resp.headers["www-authenticate"].startswith("Bearer ")
            _assert_security_headers(resp)
    assert env.service.resolve_token(login["token"]) is not None  # 위 시도로 토큰이 회수되지 않았다


def test_session_cannot_authenticate_mcp_or_api() -> None:
    env = _Env()
    session = _manage_login(env)["session"]
    assert env.client.post("/mcp", json=_list_docs_rpc(), headers=_bearer(session)).status_code == 401
    assert env.client.get("/api/v1/documents", headers=_bearer(session)).status_code == 401


def test_session_expires() -> None:
    env = _Env()
    session = env.login()["session"]
    env.clock.advance(minutes=14)
    assert _list(env, session).status_code == 200
    env.clock.advance(minutes=2)
    assert _list(env, session).status_code == 401


def test_tampered_session_is_rejected() -> None:
    env = _Env()
    session = env.login("alice@example.com")["session"]
    body, _, signature = session[len("kgs_"):].partition(".")
    data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    data["e"] = "bob@example.com"
    forged_body = base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
    assert _list(env, f"kgs_{forged_body}.{signature}").status_code == 401
    assert _list(env, session[:-1] + ("0" if session[-1] != "0" else "1")).status_code == 401
    assert _list(env, session + "." + signature).status_code == 401
    assert _list(env, "kgs_" + "a" * 2000).status_code == 401


def test_session_bound_to_pepper_tenant_and_allowed_domain() -> None:
    svc, _, _, clock = make_service()
    session = svc.open_manage_session("alice@example.com").session
    assert svc.resolve_manage_session(session) is not None
    other_pepper, _, _, _ = make_service(clock=clock, pepper="another-pepper-synthetic-value-000000000000")
    assert other_pepper.resolve_manage_session(session) is None
    other_tenant, _, _, _ = make_service(clock=clock, tenant_id="other")
    assert other_tenant.resolve_manage_session(session) is None
    narrowed, _, _, _ = make_service(clock=clock, allowed_domains=frozenset({"corp.example"}))
    assert narrowed.resolve_manage_session(session) is None


def test_manage_routes_apply_cross_site_checks() -> None:
    env = _Env()
    session = env.login()["session"]
    headers = _bearer(session)
    text = env.client.post("/auth/tokens/list", content="{}", headers={**headers, "Content-Type": "text/plain"})
    assert text.status_code == 415
    cross = env.client.post("/auth/tokens/revoke", json={"all": True}, headers={**headers, "Sec-Fetch-Site": "cross-site"})
    assert cross.status_code == 403
    origin = env.client.post("/auth/tokens/revoke", json={"all": True}, headers={**headers, "Origin": "https://evil.example"})
    assert origin.status_code == 403
    assert all(t["status"] == "active" for t in _list(env, session).json()["tokens"])


def test_manage_list_is_limited() -> None:
    env = _Env()
    for _ in range(3):
        env.service.issue_token("alice@example.com", label="cli")
    env.service.MANAGE_LIST_LIMIT = 2  # type: ignore[misc]
    session = env.service.open_manage_session("alice@example.com").session
    assert len(_list(env, session).json()["tokens"]) == 2


def test_login_page_has_manage_ui_without_inline_script() -> None:
    env = _Env()
    page = env.client.get("/login").text
    for marker in ('id="btn-manage"', 'id="step-manage"', 'id="tokens-body"', 'id="revoke-all"', 'id="cmd-read"'):
        assert marker in page
    assert "<script>" not in page and "onclick" not in page
    script = env.client.get("/login.js").text
    assert "auth/tokens/list" in script and "auth/tokens/revoke" in script
    # 명령 예시는 토큰을 셸 변수로 받고(-s user) 원문을 명령줄에 넣지 않는다
    assert "read -rs " in script and "-s user" in script and '"Authorization: Bearer $"' in script
    # 다시 인증하면(세션 만료로 잠겼던) 관리 버튼을 다시 연다
    verify_body = script[script.index("function verify(") : script.index("function showToken(")]
    assert "useSession(data)" in verify_body
    restore_body = script[script.index("function useSession(") : script.index("function sessionExpired(")]
    assert "setBusy(stepManage, false)" in restore_body


def test_manage_session_ttl_is_short() -> None:
    svc, _, _, clock = make_service()
    managed = svc.open_manage_session("alice@example.com")
    assert managed.expires_at - clock.now == timedelta(minutes=15)
    assert managed.session not in repr(managed)  # 세션 값은 repr·로그에 나오지 않는다


def test_offboarding_between_token_and_session_issuance_cannot_restore_access(monkeypatch) -> None:
    env = _Env()
    verify = env.service.verify
    email = "alice@example.com"

    def verify_then_offboard(*args, **kwargs):
        issued = verify(*args, **kwargs)
        for disabled in (True, False):
            env.clock.advance(seconds=1)
            env.store.set_employee_disabled("acme", email, disabled=disabled, actor="admin@example.com", now=env.clock.now)
        return issued

    monkeypatch.setattr(env.service, "verify", verify_then_offboard)
    result = env.login(email)
    assert _list(env, result["session"]).status_code == 401
    assert env.service.resolve_token(result["token"]) is None


def test_browser_session_is_httponly_and_has_fixed_18_hour_lifetime() -> None:
    from fastapi.testclient import TestClient
    from knowgate.auth.web import BROWSER_SESSION_COOKIE

    env = _Env()
    headers = {"X-KnowGate-Browser": "1"}
    with TestClient(env.app, base_url="https://knowgate.example.com") as client:
        assert client.get("/auth/browser/session").json() == {"authenticated": False}
        assert client.post("/auth/login/request", headers=headers, json={"email": "alice@example.com"}).status_code == 202
        code = last_code(env.sender)
        payload = {"email": "alice@example.com", "code": code, "purpose": "manage", "browser": True}
        assert client.post("/auth/login/verify", json=payload).status_code == 403
        response = client.post("/auth/login/verify", headers=headers, json=payload)
        cookie = response.headers["set-cookie"]
        assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=lax", "Max-Age=64800", "Path=/"))
        assert "Domain=" not in cookie
        assert "session" not in response.json() and "token" not in response.json()
        raw = client.cookies[BROWSER_SESSION_COOKIE]
        assert raw not in response.text
        expires_at = response.json()["session_expires_at"]
        assert expires_at == (env.clock.now + timedelta(hours=18)).isoformat()

        with TestClient(env.app, base_url="https://knowgate.example.com", cookies={BROWSER_SESSION_COOKIE: raw}) as reopened:
            assert reopened.get("/auth/browser/session").json()["session_expires_at"] == expires_at
            assert reopened.post("/auth/tokens/list", json={}).status_code == 403
            assert reopened.post("/auth/tokens/list", headers=headers, json={}).status_code == 200
            assert reopened.post("/auth/browser/logout", json={}, headers={
                **headers, "Origin": "https://other.example",
            }).status_code == 403
            assert reopened.post("/mcp", json=_list_docs_rpc()).status_code == 401
            env.clock.advance(hours=17, minutes=59, seconds=59)
            active = reopened.get("/auth/browser/session")
            assert active.json()["session_expires_at"] == expires_at
            assert "set-cookie" not in active.headers
            env.clock.advance(seconds=1)
            assert reopened.get("/auth/browser/session").json() == {"authenticated": False}
            assert reopened.post("/auth/tokens/list", headers=headers, json={}).status_code == 401


def test_browser_logout_and_worker_deactivation_prevent_cookie_replay() -> None:
    from fastapi.testclient import TestClient
    from knowgate.auth.web import BROWSER_SESSION_COOKIE

    env = _Env()
    headers = {"X-KnowGate-Browser": "1"}
    email = "alice@example.com"
    with TestClient(env.app, base_url="https://knowgate.example.com") as client:
        def login():
            assert client.post("/auth/login/request", headers=headers, json={"email": email}).status_code == 202
            result = client.post("/auth/login/verify", headers=headers, json={
                "email": email, "code": last_code(env.sender), "purpose": "manage", "browser": True,
            })
            assert result.status_code == 200
            return client.cookies[BROWSER_SESSION_COOKIE]

        first = login()
        second = login()
        assert first != second
        with TestClient(env.app, base_url="https://knowgate.example.com", cookies={BROWSER_SESSION_COOKIE: first}) as old:
            assert not old.get("/auth/browser/session").json()["authenticated"]
        logged_out = client.post("/auth/browser/logout", headers=headers, json={})
        assert logged_out.status_code == 200 and "Max-Age=0" in logged_out.headers["set-cookie"]
        with TestClient(env.app, base_url="https://knowgate.example.com", cookies={BROWSER_SESSION_COOKIE: second}) as old:
            assert not old.get("/auth/browser/session").json()["authenticated"]

        third = login()
        for disabled in (True, False):
            env.clock.advance(seconds=1)
            env.store.set_employee_disabled("acme", email, disabled=disabled, actor="admin@example.com", now=env.clock.now)
            assert client.get("/auth/browser/session").json() == {"authenticated": False}
        assert env.service.resolve_browser_session(third) is None
