"""RustSSO 읽기 전용 콘솔 라우트(api/rustsso_console.py)의 계약.

꺼짐과 잘못된 설정에서는 기존 앱이 그대로인지, 켜면 PostgreSQL에서 로그인·콜백·상태 조회·로그아웃이 끝까지 이어지는지,
콘솔 세션이 `/status`·`/approvals`·`/inbox/`를 열지 못하는지 확인한다. issuer는 MockTransport로 흉내 낸다.
PostgreSQL 준비 규칙은 tests/hub_pg.py와 같다.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import hub_pg
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row
from test_rustsso_oidc import BASE_URL, CLIENT_ID, ISSUER, OTHER_SUB, ROW, SUB, Issuer, Key, id_claims, logout_claims
from test_status_page import _base_settings

from knowgate.api import rustsso_console as console
from knowgate.api.app import create_app
from knowgate.auth.oidc import OidcAuthError, VerifiedOidcUser
from knowgate.auth.rustsso_store import PostgresRustSsoStore
from knowgate.config import Settings
from knowgate.status.cf_access import VerifiedAccessIdentity

TENANT = "personal"
CALLBACK = "/auth/oidc/callback"
OWN_PATHS = {
    console.LOGIN_PATH, console.LOGOUT_PATH, console.BACKCHANNEL_PATH, console.STATUS_PATH, console.STATUS_API_PATH, CALLBACK,
}
ENABLED = {
    **{"knowgate_rustsso_console_enabled": True, "knowgate_rustsso_issuer": ISSUER, "knowgate_rustsso_client_id": CLIENT_ID},
    "knowgate_rustsso_subject_map_json": json.dumps([{**ROW, "tenant_id": TENANT}]),
}
GENERIC_OIDC = {
    **{"knowgate_auth_oidc_enabled": True, "knowgate_auth_oidc_issuer": "https://generic.example.com"},
    **{"knowgate_auth_oidc_client_id": "generic-client", "knowgate_auth_oidc_client_secret": "generic-secret-value"},
    **{"knowgate_auth_pepper": "synthetic-pepper-of-at-least-32-characters", "knowgate_auth_email_domains": "example.com"},
}
CF_TOKEN = "synthetic-access-assertion"


class AccessVerifier:
    """Cloudflare Access 검증기 대역. 합성 assertion 하나만 통과시킨다."""

    def verify_token(self, raw: str | None) -> tuple[VerifiedAccessIdentity, dict[str, Any]]:
        if raw != CF_TOKEN:
            raise ValueError("Missing Cloudflare Access token")
        return VerifiedAccessIdentity("owner@example.com"), {}


def settings(dsn: str | None = None, **overrides: Any) -> Settings:
    storage = {"knowgate_storage_backend": "postgres", "knowgate_database_url": dsn} if dsn else {}
    return _base_settings(
        **{"knowgate_status_page_enabled": True, "knowgate_public_base_url": BASE_URL, **storage, **overrides}
    )


def make_app(dsn: str | None = None, **overrides: Any) -> Any:
    return create_app(settings(dsn, **overrides), status_verifier=AccessVerifier())  # type: ignore[arg-type]


def browser(app: Any) -> TestClient:
    return TestClient(app, base_url=BASE_URL, follow_redirects=False)


def route_list(app: Any) -> list[tuple[str, tuple[str, ...]]]:
    return [(getattr(route, "path", ""), tuple(sorted(getattr(route, "methods", None) or ()))) for route in app.routes]


def assert_console_absent(app: Any) -> None:
    client = browser(app)
    for path in OWN_PATHS:
        assert client.get(path).status_code == 404, path
    for path in (console.LOGOUT_PATH, console.BACKCHANNEL_PATH):
        assert client.post(path, data={"logout_token": "x", "csrf_token": "x"}).status_code == 404, path


# --- 꺼짐과 잘못된 설정 -----------------------------------------------------------------------


def test_off_by_default_and_unusable_settings_leave_the_app_unchanged(caplog: pytest.LogCaptureFixture) -> None:
    assert Settings(_env_file=None).knowgate_rustsso_console_enabled is False
    baseline = make_app()
    # 끈 채로 남은 값과 PostgreSQL이 없는 켜짐은 모두 기본 앱과 같다.
    for app in (baseline, make_app(**{**ENABLED, "knowgate_rustsso_console_enabled": False}), make_app(**ENABLED)):
        assert route_list(app) == route_list(baseline) and app.openapi() == baseline.openapi()
        assert_console_absent(app)
        assert browser(app).get("/status").status_code == 401
    assert "needs the configured status page and PostgreSQL" in caplog.text


@pytest.mark.parametrize("value, expected", [("true", True), ("1", True), ("false", False), ("", False), ("maybe", False)])
def test_an_unreadable_switch_means_off(monkeypatch: pytest.MonkeyPatch, value: str, expected: bool) -> None:
    monkeypatch.setenv("KNOWGATE_RUSTSSO_CONSOLE_ENABLED", value)
    assert Settings(_env_file=None).knowgate_rustsso_console_enabled is expected


# --- PostgreSQL ---------------------------------------------------------------------------------


class Lab:
    def __init__(self, dsn: str, admin: psycopg.Connection[dict[str, Any]]) -> None:
        self.dsn, self.admin = dsn, admin
        self.key = Key("console-key")
        self.issuer = Issuer(self.key)
        self.issuer.discovery["backchannel_logout_session_supported"] = False  # 이 값으로 discovery를 거부하면 안 된다

    def app(self, **overrides: Any) -> Any:
        app = make_app(self.dsn, **{**ENABLED, **overrides})
        app.state.rustsso_client._http_client = httpx.Client(transport=httpx.MockTransport(self.issuer))
        return app

    def begin(self, client: TestClient) -> dict[str, str]:
        """로그인을 시작하고, issuer가 브라우저를 돌려보낼 때의 콜백 쿼리를 만든다."""
        response = client.get(console.LOGIN_PATH)
        assert response.status_code == 302, response.text
        query = {name: values[0] for name, values in parse_qs(urlsplit(response.headers["location"]).query).items()}
        self.issue(nonce=query["nonce"])
        return {"code": "one-time-code", "state": query["state"], "iss": ISSUER}

    def issue(self, **claims: Any) -> None:
        now = int(time.time())
        values = {"iat": now, "exp": now + 300, "auth_time": now - 5, **claims}
        self.issuer.token_response = {"id_token": self.key.sign(id_claims(**values)), "refresh_token": "unused-refresh"}

    def sign_in(self, app: Any) -> TestClient:
        client = browser(app)
        response = client.get(CALLBACK, params=self.begin(client))
        assert response.status_code == 302, response.text
        return client

    def logout_token(self, **claims: Any) -> str:
        now = int(time.time())
        values = {"iat": now, "exp": now + 120, "jti": secrets.token_urlsafe(8), **claims}
        return self.key.sign(logout_claims(**values), typ="logout+jwt")

    def sessions(self) -> list[dict[str, Any]]:
        return self.admin.execute("SELECT * FROM public.rustsso_console_sessions ORDER BY created_at").fetchall()


@pytest.fixture(scope="module")
def lab_dsn() -> Iterator[tuple[str, str]]:
    admin_url = os.getenv(hub_pg.ADMIN_ENV)
    if not admin_url:
        hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            for path in sorted(hub_pg.MIGRATIONS.glob("*.sql")):
                admin.execute(path.read_text(encoding="utf-8"))
        yield dsn, admin_dsn


@pytest.fixture
def lab(lab_dsn: tuple[str, str]) -> Iterator[Lab]:
    dsn, admin_dsn = lab_dsn
    with psycopg.connect(admin_dsn, autocommit=True, row_factory=dict_row) as admin:
        admin.execute(
            "TRUNCATE public.rustsso_oidc_flows, public.rustsso_console_sessions, public.rustsso_backchannel_jtis"
        )
        yield Lab(dsn, admin)


def cookies_of(response: httpx.Response) -> dict[str, str]:
    return {line.partition("=")[0]: line for line in response.headers.get_list("set-cookie")}


def assert_private(response: httpx.Response) -> None:
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"


def assert_flow_cleared(response: httpx.Response) -> None:
    assert_private(response)
    assert "Max-Age=0" in cookies_of(response)[console.FLOW_COOKIE]


def csrf_of(client: TestClient) -> str:
    match = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', client.get(console.STATUS_PATH).text)
    assert match is not None
    return match[1]


def sign_out(client: TestClient, token: str, origin: str | None = BASE_URL, **kwargs: Any) -> httpx.Response:
    headers = {} if origin is None else {"Origin": origin}
    return client.post(console.LOGOUT_PATH, **{"data": {"csrf_token": token}, **kwargs}, headers=headers)


@pytest.mark.parametrize(
    "changes",
    [
        {"knowgate_rustsso_issuer": ""},
        {"knowgate_rustsso_issuer": "http://idp.example.com/realms/test"},
        {"knowgate_rustsso_client_id": ""},
        {"knowgate_rustsso_subject_map_json": "{broken-private-value"},
        {"knowgate_rustsso_subject_map_json": json.dumps([{**ROW, "tenant_id": "private-value"}])},
        {"knowgate_public_base_url": "http://localhost:8000"},
        {"knowgate_status_page_enabled": False},
    ],
)
def test_invalid_console_settings_keep_every_existing_route(
    lab: Lab, changes: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    shared = {**GENERIC_OIDC, "knowgate_auth_oidc_redirect_uri": BASE_URL + CALLBACK, "knowgate_approval_relay_enabled": True}
    baseline = make_app(lab.dsn, **{**shared, **changes, "knowgate_rustsso_console_enabled": False})
    caplog.clear()
    app = make_app(lab.dsn, **{**ENABLED, **shared, **changes})

    assert route_list(app) == route_list(baseline) and app.openapi() == baseline.openapi()
    client, before = browser(app), browser(baseline)
    for path in ("/health", "/login", "/status", "/approvals", "/inbox/", CALLBACK, console.STATUS_PATH, console.LOGIN_PATH):
        assert client.get(path).status_code == before.get(path).status_code, path
    assert client.get("/login").status_code == 200 and client.get("/approvals").status_code == 401
    assert client.get(console.STATUS_PATH).status_code == 404
    warned = [record.getMessage() for record in caplog.records if "disabled" in record.getMessage()]
    assert warned and "private-value" not in caplog.text


def test_sign_in_opens_only_the_projected_status(lab: Lab) -> None:
    app = lab.app()
    client = browser(app)
    page = client.get(console.STATUS_PATH)
    assert page.status_code == 401 and f'href="{console.LOGIN_PATH}"' in page.text
    assert client.get(console.STATUS_API_PATH).status_code == 401

    started = client.get(console.LOGIN_PATH)
    location = urlsplit(started.headers["location"])
    query = parse_qs(location.query)
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{ISSUER}/oauth2/authorize"
    assert query["code_challenge_method"] == ["S256"] and query["redirect_uri"] == [BASE_URL + CALLBACK]
    assert_private(started)
    flow_cookie = cookies_of(started)[console.FLOW_COOKIE]
    for flag in ("Secure", "HttpOnly", "Path=/", "SameSite=lax"):
        assert flag in flow_cookie
    assert "Domain" not in flow_cookie and query["state"][0] not in flow_cookie and query["nonce"][0] not in flow_cookie

    lab.issue(nonce=query["nonce"][0])
    params = {"code": "one-time-code", "state": query["state"][0], "iss": ISSUER}
    flow_value = client.cookies[console.FLOW_COOKIE]
    done = client.get(CALLBACK, params=params)
    assert done.status_code == 302 and done.headers["location"] == console.STATUS_PATH
    assert_flow_cleared(done)
    session_cookie = cookies_of(done)[console.SESSION_COOKIE]
    for flag in ("Secure", "HttpOnly", "Path=/", "SameSite=lax", "Max-Age=3600"):
        assert flag in session_cookie
    [form] = lab.issuer.forms("token")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
    assert query["code_challenge"] == [challenge] and "client_secret" not in form
    assert lab.issuer.count("revoke") == 1

    page, api = client.get(console.STATUS_PATH), client.get(console.STATUS_API_PATH)
    for response in (page, api):
        assert response.status_code == 200, response.text
        assert_private(response)
        assert TENANT not in response.text and "owner" not in response.text
    data = api.json()
    assert set(data) == {"overall", "checked_at", "database", "ai_components", "integrations"}
    assert data["database"] == {"status": "ok", "forced_rls": True}
    assert all(set(item) == {"id", "name", "status"} for item in data["ai_components"] + data["integrations"])
    assert client.post(console.STATUS_API_PATH).status_code == 405

    # 소비된 흐름의 쿠키를 되살려도 통하지 않고, 코드 교환도 일어나지 않는다.
    client.cookies.set(console.FLOW_COOKIE, flow_value)
    replay = client.get(CALLBACK, params=params)
    assert replay.status_code == 400 and lab.issuer.count("token") == 1
    assert_flow_cleared(replay)
    assert client.get(console.STATUS_API_PATH).status_code == 200


def test_console_session_opens_no_existing_surface(lab: Lab) -> None:
    mail = "owner@example.com"
    app = lab.app(
        **{"approval_inbox_enabled": True, "approval_enrollment": True, "knowgate_approval_relay_enabled": True},
        **{"approval_owner_email": mail, "approval_to_email": mail, "approval_from_email": "from@example.com"},
        **{"approval_owner_tenant": TENANT, "approval_owner_user": "owner", "resend_api_key": "synthetic"},
        **{"approval_token_pepper": "synthetic-pepper-of-at-least-32-characters"},
        **{"approval_vapid_private": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")},
        **{"approval_vapid_subject": "mailto:owner@example.com"},
    )
    client = lab.sign_in(app)
    assert client.get(console.STATUS_API_PATH).status_code == 200
    for path in ("/status", "/status/api", "/status/api/rules", "/status/api/usage", "/approvals", "/approvals/devices"):
        assert client.get(path).status_code == 401, path
    assert client.get("/api/v1/traces/00000000-0000-0000-0000-000000000000").status_code == 401
    # `/inbox/`의 정적 화면은 누구에게나 열려 있다. 세션이 열어서는 안 되는 것은 목록과 결정이다.
    headers = {"Origin": BASE_URL, "X-KnowGate-Browser": "1"}
    assert client.get("/inbox/").text == browser(app).get("/inbox/").text
    for kind in ("open", "list", "enroll"):
        assert client.post("/inbox/action", json={"action": {"kind": kind}}, headers=headers).status_code == 403, kind
    # 기존 상태 화면은 자기 자격 증명으로 그대로 열리고, 그 자격 증명은 콘솔을 열지 않는다.
    owner = browser(app)
    owner.headers["Cf-Access-Jwt-Assertion"] = CF_TOKEN
    assert owner.get("/status/api").status_code == 200
    assert owner.get(console.STATUS_API_PATH).status_code == 401


def test_callback_refusals_consume_the_flow_and_clear_its_cookie(lab: Lab) -> None:
    app = lab.app()
    for changes in ({"state": "someone-elses-state"}, {"iss": "https://other.example.com"}, {"error": "access_denied"}):
        client = browser(app)
        params = lab.begin(client)
        value = client.cookies[console.FLOW_COOKIE]
        refused = client.get(CALLBACK, params={**params, **changes})
        assert refused.status_code == 400 and console.SESSION_COOKIE not in client.cookies, changes
        assert_flow_cleared(refused)
        client.cookies.set(console.FLOW_COOKIE, value)
        assert client.get(CALLBACK, params=params).status_code == 400  # 맞는 값으로도 두 번째는 없다

    client = browser(app)
    params = lab.begin(client)
    doubled = client.get(CALLBACK, params=[*params.items(), ("state", params["state"])])
    assert doubled.status_code == 400 and lab.issuer.count("token") == 0

    victim = browser(app)
    params = lab.begin(victim)
    flow_id = victim.cookies[console.FLOW_COOKIE].partition(".")[0]
    thief = browser(app)
    thief.cookies.set(console.FLOW_COOKIE, f"{flow_id}.{secrets.token_urlsafe(32)}")
    assert thief.get(CALLBACK, params=params).status_code == 400
    assert victim.get(CALLBACK, params=params).status_code == 302  # 다른 브라우저의 시도는 흐름을 쓰지 못한다


def test_unmapped_subject_and_changed_binding_are_refused(lab: Lab) -> None:
    app = lab.app()
    stranger = browser(app)
    params = lab.begin(stranger)
    query_nonce = lab.admin.execute("SELECT nonce FROM public.rustsso_oidc_flows").fetchone()
    lab.issue(sub=OTHER_SUB, nonce=query_nonce["nonce"])  # type: ignore[index]
    refused = stranger.get(CALLBACK, params=params)
    assert refused.status_code == 403 and lab.sessions() == [] and lab.issuer.count("revoke") == 1
    assert_flow_cleared(refused)

    client = lab.sign_in(app)
    session_id = client.cookies[console.SESSION_COOKIE]
    for changes in ({"version": 2}, {"user_id": "someone"}, {"sub": OTHER_SUB}, None):
        rows = [] if changes is None else [{**ROW, "tenant_id": TENANT, **changes}]
        later = browser(lab.app(knowgate_rustsso_subject_map_json=json.dumps(rows)))
        later.cookies.set(console.SESSION_COOKIE, session_id)
        assert later.get(console.STATUS_API_PATH).status_code == 401, changes
    assert client.get(console.STATUS_API_PATH).status_code == 200


def test_live_switch_and_local_account_state_are_rechecked(lab: Lab) -> None:
    rows = json.dumps([{**ROW, "tenant_id": TENANT, "user_id": "owner@example.com"}])
    cfg = settings(lab.dsn, **{**ENABLED, **GENERIC_OIDC, "knowgate_rustsso_subject_map_json": rows})
    app = create_app(cfg, status_verifier=AccessVerifier())  # type: ignore[arg-type]
    app.state.rustsso_client._http_client = httpx.Client(transport=httpx.MockTransport(lab.issuer))
    client = lab.sign_in(app)
    assert client.get(console.STATUS_API_PATH).status_code == 200

    store = app.state.auth_service.store
    original = store.employee_access
    disabled = type("Access", (), {"disabled": True})()
    store.employee_access = lambda *_: disabled
    assert client.get(console.STATUS_API_PATH).status_code == 401
    refused = client.get(CALLBACK, params=lab.begin(client))
    assert refused.status_code == 403 and len(lab.sessions()) == 1
    store.employee_access = original
    assert client.get(console.STATUS_API_PATH).status_code == 200

    cfg.knowgate_rustsso_console_enabled = False
    for path in (console.STATUS_PATH, console.STATUS_API_PATH, console.LOGIN_PATH):
        assert client.get(path).status_code == 404
    assert client.post(console.BACKCHANNEL_PATH, data={"logout_token": lab.logout_token()}).status_code == 404


def test_new_sign_in_replaces_the_previous_session(lab: Lab) -> None:
    rows = json.dumps([{**ROW, "tenant_id": TENANT}, {**ROW, "tenant_id": TENANT, "sub": OTHER_SUB, "user_id": "second"}])
    app = lab.app(knowgate_rustsso_subject_map_json=rows)
    client = lab.sign_in(app)
    first = client.cookies[console.SESSION_COOKIE]
    params = lab.begin(client)
    nonce = lab.admin.execute("SELECT nonce FROM public.rustsso_oidc_flows WHERE consumed_at IS NULL").fetchone()
    lab.issue(sub=OTHER_SUB, nonce=nonce["nonce"])  # type: ignore[index]
    assert client.get(CALLBACK, params=params).status_code == 302
    assert client.cookies[console.SESSION_COOKIE] != first
    # 다른 신원으로 바꿔 로그인해도 이 브라우저의 이전 세션은 남지 않는다.
    assert [(row["subject"], row["revoked_at"] is None) for row in lab.sessions()] == [(SUB, False), (OTHER_SUB, True)]


def test_backchannel_logout_revokes_the_session_once(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    app = lab.app()
    client, issuer_side = lab.sign_in(app), browser(app)

    def deliver(token: str, **kwargs: Any) -> httpx.Response:
        response = issuer_side.post(console.BACKCHANNEL_PATH, **{"data": {"logout_token": token}, **kwargs})
        assert_private(response)
        return response

    token = lab.logout_token()
    for bad in (
        deliver("not-a-token"),
        deliver(lab.logout_token(aud="another-client")),
        deliver(lab.logout_token(nonce="n")),
        deliver(Key("console-key").sign(logout_claims(), typ="logout+jwt")),
        deliver(token, data=None, json={"logout_token": token}),
        deliver(token, data={"logout_token": [token, token]}),
        deliver(token, data={"logout_token": "x" * 40_000}),
        issuer_side.post(console.BACKCHANNEL_PATH, params={"logout_token": token}),
    ):
        assert bad.status_code == 400 and bad.json() == {"error": "invalid_request"}
    assert deliver(lab.logout_token(sid="another-session")).status_code == 200
    assert client.get(console.STATUS_API_PATH).status_code == 200

    # 폐기에 실패하면 jti도 남지 않아, issuer가 다시 보낸 같은 토큰이 통한다.
    with monkeypatch.context() as patch:
        patch.setattr(PostgresRustSsoStore, "_revoke", lambda *_, **__: 1 / 0)
        assert deliver(token).status_code == 503
    assert deliver(token).status_code == 200
    assert client.get(console.STATUS_API_PATH).status_code == 401
    assert deliver(token).status_code == 400
    assert [row["revoke_reason"] for row in lab.sessions()] == ["backchannel_logout"]


def test_unreachable_issuer_is_reported_as_unavailable(lab: Lab) -> None:
    lab.issuer.overrides["openid-configuration"] = lab.issuer.overrides["jwks.json"] = httpx.ConnectError("down")
    app = lab.app()
    client = browser(app)
    refused = client.get(console.LOGIN_PATH)
    assert refused.status_code == 503 and "set-cookie" not in refused.headers
    assert client.post(console.BACKCHANNEL_PATH, data={"logout_token": lab.logout_token()}).status_code == 503
    client.headers["Cf-Access-Jwt-Assertion"] = CF_TOKEN
    assert client.get("/status").status_code == 200


def test_local_logout_needs_same_origin_and_the_session_token(lab: Lab) -> None:
    client = lab.sign_in(lab.app())
    token = csrf_of(client)
    session_id = client.cookies[console.SESSION_COOKIE]
    requests_before = len(lab.issuer.requests)
    for refused in (
        *(sign_out(client, token, origin) for origin in (None, "null", "https://evil.example.com", BASE_URL + ".evil.example")),
        *(sign_out(client, bad) for bad in ("", "0" * 64, "é")),
        sign_out(client, token, data={"csrf_token": [token, token]}),
        sign_out(client, token, data=None, json={"csrf_token": token}),
    ):
        assert refused.status_code == 403 and "set-cookie" not in refused.headers
        assert_private(refused)
    assert client.get(console.LOGOUT_PATH).status_code == 405
    assert client.get(console.STATUS_API_PATH).status_code == 200

    done = sign_out(client, token)
    assert done.status_code == 200
    assert done.json() == {"signed_out": True, "provider_logout_url": f"{ISSUER}/oauth2/logout"}
    assert "Max-Age=0" in cookies_of(done)[console.SESSION_COOKIE]
    assert_private(done)
    client.cookies.set(console.SESSION_COOKIE, session_id)
    assert client.get(console.STATUS_API_PATH).status_code == 401
    assert [row["revoke_reason"] for row in lab.sessions()] == ["local_logout"]
    assert len(lab.issuer.requests) == requests_before  # 로컬 로그아웃은 issuer 없이 끝난다


def test_generic_oidc_callback_is_untouched_without_the_flow_cookie(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    app, baseline = lab.app(**GENERIC_OIDC), make_app(lab.dsn, **GENERIC_OIDC)
    assert [route for route in route_list(app) if route[0] == CALLBACK] == [(CALLBACK, ("GET",))]
    seen: list[dict[str, Any]] = []

    def complete(**kwargs: Any) -> tuple[VerifiedOidcUser, str, str]:
        seen.append(kwargs)
        if kwargs["code"] != "good":
            raise OidcAuthError("OIDC state mismatch", status_code=400)
        return VerifiedOidcUser("owner@example.com", "subject", (), ("owner",)), "session", "/login"

    answers = []
    for target in (app, baseline):
        monkeypatch.setattr(target.state.oidc_service, "complete_callback", complete)
        client = browser(target)
        # 제공자를 고르려는 쿼리는 아무 영향이 없다.
        bad = client.get(CALLBACK, params={"code": "bad", "state": "s", "iss": ISSUER, "provider": "rustsso"})
        good = client.get(CALLBACK, params={"code": "good", "state": "s"})
        assert "__Host-knowgate-session" in cookies_of(good) and good.headers["location"] == "/login"
        answers.append([(r.status_code, r.text, sorted(set(r.headers) - {"set-cookie"}), sorted(cookies_of(r))) for r in (bad, good)])
    assert answers[0] == answers[1] and seen[:2] == seen[2:] and lab.issuer.requests == []

    # 흐름 쿠키가 있으면 실패하더라도 기존 처리기로 넘어가지 않는다.
    client.close()
    client = browser(app)
    client.cookies.set(console.FLOW_COOKIE, "unknown.flow", domain=urlsplit(BASE_URL).hostname or "", path="/")
    assert client.get(CALLBACK, params={"code": "good", "state": "s"}).status_code == 400
    assert len(seen) == 4
    assert client.get(CALLBACK, params={"code": "good", "state": "s"}).status_code == 302  # 쿠키가 지워진 뒤에는 기존 경로다


def test_secrets_stay_out_of_logs(lab: Lab, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG, logger="knowgate"):
        app = lab.app()
        client = lab.sign_in(app)
        params = lab.begin(client)
        client.get(CALLBACK, params={**params, "iss": "https://other.example.com"})
    assert "issuer_mismatch" in caplog.text
    hidden = [*params.values(), client.cookies[console.SESSION_COOKIE], lab.issuer.token_response["id_token"], "unused-refresh", SUB]
    assert not [value for value in hidden if value != ISSUER and value in caplog.text]
