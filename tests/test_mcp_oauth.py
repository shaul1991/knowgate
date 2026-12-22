"""Tests for opt-in, Fail-Closed MCP OAuth 2.1 (RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html as html_lib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.auth.mailer import EmailSender
from knowgate.auth.mcp_oauth import McpOAuthService, parse_oauth_clients
from knowgate.auth.oidc import pkce_s256_challenge
from knowgate.auth.policy import AuthPolicy
from knowgate.auth.service import EmailAuthService
from knowgate.auth.store import InMemoryAuthStore
from knowgate.auth.web import BROWSER_SESSION_COOKIE
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier

_ISSUER = "https://knowgate.example.com"
_RESOURCE = f"{_ISSUER}/mcp"
_REDIRECT_URI = "https://client.example.com/oauth/callback"
_CLIENT_ID = "remote-mcp-client"
_CLIENT_SECRET = "synthetic-client-secret-value-0001"
_SIGNING_SECRET = "synthetic-oauth-signing-secret-must-be-32-chars-min"
_STATIC_TOKEN = "tok_owner_synthetic_test_value_000001"
_ADMIN_TOKEN = "tok_admin_synthetic_test_value_000002"
_PEPPER = "synthetic-pepper-secret-value-32-chars-minimum"

_ENV_KEYS = (
    "KNOWGATE_ENV_FILE",
    "KNOWGATE_DEPLOYMENT",
    "KNOWGATE_AUTH_MODE",
    "KNOWGATE_API_TOKENS",
    "KNOWGATE_PUBLIC_BASE_URL",
    "KNOWGATE_MCP_ALLOWED_ORIGINS",
    "KNOWGATE_MCP_OAUTH_ENABLED",
    "KNOWGATE_MCP_OAUTH_ISSUER",
    "KNOWGATE_MCP_OAUTH_SIGNING_SECRET",
    "KNOWGATE_MCP_OAUTH_CLIENT_ID",
    "KNOWGATE_MCP_OAUTH_CLIENT_SECRET",
    "KNOWGATE_MCP_OAUTH_ALLOWED_REDIRECT_URIS",
    "KNOWGATE_MCP_OAUTH_CLIENTS_JSON",
    "KNOWGATE_MCP_OAUTH_SCOPES",
    "KNOWGATE_MCP_OAUTH_CODE_TTL_SECONDS",
    "KNOWGATE_MCP_OAUTH_ACCESS_TOKEN_TTL_SECONDS",
    "KNOWGATE_MCP_OAUTH_REFRESH_TOKEN_TTL_SECONDS",
)


class _DummySender(EmailSender):
    def send_login_code(self, to_email: str, subject: str, body: str) -> None:
        return None


class _MutableClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.current = start or datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current = self.current + timedelta(seconds=seconds)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _base_tokens() -> dict[str, dict[str, Any]]:
    return {
        _STATIC_TOKEN: {
            "user_id": "alice",
            "roles": ["dev_general"],
            "tenant_id": "acme",
        },
        _ADMIN_TOKEN: {
            "user_id": "sec_lead",
            "roles": ["dev_general", "sec_admin"],
            "tenant_id": "acme",
        },
    }


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        "knowgate_auth_mode": "token",
        "knowgate_api_tokens": json.dumps(_base_tokens()),
        "knowgate_default_tenant": "acme",
        "knowgate_default_workspace": "main",
        "knowgate_default_user": "alice",
        "knowgate_default_roles": "dev_general",
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


def _oauth_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "knowgate_mcp_oauth_enabled": True,
        "knowgate_mcp_oauth_issuer": _ISSUER,
        "knowgate_mcp_oauth_signing_secret": _SIGNING_SECRET,
        "knowgate_mcp_oauth_client_id": _CLIENT_ID,
        "knowgate_mcp_oauth_client_secret": _CLIENT_SECRET,
        "knowgate_mcp_oauth_allowed_redirect_uris": _REDIRECT_URI,
        "knowgate_mcp_oauth_scopes": "mcp:read mcp:write",
    }
    defaults.update(overrides)
    return _settings(**defaults)


def _seed_doc(app: FastAPI) -> str:
    doc, _ = app.state.knowledge_service.ingest_document(
        DocumentCreateRequest(
            title="ACME Runbook",
            content="# ACME\nError ERR_OAUTH_42 requires rotating credentials immediately.",
            tier=KnowledgeTier.COMPANY,
            tenant_id="acme",
            workspace_id="main",
            source_filename="runbook.md",
        )
    )
    return str(doc.id)


def _make_client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url=_ISSUER)


def _extract_csrf(html_body: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert match is not None, f"csrf_token input not found in:\n{html_body}"
    return html_lib.unescape(match.group(1))


def _extract_hidden_state(html_body: str) -> str | None:
    match = re.search(r'name="state"\s+value="([^"]*)"', html_body)
    return html_lib.unescape(match.group(1)) if match is not None else None


def _basic_header(client_id: str, client_secret: str) -> dict[str, str]:
    raw = f"{client_id}:{client_secret}".encode("utf-8")
    return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


def _complete_pkce_flow(
    client: TestClient,
    *,
    verifier: str = "a" * 48,
    scope: str | None = "mcp:read mcp:write",
    state: str = "state-xyz-123",
    approval_token: str | None = _STATIC_TOKEN,
    client_id: str = _CLIENT_ID,
    client_secret: str = _CLIENT_SECRET,
    redirect_uri: str = _REDIRECT_URI,
    auth_method: str = "basic",
    resource: str | None = _RESOURCE,
) -> dict[str, Any]:
    challenge = pkce_s256_challenge(verifier)
    params: dict[str, str] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if scope is not None:
        params["scope"] = scope
    if resource is not None:
        params["resource"] = resource

    get_resp = client.get("/oauth/authorize", params=params, follow_redirects=False)
    assert get_resp.status_code == 200, get_resp.text
    csrf_token = _extract_csrf(get_resp.text)
    hidden_state = _extract_hidden_state(get_resp.text)

    form_data: dict[str, str] = {"csrf_token": csrf_token, "action": "approve"}
    if hidden_state is not None:
        form_data["state"] = hidden_state
    if approval_token is not None:
        form_data["approval_token"] = approval_token

    post_resp = client.post("/oauth/authorize", data=form_data, follow_redirects=False)
    assert post_resp.status_code == 302, post_resp.text
    loc = urlsplit(post_resp.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == [state]
    code = qs["code"][0]

    token_form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    if resource is not None:
        token_form["resource"] = resource

    headers: dict[str, str] = {}
    if auth_method == "basic":
        headers.update(_basic_header(client_id, client_secret))
    else:
        token_form["client_id"] = client_id
        token_form["client_secret"] = client_secret

    tok_resp = client.post("/oauth/token", data=token_form, headers=headers)
    assert tok_resp.status_code == 200, tok_resp.text
    return tok_resp.json()


# ---------------------------------------------------------------------------
# 1. Fail-Closed Defaults & Misconfiguration Safety
# ---------------------------------------------------------------------------


def test_disabled_by_default_fail_closed_404_and_legacy_mcp_unchanged() -> None:
    app = create_app(_settings())
    _seed_doc(app)
    client = _make_client(app)

    assert app.state.mcp_oauth_service is None
    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
        "/oauth/authorize",
        "/oauth/style.css",
    ):
        assert client.get(path).status_code == 404, path
    assert client.post("/oauth/authorize").status_code == 404
    assert client.post("/oauth/token").status_code == 404

    unauth = client.post("/mcp", json=_rpc("tools/list"))
    assert unauth.status_code == 401
    assert unauth.headers["www-authenticate"] == 'Bearer realm="knowgate"'
    assert "resource_metadata" not in unauth.headers["www-authenticate"]

    ok = client.post("/mcp", json=_rpc("tools/list"), headers={"Authorization": f"Bearer {_STATIC_TOKEN}"})
    assert ok.status_code == 200


@pytest.mark.parametrize(
    "overrides",
    [
        {"knowgate_mcp_oauth_signing_secret": ""},
        {"knowgate_mcp_oauth_issuer": "", "knowgate_public_base_url": ""},
        {"knowgate_mcp_oauth_client_id": "", "knowgate_mcp_oauth_client_secret": "", "knowgate_mcp_oauth_allowed_redirect_uris": ""},
        {"knowgate_auth_mode": "demo", "knowgate_api_tokens": "{}"},
        {"knowgate_mcp_oauth_allowed_redirect_uris": "http://client.example.com/cb"},
        {"knowgate_mcp_oauth_allowed_redirect_uris": "https://client.example.com/*"},
        {"knowgate_mcp_oauth_clients_json": "{not-valid-json"},
        {"knowgate_deployment": "server", "knowgate_mcp_oauth_signing_secret": "too-short-secret"},
        {"knowgate_deployment": "server", "knowgate_mcp_oauth_issuer": "http://127.0.0.1:8000"},
    ],
)
def test_misconfigured_mcp_oauth_fails_closed_to_404(overrides: dict[str, Any]) -> None:
    app = create_app(_oauth_settings(**overrides))
    client = _make_client(app)
    assert app.state.mcp_oauth_service is None
    assert client.get("/.well-known/oauth-protected-resource").status_code == 404
    assert client.get("/.well-known/oauth-authorization-server").status_code == 404
    assert client.get("/oauth/authorize").status_code == 404
    assert client.post("/oauth/token").status_code == 404


# ---------------------------------------------------------------------------
# 2. Full End-to-End OAuth 2.1 PKCE S256 + Discovery + Refresh Flow
# ---------------------------------------------------------------------------


def test_full_oauth21_pkce_s256_flow_and_activity_tracking() -> None:
    app = create_app(_oauth_settings())
    _seed_doc(app)
    client = _make_client(app)

    # 1) Unauthenticated /mcp returns 401 with RFC 9728 resource_metadata pointer.
    unauth = client.post("/mcp", json=_rpc("tools/list"))
    assert unauth.status_code == 401
    assert unauth.headers["www-authenticate"] == (
        f'Bearer realm="knowgate", resource_metadata="{_ISSUER}/.well-known/oauth-protected-resource"'
    )
    # Even malformed body without auth returns 401 discovery header before 422.
    malformed = client.post("/mcp", content="not-json", headers={"Content-Type": "application/json"})
    assert malformed.status_code == 401
    assert f'resource_metadata="{_ISSUER}/.well-known/oauth-protected-resource"' in malformed.headers["www-authenticate"]

    # 2) RFC 9728 protected resource metadata (both root and /mcp sub-path).
    for pr_path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        pr = client.get(pr_path)
        assert pr.status_code == 200
        body = pr.json()
        assert body["resource"] == _RESOURCE
        assert body["authorization_servers"] == [_ISSUER]
        assert body["bearer_methods_supported"] == ["header"]
        assert body["scopes_supported"] == ["mcp:read", "mcp:write"]

    # 3) RFC 8414 authorization server metadata.
    as_meta = client.get("/.well-known/oauth-authorization-server")
    assert as_meta.status_code == 200
    meta = as_meta.json()
    assert meta["issuer"] == _ISSUER
    assert meta["authorization_endpoint"] == f"{_ISSUER}/oauth/authorize"
    assert meta["token_endpoint"] == f"{_ISSUER}/oauth/token"
    assert meta["response_types_supported"] == ["code"]
    assert meta["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["token_endpoint_auth_methods_supported"] == ["client_secret_basic", "client_secret_post"]
    assert meta["scopes_supported"] == ["mcp:read", "mcp:write"]

    # 4) Authorize + consent + CSRF -> token exchange via client_secret_basic.
    tokens = _complete_pkce_flow(client, auth_method="basic")
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 3600
    assert tokens["scope"] == "mcp:read mcp:write"
    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    # 5) Use OAuth access token on /mcp (server-to-server client omitting Origin header).
    init_resp = client.post(
        "/mcp",
        json=_rpc("initialize", {"protocolVersion": "2025-11-25", "clientInfo": {"name": "remote-ai", "version": "1.0"}}),
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert init_resp.status_code == 200
    assert init_resp.json()["result"]["serverInfo"]["name"] == "knowgate-mcp"

    ask_resp = client.post(
        "/mcp",
        json=_rpc("tools/call", {"name": "ask_knowgate", "arguments": {"query": "What does ERR_OAUTH_42 require?"}}),
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert ask_resp.status_code == 200
    ask_payload = json.loads(ask_resp.json()["result"]["content"][0]["text"])
    assert ask_payload["abstained"] is False
    assert "ERR_OAUTH_42" in ask_payload["answer"]

    # Activity store tracks OAuth client cleanly with oauth:<client_id> label.
    clients_summary = app.state.activity_store.summarize_clients("acme")
    assert any(c["client_id"] == f"oauth:{_CLIENT_ID}" and c["labeled"] is True for c in clients_summary)

    # 6) Refresh token works repeatedly across refreshes for long-lived connectors.
    ref1 = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token},
        headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
    )
    assert ref1.status_code == 200, ref1.text
    ref1_body = ref1.json()
    assert ref1_body["access_token"] != access_token
    assert ref1_body["refresh_token"]

    # Original refresh token still works if client retries, and new refresh token also works.
    ref2 = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": _CLIENT_ID,
            "client_secret": _CLIENT_SECRET,
        },
    )
    assert ref2.status_code == 200, ref2.text

    refreshed_call = client.post(
        "/mcp",
        json=_rpc("tools/list"),
        headers={"Authorization": f"Bearer {ref1_body['access_token']}"},
    )
    assert refreshed_call.status_code == 200

    # 7) Existing static Bearer token continues working alongside OAuth.
    legacy = client.post(
        "/mcp",
        json=_rpc("tools/list"),
        headers={"Authorization": f"Bearer {_STATIC_TOKEN}"},
    )
    assert legacy.status_code == 200


def test_client_secret_post_and_multi_client_json() -> None:
    clients_json = json.dumps(
        {
            "claude-web": {
                "client_secret": "synthetic-claude-secret-0001",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "name": "Claude Web",
                "allowed_scopes": ["mcp:read"],
                "allowed_workspaces": ["main"],
            }
        }
    )
    app = create_app(_oauth_settings(knowgate_mcp_oauth_clients_json=clients_json))
    _seed_doc(app)
    client = _make_client(app)

    tokens = _complete_pkce_flow(
        client,
        client_id="claude-web",
        client_secret="synthetic-claude-secret-0001",
        redirect_uri="https://claude.ai/api/mcp/auth_callback",
        scope=None,  # defaults to client's allowed_scopes = ["mcp:read"]
        auth_method="post",
    )
    assert tokens["scope"] == "mcp:read"

    # Read tool succeeds on allowed workspace "main".
    ok = client.post(
        "/mcp",
        json=_rpc("tools/call", {"name": "list_knowgate_documents", "arguments": {"workspace_id": "main"}}),
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert ok.status_code == 200
    assert ok.json()["result"]["isError"] is False

    # Disallowed workspace is blocked by client allowed_workspaces restriction.
    ws_denied = client.post(
        "/mcp",
        json=_rpc("tools/call", {"name": "list_knowgate_documents", "arguments": {"workspace_id": "other"}}),
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert ws_denied.status_code == 200
    assert ws_denied.json()["result"]["isError"] is True
    assert "denied" in ws_denied.json()["result"]["content"][0]["text"].lower()


# ---------------------------------------------------------------------------
# 3. Scope Enforcement, Audience Isolation & Session Reuse
# ---------------------------------------------------------------------------


def test_scope_enforcement_and_audience_isolation() -> None:
    app = create_app(_oauth_settings())
    doc_id = _seed_doc(app)
    client = _make_client(app)

    # Read-only OAuth token approved by admin user.
    ro_tokens = _complete_pkce_flow(client, scope="mcp:read", approval_token=_ADMIN_TOKEN)
    ro_headers = {"Authorization": f"Bearer {ro_tokens['access_token']}"}

    # Read tool succeeds.
    assert client.post("/mcp", json=_rpc("tools/call", {"name": "list_knowgate_documents", "arguments": {}}), headers=ro_headers).status_code == 200

    # Write tool is rejected with 403 insufficient_scope.
    write_resp = client.post(
        "/mcp",
        json=_rpc("tools/call", {"name": "verify_knowgate_document", "arguments": {"document_id": doc_id}}),
        headers=ro_headers,
    )
    assert write_resp.status_code == 403
    assert 'error="insufficient_scope"' in write_resp.headers["www-authenticate"]
    assert 'scope="mcp:write"' in write_resp.headers["www-authenticate"]

    # Read+write OAuth token can execute write tool.
    rw_tokens = _complete_pkce_flow(client, scope="mcp:read mcp:write", approval_token=_ADMIN_TOKEN)
    rw_resp = client.post(
        "/mcp",
        json=_rpc("tools/call", {"name": "verify_knowgate_document", "arguments": {"document_id": doc_id}}),
        headers={"Authorization": f"Bearer {rw_tokens['access_token']}"},
    )
    assert rw_resp.status_code == 200
    assert rw_resp.json()["result"]["isError"] is False

    # Audience isolation: MCP OAuth access token MUST NOT be accepted on REST /api/v1/* endpoints.
    rest_resp = client.get("/api/v1/documents", headers={"Authorization": f"Bearer {rw_tokens['access_token']}"})
    assert rest_resp.status_code == 401

    # Refresh token MUST NOT be accepted as a Bearer access token on /mcp.
    refresh_as_access = client.post(
        "/mcp",
        json=_rpc("tools/list"),
        headers={"Authorization": f"Bearer {rw_tokens['refresh_token']}"},
    )
    assert refresh_as_access.status_code == 401


def test_browser_session_approval_and_disabled_employee_revocation() -> None:
    clock = _MutableClock()
    store = InMemoryAuthStore()
    auth_svc = EmailAuthService(
        store=store,
        sender=_DummySender(),
        policy=AuthPolicy(
            allowed_domains=frozenset({"example.com"}),
            token_roles=("dev_general",),
            tenant_id="acme",
        ),
        pepper=_PEPPER,
        clock=clock,
    )
    app = create_app(
        _oauth_settings(
            knowgate_auth_email_enabled=True,
            knowgate_auth_email_domains="example.com",
            knowgate_auth_pepper=_PEPPER,
            knowgate_smtp_host="smtp.example.com",
            knowgate_smtp_from="noreply@example.com",
            knowgate_public_base_url=_ISSUER,
        ),
        email_auth=auth_svc,
    )
    app.state.mcp_oauth_service._clock = clock
    _seed_doc(app)

    # Establish a verified browser session cookie (as created by OIDC/email login).
    managed = auth_svc.open_manage_session("alice@example.com", now=clock(), authenticated_at=clock())
    browser_sess = auth_svc.open_browser_session(managed, None)
    assert browser_sess is not None

    client = _make_client(app)
    client.cookies.set(BROWSER_SESSION_COOKIE, browser_sess.session)

    # Approve without approval_token (reuses verified browser session).
    tokens = _complete_pkce_flow(client, approval_token=None)
    ok = client.post(
        "/mcp",
        json=_rpc("tools/list"),
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert ok.status_code == 200

    # Disabling the employee immediately blocks both /mcp access and refresh_token exchange.
    store.set_employee_disabled("acme", "alice@example.com", disabled=True, now=clock(), actor="sec_admin")
    revoked_mcp = client.post(
        "/mcp",
        json=_rpc("tools/list"),
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert revoked_mcp.status_code == 401

    revoked_refresh = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
    )
    assert revoked_refresh.status_code == 400
    assert revoked_refresh.json()["error"] == "invalid_grant"


# ---------------------------------------------------------------------------
# 4. Security Negative Tests
# ---------------------------------------------------------------------------


def test_pkce_s256_mandatory_and_invalid_authorize_params() -> None:
    app = create_app(_oauth_settings())
    client = _make_client(app)
    challenge = pkce_s256_challenge("v" * 48)

    # Unknown client_id or untrusted redirect_uri MUST NOT redirect (direct 400).
    bad_client = client.get(
        "/oauth/authorize",
        params={
            "client_id": "unknown",
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert bad_client.status_code == 400

    bad_redir = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": "https://evil.example.com/steal",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert bad_redir.status_code == 400

    # PKCE plain rejected via error redirect to verified redirect_uri.
    plain = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "plain",
            "state": "st1",
        },
        follow_redirects=False,
    )
    assert plain.status_code == 302
    qs = parse_qs(urlsplit(plain.headers["location"]).query)
    assert qs["error"] == ["invalid_request"]
    assert qs["state"] == ["st1"]

    # Missing code_challenge rejected.
    missing_cc = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert missing_cc.status_code == 302
    assert parse_qs(urlsplit(missing_cc.headers["location"]).query)["error"] == ["invalid_request"]

    # Wrong RFC 8707 resource rejected with invalid_target.
    wrong_res = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "https://other.example.com/mcp",
        },
        follow_redirects=False,
    )
    assert wrong_res.status_code == 302
    assert parse_qs(urlsplit(wrong_res.headers["location"]).query)["error"] == ["invalid_target"]

    # Unsupported scope rejected with invalid_scope.
    bad_scope = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:read sec_admin",
        },
        follow_redirects=False,
    )
    assert bad_scope.status_code == 302
    assert parse_qs(urlsplit(bad_scope.headers["location"]).query)["error"] == ["invalid_scope"]


def test_consent_csrf_deny_and_csp_headers() -> None:
    app = create_app(_oauth_settings())
    client = _make_client(app)
    challenge = pkce_s256_challenge("c" * 48)
    params = {
        "client_id": _CLIENT_ID,
        "redirect_uri": _REDIRECT_URI,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st-deny",
    }

    get_resp = client.get("/oauth/authorize", params=params)
    assert get_resp.status_code == 200
    assert "frame-ancestors 'none'" in get_resp.headers["content-security-policy"]
    assert "form-action 'self' https:" in get_resp.headers["content-security-policy"]
    assert get_resp.headers["referrer-policy"] == "same-origin"
    assert '<meta name="referrer" content="same-origin">' in get_resp.text
    assert get_resp.headers["cache-control"] == "no-store"
    csrf_token = _extract_csrf(get_resp.text)

    # CSRF mismatch rejected with 400.
    bad_csrf = client.post(
        "/oauth/authorize",
        data={"csrf_token": "wrong-csrf", "action": "approve", "approval_token": _STATIC_TOKEN},
        follow_redirects=False,
    )
    assert bad_csrf.status_code == 400

    # Origin: null (e.g. sandboxed iframe / opaque origin) is still rejected with 403.
    get_resp_null = client.get("/oauth/authorize", params=params)
    null_origin = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": _extract_csrf(get_resp_null.text),
            "state": _extract_hidden_state(get_resp_null.text) or "",
            "action": "approve",
            "approval_token": _STATIC_TOKEN,
        },
        headers={"Origin": "null"},
        follow_redirects=False,
    )
    assert null_origin.status_code == 403

    # Cross-site Sec-Fetch-Site rejected with 403.
    get_resp2 = client.get("/oauth/authorize", params=params)
    csrf2 = _extract_csrf(get_resp2.text)
    cross_site = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf2, "action": "approve", "approval_token": _STATIC_TOKEN},
        headers={"Sec-Fetch-Site": "cross-site"},
        follow_redirects=False,
    )
    assert cross_site.status_code == 403

    # Deny redirects back with access_denied, state, and Referrer-Policy: no-referrer.
    get_resp3 = client.get("/oauth/authorize", params=params)
    csrf3 = _extract_csrf(get_resp3.text)
    deny = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf3, "state": _extract_hidden_state(get_resp3.text) or "", "action": "deny"},
        headers={"Origin": _ISSUER},
        follow_redirects=False,
    )
    assert deny.status_code == 302
    assert deny.headers["referrer-policy"] == "no-referrer"
    qs = parse_qs(urlsplit(deny.headers["location"]).query)
    assert qs["error"] == ["access_denied"]
    assert qs["state"] == ["st-deny"]


def test_consent_csp_loopback_pinning_and_approval_redirect_no_referrer() -> None:
    loopback_uri = "http://127.0.0.1:6274/oauth/callback"
    app = create_app(
        _oauth_settings(
            knowgate_mcp_oauth_allowed_redirect_uris=f"{_REDIRECT_URI},{loopback_uri}",
        )
    )
    client = _make_client(app)
    challenge = pkce_s256_challenge("l" * 48)

    # Loopback HTTP redirect_uri pins form-action strictly to its exact origin (not http:).
    lb_get = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": loopback_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st-loopback",
        },
        follow_redirects=False,
    )
    assert lb_get.status_code == 200
    assert lb_get.headers["referrer-policy"] == "same-origin"
    assert "form-action 'self' http://127.0.0.1:6274;" in lb_get.headers["content-security-policy"]

    # Approval 302 redirect keeps Referrer-Policy: no-referrer so code/state never leak.
    lb_post = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": _extract_csrf(lb_get.text),
            "state": _extract_hidden_state(lb_get.text) or "",
            "action": "approve",
            "approval_token": _STATIC_TOKEN,
        },
        headers={"Origin": _ISSUER},
        follow_redirects=False,
    )
    assert lb_post.status_code == 302
    assert lb_post.headers["referrer-policy"] == "no-referrer"
    assert lb_post.headers["location"].startswith(f"{loopback_uri}?")


def test_token_exchange_security_negatives_and_expiry(caplog: pytest.LogCaptureFixture) -> None:
    clock = _MutableClock()
    app = create_app(_oauth_settings(knowgate_mcp_oauth_code_ttl_seconds=60, knowgate_mcp_oauth_access_token_ttl_seconds=120))
    app.state.mcp_oauth_service._clock = clock
    client = _make_client(app)

    verifier = "k" * 50
    challenge = pkce_s256_challenge(verifier)

    def _issue_code() -> str:
        r1 = client.get(
            "/oauth/authorize",
            params={
                "client_id": _CLIENT_ID,
                "redirect_uri": _REDIRECT_URI,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        csrf = _extract_csrf(r1.text)
        r2 = client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf, "action": "approve", "approval_token": _STATIC_TOKEN},
            follow_redirects=False,
        )
        return parse_qs(urlsplit(r2.headers["location"]).query)["code"][0]

    with caplog.at_level(logging.DEBUG, logger="knowgate.auth.mcp_oauth"):
        # 1) Wrong client_secret rejected with 401 invalid_client.
        code1 = _issue_code()
        wrong_sec = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code1, "redirect_uri": _REDIRECT_URI, "code_verifier": verifier},
            headers=_basic_header(_CLIENT_ID, "wrong-secret-value"),
        )
        assert wrong_sec.status_code == 401
        assert wrong_sec.json()["error"] == "invalid_client"

        # Dual auth methods (Basic + Post secret) rejected with 400 invalid_request.
        dual = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code1,
                "redirect_uri": _REDIRECT_URI,
                "code_verifier": verifier,
                "client_secret": _CLIENT_SECRET,
            },
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert dual.status_code == 400
        assert dual.json()["error"] == "invalid_request"

        # 2) Wrong PKCE verifier rejected AND burns the single-use code!
        wrong_pkce = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code1, "redirect_uri": _REDIRECT_URI, "code_verifier": "z" * 50},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert wrong_pkce.status_code == 400
        assert wrong_pkce.json()["error"] == "invalid_grant"

        # Retrying with the real verifier now fails because code1 was burned.
        replay_after_fail = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code1, "redirect_uri": _REDIRECT_URI, "code_verifier": verifier},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert replay_after_fail.status_code == 400
        assert replay_after_fail.json()["error"] == "invalid_grant"

        # 3) Mismatched redirect_uri rejected.
        code2 = _issue_code()
        bad_redir = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code2,
                "redirect_uri": "https://other.example.com/cb",
                "code_verifier": verifier,
            },
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert bad_redir.status_code == 400
        assert bad_redir.json()["error"] == "invalid_grant"

        # 4) Expired authorization code rejected.
        code3 = _issue_code()
        clock.advance(61)
        expired_code = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code3, "redirect_uri": _REDIRECT_URI, "code_verifier": verifier},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert expired_code.status_code == 400
        assert expired_code.json()["error"] == "invalid_grant"

        # 5) Successful exchange + code replay rejected.
        code4 = _issue_code()
        ok_tok = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code4, "redirect_uri": _REDIRECT_URI, "code_verifier": verifier},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert ok_tok.status_code == 200
        access_token = ok_tok.json()["access_token"]
        refresh_token = ok_tok.json()["refresh_token"]

        replay = client.post(
            "/oauth/token",
            data={"grant_type": "authorization_code", "code": code4, "redirect_uri": _REDIRECT_URI, "code_verifier": verifier},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"

        # 6) Scope escalation on refresh rejected.
        esc = client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token, "scope": "mcp:read sec_admin"},
            headers=_basic_header(_CLIENT_ID, _CLIENT_SECRET),
        )
        assert esc.status_code == 400
        assert esc.json()["error"] == "invalid_scope"

        # 7) Expired access token rejected on /mcp.
        clock.advance(150)
        exp_mcp = client.post("/mcp", json=_rpc("tools/list"), headers={"Authorization": f"Bearer {access_token}"})
        assert exp_mcp.status_code == 401
        assert 'error="invalid_token"' in exp_mcp.headers["www-authenticate"]
        assert f'resource_metadata="{_ISSUER}/.well-known/oauth-protected-resource"' in exp_mcp.headers["www-authenticate"]

        # 8) Wrong aud JWT signed with same derived key is rejected on /mcp.
        access_key = hmac.new(_SIGNING_SECRET.encode("utf-8"), b"knowgate-mcp-oauth-access-v1", hashlib.sha256).digest()
        wrong_aud_jwt = jwt.encode(
            {
                "iss": _ISSUER,
                "sub": "alice",
                "aud": "https://other.example.com/mcp",
                "client_id": _CLIENT_ID,
                "tenant_id": "acme",
                "scope": "mcp:read",
                "typ": "mcp_access",
                "iat": int(clock().timestamp()),
                "exp": int(clock().timestamp()) + 3600,
            },
            access_key,
            algorithm="HS256",
        )
        assert client.post("/mcp", json=_rpc("tools/list"), headers={"Authorization": f"Bearer {wrong_aud_jwt}"}).status_code == 401

        # 9) Secret masking check: none of the secrets/codes/tokens appear in logs.
        all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        for sensitive in (_CLIENT_SECRET, _SIGNING_SECRET, _STATIC_TOKEN, verifier, code1, code4, access_token, refresh_token):
            assert sensitive not in all_logs


def test_mcp_origin_guard_preserved_with_oauth_tokens() -> None:
    app = create_app(_oauth_settings(knowgate_mcp_allowed_origins="https://allowed.example.com"))
    client = _make_client(app)
    tokens = _complete_pkce_flow(client)
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}

    # No Origin header (server-to-server remote AI client): allowed.
    assert client.post("/mcp", json=_rpc("ping"), headers=bearer).status_code == 200
    # Allowed Origin: allowed.
    assert client.post("/mcp", json=_rpc("ping"), headers={**bearer, "Origin": "https://allowed.example.com"}).status_code == 200
    # Untrusted Origin (DNS rebinding attempt): blocked 403 even with valid OAuth token.
    assert client.post("/mcp", json=_rpc("ping"), headers={**bearer, "Origin": "https://evil.example.com"}).status_code == 403


def test_invalid_approval_token_does_not_echo_secret() -> None:
    app = create_app(_oauth_settings())
    client = _make_client(app)
    challenge = pkce_s256_challenge("m" * 48)
    get_resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    csrf = _extract_csrf(get_resp.text)
    bad_secret = "tok_invalid_secret_should_never_be_echoed_9999"
    post_resp = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf, "action": "approve", "approval_token": bad_secret},
        follow_redirects=False,
    )
    assert post_resp.status_code == 401
    assert bad_secret not in post_resp.text


def test_parse_oauth_clients_supports_list_format_and_masks_repr() -> None:
    clients = parse_oauth_clients(
        clients_json=json.dumps(
            [
                {
                    "client_id": "gemini-app",
                    "client_secret": "synthetic-gemini-secret-1234",
                    "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                    "name": "Gemini",
                }
            ]
        ),
        supported_scopes=("mcp:read", "mcp:write"),
        is_server=True,
    )
    assert "gemini-app" in clients
    assert "synthetic-gemini-secret-1234" not in repr(clients["gemini-app"])
    svc = McpOAuthService(
        issuer=_ISSUER,
        signing_secret=_SIGNING_SECRET,
        clients=clients,
        is_server=True,
    )
    assert _SIGNING_SECRET not in repr(svc)


def test_cross_client_grant_isolation_and_plus_in_basic_secret() -> None:
    plus_secret = "synthetic+base64+secret/value=="
    clients_json = json.dumps(
        {
            "client-a": {
                "client_secret": plus_secret,
                "redirect_uris": ["https://a.example.com/cb"],
            },
            "client-b": {
                "client_secret": "synthetic-client-b-secret-0002",
                "redirect_uris": ["https://b.example.com/cb"],
            },
        }
    )
    app = create_app(
        _oauth_settings(
            knowgate_mcp_oauth_client_id="",
            knowgate_mcp_oauth_client_secret="",
            knowgate_mcp_oauth_allowed_redirect_uris="",
            knowgate_mcp_oauth_clients_json=clients_json,
        )
    )
    client = _make_client(app)

    # client-a completes flow using Basic auth with raw '+' in client_secret.
    tokens_a = _complete_pkce_flow(
        client,
        client_id="client-a",
        client_secret=plus_secret,
        redirect_uri="https://a.example.com/cb",
        auth_method="basic",
    )
    assert tokens_a["access_token"]

    # client-b MUST NOT be able to exchange client-a's refresh_token.
    stolen_refresh = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens_a["refresh_token"]},
        headers=_basic_header("client-b", "synthetic-client-b-secret-0002"),
    )
    assert stolen_refresh.status_code == 400
    assert stolen_refresh.json()["error"] == "invalid_grant"


@pytest.mark.parametrize("state_len", [1024, 2048])
def test_long_oauth_state_succeeds_and_keeps_consent_cookie_under_4096_bytes(state_len: int) -> None:
    app = create_app(_oauth_settings())
    client = _make_client(app)
    verifier = "s" * 48
    challenge = pkce_s256_challenge(verifier)
    # Mix URL-safe & base64-like characters similar to encrypted OAuth state tokens.
    pattern = "AbCd0123+/_=-"
    long_state = (pattern * ((state_len // len(pattern)) + 1))[:state_len]
    assert len(long_state) == state_len

    get_resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": long_state,
            "scope": "mcp:read",
        },
        follow_redirects=False,
    )
    assert get_resp.status_code == 200, get_resp.text
    csrf_cookie_val = client.cookies.get(app.state.mcp_oauth_service.csrf_cookie_name)
    assert csrf_cookie_val is not None
    # Signed consent cookie binds state by SHA-256 hash so it stays safely under the 4096-byte browser cap.
    assert len(csrf_cookie_val) < 2048

    csrf_token = _extract_csrf(get_resp.text)
    hidden_state = _extract_hidden_state(get_resp.text)
    assert hidden_state == long_state

    # Tampering with the hidden state field must fail closed with 400.
    tampered = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf_token,
            "state": long_state[:-1] + ("X" if long_state[-1] != "X" else "Y"),
            "action": "approve",
            "approval_token": _STATIC_TOKEN,
        },
        follow_redirects=False,
    )
    assert tampered.status_code == 400

    # Fresh GET + untampered POST succeeds and preserves the exact long state in the redirect.
    get_resp2 = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": long_state,
            "scope": "mcp:read",
        },
        follow_redirects=False,
    )
    assert get_resp2.status_code == 200
    post_resp = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": _extract_csrf(get_resp2.text),
            "state": _extract_hidden_state(get_resp2.text) or "",
            "action": "approve",
            "approval_token": _STATIC_TOKEN,
        },
        follow_redirects=False,
    )
    assert post_resp.status_code == 302, post_resp.text
    qs = parse_qs(urlsplit(post_resp.headers["location"]).query)
    assert qs["state"] == [long_state]
    assert qs["code"][0]


def test_oauth_state_over_2048_chars_is_rejected() -> None:
    app = create_app(_oauth_settings())
    client = _make_client(app)
    challenge = pkce_s256_challenge("t" * 48)
    oversized_state = "x" * 2049

    resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": oversized_state,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    qs = parse_qs(urlsplit(resp.headers["location"]).query)
    assert qs["error"] == ["invalid_request"]
    assert "state" not in qs


def test_oidc_login_link_preserved_for_long_oauth_state() -> None:
    app = create_app(
        _oauth_settings(
            knowgate_auth_pepper=_PEPPER,
            knowgate_auth_oidc_enabled=True,
            knowgate_auth_oidc_provider_name="Corp SSO",
            knowgate_auth_oidc_issuer="https://idp.example.com",
            knowgate_auth_oidc_client_id="oidc-client",
            knowgate_auth_oidc_client_secret="oidc-secret",
            knowgate_auth_oidc_authorize_url="https://idp.example.com/authorize",
            knowgate_auth_oidc_token_url="https://idp.example.com/token",
            knowgate_auth_oidc_jwks_url="https://idp.example.com/jwks",
            knowgate_public_base_url=_ISSUER,
        )
    )
    client = _make_client(app)
    long_state = "s" * 1024
    resp = client.get(
        "/oauth/authorize",
        params={
            "client_id": _CLIENT_ID,
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": pkce_s256_challenge("o" * 48),
            "code_challenge_method": "S256",
            "state": long_state,
        },
    )
    assert resp.status_code == 200
    assert "/auth/oidc/login?purpose=session&amp;next=" in resp.text
    # Ensure OidcSsoService can round-trip the flow cookie carrying this long next path.
    oidc_svc = app.state.oidc_service
    _, flow_cookie = oidc_svc.build_authorize_redirect(
        purpose="session",
        next_path=f"/oauth/authorize?client_id={_CLIENT_ID}&state={long_state}",
    )
    assert len(flow_cookie) < 4096
    decoded = oidc_svc._decode_flow_cookie(flow_cookie)
    assert long_state in decoded["next"]


