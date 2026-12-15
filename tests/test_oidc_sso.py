from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.auth.oidc import map_groups_to_roles, parse_oidc_group_roles, pkce_s256_challenge, safe_next_path
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier


def _gen_rsa_jwk(kid: str) -> tuple[rsa.RSAPrivateKey, dict]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, jwk


def _sign_id_token(
    priv: rsa.RSAPrivateKey,
    *,
    kid: str,
    iss: str,
    aud: str | list[str],
    nonce: str,
    email: str = "alice@example.com",
    email_verified: object = True,
    groups: list[str] | None = None,
    azp: str | None = None,
    exp_offset_sec: int = 300,
) -> str:
    now = datetime.now(timezone.utc)
    claims: dict = {
        "iss": iss,
        "sub": "oidc-sub-12345",
        "aud": aud,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=exp_offset_sec)).timestamp()),
        "nonce": nonce,
        "email": email,
        "email_verified": email_verified,
    }
    if groups is not None:
        claims["groups"] = groups
    if azp is not None:
        claims["azp"] = azp
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": kid})


def test_oidc_helpers_open_redirect_and_privileged_role_stripping() -> None:
    assert safe_next_path("/login") == "/login"
    assert safe_next_path("/evaluation?tab=1") == "/evaluation?tab=1"
    for bad in ("https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)", "/ok\r\nSet-Cookie: a=1"):
        assert safe_next_path(bad) == "/login"

    gmap = parse_oidc_group_roles(json.dumps({"eng-oncall": ["ops_oncall", "sec_admin"], "admins": ["sec_admin", "admin"]}))
    assert gmap["eng-oncall"] == ("ops_oncall",)
    assert gmap["admins"] == ()
    roles = map_groups_to_roles(["ENG-ONCALL", "admins"], gmap, ("dev_general",))
    assert roles == ("dev_general", "ops_oncall")


def test_oidc_routes_fail_closed_404_when_disabled_or_misconfigured() -> None:
    app_off = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
        )
    )
    c_off = TestClient(app_off)
    assert c_off.get("/auth/oidc/login").status_code == 404
    assert c_off.get("/auth/oidc/callback").status_code == 404

    # 활성화됐지만 비HTTPS issuer / SSRF 루프백 issuer / 잘못된 JSON -> 모두 404 fail-closed
    base_cfg: dict = dict(
        _env_file=None,
        knowgate_deployment="local",
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auto_seed=False,
        knowgate_auth_pepper="pepper_test_secret_value_at_least_32_chars_long",
        knowgate_auth_oidc_enabled=True,
        knowgate_auth_oidc_issuer="https://idp.example.com",
        knowgate_auth_oidc_client_id="kg-client-1",
        knowgate_auth_oidc_client_secret="kg-client-secret-1",
        knowgate_auth_oidc_redirect_uri="https://knowgate.example.com/auth/oidc/callback",
    )
    for bad_kwargs in (
        {"knowgate_auth_oidc_issuer": "http://idp.example.com"},
        {"knowgate_auth_oidc_issuer": "https://127.0.0.1/oauth2"},
        {"knowgate_auth_oidc_group_roles_json": "{broken"},
        {"knowgate_auth_oidc_client_secret": ""},
    ):
        app_bad = create_app(Settings(**(base_cfg | bad_kwargs)))
        c_bad = TestClient(app_bad)
        assert c_bad.get("/auth/oidc/login").status_code == 404
        assert c_bad.get("/auth/oidc/callback").status_code == 404
        assert app_bad.state.auth_service is None


def test_oidc_full_pkce_jwks_group_roles_token_and_security_rejections() -> None:
    issuer = "https://idp.example.com"
    client_id = "knowgate-oidc-client"
    client_secret = "knowgate-oidc-secret"
    priv1, jwk1 = _gen_rsa_jwk("kid-idp-1")
    priv2, jwk2 = _gen_rsa_jwk("kid-idp-2")

    idp_state: dict = {
        "jwks": [jwk1],
        "expected_challenge": "",
        "next_id_token": "",
        "discovery_issuer": issuer,
    }

    def _idp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": idp_state["discovery_issuer"],
                    "authorization_endpoint": f"{issuer}/oauth2/authorize",
                    "token_endpoint": f"{issuer}/oauth2/token",
                    "jwks_uri": f"{issuer}/.well-known/jwks.json",
                },
            )
        if req.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": list(idp_state["jwks"])})
        if req.url.path == "/oauth2/token":
            form = parse_qs(req.content.decode("utf-8"))
            verifier = (form.get("code_verifier") or [""])[0]
            assert pkce_s256_challenge(verifier) == idp_state["expected_challenge"]
            assert (form.get("client_id") or [""])[0] == client_id
            assert (form.get("client_secret") or [""])[0] == client_secret
            return httpx.Response(200, json={"access_token": "idp-at", "id_token": idp_state["next_id_token"]})
        return httpx.Response(404)

    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_auth_mode="token",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            knowgate_auth_pepper="pepper_test_secret_value_at_least_32_chars_long",
            knowgate_auth_email_domains="example.com",
            knowgate_auth_token_roles="dev_general",
            knowgate_public_base_url="https://knowgate.example.com",
            knowgate_auth_oidc_enabled=True,
            knowgate_auth_oidc_provider_name="Okta SSO",
            knowgate_auth_oidc_issuer=issuer,
            knowgate_auth_oidc_client_id=client_id,
            knowgate_auth_oidc_client_secret=client_secret,
            knowgate_auth_oidc_group_roles_json=json.dumps(
                {"eng-oncall": ["ops_oncall", "sec_admin"]}  # sec_admin은 자동 제거됨
            ),
        )
    )
    app.state.oidc_service._http_client = httpx.Client(transport=httpx.MockTransport(_idp_handler))
    app.state.oidc_service.min_refresh_interval_seconds = 0.0

    # ops_oncall 제한 문서 등록
    app.state.knowledge_service.ingest_document(
        DocumentCreateRequest(
            title="정산 복구 런북",
            content="# 정산 복구\nOIDC_OPS_SECRET_7741 온콜 전용 복구 절차입니다.",
            tier=KnowledgeTier.GROUP,
            owner_id="system",
            allowed_roles=["ops_oncall"],
            workspace_id="eng-ops",
            tenant_id="default",
            source_filename="ops_runbook.md",
        )
    )

    client = TestClient(app, base_url="https://knowgate.example.com")

    # 0) OIDC 단독 모드(email auth 꺼짐)에서도 /login이 200으로 SSO 버튼을 렌더링한다
    r_sso_page = client.get("/login")
    assert r_sso_page.status_code == 200
    assert "/auth/oidc/login" in r_sso_page.text
    assert "Okta SSO" in r_sso_page.text

    # 1) 세션 로그인 플로우 + 오픈 리다이렉트 차단 확인
    r_login = client.get("/auth/oidc/login?next=https://evil.example/steal", follow_redirects=False)
    assert r_login.status_code == 302
    loc = urlsplit(r_login.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["code_challenge_method"] == ["S256"]
    idp_state["expected_challenge"] = qs["code_challenge"][0]
    state = qs["state"][0]
    nonce = qs["nonce"][0]

    # 1a) state 불일치 -> 400 (쿠키 삭제)
    r_bad_state = client.get("/auth/oidc/callback?code=c1&state=wrong-state", follow_redirects=False)
    assert r_bad_state.status_code == 400

    # 1b) 정상 로그인 재시작 -> 세션 쿠키 발급 + 안전 리다이렉트(/login)
    r_login2 = client.get("/auth/oidc/login?next=https://evil.example/steal", follow_redirects=False)
    qs2 = parse_qs(urlsplit(r_login2.headers["location"]).query)
    idp_state["expected_challenge"] = qs2["code_challenge"][0]
    idp_state["next_id_token"] = _sign_id_token(
        priv1, kid="kid-idp-1", iss=issuer, aud=client_id, nonce=qs2["nonce"][0], email="alice@example.com"
    )
    r_cb = client.get(f"/auth/oidc/callback?code=ok-code&state={qs2['state'][0]}", follow_redirects=False)
    assert r_cb.status_code == 302
    assert r_cb.headers["location"] == "/login"  # 오픈 리다이렉트 차단 확인
    assert "__Host-knowgate-session=" in r_cb.headers.get("set-cookie", "")

    # 2) 키 로테이션(kid-idp-2) + purpose=token + groups->ops_oncall 매핑 -> 실제 Bearer MCP/API 질의 성공!
    idp_state["jwks"] = [jwk1, jwk2]
    r_tok_login = client.get("/auth/oidc/login?purpose=token", follow_redirects=False)
    qs3 = parse_qs(urlsplit(r_tok_login.headers["location"]).query)
    idp_state["expected_challenge"] = qs3["code_challenge"][0]
    idp_state["next_id_token"] = _sign_id_token(
        priv2,
        kid="kid-idp-2",
        iss=issuer,
        aud=client_id,
        nonce=qs3["nonce"][0],
        email="alice@example.com",
        groups=["eng-oncall"],
    )
    r_tok_cb = client.get(f"/auth/oidc/callback?code=tok-code&state={qs3['state'][0]}", follow_redirects=False)
    assert r_tok_cb.status_code == 200
    assert r_tok_cb.headers.get("cache-control") == "no-store"
    m = re.search(r"<pre>(kg_[^<]+)</pre>", r_tok_cb.text)
    assert m is not None, "Issued kg_ token missing from SSO callback HTML"
    issued_token = m.group(1)

    # 발급된 토큰의 역할 검증 (dev_general + ops_oncall, sec_admin은 절대 포함되지 않음)
    resolved = app.state.auth_service.resolve_token(issued_token)
    assert resolved is not None
    assert set(resolved.roles) == {"dev_general", "ops_oncall"}
    assert "sec_admin" not in resolved.roles

    # 실제 /api/v1/ask에서 ops_oncall 제한 문서 접근 성공
    r_ask = client.post(
        "/api/v1/ask",
        headers={"Authorization": f"Bearer {issued_token}"},
        json={"query": "정산 복구 런북 절차", "workspace_id": "eng-ops"},
    )
    assert r_ask.status_code == 200
    assert r_ask.json()["abstained"] is False
    assert "OIDC_OPS_SECRET_7741" in r_ask.json()["answer"]

    # 3) 보안 거부 시나리오: 미검증 이메일(email_verified=False), 비허용 도메인, nonce 불일치, 다중 aud azp 불일치
    for bad_token_kwargs, expected_status in (
        ({"email_verified": False}, 403),
        ({"email": "eve@other.org"}, 403),
        ({"nonce": "wrong-nonce"}, 401),
        ({"aud": [client_id, "other-app"], "azp": "other-app"}, 401),
    ):
        rl = client.get("/auth/oidc/login", follow_redirects=False)
        ql = parse_qs(urlsplit(rl.headers["location"]).query)
        idp_state["expected_challenge"] = ql["code_challenge"][0]
        tk_args = {
            "kid": "kid-idp-2",
            "iss": issuer,
            "aud": client_id,
            "nonce": ql["nonce"][0],
            "email": "alice@example.com",
            "email_verified": True,
            **bad_token_kwargs,
        }
        idp_state["next_id_token"] = _sign_id_token(priv2, **tk_args)
        rc = client.get(f"/auth/oidc/callback?code=bad&state={ql['state'][0]}", follow_redirects=False)
        assert rc.status_code == expected_status, f"Expected {expected_status} for {bad_token_kwargs}, got {rc.status_code}"

    # 4) Discovery issuer 불일치(mix-up 공격) 차단 -> 503
    app.state.oidc_service._endpoints_cache = None
    idp_state["discovery_issuer"] = "https://other-idp.example.com"
    r_mixup = client.get("/auth/oidc/login", follow_redirects=False)
    assert r_mixup.status_code == 503


def test_login_page_shows_escaped_sso_buttons_when_oidc_enabled() -> None:
    from knowgate.auth.mailer import MemoryEmailSender
    from knowgate.auth.policy import AuthPolicy
    from knowgate.auth.service import EmailAuthService
    from knowgate.auth.store import InMemoryAuthStore

    cfg = Settings(
        _env_file=None,
        knowgate_deployment="local",
        knowgate_auth_mode="token",
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auto_seed=False,
        knowgate_auth_email_enabled=True,
        knowgate_auth_email_domains="example.com",
        knowgate_auth_pepper="pepper_test_secret_value_at_least_32_chars_long",
        knowgate_public_base_url="https://knowgate.example.com",
        knowgate_smtp_host="smtp.example.com",
        knowgate_smtp_from="noreply@example.com",
        knowgate_auth_oidc_enabled=True,
        knowgate_auth_oidc_provider_name="Google <SSO>",
        knowgate_auth_oidc_issuer="https://accounts.google.com",
        knowgate_auth_oidc_client_id="g-client-1",
        knowgate_auth_oidc_client_secret="g-secret-1",
    )
    auth_svc = EmailAuthService(
        store=InMemoryAuthStore(),
        sender=MemoryEmailSender(),
        policy=AuthPolicy.from_settings(cfg),
        pepper=cfg.knowgate_auth_pepper.get_secret_value(),
    )
    app = create_app(cfg, email_auth=auth_svc)
    client = TestClient(app)
    r = client.get("/login")
    assert r.status_code == 200
    assert "auth/oidc/login" in r.text
    assert "auth/oidc/login?purpose=token" in r.text
    assert "Google &lt;SSO&gt;" in r.text
    assert "<SSO>" not in r.text
