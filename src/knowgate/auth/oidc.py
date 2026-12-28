"""옵트인 MIT 무료 OIDC / SSO 인증 (Google Workspace · Okta · Microsoft Entra ID · 표준 OIDC).

보안 불변식
- 기본 비활성: KNOWGATE_AUTH_OIDC_ENABLED=true 및 필수 설정(issuer·client_id·client_secret·pepper·redirect_uri)이
  모두 유효할 때만 /auth/oidc/login, /auth/oidc/callback 라우트를 등록한다(미설정 시 404 fail-closed).
- OAuth 2.0 Authorization Code + PKCE(S256) + CSRF state + OIDC nonce를 서버 비밀(pepper) HMAC 서명된
  단기(10분) HttpOnly 쿠키에 저장하고, 콜백 시 성공·실패 무관하게 즉시 삭제(1회용)한다.
- OIDC Discovery·토큰 교환·JWKS 조회는 모두 HTTPS 강제 + IP 피닝(_open_safe_http_client)으로 SSRF·DNS 리바인딩을 차단한다.
- ID Token은 RS256 JWKS(키 로테이션 + 30초 쿨다운)·iss·aud·exp·nonce·email_verified=true·허용 도메인·직원 활성·멤버십을
  모두 통과해야만 세션/토큰을 발급한다.
- groups 클레임 -> KnowGate 역할 매핑 시 관리자 역할(sec_admin)은 절대 부여하지 않는다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from knowgate.adapters.egress import open_safe_http_client as _open_safe_http_client
from knowgate.adapters.egress import validate_https_base_url as _validate_https_base_url
from knowgate.auth.policy import ADMIN_ROLE, is_allowed_email, normalize_email
from knowgate.auth.service import EmailAuthService
from knowgate.auth.web import BROWSER_SESSION_COOKIE, CODEX_TOKEN_ENV, LOGIN_CSS, SECURITY_HEADERS

logger = logging.getLogger("knowgate.auth.oidc")

OIDC_FLOW_COOKIE_SECURE = "__Host-knowgate-oidc"
OIDC_FLOW_COOKIE_LOCAL = "knowgate-oidc"
_FLOW_TTL_SECONDS = 600
_PRIVILEGED_ROLES = frozenset({ADMIN_ROLE, "admin", "superadmin"})
_DISCOVERY_TTL_SECONDS = 3600.0


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def pkce_s256_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def safe_next_path(raw: str | None, *, default: str = "/login") -> str:
    """오픈 리다이렉트를 차단하고 안전한 단일 상대 경로('/...')만 허용한다."""
    if not raw or not isinstance(raw, str):
        return default
    cleaned = raw.strip()
    if not cleaned.startswith("/") or cleaned.startswith("//") or cleaned.startswith("/\\"):
        return default
    if any(ch in cleaned for ch in ("\r", "\n", "\t", "\x00", "\\")):
        return default
    parsed = urlsplit(cleaned)
    if parsed.scheme or parsed.netloc:
        return default
    return cleaned


def parse_oidc_group_roles(raw_json: str) -> dict[str, tuple[str, ...]]:
    """KNOWGATE_OIDC_GROUP_ROLES_JSON을 검증·파싱한다(관리자 역할은 항상 제거)."""
    text = (raw_json or "").strip() or "{}"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid KNOWGATE_OIDC_GROUP_ROLES_JSON (must be JSON object)") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Invalid KNOWGATE_OIDC_GROUP_ROLES_JSON (must be JSON object)")
    result: dict[str, tuple[str, ...]] = {}
    for raw_group, raw_roles in parsed.items():
        if not isinstance(raw_group, str) or not raw_group.strip():
            raise ValueError("OIDC group_roles_json keys must be non-empty strings")
        if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
            raise ValueError(f"OIDC group_roles_json roles for {raw_group!r} must be a list of strings")
        safe_roles = tuple(
            r.strip()
            for r in raw_roles
            if r.strip() and r.strip().lower() not in _PRIVILEGED_ROLES
        )
        result[raw_group.strip().lower()] = safe_roles
    return result


def map_groups_to_roles(
    raw_groups: Any,
    group_roles_map: dict[str, tuple[str, ...]],
    default_roles: tuple[str, ...],
) -> tuple[str, ...]:
    """ID Token의 groups 클레임을 KnowGate 역할 목록으로 매핑한다(sec_admin 제외, 중복 제거)."""
    out: list[str] = []
    seen: set[str] = set()
    for r in default_roles:
        cleaned = r.strip()
        if cleaned and cleaned.lower() not in _PRIVILEGED_ROLES and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    if isinstance(raw_groups, list):
        for g in raw_groups:
            if not isinstance(g, str) or not g.strip():
                continue
            for r in group_roles_map.get(g.strip().lower(), ()):
                if r not in seen and r.lower() not in _PRIVILEGED_ROLES:
                    seen.add(r)
                    out.append(r)
    return tuple(out)


@dataclass(frozen=True)
class OidcEndpoints:
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


@dataclass(frozen=True)
class VerifiedOidcUser:
    email: str
    subject: str
    groups: tuple[str, ...]
    mapped_roles: tuple[str, ...]


class OidcAuthError(Exception):
    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class OidcSsoService:
    """표준 OIDC Authorization Code + PKCE(S256) + RS256 JWKS 검증 서비스."""

    def __init__(
        self,
        *,
        auth_service: EmailAuthService,
        pepper: str,
        issuer: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        provider_name: str = "SSO",
        scopes: str = "openid email profile",
        groups_claim: str = "groups",
        group_roles_json: str = "{}",
        authorize_url: str = "",
        token_url: str = "",
        jwks_url: str = "",
        public_base_url: str = "",
        mcp_server_name: str = "knowgate",
        is_server: bool = False,
        timeout: float = 10.0,
        jwks_ttl_seconds: float = 3600.0,
        min_refresh_interval_seconds: float = 30.0,
        http_client: httpx.Client | None = None,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not pepper.strip():
            raise ValueError("KNOWGATE_AUTH_PEPPER is required for OIDC SSO")
        if not client_id.strip() or not client_secret.strip():
            raise ValueError("OIDC client_id and client_secret are required")
        self.auth_service = auth_service
        self._pepper = pepper
        self.provider_name = (provider_name or "SSO").strip() or "SSO"
        self.issuer = _validate_https_base_url(issuer, allow_http_for_tests=allow_http_for_tests)
        self.client_id = client_id.strip()
        self._client_secret = client_secret.strip()

        raw_redirect = redirect_uri.strip()
        if not raw_redirect and public_base_url.strip():
            raw_redirect = public_base_url.strip().rstrip("/") + "/auth/oidc/callback"
        if not raw_redirect:
            raise ValueError("OIDC redirect_uri (or KNOWGATE_PUBLIC_BASE_URL) is required")
        parsed_redir = urlsplit(raw_redirect)
        if is_server and parsed_redir.scheme != "https":
            raise ValueError("OIDC redirect_uri must use https in server mode")
        if parsed_redir.scheme not in ("https", "http") or not parsed_redir.hostname:
            raise ValueError("Invalid OIDC redirect_uri")
        if not is_server and parsed_redir.scheme == "http" and parsed_redir.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("HTTP OIDC redirect_uri is only allowed for localhost/127.0.0.1")
        self.redirect_uri = raw_redirect
        self.secure_cookies = parsed_redir.scheme == "https" or is_server

        # scope에 openid·email이 항상 포함되도록 정규화
        scope_parts = [s.strip() for s in (scopes or "").split() if s.strip()]
        for required_scope in ("openid", "email"):
            if required_scope not in scope_parts:
                scope_parts.append(required_scope)
        self.scopes = " ".join(scope_parts)

        self.groups_claim = (groups_claim or "groups").strip() or "groups"
        self.group_roles_map = parse_oidc_group_roles(group_roles_json)
        self.public_base_url = public_base_url.strip().rstrip("/")
        self.mcp_server_name = mcp_server_name
        self.timeout = timeout
        self.jwks_ttl_seconds = max(30.0, jwks_ttl_seconds)
        self.min_refresh_interval_seconds = max(0.0, min_refresh_interval_seconds)
        self._http_client = http_client
        self._jwks_fetcher = jwks_fetcher
        self._allow_http_for_tests = allow_http_for_tests

        self._static_authorize_url = (
            _validate_https_base_url(authorize_url, allow_http_for_tests=allow_http_for_tests)
            if authorize_url.strip()
            else ""
        )
        self._static_token_url = (
            _validate_https_base_url(token_url, allow_http_for_tests=allow_http_for_tests)
            if token_url.strip()
            else ""
        )
        self._static_jwks_url = (
            _validate_https_base_url(jwks_url, allow_http_for_tests=allow_http_for_tests)
            if jwks_url.strip()
            else ""
        )

        self._lock = threading.Lock()
        self._endpoints_cache: OidcEndpoints | None = None
        self._endpoints_fetched_at: float = 0.0
        self._keys_by_kid: dict[str, Any] = {}
        self._jwks_fetched_at: float = 0.0

    @property
    def flow_cookie_name(self) -> str:
        return OIDC_FLOW_COOKIE_SECURE if self.secure_cookies else OIDC_FLOW_COOKIE_LOCAL

    def _sign_flow(self, body_b64: str) -> str:
        return hmac.new(
            self._pepper.encode("utf-8"),
            f"knowgate-oidc-flow:{body_b64}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def _encode_flow_cookie(self, payload: dict[str, Any]) -> str:
        body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        return f"{body}.{self._sign_flow(body)}"

    def _decode_flow_cookie(self, raw: str | None) -> dict[str, Any]:
        if not raw or "." not in raw or len(raw) > 4096:
            raise OidcAuthError("Missing or invalid SSO login state", status_code=400)
        body, _, sig = raw.partition(".")
        if not body or not sig:
            raise OidcAuthError("Malformed SSO login state", status_code=400)
        expected = self._sign_flow(body)
        if not hmac.compare_digest(expected.encode("ascii"), sig.encode("ascii", errors="replace")):
            raise OidcAuthError("Invalid SSO login state signature", status_code=400)
        try:
            data = json.loads(_b64url_decode(body))
        except (ValueError, UnicodeDecodeError) as exc:
            raise OidcAuthError("Corrupt SSO login state", status_code=400) from exc
        if not isinstance(data, dict):
            raise OidcAuthError("Corrupt SSO login state", status_code=400)
        exp = int(data.get("x") or 0)
        if int(self.auth_service.now().timestamp()) >= exp:
            raise OidcAuthError("SSO login session expired; please try again", status_code=400)
        return data

    def _discover_endpoints(self) -> OidcEndpoints:
        if self._static_authorize_url and self._static_token_url and self._static_jwks_url:
            return OidcEndpoints(
                authorization_endpoint=self._static_authorize_url,
                token_endpoint=self._static_token_url,
                jwks_uri=self._static_jwks_url,
            )
        now = time.monotonic()
        with self._lock:
            if self._endpoints_cache is not None and (now - self._endpoints_fetched_at) < _DISCOVERY_TTL_SECONDS:
                return self._endpoints_cache

        discovery_url = f"{self.issuer}/.well-known/openid-configuration"
        client, owned = _open_safe_http_client(
            discovery_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        try:
            resp = client.get(discovery_url, headers={"Accept": "application/json"})
            resp.raise_for_status()
            doc = resp.json() or {}
        except Exception as exc:
            raise OidcAuthError("Failed to fetch OIDC discovery metadata", status_code=503) from exc
        finally:
            if owned:
                client.close()

        disc_issuer = str(doc.get("issuer") or "").strip().rstrip("/")
        if disc_issuer != self.issuer.rstrip("/"):
            raise OidcAuthError("OIDC discovery issuer mismatch", status_code=503)

        try:
            authz = self._static_authorize_url or _validate_https_base_url(
                str(doc.get("authorization_endpoint") or ""),
                allow_http_for_tests=self._allow_http_for_tests,
            )
            token_ep = self._static_token_url or _validate_https_base_url(
                str(doc.get("token_endpoint") or ""),
                allow_http_for_tests=self._allow_http_for_tests,
            )
            jwks_ep = self._static_jwks_url or _validate_https_base_url(
                str(doc.get("jwks_uri") or ""),
                allow_http_for_tests=self._allow_http_for_tests,
            )
        except ValueError as exc:
            raise OidcAuthError("Invalid OIDC discovery endpoints", status_code=503) from exc

        endpoints = OidcEndpoints(authorization_endpoint=authz, token_endpoint=token_ep, jwks_uri=jwks_ep)
        with self._lock:
            self._endpoints_cache = endpoints
            self._endpoints_fetched_at = now
        return endpoints

    def _load_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if self._keys_by_kid:
                age = now - self._jwks_fetched_at
                if not force_refresh and age < self.jwks_ttl_seconds:
                    return dict(self._keys_by_kid)
                if force_refresh and age < self.min_refresh_interval_seconds:
                    return dict(self._keys_by_kid)

        if self._jwks_fetcher is not None:
            jwks = self._jwks_fetcher(jwks_uri)
        else:
            client, owned = _open_safe_http_client(
                jwks_uri,
                timeout=self.timeout,
                http_client=self._http_client,
                allow_http_for_tests=self._allow_http_for_tests,
            )
            try:
                resp = client.get(jwks_uri, headers={"Accept": "application/json"})
                resp.raise_for_status()
                jwks = resp.json() or {}
            finally:
                if owned:
                    client.close()

        parsed: dict[str, Any] = {}
        for raw_jwk in (jwks.get("keys") or []):
            if not isinstance(raw_jwk, dict):
                continue
            kid = raw_jwk.get("kid")
            if not isinstance(kid, str) or not kid.strip() or raw_jwk.get("kty") != "RSA":
                continue
            parsed[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(raw_jwk))
        if not parsed:
            raise OidcAuthError("OIDC JWKS contained no usable RSA keys", status_code=503)
        with self._lock:
            self._keys_by_kid = parsed
            self._jwks_fetched_at = now
        return dict(parsed)

    def build_authorize_redirect(self, *, purpose: str = "session", next_path: str | None = None) -> tuple[str, str]:
        """OIDC authorize URL과 HMAC 서명된 단기 flow 쿠키 값을 생성한다."""
        endpoints = self._discover_endpoints()
        clean_purpose = "token" if purpose == "token" else "session"
        clean_next = safe_next_path(next_path, default="/login")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = pkce_s256_challenge(verifier)
        exp = int(self.auth_service.now().timestamp()) + _FLOW_TTL_SECONDS

        flow_cookie = self._encode_flow_cookie(
            {"s": state, "n": nonce, "v": verifier, "p": clean_purpose, "next": clean_next, "x": exp}
        )
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        sep = "&" if "?" in endpoints.authorization_endpoint else "?"
        return f"{endpoints.authorization_endpoint}{sep}{urlencode(params)}", flow_cookie

    def _exchange_code(self, token_endpoint: str, *, code: str, code_verifier: str) -> dict[str, Any]:
        client, owned = _open_safe_http_client(
            token_endpoint,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        try:
            resp = client.post(
                token_endpoint,
                headers={"Accept": "application/json"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_uri,
                    "client_id": self.client_id,
                    "client_secret": self._client_secret,
                    "code_verifier": code_verifier,
                },
            )
            resp.raise_for_status()
            payload = resp.json() or {}
        except Exception as exc:
            raise OidcAuthError("OIDC token exchange failed", status_code=401) from exc
        finally:
            if owned:
                client.close()
        if not isinstance(payload, dict) or not isinstance(payload.get("id_token"), str):
            raise OidcAuthError("OIDC token response missing id_token", status_code=401)
        return payload

    def _verify_id_token(self, id_token: str, *, jwks_uri: str, expected_nonce: str) -> VerifiedOidcUser:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.InvalidTokenError as exc:
            raise OidcAuthError("Invalid OIDC ID token header", status_code=401) from exc
        alg = header.get("alg")
        kid = header.get("kid")
        if alg != "RS256" or not isinstance(kid, str) or not kid.strip():
            raise OidcAuthError("Unsupported OIDC ID token algorithm or missing kid", status_code=401)

        try:
            keys = self._load_jwks(jwks_uri, force_refresh=False)
            signing_key = keys.get(kid)
            if signing_key is None:
                keys = self._load_jwks(jwks_uri, force_refresh=True)
                signing_key = keys.get(kid)
        except OidcAuthError:
            raise
        except Exception as exc:
            raise OidcAuthError("Failed to fetch OIDC signing keys", status_code=503) from exc

        if signing_key is None:
            raise OidcAuthError("Unknown OIDC signing key", status_code=401)

        try:
            claims = jwt.decode(
                id_token,
                signing_key,
                algorithms=["RS256"],
                audience=self.client_id,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
                leeway=30,
            )
        except jwt.InvalidTokenError as exc:
            raise OidcAuthError("OIDC ID token verification failed", status_code=401) from exc

        # OIDC Core §3.1.3.7: 다중 audience일 때 azp가 반드시 client_id와 일치해야 한다
        raw_aud = claims.get("aud")
        if isinstance(raw_aud, list) and len(raw_aud) > 1 and claims.get("azp") != self.client_id:
            raise OidcAuthError("OIDC ID token azp mismatch for multi-audience token", status_code=401)

        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not hmac.compare_digest(
            token_nonce.encode("utf-8"), expected_nonce.encode("utf-8")
        ):
            raise OidcAuthError("OIDC nonce mismatch", status_code=401)

        # 미검증 이메일 계정 탈취 차단: email_verified === True 필수
        if claims.get("email_verified") is not True:
            raise OidcAuthError("SSO account email is not verified", status_code=403)
        normalized_email = normalize_email(claims.get("email"))
        if normalized_email is None:
            raise OidcAuthError("SSO ID token missing valid email claim", status_code=403)

        policy = self.auth_service.policy
        if policy.allowed_domains and not is_allowed_email(normalized_email, policy.allowed_domains):
            raise OidcAuthError("SSO account domain is not authorized", status_code=403)

        now = self.auth_service.now()
        if not self.auth_service.store.employee_access(policy.tenant_id, normalized_email).allows(now):
            raise OidcAuthError("SSO account is disabled", status_code=403)
        if not self.auth_service._membership_allows(policy.tenant_id, normalized_email, now):
            raise OidcAuthError("SSO account does not have an active workspace membership", status_code=403)

        raw_groups = claims.get(self.groups_claim)
        groups = tuple(g.strip() for g in raw_groups if isinstance(g, str) and g.strip()) if isinstance(raw_groups, list) else ()
        mapped_roles = map_groups_to_roles(list(groups), self.group_roles_map, policy.token_roles)

        return VerifiedOidcUser(
            email=normalized_email,
            subject=str(claims.get("sub") or ""),
            groups=groups,
            mapped_roles=mapped_roles,
        )

    def complete_callback(
        self,
        *,
        code: str | None,
        state: str | None,
        error: str | None,
        flow_cookie_raw: str | None,
    ) -> tuple[VerifiedOidcUser, str, str]:
        """콜백 파라미터와 flow 쿠키를 검증해 (검증된 사용자, purpose, safe_next)를 반환한다."""
        if error:
            raise OidcAuthError("SSO authentication was cancelled or denied by provider", status_code=400)
        flow = self._decode_flow_cookie(flow_cookie_raw)
        if not code or not state:
            raise OidcAuthError("Missing OIDC authorization code or state", status_code=400)
        expected_state = str(flow.get("s") or "")
        expected_nonce = str(flow.get("n") or "")
        verifier = str(flow.get("v") or "")
        if not expected_state or not hmac.compare_digest(
            expected_state.encode("utf-8"), state.encode("utf-8")
        ):
            raise OidcAuthError("OIDC state mismatch", status_code=400)

        endpoints = self._discover_endpoints()
        token_payload = self._exchange_code(endpoints.token_endpoint, code=code, code_verifier=verifier)
        user = self._verify_id_token(
            token_payload["id_token"],
            jwks_uri=endpoints.jwks_uri,
            expected_nonce=expected_nonce,
        )
        purpose = "token" if flow.get("p") == "token" else "session"
        next_path = safe_next_path(flow.get("next"), default="/login")
        return user, purpose, next_path


def _render_sso_token_html(
    *,
    provider_name: str,
    email: str,
    token: str,
    expires_at: str,
    roles: tuple[str, ...],
    public_base_url: str,
    mcp_server_name: str,
) -> str:
    esc_provider = html.escape(provider_name)
    esc_email = html.escape(email)
    esc_token = html.escape(token)
    esc_expires = html.escape(expires_at)
    esc_roles = html.escape(", ".join(roles) if roles else "(membership / default)")
    mcp_url = html.escape((public_base_url.rstrip("/") or "https://<your-domain>") + "/mcp")
    name = html.escape(mcp_server_name)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>KnowGate SSO — MCP Token Issued</title>
<link rel="stylesheet" href="/auth/oidc/style.css">
</head>
<body>
<main>
  <h1>Signed in via {esc_provider}</h1>
  <p class="notice strong">Your personal MCP/API token is shown only once. Copy it now before closing this page.</p>
  <dl class="meta">
    <dt>Email</dt><dd>{esc_email}</dd>
    <dt>Roles</dt><dd>{esc_roles}</dd>
    <dt>Expires</dt><dd>{esc_expires}</dd>
  </dl>
  <div class="block">
    <div class="block-head"><span>Personal API Token</span></div>
    <pre>{esc_token}</pre>
  </div>
  <h2>Connect MCP Client</h2>
  <pre>read -rs {CODEX_TOKEN_ENV} &amp;&amp; export {CODEX_TOKEN_ENV}
claude mcp add --transport http -s user {name} {mcp_url} --header "Authorization: Bearer ${CODEX_TOKEN_ENV}"
codex mcp add {name} --url {mcp_url} --bearer-token-env-var {CODEX_TOKEN_ENV}</pre>
  <p class="hint"><a href="/login">Manage tokens on /login</a></p>
</main>
</body>
</html>
"""


def _apply_security_headers(response: Response) -> Response:
    for k, v in SECURITY_HEADERS.items():
        response.headers[k] = v
    return response


def _render_oidc_only_login_html(
    *,
    provider_name: str,
    signed_in_email: str | None = None,
    expires_at: str | None = None,
) -> str:
    esc_provider = html.escape(provider_name)
    if signed_in_email:
        esc_email = html.escape(signed_in_email)
        esc_exp = html.escape(expires_at or "")
        body = (
            f'<p class="notice strong">Signed in as {esc_email} via {esc_provider}.</p>'
            f'<p class="hint">Session expires: {esc_exp}</p>'
            '<div class="actions">'
            f'<a class="btn-link" href="/auth/oidc/login?purpose=token">Issue New MCP Token ({esc_provider})</a>'
            '</div>'
        )
    else:
        body = (
            '<p class="lead">Sign in with your organization SSO to start a session or issue a personal MCP/API token.</p>'
            '<div class="actions">'
            f'<a class="btn-link" href="/auth/oidc/login">Sign in with {esc_provider}</a>'
            f'<a class="btn-link secondary" href="/auth/oidc/login?purpose=token">Sign in &amp; Issue MCP Token</a>'
            '</div>'
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>KnowGate SSO Login</title>
<link rel="stylesheet" href="/auth/oidc/style.css">
</head>
<body>
<main>
  <h1>KnowGate SSO</h1>
  {body}
</main>
</body>
</html>
"""


def register_oidc_routes(
    app: FastAPI,
    oidc_service: OidcSsoService,
    *,
    register_verified: Callable[[str, Any], bool] | None = None,
    register_login_page: bool = False,
) -> None:
    """옵트인 OIDC/SSO 라우트(`/auth/oidc/login`, `/auth/oidc/callback`, `/auth/oidc/style.css`)를 등록한다."""

    @app.get("/auth/oidc/style.css", include_in_schema=False)
    def oidc_style() -> Response:
        return _apply_security_headers(Response(content=LOGIN_CSS, media_type="text/css; charset=utf-8"))

    if register_login_page:
        @app.get("/login", include_in_schema=False)
        def oidc_only_login_page(request: Request) -> Response:
            managed = oidc_service.auth_service.resolve_browser_session(
                request.cookies.get(BROWSER_SESSION_COOKIE)
            )
            page_html = _render_oidc_only_login_html(
                provider_name=oidc_service.provider_name,
                signed_in_email=managed.email if managed is not None else None,
                expires_at=managed.expires_at.isoformat() if managed is not None else None,
            )
            return _apply_security_headers(HTMLResponse(content=page_html, status_code=200))

    @app.get("/auth/oidc/login", include_in_schema=False)
    async def oidc_login(request: Request, purpose: str = "session", next: str = "/login") -> Response:
        try:
            redirect_url, flow_cookie = await run_in_threadpool(
                oidc_service.build_authorize_redirect,
                purpose=purpose,
                next_path=next,
            )
        except OidcAuthError as exc:
            return _apply_security_headers(Response(content=str(exc), status_code=exc.status_code, media_type="text/plain"))
        resp = RedirectResponse(url=redirect_url, status_code=302)
        resp.set_cookie(
            oidc_service.flow_cookie_name,
            flow_cookie,
            max_age=_FLOW_TTL_SECONDS,
            path="/",
            secure=oidc_service.secure_cookies,
            httponly=True,
            samesite="lax",
        )
        return _apply_security_headers(resp)

    @app.get("/auth/oidc/callback", include_in_schema=False)
    async def oidc_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
    ) -> Response:
        def _clear_flow(resp: Response) -> Response:
            resp.delete_cookie(
                oidc_service.flow_cookie_name,
                path="/",
                secure=oidc_service.secure_cookies,
                httponly=True,
                samesite="lax",
            )
            return _apply_security_headers(resp)

        try:
            user, purpose, next_path = await run_in_threadpool(
                oidc_service.complete_callback,
                code=code,
                state=state,
                error=error,
                flow_cookie_raw=request.cookies.get(oidc_service.flow_cookie_name),
            )
        except OidcAuthError as exc:
            return _clear_flow(Response(content=str(exc), status_code=exc.status_code, media_type="text/plain"))

        auth_svc = oidc_service.auth_service
        now = auth_svc.now()
        if register_verified is not None:
            ok = await run_in_threadpool(register_verified, user.email, now)
            if not ok:
                return _clear_flow(Response(content="SSO account is not authorized", status_code=403, media_type="text/plain"))

        managed = auth_svc.open_manage_session(user.email, now=now, authenticated_at=now)
        browser_session = await run_in_threadpool(
            auth_svc.open_browser_session,
            managed,
            request.cookies.get(BROWSER_SESSION_COOKIE),
        )
        if browser_session is None:
            return _clear_flow(Response(content="SSO account is not authorized", status_code=403, media_type="text/plain"))

        remaining_sec = max(0, int((browser_session.expires_at - auth_svc.now()).total_seconds()))

        if purpose == "token":
            token_roles = None if auth_svc.membership_store is not None else list(user.mapped_roles)
            issued = await run_in_threadpool(
                auth_svc.issue_token,
                user.email,
                roles=token_roles,
                label=f"oidc:{oidc_service.provider_name.lower()[:32]}",
            )
            body = _render_sso_token_html(
                provider_name=oidc_service.provider_name,
                email=user.email,
                token=issued.token,
                expires_at=issued.expires_at.isoformat(),
                roles=issued.record.roles,
                public_base_url=oidc_service.public_base_url,
                mcp_server_name=oidc_service.mcp_server_name,
            )
            resp: Response = HTMLResponse(content=body, status_code=200)
        else:
            resp = RedirectResponse(url=next_path, status_code=302)

        resp.set_cookie(
            BROWSER_SESSION_COOKIE,
            browser_session.session,
            max_age=remaining_sec,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return _clear_flow(resp)
