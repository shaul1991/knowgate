"""Opt-in, Fail-Closed MCP Authorization (OAuth 2.1 + RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707).

Security invariants
- Disabled by default (`KNOWGATE_MCP_OAUTH_ENABLED=false`): no `/.well-known/oauth-*` or
  `/oauth/*` routes are registered (HTTP 404 Fail-Closed), and `/mcp` keeps its exact legacy
  behavior.
- Missing or invalid configuration fails closed: routes are not registered and no secrets are
  written to logs or responses.
- PKCE `S256` is mandatory (`plain` or missing `code_challenge` is rejected).
- Exact `redirect_uri` allowlist per pre-registered client (no wildcards, no open redirects).
- Consent screen uses strict CSP (`frame-ancestors 'none'`, no inline scripts/styles),
  `Cache-Control: no-store`, and an HMAC-signed HttpOnly CSRF cookie bound to the exact
  authorize request parameters.
- Domain-separated HMAC keys sign access tokens (`typ="mcp_access"`), refresh tokens
  (`typ="mcp_refresh"`), and consent CSRF cookies so tokens cannot be confused across roles.
- Access tokens are audience-bound (`aud` = `<issuer>/mcp`, RFC 8707) and only accepted on `/mcp`.
- Authorization codes are stored only as SHA-256 hashes and consumed atomically on first use.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from knowgate.auth.membership import MembershipSnapshot
from knowgate.auth.oidc import pkce_s256_challenge
from knowgate.auth.policy import is_allowed_email, normalize_email, public_base_url_problem
from knowgate.auth.service import EmailAuthService
from knowgate.auth.web import BROWSER_SESSION_COOKIE, LOGIN_CSS, SECURITY_HEADERS

logger = logging.getLogger("knowgate.auth.mcp_oauth")

MCP_OAUTH_CSRF_COOKIE_SECURE = "__Host-knowgate-oauth-csrf"
MCP_OAUTH_CSRF_COOKIE_LOCAL = "knowgate-oauth-csrf"

_CSRF_TTL_SECONDS = 600
_MAX_PENDING_CODES = 1024
_MAX_STATE_LENGTH = 2048
_MAX_OIDC_NEXT_LEN = 2700
_MIN_SERVER_SIGNING_SECRET_LEN = 32
_MIN_SERVER_CLIENT_SECRET_LEN = 16
_JWT_LEEWAY_SECONDS = 15

_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_CODE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_CODE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_SCOPE_RE = re.compile(r"^[A-Za-z0-9:._-]{1,64}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})

MCP_READ_TOOLS = frozenset(
    {
        "ask_knowgate",
        "list_knowgate_documents",
        "get_knowgate_skills",
        "list_tasks",
        "get_task_context",
        "get_operating_rules",
    }
)
MCP_WRITE_TOOLS = frozenset(
    {
        "verify_knowgate_document",
        "report_knowgate_wrong_answer",
        "create_task",
        "claim_task",
        "handoff_task",
        "complete_task",
        "save_memory",
        "manage_learned_rule",
        "record_project_log",
    }
)

_OAUTH_EXTRA_CSS = """
.scope-list { margin: 8px 0 0; padding-left: 18px; }
.scope-list li { margin: 4px 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
.error-banner {
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid #fecaca;
  background: #fef2f2;
  color: #991b1b;
  font-size: 14px;
  margin-bottom: 16px;
}
.sso-divider { margin: 16px 0; text-align: center; color: #64748b; font-size: 13px; }
.actions-row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 16px; }
button.deny { background: #ffffff; color: #b91c1c; border: 1px solid #fca5a5; }
button.deny:hover { background: #fef2f2; }
"""


Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse_scopes(raw: str | list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(raw, str):
        tokens = [p.strip() for p in re.split(r"[\s,]+", raw) if p.strip()]
    elif isinstance(raw, (list, tuple)):
        if not all(isinstance(x, str) for x in raw):
            raise ValueError("scopes must be strings")
        tokens = [x.strip() for x in raw if x.strip()]
    else:
        raise ValueError("invalid scopes configuration")
    seen: list[str] = []
    for tok in tokens:
        if not _SCOPE_RE.fullmatch(tok):
            raise ValueError(f"Invalid OAuth scope name: {tok!r}")
        if tok not in seen:
            seen.append(tok)
    return tuple(seen)


def _validate_redirect_uri(raw: str) -> str:
    uri = raw.strip()
    if not uri or len(uri) > 1024:
        raise ValueError("redirect_uri must be a non-empty URL (<= 1024 chars)")
    if any(ch in uri for ch in ("\r", "\n", "\t", "\x00", "*")):
        raise ValueError("redirect_uri contains forbidden characters")
    parsed = urlsplit(uri)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("redirect_uri must use https (or http for loopback)")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("redirect_uri must not contain credentials or fragment")
    if parsed.scheme == "http" and parsed.hostname.lower() not in _LOOPBACK_HOSTS:
        raise ValueError("HTTP redirect_uri is only allowed for loopback hosts (localhost/127.0.0.1)")
    return uri


def normalize_resource_uri(raw: str) -> str | None:
    """Normalize an RFC 8707 resource URI for comparison (returns None if invalid)."""
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 1024:
        return None
    if any(ch in cleaned for ch in ("\r", "\n", "\t", "\x00")):
        return None
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    netloc = host if (port is None or default_port) else f"{host}:{port}"
    path = parsed.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def _append_query_params(uri: str, params: Mapping[str, str]) -> str:
    parsed = urlsplit(uri)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    merged = existing + [(k, v) for k, v in params.items() if v is not None]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(merged), ""))


def _origin_of(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def required_scope_for_mcp_payload(payload: Mapping[str, Any]) -> str | None:
    """Return the required OAuth scope for an MCP JSON-RPC request payload, or None."""
    method = payload.get("method")
    if not isinstance(method, str):
        return None
    if method == "tools/list":
        return "mcp:read"
    if method == "tools/call":
        params = payload.get("params")
        if not isinstance(params, Mapping):
            return None
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return None
        if tool_name in MCP_READ_TOOLS:
            return "mcp:read"
        return "mcp:write"
    return None


@dataclass(frozen=True)
class McpOAuthClient:
    client_id: str
    client_secret: str = field(repr=False)
    redirect_uris: tuple[str, ...]
    name: str = ""
    allowed_scopes: tuple[str, ...] | None = None
    allowed_workspaces: tuple[str, ...] | None = None

    @property
    def display_name(self) -> str:
        return self.name or self.client_id


@dataclass(frozen=True)
class OAuthPrincipal:
    user_id: str
    roles: tuple[str, ...]
    tenant_id: str
    allowed_workspaces: tuple[str, ...] | None = None
    auth_source: str = "static"


@dataclass(frozen=True)
class VerifiedMcpOAuthToken:
    user_id: str
    roles: tuple[str, ...]
    tenant_id: str
    client_id: str
    scopes: tuple[str, ...]
    allowed_workspaces: tuple[str, ...] | None = None
    membership: MembershipSnapshot | None = None


@dataclass(frozen=True)
class _AuthCodeRecord:
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    scopes: tuple[str, ...]
    principal: OAuthPrincipal
    expires_at: float


@dataclass(frozen=True)
class AuthorizeRequest:
    client: McpOAuthClient
    redirect_uri: str
    code_challenge: str
    resource: str
    scopes: tuple[str, ...]
    state: str | None


class McpOAuthError(Exception):
    def __init__(
        self,
        error: str,
        description: str,
        *,
        status_code: int = 400,
        redirect_uri: str | None = None,
        state: str | None = None,
        www_authenticate: str | None = None,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code
        self.redirect_uri = redirect_uri
        self.state = state
        self.www_authenticate = www_authenticate


def parse_oauth_clients(
    *,
    single_client_id: str = "",
    single_client_secret: str = "",
    single_redirect_uris: str = "",
    clients_json: str = "",
    supported_scopes: tuple[str, ...],
    is_server: bool = False,
) -> dict[str, McpOAuthClient]:
    """Parse and validate pre-registered OAuth 2.1 clients (Fail-Closed on any error)."""
    clients: dict[str, McpOAuthClient] = {}
    min_secret_len = _MIN_SERVER_CLIENT_SECRET_LEN if is_server else 1

    def _add_client(
        raw_id: Any,
        raw_secret: Any,
        raw_uris: Any,
        *,
        raw_name: Any = "",
        raw_scopes: Any = None,
        raw_workspaces: Any = None,
    ) -> None:
        if not isinstance(raw_id, str) or not _CLIENT_ID_RE.fullmatch(raw_id.strip()):
            raise ValueError("Invalid MCP OAuth client_id")
        cid = raw_id.strip()
        if cid in clients:
            raise ValueError(f"Duplicate MCP OAuth client_id: {cid}")
        if not isinstance(raw_secret, str) or len(raw_secret.strip()) < min_secret_len:
            raise ValueError(
                f"MCP OAuth client {cid!r} requires a non-empty client_secret"
                + (f" (>= {min_secret_len} chars in server mode)" if is_server else "")
            )
        secret = raw_secret.strip()
        if isinstance(raw_uris, str):
            uri_list = [u.strip() for u in raw_uris.split(",") if u.strip()]
        elif isinstance(raw_uris, list) and all(isinstance(u, str) for u in raw_uris):
            uri_list = [u.strip() for u in raw_uris if u.strip()]
        else:
            raise ValueError(f"MCP OAuth client {cid!r} redirect_uris must be a list of URLs")
        if not uri_list:
            raise ValueError(f"MCP OAuth client {cid!r} requires at least one redirect_uri")
        validated_uris = tuple(dict.fromkeys(_validate_redirect_uri(u) for u in uri_list))

        client_scopes: tuple[str, ...] | None = None
        if raw_scopes is not None:
            parsed_scopes = _parse_scopes(raw_scopes)
            if not parsed_scopes or any(s not in supported_scopes for s in parsed_scopes):
                raise ValueError(f"MCP OAuth client {cid!r} has unsupported scopes")
            client_scopes = parsed_scopes

        client_ws: tuple[str, ...] | None = None
        if raw_workspaces is not None:
            if not isinstance(raw_workspaces, list) or not all(isinstance(w, str) and w.strip() for w in raw_workspaces):
                raise ValueError(f"MCP OAuth client {cid!r} allowed_workspaces must be a list of strings")
            client_ws = tuple(dict.fromkeys(w.strip() for w in raw_workspaces))

        name = raw_name.strip()[:64] if isinstance(raw_name, str) else ""
        clients[cid] = McpOAuthClient(
            client_id=cid,
            client_secret=secret,
            redirect_uris=validated_uris,
            name=name,
            allowed_scopes=client_scopes,
            allowed_workspaces=client_ws,
        )

    if single_client_id.strip() or single_client_secret.strip() or single_redirect_uris.strip():
        _add_client(
            single_client_id,
            single_client_secret,
            single_redirect_uris,
        )

    raw_json = (clients_json or "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError("KNOWGATE_MCP_OAUTH_CLIENTS_JSON must be valid JSON") from exc
        if isinstance(parsed, dict):
            for cid, entry in parsed.items():
                if not isinstance(entry, dict):
                    raise ValueError("Each entry in KNOWGATE_MCP_OAUTH_CLIENTS_JSON must be an object")
                _add_client(
                    cid,
                    entry.get("client_secret"),
                    entry.get("redirect_uris"),
                    raw_name=entry.get("name", ""),
                    raw_scopes=entry.get("allowed_scopes"),
                    raw_workspaces=entry.get("allowed_workspaces"),
                )
        elif isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    raise ValueError("Each item in KNOWGATE_MCP_OAUTH_CLIENTS_JSON must be an object")
                _add_client(
                    entry.get("client_id"),
                    entry.get("client_secret"),
                    entry.get("redirect_uris"),
                    raw_name=entry.get("name", ""),
                    raw_scopes=entry.get("allowed_scopes"),
                    raw_workspaces=entry.get("allowed_workspaces"),
                )
        else:
            raise ValueError("KNOWGATE_MCP_OAUTH_CLIENTS_JSON must be a JSON object or array")

    if not clients:
        raise ValueError("At least one pre-registered MCP OAuth client is required")
    return clients


def _intersect_workspaces(
    first: tuple[str, ...] | None,
    second: tuple[str, ...] | None,
) -> tuple[str, ...] | None:
    if first is None:
        return second
    if second is None:
        return first
    second_set = set(second)
    return tuple(w for w in first if w in second_set)


class McpOAuthService:
    """Standard OAuth 2.1 + PKCE S256 + RFC 9728 + RFC 8414 + RFC 8707 service for KnowGate /mcp."""

    def __init__(
        self,
        *,
        issuer: str,
        signing_secret: str,
        clients: dict[str, McpOAuthClient],
        scopes: tuple[str, ...] = ("mcp:read", "mcp:write"),
        code_ttl_seconds: int = 120,
        access_token_ttl_seconds: int = 3600,
        refresh_token_ttl_seconds: int = 2592000,
        is_server: bool = False,
        auth_service: EmailAuthService | None = None,
        token_registry: Mapping[str, dict[str, Any]] | None = None,
        default_tenant: str = "default",
        oidc_provider_name: str | None = None,
        clock: Clock | None = None,
    ) -> None:
        raw_issuer = (issuer or "").strip().rstrip("/")
        problem = public_base_url_problem(raw_issuer, require_https=is_server)
        if problem:
            raise ValueError(f"Invalid MCP OAuth issuer URL: {problem}")
        parsed_issuer = urlsplit(raw_issuer)
        if not is_server and parsed_issuer.scheme == "http" and (parsed_issuer.hostname or "").lower() not in _LOOPBACK_HOSTS:
            raise ValueError("HTTP MCP OAuth issuer is only allowed for localhost/127.0.0.1")

        secret = (signing_secret or "").strip()
        if not secret:
            raise ValueError("KNOWGATE_MCP_OAUTH_SIGNING_SECRET is required")
        if is_server and len(secret) < _MIN_SERVER_SIGNING_SECRET_LEN:
            raise ValueError(
                f"KNOWGATE_MCP_OAUTH_SIGNING_SECRET must be at least {_MIN_SERVER_SIGNING_SECRET_LEN} characters in server mode"
            )
        if not clients:
            raise ValueError("At least one MCP OAuth client must be registered")
        if not scopes:
            raise ValueError("At least one OAuth scope must be configured")

        self.issuer = raw_issuer
        self.resource_url = f"{self.issuer}/mcp"
        self.resource_metadata_url = f"{self.issuer}/.well-known/oauth-protected-resource"
        self.authorization_endpoint = f"{self.issuer}/oauth/authorize"
        self.token_endpoint = f"{self.issuer}/oauth/token"
        self.secure_cookies = parsed_issuer.scheme == "https" or is_server
        self.clients = dict(clients)
        self.scopes = tuple(scopes)
        self.code_ttl_seconds = code_ttl_seconds
        self.access_token_ttl_seconds = access_token_ttl_seconds
        self.refresh_token_ttl_seconds = refresh_token_ttl_seconds
        self.auth_service = auth_service
        self.token_registry = dict(token_registry or {})
        self.default_tenant = default_tenant
        self.oidc_provider_name = (oidc_provider_name or "").strip() or None
        self._clock = clock or _utc_now

        # Domain-separated HMAC keys prevent cross-purpose token/cookie confusion.
        secret_bytes = secret.encode("utf-8")
        self._access_key = hmac.new(secret_bytes, b"knowgate-mcp-oauth-access-v1", hashlib.sha256).digest()
        self._refresh_key = hmac.new(secret_bytes, b"knowgate-mcp-oauth-refresh-v1", hashlib.sha256).digest()
        self._csrf_key = hmac.new(secret_bytes, b"knowgate-mcp-oauth-csrf-v1", hashlib.sha256).digest()

        self._lock = threading.Lock()
        self._codes: dict[str, _AuthCodeRecord] = {}

    def __repr__(self) -> str:
        return f"McpOAuthService(issuer={self.issuer!r}, clients={sorted(self.clients)!r})"

    def now(self) -> datetime:
        current = self._clock()
        if current.tzinfo is None:
            raise ValueError("clock must return timezone-aware datetimes")
        return current

    @property
    def csrf_cookie_name(self) -> str:
        return MCP_OAUTH_CSRF_COOKIE_SECURE if self.secure_cookies else MCP_OAUTH_CSRF_COOKIE_LOCAL

    @property
    def allow_token_approval(self) -> bool:
        return bool(self.token_registry) or self.auth_service is not None

    # ------------------------------------------------------------------
    # Discovery & WWW-Authenticate Metadata (RFC 9728 / RFC 8414)
    # ------------------------------------------------------------------

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource_url,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(self.scopes),
            "resource_name": "KnowGate MCP",
        }

    def authorization_server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "scopes_supported": list(self.scopes),
        }

    def www_authenticate_header(self, *, error: str | None = None, scope: str | None = None) -> str:
        parts = ['Bearer realm="knowgate"']
        if error:
            parts.append(f'error="{error}"')
        if scope:
            parts.append(f'scope="{scope}"')
        parts.append(f'resource_metadata="{self.resource_metadata_url}"')
        return ", ".join(parts)

    # ------------------------------------------------------------------
    # Authorize & Consent CSRF Cookie
    # ------------------------------------------------------------------

    def validate_authorize_params(
        self,
        *,
        client_id: str | None,
        redirect_uri: str | None,
        response_type: str | None,
        code_challenge: str | None,
        code_challenge_method: str | None,
        scope: str | None = None,
        state: str | None = None,
        resource: str | None = None,
    ) -> AuthorizeRequest:
        """Validate GET /oauth/authorize parameters per OAuth 2.1, PKCE S256, and RFC 8707.

        Never redirects before client_id and exact redirect_uri are verified.
        """
        cid = (client_id or "").strip()
        client = self.clients.get(cid)
        if client is None:
            raise McpOAuthError("invalid_client", "Unknown or unregistered client_id", status_code=400)

        redir = (redirect_uri or "").strip()
        if not redir or redir not in client.redirect_uris:
            raise McpOAuthError("invalid_request", "redirect_uri is missing or not allowed for this client", status_code=400)

        clean_state: str | None = None
        if state is not None and state != "":
            if len(state) > _MAX_STATE_LENGTH or any(ch in state for ch in ("\r", "\n", "\x00")):
                raise McpOAuthError(
                    "invalid_request",
                    "Invalid state parameter",
                    status_code=400,
                    redirect_uri=redir,
                )
            clean_state = state

        if (response_type or "").strip() != "code":
            raise McpOAuthError(
                "unsupported_response_type",
                "Only response_type=code is supported",
                status_code=400,
                redirect_uri=redir,
                state=clean_state,
            )

        method = (code_challenge_method or "").strip()
        if method != "S256":
            raise McpOAuthError(
                "invalid_request",
                "PKCE code_challenge_method must be S256",
                status_code=400,
                redirect_uri=redir,
                state=clean_state,
            )

        challenge = (code_challenge or "").strip()
        if not _CODE_CHALLENGE_RE.fullmatch(challenge):
            raise McpOAuthError(
                "invalid_request",
                "Valid PKCE code_challenge is required",
                status_code=400,
                redirect_uri=redir,
                state=clean_state,
            )

        target_resource = self.resource_url
        if resource is not None and resource.strip():
            normalized = normalize_resource_uri(resource)
            if normalized != normalize_resource_uri(self.resource_url):
                raise McpOAuthError(
                    "invalid_target",
                    "Requested resource does not match this MCP server",
                    status_code=400,
                    redirect_uri=redir,
                    state=clean_state,
                )

        allowed_for_client = client.allowed_scopes if client.allowed_scopes is not None else self.scopes
        if scope is None or not scope.strip():
            granted_scopes = allowed_for_client
        else:
            try:
                requested_scopes = _parse_scopes(scope)
            except ValueError as exc:
                raise McpOAuthError(
                    "invalid_scope",
                    "Requested scope is invalid",
                    status_code=400,
                    redirect_uri=redir,
                    state=clean_state,
                ) from exc
            if not requested_scopes or any(s not in allowed_for_client for s in requested_scopes):
                raise McpOAuthError(
                    "invalid_scope",
                    "Requested scope is not permitted for this client",
                    status_code=400,
                    redirect_uri=redir,
                    state=clean_state,
                )
            granted_scopes = requested_scopes

        return AuthorizeRequest(
            client=client,
            redirect_uri=redir,
            code_challenge=challenge,
            resource=target_resource,
            scopes=granted_scopes,
            state=clean_state,
        )

    def _sign_csrf_body(self, body_b64: str) -> str:
        return hmac.new(self._csrf_key, body_b64.encode("ascii"), hashlib.sha256).hexdigest()

    def build_consent_csrf(self, auth_req: AuthorizeRequest) -> tuple[str, str]:
        """Return (csrf_token, signed_cookie_value) bound to the exact authorize parameters.

        Binds `state` by SHA-256 digest (`sth`) so the signed cookie stays well under the
        4096-byte browser cookie limit even with a 2048-character OAuth `state` value.
        """
        csrf_token = secrets.token_urlsafe(32)
        payload = {
            "c": csrf_token,
            "cid": auth_req.client.client_id,
            "ru": auth_req.redirect_uri,
            "cc": auth_req.code_challenge,
            "res": auth_req.resource,
            "sc": list(auth_req.scopes),
            "sth": _sha256_hex(auth_req.state) if auth_req.state is not None else None,
            "x": int(self.now().timestamp()) + _CSRF_TTL_SECONDS,
        }
        body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        return csrf_token, f"{body}.{self._sign_csrf_body(body)}"

    def verify_consent_csrf(
        self,
        cookie_raw: str | None,
        form_csrf: str | None,
        *,
        form_state: str | None = None,
    ) -> AuthorizeRequest:
        """Verify HMAC-signed consent cookie and CSRF token, returning the bound AuthorizeRequest."""
        if not cookie_raw or "." not in cookie_raw or len(cookie_raw) > 4096:
            raise McpOAuthError("invalid_request", "Missing or invalid authorization session", status_code=400)
        body, _, sig = cookie_raw.partition(".")
        if not body or not sig:
            raise McpOAuthError("invalid_request", "Malformed authorization session", status_code=400)
        expected = self._sign_csrf_body(body)
        if not hmac.compare_digest(expected.encode("ascii"), sig.encode("ascii", errors="replace")):
            raise McpOAuthError("invalid_request", "Invalid authorization session signature", status_code=400)
        try:
            data = json.loads(_b64url_decode(body))
        except (ValueError, UnicodeDecodeError) as exc:
            raise McpOAuthError("invalid_request", "Corrupt authorization session", status_code=400) from exc
        if not isinstance(data, dict):
            raise McpOAuthError("invalid_request", "Corrupt authorization session", status_code=400)

        exp = int(data.get("x") or 0)
        if int(self.now().timestamp()) >= exp:
            raise McpOAuthError("invalid_request", "Authorization request expired; please restart", status_code=400)

        cookie_csrf = data.get("c")
        if (
            not isinstance(cookie_csrf, str)
            or not cookie_csrf
            or not isinstance(form_csrf, str)
            or not hmac.compare_digest(cookie_csrf.encode("utf-8"), form_csrf.encode("utf-8"))
        ):
            raise McpOAuthError("invalid_request", "CSRF token mismatch", status_code=400)

        verified_state: str | None
        if "sth" in data:
            expected_state_hash = data.get("sth")
            if expected_state_hash is None:
                if form_state is not None and form_state != "":
                    raise McpOAuthError("invalid_request", "State parameter mismatch", status_code=400)
                verified_state = None
            else:
                if (
                    not isinstance(expected_state_hash, str)
                    or not isinstance(form_state, str)
                    or not form_state
                    or not hmac.compare_digest(
                        _sha256_hex(form_state).encode("ascii"),
                        expected_state_hash.encode("ascii", errors="replace"),
                    )
                ):
                    raise McpOAuthError("invalid_request", "State parameter mismatch", status_code=400)
                verified_state = form_state
        else:
            verified_state = data.get("st") if isinstance(data.get("st"), str) else None

        return self.validate_authorize_params(
            client_id=data.get("cid") if isinstance(data.get("cid"), str) else None,
            redirect_uri=data.get("ru") if isinstance(data.get("ru"), str) else None,
            response_type="code",
            code_challenge=data.get("cc") if isinstance(data.get("cc"), str) else None,
            code_challenge_method="S256",
            scope=" ".join(data.get("sc") or []) if isinstance(data.get("sc"), list) else None,
            state=verified_state,
            resource=data.get("res") if isinstance(data.get("res"), str) else None,
        )

    # ------------------------------------------------------------------
    # Approver Identity Resolution
    # ------------------------------------------------------------------

    def resolve_browser_session_principal(self, session_cookie: str | None) -> OAuthPrincipal | None:
        if self.auth_service is None or not session_cookie:
            return None
        managed = self.auth_service.resolve_browser_session(session_cookie)
        if managed is None:
            return None
        roles: tuple[str, ...] = ()
        if self.auth_service.membership_store is None:
            roles = tuple(self.auth_service.policy.token_roles)
        return OAuthPrincipal(
            user_id=managed.email,
            roles=roles,
            tenant_id=managed.tenant_id,
            allowed_workspaces=None,
            auth_source="session",
        )

    def resolve_approval_token_principal(self, raw_token: str | None) -> OAuthPrincipal | None:
        token = (raw_token or "").strip()
        if not token:
            return None

        # Constant-time scan over static KNOWGATE_API_TOKENS so timing does not reveal valid tokens.
        matched_binding: dict[str, Any] | None = None
        token_bytes = token.encode("utf-8")
        for reg_token, binding in self.token_registry.items():
            if hmac.compare_digest(reg_token.encode("utf-8"), token_bytes):
                matched_binding = binding

        if isinstance(matched_binding, dict) and matched_binding.get("user_id"):
            user_id = str(matched_binding["user_id"])
            tenant_id = str(matched_binding.get("tenant_id") or self.default_tenant)
            email = normalize_email(user_id)
            if (
                self.auth_service is not None
                and email is not None
                and is_allowed_email(email, self.auth_service.policy.allowed_domains)
                and self.auth_service.store.employee_access(tenant_id, email).disabled
            ):
                return None
            raw_ws = matched_binding.get("allowed_workspaces")
            allowed_ws: tuple[str, ...] | None = None
            if raw_ws is not None:
                allowed_ws = (
                    tuple(str(w).strip() for w in raw_ws if isinstance(w, str) and w.strip())
                    if isinstance(raw_ws, list)
                    else ()
                )
            return OAuthPrincipal(
                user_id=user_id,
                roles=tuple(str(r) for r in matched_binding.get("roles", [])),
                tenant_id=tenant_id,
                allowed_workspaces=allowed_ws,
                auth_source="static",
            )

        if self.auth_service is not None:
            identity = self.auth_service.resolve_token(token)
            if identity is not None:
                return OAuthPrincipal(
                    user_id=identity.user_id,
                    roles=tuple(identity.roles),
                    tenant_id=identity.tenant_id,
                    allowed_workspaces=None,
                    auth_source="issued_token",
                )
        return None

    # ------------------------------------------------------------------
    # Authorization Code Issuance & Token Exchange
    # ------------------------------------------------------------------

    def issue_authorization_code(self, auth_req: AuthorizeRequest, principal: OAuthPrincipal) -> str:
        effective_ws = _intersect_workspaces(principal.allowed_workspaces, auth_req.client.allowed_workspaces)
        bound_principal = OAuthPrincipal(
            user_id=principal.user_id,
            roles=principal.roles,
            tenant_id=principal.tenant_id,
            allowed_workspaces=effective_ws,
            auth_source=principal.auth_source,
        )
        raw_code = secrets.token_urlsafe(32)
        code_digest = _sha256_hex(raw_code)
        now_ts = self.now().timestamp()
        record = _AuthCodeRecord(
            client_id=auth_req.client.client_id,
            redirect_uri=auth_req.redirect_uri,
            code_challenge=auth_req.code_challenge,
            resource=auth_req.resource,
            scopes=auth_req.scopes,
            principal=bound_principal,
            expires_at=now_ts + self.code_ttl_seconds,
        )
        with self._lock:
            expired = [k for k, v in self._codes.items() if now_ts >= v.expires_at]
            for k in expired:
                self._codes.pop(k, None)
            if len(self._codes) >= _MAX_PENDING_CODES:
                oldest = min(self._codes, key=lambda k: self._codes[k].expires_at)
                self._codes.pop(oldest, None)
            self._codes[code_digest] = record
        return raw_code

    def authenticate_client(
        self,
        *,
        authorization_header: str | None,
        form_client_id: str | None,
        form_client_secret: str | None,
    ) -> McpOAuthClient:
        """Authenticate token endpoint client via client_secret_basic or client_secret_post."""
        has_basic = bool(authorization_header and authorization_header.strip())
        has_post_secret = bool(form_client_secret)
        if has_basic and has_post_secret:
            raise McpOAuthError(
                "invalid_request",
                "Multiple client authentication methods provided",
                status_code=400,
            )

        used_basic = False
        cid: str | None = None
        secret_candidates: list[str] = []

        if has_basic:
            used_basic = True
            header = (authorization_header or "").strip()
            scheme, _, b64_part = header.partition(" ")
            if scheme.lower() != "basic" or not b64_part.strip():
                raise McpOAuthError(
                    "invalid_client",
                    "Client authentication failed",
                    status_code=401,
                    www_authenticate='Basic realm="knowgate-oauth"',
                )
            try:
                decoded = base64.b64decode(b64_part.strip(), validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError) as exc:
                raise McpOAuthError(
                    "invalid_client",
                    "Client authentication failed",
                    status_code=401,
                    www_authenticate='Basic realm="knowgate-oauth"',
                ) from exc
            if ":" not in decoded:
                raise McpOAuthError(
                    "invalid_client",
                    "Client authentication failed",
                    status_code=401,
                    www_authenticate='Basic realm="knowgate-oauth"',
                )
            raw_cid, raw_sec = decoded.split(":", 1)
            # RFC 6749 §2.3.1 form-urlencoded Basic credentials, with raw fallback for
            # clients that do not percent-encode '+' in base64 client secrets.
            cid = unquote_plus(raw_cid)
            if cid not in self.clients and raw_cid in self.clients:
                cid = raw_cid
            decoded_sec = unquote_plus(raw_sec)
            secret_candidates.append(decoded_sec)
            if raw_sec != decoded_sec:
                secret_candidates.append(raw_sec)
            if form_client_id and form_client_id.strip() != cid:
                raise McpOAuthError(
                    "invalid_client",
                    "Client authentication failed",
                    status_code=401,
                    www_authenticate='Basic realm="knowgate-oauth"',
                )
        else:
            cid = (form_client_id or "").strip()
            if form_client_secret:
                secret_candidates.append(form_client_secret)

        client = self.clients.get(cid or "")
        matched = False
        if client is not None and secret_candidates:
            expected_bytes = client.client_secret.encode("utf-8")
            for candidate in secret_candidates:
                if hmac.compare_digest(expected_bytes, candidate.encode("utf-8")):
                    matched = True
        if client is None or not matched:
            raise McpOAuthError(
                "invalid_client",
                "Client authentication failed",
                status_code=401,
                www_authenticate='Basic realm="knowgate-oauth"' if used_basic else None,
            )
        return client

    def _mint_tokens(
        self,
        *,
        client_id: str,
        resource: str,
        scopes: tuple[str, ...],
        principal: OAuthPrincipal,
    ) -> dict[str, Any]:
        now_ts = int(self.now().timestamp())
        base_claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": principal.user_id,
            "aud": resource,
            "client_id": client_id,
            "scope": " ".join(scopes),
            "tenant_id": principal.tenant_id,
            "roles": list(principal.roles),
            "auth_source": principal.auth_source,
            "iat": now_ts,
        }
        if principal.allowed_workspaces is not None:
            base_claims["allowed_workspaces"] = list(principal.allowed_workspaces)

        access_claims = {
            **base_claims,
            "typ": "mcp_access",
            "jti": secrets.token_urlsafe(16),
            "exp": now_ts + self.access_token_ttl_seconds,
        }
        refresh_claims = {
            **base_claims,
            "typ": "mcp_refresh",
            "jti": secrets.token_urlsafe(16),
            "exp": now_ts + self.refresh_token_ttl_seconds,
        }
        access_token = jwt.encode(access_claims, self._access_key, algorithm="HS256")
        refresh_token = jwt.encode(refresh_claims, self._refresh_key, algorithm="HS256")
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": self.access_token_ttl_seconds,
            "refresh_token": refresh_token,
            "scope": " ".join(scopes),
        }

    def exchange_authorization_code(
        self,
        *,
        client: McpOAuthClient,
        code: str | None,
        redirect_uri: str | None,
        code_verifier: str | None,
        resource: str | None = None,
    ) -> dict[str, Any]:
        raw_code = (code or "").strip()
        if not raw_code or not redirect_uri or not code_verifier:
            raise McpOAuthError(
                "invalid_request",
                "code, redirect_uri, and code_verifier are required",
                status_code=400,
            )

        # Pop atomically before validating so even a failed attempt burns the single-use code.
        code_digest = _sha256_hex(raw_code)
        with self._lock:
            record = self._codes.pop(code_digest, None)
        if record is None:
            raise McpOAuthError("invalid_grant", "Invalid or already used authorization code", status_code=400)

        if self.now().timestamp() >= record.expires_at:
            raise McpOAuthError("invalid_grant", "Authorization code expired", status_code=400)
        if record.client_id != client.client_id:
            raise McpOAuthError("invalid_grant", "Authorization code was not issued to this client", status_code=400)
        if record.redirect_uri != redirect_uri.strip():
            raise McpOAuthError("invalid_grant", "redirect_uri mismatch", status_code=400)

        verifier = code_verifier.strip()
        if not _CODE_VERIFIER_RE.fullmatch(verifier):
            raise McpOAuthError("invalid_grant", "PKCE code_verifier verification failed", status_code=400)
        computed = pkce_s256_challenge(verifier)
        if not hmac.compare_digest(computed.encode("ascii"), record.code_challenge.encode("ascii")):
            raise McpOAuthError("invalid_grant", "PKCE code_verifier verification failed", status_code=400)

        if resource is not None and resource.strip():
            if normalize_resource_uri(resource) != normalize_resource_uri(record.resource):
                raise McpOAuthError("invalid_target", "Requested resource does not match authorization grant", status_code=400)

        return self._mint_tokens(
            client_id=client.client_id,
            resource=record.resource,
            scopes=record.scopes,
            principal=record.principal,
        )

    def _decode_jwt(self, raw_token: str, *, key: bytes, expected_typ: str) -> dict[str, Any] | None:
        if not raw_token or raw_token.count(".") != 2 or len(raw_token) > 4096:
            return None
        try:
            claims = jwt.decode(
                raw_token,
                key,
                algorithms=["HS256"],
                audience=self.resource_url,
                issuer=self.issuer,
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat", "typ", "client_id", "tenant_id"],
                    "verify_exp": False,
                    "verify_iat": False,
                },
            )
        except jwt.InvalidTokenError:
            return None
        if not isinstance(claims, dict) or claims.get("typ") != expected_typ:
            return None
        exp = claims.get("exp")
        iat = claims.get("iat")
        if (
            not isinstance(exp, (int, float))
            or isinstance(exp, bool)
            or not isinstance(iat, (int, float))
            or isinstance(iat, bool)
        ):
            return None
        now_ts = int(self.now().timestamp())
        if now_ts > int(exp) + _JWT_LEEWAY_SECONDS or int(iat) > now_ts + _JWT_LEEWAY_SECONDS:
            return None
        return claims

    def _resolve_live_auth_status(
        self,
        *,
        user_id: str,
        tenant_id: str,
        auth_source: str,
    ) -> tuple[bool, MembershipSnapshot | None]:
        """Verify live employee access & membership when auth_service is active."""
        if self.auth_service is None:
            return True, None
        email = normalize_email(user_id)
        if email is None:
            return True, None
        managed_domain = not self.auth_service.policy.allowed_domains or is_allowed_email(
            email, self.auth_service.policy.allowed_domains
        )
        if not managed_domain and auth_source == "static":
            return True, None
        now = self.auth_service.now()
        if not self.auth_service.store.employee_access(tenant_id, email).allows(now):
            return False, None
        if auth_source in ("session", "issued_token") and self.auth_service.membership_store is not None:
            snapshot = self.auth_service.membership_store.membership_snapshot(tenant_id, email)
            if not snapshot.active:
                return False, None
            return True, snapshot
        return True, None

    def exchange_refresh_token(
        self,
        *,
        client: McpOAuthClient,
        refresh_token: str | None,
        scope: str | None = None,
        resource: str | None = None,
    ) -> dict[str, Any]:
        raw_refresh = (refresh_token or "").strip()
        if not raw_refresh:
            raise McpOAuthError("invalid_request", "refresh_token is required", status_code=400)

        claims = self._decode_jwt(raw_refresh, key=self._refresh_key, expected_typ="mcp_refresh")
        if claims is None:
            raise McpOAuthError("invalid_grant", "Invalid or expired refresh token", status_code=400)
        if str(claims.get("client_id") or "") != client.client_id:
            raise McpOAuthError("invalid_grant", "Refresh token was not issued to this client", status_code=400)

        if resource is not None and resource.strip():
            if normalize_resource_uri(resource) != normalize_resource_uri(self.resource_url):
                raise McpOAuthError("invalid_target", "Requested resource does not match refresh token", status_code=400)

        granted_scopes = _parse_scopes(str(claims.get("scope") or ""))
        effective_scopes = granted_scopes
        if scope is not None and scope.strip():
            try:
                requested = _parse_scopes(scope)
            except ValueError as exc:
                raise McpOAuthError("invalid_scope", "Invalid scope requested", status_code=400) from exc
            if not requested or any(s not in granted_scopes for s in requested):
                raise McpOAuthError("invalid_scope", "Requested scope exceeds original grant", status_code=400)
            effective_scopes = requested

        user_id = str(claims.get("sub") or "")
        tenant_id = str(claims.get("tenant_id") or self.default_tenant)
        auth_source = str(claims.get("auth_source") or "static")
        allowed, _ = self._resolve_live_auth_status(
            user_id=user_id,
            tenant_id=tenant_id,
            auth_source=auth_source,
        )
        if not allowed:
            raise McpOAuthError("invalid_grant", "User account is no longer active", status_code=400)

        raw_roles = claims.get("roles")
        roles = tuple(str(r) for r in raw_roles if isinstance(r, str)) if isinstance(raw_roles, list) else ()
        raw_ws = claims.get("allowed_workspaces")
        allowed_ws = (
            tuple(str(w).strip() for w in raw_ws if isinstance(w, str) and w.strip())
            if isinstance(raw_ws, list)
            else None
        )
        effective_ws = _intersect_workspaces(allowed_ws, client.allowed_workspaces)
        principal = OAuthPrincipal(
            user_id=user_id,
            roles=roles,
            tenant_id=tenant_id,
            allowed_workspaces=effective_ws,
            auth_source=auth_source,
        )
        return self._mint_tokens(
            client_id=client.client_id,
            resource=self.resource_url,
            scopes=effective_scopes,
            principal=principal,
        )

    def verify_access_token(self, raw_token: str) -> VerifiedMcpOAuthToken | None:
        """Verify an audience-bound MCP OAuth 2.1 access token (returns None on any failure)."""
        claims = self._decode_jwt(raw_token, key=self._access_key, expected_typ="mcp_access")
        if claims is None:
            return None
        client_id = str(claims.get("client_id") or "")
        client = self.clients.get(client_id)
        if client is None:
            return None
        user_id = str(claims.get("sub") or "").strip()
        tenant_id = str(claims.get("tenant_id") or "").strip()
        if not user_id or not tenant_id:
            return None
        auth_source = str(claims.get("auth_source") or "static")
        allowed, membership = self._resolve_live_auth_status(
            user_id=user_id,
            tenant_id=tenant_id,
            auth_source=auth_source,
        )
        if not allowed:
            return None
        try:
            scopes = _parse_scopes(str(claims.get("scope") or ""))
        except ValueError:
            return None
        raw_roles = claims.get("roles")
        roles = tuple(str(r) for r in raw_roles if isinstance(r, str)) if isinstance(raw_roles, list) else ()
        raw_ws = claims.get("allowed_workspaces")
        allowed_ws = (
            tuple(str(w).strip() for w in raw_ws if isinstance(w, str) and w.strip())
            if isinstance(raw_ws, list)
            else None
        )
        effective_ws = _intersect_workspaces(allowed_ws, client.allowed_workspaces)
        return VerifiedMcpOAuthToken(
            user_id=user_id,
            roles=roles,
            tenant_id=tenant_id,
            client_id=client_id,
            scopes=scopes,
            allowed_workspaces=effective_ws,
            membership=membership,
        )


# ---------------------------------------------------------------------------
# HTML Consent Rendering & FastAPI Route Registration
# ---------------------------------------------------------------------------


def _apply_oauth_headers(response: Response, *, redirect_origin: str | None = None) -> Response:
    for key, value in SECURITY_HEADERS.items():
        response.headers[key] = value
    if redirect_origin:
        # Per WHATWG Fetch, Referrer-Policy: no-referrer causes Chromium to send Origin: null
        # on same-origin <form method="post"> navigations. Use same-origin on consent HTML
        # (never sending Referer cross-origin); 302 callback redirects keep no-referrer.
        response.headers["Referrer-Policy"] = "same-origin"
        # Chromium enforces CSP form-action across the entire 302 redirect chain after a form
        # POST. Allow https: for HTTPS callbacks (which may redirect onward to the app host)
        # while pinning loopback HTTP callbacks to their exact origin.
        form_action_target = "https:" if redirect_origin.startswith("https://") else redirect_origin
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
            f"object-src 'none'; base-uri 'none'; form-action 'self' {form_action_target}; frame-ancestors 'none'"
        )
    return response


def _render_consent_html(
    *,
    auth_req: AuthorizeRequest,
    csrf_token: str,
    signed_in_user: str | None,
    oidc_provider_name: str | None,
    oidc_login_url: str | None,
    allow_token_approval: bool,
    error_message: str | None = None,
) -> str:
    esc_client = html.escape(auth_req.client.display_name)
    esc_client_id = html.escape(auth_req.client.client_id)
    esc_redirect = html.escape(auth_req.redirect_uri)
    esc_resource = html.escape(auth_req.resource)
    esc_csrf = html.escape(csrf_token, quote=True)
    state_input = (
        f'\n    <input type="hidden" name="state" value="{html.escape(auth_req.state, quote=True)}">'
        if auth_req.state is not None
        else ""
    )
    scope_items = "".join(f"<li>{html.escape(s)}</li>" for s in auth_req.scopes)
    error_block = f'<div class="error-banner" role="alert">{html.escape(error_message)}</div>' if error_message else ""

    if signed_in_user:
        auth_section = (
            f'<p class="notice strong">Signed in as <code>{html.escape(signed_in_user)}</code>.</p>'
        )
        can_approve = True
    else:
        parts: list[str] = []
        if oidc_provider_name and oidc_login_url:
            esc_prov = html.escape(oidc_provider_name)
            esc_url = html.escape(oidc_login_url, quote=True)
            parts.append(
                '<div class="actions">'
                f'<a class="btn-link" href="{esc_url}">Sign in with {esc_prov}</a>'
                "</div>"
            )
            if allow_token_approval:
                parts.append('<p class="sso-divider">or approve directly with your KnowGate API token</p>')
        if allow_token_approval:
            parts.append(
                '<label for="approval_token">KnowGate API Token</label>'
                '<input id="approval_token" name="approval_token" type="password" '
                'autocomplete="off" placeholder="Paste your KnowGate Bearer token">'
            )
        auth_section = "\n".join(parts)
        can_approve = allow_token_approval

    approve_btn = (
        '<button type="submit" name="action" value="approve">Approve Access</button>'
        if can_approve
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<title>Authorize MCP Client — KnowGate</title>
<link rel="stylesheet" href="/oauth/style.css">
</head>
<body>
<main>
  <h1>Authorize MCP Access</h1>
  <p class="lead"><strong>{esc_client}</strong> is requesting OAuth 2.1 access to your KnowGate MCP endpoint.</p>
  {error_block}
  <dl class="meta">
    <dt>Client ID</dt><dd><code>{esc_client_id}</code></dd>
    <dt>MCP Resource</dt><dd><code>{esc_resource}</code></dd>
    <dt>Redirect URI</dt><dd><code>{esc_redirect}</code></dd>
    <dt>Scopes</dt><dd><ul class="scope-list">{scope_items}</ul></dd>
  </dl>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{esc_csrf}">{state_input}
    {auth_section}
    <div class="actions-row">
      {approve_btn}
      <button type="submit" name="action" value="deny" class="deny">Deny</button>
    </div>
  </form>
</main>
</body>
</html>
"""


def _oauth_error_redirect(redirect_uri: str, error: str, description: str, state: str | None = None) -> RedirectResponse:
    params: dict[str, str] = {"error": error, "error_description": description}
    if state is not None:
        params["state"] = state
    resp = RedirectResponse(url=_append_query_params(redirect_uri, params), status_code=302)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _oauth_json_error(exc: McpOAuthError) -> JSONResponse:
    headers = {"Cache-Control": "no-store", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff"}
    if exc.www_authenticate:
        headers["WWW-Authenticate"] = exc.www_authenticate
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.error, "error_description": exc.description},
        headers=headers,
    )


def _check_same_origin_post(request: Request, issuer: str) -> bool:
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site.strip().lower() not in _ALLOWED_FETCH_SITES:
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    normalized = _origin_of(origin)
    if normalized is None:
        return False
    issuer_origin = _origin_of(issuer)
    if issuer_origin and normalized == issuer_origin:
        return True
    host = (request.headers.get("host") or "").strip().lower()
    if host and urlsplit(normalized).netloc == host:
        return True
    return False


def register_mcp_oauth_routes(app: FastAPI, oauth_service: McpOAuthService) -> None:
    """Register opt-in MCP OAuth 2.1 discovery, authorize, and token routes."""

    @app.get("/oauth/style.css", include_in_schema=False)
    def oauth_style() -> Response:
        return _apply_oauth_headers(
            Response(content=LOGIN_CSS + _OAUTH_EXTRA_CSS, media_type="text/css; charset=utf-8")
        )

    @app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
    @app.get("/.well-known/oauth-protected-resource/mcp", include_in_schema=False)
    def oauth_protected_resource() -> JSONResponse:
        return JSONResponse(
            content=oauth_service.protected_resource_metadata(),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/.well-known/oauth-authorization-server", include_in_schema=False)
    def oauth_authorization_server() -> JSONResponse:
        return JSONResponse(
            content=oauth_service.authorization_server_metadata(),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    def _build_oidc_login_url(request: Request) -> str | None:
        if not oauth_service.oidc_provider_name:
            return None
        query = request.url.query
        next_path = f"/oauth/authorize?{query}" if query else "/oauth/authorize"
        if len(next_path) > _MAX_OIDC_NEXT_LEN:
            return None
        return f"/auth/oidc/login?{urlencode({'purpose': 'session', 'next': next_path})}"

    @app.get("/oauth/authorize", include_in_schema=False)
    async def oauth_authorize_get(
        request: Request,
        client_id: str | None = None,
        redirect_uri: str | None = None,
        response_type: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        scope: str | None = None,
        state: str | None = None,
        resource: str | None = None,
    ) -> Response:
        try:
            auth_req = oauth_service.validate_authorize_params(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope,
                state=state,
                resource=resource,
            )
        except McpOAuthError as exc:
            if exc.redirect_uri:
                return _oauth_error_redirect(exc.redirect_uri, exc.error, exc.description, exc.state)
            return _apply_oauth_headers(
                Response(content=exc.description, status_code=exc.status_code, media_type="text/plain")
            )

        session_principal = await run_in_threadpool(
            oauth_service.resolve_browser_session_principal,
            request.cookies.get(BROWSER_SESSION_COOKIE),
        )
        csrf_token, csrf_cookie = oauth_service.build_consent_csrf(auth_req)
        page_html = _render_consent_html(
            auth_req=auth_req,
            csrf_token=csrf_token,
            signed_in_user=session_principal.user_id if session_principal is not None else None,
            oidc_provider_name=oauth_service.oidc_provider_name,
            oidc_login_url=_build_oidc_login_url(request) if session_principal is None else None,
            allow_token_approval=oauth_service.allow_token_approval,
        )
        resp = HTMLResponse(content=page_html, status_code=200)
        resp.set_cookie(
            oauth_service.csrf_cookie_name,
            csrf_cookie,
            max_age=_CSRF_TTL_SECONDS,
            path="/",
            secure=oauth_service.secure_cookies,
            httponly=True,
            samesite="lax",
        )
        return _apply_oauth_headers(resp, redirect_origin=_origin_of(auth_req.redirect_uri))

    @app.post("/oauth/authorize", include_in_schema=False)
    async def oauth_authorize_post(request: Request) -> Response:
        def _clear_csrf(resp: Response) -> Response:
            resp.delete_cookie(
                oauth_service.csrf_cookie_name,
                path="/",
                secure=oauth_service.secure_cookies,
                httponly=True,
                samesite="lax",
            )
            return resp

        if not _check_same_origin_post(request, oauth_service.issuer):
            return _clear_csrf(
                _apply_oauth_headers(
                    Response(content="Cross-site request rejected", status_code=403, media_type="text/plain")
                )
            )

        form = await request.form()
        raw_csrf = form.get("csrf_token")
        raw_state = form.get("state")
        raw_action = form.get("action")
        raw_token = form.get("approval_token")
        form_csrf = raw_csrf if isinstance(raw_csrf, str) else None
        form_state = raw_state if isinstance(raw_state, str) else None
        action = raw_action.strip().lower() if isinstance(raw_action, str) else ""
        approval_token = raw_token if isinstance(raw_token, str) else None

        try:
            auth_req = oauth_service.verify_consent_csrf(
                request.cookies.get(oauth_service.csrf_cookie_name),
                form_csrf,
                form_state=form_state,
            )
        except McpOAuthError as exc:
            return _clear_csrf(
                _apply_oauth_headers(
                    Response(content=exc.description, status_code=exc.status_code, media_type="text/plain")
                )
            )

        if action == "deny":
            return _clear_csrf(
                _oauth_error_redirect(
                    auth_req.redirect_uri,
                    "access_denied",
                    "User denied authorization",
                    auth_req.state,
                )
            )
        if action != "approve":
            return _clear_csrf(
                _apply_oauth_headers(
                    Response(content="Invalid authorization action", status_code=400, media_type="text/plain")
                )
            )

        principal = await run_in_threadpool(
            oauth_service.resolve_browser_session_principal,
            request.cookies.get(BROWSER_SESSION_COOKIE),
        )
        if principal is None and approval_token:
            principal = await run_in_threadpool(
                oauth_service.resolve_approval_token_principal,
                approval_token,
            )

        if principal is None:
            fresh_csrf, fresh_cookie = oauth_service.build_consent_csrf(auth_req)
            retry_oidc_url: str | None = None
            if oauth_service.oidc_provider_name:
                retry_params: dict[str, str] = {
                    "client_id": auth_req.client.client_id,
                    "redirect_uri": auth_req.redirect_uri,
                    "response_type": "code",
                    "code_challenge": auth_req.code_challenge,
                    "code_challenge_method": "S256",
                    "scope": " ".join(auth_req.scopes),
                    "resource": auth_req.resource,
                }
                if auth_req.state is not None:
                    retry_params["state"] = auth_req.state
                next_retry = f"/oauth/authorize?{urlencode(retry_params)}"
                if len(next_retry) <= _MAX_OIDC_NEXT_LEN:
                    retry_oidc_url = f"/auth/oidc/login?{urlencode({'purpose': 'session', 'next': next_retry})}"
            page_html = _render_consent_html(
                auth_req=auth_req,
                csrf_token=fresh_csrf,
                signed_in_user=None,
                oidc_provider_name=oauth_service.oidc_provider_name,
                oidc_login_url=retry_oidc_url,
                allow_token_approval=oauth_service.allow_token_approval,
                error_message="Authentication required. Sign in or provide a valid KnowGate API token.",
            )
            resp = HTMLResponse(content=page_html, status_code=401)
            resp.set_cookie(
                oauth_service.csrf_cookie_name,
                fresh_cookie,
                max_age=_CSRF_TTL_SECONDS,
                path="/",
                secure=oauth_service.secure_cookies,
                httponly=True,
                samesite="lax",
            )
            return _apply_oauth_headers(resp, redirect_origin=_origin_of(auth_req.redirect_uri))

        code = oauth_service.issue_authorization_code(auth_req, principal)
        params: dict[str, str] = {"code": code}
        if auth_req.state is not None:
            params["state"] = auth_req.state
        redirect = RedirectResponse(url=_append_query_params(auth_req.redirect_uri, params), status_code=302)
        redirect.headers["Cache-Control"] = "no-store"
        redirect.headers["Pragma"] = "no-cache"
        redirect.headers["Referrer-Policy"] = "no-referrer"
        logger.info("Issued MCP OAuth authorization code for client_id=%s", auth_req.client.client_id)
        return _clear_csrf(redirect)

    @app.post("/oauth/token", include_in_schema=False)
    async def oauth_token(request: Request) -> JSONResponse:
        form = await request.form()

        def _f(name: str) -> str | None:
            val = form.get(name)
            return val if isinstance(val, str) else None

        try:
            client = oauth_service.authenticate_client(
                authorization_header=request.headers.get("authorization"),
                form_client_id=_f("client_id"),
                form_client_secret=_f("client_secret"),
            )
            grant_type = (_f("grant_type") or "").strip()
            if grant_type == "authorization_code":
                payload = await run_in_threadpool(
                    oauth_service.exchange_authorization_code,
                    client=client,
                    code=_f("code"),
                    redirect_uri=_f("redirect_uri"),
                    code_verifier=_f("code_verifier"),
                    resource=_f("resource"),
                )
            elif grant_type == "refresh_token":
                payload = await run_in_threadpool(
                    oauth_service.exchange_refresh_token,
                    client=client,
                    refresh_token=_f("refresh_token"),
                    scope=_f("scope"),
                    resource=_f("resource"),
                )
            else:
                raise McpOAuthError(
                    "unsupported_grant_type",
                    "Supported grant types: authorization_code, refresh_token",
                    status_code=400,
                )
        except McpOAuthError as exc:
            logger.info("MCP OAuth token error: error=%s status=%d", exc.error, exc.status_code)
            return _oauth_json_error(exc)

        logger.info("Issued MCP OAuth token for client_id=%s grant_type=%s", client.client_id, grant_type)
        return JSONResponse(
            status_code=200,
            content=payload,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
