"""RustSSO 전용 콘솔 로그인 RP: 공개 클라이언트 PKCE(S256), EdDSA/ES256 ID 토큰, 백채널 로그아웃.

`auth/oidc.py`(client_secret + RS256 + 이메일 매칭)와 계약이 달라 따로 둔 어댑터다. 기본값은 꺼짐이고,
이 모듈은 라우트·DB·환경 변수를 다루지 않는다.

불변식
- 닫힌 실패: 거부는 모두 `RustSsoAuthError`이고 고정된 사유 코드만 싣는다. 토큰·코드·verifier·응답 본문은
  오류·`repr`·로그에 나오지 않는다.
- 설정이 하나라도 어긋나면 `load_console_config`가 None을 돌려준다. 이 어댑터만 꺼지고 기존 로그인은 그대로다.
- 신원은 `(iss, sub)` 표에서만 나온다. 이메일 매칭·자동 가입·그룹 승격은 없고, `local_email`은 표시용이다.
- 엔드포인트와 JWKS 주소는 고정된 issuer에서만 만든다. discovery는 그 값과 같은지 확인하는 용도이고,
  토큰 헤더의 키나 키 주소(`jku`·`x5u`·`jwk`·`x5c`)는 쓰지 않는다. 리다이렉트는 따라가지 않는다.
- 서명 알고리즘은 EdDSA(Ed25519)와 ES256(P-256)뿐이고, `kid`가 가리키는 키의 종류와 같아야 한다.

호출하는 쪽의 책임
- `RustSsoLoginFlow`는 서버에만 저장하고 브라우저에 묶는다. `complete_login`을 부르기 전에 원자적으로 소비한다.
- `validate_logout_token`의 `consume_jti`와 세션 폐기는 한 트랜잭션에 둔다. 따로 커밋하면 폐기가 실패했을 때
  issuer의 재전송이 재사용으로 거부된다.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import secrets
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from knowgate.adapters.egress import open_safe_http_client as _open_safe_http_client
from knowgate.adapters.egress import validate_https_base_url as _validate_https_base_url
from knowgate.auth.oidc import pkce_s256_challenge

logger = logging.getLogger("knowgate.auth.rustsso_oidc")

CALLBACK_PATH = "/auth/oidc/callback"
DEFAULT_NEXT_PATH = "/console/status"
ALLOWED_NEXT_PATHS = frozenset({DEFAULT_NEXT_PATH})
CONSOLE_PERMISSIONS = frozenset({"status.read"})
BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

FLOW_TTL_SECONDS = 300
CLOCK_SKEW_SECONDS = 30  # 미래의 iat·nbf·auth_time에만 준다. exp에는 여유를 두지 않는다.
DISCOVERY_TTL_SECONDS = 3600.0
JWKS_TTL_SECONDS = 300.0
MIN_REFRESH_INTERVAL_SECONDS = 30.0
MAX_RESPONSE_BYTES = 64 * 1024
MAX_TOKEN_LENGTH = 16 * 1024
MAX_PARAM_LENGTH = 4096

# (kty, crv) -> 그 키로 허용하는 유일한 서명 알고리즘
_KEY_ALGORITHMS = {("OKP", "Ed25519"): "EdDSA", ("EC", "P-256"): "ES256"}
_JWK_LOADERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "EdDSA": jwt.algorithms.OKPAlgorithm.from_jwk,
    "ES256": jwt.algorithms.ECAlgorithm.from_jwk,
}
_FORBIDDEN_HEADERS = frozenset({"jku", "jwk", "x5u", "x5c", "crit"})
_BINDING_FIELDS = frozenset({"iss", "sub", "tenant_id", "user_id", "local_email", "permissions", "version"})


class RustSsoConfigError(ValueError):
    """설정 거부. 문구는 고정이며 설정값을 싣지 않는다."""


class RustSsoAuthError(Exception):
    """로그인·로그아웃 거부. `reason`은 고정된 사유 코드다."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _is_text(value: object, *, max_length: int = MAX_PARAM_LENGTH) -> bool:
    """정확히 `str`이고, 비어 있지 않으며, 공백·제어 문자가 없다."""
    return (
        type(value) is str
        and 0 < len(value) <= max_length
        and all(ch.isprintable() and not ch.isspace() for ch in value)
    )


def _is_canonical_uuid(value: object) -> bool:
    """소문자·하이픈 표준 표기의 UUID만 받는다. 같은 UUID의 다른 표기는 표의 다른 행이 될 수 있다."""
    if type(value) is not str:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _same(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8", "replace"), right.encode("utf-8", "replace"))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def _strict_json(raw: str | bytes) -> Any:
    """중복 키와 NaN을 거부하는 JSON 파서. 어떤 실패든 ValueError다."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


# --- 설정과 신원 표 ---------------------------------------------------------------------------


def _check_https_url(value: object, name: str, *, origin_only: bool = False) -> None:
    valid = False
    if _is_text(value) and not set("?#\\") & set(value):  # type: ignore[call-overload]
        try:
            # 끝의 '/'를 떼어 낸 값과 같아야 한다: issuer는 바이트 단위로 비교한다.
            valid = _validate_https_base_url(value) == value  # type: ignore[arg-type]
            url = urlsplit(value)  # type: ignore[type-var]
            valid = valid and url.port != 0 and not (origin_only and url.path)
        except ValueError:
            valid = False
    if not valid:
        raise RustSsoConfigError(f"{name} must be a public https URL without credentials, query or trailing slash")


@dataclass(frozen=True, kw_only=True)
class RustSsoSubjectBinding:
    """소유자가 미리 승인한 RustSSO 신원 하나와 로컬 사용자의 연결."""

    iss: str
    sub: str
    tenant_id: str
    user_id: str
    local_email: str  # 표시용. 인증이나 매칭에 쓰지 않는다.
    permissions: frozenset[str]
    version: int

    def __post_init__(self) -> None:
        _check_https_url(self.iss, "binding iss")
        if not _is_canonical_uuid(self.sub):
            raise RustSsoConfigError("binding sub must be a canonical UUID")
        if not _is_text(self.tenant_id) or not _is_text(self.user_id):
            raise RustSsoConfigError("binding tenant_id and user_id must be non-empty text")
        if not _is_text(self.local_email) or not all(self.local_email.partition("@")) or self.local_email.count("@") != 1:
            raise RustSsoConfigError("binding local_email must be an email address")
        if not isinstance(self.permissions, frozenset) or not self.permissions:
            raise RustSsoConfigError("binding permissions must be a non-empty set")
        if not self.permissions <= CONSOLE_PERMISSIONS:
            raise RustSsoConfigError("binding permissions must be known console permissions")
        if type(self.version) is not int or self.version < 1:
            raise RustSsoConfigError("binding version must be a positive integer")


def parse_subject_map(raw_json: object) -> tuple[RustSsoSubjectBinding, ...]:
    """신원 표 JSON 배열을 읽는다. 행 하나라도 어긋나면 표 전체를 거부한다."""
    rows: Any = None
    if type(raw_json) is str:
        try:
            rows = _strict_json(raw_json)
        except ValueError:
            rows = None
    if type(rows) is not list:
        raise RustSsoConfigError("subject map must be a JSON array without duplicate keys")
    bindings = []
    for row in rows:
        if type(row) is not dict or row.keys() != _BINDING_FIELDS:
            raise RustSsoConfigError("subject map rows must have exactly the binding fields")
        permissions = row["permissions"]
        if type(permissions) is not list or not all(type(item) is str for item in permissions):
            raise RustSsoConfigError("binding permissions must be a list of text")
        if len(set(permissions)) != len(permissions):
            raise RustSsoConfigError("binding permissions must not repeat")
        bindings.append(RustSsoSubjectBinding(**{**row, "permissions": frozenset(permissions)}))
    return tuple(bindings)


@dataclass(frozen=True, kw_only=True)
class RustSsoConsoleConfig:
    """콘솔 RP 설정. 만들 때 검증하고 이후 바뀌지 않는다. 빈 표는 유효하며 아무도 들이지 않는다."""

    issuer: str
    client_id: str
    public_base_url: str
    bindings: tuple[RustSsoSubjectBinding, ...] = ()

    def __post_init__(self) -> None:
        _check_https_url(self.issuer, "issuer")
        _check_https_url(self.public_base_url, "public_base_url", origin_only=True)
        if not _is_text(self.client_id):
            raise RustSsoConfigError("client_id must be non-empty text")
        if type(self.bindings) is not tuple or not all(isinstance(b, RustSsoSubjectBinding) for b in self.bindings):
            raise RustSsoConfigError("bindings must be a tuple of subject bindings")
        if any(binding.iss != self.issuer for binding in self.bindings):
            raise RustSsoConfigError("binding iss must be the configured issuer")
        if len({(b.iss, b.sub) for b in self.bindings}) != len(self.bindings):
            raise RustSsoConfigError("two bindings must not share the same subject")
        if len({(b.tenant_id, b.user_id) for b in self.bindings}) != len(self.bindings):
            raise RustSsoConfigError("two subjects must not map to the same local user")

    @property
    def redirect_uri(self) -> str:
        return self.public_base_url + CALLBACK_PATH

    @property
    def authorization_endpoint(self) -> str:
        return f"{self.issuer}/oauth2/authorize"

    @property
    def token_endpoint(self) -> str:
        return f"{self.issuer}/oauth2/token"

    @property
    def revocation_endpoint(self) -> str:
        return f"{self.issuer}/oauth2/revoke"

    @property
    def jwks_uri(self) -> str:
        return f"{self.issuer}/.well-known/jwks.json"

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    def binding_for(self, iss: str, sub: str) -> RustSsoSubjectBinding | None:
        return next((b for b in self.bindings if b.iss == iss and b.sub == sub), None)


def load_console_config(
    *, enabled: object, issuer: object, client_id: object, public_base_url: object, subject_map_json: object
) -> RustSsoConsoleConfig | None:
    """꺼져 있거나 설정이 어긋나면 None. 예외를 올리지 않으므로 기존 로그인의 기동을 막지 않는다."""
    if enabled is not True:
        return None
    try:
        return RustSsoConsoleConfig(
            issuer=issuer,  # type: ignore[arg-type]
            client_id=client_id,  # type: ignore[arg-type]
            public_base_url=public_base_url,  # type: ignore[arg-type]
            bindings=parse_subject_map(subject_map_json),
        )
    except RustSsoConfigError as exc:
        logger.error("RustSSO console login is disabled: %s", exc)
        return None


# --- 로그인 흐름과 콜백 -----------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class RustSsoLoginFlow:
    """로그인 시도 하나의 서버 쪽 상태. 비밀값이 있으므로 브라우저에 보내지 않는다."""

    issuer: str
    client_id: str
    redirect_uri: str
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    next_path: str
    expires_at: int


def checked_next_path(raw: str | None) -> str:
    """허용 목록과 정확히 같은 로컬 경로만 받는다. 값이 없을 때만 기본 경로를 쓴다."""
    if raw is None:
        return DEFAULT_NEXT_PATH
    if type(raw) is not str or raw not in ALLOWED_NEXT_PATHS:
        raise RustSsoAuthError("invalid_next_path")
    return raw


def validate_callback(
    config: RustSsoConsoleConfig, flow: RustSsoLoginFlow, params: Iterable[tuple[str, str]], *, now: int
) -> str:
    """콜백 쿼리를 검증하고 인가 코드를 돌려준다. `params`는 중복을 접지 않은 (이름, 값) 목록이어야 한다."""
    pairs = list(params)
    query = dict(pairs)
    if len(query) != len(pairs):
        raise RustSsoAuthError("duplicate_parameter")
    if (flow.issuer, flow.client_id, flow.redirect_uri) != (config.issuer, config.client_id, config.redirect_uri):
        raise RustSsoAuthError("flow_mismatch")
    if now >= flow.expires_at:
        raise RustSsoAuthError("flow_expired")
    state = query.get("state")
    if not _is_text(state) or not _same(state, flow.state):  # type: ignore[arg-type]
        raise RustSsoAuthError("state_mismatch")
    # RFC 9207: RustSSO는 성공과 오류 응답 모두에 iss를 싣는다. 없으면 거부한다.
    if query.get("iss") != config.issuer:
        raise RustSsoAuthError("issuer_mismatch")
    if "error" in query:
        raise RustSsoAuthError("provider_error")
    code = query.get("code")
    if not _is_text(code):
        raise RustSsoAuthError("missing_code")
    return code  # type: ignore[return-value]


# --- 검증 결과 --------------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class RustSsoTokens:
    """토큰 응답에서 쓰는 두 값. access token은 읽지 않고 버린다."""

    id_token: str = field(repr=False)
    refresh_token: str | None = field(repr=False)


@dataclass(frozen=True, kw_only=True)
class RustSsoIdentity:
    issuer: str
    subject: str
    sid: str | None
    auth_time: int | None
    issued_at: int
    expires_at: int


@dataclass(frozen=True, kw_only=True)
class RustSsoLogin:
    identity: RustSsoIdentity
    binding: RustSsoSubjectBinding
    next_path: str
    refresh_outstanding: bool  # 쓰지 않는 refresh token을 받았지만 폐기를 확인하지 못했다


@dataclass(frozen=True, kw_only=True)
class RustSsoLogout:
    """검증된 로그아웃 요청. `subject`와 `sid` 중 하나 이상이 있고, 있는 값은 모두 세션과 맞아야 한다."""

    issuer: str
    subject: str | None
    sid: str | None
    jti: str
    issued_at: int
    expires_at: int


# --- 고정 문서 캐시와 JWKS --------------------------------------------------------------------


class _PinnedDocument:
    """고정 URL 문서 하나의 캐시. 실패를 포함해 조회 간격을 제한하고, 만료된 값은 쓰지 않는다."""

    def __init__(self, load: Callable[[], Any], *, ttl: float, monotonic: Callable[[], float]) -> None:
        self._load = load
        self._ttl = ttl
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._value: Any = None
        self._loaded_at: float | None = None
        self._attempted_at: float | None = None

    def get(self, *, containing: str | None = None) -> Any:
        """캐시된 값. `containing`이 없으면 한 번 새로 받아 본다. 그래도 없는지는 호출자가 확인한다."""
        # 조회 중에도 잠금을 쥔다. 동시에 온 요청이 issuer에 겹쳐 묻지 않는다.
        with self._lock:
            now = self._monotonic()
            fresh = self._loaded_at is not None and now - self._loaded_at < self._ttl
            if fresh and (containing is None or containing in self._value):
                return self._value
            if self._attempted_at is not None and now - self._attempted_at < MIN_REFRESH_INTERVAL_SECONDS:
                if fresh:
                    return self._value
                raise RustSsoAuthError("issuer_unavailable")
            self._attempted_at = now
            self._value, self._loaded_at = self._load(), now
            return self._value


def parse_jwks(document: Any) -> dict[str, tuple[str, Any]]:
    """`kid -> (알고리즘, 공개키)`. 쓸 수 없는 키는 건너뛰고, `kid`가 겹치면 문서 전체를 거부한다."""
    entries = document.get("keys") if type(document) is dict else None
    if type(entries) is not list:
        raise RustSsoAuthError("invalid_jwks")
    seen: set[str] = set()
    keys: dict[str, tuple[str, Any]] = {}
    for jwk in entries:
        kid = jwk.get("kid") if type(jwk) is dict else None
        if not _is_text(kid):
            continue
        if kid in seen:
            raise RustSsoAuthError("invalid_jwks")
        seen.add(kid)
        kty, crv = jwk.get("kty"), jwk.get("crv")
        algorithm = _KEY_ALGORITHMS.get((kty, crv)) if type(kty) is str and type(crv) is str else None
        if algorithm is None or jwk.get("alg", algorithm) != algorithm or jwk.get("use", "sig") != "sig" or "d" in jwk:
            continue
        try:
            keys[kid] = (algorithm, _JWK_LOADERS[algorithm](jwk))
        except (jwt.InvalidKeyError, ValueError, TypeError):
            continue
    if not keys:
        raise RustSsoAuthError("invalid_jwks")
    return keys


# --- RP 클라이언트 ----------------------------------------------------------------------------


class RustSsoOidcClient:
    """RustSSO 콘솔 RP. 캐시 말고는 상태가 없고, 여러 스레드에서 함께 쓸 수 있다."""

    def __init__(
        self,
        config: RustSsoConsoleConfig,
        *,
        http_client: httpx.Client | None = None,
        timeout: float = 5.0,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._http_client = http_client
        self._timeout = timeout
        self._clock = clock
        self._monotonic = monotonic
        self._discovery = _PinnedDocument(self._load_discovery, ttl=DISCOVERY_TTL_SECONDS, monotonic=monotonic)
        self._jwks = _PinnedDocument(
            lambda: parse_jwks(self._fetch_json(config.jwks_uri)), ttl=JWKS_TTL_SECONDS, monotonic=monotonic
        )

    def __repr__(self) -> str:
        return f"RustSsoOidcClient(issuer={self.config.issuer!r}, client_id={self.config.client_id!r})"

    # 전송

    def _send(self, method: str, url: str, data: dict[str, str] | None = None) -> tuple[int, bytes] | None:
        """고정 URL 호출. 전송 실패, 기한 초과, 너무 큰 응답은 None이다."""
        deadline = self._monotonic() + self._timeout
        client, owned = _open_safe_http_client(url, timeout=self._timeout, http_client=self._http_client)
        try:
            with client.stream(
                method,
                url,
                data=data,
                headers={"Accept": "application/json"},
                timeout=self._timeout,
                follow_redirects=False,
            ) as response:
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    # httpx 기한은 단계별이다. 조금씩 흘려보내는 응답도 전체 기한에서 끊는다.
                    if len(body) > MAX_RESPONSE_BYTES or self._monotonic() > deadline:
                        return None
                return response.status_code, body
        except Exception:  # noqa: BLE001 - 어떤 전송 실패든 닫는다. 예외에는 요청 본문이 딸려 있어 올리지 않는다.
            return None
        finally:
            if owned:
                client.close()

    def _fetch_json(self, url: str) -> Any:
        answer = self._send("GET", url)
        if answer is None or answer[0] != 200:
            raise RustSsoAuthError("issuer_unavailable")
        try:
            return _strict_json(answer[1])
        except ValueError:
            raise RustSsoAuthError("issuer_unavailable") from None

    def _load_discovery(self) -> bool:
        document = self._fetch_json(self.config.discovery_url)
        pinned = {
            "issuer": self.config.issuer,
            "authorization_endpoint": self.config.authorization_endpoint,
            "token_endpoint": self.config.token_endpoint,
            "revocation_endpoint": self.config.revocation_endpoint,
            "jwks_uri": self.config.jwks_uri,
        }
        if type(document) is not dict or any(document.get(name) != value for name, value in pinned.items()):
            raise RustSsoAuthError("discovery_mismatch")
        return True

    # 로그인

    def begin_login(self, next_path: str | None = None) -> tuple[RustSsoLoginFlow, str]:
        """새 로그인 흐름과 브라우저를 보낼 인가 URL을 만든다."""
        destination = checked_next_path(next_path)
        self._discovery.get()
        flow = RustSsoLoginFlow(
            issuer=self.config.issuer,
            client_id=self.config.client_id,
            redirect_uri=self.config.redirect_uri,
            state=secrets.token_urlsafe(32),
            nonce=secrets.token_urlsafe(32),
            code_verifier=secrets.token_urlsafe(48),
            next_path=destination,
            expires_at=int(self._clock()) + FLOW_TTL_SECONDS,
        )
        query = urlencode(
            {
                "response_type": "code",
                "client_id": flow.client_id,
                "redirect_uri": flow.redirect_uri,
                "scope": "openid",
                "state": flow.state,
                "nonce": flow.nonce,
                "code_challenge": pkce_s256_challenge(flow.code_verifier),
                "code_challenge_method": "S256",
            }
        )
        return flow, f"{self.config.authorization_endpoint}?{query}"

    def complete_login(self, flow: RustSsoLoginFlow, params: Iterable[tuple[str, str]]) -> RustSsoLogin:
        """콜백을 끝까지 검증한다. `flow`는 부르기 전에 이미 소비되어 있어야 한다."""
        code = validate_callback(self.config, flow, params, now=int(self._clock()))
        self._discovery.get()
        tokens = self.exchange_code(flow, code)
        outstanding = False
        try:
            identity = self.verify_id_token(tokens.id_token, nonce=flow.nonce)
            binding = self.config.binding_for(identity.issuer, identity.subject)
            if binding is None:
                raise RustSsoAuthError("unmapped_subject")
        finally:
            # 거부된 로그인에서도 받은 refresh token은 남기지 않는다.
            if tokens.refresh_token is not None:
                outstanding = not self.revoke_refresh_token(tokens.refresh_token)
        return RustSsoLogin(
            identity=identity, binding=binding, next_path=flow.next_path, refresh_outstanding=outstanding
        )

    def exchange_code(self, flow: RustSsoLoginFlow, code: str) -> RustSsoTokens:
        answer = self._send(
            "POST",
            self.config.token_endpoint,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": flow.redirect_uri,
                "client_id": flow.client_id,
                "code_verifier": flow.code_verifier,
            },
        )
        if answer is None:
            raise RustSsoAuthError("issuer_unavailable")
        payload: Any = None
        if answer[0] == 200:
            try:
                payload = _strict_json(answer[1])
            except ValueError:
                payload = None
        if type(payload) is not dict:
            raise RustSsoAuthError("token_exchange_failed")
        id_token, refresh_token = payload.get("id_token"), payload.get("refresh_token")
        # id_token이 없어도 여기서 멈추지 않는다: 함께 온 refresh token을 폐기한 뒤 검증에서 거부된다.
        return RustSsoTokens(
            id_token=id_token if type(id_token) is str else "",
            refresh_token=refresh_token if type(refresh_token) is str and refresh_token else None,
        )

    def revoke_refresh_token(self, refresh_token: str) -> bool:
        """쓰지 않는 refresh token 계열을 폐기한다. 예외 대신 성공 여부를 돌려준다."""
        answer = self._send(
            "POST",
            self.config.revocation_endpoint,
            {"token": refresh_token, "client_id": self.config.client_id},
        )
        revoked = answer is not None and answer[0] == 200
        if not revoked:
            logger.warning("RustSSO refresh token revocation was not confirmed")
        return revoked

    # 토큰 검증

    def _verified_claims(self, token: object, *, allowed_typ: tuple[str | None, ...]) -> dict[str, Any]:
        """서명과 두 토큰에 공통인 클레임(iss·aud·시각)을 검증한다."""
        if not _is_text(token, max_length=MAX_TOKEN_LENGTH) or not token.isascii():  # type: ignore[attr-defined]
            raise RustSsoAuthError("malformed_token")
        try:
            head = token.split(".")[0]  # type: ignore[attr-defined]
            header = _strict_json(base64.b64decode(head + "=" * (-len(head) % 4), altchars=b"-_", validate=True))
        except ValueError:
            header = None
        if type(header) is not dict:
            raise RustSsoAuthError("malformed_token")
        algorithm, kid = header.get("alg"), header.get("kid")
        if type(algorithm) is not str or algorithm not in _JWK_LOADERS:
            raise RustSsoAuthError("algorithm_not_allowed")
        if _FORBIDDEN_HEADERS & header.keys():
            raise RustSsoAuthError("forbidden_header")
        if header.get("typ") not in allowed_typ:
            raise RustSsoAuthError("wrong_type")
        if not _is_text(kid):
            raise RustSsoAuthError("unknown_key")
        entry = self._jwks.get(containing=kid).get(kid)
        if entry is None:
            raise RustSsoAuthError("unknown_key")
        key_algorithm, key = entry
        if key_algorithm != algorithm:
            raise RustSsoAuthError("algorithm_mismatch")
        claims: Any = None
        try:
            claims = _strict_json(jwt.PyJWS().decode(token, key=key, algorithms=[key_algorithm]))  # type: ignore[arg-type]
        except jwt.InvalidSignatureError:
            raise RustSsoAuthError("invalid_signature") from None
        except (jwt.PyJWTError, ValueError):
            claims = None
        if type(claims) is not dict:
            raise RustSsoAuthError("malformed_token")

        client_id = self.config.client_id
        if claims.get("iss") != self.config.issuer:
            raise RustSsoAuthError("wrong_issuer")
        if claims.get("aud") not in (client_id, [client_id]) or claims.get("azp", client_id) != client_id:
            raise RustSsoAuthError("wrong_audience")
        now = int(self._clock())
        issued_at, expires_at = claims.get("iat"), claims.get("exp")
        if type(issued_at) is not int or type(expires_at) is not int or expires_at <= issued_at:
            raise RustSsoAuthError("invalid_lifetime")
        for name in ("iat", "nbf", "auth_time"):
            if name in claims and (type(claims[name]) is not int or claims[name] > now + CLOCK_SKEW_SECONDS):
                raise RustSsoAuthError("invalid_lifetime")
        if expires_at <= now:
            raise RustSsoAuthError("expired")
        if "sid" in claims and not _is_text(claims["sid"]):
            raise RustSsoAuthError("invalid_session")
        return claims

    def verify_id_token(self, token: object, *, nonce: str) -> RustSsoIdentity:
        claims = self._verified_claims(token, allowed_typ=(None, "JWT"))
        if claims.get("token_use") != "id":
            raise RustSsoAuthError("wrong_token_use")
        if not _is_text(claims.get("nonce")) or not _same(claims["nonce"], nonce):
            raise RustSsoAuthError("nonce_mismatch")
        if not _is_canonical_uuid(claims.get("sub")):
            raise RustSsoAuthError("invalid_subject")
        return RustSsoIdentity(
            issuer=claims["iss"],
            subject=claims["sub"],
            sid=claims.get("sid"),
            auth_time=claims.get("auth_time"),
            issued_at=claims["iat"],
            expires_at=claims["exp"],
        )

    def validate_logout_token(self, token: object, *, consume_jti: Callable[[str, str, int], bool]) -> RustSsoLogout:
        """백채널 로그아웃 토큰을 검증한다.

        `consume_jti(issuer, jti, expires_at)`는 처음 본 jti일 때만 True를 돌려주고 `expires_at`까지 기억한다.
        다른 검증을 모두 통과한 뒤 한 번만 부르며, 여기서 난 예외는 그대로 올라간다.
        """
        claims = self._verified_claims(token, allowed_typ=("logout+jwt",))
        # 값이 null이어도 거부한다. nonce가 있는 토큰은 ID 토큰을 로그아웃 토큰으로 바꿔 쓴 것일 수 있다.
        if "nonce" in claims:
            raise RustSsoAuthError("nonce_forbidden")
        events = claims.get("events")
        if type(events) is not dict or events.get(BACKCHANNEL_LOGOUT_EVENT) != {}:
            raise RustSsoAuthError("invalid_event")
        if "sub" in claims and not _is_canonical_uuid(claims["sub"]):
            raise RustSsoAuthError("invalid_subject")
        if "sub" not in claims and "sid" not in claims:
            raise RustSsoAuthError("missing_target")
        jti = claims.get("jti")
        if not _is_text(jti):
            raise RustSsoAuthError("invalid_jti")
        logout = RustSsoLogout(
            issuer=claims["iss"],
            subject=claims.get("sub"),
            sid=claims.get("sid"),
            jti=jti,  # type: ignore[arg-type]
            issued_at=claims["iat"],
            expires_at=claims["exp"],
        )
        if consume_jti(logout.issuer, logout.jti, logout.expires_at) is not True:
            raise RustSsoAuthError("replayed_token")
        return logout
