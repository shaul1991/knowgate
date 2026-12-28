"""rustsso NHI 신원 검증 (HUB-567 Node X1).

rustsso `/oauth2/introspect`에 리소스 서버 Bearer 비밀값으로 토큰을 묻고, 그 응답을
`tests/interop/test_rustsso_contract.py`(Node X0)가 고정한 규칙대로 판정한다.

불변식
- 닫힌 실패: 네트워크 오류, 기한 초과, 200이 아닌 응답, 깨진 JSON, `active`가 `True`가 아님, 만료,
  다른 `iss`·`aud`, 표에 없는 신원은 모두 `AgentAuthError`다. 부분 허용은 없다.
- 신원은 `(iss, client_id, sub)` 표에서만 나온다. 테넌트·워크스페이스·주체는 표가 정하고, introspection
  응답이나 요청 본문·헤더의 다른 값은 읽지 않는다. 검증 입력은 토큰 하나뿐이다.
- 실제 경로(`RustssoIntrospectionClient.verify`)는 NHI만 통과시키고 `list_tasks`만 연다. 위임(`act`)과
  읽기 전용 대리 접속(`imp_ro`)은 `evaluate_introspection`으로 정책을 평가할 수만 있다.
- 비밀값과 토큰 원문은 `repr`·오류·로그에 나오지 않는다. 오류는 고정된 사유 코드만 싣는다.
- 결과를 캐시하지 않는다: 폐기된 토큰은 다음 호출에서 바로 거부된다.
이 모듈은 기본값으로 어디에도 연결되어 있지 않다. 연결은 Node X2가 한다.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any
from urllib.parse import SplitResult, urlsplit

import httpx

from knowgate.auth.agent_scope import (
    KIND_DELEGATED,
    KIND_IMP_RO,
    KIND_NHI,
    NHI_TOOL_CEILING,
    ToolGrant,
    effective_tools,
    is_clean_text,
    parse_scope,
)

NHI_KINDS = frozenset({"m2m_client", "workload_oidc", "ai_agent"})  # rustsso nhi.rs
ACT_KINDS = frozenset({"admin_impersonation", "ai_agent", "service"})  # rustsso tokens.rs ActClaim
NHI_MAX_TTL_SECONDS = 300  # rustsso nhi.rs NHI_ACCESS_TTL_SECS
IMP_MAX_TTL_SECONDS = 900  # rustsso impersonation.rs
MAX_ACT_DEPTH = 3  # rustsso tokens.rs MAX_ACT_DEPTH
MAX_TIMEOUT_SECONDS = 10.0
MAX_TOKEN_LENGTH = 8192
MAX_RESPONSE_BYTES = 64 * 1024
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class AgentAuthError(Exception):
    """거부. `reason`은 고정된 사유 코드이며 토큰·비밀값·응답 내용을 싣지 않는다."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class AgentPrincipal:
    """rustsso 신원 하나가 대응하는 KnowGate 테넌트·워크스페이스·주체와, 거기서 로컬로 허용한 도구."""

    tenant_id: str
    workspace_id: str
    principal_id: str
    tools: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not all(is_clean_text(value) for value in (self.tenant_id, self.workspace_id, self.principal_id)):
            raise ValueError("tenant, workspace and principal ids must be non-empty text")
        if not _is_tool_set(self.tools):
            raise ValueError("principal tools must be a frozenset of tool names")


def _is_tool_set(value: object) -> bool:
    return isinstance(value, frozenset) and all(is_clean_text(tool) for tool in value)


def _is_key(key: object, size: int) -> bool:
    return type(key) is tuple and len(key) == size and all(is_clean_text(part) for part in key)


def _split_url(value: object) -> SplitResult | None:
    """자격 증명·쿼리·프래그먼트가 없는 절대 URL만 돌려준다. 파서가 던지는 오류(원문 포함)는 삼킨다."""
    if not is_clean_text(value):
        return None
    try:
        url = urlsplit(value)  # type: ignore[type-var]
        if not url.hostname or url.port == 0 or url.username or url.password or url.query or url.fragment:
            return None
    except ValueError:
        return None
    return url  # type: ignore[return-value]


@dataclass(frozen=True, kw_only=True)
class AgentAuthConfig:
    """rustsso introspection 검증 설정. 만들 때 검증하고, 이후에는 바뀌지 않는다."""

    introspection_url: str
    issuer: str
    realm: str
    audience: str
    resource_secret: str = field(repr=False)
    # (iss, client_id, sub) -> KnowGate 신원. 표에 없는 신원은 거부한다.
    principals: Mapping[tuple[str, str, str], AgentPrincipal]
    # (realm, sub) -> 위임 체인의 행위자에게 로컬로 허용한 도구. 정책 평가에만 쓴다.
    actors: Mapping[tuple[str, str], frozenset[str]] = field(default_factory=dict)
    # rustsso 스코프 -> KnowGate 도구. 표에 없는 스코프는 아무것도 주지 않는다.
    scope_tools: Mapping[str, str] = field(default_factory=lambda: {"list_tasks": "list_tasks"})
    # 이 대상(audience)이 rustsso 신원에 여는 도구.
    audience_tools: frozenset[str] = NHI_TOOL_CEILING
    admin_realm: str = "admin"
    timeout_seconds: float = 2.0

    def __post_init__(self) -> None:
        url = _split_url(self.introspection_url)
        # 오류 문구는 고정이다. URL 원문이나 그 안의 자격 증명을 싣지 않는다.
        if url is None:
            raise ValueError("introspection_url must be an absolute URL without credentials, query or fragment")
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in _LOOPBACK_HOSTS):
            raise ValueError("introspection_url must use https")
        names = (self.issuer, self.realm, self.audience, self.admin_realm)
        if not all(is_clean_text(name) for name in names) or self.realm == self.admin_realm:
            raise ValueError("issuer, realm, audience and admin_realm must be non-empty text, with distinct realms")
        if not self.issuer.endswith(f"/realms/{self.realm}"):
            raise ValueError("issuer must be the issuer of the configured realm")
        if not is_clean_text(self.resource_secret):
            raise ValueError("resource_secret must be non-empty text without whitespace")
        if type(self.timeout_seconds) not in (int, float) or not 0 < self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout_seconds must be a positive number within the allowed maximum")
        if not all(isinstance(table, Mapping) for table in (self.principals, self.actors, self.scope_tools)):
            raise ValueError("principals, actors and scope_tools must be mappings")
        for key, principal in self.principals.items():
            if not _is_key(key, 3) or not isinstance(principal, AgentPrincipal):
                raise ValueError("principals must map (iss, client_id, sub) to an AgentPrincipal")
        identities = {(p.tenant_id, p.workspace_id, p.principal_id) for p in self.principals.values()}
        if len(identities) != len(self.principals):
            raise ValueError("two rustsso identities must not map to the same KnowGate principal")
        if not all(_is_key(key, 2) and _is_tool_set(tools) for key, tools in self.actors.items()):
            raise ValueError("actors must map (realm, sub) to a frozenset of tool names")
        if not all(is_clean_text(scope) and is_clean_text(tool) for scope, tool in self.scope_tools.items()):
            raise ValueError("scope_tools must map scope text to a tool name")
        if not _is_tool_set(self.audience_tools):
            raise ValueError("audience_tools must be a frozenset of tool names")
        for name in ("principals", "actors", "scope_tools"):
            object.__setattr__(self, name, MappingProxyType(dict(getattr(self, name))))


def build_agent_auth_config(*, identities: Mapping[tuple[str, str, str], tuple[str, str, str]], **values: Any) -> AgentAuthConfig:
    """설정에서 읽은 `(iss, client_id, sub) -> (tenant, workspace, principal)` 표로 설정을 만든다. 도구는 NHI 상한으로 고정한다."""
    principals = {key: AgentPrincipal(*identity, NHI_TOOL_CEILING) for key, identity in identities.items()}
    return AgentAuthConfig(principals=principals, **values)


@dataclass(frozen=True)
class VerifiedAgent:
    """판정을 통과한 rustsso 신원. `grant`가 KnowGate에서 할 수 있는 일의 전부다."""

    grant: ToolGrant
    issuer: str
    client_id: str
    subject: str
    expires_at: int
    actors: tuple[tuple[str, str], ...] = ()  # 바깥(현재 행위자)부터의 (realm, sub)


def _actor_chain(act: Any, config: AgentAuthConfig) -> list[tuple[str, str, str]] | None:
    """`act` 체인을 바깥부터 (realm, sub, kind)로 펼친다. 모양이 어긋나면 None."""
    chain: list[tuple[str, str, str]] = []
    while act is not None:
        if type(act) is not dict or len(chain) == MAX_ACT_DEPTH:
            return None
        sub, kind, realm = act.get("sub"), act.get("kind"), act.get("realm")
        if not is_clean_text(sub) or type(kind) is not str or kind not in ACT_KINDS:
            return None
        # 대리 접속 운영자는 admin realm, 그 밖의 행위자는 토큰을 낸 realm 소속이다.
        if type(realm) is not str or realm != (config.admin_realm if kind == "admin_impersonation" else config.realm):
            return None
        chain.append((realm, sub, kind))
        act = act.get("act")
    return chain


def evaluate_introspection(payload: Any, config: AgentAuthConfig, *, now: int) -> VerifiedAgent:
    """introspection 응답 하나를 판정한다. 입출력이 없는 순수 함수이며 거부는 `AgentAuthError`다.

    NHI·위임·대리 접속을 모두 판정하므로 위임 정책의 모의 평가에 쓸 수 있다. 실제 요청 경로는
    NHI만 통과시키는 `RustssoIntrospectionClient.verify`를 써야 한다.
    """
    if type(payload) is not dict or payload.get("active") is not True:
        raise AgentAuthError("inactive")
    if payload.get("token_type") != "Bearer" or payload.get("token_use", "access") != "access":
        raise AgentAuthError("wrong_token_type")
    iss, aud = payload.get("iss"), payload.get("aud")
    if type(iss) is not str or iss != config.issuer:
        raise AgentAuthError("wrong_issuer")
    if type(aud) is not str or aud != config.audience:
        raise AgentAuthError("wrong_audience")
    exp, iat = payload.get("exp"), payload.get("iat")
    if type(exp) is not int or type(iat) is not int or iat > now:
        raise AgentAuthError("invalid_lifetime")
    if exp <= now:
        raise AgentAuthError("expired")
    sub, client_id = payload.get("sub"), payload.get("client_id")
    if not is_clean_text(sub) or not is_clean_text(client_id):
        raise AgentAuthError("invalid_subject")
    scopes = parse_scope(payload.get("scope"))
    if scopes is None:
        raise AgentAuthError("invalid_scope")

    imp_ro = payload.get("imp_ro", False)
    chain = _actor_chain(payload.get("act"), config)
    if type(imp_ro) is not bool or chain is None or ("act" in payload and not chain):
        raise AgentAuthError("invalid_delegation")
    # rustsso exchange.rs: 체인은 같은 신원을 두 번 싣지 않고, 주체 자신을 행위자로 싣지 않는다.
    actor_subs = [actor_sub for _, actor_sub, _ in chain]
    if len(set(actor_subs)) != len(actor_subs) or sub in actor_subs:
        raise AgentAuthError("invalid_delegation")

    nhi_kind = payload.get("nhi_kind")
    admins = [actor for actor in chain if actor[2] == "admin_impersonation"]
    if nhi_kind is not None:
        # client_credentials 토큰: 행위자도 대리 접속도 없고, client_id가 곧 그 신원이며, 수명이 짧다.
        if type(nhi_kind) is not str or nhi_kind not in NHI_KINDS or chain or imp_ro or client_id != sub:
            raise AgentAuthError("invalid_principal_kind")
        kind, max_ttl = KIND_NHI, NHI_MAX_TTL_SECONDS
    elif imp_ro:
        # 대리 접속: admin realm 운영자 한 명, 읽기 전용 스코프만, 길어야 15분.
        if len(chain) != 1 or not admins:
            raise AgentAuthError("invalid_principal_kind")
        kind, max_ttl = KIND_IMP_RO, IMP_MAX_TTL_SECONDS
    elif not chain or admins:
        # 사람의 세션 토큰은 이 경로의 대상이 아니고, 관리자 대리 접속은 imp_ro 없이 올 수 없다.
        raise AgentAuthError("invalid_principal_kind")
    else:
        kind, max_ttl = KIND_DELEGATED, None
    if max_ttl is not None and exp - iat > max_ttl:
        raise AgentAuthError("invalid_lifetime")

    principal = config.principals.get((iss, client_id, sub))
    if principal is None:
        raise AgentAuthError("unmapped_subject")
    actor_keys = tuple((realm, actor_sub) for realm, actor_sub, _ in chain)
    if any(key not in config.actors for key in actor_keys):
        raise AgentAuthError("unmapped_actor")
    tools = effective_tools(
        kind,
        scopes,
        scope_tools=config.scope_tools,
        grants=[principal.tools, *(config.actors[key] for key in actor_keys)],
        audience_tools=config.audience_tools,
    )
    if not tools:
        raise AgentAuthError("no_tools")
    grant = ToolGrant(kind, principal.tenant_id, principal.workspace_id, principal.principal_id, tools)
    return VerifiedAgent(grant, iss, client_id, sub, exp, actor_keys)


def bearer_token(authorization: object) -> str:
    """`Authorization` 헤더 값에서 토큰을 꺼낸다. 정확히 `Bearer <token>` 하나가 아니면 거부한다."""
    if type(authorization) is not str or not authorization.startswith("Bearer "):
        raise AgentAuthError("invalid_token")
    return _checked_token(authorization[len("Bearer ") :])


def _checked_token(token: object) -> str:
    if not is_clean_text(token) or len(token) > MAX_TOKEN_LENGTH or "," in token:  # type: ignore[arg-type, operator]
        raise AgentAuthError("invalid_token")
    return token  # type: ignore[return-value]


def _reject_json_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


class RustssoIntrospectionClient:
    """rustsso `/oauth2/introspect` 호출과 실제 경로 검증. 호출마다 rustsso에 다시 묻는다."""

    def __init__(
        self,
        config: AgentAuthConfig,
        *,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._http_client = http_client
        self._clock = clock
        self._monotonic = monotonic

    def __repr__(self) -> str:
        return f"RustssoIntrospectionClient(issuer={self._config.issuer!r}, audience={self._config.audience!r})"

    def introspect(self, token: object) -> dict[str, Any]:
        """토큰을 rustsso에 묻고 JSON 객체를 돌려준다. 판정은 하지 않는다."""
        checked = _checked_token(token)
        config = self._config
        failure, response = "", None
        started = self._monotonic()
        client = self._http_client or httpx.Client(trust_env=False)
        try:
            response = client.post(
                config.introspection_url,
                data={"token": checked},
                headers={"Authorization": f"Bearer {config.resource_secret}", "Accept": "application/json"},
                timeout=config.timeout_seconds,
                follow_redirects=False,
            )
        except httpx.TimeoutException:
            failure = "introspection_timeout"
        except Exception:  # noqa: BLE001 - 어떤 전송 실패든 닫는다
            failure = "introspection_unavailable"
        finally:
            if client is not self._http_client:
                client.close()
        # 예외 문맥에 요청(Authorization 헤더)이 딸려 가지 않도록 except 블록 밖에서 올린다.
        if failure or response is None:
            raise AgentAuthError(failure or "introspection_unavailable")
        # httpx 기한은 단계별이다. 전체가 기한을 넘긴 응답도 받지 않는다.
        if self._monotonic() - started > config.timeout_seconds:
            raise AgentAuthError("introspection_timeout")
        if response.status_code != 200:
            raise AgentAuthError("introspection_rejected")
        payload: Any = None
        if len(response.content) <= MAX_RESPONSE_BYTES:
            try:
                payload = json.loads(
                    response.content.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_json_constant
                )
            except (ValueError, RecursionError):
                payload = None
        if type(payload) is not dict:
            raise AgentAuthError("introspection_malformed")
        return payload

    def verify(self, token: object) -> VerifiedAgent:
        """실제 요청 경로의 검증. 표에 있는 NHI만 통과하고, 얻는 도구는 `list_tasks`를 넘지 않는다."""
        agent = evaluate_introspection(self.introspect(token), self._config, now=int(self._clock()))
        if not agent.grant.live or not agent.grant.tools <= NHI_TOOL_CEILING:
            raise AgentAuthError("not_live")
        return agent
