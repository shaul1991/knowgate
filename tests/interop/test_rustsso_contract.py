"""rustsso <-> KnowGate 상호운용 계약 테스트 (Node X0).

1부 (NHI·위임 신원): 이 커밋 시점의 KnowGate에는 rustsso introspection 응답을 받아들이는 코드가 없다.
그래서 수락 규칙을 이 파일의 참조 판정 함수 `effective_tools`로 적고, 합성 페이로드로 고정한다.
페이로드 모양은 rustsso `introspect.rs`의 응답과 `tokens.rs`의 `AccessClaims`·`ActClaim`을 따르고,
도구의 읽기/쓰기 분류는 KnowGate `mcp_oauth.py`의 실제 분류를 그대로 쓴다.
실제 어댑터를 구현하면 `effective_tools`를 그 구현으로 바꿔 같은 테스트를 통과시켜야 한다.

2부 (로그인·세션): rustsso discovery·ID 토큰 프로필(`discovery.rs`, `IdClaims`)을 실제
KnowGate OIDC 경로(`oidc.py`)에 넣어, 검증 조건을 낮추지 않는 한 로그인이 거부됨을 고정한다.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.auth.mcp_oauth import (
    MCP_READ_TOOLS,
    MCP_WRITE_TOOLS,
    required_scope_for_mcp_payload,
)
from knowgate.config import Settings

REALM = "ecosystem"
ISSUER = f"https://auth.example.com/realms/{REALM}"
AUDIENCE = "api:knowgate-mcp"
NOW = 1_800_000_000
NHI_MAX_TTL = 300  # rustsso nhi.rs NHI_ACCESS_TTL_SECS
MAX_ACT_DEPTH = 3  # rustsso tokens.rs MAX_ACT_DEPTH
NHI_KINDS = frozenset({"m2m_client", "workload_oidc", "ai_agent"})
ACT_KINDS = frozenset({"admin_impersonation", "ai_agent", "service"})

NHI_SUB = "01938a00-0000-7000-8000-000000000001"
PERSON_SUB = "01938a00-0000-7000-8000-000000000002"
AGENT_SUB = "01938a00-0000-7000-8000-000000000003"
ADMIN_SUB = "01938a00-0000-7000-8000-000000000004"
SERVICE_SUB = "01938a00-0000-7000-8000-000000000005"
UNMAPPED_SUB = "01938a00-0000-7000-8000-0000000000ff"

# KnowGate 도구 목록에 없는 이름. 분류상 쓰기로 취급되어야 한다.
UNLISTED_EFFECT_TOOLS = frozenset({"approve_request", "grant_role", "manage_operating_rule", "deploy_service"})
ALL_TOOLS = MCP_READ_TOOLS | MCP_WRITE_TOOLS | UNLISTED_EFFECT_TOOLS
DENY: frozenset[str] = frozenset()


@dataclass(frozen=True)
class LocalPolicy:
    """KnowGate 쪽 설정. 토큰이 무엇을 주장하든 여기 없는 것은 열리지 않는다."""

    issuer: str = ISSUER
    realm: str = REALM
    audience: str = AUDIENCE
    # rustsso 스코프 -> KnowGate 도구. 표에 없는 스코프는 아무것도 주지 않는다.
    scope_tools: Mapping[str, str] = field(default_factory=lambda: {tool: tool for tool in ALL_TOOLS})
    # rustsso sub -> 그 신원에 로컬로 허용한 도구. 표에 없는 sub는 미매핑이다.
    grants: Mapping[str, frozenset[str]] = field(default_factory=lambda: {NHI_SUB: frozenset({"list_tasks"})})
    # 이 대상(audience)이 rustsso 신원에 여는 도구.
    audience_tools: frozenset[str] = ALL_TOOLS


def _is_read_tool(tool: str) -> bool:
    call = {"method": "tools/call", "params": {"name": tool}}
    return required_scope_for_mcp_payload(call) == "mcp:read"


def _actor_chain(act: Any, realm: str) -> list[dict[str, Any]] | None:
    """`act` 체인을 바깥(현재 행위자)부터 펼친다. 모양이 어긋나면 None."""
    chain: list[dict[str, Any]] = []
    while act is not None:
        if not isinstance(act, dict) or len(chain) == MAX_ACT_DEPTH:
            return None
        if not isinstance(act.get("sub"), str) or act.get("kind") not in ACT_KINDS or act.get("realm") != realm:
            return None
        chain.append(act)
        act = act.get("act")
    return chain


def effective_tools(payload: Any, policy: LocalPolicy, *, now: int = NOW) -> frozenset[str]:
    """introspection 응답이 호출할 수 있는 KnowGate 도구 집합. 빈 집합은 거부다."""
    if not isinstance(payload, dict) or payload.get("active") is not True:
        return DENY
    if payload.get("token_type") != "Bearer" or payload.get("token_use", "access") != "access":
        return DENY
    if payload.get("iss") != policy.issuer or payload.get("aud") != policy.audience:
        return DENY
    exp, iat = payload.get("exp"), payload.get("iat")
    if type(exp) is not int or type(iat) is not int or iat > now or exp <= now:
        return DENY
    sub, scope = payload.get("sub"), payload.get("scope")
    if not isinstance(sub, str) or sub not in policy.grants or not isinstance(scope, str):
        return DENY
    scopes = scope.split(" ")
    if "" in scopes:
        return DENY
    imp_ro = payload.get("imp_ro", False)
    actors = _actor_chain(payload.get("act"), policy.realm)
    if type(imp_ro) is not bool or actors is None or ("act" in payload and not actors):
        return DENY

    nhi_kind = payload.get("nhi_kind")
    admin_actors = [a for a in actors if a["kind"] == "admin_impersonation"]
    if nhi_kind is not None:
        # client_credentials 토큰: 행위자도 대리 접속도 없고 수명이 짧다.
        if nhi_kind not in NHI_KINDS or actors or imp_ro or exp - iat > NHI_MAX_TTL:
            return DENY
    elif imp_ro:
        if len(actors) != 1 or not admin_actors:
            return DENY
    elif not actors or admin_actors:
        # 사람의 세션 토큰은 이 경로의 대상이 아니고, 관리자 대리 접속은 imp_ro 없이 올 수 없다.
        return DENY

    tools = {policy.scope_tools[s] for s in scopes if s in policy.scope_tools}
    tools &= policy.grants[sub] & policy.audience_tools
    for actor in actors:
        if actor["sub"] not in policy.grants:
            return DENY
        tools &= policy.grants[actor["sub"]]
    if actors or imp_ro:
        tools = {tool for tool in tools if _is_read_tool(tool)}
    return frozenset(tools)


def _nhi(**overrides: Any) -> dict[str, Any]:
    """rustsso `/oauth2/introspect`가 살아 있는 NHI 토큰에 내는 응답."""
    payload: dict[str, Any] = {
        "active": True,
        "token_type": "Bearer",
        "iss": ISSUER,
        "sub": NHI_SUB,
        "aud": AUDIENCE,
        "client_id": NHI_SUB,
        "scope": "list_tasks",
        "exp": NOW + 240,
        "iat": NOW - 60,
        "jti": "01938a00-0000-7000-8000-00000000aaaa",
        "nhi_kind": "ai_agent",
    }
    payload.update(overrides)
    return {key: value for key, value in payload.items() if value is not ...}


def _actor(sub: str, kind: str, inner: dict[str, Any] | None = None, realm: str = REALM) -> dict[str, Any]:
    actor: dict[str, Any] = {"sub": sub, "kind": kind, "realm": realm}
    if inner is not None:
        actor["act"] = inner
    return actor


def _delegated(act: Any, **overrides: Any) -> dict[str, Any]:
    """사람(`sub`)을 대신해 행위자가 움직이는 토큰(RFC 8693 교환 결과)의 introspection 응답."""
    base = {"sub": PERSON_SUB, "client_id": "knowgate-agent-client", "nhi_kind": ..., "act": act}
    return _nhi(**{**base, **overrides})


# 읽기와 쓰기를 모두 요청하고, 로컬에서도 모두 허용한 가장 넓은 구성.
WIDE_SCOPE = " ".join(sorted(ALL_TOOLS))
WIDE_POLICY = LocalPolicy(
    grants={sub: ALL_TOOLS for sub in (NHI_SUB, PERSON_SUB, AGENT_SUB, ADMIN_SUB, SERVICE_SUB)}
)


# --------------------------------------------------------------------------------------
# 1부. NHI 단기 토큰
# --------------------------------------------------------------------------------------


def test_tool_classification_this_contract_relies_on() -> None:
    assert "list_tasks" in MCP_READ_TOOLS
    assert not MCP_READ_TOOLS & MCP_WRITE_TOOLS
    assert all(_is_read_tool(tool) for tool in MCP_READ_TOOLS)
    # 승인·규칙 쓰기·운영 효과 도구와, 목록에 없는 도구는 읽기로 분류되지 않는다.
    assert {"verify_knowgate_document", "manage_learned_rule", "save_memory", "complete_task"} <= MCP_WRITE_TOOLS
    assert not any(_is_read_tool(tool) for tool in MCP_WRITE_TOOLS | UNLISTED_EFFECT_TOOLS)


def test_valid_short_lived_nhi_token_gets_only_its_read_tool() -> None:
    assert effective_tools(_nhi(), LocalPolicy()) == {"list_tasks"}
    for kind in NHI_KINDS:
        assert effective_tools(_nhi(nhi_kind=kind), LocalPolicy()) == {"list_tasks"}
    # 만료 직전까지만 유효하다.
    assert effective_tools(_nhi(exp=NOW + 1), LocalPolicy()) == {"list_tasks"}


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"active": False}, id="revoked-as-rustsso-answers-it"),
        pytest.param(_nhi(active=False), id="revoked-with-claims"),
        pytest.param(_nhi(active="true"), id="active-string"),
        pytest.param(_nhi(active=1), id="active-int"),
        pytest.param(_nhi(active=...), id="active-missing"),
        pytest.param(None, id="no-answer"),
        pytest.param(_nhi(exp=NOW), id="expired-now"),
        pytest.param(_nhi(exp=NOW - 1), id="expired"),
        pytest.param(_nhi(exp=str(NOW + 240)), id="exp-string"),
        pytest.param(_nhi(exp=True), id="exp-bool"),
        pytest.param(_nhi(exp=...), id="exp-missing"),
        pytest.param(_nhi(iat=NOW + 30), id="issued-in-future"),
        pytest.param(_nhi(iat=NOW - 60, exp=NOW + NHI_MAX_TTL), id="longer-than-nhi-ttl"),
        pytest.param(_nhi(iss="https://auth.example.com/realms/admin"), id="other-realm"),
        pytest.param(_nhi(iss=ISSUER + "/"), id="iss-trailing-slash"),
        pytest.param(_nhi(iss=ISSUER.upper()), id="iss-case"),
        pytest.param(_nhi(iss="https://evil.example.com/realms/ecosystem"), id="other-issuer"),
        pytest.param(_nhi(iss=...), id="iss-missing"),
        pytest.param(_nhi(aud="api:other-service"), id="other-audience"),
        pytest.param(_nhi(aud=[AUDIENCE, "api:other-service"]), id="aud-list"),
        pytest.param(_nhi(aud=...), id="aud-missing"),
        pytest.param(_nhi(sub=UNMAPPED_SUB), id="unmapped-sub"),
        pytest.param(_nhi(sub=...), id="sub-missing"),
        pytest.param(_nhi(token_type="refresh_token", aud=...), id="refresh-token-answer"),
        pytest.param(_nhi(token_type="refresh_token"), id="refresh-token-type"),
        pytest.param(_nhi(token_type=...), id="token-type-missing"),
        pytest.param(_nhi(token_use="id"), id="id-token-claims"),
        pytest.param(_nhi(scope=...), id="scope-missing"),
        pytest.param(_nhi(scope=""), id="scope-empty"),
        pytest.param(_nhi(scope="list_tasks  get_task_context"), id="scope-malformed"),
        pytest.param(_nhi(scope=["list_tasks"]), id="scope-list"),
        pytest.param(_nhi(nhi_kind="human"), id="unknown-nhi-kind"),
        pytest.param(_nhi(nhi_kind=...), id="session-token-without-actor"),
    ],
)
def test_nhi_token_is_refused_fail_closed(payload: Any) -> None:
    # 로컬 정책이 가장 넓어도 거부된다.
    assert effective_tools(payload, WIDE_POLICY) == DENY
    assert effective_tools(payload, LocalPolicy()) == DENY


def test_scope_in_the_token_never_widens_the_local_grant() -> None:
    policy = LocalPolicy()  # NHI_SUB에 list_tasks만 허용
    assert effective_tools(_nhi(scope=WIDE_SCOPE), policy) == {"list_tasks"}
    for tool in MCP_WRITE_TOOLS | UNLISTED_EFFECT_TOOLS | (MCP_READ_TOOLS - {"list_tasks"}):
        assert tool not in effective_tools(_nhi(scope=f"list_tasks {tool}"), policy), tool
    # 쓰기 스코프만 들고 온 토큰은 아무것도 얻지 못한다.
    assert effective_tools(_nhi(scope="create_task manage_learned_rule"), policy) == DENY


def test_local_grant_never_widens_the_scope_in_the_token() -> None:
    assert effective_tools(_nhi(), WIDE_POLICY) == {"list_tasks"}
    # 대상(audience)이 열지 않은 도구는 스코프와 로컬 허용이 모두 있어도 닫혀 있다.
    closed = replace(WIDE_POLICY, audience_tools=frozenset({"get_task_context"}))
    assert effective_tools(_nhi(), closed) == DENY


@pytest.mark.parametrize("scope", ["*", "mcp:write", "mcp:read", "admin:all", "openid", "LIST_TASKS", "list_tasks,create_task"])
def test_scopes_outside_the_local_table_grant_nothing(scope: str) -> None:
    assert effective_tools(_nhi(scope=scope), WIDE_POLICY) == DENY
    assert effective_tools(_nhi(scope=f"list_tasks {scope}"), WIDE_POLICY) == {"list_tasks"}


# --------------------------------------------------------------------------------------
# 1부. 위임(`act`)과 읽기 전용 대리 접속(`imp_ro`)
# --------------------------------------------------------------------------------------

AGENT_ACT = _actor(AGENT_SUB, "ai_agent")
ADMIN_ACT = _actor(ADMIN_SUB, "admin_impersonation")


def test_same_scope_and_grant_allow_writes_only_without_an_actor() -> None:
    # 대조군: 행위자가 없는 NHI는 스코프와 로컬 허용이 모두 있으면 쓰기 도구를 얻는다.
    assert effective_tools(_nhi(scope=WIDE_SCOPE), WIDE_POLICY) == ALL_TOOLS
    # 같은 스코프·같은 허용이라도 행위자가 있으면 읽기 도구만 남는다.
    assert effective_tools(_delegated(AGENT_ACT, scope=WIDE_SCOPE), WIDE_POLICY) == MCP_READ_TOOLS
    assert effective_tools(_delegated(ADMIN_ACT, scope=WIDE_SCOPE, imp_ro=True), WIDE_POLICY) == MCP_READ_TOOLS


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(_delegated(AGENT_ACT, scope=WIDE_SCOPE), id="ai-agent"),
        pytest.param(_delegated(_actor(SERVICE_SUB, "service"), scope=WIDE_SCOPE), id="service"),
        pytest.param(_delegated(_actor(AGENT_SUB, "ai_agent", _actor(SERVICE_SUB, "service")), scope=WIDE_SCOPE), id="chain"),
        pytest.param(_delegated(ADMIN_ACT, scope=WIDE_SCOPE, imp_ro=True), id="read-only-impersonation"),
    ],
)
def test_approval_grant_rule_write_and_ops_effects_are_always_blocked(payload: dict[str, Any]) -> None:
    allowed = effective_tools(payload, WIDE_POLICY)
    assert allowed, "읽기 도구는 남아야 이 테스트가 의미를 가진다"
    for tool in MCP_WRITE_TOOLS | UNLISTED_EFFECT_TOOLS:
        assert tool not in allowed, tool


@pytest.mark.parametrize(
    ("narrowed", "expected"),
    [
        pytest.param({}, {"list_tasks", "get_task_context"}, id="all-four-agree"),
        pytest.param({"scope": "list_tasks create_task"}, {"list_tasks"}, id="subject-token-scope"),
        pytest.param({"subject": {"get_task_context", "create_task"}}, {"get_task_context"}, id="subject-local-grant"),
        pytest.param({"actor": {"list_tasks", "save_memory"}}, {"list_tasks"}, id="actor-local-grant"),
        pytest.param({"audience": {"get_task_context", "claim_task"}}, {"get_task_context"}, id="target-audience"),
        pytest.param({"actor": {"ask_knowgate"}}, set(), id="disjoint"),
    ],
)
def test_delegated_token_gets_the_intersection_of_subject_actor_target_and_local_grant(
    narrowed: dict[str, Any], expected: set[str]
) -> None:
    base = frozenset({"list_tasks", "get_task_context", "create_task"})
    policy = LocalPolicy(
        grants={
            PERSON_SUB: frozenset(narrowed.get("subject", base)),
            AGENT_SUB: frozenset(narrowed.get("actor", base)),
        },
        audience_tools=frozenset(narrowed.get("audience", base)),
    )
    payload = _delegated(AGENT_ACT, scope=narrowed.get("scope", " ".join(sorted(base))))
    assert effective_tools(payload, policy) == expected


def test_every_actor_in_the_chain_narrows_the_result() -> None:
    chain = _actor(AGENT_SUB, "ai_agent", _actor(SERVICE_SUB, "service", _actor(NHI_SUB, "service")))
    policy = replace(
        WIDE_POLICY,
        grants={**WIDE_POLICY.grants, SERVICE_SUB: frozenset({"list_tasks", "ask_knowgate"}), NHI_SUB: frozenset({"list_tasks"})},
    )
    assert effective_tools(_delegated(chain, scope=WIDE_SCOPE), policy) == {"list_tasks"}


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(_delegated(_actor(UNMAPPED_SUB, "ai_agent")), id="unmapped-actor"),
        pytest.param(_delegated(_actor(AGENT_SUB, "ai_agent", _actor(UNMAPPED_SUB, "service"))), id="unmapped-inner-actor"),
        pytest.param(_delegated(AGENT_ACT, sub=UNMAPPED_SUB), id="unmapped-subject"),
        pytest.param(_delegated(_actor(AGENT_SUB, "ai_agent", realm="admin")), id="actor-of-other-realm"),
        pytest.param(_delegated(_actor(AGENT_SUB, "superuser")), id="unknown-actor-kind"),
        pytest.param(_delegated({"kind": "ai_agent", "realm": REALM}), id="actor-without-sub"),
        pytest.param(_delegated(AGENT_SUB), id="act-string"),
        pytest.param(_delegated(None), id="act-null"),
        pytest.param(_delegated({}), id="act-empty"),
        pytest.param(
            _delegated(_actor(AGENT_SUB, "ai_agent", _actor(SERVICE_SUB, "service", _actor(NHI_SUB, "service", AGENT_ACT)))),
            id="chain-deeper-than-rustsso-issues",
        ),
        pytest.param(_nhi(act=AGENT_ACT), id="nhi-token-with-actor"),
        pytest.param(_nhi(act=None), id="nhi-token-with-null-act"),
        pytest.param(_nhi(imp_ro=True), id="nhi-token-with-imp-ro"),
        pytest.param(_delegated(AGENT_ACT, active=False), id="revoked"),
        pytest.param(_delegated(AGENT_ACT, exp=NOW - 1), id="expired"),
        pytest.param(_delegated(AGENT_ACT, aud="api:other-service"), id="other-audience"),
        pytest.param(_delegated(..., imp_ro=True), id="imp-ro-without-operator"),
        pytest.param(_delegated(AGENT_ACT, imp_ro=True), id="imp-ro-by-non-admin"),
        pytest.param(_delegated(_actor(ADMIN_SUB, "admin_impersonation", AGENT_ACT), imp_ro=True), id="imp-ro-with-chain"),
        pytest.param(_delegated(ADMIN_ACT), id="admin-impersonation-without-imp-ro"),
        pytest.param(_delegated(ADMIN_ACT, imp_ro=False), id="admin-impersonation-imp-ro-false"),
        pytest.param(_delegated(_actor(AGENT_SUB, "ai_agent", ADMIN_ACT)), id="admin-inside-exchange-chain"),
        pytest.param(_delegated(ADMIN_ACT, imp_ro="true"), id="imp-ro-string"),
        pytest.param(_delegated(ADMIN_ACT, imp_ro=1), id="imp-ro-int"),
    ],
)
def test_delegated_or_impersonating_token_is_refused_fail_closed(payload: dict[str, Any]) -> None:
    assert effective_tools({**payload, "scope": WIDE_SCOPE}, WIDE_POLICY) == DENY


# --------------------------------------------------------------------------------------
# 2부. 로그인/세션 비호환성 가드 (실제 KnowGate OIDC 경로)
# --------------------------------------------------------------------------------------

CLIENT_ID = "knowgate-web"
CLIENT_SECRET = "knowgate-oidc-secret"
KID = "rustsso-key-1"
SESSION_COOKIE = "__Host-knowgate-session="
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

# rustsso discovery.rs metadata()가 내는 문서 그대로.
RUSTSSO_DISCOVERY: dict[str, Any] = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/oauth2/authorize",
    "token_endpoint": f"{ISSUER}/oauth2/token",
    "introspection_endpoint": f"{ISSUER}/oauth2/introspect",
    "revocation_endpoint": f"{ISSUER}/oauth2/revoke",
    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
    "response_types_supported": ["code"],
    "response_modes_supported": ["query"],
    "grant_types_supported": [
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ],
    "code_challenge_methods_supported": ["S256"],
    "id_token_signing_alg_values_supported": ["EdDSA", "ES256"],
    "subject_types_supported": ["public"],
    "scopes_supported": ["openid"],
    "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
    "token_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256"],
    "backchannel_logout_supported": True,
    "backchannel_logout_session_supported": False,
    "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "acr", "locale"],
    "authorization_response_iss_parameter_supported": True,
}


def _public_jwk(private_key: Any, alg: str) -> dict[str, Any]:
    algorithm = {"EdDSA": jwt.algorithms.OKPAlgorithm, "ES256": jwt.algorithms.ECAlgorithm, "RS256": jwt.algorithms.RSAAlgorithm}[alg]
    return {**json.loads(algorithm.to_jwk(private_key.public_key())), "kid": KID, "use": "sig", "alg": alg}


def _signing_key(alg: str) -> Any:
    if alg == "EdDSA":
        return ed25519.Ed25519PrivateKey.generate()
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _rustsso_id_token(private_key: Any, alg: str, nonce: str, **extra: Any) -> str:
    """rustsso tokens.rs `IdClaims` 모양의 ID 토큰. 이메일 클레임이 없다."""
    claims = {
        "iss": ISSUER,
        "sub": PERSON_SUB,
        "aud": CLIENT_ID,
        "exp": 4_000_000_000,
        "iat": 1_700_000_000,
        "auth_time": 1_700_000_000,
        "nonce": nonce,
        "acr": "urn:rustsso:acr:passkey",
        "locale": "ko",
        "token_use": "id",
        **extra,
    }
    return jwt.encode(claims, private_key, algorithm=alg, headers={"kid": KID})


class _RustssoLogin:
    """rustsso 프로필의 IdP를 흉내 낸 전송 계층 위에서 KnowGate 로그인을 끝까지 돌린다."""

    def __init__(self, *, jwks: list[dict[str, Any]], require_client_assertion: bool = False, **settings: Any) -> None:
        self.jwks = jwks
        self.require_client_assertion = require_client_assertion
        self.token_forms: list[dict[str, list[str]]] = []
        self.next_id_token = ""
        config: dict[str, Any] = {
            "knowgate_deployment": "local",
            "knowgate_auth_mode": "token",
            "knowgate_storage_backend": "memory",
            "knowgate_embed_provider": "deterministic",
            "knowgate_chat_provider": "deterministic",
            "knowgate_auto_seed": False,
            "knowgate_auth_pepper": "pepper_test_secret_value_at_least_32_chars_long",
            "knowgate_auth_email_domains": "example.com",
            "knowgate_auth_token_roles": "dev_general",
            "knowgate_public_base_url": "https://knowgate.example.com",
            "knowgate_auth_oidc_enabled": True,
            "knowgate_auth_oidc_provider_name": "rustsso",
            "knowgate_auth_oidc_issuer": ISSUER,
            "knowgate_auth_oidc_client_id": CLIENT_ID,
            "knowgate_auth_oidc_client_secret": CLIENT_SECRET,
            **settings,
        }
        app = create_app(Settings(_env_file=None, **config))
        self.service = getattr(app.state, "oidc_service", None)
        if self.service is not None:
            self.service._http_client = httpx.Client(transport=httpx.MockTransport(self._idp))
            self.service.min_refresh_interval_seconds = 0.0
        self.client = TestClient(app, base_url="https://knowgate.example.com")

    def _idp(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(f"/realms/{REALM}")
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=RUSTSSO_DISCOVERY)
        if path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": self.jwks})
        if path == "/oauth2/token":
            form = parse_qs(request.content.decode("utf-8"))
            self.token_forms.append(form)
            if self.require_client_assertion and form.get("client_assertion_type") != [JWT_BEARER]:
                return httpx.Response(401, json={"error": "invalid_client"})
            return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer", "id_token": self.next_id_token})
        return httpx.Response(404)

    def authorize_query(self, purpose: str = "session") -> dict[str, list[str]]:
        response = self.client.get(f"/auth/oidc/login?purpose={purpose}", follow_redirects=False)
        assert response.status_code == 302, response.text
        location = urlsplit(response.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == RUSTSSO_DISCOVERY["authorization_endpoint"]
        return parse_qs(location.query)

    def login(self, make_id_token: Callable[[str], str], purpose: str = "session") -> httpx.Response:
        query = self.authorize_query(purpose)
        self.next_id_token = make_id_token(query["nonce"][0])
        return self.client.get(f"/auth/oidc/callback?code=code-1&state={query['state'][0]}", follow_redirects=False)


def _assert_no_login(response: httpx.Response, status: int, reason: str) -> None:
    assert response.status_code == status, response.text
    assert reason in response.text
    assert SESSION_COOKIE not in response.headers.get("set-cookie", "")
    assert "Personal API Token" not in response.text


def test_rustsso_discovery_profile_leaves_no_overlap_with_what_knowgate_login_requires() -> None:
    doc = RUSTSSO_DISCOVERY
    assert "RS256" not in doc["id_token_signing_alg_values_supported"]
    assert not {"client_secret_post", "client_secret_basic"} & set(doc["token_endpoint_auth_methods_supported"])
    assert "email" not in doc["scopes_supported"]
    assert not {"email", "email_verified"} & set(doc["claims_supported"])

    # discovery 문서 자체는 읽히지만, KnowGate는 설정으로도 email 스코프를 뺄 수 없다.
    flow = _RustssoLogin(jwks=[], knowgate_auth_oidc_scopes="openid")
    query = flow.authorize_query()
    assert set(query["scope"][0].split()) == {"openid", "email"}
    assert not set(query["scope"][0].split()) <= set(doc["scopes_supported"])
    assert query["code_challenge_method"] == doc["code_challenge_methods_supported"]


@pytest.mark.parametrize("alg", RUSTSSO_DISCOVERY["id_token_signing_alg_values_supported"])
@pytest.mark.parametrize("purpose", ["session", "token"])
def test_id_token_signed_the_way_rustsso_signs_is_refused(alg: str, purpose: str) -> None:
    key = _signing_key(alg)
    flow = _RustssoLogin(jwks=[_public_jwk(key, alg)])
    # 서명과 클레임이 모두 올바르고, KnowGate가 요구하는 이메일 클레임까지 얹어도 거부된다.
    response = flow.login(
        lambda nonce: _rustsso_id_token(key, alg, nonce, email="alice@example.com", email_verified=True), purpose
    )
    _assert_no_login(response, 401, "Unsupported OIDC ID token algorithm or missing kid")


def test_rustsso_jwks_gives_knowgate_no_key_it_can_use() -> None:
    rustsso_keys = [_public_jwk(_signing_key("EdDSA"), "EdDSA"), _public_jwk(_signing_key("ES256"), "ES256")]
    flow = _RustssoLogin(jwks=rustsso_keys)
    rsa_key = _signing_key("RS256")
    # 헤더가 RS256이라고 주장해도 rustsso JWKS에는 RSA 키가 없다.
    response = flow.login(
        lambda nonce: _rustsso_id_token(rsa_key, "RS256", nonce, email="alice@example.com", email_verified=True)
    )
    _assert_no_login(response, 503, "OIDC JWKS contained no usable RSA keys")


def test_rustsso_id_token_claims_are_refused_even_if_the_signature_were_rs256() -> None:
    # 가정: rustsso가 RS256으로 서명한다고 해도, ID 토큰에 검증된 이메일이 없어 로그인되지 않는다.
    key = _signing_key("RS256")
    flow = _RustssoLogin(jwks=[_public_jwk(key, "RS256")])

    assert "email" not in jwt.decode(_rustsso_id_token(key, "RS256", "n"), options={"verify_signature": False})
    _assert_no_login(
        flow.login(lambda nonce: _rustsso_id_token(key, "RS256", nonce)), 403, "SSO account email is not verified"
    )
    _assert_no_login(
        flow.login(lambda nonce: _rustsso_id_token(key, "RS256", nonce, email="alice@example.com")),
        403,
        "SSO account email is not verified",
    )
    _assert_no_login(
        flow.login(lambda nonce: _rustsso_id_token(key, "RS256", nonce, email_verified=True)),
        403,
        "SSO ID token missing valid email claim",
    )
    # sub만으로는 KnowGate 계정이 정해지지 않는다: 이메일처럼 생긴 sub도 쓰이지 않는다.
    _assert_no_login(
        flow.login(lambda nonce: _rustsso_id_token(key, "RS256", nonce, sub="alice@example.com", email_verified=True)),
        403,
        "SSO ID token missing valid email claim",
    )

    # 대조군: 같은 경로에 RS256 + 검증된 이메일을 주면 로그인된다. 위 거부는 프로필 차이 때문이다.
    accepted = flow.login(
        lambda nonce: _rustsso_id_token(key, "RS256", nonce, email="alice@example.com", email_verified=True)
    )
    assert accepted.status_code == 302, accepted.text
    assert SESSION_COOKIE in accepted.headers.get("set-cookie", "")


def test_code_exchange_authenticates_with_client_secret_which_rustsso_does_not_accept() -> None:
    key = _signing_key("RS256")
    flow = _RustssoLogin(jwks=[_public_jwk(key, "RS256")], require_client_assertion=True)
    response = flow.login(
        lambda nonce: _rustsso_id_token(key, "RS256", nonce, email="alice@example.com", email_verified=True)
    )
    _assert_no_login(response, 401, "OIDC token exchange failed")

    (form,) = flow.token_forms
    assert form["client_secret"] == [CLIENT_SECRET]
    assert "client_assertion" not in form and "client_assertion_type" not in form
    assert form["grant_type"] == ["authorization_code"] and form["code_verifier"][0]


def test_public_client_without_secret_cannot_enable_knowgate_login() -> None:
    # rustsso의 `none`(공개 클라이언트)에 맞춰 client_secret을 비우면 로그인 라우트가 열리지 않는다.
    flow = _RustssoLogin(jwks=[], knowgate_auth_oidc_client_secret="")
    assert flow.service is None
    assert flow.client.get("/auth/oidc/login", follow_redirects=False).status_code == 404
    assert flow.client.get("/auth/oidc/callback?code=c&state=s", follow_redirects=False).status_code == 404
