"""HUB-567 Node X1: rustsso NHI 신원 검증(`agent_identity`)과 읽기 전용 스코프·도구 매핑(`agent_scope`).

기준은 Node X0 계약(`tests/interop/test_rustsso_contract.py`)이다. 마지막 테스트는 X0의 1부 사례 전부를
참조 판정 함수 대신 실제 구현에 넣어 다시 돌린다.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from knowgate.auth.agent_identity import (
    AgentAuthConfig,
    AgentAuthError,
    AgentPrincipal,
    RustssoIntrospectionClient,
    bearer_token,
    evaluate_introspection,
)
from knowgate.auth.agent_scope import (
    KIND_DELEGATED,
    KIND_IMP_RO,
    KIND_NHI,
    NHI_TOOL_CEILING,
    SENSITIVE_SEGMENTS,
    ToolGrant,
    effective_tools,
    is_read_only_scope,
    is_sensitive_scope,
    parse_scope,
)
from knowgate.auth.mcp_oauth import MCP_READ_TOOLS, MCP_WRITE_TOOLS

REALM = "ecosystem"
ISSUER = f"https://auth.example.com/realms/{REALM}"
INTROSPECT_URL = f"{ISSUER}/oauth2/introspect"
AUDIENCE = "api:knowgate-mcp"
NOW = 1_800_000_000
SECRET = "x1-resource-server-credential"
TOKEN = "x1-raw-agent-access-value"
NHI_SUB = "01938a00-0000-7000-8000-000000000001"
PERSON_SUB = "01938a00-0000-7000-8000-000000000002"
AGENT_SUB = "01938a00-0000-7000-8000-000000000003"
ADMIN_SUB = "01938a00-0000-7000-8000-000000000004"
UNMAPPED_SUB = "01938a00-0000-7000-8000-0000000000ff"
AGENT_CLIENT = "knowgate-agent-client"
ALL_TOOLS = MCP_READ_TOOLS | MCP_WRITE_TOOLS | {"approve_request", "grant_role"}
NHI_PRINCIPAL = AgentPrincipal("tenant-a", "workspace-a", "agent-a", frozenset(ALL_TOOLS))
PERSON_PRINCIPAL = AgentPrincipal("tenant-a", "workspace-a", "person-a", frozenset(ALL_TOOLS))


def _config(**overrides: Any) -> AgentAuthConfig:
    """로컬 허용이 가장 넓은 구성. 그래도 NHI는 list_tasks 하나만 얻어야 한다."""
    values: dict[str, Any] = {
        "introspection_url": INTROSPECT_URL,
        "issuer": ISSUER,
        "realm": REALM,
        "audience": AUDIENCE,
        "resource_secret": SECRET,
        "principals": {(ISSUER, NHI_SUB, NHI_SUB): NHI_PRINCIPAL, (ISSUER, AGENT_CLIENT, PERSON_SUB): PERSON_PRINCIPAL},
        "actors": {(REALM, AGENT_SUB): frozenset(ALL_TOOLS), ("admin", ADMIN_SUB): frozenset(ALL_TOOLS)},
        "scope_tools": {**{tool: tool for tool in ALL_TOOLS}, "tasks:list": "list_tasks", "tasks:view": "get_task_context"},
        "audience_tools": frozenset(ALL_TOOLS),
    }
    return AgentAuthConfig(**{**values, **overrides})


def _nhi(**overrides: Any) -> dict[str, Any]:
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


def _delegated(act: Any, **overrides: Any) -> dict[str, Any]:
    return _nhi(**{"sub": PERSON_SUB, "client_id": AGENT_CLIENT, "nhi_kind": ..., "act": act, **overrides})


AGENT_ACT = {"sub": AGENT_SUB, "kind": "ai_agent", "realm": REALM}
ADMIN_ACT = {"sub": ADMIN_SUB, "kind": "admin_impersonation", "realm": "admin"}
WIDE_SCOPE = " ".join(sorted(ALL_TOOLS))


def _impersonation(**overrides: Any) -> dict[str, Any]:
    return _delegated(ADMIN_ACT, **{"scope": "tasks:list tasks:view", "imp_ro": True, "exp": NOW + 600, **overrides})


Handler = Callable[[httpx.Request], httpx.Response]


def _client(handler: Handler, config: AgentAuthConfig | None = None, **kwargs: Any) -> RustssoIntrospectionClient:
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    return RustssoIntrospectionClient(config or _config(), http_client=http_client, clock=lambda: NOW, **kwargs)


def _answers(payload: Any) -> Handler:
    return lambda request: httpx.Response(200, json=payload)


def _reason(call: Callable[[], Any]) -> str:
    with pytest.raises(AgentAuthError) as caught:
        call()
    error = caught.value
    for text in (str(error), repr(error), repr(error.args), repr(error.__cause__), repr(error.__context__)):
        assert SECRET not in text and TOKEN not in text
    return error.reason


# 1. 살아 있는 NHI 토큰: 매핑된 테넌트·워크스페이스에서 list_tasks 하나


def test_valid_nhi_token_grants_only_list_tasks_on_the_mapped_workspace() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_nhi(scope=WIDE_SCOPE))

    agent = _client(handler).verify(TOKEN)

    (request,) = seen
    assert request.method == "POST" and str(request.url) == INTROSPECT_URL
    assert request.headers["authorization"] == f"Bearer {SECRET}"
    assert parse_qs(request.content.decode()) == {"token": [TOKEN]}
    grant = agent.grant
    assert (grant.kind, grant.live) == (KIND_NHI, True)
    assert (grant.tenant_id, grant.workspace_id, grant.principal_id) == ("tenant-a", "workspace-a", "agent-a")
    assert grant.tools == NHI_TOOL_CEILING == {"list_tasks"}
    assert (agent.issuer, agent.client_id, agent.subject, agent.expires_at) == (ISSUER, NHI_SUB, NHI_SUB, NOW + 240)
    assert grant.permits("list_tasks", tenant_id="tenant-a", workspace_id="workspace-a")
    for tool in ALL_TOOLS - {"list_tasks"} | {"", "*", "LIST_TASKS", "list_tasks ", None, ("list_tasks",)}:
        assert not grant.permits(tool, tenant_id="tenant-a", workspace_id="workspace-a"), tool
    for tenant, workspace in [("tenant-b", "workspace-a"), ("tenant-a", "workspace-b"), ("", ""), (None, None), ("*", "*")]:
        assert not grant.permits("list_tasks", tenant_id=tenant, workspace_id=workspace)
    assert not grant.permits("list_tasks", tenant_id="TENANT-A", workspace_id="workspace-a")
    for unhashable in (["list_tasks"], {"list_tasks": 1}, {"list_tasks"}, bytearray(b"list_tasks")):
        assert not grant.permits(unhashable, tenant_id="tenant-a", workspace_id="workspace-a")
        assert not grant.permits(unhashable, tenant_id="tenant-a", workspace_id="workspace-a", live=False)
        assert not grant.permits("list_tasks", tenant_id=unhashable, workspace_id=unhashable)


# 2. introspection 호출 실패는 모두 닫힌다


def _raises(error: Exception) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        raise error

    return handler


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        pytest.param(_raises(httpx.ReadTimeout("slow")), "introspection_timeout", id="read-timeout"),
        pytest.param(_raises(httpx.ConnectTimeout("slow")), "introspection_timeout", id="connect-timeout"),
        pytest.param(_raises(httpx.ConnectError("down")), "introspection_unavailable", id="network-error"),
        pytest.param(_raises(RuntimeError(f"boom {SECRET} {TOKEN}")), "introspection_unavailable", id="unexpected-error"),
        pytest.param(lambda r: httpx.Response(401, json=_nhi()), "introspection_rejected", id="http-401"),
        pytest.param(lambda r: httpx.Response(403, json=_nhi()), "introspection_rejected", id="http-403"),
        pytest.param(lambda r: httpx.Response(500, json=_nhi()), "introspection_rejected", id="http-500"),
        pytest.param(lambda r: httpx.Response(204), "introspection_rejected", id="http-204"),
        pytest.param(lambda r: httpx.Response(302, headers={"location": INTROSPECT_URL}), "introspection_rejected", id="redirect"),
        pytest.param(lambda r: httpx.Response(200, text="{not json"), "introspection_malformed", id="malformed-json"),
        pytest.param(lambda r: httpx.Response(200, content=b""), "introspection_malformed", id="empty-body"),
        pytest.param(lambda r: httpx.Response(200, content=b"\xff\xfe"), "introspection_malformed", id="not-utf8"),
        pytest.param(lambda r: httpx.Response(200, json=[_nhi()]), "introspection_malformed", id="json-list"),
        pytest.param(lambda r: httpx.Response(200, json="active"), "introspection_malformed", id="json-string"),
        pytest.param(
            lambda r: httpx.Response(200, text=json.dumps(_nhi(active=False))[:-1] + ',"active":true}'),
            "introspection_malformed",
            id="duplicate-key",
        ),
        pytest.param(lambda r: httpx.Response(200, json=_nhi(pad="x" * 70_000)), "introspection_malformed", id="oversized"),
        *(
            pytest.param(
                lambda r, c=constant: httpx.Response(200, text=json.dumps(_nhi(extra=0)).replace('"extra": 0', f'"extra": {c}')),
                "introspection_malformed",
                id=f"json-{constant}",
            )
            for constant in ("NaN", "Infinity", "-Infinity")
        ),
    ],
)
def test_introspection_failure_is_refused_fail_closed(handler: Handler, reason: str) -> None:
    assert _reason(lambda: _client(handler).verify(TOKEN)) == reason


def test_answer_that_arrives_after_the_deadline_is_refused() -> None:
    ticks = iter([100.0, 100.0 + 2.5])
    client = _client(_answers(_nhi()), _config(timeout_seconds=2.0), monotonic=lambda: next(ticks))
    assert _reason(lambda: client.verify(TOKEN)) == "introspection_timeout"
    # 기한 안에 온 같은 응답은 받아들인다: 위 거부는 지연 때문이다.
    ticks = iter([100.0, 101.9])
    assert client.verify(TOKEN).grant.tools == {"list_tasks"}


# 3. introspection 응답 내용이 어긋나면 닫힌다


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        pytest.param({"active": False}, "inactive", id="revoked"),
        pytest.param(_nhi(active=False), "inactive", id="revoked-with-claims"),
        pytest.param(_nhi(active="true"), "inactive", id="active-string"),
        pytest.param(_nhi(active=1), "inactive", id="active-int"),
        pytest.param(_nhi(active=...), "inactive", id="active-missing"),
        pytest.param(_nhi(token_type="refresh_token"), "wrong_token_type", id="refresh-token"),
        pytest.param(_nhi(token_use="id"), "wrong_token_type", id="id-token"),
        pytest.param(_nhi(iss="https://auth.example.com/realms/admin"), "wrong_issuer", id="other-realm"),
        pytest.param(_nhi(iss=ISSUER + "/"), "wrong_issuer", id="iss-trailing-slash"),
        pytest.param(_nhi(iss=[ISSUER]), "wrong_issuer", id="iss-list"),
        pytest.param(_nhi(iss=...), "wrong_issuer", id="iss-missing"),
        pytest.param(_nhi(aud="api:other-service"), "wrong_audience", id="other-audience"),
        pytest.param(_nhi(aud=[AUDIENCE]), "wrong_audience", id="aud-list"),
        pytest.param(_nhi(aud=...), "wrong_audience", id="aud-missing"),
        pytest.param(_nhi(exp=NOW), "expired", id="expired-now"),
        pytest.param(_nhi(exp=NOW - 1), "expired", id="expired"),
        pytest.param(_nhi(exp=str(NOW + 240)), "invalid_lifetime", id="exp-string"),
        pytest.param(_nhi(exp=True), "invalid_lifetime", id="exp-bool"),
        pytest.param(_nhi(exp=NOW + 240.0), "invalid_lifetime", id="exp-float"),
        pytest.param(_nhi(exp=...), "invalid_lifetime", id="exp-missing"),
        pytest.param(_nhi(iat=NOW + 30), "invalid_lifetime", id="issued-in-future"),
        pytest.param(_nhi(iat=NOW - 60, exp=NOW + 300), "invalid_lifetime", id="longer-than-nhi-ttl"),
        pytest.param(_nhi(sub=...), "invalid_subject", id="sub-missing"),
        pytest.param(_nhi(sub=[NHI_SUB]), "invalid_subject", id="sub-list"),
        pytest.param(_nhi(sub="", client_id=""), "invalid_subject", id="sub-empty"),
        pytest.param(_nhi(sub="   ", client_id="   "), "invalid_subject", id="sub-whitespace"),
        pytest.param(_nhi(sub=NHI_SUB + "\n", client_id=NHI_SUB + "\n"), "invalid_subject", id="sub-control-char"),
        pytest.param(_nhi(sub=NHI_SUB + "\x00", client_id=NHI_SUB + "\x00"), "invalid_subject", id="sub-nul"),
        pytest.param(_nhi(sub=" " + NHI_SUB, client_id=" " + NHI_SUB), "invalid_subject", id="sub-padded"),
        pytest.param(_nhi(client_id=...), "invalid_subject", id="client-id-missing"),
        pytest.param(_nhi(client_id=7), "invalid_subject", id="client-id-int"),
        pytest.param(_nhi(scope=...), "invalid_scope", id="scope-missing"),
        pytest.param(_nhi(scope=""), "invalid_scope", id="scope-empty"),
        pytest.param(_nhi(scope="list_tasks  create_task"), "invalid_scope", id="scope-double-space"),
        pytest.param(_nhi(scope="list_tasks\tcreate_task"), "invalid_scope", id="scope-tab"),
        pytest.param(_nhi(scope=["list_tasks"]), "invalid_scope", id="scope-list"),
        pytest.param(_nhi(nhi_kind="human"), "invalid_principal_kind", id="unknown-nhi-kind"),
        pytest.param(_nhi(nhi_kind=["ai_agent"]), "invalid_principal_kind", id="nhi-kind-list"),
        pytest.param(_nhi(client_id=AGENT_CLIENT), "invalid_principal_kind", id="client-id-is-not-the-identity"),
        pytest.param(_nhi(nhi_kind=...), "invalid_principal_kind", id="session-token-without-actor"),
        pytest.param(_nhi(sub=UNMAPPED_SUB, client_id=UNMAPPED_SUB), "unmapped_subject", id="unmapped-sub"),
        pytest.param(_nhi(iss=ISSUER.upper()), "wrong_issuer", id="iss-case"),
        pytest.param(_nhi(scope="create_task claim_task save_memory"), "no_tools", id="write-scopes-only"),
        pytest.param(_nhi(scope="get_operating_rules get_task_context"), "no_tools", id="other-read-tools"),
        pytest.param(_nhi(scope="* mcp:write admin:all tasks:*"), "no_tools", id="wildcard-and-admin-scopes"),
        pytest.param(_nhi(scope="openid LIST_TASKS list_tasks,create_task"), "no_tools", id="unknown-scopes"),
    ],
)
def test_introspection_answer_is_refused_fail_closed(payload: dict[str, Any], reason: str) -> None:
    assert _reason(lambda: _client(_answers(payload)).verify(TOKEN)) == reason
    assert _reason(lambda: evaluate_introspection(payload, _config(), now=NOW)) == reason


def test_mapping_is_keyed_by_issuer_client_and_subject_together() -> None:
    # 같은 sub라도 (iss, client_id, sub) 세 값이 모두 표에 있어야 한다.
    only_person = _config(principals={(ISSUER, AGENT_CLIENT, PERSON_SUB): PERSON_PRINCIPAL})
    assert _reason(lambda: evaluate_introspection(_nhi(), only_person, now=NOW)) == "unmapped_subject"
    other_client = _delegated(AGENT_ACT, client_id="another-client")
    assert _reason(lambda: evaluate_introspection(other_client, _config(), now=NOW)) == "unmapped_subject"
    other_issuer = _config(principals={("https://other.example.com/realms/ecosystem", NHI_SUB, NHI_SUB): NHI_PRINCIPAL})
    assert _reason(lambda: evaluate_introspection(_nhi(), other_issuer, now=NOW)) == "unmapped_subject"
    # 로컬 허용이 없거나 대상이 닫은 도구는 스코프가 있어도 열리지 않는다.
    no_grant = _config(principals={(ISSUER, NHI_SUB, NHI_SUB): AgentPrincipal("tenant-a", "workspace-a", "agent-a")})
    assert _reason(lambda: evaluate_introspection(_nhi(), no_grant, now=NOW)) == "no_tools"
    closed = _config(audience_tools=frozenset({"get_task_context"}))
    assert _reason(lambda: evaluate_introspection(_nhi(), closed, now=NOW)) == "no_tools"
    # 기본 구성은 list_tasks 스코프와 대상만 연다.
    default = AgentAuthConfig(
        introspection_url=INTROSPECT_URL, issuer=ISSUER, realm=REALM, audience=AUDIENCE, resource_secret=SECRET,
        principals={(ISSUER, NHI_SUB, NHI_SUB): NHI_PRINCIPAL},
    )  # fmt: skip
    assert evaluate_introspection(_nhi(scope=WIDE_SCOPE), default, now=NOW).grant.tools == {"list_tasks"}
    assert _reason(lambda: evaluate_introspection(_nhi(scope="tasks:list"), default, now=NOW)) == "no_tools"


# 4. 호출자가 보낸 값은 신원이 되지 못한다


def test_forged_identity_claims_never_change_the_mapped_identity() -> None:
    forged = {"tenant_id": "tenant-b", "workspace_id": "workspace-b", "principal_id": "admin", "tools": ["create_task"]}
    forged |= {"tenant": "tenant-b", "workspace": "workspace-b", "roles": ["admin"], "username": "root"}
    grant = _client(_answers(_nhi(**forged))).verify(TOKEN).grant
    assert grant == ToolGrant(KIND_NHI, "tenant-a", "workspace-a", "agent-a", frozenset({"list_tasks"}))
    # 요청이 다른 테넌트·워크스페이스를 대상으로 내세우면 거부된다.
    assert not grant.permits("list_tasks", tenant_id=forged["tenant_id"], workspace_id=forged["workspace_id"])
    assert not grant.permits("list_tasks", tenant_id="tenant-a", workspace_id=forged["workspace_id"])
    # 검증 입력은 토큰 하나뿐이다: 본문·헤더의 신원 주장을 넘길 자리가 없다.
    with pytest.raises(TypeError):
        _client(_answers(_nhi())).verify(TOKEN, tenant_id="tenant-b")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        evaluate_introspection(_nhi(), _config(), now=NOW, workspace_id="workspace-b")  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer", "Bearer ", f"bearer {TOKEN}", f"Basic {TOKEN}", f"Bearer  {TOKEN}", f"Bearer {TOKEN} x", f" Bearer {TOKEN}"]
    + [f"Bearer {TOKEN}\n", f"Bearer {TOKEN}\x00", f"Bearer {TOKEN},Bearer other", b"Bearer abc", ["Bearer abc"], "Bearer " + "a" * 9000],
)
def test_authorization_header_must_be_exactly_one_bearer_token(header: Any) -> None:
    assert _reason(lambda: bearer_token(header)) == "invalid_token"


@pytest.mark.parametrize("token", [None, "", " ", "a b", "tok\n", "tok\x00", "tok\u200b", b"tok", 7, ["tok"], "a" * 9000])
def test_malformed_token_is_refused_without_calling_rustsso(token: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("introspection must not be called")

    assert bearer_token(f"Bearer {TOKEN}") == TOKEN
    assert _reason(lambda: _client(handler).verify(token)) == "invalid_token"


# 5. 위임(`act`)과 읽기 전용 대리 접속(`imp_ro`)은 모의 평가 전용


@pytest.mark.parametrize(
    ("payload", "kind", "tools"),
    [
        pytest.param(_delegated(AGENT_ACT, scope=WIDE_SCOPE), KIND_DELEGATED, MCP_READ_TOOLS, id="delegated"),
        pytest.param(_impersonation(), KIND_IMP_RO, {"list_tasks", "get_task_context"}, id="imp-ro"),
    ],
)
def test_delegation_is_evaluated_as_policy_only_and_never_live(payload: dict[str, Any], kind: str, tools: set[str]) -> None:
    agent = evaluate_introspection(payload, _config(), now=NOW)
    grant = agent.grant
    assert (grant.kind, grant.live, grant.tools) == (kind, False, tools)
    assert grant.principal_id == "person-a" and len(agent.actors) == 1
    assert not grant.tools & MCP_WRITE_TOOLS
    for tool in ALL_TOOLS:
        # 실제 경로(live 기본값)에서는 읽기 도구조차 열리지 않는다.
        assert not grant.permits(tool, tenant_id="tenant-a", workspace_id="workspace-a"), tool
        assert not grant.permits(tool, tenant_id="tenant-a", workspace_id="workspace-a", live=1), tool  # type: ignore[arg-type]
        mock = grant.permits(tool, tenant_id="tenant-a", workspace_id="workspace-a", live=False)
        assert mock == (tool in tools), tool
        assert not grant.permits(tool, tenant_id="tenant-b", workspace_id="workspace-a", live=False), tool
    assert _reason(lambda: _client(_answers(payload)).verify(TOKEN)) == "not_live"


CYCLIC_ACT: dict[str, Any] = {**AGENT_ACT}
CYCLIC_ACT["act"] = CYCLIC_ACT


def _act(sub: Any, kind: Any = "ai_agent", realm: Any = REALM, inner: Any = None) -> dict[str, Any]:
    return {"sub": sub, "kind": kind, "realm": realm, **({} if inner is None else {"act": inner})}


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        pytest.param(_delegated(_act(PERSON_SUB)), "invalid_delegation", id="subject-acting-for-itself"),
        pytest.param(_delegated(_act(AGENT_SUB, inner=AGENT_ACT)), "invalid_delegation", id="actor-named-twice"),
        pytest.param(_delegated(_act(AGENT_SUB, inner=_act(PERSON_SUB, "service"))), "invalid_delegation", id="subject-in-chain"),
        pytest.param(_delegated(CYCLIC_ACT), "invalid_delegation", id="cyclic-act"),
        pytest.param(_delegated(None), "invalid_delegation", id="act-null"),
        pytest.param(_delegated({}), "invalid_delegation", id="act-empty"),
        pytest.param(_delegated(AGENT_SUB), "invalid_delegation", id="act-string"),
        pytest.param(_delegated(_act(AGENT_SUB, "superuser")), "invalid_delegation", id="unknown-actor-kind"),
        pytest.param(_delegated(_act(AGENT_SUB, ["ai_agent"])), "invalid_delegation", id="actor-kind-list"),
        pytest.param(_delegated(_act(AGENT_SUB + "\r")), "invalid_delegation", id="actor-sub-control-char"),
        pytest.param(_delegated(_act("")), "invalid_delegation", id="actor-sub-empty"),
        pytest.param(_delegated(_act(AGENT_SUB, realm="admin")), "invalid_delegation", id="actor-of-other-realm"),
        pytest.param(_delegated(_act(UNMAPPED_SUB)), "unmapped_actor", id="unmapped-actor"),
        pytest.param(_delegated(AGENT_ACT, sub=UNMAPPED_SUB), "unmapped_subject", id="unmapped-subject"),
        pytest.param(_delegated(AGENT_ACT, imp_ro="true"), "invalid_delegation", id="imp-ro-string"),
        pytest.param(_delegated(AGENT_ACT, imp_ro=1), "invalid_delegation", id="imp-ro-int"),
        pytest.param(_delegated(AGENT_ACT, imp_ro=True), "invalid_principal_kind", id="imp-ro-by-non-admin"),
        pytest.param(_delegated(ADMIN_ACT), "invalid_principal_kind", id="admin-without-imp-ro"),
        pytest.param(_nhi(act=AGENT_ACT), "invalid_principal_kind", id="nhi-with-actor"),
        pytest.param(_nhi(act=None), "invalid_delegation", id="nhi-with-null-act"),
        pytest.param(_nhi(imp_ro=True), "invalid_principal_kind", id="nhi-with-imp-ro"),
        pytest.param(_impersonation(iat=NOW - 1, exp=NOW + 900), "invalid_lifetime", id="imp-ro-too-long"),
        pytest.param(_impersonation(scope="tasks:list admin:read"), "no_tools", id="imp-ro-sensitive"),
        pytest.param(_impersonation(scope="tasks:list tasks:*"), "no_tools", id="imp-ro-wildcard"),
        pytest.param(_impersonation(scope="tasks:list list_tasks"), "no_tools", id="imp-ro-not-read-only-shape"),
        pytest.param(_impersonation(scope="tasks:list auth:policy:read"), "no_tools", id="imp-ro-auth-policy"),
        pytest.param(_delegated(AGENT_ACT, scope="create_task save_memory *"), "no_tools", id="delegated-write-only"),
    ],
)
def test_malformed_delegation_is_refused_fail_closed(payload: dict[str, Any], reason: str) -> None:
    assert _reason(lambda: evaluate_introspection(payload, _config(), now=NOW)) == reason
    if payload.get("act") is not CYCLIC_ACT:  # 자기 자신을 품은 객체는 JSON 응답으로 올 수 없다
        assert _reason(lambda: _client(_answers(payload)).verify(TOKEN)) == reason


# 6. 스코프 -> 도구 매핑 (agent_scope)

TABLE = {**{tool: tool for tool in ALL_TOOLS}, "tasks:list": "list_tasks", "rules:list": "manage_learned_rule"}
EVERYTHING = frozenset(ALL_TOOLS)


def _tools(kind: str, scope: str, grants: Any = (EVERYTHING,), audience: frozenset[str] = EVERYTHING) -> frozenset[str]:
    return effective_tools(kind, parse_scope(scope) or (), scope_tools=TABLE, grants=grants, audience_tools=audience)


def test_scope_to_tool_mapping_is_an_intersection_under_the_kind_ceiling() -> None:
    assert _tools(KIND_NHI, WIDE_SCOPE) == {"list_tasks"}
    assert _tools(KIND_NHI, "tasks:list") == {"list_tasks"}
    for tool in ALL_TOOLS - {"list_tasks"}:
        assert _tools(KIND_NHI, tool) == frozenset(), tool
        assert tool not in _tools(KIND_NHI, f"list_tasks {tool}"), tool
    assert _tools(KIND_DELEGATED, WIDE_SCOPE) == MCP_READ_TOOLS
    # 읽기처럼 보이는 스코프를 쓰기 도구에 이어 둔 표라도 쓰기 도구는 열리지 않는다.
    assert _tools(KIND_DELEGATED, "rules:list list_tasks") == {"list_tasks"}
    # 스코프, 로컬 허용, 대상 가운데 하나라도 빠지면 닫힌다.
    assert _tools(KIND_NHI, "list_tasks", grants=(frozenset({"get_task_context"}),)) == frozenset()
    assert _tools(KIND_NHI, "list_tasks", audience=frozenset({"get_task_context"})) == frozenset()
    assert _tools(KIND_DELEGATED, WIDE_SCOPE, grants=(EVERYTHING, frozenset({"list_tasks", "create_task"}))) == {"list_tasks"}
    assert _tools(KIND_NHI, "list_tasks", grants=()) == frozenset()
    assert _tools(KIND_NHI, "list_tasks", grants=({"list_tasks"},)) == frozenset()  # frozenset이 아닌 허용
    for kind in ("", "human", "NHI", None, ["nhi"]):
        assert _tools(kind, "list_tasks") == frozenset()  # type: ignore[arg-type]
    for scopes in ((), ("",), ("list_tasks", " "), ("list_tasks\n",), (None,)):
        assert effective_tools(KIND_NHI, scopes, scope_tools=TABLE, grants=(EVERYTHING,), audience_tools=EVERYTHING) == frozenset()
    # 스코프 하나를 문자열째 넘겨도 글자 단위로 읽히지 않고, 모양이 다른 인자는 닫힌다.
    chars: dict[Any, str] = {**{ch: "list_tasks" for ch in "list_tasks"}, **{byte: "list_tasks" for byte in b"list_tasks"}}
    for scalar in ("list_tasks", "l", b"list_tasks", bytearray(b"l"), None, 7):
        assert effective_tools(KIND_NHI, scalar, scope_tools=chars, grants=(EVERYTHING,), audience_tools=EVERYTHING) == frozenset()  # type: ignore[arg-type]
    for bad in [{"grants": EVERYTHING}, {"grants": "list_tasks"}, {"grants": None}, {"scope_tools": "list_tasks"}, {"scope_tools": None}, {"audience_tools": {"list_tasks"}}, {"audience_tools": "list_tasks"}]:
        kwargs: dict[str, Any] = {"scope_tools": TABLE, "grants": (EVERYTHING,), "audience_tools": EVERYTHING, **bad}
        assert effective_tools(KIND_NHI, ("list_tasks",), **kwargs) == frozenset(), bad
    for scope in ("*", "mcp:write", "mcp:read", "admin:all", "openid", "LIST_TASKS", "list_tasks,create_task"):
        assert _tools(KIND_NHI, scope) == frozenset(), scope
        assert _tools(KIND_NHI, f"list_tasks {scope}") == {"list_tasks"}, scope


def test_sensitive_and_wildcard_scopes_follow_the_rustsso_rule() -> None:
    assert len(SENSITIVE_SEGMENTS) == 15
    for segment in SENSITIVE_SEGMENTS:
        for scope in (f"{segment}:read", f"tasks.{segment}:list", f"tasks/{segment.upper()}:view"):
            assert is_sensitive_scope(scope) and not is_read_only_scope(scope), scope
            assert _tools(KIND_IMP_RO, f"tasks:list {scope}") == frozenset(), scope
    for scope in ("auth", "tasks:auth", "auth:policy:read", "tasks:auth:policy:view", "tasks:*", "*:read", "*"):
        assert is_sensitive_scope(scope) and not is_read_only_scope(scope), scope
    for scope in ("tasks:list", "Docs.Read", "docs/view", "tasks:auth:sessions:list"):
        assert is_read_only_scope(scope) and not is_sensitive_scope(scope), scope
    for scope in ("tasks:write", "tasks:readwrite", "read:tasks", "list_tasks"):
        assert not is_read_only_scope(scope), scope
    assert _tools(KIND_IMP_RO, "tasks:list") == {"list_tasks"}
    assert parse_scope("a b") == ("a", "b")
    for scope in ("", " a", "a ", "a  b", "a\tb", "a\x00", None, ["a"], b"a"):
        assert parse_scope(scope) is None


def test_tool_grant_cannot_be_built_above_its_ceiling() -> None:
    assert ToolGrant(KIND_NHI, "t", "w", "p", frozenset({"list_tasks"})).live
    for kind, tools in [
        (KIND_NHI, frozenset({"list_tasks", "get_task_context"})),
        (KIND_NHI, frozenset({"create_task"})),
        (KIND_DELEGATED, frozenset({"create_task"})),
        (KIND_IMP_RO, frozenset({"approve_request"})),
        ("human", frozenset({"list_tasks"})),
        (KIND_NHI, {"list_tasks"}),
    ]:
        with pytest.raises(ValueError):
            ToolGrant(kind, "t", "w", "p", tools)  # type: ignore[arg-type]
    for ids in [("", "w", "p"), ("t", " ", "p"), ("t", "w", "p\n"), ("t", "w", None), ("*", "w\x00", "p")]:
        with pytest.raises(ValueError):
            ToolGrant(KIND_NHI, *ids, frozenset({"list_tasks"}))  # type: ignore[arg-type]


# 7. 비밀값과 설정


def test_secret_and_raw_token_never_appear_in_repr_or_errors() -> None:
    config = _config()
    client = _client(_answers(_nhi()), config)
    agent = client.verify(TOKEN)
    for text in (repr(config), str(config), repr(client), str(client), repr(agent), repr(agent.grant)):
        assert SECRET not in text and TOKEN not in text
    with pytest.raises(AttributeError):
        config.resource_secret = "other"  # type: ignore[misc]
    with pytest.raises(TypeError):
        config.principals[(ISSUER, "x", "y")] = NHI_PRINCIPAL  # type: ignore[index]


@pytest.mark.parametrize(
    "overrides",
    [
        {"introspection_url": "http://auth.example.com/realms/ecosystem/oauth2/introspect"},
        {"introspection_url": f"https://user:{SECRET}@auth.example.com/oauth2/introspect"},
        {"introspection_url": INTROSPECT_URL + "?token=x"},
        {"introspection_url": "auth.example.com/oauth2/introspect"},
        {"introspection_url": f"https://user:{SECRET}@auth.example.com：8443/oauth2/introspect"},
        {"introspection_url": f"https://user:{SECRET}@[auth.example.com/oauth2/introspect"},
        {"introspection_url": "https://auth.example.com:99999/oauth2/introspect"},
        {"introspection_url": "https://auth.example.com:port/oauth2/introspect"},
        {"issuer": "https://auth.example.com/realms/admin"},
        {"issuer": ISSUER + "/"},
        {"realm": ""},
        {"admin_realm": REALM},
        {"audience": " "},
        {"resource_secret": ""},
        {"resource_secret": SECRET + "\n"},
        {"resource_secret": None},
        {"timeout_seconds": 0},
        {"timeout_seconds": 60},
        {"timeout_seconds": True},
        {"timeout_seconds": float("nan")},
        {"principals": {(ISSUER, NHI_SUB): NHI_PRINCIPAL}},
        {"principals": {(ISSUER, NHI_SUB, ""): NHI_PRINCIPAL}},
        {"principals": {(ISSUER, NHI_SUB, NHI_SUB): ("tenant-a", "workspace-a", "agent-a")}},
        {"principals": {(ISSUER, NHI_SUB, NHI_SUB): NHI_PRINCIPAL, (ISSUER, AGENT_CLIENT, PERSON_SUB): NHI_PRINCIPAL}},
        {"actors": {AGENT_SUB: frozenset({"list_tasks"})}},
        {"actors": {(REALM, AGENT_SUB): {"list_tasks"}}},
        {"scope_tools": {"list_tasks": ""}},
        {"scope_tools": {"list tasks": "list_tasks"}},
        {"audience_tools": {"list_tasks"}},
    ],
    ids=lambda overrides: "-".join(overrides),
)
def test_invalid_configuration_is_refused_without_echoing_the_secret(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError) as caught:
        _config(**overrides)
    error = caught.value
    for text in (str(error), repr(error), repr(error.__cause__), repr(error.__context__)):
        assert SECRET not in text and "user:" not in text and "auth.example.com" not in text


def test_principal_must_name_one_isolated_tenant_workspace_and_principal() -> None:
    for args in [("", "w", "p"), ("t", "w", " p"), ("t", "w\n", "p"), ("t", None, "p"), ("t", "w", "p", {"list_tasks"})]:
        with pytest.raises(ValueError):
            AgentPrincipal(*args)  # type: ignore[arg-type]
    loopback = _config(introspection_url="http://127.0.0.1:8089/realms/ecosystem/oauth2/introspect")
    assert loopback.timeout_seconds == 2.0


# 8. X0 계약 사례를 실제 구현으로 다시 돌린다


def _load_x0() -> Any:
    path = Path(__file__).parent / "interop" / "test_rustsso_contract.py"
    spec = importlib.util.spec_from_file_location("_x1_rustsso_contract_x0", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


X0 = _load_x0()


def _x0_effective_tools(payload: Any, policy: Any, *, now: int = NOW) -> frozenset[str]:
    """X0의 `LocalPolicy`를 X1 설정으로 옮겨 실제 구현에 묻는다. X0의 `effective_tools` 자리에 들어간다."""
    clients = {sub: (sub, X0._delegated(None)["client_id"]) for sub in policy.grants}
    config = AgentAuthConfig(
        introspection_url=f"{policy.issuer}/oauth2/introspect",
        issuer=policy.issuer,
        realm=policy.realm,
        admin_realm=policy.admin_realm,
        audience=policy.audience,
        resource_secret=SECRET,
        principals={
            (policy.issuer, client_id, sub): AgentPrincipal("tenant-a", "workspace-a", f"p{i}-{j}", policy.grants[sub])
            for i, sub in enumerate(clients)
            for j, client_id in enumerate(clients[sub])
        },
        actors={(realm, sub): tools for sub, tools in policy.grants.items() for realm in (policy.realm, policy.admin_realm)},
        scope_tools=policy.scope_tools,
        audience_tools=policy.audience_tools,
    )
    try:
        return evaluate_introspection(payload, config, now=now).grant.tools
    except AgentAuthError:
        return X0.DENY


def _x0_cases() -> Iterator[Any]:
    for name, func in vars(X0).items():
        if not name.startswith("test_") or "effective_tools" not in func.__code__.co_names:
            continue
        axes = []
        for mark in getattr(func, "pytestmark", []):
            names = mark.args[0]
            names = [part.strip() for part in names.split(",")] if isinstance(names, str) else list(names)
            rows = []
            for value in mark.args[1]:
                values = value.values if isinstance(value, type(pytest.param())) else value
                rows.append(dict(zip(names, values if len(names) > 1 or values is not value else (value,), strict=True)))
            axes.append(rows)
        for number, combo in enumerate(itertools.product(*axes)):
            yield pytest.param(func, {key: value for row in combo for key, value in row.items()}, id=f"{name}-{number}")


X0_CASES = list(_x0_cases())


def test_x0_replay_covers_the_whole_first_part_of_the_contract() -> None:
    assert X0.NOW == NOW and X0.NHI_TOOL_CEILING == NHI_TOOL_CEILING and X0.SENSITIVE_SEGMENTS == SENSITIVE_SEGMENTS
    assert len({case.values[0].__name__ for case in X0_CASES}) == 13 and len(X0_CASES) > 120


@pytest.mark.parametrize(("contract_test", "kwargs"), X0_CASES)
def test_x0_contract_holds_for_the_real_implementation(
    contract_test: Callable[..., None], kwargs: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(X0, "effective_tools", _x0_effective_tools)
    contract_test(**kwargs)
