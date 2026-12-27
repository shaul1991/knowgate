"""읽기 전용 MCP 경로 `POST /mcp/nhi`의 계약.

기본값은 꺼짐이고, 꺼져 있으면 경로·OpenAPI가 이전과 같다. 켜면 요청마다 rustsso에 토큰을 다시 묻고
`kg:tasks:read`로 `list_tasks`와 `get_task_context`만 부를 수 있다. 거부된 요청은 서비스를 한 번도 부르지 않는다.
rustsso는 A0 경로 테스트가 쓰는 루프백 가짜 서버가 대신한다.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_execution_x2 import (  # noqa: F401 - rustsso·rustsso_server는 fixture다
    AGENT,
    API_TOKEN,
    APP,
    NHI_SUB,
    OTHER_SUB,
    PATH,
    SECRET,
    TENANT,
    TOKEN,
    WORKSPACE,
    FakeRustsso,
    RecordingHub,
    bearer,
    nhi_settings,
    rustsso,
    rustsso_server,
    subject_map,
)
from test_task_hub import FakeJiraTracker

from knowgate.api.agent_mcp_read import ROUTE, register_agent_mcp_read_route
from knowgate.api.app import create_app
from knowgate.auth.agent_identity import AgentPrincipal
from knowgate.auth.agent_mcp_grants import AgentMcpGrant, parse_agent_mcp_grants
from knowgate.auth.mcp_oauth import MCP_WRITE_TOOLS
from knowgate.config import AgentNhiConfigError, Settings
from knowgate.tasks import InMemoryTaskStateStore

SCOPE = "kg:tasks:read"
ORIGIN = "https://agent.example.com"
GRANT = {"principal_id": AGENT, "nhi_kind": "ai_agent", "project": "LAB", "scopes": [SCOPE]}
PRINCIPAL = AgentPrincipal(TENANT, WORKSPACE, AGENT)


@pytest.fixture(autouse=True)
def read_scope(rustsso: FakeRustsso) -> None:  # noqa: F811
    rustsso.answers(scope=SCOPE)


def mcp_settings(fake: FakeRustsso, **overrides: Any) -> Settings:
    values = {
        "agent_nhi_read_enabled": False, "agent_nhi_mcp_read_enabled": True, "agent_nhi_grants_json": json.dumps([GRANT]),
        "knowgate_mcp_allowed_origins": ORIGIN,
    }
    return nhi_settings(fake, **{**values, **overrides})


def lab_hub(**overrides: Any) -> tuple[RecordingHub, FakeJiraTracker]:
    tracker = FakeJiraTracker()
    tracker.create_issue(project_key="LAB", summary="Lab task one", labels=["area:oss"])
    tracker.create_issue(project_key="LAB", summary="Lab task two", labels=["area:infra"], description="details")
    options = {"default_project": "LAB", "allowed_tenant": TENANT, **overrides}
    return RecordingHub(tracker=tracker, state_store=InMemoryTaskStateStore(), **options), tracker


def lab(fake: FakeRustsso, **overrides: Any) -> tuple[TestClient, RecordingHub, FakeJiraTracker]:
    hub, tracker = lab_hub()
    return TestClient(create_app(mcp_settings(fake, **overrides), task_hub=hub)), hub, tracker


def rpc(method: str, params: Any = None, **envelope: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 7, "method": method, **({} if params is None else {"params": params}), **envelope}


def call(name: Any, arguments: Any = None, **params: Any) -> dict[str, Any]:
    return rpc("tools/call", {"name": name, **({} if arguments is None else {"arguments": arguments}), **params})


def post(client: TestClient, payload: Any, **kwargs: Any) -> Any:
    return client.post(ROUTE, json=payload, headers={**bearer(), **kwargs.pop("headers", {})}, **kwargs)


def tool_json(response: Any) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["id"] == 7 and body["result"]["isError"] is False
    return json.loads(body["result"]["content"][0]["text"])


def assert_refused(response: Any, hub: RecordingHub, status: int) -> None:
    assert response.status_code == status, response.text
    assert set(response.json()) == {"jsonrpc", "id", "error"} and "LAB-" not in response.text
    assert SECRET not in response.text and TOKEN not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers.get("www-authenticate") == ("Bearer" if status == 401 else None)
    assert hub.calls == []


READS = (rpc("initialize", {}), rpc("tools/list"), call("list_tasks"), call("get_task_context", {"task_key": "LAB-1"}))


# 1. 기본값은 꺼짐이고, 다른 경로는 켜도 그대로다


def test_off_by_default_leaves_routes_and_openapi_unchanged(
    rustsso: FakeRustsso, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    cfg = Settings()
    assert cfg.agent_nhi_mcp_read_enabled is False and cfg.agent_nhi_grants_json == "[]"
    assert cfg.agent_nhi_mcp_read_config() is None
    hub, _ = lab_hub()
    monkeypatch.setenv("AGENT_NHI_MCP_WRITE_ENABLED", "false")
    off = create_app(Settings(**APP), task_hub=hub)
    filled = create_app(mcp_settings(rustsso, agent_nhi_mcp_read_enabled=False, agent_nhi_grants_json="{broken"), task_hub=hub)
    a0_only = create_app(mcp_settings(rustsso, agent_nhi_read_enabled=True, agent_nhi_mcp_read_enabled=False), task_hub=hub)
    on = create_app(mcp_settings(rustsso), task_hub=hub)

    def paths(app: FastAPI) -> set[str]:
        return {route.path for route in app.routes}

    assert off.openapi() == filled.openapi() and paths(off) == paths(filled)
    assert ROUTE not in off.openapi()["paths"]
    assert paths(on) - paths(off) == {ROUTE} and paths(off) <= paths(on)
    for app in (off, filled, a0_only):
        assert post(TestClient(app), READS[1]).status_code == 404
    assert rustsso.seen == [] and hub.calls == []


def test_existing_mcp_and_a0_route_are_unaffected(rustsso: FakeRustsso) -> None:  # noqa: F811
    hub, _ = lab_hub()
    seen = []
    for cfg in (nhi_settings(rustsso), mcp_settings(rustsso, agent_nhi_read_enabled=True)):
        client = TestClient(create_app(cfg, task_hub=hub))
        rustsso.answers(scope="list_tasks")
        a0 = client.post(PATH, headers=bearer(), json={"limit": 5})
        assert a0.status_code == 200 and [task["key"] for task in a0.json()["tasks"]] == ["LAB-1", "LAB-2"]
        rustsso.answers(scope=SCOPE)
        assert client.post(PATH, headers=bearer()).status_code == 403  # 새 스코프는 A0를 열지 않는다
        assert client.post("/api/v1/agent-read/get_task_context", headers=bearer()).status_code == 403
        seen.append([a0.json(), client.post("/mcp", json=READS[1]).json(), client.post("/mcp", json=call("list_tasks")).json()])

    assert seen[0] == seen[1]
    hub.calls.clear()
    rustsso.answers(scope="list_tasks")
    assert_refused(post(client, READS[2]), hub, 403)  # A0 스코프도 이 경로를 열지 않는다


# 2. 켤 때의 기동 검사


@pytest.mark.parametrize("name", ["AGENT_NHI_MCP_WRITE_ENABLED", "KNOWGATE_AGENT_NHI_MCP_WRITE_ENABLED"])
@pytest.mark.parametrize("read", ["true", "false"])
def test_the_write_switch_refuses_to_start(monkeypatch: pytest.MonkeyPatch, name: str, read: str) -> None:
    assert Settings(_env_file=None).agent_nhi_mcp_write_enabled is False
    monkeypatch.setenv(name, "true")
    monkeypatch.setenv("AGENT_NHI_RESOURCE_SECRET", SECRET)
    monkeypatch.setenv("KNOWGATE_AUTH_PEPPER", SECRET)
    with pytest.raises(ValueError, match="AGENT_NHI_MCP_WRITE_ENABLED") as caught:
        create_app()
    assert SECRET not in str(caught.value)


def test_grants_accept_the_canonical_name_and_refuse_a_conflict(rustsso: FakeRustsso) -> None:  # noqa: F811
    row, other = json.dumps([GRANT]), json.dumps([{**GRANT, "project": "OTHER"}])

    def grants(**names: str) -> dict[str, Any]:
        cfg = nhi_settings(rustsso, agent_nhi_read_enabled=False, agent_nhi_mcp_read_enabled=True, **names)
        return dict(cfg.agent_nhi_mcp_read_config()[1])

    expected = {AGENT: AgentMcpGrant(AGENT, "ai_agent", "LAB", frozenset({SCOPE}))}
    for names in (
        {"agent_nhi_mcp_grants_json": row},
        {"agent_nhi_grants_json": row},
        {"agent_nhi_mcp_grants_json": row, "agent_nhi_grants_json": row},
        {"agent_nhi_mcp_grants_json": row, "agent_nhi_grants_json": ""},
        {"agent_nhi_mcp_grants_json": " ", "agent_nhi_grants_json": row},
    ):
        assert grants(**names) == expected
    for conflict in (other, "[]"):
        with pytest.raises(AgentNhiConfigError, match="both set and differ"):
            grants(agent_nhi_mcp_grants_json=conflict, agent_nhi_grants_json=row)
    with pytest.raises(AgentNhiConfigError, match="invalid AGENT_NHI_MCP_GRANTS_JSON"):
        grants()


@pytest.mark.parametrize(
    "overrides",
    [
        {"agent_nhi_introspection_url": None},
        {"agent_nhi_resource_secret": None},
        {"agent_nhi_expected_issuer": "https://auth.example.com/no-realm"},
        {"agent_nhi_subject_map_json": "[]"},
        {"agent_nhi_bound_workspace": None},
        {"agent_nhi_grants_json": ""},
        {"agent_nhi_grants_json": "[]"},
        {"agent_nhi_grants_json": "{}"},
        {"agent_nhi_grants_json": "{broken"},
        {"agent_nhi_grants_json": "[" * 100_000},
        {"agent_nhi_grants_json": '["text"]'},
        {"agent_nhi_grants_json": json.dumps([GRANT, GRANT])},
        {"agent_nhi_grants_json": json.dumps([GRANT])[:-2] + ', "project": "OTHER"}]'},  # 겹치는 필드 이름
    ],
)
def test_bad_configuration_refuses_to_start(rustsso: FakeRustsso, overrides: dict[str, Any]) -> None:  # noqa: F811
    with pytest.raises(AgentNhiConfigError) as caught:
        mcp_settings(rustsso, **overrides)
    assert SECRET not in str(caught.value) and SECRET not in repr(caught.value.__context__)


@pytest.mark.parametrize(
    "change",
    [
        {"principal_id": "someone-else"},
        {"principal_id": ""},
        {"principal_id": None},
        {"nhi_kind": "robot"},
        {"nhi_kind": ["ai_agent"]},
        {"project": "lab"},
        {"project": "LAB\n"},
        {"project": "*"},
        {"project": None},
        {"scopes": []},
        {"scopes": SCOPE},
        {"scopes": [SCOPE, SCOPE]},
        {"scopes": [SCOPE, "kg:knowledge:read"]},
        {"scopes": ["kg:tasks:create"]},
        {"scopes": ["list_tasks"]},
        {"scopes": ["*"]},
        {"scopes": [None]},
        {"scopes": {SCOPE: True}},
        {"extra": "field"},
        {"project": ...},
    ],
)
def test_a_malformed_grant_refuses_to_start(rustsso: FakeRustsso, change: dict[str, Any]) -> None:  # noqa: F811
    entry = {key: value for key, value in {**GRANT, **change}.items() if value is not ...}

    with pytest.raises(AgentNhiConfigError, match="AGENT_NHI_GRANTS_JSON"):
        mcp_settings(rustsso, agent_nhi_grants_json=json.dumps([entry]))


def test_grants_are_immutable_and_principals_must_be_unambiguous() -> None:
    grants = parse_agent_mcp_grants(json.dumps([GRANT]), [PRINCIPAL])

    assert dict(grants) == {AGENT: AgentMcpGrant(AGENT, "ai_agent", "LAB", frozenset({SCOPE}))}
    with pytest.raises(TypeError):
        grants["other"] = grants[AGENT]  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        grants[AGENT].project = "OTHER"  # type: ignore[misc]
    with pytest.raises(ValueError, match="exactly one"):  # 같은 이름이 두 테넌트에 있다
        parse_agent_mcp_grants(json.dumps([GRANT]), [PRINCIPAL, AgentPrincipal("second", WORKSPACE, AGENT)])


def test_enabling_needs_the_task_hub_and_reads_env_names(
    rustsso: FakeRustsso, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    with pytest.raises(RuntimeError, match="AGENT_NHI_MCP_READ_ENABLED requires the Task Hub"):
        create_app(mcp_settings(rustsso))
    monkeypatch.setenv("AGENT_NHI_MCP_READ_ENABLED", "true")
    monkeypatch.setenv("KNOWGATE_AGENT_NHI_GRANTS_JSON", json.dumps([GRANT]))
    with pytest.raises(AgentNhiConfigError, match="AGENT_NHI_MCP_READ_ENABLED requires"):  # 공통 값이 없다
        Settings(_env_file=None)
    config, grants = nhi_settings(rustsso, agent_nhi_read_enabled=False).agent_nhi_mcp_read_config()
    assert config.resource_secret == SECRET and set(grants) == {AGENT}


# 3. 정상 요청


def test_lifecycle_and_filtered_tool_list(rustsso: FakeRustsso) -> None:  # noqa: F811
    client, hub, _ = lab(rustsso)

    started = post(client, rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}))
    assert started.status_code == 200 and started.json()["result"]["protocolVersion"] == "2025-06-18"
    assert started.json()["result"]["capabilities"] == {"tools": {}}
    ready = post(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, headers={"MCP-Protocol-Version": "2025-06-18"})
    assert ready.status_code == 202 and ready.content == b""
    assert post(client, rpc("ping", id="p-1")).json() == {"jsonrpc": "2.0", "id": "p-1", "result": {}}

    tools = {tool["name"]: tool for tool in post(client, rpc("tools/list")).json()["result"]["tools"]}
    assert set(tools) == {"list_tasks", "get_task_context"}
    assert "project_key" not in tools["list_tasks"]["inputSchema"]["properties"]
    assert set(tools["get_task_context"]["inputSchema"]["properties"]) == {"task_key", "include_knowledge"}
    for method in ("resources/list", "prompts/list", "logging/setLevel"):
        assert post(client, rpc(method)).json()["error"]["code"] == -32601
    assert len(rustsso.seen) == 7 and hub.calls == []  # 모든 요청을 rustsso에 물었다


def test_list_tasks_uses_only_the_granted_identity_and_project(
    rustsso: FakeRustsso, caplog: pytest.LogCaptureFixture  # noqa: F811
) -> None:
    client, hub, tracker = lab(rustsso)

    with caplog.at_level(logging.DEBUG):
        response = post(client, call("list_tasks", {"area": "infra", "limit": 5}, _meta={"progressToken": 1}), headers={"Origin": ORIGIN})

    assert [task["key"] for task in tool_json(response)["tasks"]] == ["LAB-2"]
    assert 'project = "LAB"' in tracker.last_jql
    ((name, principal, params),) = hub.calls
    assert (name, params.project_key, params.limit) == ("list_tasks", "LAB", 5)
    assert (principal.user_id, principal.tenant_id, principal.workspace_id, principal.roles) == (AGENT, TENANT, WORKSPACE, [])
    assert TOKEN not in caplog.text and SECRET not in caplog.text
    audit = next(record.getMessage() for record in caplog.records if "agent-mcp-read" in record.getMessage())
    assert response.headers["x-request-id"] in audit
    assert f"principal={AGENT} tenant={TENANT} workspace={WORKSPACE} action=list_tasks result=ok latency_ms=" in audit
    assert tool_json(post(client, call("list_tasks")))["count"] == 2  # 인자를 생략해도 된다


@pytest.mark.parametrize("arguments", [{"task_key": "LAB-2"}, {"task_key": "LAB-2", "include_knowledge": False}])
def test_get_task_context_never_reads_knowledge(rustsso: FakeRustsso, arguments: dict[str, Any]) -> None:  # noqa: F811
    class NoAsk:
        def ask(self, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("knowledge must not be read")

    hub, _ = lab_hub(ask_service=NoAsk())
    client = TestClient(create_app(mcp_settings(rustsso), task_hub=hub))

    body = tool_json(post(client, call("get_task_context", arguments)))

    assert (body["task"]["key"], body["task"]["description"], body["related_knowledge"]) == ("LAB-2", "details", None)
    assert hub.calls[0][2].include_knowledge is False and hub.calls[0][2].workspace_id is None


# 4. 신원: 살아 있는 introspection만 통과하고 다른 인증으로 넘어가지 않는다


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ({"payload": {"active": False}}, 401),
        ({"active": "true"}, 401),
        ({"exp": 1_000_000_000, "iat": 999_999_900}, 401),
        ({"exp": int(time.time()) + 3600}, 401),
        ({"iss": "https://elsewhere.example.com/realms/x2-lab"}, 401),
        ({"aud": "api:another-service"}, 401),
        ({"token_type": "DPoP", "cnf": {"jkt": "thumbprint"}}, 401),
        ({"token_type": "DPoP"}, 401),
        ({"cnf": {"jkt": "thumbprint"}}, 401),  # Bearer로 낮춰 보낸 소유 증명 토큰
        ({"cnf": None}, 401),
        ({"status": 500}, 503),
        ({"status": 302}, 503),
        ({"payload": b"{not json"}, 503),
        ({"payload": b'{"active": true, "active": true}'}, 503),
        ({"delay": 0.8}, 503),
        ({"sub": OTHER_SUB, "client_id": OTHER_SUB}, 403),
        ({"nhi_kind": "m2m_client"}, 403),  # 권한 표의 종류와 다르다
        ({"nhi_kind": ...}, 403),
        ({"act": {"sub": OTHER_SUB, "kind": "ai_agent", "realm": "x2-lab"}}, 403),
        ({"imp_ro": True}, 403),
        ({"scope": "list_tasks"}, 403),
        ({"scope": "kg:knowledge:read"}, 403),
        ({"scope": f"{SCOPE} {SCOPE}"}, 403),
        ({"scope": f"{SCOPE} kg:knowledge:read"}, 403),
        ({"scope": f"{SCOPE} kg:tasks:create"}, 403),
        ({"scope": f"{SCOPE} kg:tasks:lease"}, 403),
        ({"scope": f"{SCOPE} kg:tasks:complete"}, 403),
        ({"scope": f"{SCOPE} kg:knowledge:write"}, 403),
        ({"scope": f"{SCOPE} list_tasks"}, 403),
    ],
)
def test_every_rpc_fails_closed_without_fallback(rustsso: FakeRustsso, case: dict[str, Any], status: int) -> None:  # noqa: F811
    static = json.dumps({TOKEN: {"user_id": "owner_demo", "roles": ["sec_admin"], "tenant_id": TENANT}})
    client, hub, _ = lab(
        rustsso, knowgate_auth_mode="token", knowgate_api_tokens=static, agent_nhi_introspect_timeout_seconds=0.3
    )
    rustsso.answers(**{"scope": SCOPE, **case})

    for payload in READS if "delay" not in case else READS[-1:]:
        rustsso.seen.clear()
        assert_refused(post(client, payload), hub, status)
        assert len(rustsso.seen) == 1
    # 같은 토큰이 기존 /mcp에서는 정적 토큰으로 통한다: 새 경로가 그쪽으로 넘어가지 않았다는 뜻이다.
    assert client.post("/mcp", headers=bearer(), json=rpc("tools/list")).status_code == 200


def test_revocation_stops_the_next_request(rustsso: FakeRustsso) -> None:  # noqa: F811
    client, hub, _ = lab(rustsso)
    assert post(client, READS[2]).status_code == 200
    hub.calls.clear()
    rustsso.answers({"active": False})
    for payload in READS:
        assert_refused(post(client, payload), hub, 401)
    assert len(rustsso.seen) == 5


def test_a_mapped_principal_without_a_local_grant_is_refused(rustsso: FakeRustsso) -> None:  # noqa: F811
    entries = subject_map(rustsso.issuer, {}, {"client_id": OTHER_SUB, "sub": OTHER_SUB, "principal_id": "nhi-agent-2"})
    client, hub, _ = lab(rustsso, agent_nhi_subject_map_json=entries)
    rustsso.answers(scope=SCOPE, sub=OTHER_SUB, client_id=OTHER_SUB)

    assert_refused(post(client, READS[1]), hub, 403)


def test_a_token_that_expires_before_dispatch_reads_nothing(rustsso: FakeRustsso) -> None:  # noqa: F811
    hub, _ = lab_hub()
    config, grants = mcp_settings(rustsso).agent_nhi_mcp_read_config()
    ticks = iter([1000.0, 1100.0])

    class Client:
        def introspect(self, token: object) -> dict[str, Any]:
            return rustsso.nhi(scope=SCOPE, iat=900, exp=1100)

    app = FastAPI()
    register_agent_mcp_read_route(app, client=Client(), config=config, grants=grants, task_hub=hub, clock=lambda: next(ticks))

    assert_refused(post(TestClient(app), READS[2]), hub, 401)


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("Authorization", f"Basic {TOKEN}")],
        [("Authorization", f"DPoP {TOKEN}")],
        [("Authorization", f"DPoP {TOKEN}"), ("DPoP", "proof")],
        [("Authorization", f"Bearer {TOKEN}"), ("DPoP", "proof")],
        [("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")],
        [("Authorization", f"Bearer {TOKEN}, Bearer {TOKEN}")],
        [("Cookie", f"__Host-knowgate-session={TOKEN}"), ("X-Api-Key", API_TOKEN)],
        [("X-Demo-User", "owner_demo"), ("X-Demo-Roles", "sec_admin"), ("X-Demo-Tenant", TENANT)],
        [("Authorization", f"Bearer {API_TOKEN}")],
    ],
)
def test_only_one_plain_bearer_header_is_accepted(rustsso: FakeRustsso, headers: list[tuple[str, str]]) -> None:  # noqa: F811
    static = json.dumps({API_TOKEN: {"user_id": "owner_demo", "roles": [], "tenant_id": TENANT}})
    client, hub, _ = lab(rustsso, knowgate_auth_mode="token", knowgate_api_tokens=static)
    is_static = headers == [("Authorization", f"Bearer {API_TOKEN}")]
    if is_static:
        rustsso.answers({"active": False})

    assert_refused(client.post(ROUTE, json=READS[2], headers=headers), hub, 401)
    assert len(rustsso.seen) == (1 if is_static else 0)  # 모양이 틀린 헤더는 묻지도 않는다


# 5. 도구와 범위


@pytest.mark.parametrize(
    "tool", sorted(MCP_WRITE_TOOLS | {"ask_knowgate", "list_knowgate_documents", "get_operating_rules", "get_knowgate_skills", "nope", ""})
)
def test_every_other_tool_is_403_and_changes_nothing(rustsso: FakeRustsso, tool: str) -> None:  # noqa: F811
    client, hub, tracker = lab(rustsso)
    before = {key: item.model_dump() for key, item in tracker.issues.items()}

    assert_refused(post(client, call(tool, {"task_key": "LAB-1", "title": "new", "query": "q"})), hub, 403)
    assert {key: item.model_dump() for key, item in tracker.issues.items()} == before


@pytest.mark.parametrize(
    "payload",
    [
        *(
            call(tool, {**base, key: value})
            for tool, base in (("list_tasks", {}), ("get_task_context", {"task_key": "LAB-1"}))
            for key, value in {
                "tenant_id": TENANT, "workspace_id": WORKSPACE, "project_key": "LAB", "roles": ["sec_admin"],
                "user_id": AGENT, "device": "m1", "agent": "x",
            }.items()
        ),
        call("list_tasks", {"workspace_id": "all"}),
        call("list_tasks", {}, tenant_id="other"),
        call("list_tasks", {}, _meta={"user_id": "owner_demo"}),
        rpc("tools/list", {"workspace_id": "main"}),
        rpc("initialize", {"roles": ["sec_admin"]}),
        rpc("tools/list", tenant_id="other"),
        call("get_task_context", {"task_key": "LAB-1", "include_knowledge": True}),
        call("get_task_context", {"task_key": "LAB-1", "include_knowledge": "true"}),
        call("get_task_context", {"task_key": "LAB-1", "include_knowledge": 0}),
        call("get_task_context", {"task_key": "LAB-1", "include_knowledge": None}),
        call("get_task_context", {"task_key": "OTHER-1"}),
        call("get_task_context", {"task_key": "LABX-1"}),
    ],
)
def test_scope_overrides_are_403(rustsso: FakeRustsso, payload: dict[str, Any]) -> None:  # noqa: F811
    client, hub, _ = lab(rustsso)
    assert_refused(post(client, payload), hub, 403)


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"headers": {"X-Tenant-Id": TENANT}}, 403),
        ({"headers": {"X-Demo-User": "owner_demo"}}, 403),
        ({"headers": {"X-Demo-Roles": "sec_admin"}}, 403),
        ({"params": {"workspace_id": "main"}}, 403),
        ({"params": {"access_token": TOKEN}}, 400),
        ({"headers": {"Origin": "https://evil.example.com"}}, 403),
        ({"headers": {"Origin": "null"}}, 403),
        ({"headers": {"MCP-Protocol-Version": "1999-01-01"}}, 400),
    ],
)
def test_headers_query_and_transport_checks(rustsso: FakeRustsso, kwargs: dict[str, Any], status: int) -> None:  # noqa: F811
    client, hub, _ = lab(rustsso)
    assert_refused(post(client, READS[2], **kwargs), hub, status)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{not json",
        b"\xff",
        b"null",
        json.dumps([READS[1]]).encode(),  # 배치
        json.dumps([READS[1], READS[2]]).encode(),
        b'{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask_knowgate","name":"list_tasks"}}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tasks","arguments":{"limit":1,"limit":2}}}',
        b'{"jsonrpc":"2.0","id":NaN,"method":"tools/list"}',
        b'{"jsonrpc":"2.0","id":"\\ud800","method":"tools/list"}',
        json.dumps(rpc("tools/list", pad="x" * 5000)).encode(),
        json.dumps(rpc("tools/list", jsonrpc="1.0")).encode(),
        json.dumps(rpc("tools/list", id=None)).encode(),
        json.dumps(rpc("tools/list", id=True)).encode(),
        json.dumps(rpc("tools/list", id=1.5)).encode(),
        json.dumps(rpc("tools/list", extra=1)).encode(),
        json.dumps(rpc("tools/list", [])).encode(),
        json.dumps(rpc("notifications/initialized")).encode(),
        json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "list_tasks"}}).encode(),  # id 없는 호출
        json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode(),
        json.dumps(call(["list_tasks"])).encode(),
        json.dumps(call("list_tasks", [])).encode(),
        json.dumps(call("list_tasks", {}, extra=1)).encode(),
        json.dumps(call("list_tasks", {"limit": "5"})).encode(),
        json.dumps(call("list_tasks", {"limit": True})).encode(),
        json.dumps(call("list_tasks", {"limit": 500})).encode(),
        json.dumps(call("list_tasks", {"area": "nowhere"})).encode(),
        json.dumps(call("list_tasks", {"status": "a\nb"})).encode(),
        json.dumps(call("list_tasks", {"unknown": 1})).encode(),
        json.dumps(call("get_task_context")).encode(),
        json.dumps(call("get_task_context", {"task_key": ["LAB-1"]})).encode(),
        json.dumps(call("get_task_context", {"task_key": "lab-1"})).encode(),
        json.dumps(call("get_task_context", {"task_key": "LAB-01"})).encode(),
        json.dumps(call("get_task_context", {"task_key": "LAB-1\n"})).encode(),
        json.dumps(call("get_task_context", {"task_key": "LAB-1/../OTHER-1"})).encode(),
        json.dumps(call("get_task_context", {"task_key": "LAB-1", "unknown": 1})).encode(),
    ],
)
def test_malformed_requests_are_400(rustsso: FakeRustsso, raw: bytes) -> None:  # noqa: F811
    client, hub, _ = lab(rustsso)

    assert_refused(client.post(ROUTE, headers=bearer(), content=raw), hub, 400)
    rustsso.answers({"active": False})  # 신원이 틀리면 본문 오류보다 401이 먼저다
    assert_refused(client.post(ROUTE, headers=bearer(), content=raw), hub, 401)


def test_a_returned_task_outside_the_project_is_withheld(rustsso: FakeRustsso) -> None:  # noqa: F811
    client, hub, tracker = lab(rustsso)
    tracker.issues["LAB-1"] = tracker.issues["LAB-1"].model_copy(update={"key": "OTHER-9", "summary": "moved away"})

    for payload in READS[2:]:
        response = post(client, payload)
        assert response.status_code == 403 and "moved" not in response.text and "OTHER" not in response.text
    assert [name for name, _, _ in hub.calls] == ["list_tasks", "get_task_context"]


def test_service_failures_show_fixed_text_only(rustsso: FakeRustsso, caplog: pytest.LogCaptureFixture) -> None:  # noqa: F811
    client, _, tracker = lab(rustsso)
    tracker.search_error = RuntimeError("upstream said private-detail")

    failed = post(client, READS[2]).json()["result"]
    missing = post(client, call("get_task_context", {"task_key": "LAB-99"})).json()["result"]

    assert failed == {"content": [{"type": "text", "text": "Error: Task Hub unavailable"}], "isError": True}
    assert missing == {"content": [{"type": "text", "text": "Error: Task not found"}], "isError": True}
    assert "private-detail" not in caplog.text and "task_hub_failed:RuntimeError" in caplog.text
    hub, _ = lab_hub(allowed_users=frozenset({"owner_demo"}))  # 서비스 자신의 사용자 검사도 그대로 적용된다
    denied = post(TestClient(create_app(mcp_settings(rustsso), task_hub=hub)), READS[2])
    assert denied.status_code == 403 and NHI_SUB not in denied.text
