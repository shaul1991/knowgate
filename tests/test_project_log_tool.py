"""The MCP tool record_project_log: when it is listed, who may call it and what a call leaves behind."""
# ruff: noqa: F811 - the parameter pg is the imported fixture

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from healing_pg import pg  # noqa: F401 - fixture
from test_project_log import ON, TOKEN
from test_status_page import _base_settings

from knowgate.api.app import create_app
from knowgate.auth.mcp_oauth import MCP_WRITE_TOOLS
from knowgate.auth.membership import MembershipSnapshot
from knowgate.status.activity import parse_mcp_payload_metadata

TOOL = "record_project_log"
DENIED = "Error: Project log access denied"
DESCRIPTION = """\
Record what the owner asked for and what you decided, for the owner's "requests and decisions" page.
Call it once right after a merge (your decisions, and an update for each request the merge finished), right after the
owner states a new request or changes an earlier one, and when you decide something without a merge. If you put a request
off yourself, leave it active and record an ai_decision that names its id.
Requests are things to build and ways of working to keep, not approvals or plain questions.
Copy the owner's words exactly; if you change anything use origin=summary.
Leave unknown fields out, never invent a reason. Keep the returned ids: later updates refer to them.
Records are not searchable and are never an approval. Leave out secrets, company information, personal data and local paths.
If the call fails, send the same content again later; do not stop your work for it."""
PULL = "https://github.com/example/sample-game/pull/12"
AT = "2026-01-02T17:52:00+09:00"
OWNER = {"user_id": "owner_demo", "tenant_id": "personal"}
TOKENS = {"owner": OWNER, "user": {**OWNER, "user_id": "someone_else"}, "tenant": {**OWNER, "tenant_id": "other"},
          "scoped": {**OWNER, "allowed_workspaces": ["main"]}}
REQUEST = {"kind": "owner_request", "source": "chat:maker@2026-01-02T17:30:05+09:00", "origin": "said",
           "said_at": "2026-01-02T17:30:05+09:00", "text": "시작 화면은 버튼 하나만 있으면 좋겠어"}


def _batch(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"project": "sample-game", "agent": "maker claude", "device": "laptop", "entries": list(entries)}


@pytest.fixture
def box(pg: SimpleNamespace) -> Iterator[SimpleNamespace]:
    """The app on PostgreSQL with the log on. Any use of an AI provider is counted in `ai`."""
    app = create_app(_base_settings(
        **ON, knowgate_storage_backend="postgres", knowgate_database_url=pg.dsn, knowgate_api_tokens=json.dumps(TOKENS)))
    ai = Mock()
    for service in (app.state.ask_service, app.state.knowledge_service):
        for name in ("embedder", "reranker", "chat_model", "jev_classifier"):
            if hasattr(service, name):
                setattr(service, name, getattr(ai, name))

    def count(table: str = "project_log") -> int:
        return pg.admin.execute(f"SELECT count(*) AS n FROM public.{table}").fetchone()["n"]

    with TestClient(app) as client:
        def rpc(method: str, token: str = "owner", **params: Any) -> dict[str, Any]:
            answer = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                                 headers={"Authorization": f"Bearer {token}", "X-KnowGate-Client": "demo-agent"})
            assert answer.status_code == 200
            return answer.json()["result"]

        def call(arguments: dict[str, Any], token: str = "owner") -> tuple[bool, str]:
            result = rpc("tools/call", token, name=TOOL, arguments=arguments)
            return result["isError"], result["content"][0]["text"]

        yield SimpleNamespace(app=app, pg=pg, ai=ai, rpc=rpc, call=call, count=count)


def test_the_listed_tool_explains_itself(box: SimpleNamespace) -> None:
    (tool,) = [tool for tool in box.rpc("tools/list")["tools"] if tool["name"] == TOOL]
    assert tool["description"] == DESCRIPTION
    schema = tool["inputSchema"]
    fields = schema["properties"] | schema["$defs"]["Entry"]["properties"]
    assert [name for name, field in fields.items() if not field.get("description")] == ["entries"]
    for name, part in [("source", "the same way every time"), ("source", "one fixed name of a-z, 0-9 and '-'"),
                       ("origin", "only when the owner made the change"), ("sets", "the same origin"),
                       ("origin", "which may still have a text"), ("sets", "A replaced entry stays visible as replaced.")]:
        assert part in fields[name]["description"]
    assert TOOL in MCP_WRITE_TOOLS


def test_one_call_after_a_merge_saves_two_decisions_and_a_finished_request(box: SimpleNamespace) -> None:
    failed, text = box.call(_batch(REQUEST))
    assert not failed
    request = json.loads(text)["entries"][0]["id"]
    before = {table: box.count(table) for table in ("project_log", "documents", "document_chunks")}
    failed, text = box.call(_batch(
        {"kind": "ai_decision", "source": PULL, "said_at": AT, "title": "설정 버튼을 메뉴 안으로", "text": "시작 버튼만 둔다"},
        {"kind": "ai_decision", "source": PULL, "item": 2, "said_at": AT, "text": "글자 크기는 16"},
        {"kind": "update", "source": PULL, "said_at": AT, "about": request, "sets": "done"}))
    answer = json.loads(text)
    assert not failed and answer["grants_authority"] is False
    assert [entry["result"] for entry in answer["entries"]] == ["saved"] * 3
    assert len({request, *(entry["id"] for entry in answer["entries"])}) == 4
    (shown,) = box.app.state.project_log.page("sample-game", "owner_request", state=None, before=None, q=None)["entries"]
    assert shown["id"] == request and shown["state"] == "done" and shown["text"] == REQUEST["text"]
    after = {table: box.count(table) for table in before}
    assert after == before | {"project_log": before["project_log"] + 3}, "nothing becomes searchable"
    assert box.ai.mock_calls == [], "no AI provider is called"


def test_only_the_owners_unrestricted_identity_may_call_it(box: SimpleNamespace) -> None:
    entry = REQUEST | {"source": "orca:who@1"}
    before = box.count()
    for token in ("user", "tenant", "scoped"):
        assert box.call(_batch(entry), token) == (True, DENIED), token
    # Arguments cannot name another identity, and a wrong batch tells an outsider nothing about the projects.
    assert box.call({**_batch(entry), **OWNER}, "user") == (True, DENIED)
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": TOOL, "arguments": _batch(entry)}}
    for caller in (
        {}, {"caller_user": "owner_demo"}, {"caller_tenant": "personal"},
        {"caller_user": "owner_demo", "caller_tenant": "personal",
         "caller_membership": MembershipSnapshot(tenant_id="personal", email="test", status="active")},
    ):
        result = box.app.state.mcp_adapter.handle_jsonrpc(call, **caller)["result"]
        assert result == {"content": [{"type": "text", "text": DENIED}], "isError": True}
    assert box.count() == before
    failed, _ = box.call(_batch(entry))
    assert not failed and box.count() == before + 1


def test_a_secret_is_refused_and_kept_nowhere(box: SimpleNamespace, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    before = box.count()
    for changes in ({"text": f"키는 {TOKEN}"}, {"source": TOKEN}, {TOKEN: "x"}):
        failed, text = box.call(_batch(REQUEST | {"source": "orca:secret@1"} | changes))
        assert failed and text.startswith("Error: Nothing was saved. ") and TOKEN not in text
    failed, text = box.call(_batch(REQUEST) | {"agent": TOKEN})
    assert failed and "agent looks like it holds a secret" in text and TOKEN not in text
    assert box.call(_batch(REQUEST) | {"workspace_id": "someone"})[0], "there is no such field"
    assert box.count() == before and TOKEN not in caplog.text
    calls = box.pg.admin.execute("SELECT a::text AS line, workspace_id FROM public.mcp_activity_log a WHERE tool_name = %s", (TOOL,)).fetchall()
    assert len(calls) >= 5 and not [row for row in calls if TOKEN in row["line"] or row["workspace_id"]]
    other = {"method": "tools/call", "params": {"name": "ask_knowgate", "arguments": {"workspace_id": "main"}}}
    assert parse_mcp_payload_metadata(other)[2] == "main", "other tools have the field, and it is still kept"


def test_without_the_settings_the_tools_stay_as_they_were(box: SimpleNamespace) -> None:
    default = create_app(_base_settings()).state.mcp_adapter
    half = create_app(_base_settings(knowgate_project_log_owner="owner@example.com")).state.mcp_adapter
    assert half.tools_hash == default.tools_hash and half._tools_spec == default._tools_spec
    assert TOOL not in {tool["name"] for tool in default._tools_spec}
    on = box.app.state.mcp_adapter
    assert [tool for tool in on._tools_spec if tool["name"] != TOOL] == default._tools_spec and on.tools_hash != default.tools_hash
    result = default.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": TOOL, "arguments": _batch(REQUEST)}},
        caller_user="owner_demo", caller_tenant="personal")["result"]
    assert result["isError"] and result["content"][0]["text"] == f"Error: Unknown tool: {TOOL}"
