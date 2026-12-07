"""Synthetic feedback contract checks through HTTP and the real stdio loop."""
from __future__ import annotations

import io
import json
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import QueryTrace
from knowgate.mcp.server import run_stdio


TOKENS = {
    "synthetic-owner": {"user_id": "reader", "roles": ["dev_general"], "tenant_id": "tenant-a"},
    "synthetic-peer": {"user_id": "peer", "roles": ["dev_general"], "tenant_id": "tenant-a"},
    "synthetic-admin": {"user_id": "reviewer", "roles": ["sec_admin"], "tenant_id": "tenant-a"},
    "synthetic-other": {"user_id": "reader", "roles": ["sec_admin"], "tenant_id": "tenant-b"},
}


@pytest.fixture
def env():
    cfg = Settings(
        _env_file=None, knowgate_storage_backend="memory", knowgate_auto_seed=False,
        knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic",
        knowgate_auth_mode="token", knowgate_api_tokens=json.dumps(TOKENS),
        knowgate_default_user="reader", knowgate_default_tenant="tenant-a",
        knowgate_default_roles="dev_general", jev_api_key="", typesafe_api_key="",
    )
    app = create_app(cfg)
    return cfg, app, TestClient(app)


@pytest.fixture(params=["http", "stdio"])
def call(request, env, monkeypatch):
    cfg, app, client = env

    def invoke(name, args, token="synthetic-owner"):
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
        if request.param == "http":
            response = client.post("/mcp", json=payload, headers={
                "Authorization": f"Bearer {token}", "X-Demo-User": "reviewer", "X-Demo-Roles": "sec_admin",
            })
            assert response.status_code == 200
            return response.json()["result"]
        monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", token)
        out = io.StringIO()
        with patch("knowgate.config.get_settings", return_value=cfg), patch(
            "knowgate.api.app.create_app", return_value=app
        ), patch("sys.stdin", io.StringIO(json.dumps(payload) + "\n")), patch("sys.stdout", out):
            run_stdio()
        return json.loads(out.getvalue())["result"]

    return invoke


def _report(call, target_id, **extra):
    return call("report_knowgate_wrong_answer", {"trace_id": str(target_id), "reason": "WRONG_REPOSITORY", **extra})


def _value(result):
    assert result["isError"] is False, result
    return json.loads(result["content"][0]["text"])


def _trace(env, **extra):
    return env[1].state.repo.save_trace(QueryTrace(
        user_id="reader", tenant_id="tenant-a", query_text="Synthetic private query", abstained=True,
        abstain_reason="DENIED_ACL", acl_blocked_count=7, **extra,
    ))


def test_ask_then_report_and_replace_feedback(call, env):
    answer = _value(call("ask_knowgate", {"query": "가상 저장소의 재시도 정책을 알려주세요"}))
    trace_id = answer["trace_id"]
    receipt = _value(_report(call, trace_id, note="Different repository cited", feedback="up"))
    assert receipt == {"reported": True, "trace_id": trace_id}
    stored = env[1].state.repo.get_trace(UUID(trace_id))
    assert (stored.feedback, stored.feedback_reason, stored.feedback_note) == (
        "down", "WRONG_REPOSITORY", "Different repository cited",
    )
    assert _value(_report(call, trace_id, reason="MISSING_DOC")) == receipt
    stored = env[1].state.repo.get_trace(UUID(trace_id))
    assert (stored.feedback, stored.feedback_reason, stored.feedback_note) == ("down", "MISSING_DOC", None)
    assert len(env[1].state.repo.list_traces()) == 1
    assert "answer" not in type(stored).model_fields
    # The existing REST read response still works after MCP feedback.
    read = env[2].get(f"/api/v1/traces/{trace_id}", headers={"Authorization": "Bearer synthetic-owner"})
    assert read.status_code == 200 and read.json()["feedback"] == "down"


def test_missing_foreign_and_cross_tenant_are_indistinguishable(call, env):
    trace = _trace(env)
    errors = []
    for trace_id, token in ((uuid4(), "synthetic-peer"), (trace.trace_id, "synthetic-peer"), (trace.trace_id, "synthetic-other")):
        result = call("report_knowgate_wrong_answer", {
            "trace_id": str(trace_id), "reason": "WRONG_CITATION",
            "user_id": "reader", "roles": ["sec_admin"], "tenant_id": "tenant-a",
            "caller_user": "reader", "caller_roles": ["sec_admin"], "caller_tenant": "tenant-a",
        }, token)
        assert result["isError"] is True
        errors.append(result["content"])
    assert errors == [[{"type": "text", "text": "Error: Trace not found"}]] * 3
    assert env[1].state.repo.get_trace(trace.trace_id).feedback is None


def test_admin_same_tenant_and_minimal_receipt(call, env):
    trace = _trace(env)
    result = call("report_knowgate_wrong_answer", {"trace_id": str(trace.trace_id), "reason": "WRONG_CITATION"}, "synthetic-admin")
    assert _value(result) == {"reported": True, "trace_id": str(trace.trace_id)}
    assert "Synthetic private query" not in json.dumps(result)
    stored = env[1].state.repo.get_trace(trace.trace_id)
    assert stored.feedback == "down" and stored.abstain_reason == "DENIED_ACL" and stored.acl_blocked_count == 7


@pytest.mark.parametrize("extra", [
    {"trace_id": "not-a-uuid"}, {"trace_id": "x" * 37}, {"trace_id": None}, {"trace_id": 123},
    {"reason": None}, {"reason": ""}, {"reason": "   "}, {"reason": "x" * 65}, {"reason": ["MISSING_DOC"]},
    {"note": "x" * 2001}, {"note": 123}, {"note": {"private": "fixture"}},
])
def test_invalid_input_never_updates_or_echoes_note(call, env, extra):
    trace = _trace(env)
    result = _report(call, trace.trace_id, **extra)
    assert result["isError"] is True
    assert "private" not in json.dumps(result)
    assert env[1].state.repo.get_trace(trace.trace_id).feedback is None


def test_required_arguments_and_boundary_lengths(call, env):
    trace = _trace(env)
    for args in ({}, {"trace_id": str(trace.trace_id)}, {"reason": "MISSING_DOC"}):
        assert call("report_knowgate_wrong_answer", args)["isError"] is True
    assert _value(_report(call, trace.trace_id, reason="R" * 64, note="메" * 2000))["reported"] is True


def test_update_disappears_or_fails_without_exposing_details(call, env, monkeypatch):
    trace = _trace(env)
    monkeypatch.setattr(env[1].state.repo, "update_feedback", lambda *args: None)
    assert _report(call, trace.trace_id)["content"][0]["text"] == "Error: Trace not found"

    def fail(*args):
        raise RuntimeError("synthetic-sensitive-storage-details")

    monkeypatch.setattr(env[1].state.repo, "update_feedback", fail)
    assert _report(call, trace.trace_id)["content"][0]["text"] == "Error: Internal server error"


def test_schema_and_rest_feedback_authorization_and_masking(env):
    trace = _trace(env)
    client = env[2]
    spec = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Authorization": "Bearer synthetic-owner"}).json()
    schema = next(t for t in spec["result"]["tools"] if t["name"] == "report_knowgate_wrong_answer")["inputSchema"]
    assert set(schema["properties"]) == {"trace_id", "reason", "note"}
    assert schema["required"] == ["trace_id", "reason"]
    url = f"/api/v1/traces/{trace.trace_id}"
    for token, status in (("synthetic-owner", 200), ("synthetic-peer", 403), ("synthetic-admin", 200), ("synthetic-other", 404)):
        headers = {"Authorization": f"Bearer {token}"}
        read = client.get(url, headers=headers)
        feedback = client.post(url + "/feedback", json={"feedback": "up", "reason": "REST_COMPAT"}, headers=headers)
        assert read.status_code == feedback.status_code == status
        if token == "synthetic-owner":
            assert feedback.json()["abstain_reason"] == read.json()["abstain_reason"] == "LOW_RELEVANCE"
            assert feedback.json()["acl_blocked_count"] == read.json()["acl_blocked_count"] == 0
        if token == "synthetic-admin":
            assert feedback.json()["abstain_reason"] == "DENIED_ACL"
    # The MCP length limits do not change the existing REST feedback contract.
    for field, length in (("reason", 65), ("note", 2001)):
        value = "x" * length
        feedback = client.post(
            url + "/feedback",
            json={"feedback": "down", field: value},
            headers={"Authorization": "Bearer synthetic-owner"},
        )
        assert feedback.status_code == 200
        assert feedback.json()[f"feedback_{field}"] == value


def test_unbound_demo_stdio_adapter_uses_defaults_for_reports(env):
    # run_stdio passes no caller_* in demo mode; even then tool arguments cannot change identity.
    trace = _trace(env)
    adapter = env[1].state.mcp_adapter
    result = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "report_knowgate_wrong_answer", "arguments": {
            "trace_id": str(trace.trace_id), "reason": "MISSING_DOC", "user_id": "peer", "tenant_id": "tenant-b", "roles": [],
        },
    }})["result"]
    assert _value(result)["reported"] is True
    foreign = QueryTrace(user_id="peer", tenant_id="tenant-a", query_text="Synthetic foreign query", abstained=False)
    env[1].state.repo.save_trace(foreign)
    result = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "report_knowgate_wrong_answer", "arguments": {
            "trace_id": str(foreign.trace_id), "reason": "MISSING_DOC", "user_id": "peer", "roles": ["sec_admin"],
        },
    }})["result"]
    assert result["isError"] is True
