"""AI 호출 실패가 '자료 없음'이나 원인 모를 오류로 보이지 않는지, 원문이 새지 않는지 확인한다."""
from __future__ import annotations

import json
import logging
import math
import re
import subprocess
from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from test_task_hub import FakeJiraTracker

from knowgate.adapters.ai.failure import classify
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.mcp.server import KnowGateMCPAdapter
from knowgate.services.memory_writer import PersonalMemoryWriter
from knowgate.tasks import InMemoryTaskStateStore, TaskHubService
from knowgate.tasks.models import TaskItem

SECRET = "private-provider-detail"
ASK = {"query": "쿠폰 환불 정책 알려줘", "workspace_id": "main"}
CONTEXT = {"task_key": "HUB-1", "workspace_id": "main"}


def _response(status: int, data: dict[str, Any]) -> httpx.Response:
    return httpx.Response(status, json=data, request=httpx.Request("POST", f"https://example.org/{SECRET}"))


def _provider(
    failing: str = "", status: int = 429, message: str = "monthly spending cap", *, answer: str = "INSUFFICIENT_EVIDENCE",
) -> Callable[..., httpx.Response]:
    def post(url: str, **kwargs: Any) -> httpx.Response:
        operation = "embed" if url.endswith("embedContent") else (
            "rerank" if "responseMimeType" in kwargs["json"]["generationConfig"] else "chat"
        )
        if operation == failing:
            return _response(status, {"error": {"message": f"{message} {SECRET}"}})
        if operation == "embed":
            return _response(200, {"embedding": {"values": [1.0] + [0.0] * 767}})
        text = '{"scores":[{"index":0,"score":0.9},{"index":1,"score":0.8}]}' if operation == "rerank" else answer
        if answer == "cite" and operation == "chat":
            prompt = kwargs["json"]["contents"][0]["parts"][0]["text"]
            match = re.search(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", prompt)
            assert match
            text = f"환불은 7일 이내다 [{match[0]}]"
        return _response(200, {"candidates": [{"content": {"parts": [{"text": text}]}}]})

    return post


def _call(adapter: KnowGateMCPAdapter, name: str, args: dict[str, Any], provider: Callable[..., httpx.Response]) -> tuple[bool, Any]:
    with patch.object(httpx.Client, "post", side_effect=provider):
        result = adapter.handle_jsonrpc({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args},
        })["result"]
    text = result["content"][0]["text"]
    assert SECRET not in text
    return result["isError"], text if result["isError"] else json.loads(text)


@pytest.fixture
def adapter(request: pytest.FixtureRequest) -> KnowGateMCPAdapter:
    cfg = Settings(
        _env_file=None, gemini_api_key=SECRET, knowgate_embed_provider="gemini", claude_cli_bin=f"/{SECRET}/claude",
        knowgate_chat_provider=getattr(request, "param", "gemini"),
        knowgate_rerank_provider="gemini", knowgate_storage_backend="memory", knowgate_auth_mode="demo",
        knowgate_auto_seed=False, knowgate_default_tenant="personal", knowgate_default_workspace="main",
        knowgate_default_user="owner_demo", knowgate_default_roles="owner",
    )
    tracker = FakeJiraTracker()
    tracker.issues["HUB-1"] = TaskItem(key="HUB-1", summary="쿠폰 환불 정책 확인", labels=["area:oss"])
    app = create_app(cfg, task_hub=TaskHubService(tracker=tracker, state_store=InMemoryTaskStateStore()), serve_http=False)
    mcp = app.state.mcp_adapter
    mcp.task_hub.ask_service = app.state.ask_service
    mcp.task_hub.knowledge_service = mcp.knowledge_service
    mcp.task_hub.record_to_knowledge = True
    mcp.memory_writer = PersonalMemoryWriter(
        knowledge_service=mcp.knowledge_service, allowed_tenant="personal", allowed_workspaces=["main"], default_workspace="main",
    )
    for title in ("쿠폰 환불 정책", "쿠폰 환불 정책 절차"):
        err, _ = _call(mcp, "save_memory", {"title": title, "content": f"{title}은 7일 이내 전액 환불이다.", "workspace_id": "main"}, _provider())
        assert not err
    return mcp


@pytest.mark.parametrize(
    ("failing", "status", "message", "expected"),
    [
        ("embed", 429, "monthly spending cap", "(embed, monthly_cap, HTTP 429)"),
        ("embed", 429, "try later", "(embed, rate_limit, HTTP 429)"),
        ("chat", 403, "denied", "(chat, auth, HTTP 403)"),
    ],
)
def test_ask_reports_classified_reason(adapter: KnowGateMCPAdapter, failing: str, status: int, message: str, expected: str) -> None:
    err, text = _call(adapter, "ask_knowgate", ASK, _provider(failing, status, message))
    assert err and text.startswith(f"Error: AI call failed {expected}")
    assert "자료가 없다는 뜻이 아닙니다" in text


def test_timeout_has_no_http_status(adapter: KnowGateMCPAdapter) -> None:
    def timeout(url: str, **kwargs: Any) -> httpx.Response:
        raise httpx.ReadTimeout(SECRET)

    err, text = _call(adapter, "ask_knowgate", ASK, timeout)
    assert err and text.startswith("Error: AI call failed (embed, timeout): ")


@pytest.mark.parametrize(
    "values",
    [None, [], SECRET, [SECRET], {"error": SECRET}, [1.0], [1.0] * 769, [0.0] * 768, [True] * 768,
     [1.0] * 767 + [math.nan], [1.0] * 767 + [math.inf], [1.0] * 767 + [10**400], [1e200] * 768, [1e-7] * 768],
    ids=["null", "empty", "string", "strings", "object", "short", "long", "zero", "bool", "nan", "inf", "overflow", "huge", "tiny"],
)
def test_unusable_embedding_is_a_failure_not_missing_data(adapter: KnowGateMCPAdapter, values: Any) -> None:
    def broken(url: str, **kwargs: Any) -> httpx.Response:
        if not url.endswith("embedContent"):
            return _provider()(url, **kwargs)
        # httpx의 json=은 NaN을 거부하지만 파이썬 JSON 해석기는 받아들이므로 본문을 직접 만든다.
        body = json.dumps({"embedding": {"values": values}})
        return httpx.Response(200, text=body, request=httpx.Request("POST", "https://example.org"))

    before = len(adapter.knowledge_service.list_documents(tenant_id="personal", workspace_id="main"))
    for tool, args in (("ask_knowgate", ASK), ("save_memory", {"title": "새 메모", "content": "본문", "workspace_id": "main"})):
        err, text = _call(adapter, tool, args, broken)
        assert err and text.startswith("Error: AI call failed (embed, unknown): ")
    assert len(adapter.knowledge_service.list_documents(tenant_id="personal", workspace_id="main")) == before


def test_malformed_body_is_classified_and_logged_without_details(adapter: KnowGateMCPAdapter, caplog: pytest.LogCaptureFixture) -> None:
    def broken(url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(200, text=f"<html>{SECRET}", request=httpx.Request("POST", "https://example.org"))

    with caplog.at_level(logging.WARNING, logger="knowgate"):
        err, text = _call(adapter, "ask_knowgate", ASK, broken)
    assert err and text.startswith("Error: AI call failed (embed, unknown): ")
    assert "MCP tool ask_knowgate failed: JSONDecodeError" in caplog.text and SECRET not in caplog.text


def test_empty_answer_is_a_failure_not_missing_data(adapter: KnowGateMCPAdapter) -> None:
    err, text = _call(adapter, "ask_knowgate", ASK, _provider(answer=" "))
    assert err and text.startswith("Error: AI call failed (chat, unknown): ")
    _, context = _call(adapter, "get_task_context", CONTEXT, _provider(answer=" "))
    assert context["related_knowledge"]["error"]["operation"] == "chat"


@pytest.mark.parametrize("adapter", ["claude_cli", "openai_compat"], indirect=True)
def test_other_chat_providers_are_classified(adapter: KnowGateMCPAdapter) -> None:
    def post(url: str, **kwargs: Any) -> httpx.Response:
        if url.endswith("/chat/completions"):
            return _response(200, {"choices": [{"finish_reason": "length", "message": {"content": ""}}]})
        return _provider()(url, **kwargs)

    err, text = _call(adapter, "ask_knowgate", ASK, post)
    assert err and text.startswith("Error: AI call failed (chat, unknown): ")


def test_classification_of_balance_and_timeouts() -> None:
    def status_error(code: int) -> httpx.HTTPStatusError:
        response = _response(code, {})
        return httpx.HTTPStatusError(SECRET, request=response.request, response=response)

    assert classify(status_error(402)) == ("rate_limit", 402)
    assert classify(status_error(408)) == ("timeout", 408)
    assert classify(subprocess.TimeoutExpired("claude", 90)) == ("timeout", None)


def test_save_memory_failure_is_explained_and_saves_nothing(adapter: KnowGateMCPAdapter) -> None:
    before = len(adapter.knowledge_service.list_documents(tenant_id="personal", workspace_id="main"))
    err, text = _call(adapter, "save_memory", {"title": "새 메모", "content": "본문", "workspace_id": "main"}, _provider("embed"))
    assert err and "monthly_cap" in text and "저장을 하지 못했습니다" in text
    assert len(adapter.knowledge_service.list_documents(tenant_id="personal", workspace_id="main")) == before


def test_rerank_fallback_is_visible_only_on_the_affected_answer(adapter: KnowGateMCPAdapter) -> None:
    err, degraded = _call(adapter, "ask_knowgate", ASK, _provider("rerank", 503))
    assert not err and degraded["abstained"] is True
    assert [(f["operation"], f["reason"], f["http_status"]) for f in degraded["ai_failures"]] == [("rerank", "upstream", 503)]
    _, context = _call(adapter, "get_task_context", CONTEXT, _provider("rerank", 503))
    assert context["related_knowledge"]["ai_failures"] == degraded["ai_failures"]
    _, answered = _call(adapter, "ask_knowgate", ASK, _provider("rerank", 503, answer="cite"))
    assert answered["abstained"] is False and answered["ai_failures"] == degraded["ai_failures"]
    err, normal = _call(adapter, "ask_knowgate", ASK, _provider())
    assert not err and normal["abstained"] is True and normal["ai_failures"] == []


def test_unrelated_error_is_not_blamed_on_an_earlier_ai_failure(adapter: KnowGateMCPAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: Any) -> None:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(adapter.ask_service.repo, "save_trace", broken)
    assert _call(adapter, "ask_knowgate", ASK, _provider("rerank", 503)) == (True, "Error: Internal server error")
    _, context = _call(adapter, "get_task_context", CONTEXT, _provider("rerank", 503))
    assert context["related_knowledge"]["error"]["reason"] == "internal"


def test_task_context_separates_failure_from_no_evidence(adapter: KnowGateMCPAdapter) -> None:
    err, failed = _call(adapter, "get_task_context", CONTEXT, _provider("embed"))
    assert not err and failed["task"]["key"] == "HUB-1"
    assert failed["related_knowledge"]["abstained"] is False and failed["related_knowledge"]["answer"] is None
    assert failed["related_knowledge"]["error"]["reason"] == "monthly_cap"
    _, abstained = _call(adapter, "get_task_context", CONTEXT, _provider())
    assert abstained["related_knowledge"] == {"abstained": True, "answer": None, "citations": [], "ai_failures": [], "error": None}


def test_complete_task_reports_why_worklog_was_not_indexed(adapter: KnowGateMCPAdapter) -> None:
    err, done = _call(adapter, "complete_task", {"task_key": "HUB-1", "summary": "끝"}, _provider("embed"))
    assert not err and done["completed"] is True and done["knowledge_indexed"] is False
    assert done["knowledge_error"]["reason"] == "monthly_cap"
    _, done = _call(adapter, "complete_task", {"task_key": "HUB-1", "summary": "끝"}, _provider())
    assert done["knowledge_indexed"] is True and done["knowledge_error"] is None


def test_complete_task_reports_non_ai_indexing_error(adapter: KnowGateMCPAdapter, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: Any) -> None:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(adapter.knowledge_service.repo, "save_document", broken)
    err, done = _call(adapter, "complete_task", {"task_key": "HUB-1", "summary": "끝"}, _provider())
    assert not err and done["knowledge_indexed"] is False and done["knowledge_error"]["reason"] == "internal"
