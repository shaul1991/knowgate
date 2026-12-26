from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import httpx
import pytest

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks import InMemoryTaskStateStore, JiraClient, JiraClientError, PostgresTaskStateStore, TaskClaimConflict, TaskHubService
from knowgate.tasks.jira_client import JiraWriteRejected, adf_to_text, text_to_adf
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput, CreateTaskInput, GetTaskContextInput, HandoffTaskInput, TaskComment, TaskItem
from knowgate.tasks.service import TaskNotFinished
from knowgate.tasks.store import ReleaseGuard


class FakeJiraTracker:
    def __init__(self, base_url: str = "https://example.atlassian.net") -> None:
        self.base_url = base_url
        self._seq = 0
        self.issues: dict[str, TaskItem] = {}
        self.links: list[tuple[str, str, str]] = []
        self.link_error: Exception | None = None
        self.last_jql: str = ""
        self.no_transitions = False
        self.create_errors: dict[str, Exception] = {}
        self.comment_error: Exception | None = None
        self.search_error: Exception | None = None

    def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
        self.last_jql = jql
        if self.search_error is not None:
            raise self.search_error
        results = list(self.issues.values())
        if 'statusCategory != Done' in jql:
            results = [i for i in results if i.status not in ("Done", "완료")]
        if ' AND description ~ "' in jql:
            phrase = jql.split(' AND description ~ "\\"', 1)[1].split('\\""', 1)[0]
            results = [i for i in results if phrase in i.description]
        for token in (
            "area:startup", "area:oss", "area:research", "area:infra", "area:personal", "area:work-meta",
            "oversight:hitl", "oversight:hotl", "oversight:hootl",
        ):
            if f'labels = "{token}"' in jql:
                results = [i for i in results if token in i.labels]
        if 'labels = "kg-request-' in jql:
            marker = jql.split('labels = "', 1)[1].split('"', 1)[0]
            results = [i for i in results if marker in i.labels]
        return results[:max_results]

    def get_issue(self, issue_key: str) -> TaskItem:
        if issue_key not in self.issues:
            raise LookupError(f"Jira resource not found ({issue_key})")
        return self.issues[issue_key]

    def create_issue(
        self,
        *,
        project_key: str,
        summary: str,
        description: str = "",
        issue_type: str = "Task",
        labels: list[str] | None = None,
        priority: str | None = None,
        parent_key: str | None = None,
    ) -> TaskItem:
        if summary in self.create_errors:
            raise self.create_errors[summary]
        self._seq += 1
        key = f"{project_key}-{self._seq}"
        item = TaskItem(
            key=key,
            url=f"{self.base_url}/browse/{key}",
            summary=summary,
            description=description,
            status="할 일",
            priority=priority,
            issue_type=issue_type,
            labels=list(labels or []),
            parent_key=parent_key,
            created="2026-12-15T01:00:00Z",
            updated="2026-12-15T01:00:00Z",
            comments=[],
        )
        self.issues[key] = item
        return item

    def add_comment(self, issue_key: str, body_text: str) -> None:
        if self.comment_error is not None:
            raise self.comment_error
        item = self.get_issue(issue_key)
        item.comments.append(TaskComment(author="owner_demo", body=body_text, created="2026-12-15T01:05:00Z"))

    def transition_issue(self, issue_key: str, target_names: tuple[str, ...]) -> str | None:
        item = self.get_issue(issue_key)
        if self.no_transitions:
            return None
        mapping = {
            "in progress": "진행 중",
            "진행 중": "진행 중",
            "done": "완료",
            "완료": "완료",
            "to do": "할 일",
            "할 일": "할 일",
        }
        for name in target_names:
            mapped = mapping.get(name.strip().lower())
            if mapped:
                item.status = mapped
                return mapped
        return None

    def available_statuses(self, issue_key: str) -> list[str]:
        return [] if self.no_transitions else ["할 일", "진행 중", "완료"]

    def link_issues(self, source_key: str, target_key: str, link_type: str) -> None:
        if self.link_error is not None:
            raise self.link_error
        self.links.append((source_key, target_key, link_type))


def _mcp_call(adapter: Any, tool_name: str, arguments: dict[str, Any], req_id: int = 1) -> tuple[bool, Any]:
    resp = adapter.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool_name, "arguments": arguments}},
        caller_user="owner_demo",
        caller_roles=[],
        caller_tenant="personal",
    )
    assert resp is not None
    content_text = resp["result"]["content"][0]["text"]
    is_error = resp["result"]["isError"]
    if is_error:
        return True, content_text
    return False, json.loads(content_text)


def test_task_hub_disabled_by_default_in_mcp_tools() -> None:
    cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False)
    app = create_app(cfg, serve_http=False)
    resp = app.state.mcp_adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {t["name"] for t in resp["result"]["tools"]}
    assert "ask_knowgate" in tool_names
    assert "list_tasks" not in tool_names
    assert "create_task" not in tool_names


def test_task_hub_enabled_without_credentials_fails_closed() -> None:
    cfg = Settings(
        knowgate_storage_backend="memory",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=False,
        knowgate_task_hub_enabled=True,
    )
    with pytest.raises(RuntimeError, match="KNOWGATE_JIRA_BASE_URL"):
        create_app(cfg, serve_http=False)


def test_mcp_task_hub_full_multidevice_lifecycle() -> None:
    cfg = Settings(
        knowgate_storage_backend="memory",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=False,
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="owner_demo",
        knowgate_default_roles="",
    )
    tracker = FakeJiraTracker()
    store = InMemoryTaskStateStore()
    app = create_app(
        cfg,
        task_hub=TaskHubService(tracker=tracker, state_store=store, default_project="HUB"),
        serve_http=False,
    )
    adapter = app.state.mcp_adapter
    # Wire AskService into task_hub to verify RAG integration in get_task_context
    adapter.task_hub.ask_service = app.state.ask_service

    tools_resp = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"list_tasks", "get_task_context", "create_task", "claim_task", "handoff_task", "complete_task"} <= tool_names

    # 1. Create tasks across areas and capabilities
    err, res1 = _mcp_call(adapter, "create_task", {
        "title": "Build landing page pricing section",
        "description": "Compare 3 tiers",
        "area": "startup",
        "requires": ["macos", "ego-browser"],
        "priority": "High",
    })
    assert not err
    assert res1["task"]["key"] == "HUB-1"
    assert "area:startup" in res1["task"]["labels"]
    assert "req:ego-browser" in res1["task"]["labels"]

    err, res2 = _mcp_call(adapter, "create_task", {
        "title": "Research OSS license compatibility",
        "area": "research",
        "requires": ["any"],
    })
    assert not err
    assert res2["task"]["key"] == "HUB-2"

    # 2. Capability filtering: headless device sees only HUB-2, macbook with ego-browser sees both
    err, list_oci = _mcp_call(adapter, "list_tasks", {"capabilities": ["any", "oci"]})
    assert not err
    assert [t["key"] for t in list_oci["tasks"]] == ["HUB-2"]

    err, list_mac = _mcp_call(adapter, "list_tasks", {"capabilities": ["any", "macos", "ego-browser"]})
    assert not err
    assert {t["key"] for t in list_mac["tasks"]} == {"HUB-1", "HUB-2"}

    # 3. Claim by m5/agy succeeds & transitions Jira status
    err, claimed = _mcp_call(adapter, "claim_task", {
        "task_key": "HUB-1",
        "device": "laptop-c",
        "agent": "agy",
        "lease_minutes": 30,
    })
    assert not err
    assert claimed["claimed"] is True
    assert claimed["transitioned_to"] == "진행 중"
    assert claimed["hub_state"]["active"] is True

    # 4. Concurrent claim by m1/claude is rejected
    err, conflict = _mcp_call(adapter, "claim_task", {
        "task_key": "HUB-1",
        "device": "m1",
        "agent": "claude",
    })
    assert err
    assert "already claimed" in conflict

    # 5. Handoff from m5/agy releases lease and records snapshot
    err, handed = _mcp_call(adapter, "handoff_task", {
        "task_key": "HUB-1",
        "device": "laptop-c",
        "agent": "agy",
        "summary": "Drafted pricing table",
        "next_step": "Verify mobile layout in ego-browser",
        "git_ref": "example-org/startup-web@feat/pricing#abc1234",
        "artifacts": ["https://github.com/example-org/startup-web/pull/1"],
    })
    assert not err
    assert handed["handed_off"] is True
    assert handed["hub_state"]["active"] is False
    assert handed["hub_state"]["next_step"] == "Verify mobile layout in ego-browser"

    # 6. m1/claude loads full context in one call
    err, ctx = _mcp_call(adapter, "get_task_context", {"task_key": "HUB-1"})
    assert not err
    assert ctx["task"]["key"] == "HUB-1"
    assert ctx["task"]["hub_state"]["git_ref"] == "example-org/startup-web@feat/pricing#abc1234"
    assert len(ctx["task"]["comments"]) == 2
    assert ctx["related_knowledge"] is not None
    assert ctx["related_knowledge_source"]["provenance"] == (
        "retrieved_reference" if ctx["related_knowledge"]["citations"] else "retrieval_outcome"
    )
    assert ctx["related_knowledge_source"]["grants_authority"] is False

    # 7. m1/claude claims and completes with follow-up task
    err, _ = _mcp_call(adapter, "claim_task", {"task_key": "HUB-1", "device": "m1", "agent": "claude"})
    assert not err

    err, done = _mcp_call(adapter, "complete_task", {
        "task_key": "HUB-1",
        "device": "m1",
        "agent": "claude",
        "summary": "Mobile layout verified and merged",
        "artifacts": ["https://github.com/example-org/startup-web/pull/1"],
        "followups": [{"title": "Add analytics event for pricing clicks", "requires": ["any"]}],
    })
    assert not err
    assert done["completed"] is True
    assert done["transitioned_to"] == "완료"
    assert len(done["followups_created"]) == 1
    fu_key = done["followups_created"][0]["key"]
    assert fu_key == "HUB-3"
    assert "Follow-up from HUB-1" in tracker.issues[fu_key].description
    assert done["followups_created"][0]["linked_to_source"] is True
    assert tracker.links == [("HUB-1", "HUB-3", "Relates")]


@pytest.mark.parametrize(
    ("link_type", "link_error", "expected_links"),
    [
        ("Follow-up", None, [("HUB-1", "HUB-2", "Follow-up"), ("HUB-1", "HUB-3", "Follow-up")]),
        ("  ", None, []),
        ("Missing", LookupError("Jira resource not found (/rest/api/3/issueLink)"), []),
        ("Relates", JiraClientError("Jira API 403 on POST /rest/api/3/issueLink"), []),
    ],
)
def test_complete_task_links_followups_without_blocking_completion(
    link_type: str, link_error: Exception | None, expected_links: list[tuple[str, str, str]]
) -> None:
    tracker = FakeJiraTracker()
    tracker.link_error = link_error
    hub = TaskHubService(tracker=tracker, state_store=InMemoryTaskStateStore(), followup_link_type=link_type)
    principal = Principal(user_id="owner_demo", roles=[], tenant_id="personal", workspace_id="main")
    tracker.create_issue(project_key="HUB", summary="Source", labels=["area:infra"])

    done = hub.complete_task(
        principal,
        CompleteTaskInput(task_key="HUB-1", summary="Done", followups=[{"title": "First"}, {"title": "Second"}]),
    )

    assert tracker.links == expected_links
    assert [f["key"] for f in done["followups_created"]] == ["HUB-2", "HUB-3"]
    assert {f["linked_to_source"] for f in done["followups_created"]} == {bool(expected_links)}
    assert done["transitioned_to"] == "완료"
    assert tracker.issues["HUB-1"].comments[-1].body.endswith("Follow-ups: HUB-2, HUB-3")


def test_jira_client_links_source_outward_to_followup() -> None:
    sent: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.url.path, json.loads(request.content)))
        return httpx.Response(201)

    jira = JiraClient(
        "https://example.atlassian.net", "owner@example.com", "synthetic-token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    jira.link_issues("HUB-1", "HUB-2", "Follow-up")

    assert sent == [(
        "POST",
        "/rest/api/3/issueLink",
        {"type": {"name": "Follow-up"}, "inwardIssue": {"key": "HUB-1"}, "outwardIssue": {"key": "HUB-2"}},
    )]


def test_store_lease_expiry_allows_takeover() -> None:
    store = InMemoryTaskStateStore()
    t0 = datetime(2026, 12, 15, 1, 0, tzinfo=timezone.utc)
    store.claim(tenant_id="personal", task_key="HUB-1", device="m5", agent="agy", user_id="u", lease_minutes=10, now=t0)

    with pytest.raises(TaskClaimConflict):
        store.claim(
            tenant_id="personal", task_key="HUB-1", device="m1", agent="codex", user_id="u",
            lease_minutes=10, now=t0 + timedelta(minutes=5),
        )

    taken = store.claim(
        tenant_id="personal", task_key="HUB-1", device="m1", agent="codex", user_id="u",
        lease_minutes=15, now=t0 + timedelta(minutes=11),
    )
    assert taken.claimed_by_device == "m1"
    assert taken.claimed_by_agent == "codex"


def test_jira_client_adf_and_http_error_sanitization() -> None:
    adf = text_to_adf("Line 1\n\nLine 2")
    assert adf_to_text(adf) == "Line 1\nLine 2"

    secret_token = "ATATT3x" + "_SUPER_SECRET_TOKEN_12345"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/api/3/issue/HUB-9/transitions" and request.method == "GET":
            return httpx.Response(200, json={"transitions": [{"id": "21", "name": "진행 중", "to": {"name": "진행 중"}}]})
        if request.url.path == "/rest/api/3/issue/HUB-9/transitions" and request.method == "POST":
            return httpx.Response(204)
        if request.url.path == "/rest/api/3/issue/HUB-404":
            return httpx.Response(404, json={"errorMessages": ["Issue does not exist"]})
        return httpx.Response(401, json={"errorMessages": ["Unauthorized"]})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    jira = JiraClient("https://example.atlassian.net", "owner@example.com", secret_token, client=mock_client)

    assert jira.transition_issue("HUB-9", ("In Progress", "진행 중")) == "진행 중"

    with pytest.raises(LookupError):
        jira.get_issue("HUB-404")

    with pytest.raises(JiraClientError) as exc_info:
        jira.search_issues('project = "HUB"')
    assert secret_token not in str(exc_info.value)


def test_task_hub_blocks_cross_tenant_access_over_http() -> None:
    from fastapi.testclient import TestClient

    tokens = json.dumps({
        "personal-token": {"user_id": "owner_demo", "roles": [], "tenant_id": "personal"},
        "company-token": {"user_id": "coworker", "roles": ["dev"], "tenant_id": "company"},
    })
    cfg = Settings(
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=tokens,
        knowgate_auto_seed=False,
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="owner_demo",
        knowgate_default_roles="",
    )
    tracker = FakeJiraTracker()
    tracker.create_issue(project_key="HUB", summary="Private personal task", description="PERSONAL_ONLY")
    store = InMemoryTaskStateStore()
    task_hub = TaskHubService(tracker=tracker, state_store=store, default_project="HUB", allowed_tenant="personal")
    app = create_app(cfg, task_hub=task_hub, serve_http=True)
    client = TestClient(app)

    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_task_context", "arguments": {"task_key": "HUB-1", "include_knowledge": False}},
    }

    ok_resp = client.post("/mcp", headers={"Authorization": "Bearer personal-token"}, json=payload)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["result"]["isError"] is False

    denied_resp = client.post("/mcp", headers={"Authorization": "Bearer company-token"}, json=payload)
    assert denied_resp.status_code == 200
    denied_result = denied_resp.json()["result"]
    assert denied_result["isError"] is True
    assert "denied" in denied_result["content"][0]["text"].lower()
    assert "PERSONAL_ONLY" not in denied_result["content"][0]["text"]


@pytest.mark.parametrize(
    ("labels", "mode"),
    [
        (["area:personal"], "full"),
        (["area:oss", "req:any"], "full"),
        (["area:work-meta"], "minimal"),
        ([], "minimal"),
        (["area:new"], "minimal"),
        (["area:oss", "area:work-meta"], "minimal"),
        (["area:infra", "area:research"], "minimal"),
    ],
)
def test_usage_mode_only_on_successful_task_receipts(labels: list[str], mode: str) -> None:
    tracker = FakeJiraTracker()
    tracker.create_issue(project_key="HUB", summary="Test", labels=labels)
    app = create_app(
        Settings(
            knowgate_storage_backend="memory",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=False,
            knowgate_default_tenant="personal",
            knowgate_default_workspace="main",
            knowgate_default_user="owner_demo",
            knowgate_default_roles="",
        ),
        task_hub=TaskHubService(tracker=tracker, state_store=InMemoryTaskStateStore(), default_project="HUB"),
        serve_http=False,
    )
    adapter = app.state.mcp_adapter
    for name, inputs in (
        ("claim_task", {}),
        ("handoff_task", {"summary": "Paused", "next_step": "Verify"}),
        ("claim_task", {}),
        ("complete_task", {"summary": "Verified", "artifacts": []}),
    ):
        err, result = _mcp_call(
            adapter, name, {"task_key": "HUB-1", "device": "m1", "agent": "codex", **inputs}
        )
        assert not err and result["usage_mode"] == mode
        if name == "claim_task":
            err, result = _mcp_call(adapter, name, {"task_key": "HUB-1", "device": "m2", "agent": "codex"})
            assert err and "usage_mode" not in str(result)


def test_task_hub_opt_in_area_custom_field_mapping_and_conflict_guard() -> None:
    from knowgate.tasks.models import CompleteTaskInput, CreateTaskInput, FollowupSpec

    captured: list[dict[str, object] | None] = []

    class RecordingTracker(FakeJiraTracker):
        def create_issue(self, **kwargs):  # type: ignore[override]
            captured.append(kwargs.pop("extra_fields", None))
            return super().create_issue(**kwargs)

    tracker = RecordingTracker()
    svc = TaskHubService(
        tracker=tracker,
        state_store=InMemoryTaskStateStore(),
        default_project="HUB",
        area_field_id="customfield_10050",
        area_field_map={
            "work-meta": "Work",
            "oss": "Personal",
            "infra": "Personal",
        },
    )
    principal = Principal(user_id="owner", roles=["owner"], tenant_id="personal")

    # 1) Single area maps directly to Jira single-select option
    res_work = svc.create_task(principal, CreateTaskInput(title="Work item", area="work-meta"))
    assert captured[-1] == {"customfield_10050": {"value": "Work"}}

    res_oss = svc.create_task(principal, CreateTaskInput(title="OSS item", area="oss"))
    assert captured[-1] == {"customfield_10050": {"value": "Personal"}}

    # 2) Conflicting area:* labels omit extra_fields to avoid misclassification
    svc.create_task(
        principal,
        CreateTaskInput(title="Conflicting", area="oss", labels=["area:work-meta"]),
    )
    assert captured[-1] is None

    # 3) complete_task follow-up propagates area mapping automatically
    svc.complete_task(
        principal,
        CompleteTaskInput(
            task_key=res_oss["task"]["key"],
            summary="Done",
            followups=[FollowupSpec(title="Followup infra", area="infra")],
        ),
    )
    assert captured[-1] == {"customfield_10050": {"value": "Personal"}}
    assert res_work["task"]["key"] == "HUB-1"

    # 4) Invalid field ID rejected fail-closed
    with pytest.raises(ValueError, match="customfield_"):
        TaskHubService(
            tracker=tracker,
            state_store=InMemoryTaskStateStore(),
            area_field_id="summary",
            area_field_map={"oss": "Personal"},
        )


def test_jira_client_create_issue_includes_extra_fields_and_blocks_reserved() -> None:
    from knowgate.tasks.jira_client import JiraClient

    sent: list[dict[str, object]] = []

    class _StubJiraClient(JiraClient):
        def _request(self, method: str, path: str, *, params=None, json_body=None):  # type: ignore[override]
            sent.append(json_body or {})
            return {"key": "HUB-99"}

    client = _StubJiraClient(base_url="https://example.atlassian.net", email="a@example.com", api_token="tok")
    item = client.create_issue(
        project_key="HUB",
        summary="Mapped issue",
        labels=["area:oss"],
        extra_fields={"customfield_10050": {"value": "Personal"}},
    )
    assert item.key == "HUB-99"
    assert sent[-1]["fields"]["customfield_10050"] == {"value": "Personal"}

    with pytest.raises(ValueError, match="reserved"):
        client.create_issue(
            project_key="HUB",
            summary="Bad override",
            extra_fields={"project": {"key": "OTHER"}},
        )



OWNER = Principal(user_id="owner_demo", roles=[], tenant_id="personal", workspace_id="main")


def _claimed_hub() -> tuple[TaskHubService, FakeJiraTracker]:
    """HUB-1 is in progress and actively claimed by m1/claude."""
    tracker = FakeJiraTracker()
    hub = TaskHubService(tracker=tracker, state_store=InMemoryTaskStateStore())
    tracker.create_issue(project_key="HUB", summary="Source", labels=["area:oss"])
    hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude"))
    return hub, tracker


def _complete(hub: TaskHubService, device: str = "m1", agent: str = "claude", **extra: Any) -> dict[str, Any]:
    return hub.complete_task(OWNER, CompleteTaskInput(task_key="HUB-1", summary="Done", device=device, agent=agent, **extra))


def _handoff(hub: TaskHubService, device: str = "m1", agent: str = "claude", **extra: Any) -> dict[str, Any]:
    return hub.handoff_task(
        OWNER, HandoffTaskInput(task_key="HUB-1", summary="Paused", next_step="Resume", device=device, agent=agent, **extra)
    )


def _holder(hub: TaskHubService) -> tuple[str | None, str | None]:
    state = hub.state_store.get_state("personal", "HUB-1")
    assert state is not None
    return state.claimed_by_device, state.claimed_by_agent


def test_complete_and_handoff_fail_and_keep_lease_when_jira_offers_no_transition() -> None:
    hub, tracker = _claimed_hub()
    tracker.no_transitions = True
    comments = len(tracker.issues["HUB-1"].comments)

    with pytest.raises(TaskNotFinished, match="Available statuses: none"):
        _complete(hub, followups=[{"title": "Next"}])
    with pytest.raises(TaskNotFinished, match="'진행 중'"):
        _handoff(hub, target_status="보류")

    assert _holder(hub) == ("m1", "claude")
    assert list(tracker.issues) == ["HUB-1"]
    assert len(tracker.issues["HUB-1"].comments) == comments

    tracker.no_transitions = False
    with pytest.raises(TaskNotFinished, match="Available statuses: 할 일, 진행 중, 완료"):
        _handoff(hub, target_status="보류")


def test_failed_completion_is_an_mcp_error_result() -> None:
    hub, tracker = _claimed_hub()
    tracker.no_transitions = True
    app = create_app(
        Settings(
            knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False,
            knowgate_default_tenant="personal", knowgate_default_workspace="main",
            knowgate_default_user="owner_demo", knowgate_default_roles="",
        ),
        task_hub=hub,
        serve_http=False,
    )
    err, text = _mcp_call(
        app.state.mcp_adapter, "complete_task",
        {"task_key": "HUB-1", "summary": "Done", "device": "m1", "agent": "claude"},
    )
    assert err and "was not confirmed as moved to Done" in text


def test_retry_after_partial_failure_creates_each_followup_once() -> None:
    hub, tracker = _claimed_hub()
    # A near match from another source must not count as an earlier follow-up.
    tracker.create_issue(project_key="HUB", summary="First", description="Follow-up from HUB-12")
    tracker.create_errors["Second"] = JiraWriteRejected("Jira rejected the synthetic follow-up")
    followups = [{"title": "First", "description": "Details"}, {"title": "Second"}]

    with pytest.raises(TaskNotFinished, match="creating follow-up 'Second'.*already exist: HUB-3.*check Jira first"):
        _complete(hub, followups=followups)
    assert tracker.issues["HUB-1"].status == "완료"
    assert _holder(hub) == ("m1", "claude")

    tracker.create_errors.clear()
    tracker.comment_error = JiraWriteRejected("Jira rejected the synthetic comment")
    with pytest.raises(TaskNotFinished, match="adding the completion comment.*already exist: HUB-3, HUB-4"):
        _complete(hub, followups=followups)
    assert tracker.last_jql == (
        'project = "HUB" AND description ~ "\\"Follow-up from HUB-1\\"" ORDER BY created DESC'
    )
    assert _holder(hub) == ("m1", "claude")

    tracker.comment_error = None
    done = _complete(hub)  # leaving the existing ones out, as the message advises, still records them
    assert (done["transitioned_to"], done["status"]) == (None, "완료")
    assert done["followups_created"] == []
    assert [f["key"] for f in done["followups_existing"]] == ["HUB-3", "HUB-4"]
    assert _complete(hub, followups=followups)["followups_created"] == []
    assert list(tracker.issues) == ["HUB-1", "HUB-2", "HUB-3", "HUB-4"]
    assert tracker.issues["HUB-1"].comments[-1].body.endswith("Follow-ups: HUB-3, HUB-4")
    assert _holder(hub) == (None, None)


def test_store_failure_reports_created_followups_without_leaking_details(monkeypatch: pytest.MonkeyPatch) -> None:
    hub, _ = _claimed_hub()

    def broken(**kwargs: Any) -> None:
        raise RuntimeError("postgresql://user:secret@db")

    monkeypatch.setattr(hub.state_store, "complete", broken)
    with pytest.raises(TaskNotFinished, match="releasing the lease: internal error.*HUB-2") as exc_info:
        _complete(hub, followups=[{"title": "Next"}])
    assert "secret" not in str(exc_info.value)


@pytest.mark.parametrize("finish", [_complete, _handoff])
@pytest.mark.parametrize(("device", "agent"), [("m2", "claude"), ("m1", "codex"), ("", "")])
def test_active_lease_of_another_holder_needs_force(finish: Any, device: str, agent: str) -> None:
    hub, tracker = _claimed_hub()
    with pytest.raises(TaskClaimConflict, match="m1/claude.*force=true"):
        finish(hub, device, agent)
    assert tracker.issues["HUB-1"].status == "진행 중"
    assert _holder(hub) == ("m1", "claude")

    finish(hub, device, agent, force=True)
    assert "Forced over lease: m1/claude" in tracker.issues["HUB-1"].comments[-1].body
    assert _holder(hub) == (None, None)


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_expired_or_missing_lease_does_not_block(finish: Any) -> None:
    hub, _ = _claimed_hub()
    hub.state_store.claim(
        tenant_id="personal", task_key="HUB-1", device="m1", agent="claude", user_id="u", lease_minutes=1,
        now=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    finish(hub, "m2", "codex")
    assert _holder(hub) == (None, None)
    finish(hub, "", "")  # no lease at all


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_session_lease_rejects_stale_and_legacy_writes(finish: Any) -> None:
    hub, tracker = _claimed_hub()
    _handoff(hub)
    first, second = uuid4(), uuid4()

    def claim(lease_id: Any) -> dict[str, Any]:
        return hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude", lease_id=lease_id))

    assert claim(first)["claimed"]
    with pytest.raises(TaskClaimConflict):
        claim(second)
    _handoff(hub, lease_id=first)
    with pytest.raises(TaskClaimConflict):
        claim(first)
    claim(second)
    before = tracker.issues["HUB-1"].model_copy(deep=True)
    for args in ({"lease_id": first}, {}, {"force": True}):
        with pytest.raises(TaskClaimConflict):
            finish(hub, **args)
        assert tracker.issues["HUB-1"] == before
    finish(hub, lease_id=second)
    with pytest.raises(TaskClaimConflict):
        claim(first)


def test_in_flight_handoff_rejects_concurrent_takeover(monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    add_comment = tracker.add_comment

    def comment_then_claim(key: str, body: str) -> None:
        with pytest.raises(TaskClaimConflict, match="mutation already in progress"):
            hub.claim_task(OWNER, ClaimTaskInput(
                task_key=key, device="m2", agent="codex", lease_id=uuid4(), force=True,
            ))
        add_comment(key, body)

    monkeypatch.setattr(tracker, "add_comment", comment_then_claim)
    assert _handoff(hub)["handed_off"]


def test_session_claim_requires_confirmed_in_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = FakeJiraTracker()
    item = tracker.create_issue(project_key="HUB", summary="Synthetic task")
    hub = TaskHubService(tracker, InMemoryTaskStateStore())
    claim = ClaimTaskInput(task_key=item.key, device="m1", agent="codex", lease_id=uuid4())
    transition = tracker.transition_issue
    monkeypatch.setattr(tracker, "transition_issue", lambda *_: "진행 중")
    with pytest.raises(TaskNotFinished, match="did not confirm In Progress"):
        hub.claim_task(OWNER, claim)
    assert item.comments == []
    monkeypatch.setattr(tracker, "transition_issue", transition)
    assert hub.claim_task(OWNER, claim)["transitioned_to"] == "진행 중"


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_unclaimed_legacy_write_cannot_change_a_session_receipt(finish: Any) -> None:
    tracker = FakeJiraTracker()
    tracker.create_issue(project_key="HUB", summary="Synthetic task")
    hub = TaskHubService(tracker, InMemoryTaskStateStore())
    lease_id = uuid4()
    hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude", lease_id=lease_id))
    original = _complete(hub, lease_id=lease_id, artifacts=["report.txt"])
    before = tracker.issues["HUB-1"].model_copy(deep=True)
    with pytest.raises(TaskClaimConflict):
        finish(hub, "", "")
    assert tracker.issues["HUB-1"] == before
    assert _complete(hub, lease_id=lease_id, artifacts=["report.txt"])["completion"] == original["completion"]
    assert tracker.issues["HUB-1"] == before


def test_unclaimed_legacy_complete_cannot_advance_a_session_handoff() -> None:
    tracker = FakeJiraTracker()
    tracker.create_issue(project_key="HUB", summary="Synthetic task")
    hub = TaskHubService(tracker, InMemoryTaskStateStore())
    lease_id = uuid4()
    hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude", lease_id=lease_id))
    _handoff(hub, lease_id=lease_id)
    before = tracker.issues["HUB-1"].model_copy(deep=True)
    with pytest.raises(TaskClaimConflict):
        _complete(hub)
    assert tracker.issues["HUB-1"] == before


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_same_device_takeover_or_expiry_is_checked_at_release(finish: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    _handoff(hub)
    first, second = uuid4(), uuid4()
    scope = dict(tenant_id="personal", task_key="HUB-1", device="m1", agent="claude", user_id=OWNER.user_id)
    hub.state_store.claim(**scope, lease_id=first, lease_minutes=5)

    def replace(*_: Any) -> None:
        hub.state_store.claim(**scope, lease_id=second, lease_minutes=5, force=True)

    monkeypatch.setattr(tracker, "add_comment", replace)
    with pytest.raises(TaskNotFinished, match="lease was left alone"):
        finish(hub, lease_id=first)
    assert hub.state_store.get_state("personal", "HUB-1").lease_id == second

    def expire(*_: Any) -> None:
        monkeypatch.setattr("knowgate.tasks.store._utc_now", lambda *_: datetime.now(timezone.utc) + timedelta(minutes=10))

    monkeypatch.setattr(tracker, "add_comment", expire)
    with pytest.raises(TaskNotFinished, match="lease was left alone"):
        finish(hub, lease_id=second)
    assert hub.state_store.get_state("personal", "HUB-1").lease_id == second


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_finish_comment_response_loss_never_reposts(finish: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    get_issue = tracker.get_issue
    visible = False
    attempts = 0

    def persist_then_timeout(key: str, body: str) -> None:
        nonlocal attempts
        attempts += 1
        get_issue(key).comments.append(TaskComment(author="fixture", body=body))
        raise JiraClientError("synthetic comment timeout")

    def read_issue(key: str) -> TaskItem:
        item = get_issue(key)
        return item if visible else item.model_copy(update={"comments": []})

    monkeypatch.setattr(tracker, "add_comment", persist_then_timeout)
    monkeypatch.setattr(tracker, "get_issue", read_issue)
    with pytest.raises(TaskNotFinished, match="synthetic comment timeout"):
        finish(hub)
    with pytest.raises(TaskNotFinished, match="comment is unconfirmed"):
        finish(hub)
    visible = True
    finish(hub)
    assert attempts == 1


def test_followup_response_loss_never_reposts_while_search_is_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    create = tracker.create_issue
    search = tracker.search_issues
    attempts = 0
    visible = False

    def persist_then_timeout(**kwargs: Any) -> TaskItem:
        nonlocal attempts
        attempts += 1
        create(**kwargs)
        raise JiraClientError("synthetic issue timeout")

    def find(jql: str, *, max_results: int = 20) -> list[TaskItem]:
        return search(jql, max_results=max_results) if visible else []

    monkeypatch.setattr(tracker, "create_issue", persist_then_timeout)
    monkeypatch.setattr(tracker, "search_issues", find)
    args = {"followups": [{"title": "Synthetic follow-up"}]}
    for _ in range(2):
        with pytest.raises(TaskNotFinished, match="creating follow-up"):
            _complete(hub, **args)
    visible = True
    assert [item["key"] for item in _complete(hub, **args)["followups_existing"]] == ["HUB-2"]
    assert attempts == 1


def test_reconcile_create_after_jira_response_loss(monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = FakeJiraTracker()
    store = InMemoryTaskStateStore()
    hub = TaskHubService(tracker, store)
    create = tracker.create_issue
    request = CreateTaskInput(title="Synthetic task", request_id=uuid4())

    def create_then_lose_response(**kwargs: Any) -> TaskItem:
        create(**kwargs)
        raise JiraClientError("simulated timeout")

    monkeypatch.setattr(tracker, "create_issue", create_then_lose_response)
    with pytest.raises((ValueError, JiraClientError)):
        hub.create_task(OWNER, request)
    monkeypatch.setattr(tracker, "create_issue", create)

    tracker.search_error = JiraClientError("search unavailable")
    with pytest.raises(ValueError, match="creation is unconfirmed"):
        hub.create_task(OWNER, request)
    tracker.search_error = None
    recovered = TaskHubService(tracker, store).create_task(OWNER, request)
    assert recovered["task"]["key"] == "HUB-1"
    assert recovered["replayed"] is True
    assert len(tracker.issues) == 1
    hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude", lease_id=uuid4()))
    assert hub.create_task(OWNER, request)["task"]["hub_state"]["active"] is True
    with pytest.raises(ValueError, match="different creation inputs"):
        hub.create_task(OWNER, request.model_copy(update={"title": "Conflicting task"}))


def test_pending_create_does_not_submit_another_jira_post(monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = FakeJiraTracker()
    store = InMemoryTaskStateStore()
    hub = TaskHubService(tracker, store)
    request = CreateTaskInput(title="Synthetic task", request_id=uuid4())
    create = tracker.create_issue

    def create_with_concurrent_retry(**kwargs: Any) -> TaskItem:
        retry = TaskHubService(tracker, store)
        with pytest.raises(ValueError, match="creation is unconfirmed"):
            retry.create_task(OWNER, request)
        return create(**kwargs)

    monkeypatch.setattr(tracker, "create_issue", create_with_concurrent_retry)
    assert hub.create_task(OWNER, request)["replayed"] is False
    assert hub.create_task(OWNER, request)["replayed"] is True
    assert len(tracker.issues) == 1


def test_completion_context_distinguishes_jira_done_from_recorded_verification() -> None:
    hub, tracker = _claimed_hub()
    tracker.issues["HUB-1"].status = "완료"
    assert hub.get_task_context(OWNER, GetTaskContextInput(task_key="HUB-1", include_knowledge=False))[
        "task"
    ]["completion"] is None
    result = _complete(hub, verification={"result": "passed", "check": "Test suite", "references": ["test-report.txt"]})
    completion = result["completion"]
    assert completion["verification"]["result"] == "passed"
    assert completion["asserted_by"] == "caller"
    assert hub.get_task_context(OWNER, GetTaskContextInput(task_key="HUB-1", include_knowledge=False))[
        "task"
    ]["completion"] == completion
    tracker.no_transitions = True
    with pytest.raises(TaskNotFinished, match="did not confirm In Progress"):
        hub.claim_task(OWNER, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude", lease_id=uuid4()))
    assert hub.get_task_context(OWNER, GetTaskContextInput(task_key="HUB-1", include_knowledge=False))[
        "task"
    ]["completion"] == {**completion, "current": False}


@pytest.mark.parametrize("result", ["failed", "not_run"])
def test_unverified_completion_leaves_task_and_lease_unchanged(result: str) -> None:
    hub, tracker = _claimed_hub()
    before = tracker.issues["HUB-1"].model_copy(deep=True)
    with pytest.raises(ValueError, match="requires passing verification"):
        _complete(hub, verification={"result": result, "check": "Regression", "references": ["report.txt"]})
    assert tracker.issues["HUB-1"] == before
    assert _holder(hub) == ("m1", "claude")


def test_postgres_serializes_mutations_and_isolates_leases() -> None:
    dsn = os.getenv("KNOWGATE_TEST_TASK_HUB_PG_DSN")
    if not dsn:
        pytest.skip("Requires a disposable PostgreSQL database with Task Hub migrations")
    with PostgresKnowledgeRepository(dsn, pool_max_size=1) as repo, PostgresKnowledgeRepository(dsn) as other_repo:
        store = PostgresTaskStateStore(repo)
        other_store = PostgresTaskStateStore(other_repo)
        key = "FIXTURE-984"
        lease_id = uuid4()
        with store.mutation("tenant-a", key):
            store.claim(
                tenant_id="tenant-a", task_key=key, device="m1", agent="codex",
                user_id="owner", lease_minutes=5, lease_id=lease_id,
            )
            with pytest.raises(TaskClaimConflict):
                with other_store.mutation("tenant-a", key):
                    pytest.fail("Concurrent mutation acquired the same advisory lock")
            with other_store.mutation("tenant-b", key):
                assert other_store.get_state("tenant-b", key) is None
        assert other_store.get_state("tenant-a", key).lease_id == lease_id
        with pytest.raises(TaskClaimConflict):
            other_store.claim(
                tenant_id="tenant-a", task_key=key, device="m1", agent="codex",
                user_id="owner", lease_minutes=5, lease_id=uuid4(),
            )
        first = store.get_state("tenant-a", key)
        next_lease = uuid4()
        other_store.claim(
            tenant_id="tenant-a", task_key=key, device="m1", agent="codex",
            user_id="owner", lease_minutes=5, lease_id=next_lease, force=True,
        )
        with pytest.raises(TaskClaimConflict):
            store.complete(
                tenant_id="tenant-a", task_key=key, summary="stale", holder=("m1", "codex"),
                guard=ReleaseGuard(first.updated_at, first.lease_id),
            )
        assert store.get_state("tenant-a", key).lease_id == next_lease
        assert store.handoff(
            tenant_id="tenant-a", task_key=key, summary="checkpoint", next_step="resume",
        ).lease_id is None
        with pytest.raises(TaskClaimConflict, match="Lease ID already used"):
            other_store.claim(
                tenant_id="tenant-a", task_key=key, device="m1", agent="codex",
                user_id="owner", lease_minutes=5, lease_id=lease_id, force=True,
            )
        request_id = uuid4()
        assert store.reserve_creation("tenant-a", "user-a", request_id, "fingerprint") == (True, None)
        assert other_store.reserve_creation("tenant-a", "user-a", request_id, "fingerprint") == (False, None)
        assert other_store.reserve_creation("tenant-a", "user-b", request_id, "fingerprint") == (True, None)
        assert other_store.reserve_creation("tenant-b", "user-a", request_id, "fingerprint") == (True, None)
        store.record_creation("tenant-a", "user-a", request_id, key)
        assert other_store.reserve_creation("tenant-a", "user-a", request_id, "fingerprint") == (False, key)
        with repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', 'tenant-b', true)")
            cur.execute("SELECT count(*) AS rows FROM public.task_hub_state WHERE tenant_id = 'tenant-a'")
            assert cur.fetchone()["rows"] == 0
            cur.execute("SELECT count(*) AS rows FROM public.task_hub_create_requests WHERE tenant_id = 'tenant-a'")
            assert cur.fetchone()["rows"] == 0
        done = store.complete(tenant_id="tenant-a", task_key=key, summary="checked")
        assert done.completion is not None and done.completion.verification is None
        assert other_store.get_state("tenant-a", key).completion == done.completion


@pytest.mark.parametrize("finish", [_complete, _handoff])
def test_lease_taken_over_during_jira_calls_is_not_released(finish: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    add_comment = tracker.add_comment

    def comment_then_takeover(issue_key: str, body_text: str) -> None:
        add_comment(issue_key, body_text)
        hub.state_store.claim(
            tenant_id="personal", task_key="HUB-1", device="m2", agent="codex", user_id="u", lease_minutes=30, force=True,
        )

    monkeypatch.setattr(tracker, "add_comment", comment_then_takeover)
    with pytest.raises(TaskNotFinished, match="already claimed by m2/codex.*left alone"):
        finish(hub)
    assert _holder(hub) == ("m2", "codex")

    # force only covers the lease that was seen and recorded, here m2/codex
    hub.state_store.claim(
        tenant_id="personal", task_key="HUB-1", device="m3", agent="agy", user_id="u", lease_minutes=30, force=True,
    )
    with pytest.raises(TaskNotFinished, match="already claimed by m2/codex"):
        finish(hub, force=True)
    assert _holder(hub) == ("m2", "codex")


def test_handoff_to_current_status_needs_no_transition() -> None:
    hub, tracker = _claimed_hub()
    tracker.no_transitions = True
    handed = _handoff(hub, target_status="진행 중")
    assert handed["handed_off"] is True
    assert (handed["transitioned_to"], handed["status"]) == (None, "진행 중")


def test_complete_accepts_other_finished_status_only_by_jira_category() -> None:
    hub, tracker = _claimed_hub()
    tracker.no_transitions = True
    tracker.issues["HUB-1"].status = "Closed"
    with pytest.raises(TaskNotFinished):
        _complete(hub)
    tracker.no_transitions = False  # a finished ticket stays where it is even if Jira offers Done
    tracker.issues["HUB-1"].status_category = "done"
    done = _complete(hub)
    assert (done["transitioned_to"], done["status"]) == (None, "Closed")


def test_jira_client_available_statuses_and_status_category() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/transitions"):
            return httpx.Response(200, json={"transitions": [
                {"id": "1", "name": "Start", "to": {"name": "In Progress"}},
                {"id": "2", "name": "Resume", "to": {"name": "In Progress"}},
                {"id": "3", "name": "Review"},
            ]})
        return httpx.Response(200, json={"key": "HUB-1", "fields": {
            "summary": "S", "status": {"name": "Closed", "statusCategory": {"key": "done"}},
        }})

    jira = JiraClient(
        "https://example.atlassian.net", "owner@example.com", "synthetic-token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert jira.available_statuses("HUB-1") == ["In Progress", "Review"]
    assert jira.get_issue("HUB-1").status_category == "done"


@pytest.mark.parametrize(("finish", "extra"), [(_complete, {}), (_handoff, {"target_status": "완료"})])
def test_transition_rejected_by_jira_returns_statuses_and_keeps_lease(
    finish: Any, extra: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    hub, tracker = _claimed_hub()

    def rejected(issue_key: str, target_names: tuple[str, ...]) -> None:
        raise JiraClientError("Jira API 400: Resolution is required")

    monkeypatch.setattr(tracker, "transition_issue", rejected)
    with pytest.raises(TaskNotFinished, match="Resolution is required.*Available statuses: 할 일, 진행 중, 완료"):
        finish(hub, **extra)
    assert _holder(hub) == ("m1", "claude")


def test_handoff_stopped_after_transition_says_how_to_resume() -> None:
    hub, tracker = _claimed_hub()
    tracker.comment_error = JiraWriteRejected("Jira rejected the synthetic comment")
    with pytest.raises(TaskNotFinished, match="is '할 일' in Jira.*handoff comment.*without target_status"):
        _handoff(hub, target_status="To Do")
    assert _holder(hub) == ("m1", "claude")
    tracker.comment_error = None
    assert _handoff(hub)["status"] == "할 일"


def _workflow_hub(transitions: list[tuple[str, str, str]]) -> tuple[TaskHubService, dict[str, str]]:
    """Real JiraClient over a mocked workflow of (transition name, target status, target category)."""
    current = {"name": "In Progress", "key": "indeterminate"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/transitions"):
            if request.method == "GET":
                return httpx.Response(200, json={"transitions": [
                    {"id": str(n), "name": name, "to": {"name": to}} for n, (name, to, _) in enumerate(transitions)
                ]})
            _, current["name"], current["key"] = transitions[int(json.loads(request.content)["transition"]["id"])]
            return httpx.Response(204)
        if request.url.path.endswith("/comment"):
            return httpx.Response(201, json={})
        return httpx.Response(200, json={"key": "HUB-1", "fields": {
            "summary": "S", "status": {"name": current["name"], "statusCategory": {"key": current["key"]}},
        }})

    jira = JiraClient(
        "https://example.atlassian.net", "owner@example.com", "synthetic-token",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    return TaskHubService(tracker=jira, state_store=InMemoryTaskStateStore()), current


def test_completion_checks_where_the_transition_leads() -> None:
    review = ("Done", "In Review", "indeterminate")
    hub, current = _workflow_hub([review, ("Finish", "Done", "done")])
    assert _complete(hub)["transitioned_to"] == "Done"
    assert current["name"] == "Done"

    hub, _ = _workflow_hub([review])
    with pytest.raises(TaskNotFinished, match="moved to 'In Review'.*Available statuses: In Review"):
        _complete(hub)

    hub, _ = _workflow_hub([("Done", "Closed", "done")])
    assert _complete(hub)["status"] == "Closed"


def test_takeover_after_creating_followups_still_returns_their_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    hub, tracker = _claimed_hub()
    monkeypatch.setattr(tracker, "add_comment", lambda *_: hub.state_store.claim(
        tenant_id="personal", task_key="HUB-1", device="m2", agent="codex", user_id="u", lease_minutes=30, force=True,
    ))
    with pytest.raises(TaskNotFinished, match="already exist: HUB-2.*left alone"):
        _complete(hub, followups=[{"title": "Next"}])


def test_finished_ticket_without_followups_does_not_need_search() -> None:
    hub, tracker = _claimed_hub()
    tracker.issues["HUB-1"].status, tracker.issues["HUB-1"].status_category = "Closed", "done"
    tracker.search_error = JiraClientError("Jira API 503")
    with pytest.raises(TaskNotFinished, match="looking up earlier follow-ups"):
        _complete(hub, followups=[{"title": "Next"}])
    assert _holder(hub) == ("m1", "claude")
    assert _complete(hub)["status"] == "Closed"
    assert _holder(hub) == (None, None)


def test_followup_of_a_task_with_custom_area_falls_back_to_personal() -> None:
    hub, tracker = _claimed_hub()
    tracker.issues["HUB-1"].labels = ["area:custom"]
    assert _complete(hub, followups=[{"title": "Next"}])["followups_created"][0]["area"] == "personal"


@pytest.mark.parametrize(
    ("labels", "expected"),
    [
        ([], None),
        (["area:oss", "req:any"], None),
        (["oversight:unknown"], None),
        (["oversight:hitl"], "hitl"),
        (["oversight:hotl"], "hotl"),
        (["oversight:hootl"], "hootl"),
        (["oversight:HOTL"], "hotl"),
        (["oversight:hootl", "oversight:hitl"], "hitl"),
        (["oversight:hootl", "oversight:hotl"], "hotl"),
    ],
)
def test_extract_oversight_label_parsing_and_strictest_precedence(
    labels: list[str], expected: str | None
) -> None:
    from knowgate.tasks.service import extract_oversight

    assert extract_oversight(labels) == expected


def test_mcp_task_hub_oversight_lifecycle_filtering_and_backward_compat() -> None:
    cfg = Settings(
        knowgate_storage_backend="memory",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=False,
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="owner_demo",
        knowgate_default_roles="",
    )
    tracker = FakeJiraTracker()
    store = InMemoryTaskStateStore()
    app = create_app(
        cfg,
        task_hub=TaskHubService(tracker=tracker, state_store=store, default_project="HUB"),
        serve_http=False,
    )
    adapter = app.state.mcp_adapter

    # Schema exposes oversight on list_tasks, create_task, and complete_task followups
    tools_resp = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools_by_name = {t["name"]: t for t in tools_resp["result"]["tools"]}
    assert "oversight" in tools_by_name["list_tasks"]["inputSchema"]["properties"]
    assert "oversight" in tools_by_name["create_task"]["inputSchema"]["properties"]
    followup_schema = tools_by_name["complete_task"]["inputSchema"]["$defs"]["FollowupSpec"]
    assert "oversight" in followup_schema["properties"]

    # Create HITL (uppercase normalized), HOTL, HOOTL, and legacy (omitted -> None)
    err, t_hitl = _mcp_call(adapter, "create_task", {
        "title": "Approve release deploy",
        "area": "infra",
        "oversight": "HITL",
    })
    assert not err
    assert t_hitl["task"]["oversight"] == "hitl"
    assert "oversight:hitl" in t_hitl["task"]["labels"]

    err, t_hotl = _mcp_call(adapter, "create_task", {
        "title": "Update docs and report",
        "area": "oss",
        "oversight": "hotl",
    })
    assert not err
    assert t_hotl["task"]["oversight"] == "hotl"
    assert "oversight:hotl" in t_hotl["task"]["labels"]

    err, t_hootl = _mcp_call(adapter, "create_task", {
        "title": "Run read-only audit",
        "area": "research",
        "oversight": "hootl",
    })
    assert not err
    assert t_hootl["task"]["oversight"] == "hootl"
    assert "oversight:hootl" in t_hootl["task"]["labels"]

    err, t_legacy = _mcp_call(adapter, "create_task", {
        "title": "Legacy task without oversight",
        "area": "personal",
    })
    assert not err
    assert t_legacy["task"]["oversight"] is None
    assert not any(lb.startswith("oversight:") for lb in t_legacy["task"]["labels"])

    # Invalid oversight value rejected fail-closed
    err, bad = _mcp_call(adapter, "create_task", {
        "title": "Invalid oversight",
        "area": "oss",
        "oversight": "auto",
    })
    assert err and "oversight" in bad.lower()

    # list_tasks without oversight returns all tasks with parsed oversight (including None)
    err, listed_all = _mcp_call(adapter, "list_tasks", {})
    assert not err
    by_key = {t["key"]: t["oversight"] for t in listed_all["tasks"]}
    assert by_key == {"HUB-1": "hitl", "HUB-2": "hotl", "HUB-3": "hootl", "HUB-4": None}

    # list_tasks filtered by oversight builds exact JQL and returns matching subset
    err, listed_hitl = _mcp_call(adapter, "list_tasks", {"oversight": "hitl"})
    assert not err
    assert 'labels = "oversight:hitl"' in tracker.last_jql
    assert [t["key"] for t in listed_hitl["tasks"]] == ["HUB-1"]
    assert listed_hitl["tasks"][0]["oversight"] == "hitl"

    # claim / get_task_context / handoff / complete persist oversight in state store
    err, claimed = _mcp_call(adapter, "claim_task", {
        "task_key": "HUB-1", "device": "m4", "agent": "agy",
    })
    assert not err
    assert claimed["oversight"] == "hitl"
    assert claimed["hub_state"]["oversight"] == "hitl"

    err, ctx = _mcp_call(adapter, "get_task_context", {"task_key": "HUB-1", "include_knowledge": False})
    assert not err
    assert ctx["task"]["oversight"] == "hitl"
    assert ctx["task"]["hub_state"]["oversight"] == "hitl"

    err, handed = _mcp_call(adapter, "handoff_task", {
        "task_key": "HUB-1", "device": "m4", "agent": "agy",
        "summary": "Ready for review", "next_step": "Confirm merge",
    })
    assert not err
    assert handed["oversight"] == "hitl"
    assert handed["hub_state"]["oversight"] == "hitl"

    err, _ = _mcp_call(adapter, "claim_task", {"task_key": "HUB-1", "device": "m4", "agent": "agy"})
    assert not err
    err, done = _mcp_call(adapter, "complete_task", {
        "task_key": "HUB-1", "device": "m4", "agent": "agy",
        "summary": "Deployed",
        "followups": [
            {"title": "Post-deploy check", "oversight": "hootl"},
            {"title": "Unclassified followup"},
        ],
    })
    assert not err
    assert done["oversight"] == "hitl"
    assert done["hub_state"]["oversight"] == "hitl"
    assert [f["oversight"] for f in done["followups_created"]] == ["hootl", None]
    assert "oversight:hootl" in done["followups_created"][0]["labels"]
    assert not any(lb.startswith("oversight:") for lb in done["followups_created"][1]["labels"])
