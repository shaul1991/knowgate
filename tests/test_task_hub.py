from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.tasks import InMemoryTaskStateStore, JiraClient, JiraClientError, TaskClaimConflict, TaskHubService
from knowgate.tasks.jira_client import adf_to_text, text_to_adf
from knowgate.tasks.models import CompleteTaskInput, TaskComment, TaskItem


class FakeJiraTracker:
    def __init__(self, base_url: str = "https://example.atlassian.net") -> None:
        self.base_url = base_url
        self._seq = 0
        self.issues: dict[str, TaskItem] = {}
        self.links: list[tuple[str, str, str]] = []
        self.link_error: Exception | None = None
        self.last_jql: str = ""

    def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
        self.last_jql = jql
        results = list(self.issues.values())
        if 'statusCategory != Done' in jql:
            results = [i for i in results if i.status not in ("Done", "완료")]
        for token in ("area:startup", "area:oss", "area:research", "area:infra", "area:personal", "area:work-meta"):
            if f'labels = "{token}"' in jql:
                results = [i for i in results if token in i.labels]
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
        item = self.get_issue(issue_key)
        item.comments.append(TaskComment(author="owner_demo", body=body_text, created="2026-12-15T01:05:00Z"))

    def transition_issue(self, issue_key: str, target_names: tuple[str, ...]) -> str | None:
        item = self.get_issue(issue_key)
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

