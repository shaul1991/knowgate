import json
import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import httpx
import pytest

from test_task_hub import OWNER, FakeJiraTracker, _mcp_call

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.tasks import InMemoryTaskStateStore, JiraClient, PostgresTaskStateStore, TaskHubService
from knowgate.tasks.jira_client import JiraWriteRejected
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput, CreateTaskInput
from knowgate.tasks.service import TaskNotFinished


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    if request.param == "memory":
        yield InMemoryTaskStateStore()
    else:
        dsn = os.getenv("KNOWGATE_TEST_TASK_HUB_PG_DSN")
        if not dsn:
            pytest.skip("Requires disposable PostgreSQL with Task Hub migrations")
        with PostgresKnowledgeRepository(dsn, pool_max_size=1) as repo:
            yield PostgresTaskStateStore(repo)


def _project():
    return "REC" + uuid4().hex[:7].upper()


@pytest.mark.parametrize("child", [False, True])
def test_search_rejection_keeps_reservation_after_http_write_timeout(store, child):
    project = _project()
    saved = []
    searches = 0

    def handle(request):
        nonlocal searches
        data = json.loads(request.content)
        if request.url.path.endswith("/search/jql"):
            if "kg-request-" not in data["jql"]:
                return httpx.Response(200, json={"issues": []})
            searches += 1
            if searches == 1:
                return httpx.Response(403, json={"errorMessages": ["Search temporarily denied"]})
            return httpx.Response(200, json={"issues": saved})
        assert request.url.path.endswith("/issue")
        key = f"{project}-{len(saved) + 2}"
        saved.append({"key": key, "fields": data["fields"]})
        if len(saved) == 1:
            raise httpx.ReadTimeout("Write stored before timeout")
        return httpx.Response(201, json={"key": key})

    with httpx.Client(transport=httpx.MockTransport(handle)) as transport:
        jira = JiraClient("https://jira.invalid", "fixture", "fixture", client=transport)
        if child:
            tracker = FakeJiraTracker()
            parent = tracker.create_issue(project_key=project, summary="Parent")
            hub = TaskHubService(tracker, store)
            claim = ClaimTaskInput(task_key=parent.key, device="fixture", agent="codex", lease_id=uuid4())
            hub.claim_task(OWNER, claim)
            tracker.create_issue = jira.create_issue
            tracker.search_issues = jira.search_issues
            params = CompleteTaskInput(**claim.model_dump(exclude={"force", "lease_minutes"}), summary="Done", followups=[{"title": "Next"}])
            call = lambda: hub.complete_task(OWNER, params)
        else:
            hub = TaskHubService(jira, store)
            params = CreateTaskInput(project_key=project, title="Synthetic", request_id=uuid4())
            call = lambda: hub.create_task(OWNER, params)

        for _ in range(2):
            with pytest.raises((ValueError, JiraWriteRejected)):
                call()
        receipt = call()
        assert len(saved) == 1
        assert searches == 2
        if child:
            assert [task["key"] for task in receipt["followups_existing"]] == [f"{project}-2"]


def test_http_create_rejection_allows_retry(store):
    project = _project()
    responses = iter([httpx.Response(400), httpx.Response(201, json={"key": f"{project}-1"})])
    with httpx.Client(transport=httpx.MockTransport(lambda _: next(responses))) as transport:
        hub = TaskHubService(JiraClient("https://jira.invalid", "fixture", "fixture", client=transport), store)
        params = CreateTaskInput(project_key=project, title="Synthetic", request_id=uuid4())
        with pytest.raises(JiraWriteRejected):
            hub.create_task(OWNER, params)
        assert hub.create_task(OWNER, params)["task"]["key"] == f"{project}-1"


def test_completion_replay_reuses_worklog_and_failed_attempt_can_retry(store, monkeypatch):
    tracker = FakeJiraTracker()
    hub = TaskHubService(tracker, store)
    cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False,
                   knowgate_default_tenant="personal", knowgate_default_workspace="main",
                   knowgate_default_user="owner_demo", knowgate_default_roles="",
                   knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic")
    app = create_app(cfg, task_hub=hub, serve_http=False)
    hub.knowledge_service = app.state.knowledge_service
    key = tracker.create_issue(project_key=_project(), summary="Worklog").key
    claim = {"task_key": key, "device": "fixture", "agent": "codex", "lease_id": str(uuid4())}
    assert not _mcp_call(app.state.mcp_adapter, "claim_task", claim)[0]
    payload = {**claim, "summary": "Done", "followups": [{"title": "Next"}]}
    index = hub._index_completed_worklog
    attempts = 0

    def complete():
        error, receipt = _mcp_call(app.state.mcp_adapter, "complete_task", payload)
        assert not error, receipt
        return receipt

    def index_once(**kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("First index attempt failed")
        if attempts == 2:
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(complete).result(timeout=5)
            assert pending["replayed"] and pending["knowledge_pending"]
        return index(**kwargs)

    monkeypatch.setattr(hub, "_index_completed_worklog", index_once)
    assert not complete()["knowledge_indexed"]
    indexed = complete()
    replay = complete()
    assert indexed["knowledge_indexed"] and replay["knowledge_indexed"]
    assert indexed["knowledge_document_id"] == replay["knowledge_document_id"]
    assert attempts == 2
    monkeypatch.setattr(hub, "worklog_workspace", "other")
    assert not complete()["knowledge_indexed"]
    assert attempts == 2
    assert len(hub.knowledge_service.list_documents(tenant_id="personal", workspace_id="main")) == 1


def test_lost_completion_comment_keeps_followup_on_identical_retry(store, monkeypatch):
    tracker = FakeJiraTracker()
    hub = TaskHubService(tracker, store)
    parent = tracker.create_issue(project_key=_project(), summary="Parent")
    claim = ClaimTaskInput(task_key=parent.key, device="fixture", agent="codex", lease_id=uuid4())
    hub.claim_task(OWNER, claim)
    params = CompleteTaskInput(**claim.model_dump(exclude={"force", "lease_minutes"}), summary="Done", followups=[{"title": "Next"}])
    add = tracker.add_comment
    search = tracker.search_issues

    def timeout(key, body):
        add(key, body)
        raise httpx.ReadTimeout("Comment stored")

    with monkeypatch.context() as patch:
        patch.setattr(tracker, "add_comment", timeout)
        with pytest.raises(TaskNotFinished, match="identical inputs, including all follow-ups"):
            hub.complete_task(OWNER, params)
    monkeypatch.setattr(tracker, "search_issues", lambda jql, **kw: search(jql, **kw) if "kg-request-" in jql else [])
    with pytest.raises(TaskNotFinished, match="identical inputs"):
        hub.complete_task(OWNER, params.model_copy(update={"followups": []}))
    receipt = hub.complete_task(OWNER, params)
    assert [item["summary"] for item in receipt["followups_existing"]] == ["Next"]
    assert len(hub.complete_task(OWNER, params)["followups_existing"]) == 1
    assert len(tracker.issues) == 2 and len(parent.comments) == 2


def test_worklog_finishing_after_reclaim_preserves_new_lease(store, monkeypatch):
    tracker = FakeJiraTracker()
    hub = TaskHubService(tracker, store, knowledge_service=object())
    parent = tracker.create_issue(project_key=_project(), summary="Parent")
    first = ClaimTaskInput(task_key=parent.key, device="fixture", agent="codex", lease_id=uuid4())
    second = first.model_copy(update={"lease_id": uuid4()})
    hub.claim_task(OWNER, first)

    def index(**kwargs):
        hub.claim_task(OWNER, second)
        return "synthetic-document"

    monkeypatch.setattr(hub, "_index_completed_worklog", index)
    params = CompleteTaskInput(**first.model_dump(exclude={"force", "lease_minutes"}), summary="Done")
    done = hub.complete_task(OWNER, params)
    assert done["knowledge_document_id"] == "synthetic-document"
    assert not done["completion"]["current"]
    assert done["hub_state"]["active"]
    assert store.get_state("personal", parent.key).lease_id == second.lease_id


@pytest.mark.parametrize("comment_failure", ["timeout", "reject", "external_change", "edited_comment"])
def test_alias_handoff_repairs_lost_comment_without_repeating_transition(store, comment_failure, monkeypatch):
    key = f"{_project()}-1"
    status = "In Progress"
    writes = []
    comments = []

    release = store.handoff
    releases = 0

    def count_release(**kwargs):
        nonlocal releases
        releases += 1
        return release(**kwargs)

    monkeypatch.setattr(store, "handoff", count_release)

    def route(request):
        nonlocal status
        path = request.url.path
        if path.endswith("/transitions"):
            if request.method == "GET":
                transition = ("12", "Pause", "On Hold") if status == "In Progress" else ("13", "Resume", "In Progress")
                return httpx.Response(200, json={"transitions": [
                    {"id": transition[0], "name": transition[1], "to": {"name": transition[2]}}
                ]})
            assert status == "In Progress"
            assert json.loads(request.content)["transition"]["id"] == "12"
            writes.append("transition")
            status = "On Hold"
            return httpx.Response(204)
        if path.endswith("/comment"):
            body = json.loads(request.content)
            if "Handoff" in str(body):
                writes.append("comment")
                if writes.count("comment") == 1:
                    if comment_failure == "reject":
                        return httpx.Response(400)
                    comments.append(body)
                    raise httpx.ReadTimeout("Stored Jira comment")
            comments.append(body)
            return httpx.Response(201, json={})
        assert request.method == "GET" and path.endswith(f"/issue/{key}")
        return httpx.Response(200, json={"key": key, "fields": {
            "summary": "Fixture", "status": {"name": status}, "comment": {"comments": comments},
        }})

    with httpx.Client(transport=httpx.MockTransport(route)) as transport:
        hub = TaskHubService(JiraClient("https://jira.invalid", "fixture", "fixture", client=transport), store)
        cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False, knowgate_default_tenant="personal", knowgate_default_user="owner_demo")
        adapter = create_app(cfg, task_hub=hub, serve_http=False).state.mcp_adapter
        claim = {"task_key": key, "device": "fixture", "agent": "codex", "lease_id": str(uuid4())}
        assert not _mcp_call(adapter, "claim_task", claim)[0]
        args = {**claim, "target_status": "Pause", "summary": "Saved", "next_step": "Resume"}
        assert _mcp_call(adapter, "handoff_task", {**args, "target_status": "Typo"})[0]
        assert writes == []
        error, result = _mcp_call(adapter, "handoff_task", args)
        assert error and "identical inputs" in result
        assert writes == ["transition", "comment"]
        if comment_failure == "external_change":
            status = "External"
            assert _mcp_call(adapter, "handoff_task", args)[0]
            assert store.get_state("personal", key).lease_id is not None
            assert writes == ["transition", "comment"]
            return
        if comment_failure == "edited_comment":
            comments[-1]["body"]["content"][-1]["content"][0]["text"] = "Edited after posting"
            assert _mcp_call(adapter, "handoff_task", args)[0]
            assert store.get_state("personal", key).lease_id is not None
            assert writes == ["transition", "comment"]
            return
        if comment_failure == "timeout":
            assert _mcp_call(adapter, "handoff_task", {**args, "target_status": "Resume"})[0]
            assert writes == ["transition", "comment"]
        error, result = _mcp_call(adapter, "handoff_task", args)
        assert not error, result
        assert result["status"] == "On Hold" and not result["hub_state"]["active"]
        expected = ["transition", "comment"]
        if comment_failure == "reject":
            expected.append("comment")
        assert writes == expected
        assert _mcp_call(adapter, "handoff_task", args)[0]
        assert writes == expected
        assert releases == 1


def test_changed_completion_stops_before_any_extra_jira_write(store, monkeypatch):
    tracker = FakeJiraTracker()
    parent = tracker.create_issue(project_key=_project(), summary="Parent")
    hub = TaskHubService(tracker, store)
    cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False, knowgate_default_tenant="personal", knowgate_default_user="owner_demo")
    adapter = create_app(cfg, task_hub=hub, serve_http=False).state.mcp_adapter
    claim = {"task_key": parent.key, "device": "fixture", "agent": "codex", "lease_id": str(uuid4())}
    assert not _mcp_call(adapter, "claim_task", claim)[0]
    args = {**claim, "summary": "Done", "followups": [{"title": "A"}]}
    add = tracker.add_comment

    def lose_response(*args):
        add(*args)
        raise httpx.ReadTimeout("Stored Jira comment")

    with monkeypatch.context() as patch:
        patch.setattr(tracker, "add_comment", lose_response)
        assert _mcp_call(adapter, "complete_task", args)[0]
    before = {key: issue.model_copy(deep=True) for key, issue in tracker.issues.items()}
    links = list(tracker.links)
    held = store.get_state("personal", parent.key)

    def unexpected(*args, **kwargs):
        pytest.fail("Retried completion performed another Jira write")

    with monkeypatch.context() as patch:
        for method in ("create_issue", "link_issues", "transition_issue", "add_comment"):
            patch.setattr(tracker, method, unexpected)
        assert _mcp_call(adapter, "complete_task", {**args, "followups": [{"title": "B"}]})[0]
        assert tracker.issues == before and tracker.links == links
        assert store.get_state("personal", parent.key) == held
        error, receipt = _mcp_call(adapter, "complete_task", args)
        assert not error, receipt
    keys = [item["key"] for item in receipt["followups_existing"]]
    assert keys == [key for key in before if key != parent.key]
    assert parent.comments[-1].body.endswith(f"Follow-ups: {keys[0]}")
    assert store.get_state("personal", parent.key).completion.followups == receipt["followups_existing"]
    assert tracker.issues == before and tracker.links == links


@pytest.mark.parametrize("uncertain_category", ["indeterminate", None])
def test_completion_recovery_requires_current_done_category(store, uncertain_category, monkeypatch):
    key = f"{_project()}-1"
    status = "In Progress"
    category = "indeterminate"
    writes = []
    comments = []

    def route(request):
        nonlocal status, category
        path = request.url.path
        if path.endswith("/transitions"):
            if request.method == "GET":
                transitions = [{"name": "Done", "id": "12", "to": {"name": "Resolved"}}] if status == "In Progress" else []
                return httpx.Response(200, json={"transitions": transitions})
            assert status == "In Progress"
            assert json.loads(request.content)["transition"]["id"] == "12"
            writes.append("transition")
            status, category = "Resolved", "done"
            return httpx.Response(204)
        if path.endswith("/comment"):
            body = json.loads(request.content)
            comments.append(body)
            writes.append("comment")
            if "TaskHub Completed" in str(body):
                raise httpx.ReadTimeout("Stored completion comment")
            return httpx.Response(201, json={})
        assert request.method == "GET" and path.endswith(f"/issue/{key}")
        status_fields = {"name": status}
        if category is not None:
            status_fields["statusCategory"] = {"key": category}
        return httpx.Response(200, json={"key": key, "fields": {
            "summary": "Fixture", "status": status_fields, "comment": {"comments": comments},
        }})

    with httpx.Client(transport=httpx.MockTransport(route)) as transport:
        hub = TaskHubService(JiraClient("https://jira.invalid", "fixture", "fixture", client=transport), store)
        cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False,
                       knowgate_default_tenant="personal", knowgate_default_user="owner_demo",
                       knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic")
        app = create_app(cfg, task_hub=hub, serve_http=False)
        hub.knowledge_service = app.state.knowledge_service
        adapter = app.state.mcp_adapter
        claim = {"task_key": key, "device": "fixture", "agent": "codex", "lease_id": str(uuid4())}
        assert not _mcp_call(adapter, "claim_task", claim)[0]
        args = {**claim, "summary": "Verified"}
        error, result = _mcp_call(adapter, "complete_task", args)
        assert error and "identical inputs" in result
        assert writes == ["comment", "transition", "comment"]
        held = store.get_state("personal", key)
        assert held.completion is None and str(held.lease_id) == claim["lease_id"]

        local_writes = []
        for owner, method in ((store, "record_creation"), (store, "complete"), (hub, "_index_completed_worklog")):
            def measured(*args, original=getattr(owner, method), action=method, **kwargs):
                local_writes.append(action)
                return original(*args, **kwargs)
            monkeypatch.setattr(owner, method, measured)

        category = uncertain_category
        error, result = _mcp_call(adapter, "complete_task", args)
        assert error and "current Jira status as completed" in result
        assert writes == ["comment", "transition", "comment"] and not local_writes
        assert store.get_state("personal", key) == held

        category = "done"
        error, completed = _mcp_call(adapter, "complete_task", args)
        assert not error, completed
        assert completed["completed"] and completed["completion"]["current"]
        assert completed["knowledge_indexed"]
        assert not completed["hub_state"]["active"]
        error, context = _mcp_call(adapter, "get_task_context", {"task_key": key, "include_knowledge": False})
        assert not error and context["task"]["completion"] == completed["completion"]
        error, replayed = _mcp_call(adapter, "complete_task", args)
        assert not error and replayed["replayed"]
        assert replayed["knowledge_document_id"] == completed["knowledge_document_id"]
        assert writes == ["comment", "transition", "comment"]
        assert local_writes == ["record_creation", "complete", "_index_completed_worklog"]
