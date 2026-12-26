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
