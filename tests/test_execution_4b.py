"""실행 사이클을 끝까지 돌리는 검증: 한 작업의 정상 흐름, 증거 관문, 기본값의 호환성.

원장, Task Hub, 러너, 가드, 업무 기록은 실제 것이고 비특권 앱 롤로 PostgreSQL 16을 쓴다(tests/cycle_harness.py).
Jira는 HTTP 경계의 대역이고 외부 호출은 세기만 한다. 4b의 세 고정 시험은 이름을 바꾸거나 매개변수를 달지 않는다.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import hub_pg
import pytest
from cycle_harness import BASE, HEAD, External, Process, Task, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from cycle_pg import LEDGER, apply_migrations
from fastapi.testclient import TestClient
from test_execution_2e import KEY_HEX, answer, bound, finish, step, work
from test_execution_x2 import PATH as NHI_PATH
from test_execution_x2 import TENANT as NHI_TENANT
from test_execution_x2 import bearer, nhi_settings, rustsso, rustsso_server  # noqa: F401 - fixture를 포함한다
from test_status_page import _base_settings
from test_task_hub import OWNER, _mcp_call

import knowgate.api.app as app_module
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.tasks.breaker import Failure
from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.cycle import DriftInput, ExecutionCycle, StepFailed
from knowgate.tasks.cycle_types import CycleOutcome, FaultCode
from knowgate.tasks.execution_store import ExecutionError
from knowgate.tasks.models import CompletionVerification
from knowgate.tasks.runner import RunnerRefused

COMPLETED, WAITING, HELD, STOPPED, REPLAYED = CycleOutcome  # 선언한 순서
ON = {"execution_mode": "enforce", "execution_signing_key": KEY_HEX, "execution_cycle_enabled": True}
PUSH = {"target": "org/app@wip", "payload": {"branch": "wip"}}
PROD = {"target": "org/app@prod", "approval_head": HEAD}
LEDGER_NAMES = ("nodes", "path_locks", "evidence", "decisions", "effects")
CONTROL_NAMES = ("jira_intents", "faults")
CALLER_REPORT = CompletionVerification(result="passed", check="pytest", references=["said by the caller"])


def timeout() -> StepFailed:
    return StepFailed(Failure(FaultCode.TIMEOUT, retry_safe=True))


def phases(world: World, key: str) -> list[str]:  # noqa: F811
    """Jira에 쓰겠다고 예약한 단계. 이 행은 계획 자체에 달려 있어 하니스의 `rows`와 `ledger`에는 나오지 않는다."""
    return [row["phase"] for row in world.query("SELECT phase FROM public.task_execution_jira_intents WHERE task_key = %s ORDER BY 1", key)]


def lease_of(world: World, key: str) -> Any:  # noqa: F811
    [row] = world.query("SELECT lease_id, completion FROM public.task_hub_state WHERE task_key = %s", key)
    assert row["completion"] is None
    return row["lease_id"]


# 4G


def recording(world: World) -> Process:  # noqa: F811
    """업무 기록까지 실제로 남기는 프로세스. 기록은 문서로 저장되므로 행을 세면 몇 번 남겼는지 안다."""
    process = world.process()
    process.hub.knowledge_service = KnowledgeService(
        process.repo, app_module.MarkdownFileConnector(), DeterministicEmbeddingAdapter(), None,  # type: ignore[arg-type]
    )
    return process


def worklogs(world: World) -> list[dict[str, Any]]:  # noqa: F811
    return world.query("SELECT id, title, status, doc_version FROM public.documents WHERE source_type = 'task_hub_worklog'")


def test_golden_cycle(world: World) -> None:  # noqa: F811
    """안전한 실패와 재시도, 승인 대기와 사용자의 답, 문서 표시 갱신, 잃어버린 댓글 응답과 대조, 완료 하나, 회고 후보."""
    if admin := os.getenv(hub_pg.ADMIN_ENV) if not os.getenv(hub_pg.DSN_ENV) else None:
        apply_migrations(admin, world.dsn, "014_second_brain_search.sql")  # 업무 기록 문서의 태그 열
    push, deploy = External(), External()
    first = recording(world)
    task = world.task(
        first, (step("n1", "private_push"), PUSH | {"call": push}),
        (step("n2", "deploy", depends_on=("n1",)), PROD | {"call": deploy}),
        effects={"n1": ("private_remote",), "n2": ("production_change",)},
    )
    task.steps["n1"].acts, task.approve = [timeout()], None
    document = world.document()
    task.extra["drift"] = (DriftInput("eng", document, world.observe, apply=True),)
    show = "SELECT * FROM public.documents WHERE id = %s"
    [written] = world.query(show, document)

    # 첫 시도는 실패하고 둘째가 통과한다. 보호된 일은 사용자의 답을 기다린다.
    waiting = first.run(task)
    assert (waiting.status, waiting.reason, waiting.node_id) == (WAITING, "awaiting_decision", "n2"), waiting
    assert world.nodes() == {"n1": ("done", 2), "n2": ("blocked", 0)} and [grant.attempt for grant in task.steps["n1"].grants] == [1, 2]
    assert [(row["node_id"], row["seq"], row["attempt"], row["severity"], row["code"]) for row in world.rows("faults")] == [
        ("n1", 1, 1, "P1", "timeout")]
    assert (len(push.sent), deploy.sent, task.steps["n2"].grants, world.rows("decisions")) == (1, [], [], [])
    assert [(wait.task_key, wait.node_id) for wait in waiting.waits] == [(task.key, "n2")] and waiting.candidates == ()

    # 문서는 코드가 바뀌었다는 표시만 앞으로 간다. 사람이 확인한 커밋과 내용은 그대로다.
    [marked] = world.query(show, document)
    changed = {name for name in written if written[name] != marked[name]}
    assert [note.outcome for note in waiting.drift] == ["refreshed"] and {"latest_code_sha", "drift_status"} <= changed
    assert (marked["latest_code_sha"], marked["drift_status"]) == (HEAD, "stale_suspected")
    assert not changed & {"title", "doc_version", "status", "verified_commit_sha", "linked_paths", "raw_content", "allowed_roles"}

    # 사용자의 것이 아닌 답은 아무것도 열지 않는다.
    task.approve = answer(source="jira_comment")
    forged = first.run(task)
    assert (forged.status, forged.reason) == (HELD, "decision_rejected"), forged
    assert (deploy.sent, task.steps["n2"].grants, world.rows("decisions")) == ([], [], [])

    # 다른 프로세스가 사용자의 답으로 이어 간다. 댓글은 달렸지만 그 응답도, 다시 읽은 결과도 받지 못한다.
    task.approve = answer()
    second = recording(world)

    def lost() -> None:
        world.jira.down = True
        raise httpx.ReadTimeout("the answer was lost")

    world.jira.hooks["after_comment"] = lost
    unsure = second.run(task)
    assert (unsure.status, unsure.reason) == (HELD, "jira_unavailable"), unsure
    assert {(asked.action, asked.target, asked.head_sha) for asked in task.asked} == {("deploy", "org/app@prod", HEAD)}
    [decision] = world.rows("decisions")
    assert decision["consumed_at"] is not None and (decision["node_id"], decision["target"]) == ("n2", "org/app@prod")
    assert (len(push.sent), len(deploy.sent)) == (1, 1) and world.nodes() == {"n1": ("done", 2), "n2": ("done", 1)}
    assert lease_of(world, task.key) == task.claim.hub_lease_id and worklogs(world) == [] and unsure.candidates == ()

    # 세 번째 프로세스가 Jira를 대조해 끝낸다. 이미 나간 것은 다시 보내지 않는다.
    world.jira.down = False
    third = recording(world)
    done = third.run(task)
    assert (done.status, done.reason) == (COMPLETED, "completed"), done
    assert done.task["completion"]["asserted_by"] == "trusted_evidence" and done.task["knowledge_indexed"] is True
    assert (done.counts.nodes.done, done.counts.unconfirmed_effects, done.counts.open_stops, done.waits) == (2, 0, 0, ())
    assert {kind: world.jira.writes[kind] for kind in ("create", "move", "comment")} == {"create": 1, "move": 1, "comment": 1}
    assert {key: issue["status"] for key, issue in world.jira.issues.items()} == {task.key: "완료"}
    assert {row["status"] for row in world.rows("effects")} == {"confirmed"} and len(world.rows("effects")) == 2
    assert phases(world, task.key) == ["comment", "move"] and len(worklogs(world)) == 1
    assert "recovered" in {found.kind for found in done.candidates} and all(found.review_required for found in done.candidates)

    # 똑같이 다시 부르면 외부 호출, 새 티켓, 업무 기록, 원장, Jira 어느 것도 늘지 않는다.
    def counted() -> tuple[Any, ...]:
        calls = len(push.sent), len(deploy.sent), len(task.verifier.seen), len(task.asked), *(len(one.grants) for one in task.steps.values())
        return calls, phases(world, task.key), worklogs(world), world.query(show, document), world.ledger()

    before = counted()
    for process in (first, second, third, recording(world)):
        again = process.run(task)
        assert (again.status, again.task["replayed"]) == (REPLAYED, True), again
        assert again.task["completion"] == done.task["completion"] and again.candidates == done.candidates
        assert process.hub.complete_task(task.owner, task.completion)["replayed"]
    assert counted() == before


# 4H


def watch(world: World, act: Callable[[], None]) -> tuple[DriftInput, ...]:  # noqa: F811
    """통과 증거가 원장에 남은 뒤, 외부 효과가 나가기 전에 한 번 `act`를 한다. 문서를 살피는 때가 바로 그 사이다."""
    pending = [act]

    def observe(run: Any, known: Any) -> Any:
        if world.rows("evidence", run.task_key) and pending:
            pending.pop()()
        return world.observe(run, known)

    return (DriftInput("eng", world.document(), observe),)


def after_the_work(world: World, task: Task, act: Callable[[], None]) -> None:  # noqa: F811
    """노드가 모두 끝난 뒤, 완료 관문이 묻기 전에 한 번 `act`를 한다."""
    read, pending = world.jira.client.get_issue, [act]

    def get_issue(key: str) -> Any:
        if pending and {status for status, _ in world.nodes(task.key).values()} == {"done"}:
            pending.pop()()
        return read(key)

    world.jira.client.get_issue = get_issue  # type: ignore[method-assign]


def late_failure(world: World, key: str) -> None:  # noqa: F811
    """다른 신뢰된 검증기가 같은 시도와 커밋에 대해 뒤늦게 실패를 알린다."""
    [passed] = world.rows("evidence", key)
    terms = {name: passed[name] for name in ("attempt", "lease_id", "base_sha", "head_sha", "contract_digest", "policy_digest", "artifact_digest")}
    world.process(cycle=False).runner.store.record_evidence(
        world.tenant, key, passed["node_id"], **terms, verifier="ci:late", run_id="late-run", source="trusted_ci", result="fail")


def closed(world: World, process: Process, task: Task, *, sent: int = 0) -> None:  # noqa: F811
    """외부 효과도 완료도 열리지 않았고 선점은 그대로다. Task Hub를 직접 불러도 마찬가지다."""
    push = task.nodes["n1"].call
    for complete in (process.hub.complete_task, process.runner.complete_task):
        with pytest.raises(CompletionRefused):
            complete(task.owner, task.completion.model_copy(update={"verification": CALLER_REPORT}))
    assert len(push.sent) == len(world.rows("effects", task.key)) == sent  # type: ignore[union-attr]
    assert world.jira.issues[task.key]["status"] == "진행 중" and phases(world, task.key) == []
    assert lease_of(world, task.key) == task.claim.hub_lease_id


def pushing(world: World, process: Process, **extra: Any) -> Task:  # noqa: F811
    return world.task(process, (step("n1", "private_push"), PUSH | {"call": External()}), effects={"n1": ("private_remote",)}, **extra)


def test_evidence_gate(world: World) -> None:  # noqa: F811
    process = world.process()

    # 호출자의 말뿐이거나, 격리되지 않았거나, 다른 커밋이거나, 보고서와 맞지 않는 결과는 원장에 들어가지도 못한다.
    for change in (
        lambda found: CALLER_REPORT,
        lambda found: replace(found, manifest=found.manifest | {"isolated": False}),
        lambda found: replace(found, manifest=found.manifest | {"head_sha": BASE}),
        lambda found: replace(found, manifest=found.manifest | {"base_sha": HEAD}),
        lambda found: replace(found, manifest=found.manifest | {"repo": "org/other"}),
        lambda found: replace(found, manifest=found.manifest | {"check_name": "lint"}),
        lambda found: replace(found, report=found.report + b"\n"),
    ):
        task = pushing(world, process)
        task.verifier.change = change
        result = process.run(task)
        assert (result.status, result.reason) == (STOPPED, "integrity"), result
        assert world.rows("evidence", task.key) == [] and world.nodes(task.key) == {"n1": ("failed", 1)}
        closed(world, process, task)

    # 구현자가 스스로 검증한 결과도 증거가 아니다.
    own = pushing(world, process, holder="local:sandbox-1")
    assert (result := process.run(own)).status is HELD, result
    assert world.rows("evidence", own.key) == []
    closed(world, process, own)
    world.expire(own.key)  # 쥐고 있던 경로를 놓는다

    # 통과한 뒤라도 외부로 나가기 전에 실패가 도착하거나 정책이 바뀌면 멈춘다. 새 시도의 새 증거만 연다.
    for reason in ("effect_blocked", "guard_refused"):
        host = world.process()
        task = pushing(world, host)
        act = (lambda key=task.key: late_failure(world, key)) if reason == "effect_blocked" else (lambda one=host: one.runner.kill("payment"))
        task.extra["drift"] = watch(world, act)
        result = host.run(task)
        assert (result.status, result.reason, result.node_id) == (HELD, reason, "n1"), result
        assert "pass" in {row["result"] for row in world.rows("evidence", task.key)} and world.nodes(task.key) == {"n1": ("running", 1)}
        closed(world, host, task)
        world.expire(task.key)
        later = world.process()
        if reason == "guard_refused":
            later.runner.kill("payment")
        opened(world, later, task, attempt=2)

    # 일이 다 끝난 뒤에도 완료 관문은 다시 묻는다. 늦은 실패는 그 시도를 끝까지 닫아 둔다.
    host = world.process()
    late = pushing(world, host)
    after_the_work(world, late, lambda: late_failure(world, late.key))
    for one in (host, world.process()):
        assert ((result := one.run(late)).status, result.reason) == (HELD, "gate_refused"), result
        closed(world, one, late, sent=1)

    # 바뀐 정책도 완료를 닫는다. 검증이 이루어진 그 정책으로 묻는 프로세스에는 같은 증거가 다시 유효하다.
    host = world.process()
    changed = pushing(world, host)
    after_the_work(world, changed, lambda: host.runner.kill("payment"))
    assert ((result := host.run(changed)).status, result.reason) == (HELD, "gate_refused"), result
    closed(world, host, changed, sent=1)
    opened(world, world.process(), changed, attempt=1)


def opened(world: World, process: Process, task: Task, *, attempt: int) -> None:  # noqa: F811
    """올바른 격리 검증이 정확히 그 시도의 효과와 완료를 열었다."""
    done = process.run(task)
    assert done.status is COMPLETED, done
    assert world.nodes(task.key) == {"n1": ("done", attempt)} and task.steps["n1"].grants[-1].attempt == attempt
    lease = task.steps["n1"].grants[-1].lease_id
    [used] = [row for row in world.rows("evidence", task.key) if row["attempt"] == attempt]
    [effect] = world.rows("effects", task.key)
    assert (used["result"], used["source"], used["lease_id"], used["head_sha"]) == ("pass", "trusted_isolated_verifier", lease, HEAD)
    assert (effect["status"], effect["lease_id"], effect["target_version"]) == ("confirmed", lease, HEAD)
    assert len(task.nodes["n1"].call.sent) == 1  # type: ignore[union-attr]
    [state] = world.query("SELECT completion, lease_id FROM public.task_hub_state WHERE task_key = %s", task.key)
    trusted = state["completion"]["verification"]
    assert trusted["evidence_digests"] == [used["evidence_digest"]] and trusted["nodes"] == {f"{task.key}/n1": HEAD}
    assert state["lease_id"] is None and world.jira.issues[task.key]["status"] == "완료"


def test_a_failed_check_is_not_run_again_until_it_passes(world: World) -> None:  # noqa: F811
    """한 번 실패한 뒤로는 통과할 검증기다. 그래도 다시 묻지 않는다."""
    process = world.process()
    task = pushing(world, process)
    task.verifier.failures = [1]
    for one in (process, world.process()):
        assert one.run(task).status is STOPPED
    assert [row["result"] for row in world.rows("evidence", task.key)] == ["fail"] and len(task.verifier.seen) == 1
    closed(world, process, task)


# 4I


def rows_of(world: World, *names: str) -> dict[str, list[dict[str, Any]]]:  # noqa: F811
    return {name: world.query(f"SELECT * FROM public.task_execution_{name}") for name in names}


def running_app(world: World, monkeypatch: pytest.MonkeyPatch, **given: Any) -> Any:  # noqa: F811
    """실제 create_app. 문서와 Task Hub 모두 이 PostgreSQL에 있고 Jira만 대역이다."""
    monkeypatch.setattr(app_module, "JiraClient", lambda **_: world.jira.client)
    app = create_app(_base_settings(
        knowgate_storage_backend="postgres", knowgate_database_url=world.dsn, knowgate_task_hub_enabled=True,
        knowgate_jira_default_project=world.project, knowgate_jira_base_url="https://jira.invalid", knowgate_jira_email="fixture",
        knowgate_jira_api_token="fixture", **given,
    ))
    world.repos.append(app.state.repo)
    return app


def surface(app: Any) -> tuple[Any, ...]:
    adapter = app.state.mcp_adapter
    listed = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    return app.openapi(), [route.path for route in app.routes], listed, adapter.tools_hash


def ordinary(app: Any) -> str:
    """원장이 모르는 티켓 하나를 MCP로 만들고 선점하고 끝낸다. 계획도 증거도 요구받지 않는다."""
    adapter = app.state.mcp_adapter
    error, made = _mcp_call(adapter, "create_task", {"title": "Plain work", "area": "oss"})
    assert not error, made
    key = made["task"]["key"]
    claim = {"task_key": key, "device": "fixture", "agent": "codex", "lease_id": str(uuid4())}
    assert not _mcp_call(adapter, "claim_task", claim)[0]
    error, done = _mcp_call(adapter, "complete_task", claim | {"summary": "Done"})
    assert not error and done["completion"]["asserted_by"] == "caller", done
    assert _mcp_call(adapter, "complete_task", claim | {"summary": "Done"})[1]["replayed"]
    return key


def test_default_compat(world: World, monkeypatch: pytest.MonkeyPatch, rustsso: Any) -> None:  # noqa: F811
    for name in ("EXECUTION_CYCLE_ENABLED", "EXECUTION_MODE", "EXECUTION_SIGNING_KEY", "AGENT_NHI_READ_ENABLED"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv("KNOWGATE_" + name, raising=False)
    cfg = Settings(_env_file=None)
    assert (cfg.execution_mode, cfg.execution_cycle_enabled, cfg.agent_nhi_read_enabled) == ("off", False, False)

    # 꺼짐과 관찰: 공개된 API와 도구가 같고, 보통 티켓은 전처럼 끝나고, 원장에는 한 줄도 생기지 않는다.
    world.owner = OWNER
    off, observing = running_app(world, monkeypatch), running_app(world, monkeypatch, execution_mode="observe")
    assert off.state.execution_runner is None and observing.state.execution_runner.mode == "observe"
    assert surface(off) == surface(observing)
    paths, tools = off.openapi()["paths"], {tool["name"] for tool in surface(off)[2]["result"]["tools"]}
    assert not [path for path in paths if "execution" in path or "cycle" in path or "agent-read" in path]
    assert {"list_tasks", "get_task_context", "create_task", "claim_task", "handoff_task", "complete_task"} <= tools
    assert not [name for name in tools if "execution" in name or "cycle" in name or "node" in name]
    for app in (off, observing):
        assert not hasattr(app.state, "execution_cycle_runner") and not hasattr(app.state, "execution_cycle")
        assert TestClient(app).post(NHI_PATH, headers=bearer(), json={}).status_code == 404
        assert world.jira.issues[ordinary(app)]["status"] == "완료"
    observer = observing.state.execution_runner
    plan = replace(bound(world.tenant, step("n1", "deploy")), task_key=f"{world.project}-1")
    assert observer.observe(plan).differences and observer.observations
    with pytest.raises(RunnerRefused, match="only observes"):
        observer.register(plan)
    silent = {name: [] for name in LEDGER_NAMES + CONTROL_NAMES}
    assert rows_of(world, *silent) == silent and rustsso.seen == []

    # 사이클을 켜도 공개된 API와 도구는 늘지 않고, 계획이 없는 티켓은 보통 경로로 끝난다.
    on = running_app(world, monkeypatch, **ON)
    assert surface(on) == surface(off)
    assert world.jira.issues[ordinary(on)]["status"] == "완료" and rows_of(world, *silent) == silent

    # 사이클만 끈 러너: 038의 관리 대상 완료는 되지만 041에는 아무것도 적지 않는다. 041이 아예 없어도 같다.
    managed_without_a_cycle(world)
    assert rows_of(world, *CONTROL_NAMES) == {name: [] for name in CONTROL_NAMES}
    managed_without_041()

    nhi_only_reads(world, monkeypatch, rustsso)


def managed_without_a_cycle(world: World) -> Process:  # noqa: F811
    process = world.process(cycle=False)
    task, plain = world.task(process), world.task(process)
    process.runner.register(task.plan)
    with pytest.raises(CompletionRefused):
        process.hub.complete_task(task.owner, task.completion)
    finish(process.runner, task.plan, work(process.runner, task.plan, "n1"))
    done = process.hub.complete_task(task.owner, task.completion)
    assert done["completion"]["asserted_by"] == "trusted_evidence" and world.jira.issues[task.key]["status"] == "완료"
    assert process.hub.complete_task(task.owner, task.completion)["replayed"] and process.runner._guard is None
    done = process.hub.complete_task(plain.owner, plain.completion)  # 노드가 없는 티켓은 관리 대상이 아니다
    assert done["completion"]["asserted_by"] == "caller" and world.nodes(plain.key) == {}
    return process


def managed_without_041() -> None:
    """038까지만 적용한 데이터베이스. 사이클을 쓰지 않으면 041이 필요 없고, 사이클은 041 없이 켜지지 않는다."""
    if not (admin := os.getenv(hub_pg.ADMIN_ENV)):
        hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin) as dsn:
        apply_migrations(admin, dsn, LEDGER)
        old = World(dsn)
        try:
            assert old.query("SELECT to_regclass('public.task_execution_faults') AS found") == [{"found": None}]
            process = managed_without_a_cycle(old)
            with pytest.raises(ExecutionError, match="041"):
                process.runner.enable_cycle(SimpleNamespace(check=lambda *_, **__: None))
            with pytest.raises(RuntimeError, match="038 and 041"):
                ExecutionCycle(process.runner, process.hub, process.repo, tenant_id=old.tenant, projects=[old.project])
            assert process.runner._guard is None and "complete_task" not in vars(process.hub)
        finally:
            for repo in old.repos:
                repo.close()


def nhi_only_reads(world: World, monkeypatch: pytest.MonkeyPatch, rustsso: Any) -> None:  # noqa: F811
    """사이클과 함께 켜도 NHI 신원은 목록만 읽는다. 기다리는 승인도, 선점도, 원장도 건드리지 못한다."""
    monkeypatch.setattr(app_module, "JiraClient", lambda **_: world.jira.client)
    app = create_app(nhi_settings(
        rustsso, **ON, knowgate_storage_backend="postgres", knowgate_database_url=world.dsn, knowgate_task_hub_enabled=True,
        knowgate_jira_default_project=world.project, knowgate_jira_base_url="https://jira.invalid", knowgate_jira_email="fixture",
        knowgate_jira_api_token="fixture",
    ))
    cycle = app.state.execution_cycle_runner
    world.repos.append(cycle.repo)
    world.owner = Principal(user_id=OWNER.user_id, roles=[], tenant_id=NHI_TENANT, workspace_id="main")
    process = Process(cycle.repo, cycle.hub, cycle.runner, cycle)
    deploy = External()
    task = world.task(process, (step("n1", "deploy"), PROD | {"call": deploy}))
    task.approve = None
    assert process.run(task).status is WAITING
    # Jira 대역의 검색은 라벨만 안다. 프로젝트 전체 목록은 이슈를 하나씩 읽어 돌려준다.
    monkeypatch.setattr(world.jira.client, "search_issues", lambda *_, **__: [world.jira.client.get_issue(key) for key in world.jira.issues])
    before, client = world.ledger(), TestClient(app)
    listed = client.post(NHI_PATH, headers=bearer(), json={})
    assert listed.status_code == 200 and task.key in listed.text, listed.text
    for tool in ("claim_task", "handoff_task", "complete_task", "create_task", "run_once", "issue_decision"):
        refused = client.post(NHI_PATH.replace("list_tasks", tool), headers=bearer(), json={"task_key": task.key})
        assert refused.status_code in (403, 404) and task.key not in refused.text
    assert world.ledger() == before and deploy.sent == phases(world, task.key) == []
