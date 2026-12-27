"""실행 사이클(tasks/cycle.py)의 조립 계약: 기본 꺼짐, 전제가 빠지면 기동 거부, 상태 화면·승인함 연결, run_once의 순서.

장애·재시작·정지·드리프트의 깊은 경우는 이 하니스(tests/cycle_harness.py)를 쓰는 뒤 모듈이 맡는다. 여기서는 각 단계가
실제 부품에 연결돼 있고, 끝난 일을 되풀이하지 않는지만 본다. Jira와 검증기 말고는 모두 실제 것이다.
"""

from __future__ import annotations

import os
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import hub_pg
import psycopg
import pytest
from cycle_harness import BASE, HEAD, External, Process, Verifier, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError
from test_execution_2e import APP, KEY, KEY_HEX, answer, step
from test_execution_3c import PATH, access  # noqa: F401 - access는 fixture다
from test_status_page import _base_settings
from test_task_hub import OWNER, _mcp_call

import knowgate.api.app as app_module
from knowgate.adapters.storage.postgres_repo import PrivilegedDatabaseRoleError
from knowgate.api.app import create_app
from knowgate.approvals import inbox as inbox_module
from knowgate.config import ExecutionConfigError, Settings
from knowgate.status.execution import ExecutionReadPort
from knowgate.tasks import InMemoryTaskStateStore, PostgresTaskStateStore, TaskHubService
from knowgate.tasks import cycle as cycle_module
from knowgate.tasks.breaker import FOLLOWUP_NODE, Failure, FollowupAuthority, followup_request
from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.cycle import DriftInput, ExecutionCycle, StepFailed
from knowgate.tasks.cycle_types import CycleOutcome, FaultCode, FollowupOutcome
from knowgate.tasks.dispatch import AwaitingDecision
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.runner import ExecutionRunner

ON = {"execution_mode": "enforce", "execution_signing_key": KEY_HEX, "execution_cycle_enabled": True}
COMPLETED, WAITING, HELD, STOPPED, REPLAYED = CycleOutcome  # 선언한 순서
TIMEOUT = StepFailed(Failure(FaultCode.TIMEOUT, retry_safe=True))
PUSH = {"target": "org/app@wip", "payload": {"branch": "wip"}}


# 꺼짐


def test_off_is_the_default_and_changes_nothing(access: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    for name in ("EXECUTION_CYCLE_ENABLED", "KNOWGATE_EXECUTION_CYCLE_ENABLED", "EXECUTION_MODE", "KNOWGATE_EXECUTION_MODE"):
        monkeypatch.delenv(name, raising=False)
    assert Settings(_env_file=None).execution_cycle_enabled is False
    given, verifier = {"knowgate_status_page_enabled": True}, access.verifier()
    default = create_app(_base_settings(**given), status_verifier=verifier)
    monkeypatch.setattr(app_module.ExecutionCycle, "from_settings", lambda *_: None)
    absent = create_app(_base_settings(**given), status_verifier=verifier)
    for app in (default, absent):
        assert not hasattr(app.state, "execution_cycle") and not hasattr(app.state, "execution_cycle_runner")
        assert app.state.execution_runner is None and PATH not in [route.path for route in app.routes]
        assert [route.path for route in app.routes] == [route.path for route in absent.routes] and app.openapi() == absent.openapi()
        assert TestClient(app).get(PATH, headers=access.headers()).status_code == 404


def test_off_leaves_the_runner_and_the_hub_as_they_were(world: World) -> None:  # noqa: F811
    process = world.process(cycle=False)
    cfg = Settings(_env_file=None, execution_mode="enforce", execution_signing_key=KEY_HEX)
    assert ExecutionCycle.from_settings(cfg, process.repo, process.runner, process.hub) is None
    assert process.runner._guard is None and "complete_task" not in vars(process.hub)


# 켰을 때의 기동 거부


@pytest.mark.parametrize("name", ["EXECUTION_CYCLE_ENABLED", "KNOWGATE_EXECUTION_CYCLE_ENABLED"])
@pytest.mark.parametrize("mode", ["off", "observe", "enforce"])
def test_settings_refuse_a_cycle_without_enforce_and_its_key(monkeypatch: pytest.MonkeyPatch, name: str, mode: str) -> None:
    monkeypatch.setenv(name, "true")
    monkeypatch.setenv("EXECUTION_MODE", mode)
    monkeypatch.delenv("EXECUTION_SIGNING_KEY", raising=False)
    with pytest.raises((ExecutionConfigError, ValidationError), match="EXECUTION_MODE=enforce"):
        Settings(_env_file=None)
    if mode == "enforce":
        monkeypatch.setenv("EXECUTION_SIGNING_KEY", KEY_HEX)
        assert Settings(_env_file=None).execution_cycle_enabled is True


def test_app_refuses_to_start_without_postgres_or_with_another_database(world: World) -> None:  # noqa: F811
    with pytest.raises(RuntimeError, match="PostgreSQL execution ledger"):
        create_app(Settings(_env_file=None, **APP | ON), serve_http=False)
    injected = world.process(cycle=False).hub  # 앱의 문서 저장소는 메모리이고 원장만 PostgreSQL이다
    with pytest.raises(RuntimeError, match="one PostgreSQL repository"):
        create_app(Settings(_env_file=None, **APP | ON), task_hub=injected, serve_http=False)
    postgres = APP | ON | {"knowgate_storage_backend": "postgres", "knowgate_database_url": world.dsn}
    with pytest.raises(RuntimeError, match="needs the Task Hub"):
        create_app(Settings(_env_file=None, **postgres), serve_http=False)


def test_each_missing_prerequisite_is_refused(world: World, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    good = world.process(cycle=False)
    state = PostgresTaskStateStore(good.repo)

    def refused(match: str, **changes: Any) -> None:
        given = {"runner": good.runner, "hub": good.hub, "repo": good.repo, "tenant_id": world.tenant, "projects": [world.project]}
        with pytest.raises(RuntimeError, match=match):
            ExecutionCycle(**given | changes)
        assert good.runner._guard is None and "complete_task" not in vars(good.hub)

    refused("enforce mode", runner=None)
    refused("enforce mode", runner=ExecutionRunner(good.runner.store, mode="observe", signing_key=KEY))
    refused("Task Hub", hub=None)
    refused("one PostgreSQL repository", hub=TaskHubService(world.jira.client, InMemoryTaskStateStore()))
    refused("one PostgreSQL repository", repo=world.open())  # 같은 데이터베이스라도 저장소가 다르면 한 트랜잭션이 아니다
    refused("one PostgreSQL repository", runner=ExecutionRunner(PostgresExecutionStore(world.open()), mode="enforce", signing_key=KEY))
    refused("attached", hub=TaskHubService(world.jira.client, state))
    with monkeypatch.context() as patch:
        patch.setattr(ExecutionRunner, "enable_cycle", lambda *_, **__: None)
        refused("guard on the runner")


def admin(world: World) -> psycopg.Connection[Any]:  # noqa: F811
    if not (url := os.getenv(hub_pg.ADMIN_ENV)):
        pytest.skip("needs the administrator of the disposable database")
    return psycopg.connect(make_conninfo(url, dbname=conninfo_to_dict(world.dsn)["dbname"]), autocommit=True)


@pytest.mark.parametrize(("change", "undo"), [
    ("REVOKE INSERT ON public.task_execution_faults FROM knowgate_app", "GRANT INSERT ON public.task_execution_faults TO knowgate_app"),
    ("GRANT DELETE ON public.task_execution_faults TO knowgate_app", "REVOKE DELETE ON public.task_execution_faults FROM knowgate_app"),
    ("GRANT UPDATE ON public.task_execution_jira_intents TO knowgate_app", "REVOKE UPDATE ON public.task_execution_jira_intents FROM knowgate_app"),
    ("REVOKE UPDATE ON public.documents FROM knowgate_app", "GRANT UPDATE ON public.documents TO knowgate_app"),
    ("ALTER TABLE public.task_hub_state RENAME worklog_attempt TO hidden", "ALTER TABLE public.task_hub_state RENAME hidden TO worklog_attempt"),
    ("ALTER TABLE public.task_hub_create_requests RENAME jira_context TO hidden",
     "ALTER TABLE public.task_hub_create_requests RENAME hidden TO jira_context"),
    ("ALTER TABLE public.task_execution_jira_intents RENAME TO hidden", "ALTER TABLE public.hidden RENAME TO task_execution_jira_intents"),
])
def test_a_wrong_schema_or_privilege_is_refused(world: World, change: str, undo: str) -> None:  # noqa: F811
    with admin(world) as conn:
        conn.execute(change)
        try:
            with pytest.raises(RuntimeError, match="038 and 041"):
                world.process()
        finally:
            conn.execute(undo)
    assert world.process().cycle is not None


def test_a_role_that_bypasses_rls_is_refused(world: World) -> None:  # noqa: F811
    with admin(world) as conn:
        world.dsn = make_conninfo(conn.info.dsn, password=conn.info.password)
    with pytest.raises(PrivilegedDatabaseRoleError):
        world.process()


# 앱 연결


def test_enabled_app_serves_counts_waits_and_managed_completion(
    world: World, access: Any, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    """실제 create_app으로 조립한다. 상태 라우트와 승인함은 등록될 때 읽기 포트를 보고, MCP 완료도 관리 경로로 간다."""
    world.owner, seen = OWNER, []

    def inbox(app: Any, *_: Any) -> None:
        seen.append(app.state.execution_cycle)
        raise inbox_module.InboxMismatch("only the wiring is checked")

    monkeypatch.setattr(inbox_module, "configure_inbox", inbox)
    monkeypatch.setattr(app_module, "JiraClient", lambda **_: world.jira.client)
    app = create_app(_base_settings(
        **ON, knowgate_storage_backend="postgres", knowgate_database_url=world.dsn, knowgate_status_page_enabled=True,
        knowgate_task_hub_enabled=True, knowgate_jira_default_project=world.project, knowgate_jira_base_url="https://jira.invalid",
        knowgate_jira_email="fixture", knowgate_jira_api_token="fixture",
    ), status_verifier=access.verifier(), approval_relay=SimpleNamespace())  # type: ignore[arg-type]
    cycle, port = app.state.execution_cycle_runner, app.state.execution_cycle
    world.repos.append(cycle.repo)
    assert type(port) is ExecutionReadPort and seen == [port] and app.state.execution_runner._guard is cycle.guard
    assert PATH not in app.openapi()["paths"] and cycle.projects == {world.project}
    process = Process(cycle.repo, cycle.hub, cycle.runner, cycle)
    task = world.task(process, (step("n1", "deploy"), {"target": "org/app@prod", "approval_head": HEAD, "call": External()}))
    task.approve = None
    assert process.run(task).status is WAITING
    assert TestClient(app).get(PATH, headers=access.headers()).json()["nodes"]["blocked"] == 1
    assert [(wait.task_key, wait.node_id) for wait in port.waiting(OWNER.tenant_id, OWNER.user_id)] == [(task.key, "n1")]
    task.approve = answer()
    world.jira.hooks["after_comment"] = lambda: setattr(world.jira, "down", True) or world.jira.client.get_issue(task.key)
    assert (held := process.run(task)).status is HELD, held  # 댓글은 달렸지만 응답도, 다시 읽은 결과도 받지 못했다
    world.jira.down = False
    error, done = _mcp_call(app.state.mcp_adapter, "complete_task", task.completion.model_dump(mode="json", exclude_unset=True))
    assert not error and done["completion"]["asserted_by"] == "trusted_evidence"
    assert (world.jira.writes["move"], world.jira.writes["comment"]) == (1, 1) and process.run(task).status is REPLAYED


# run_once


def test_nominal_lifecycle(world: World) -> None:  # noqa: F811
    """안전한 실패 뒤 재시도, 승인 대기와 재개, 문서 갱신, 외부 효과, 완료, 회고 후보. 다시 불러도 아무것도 쓰지 않는다."""
    process, push, deploy = world.process(), External(), External()
    task = world.task(
        process, (step("n1", "private_push"), PUSH | {"call": push}),
        (step("n2", "deploy", depends_on=("n1",)), {"target": "org/app@prod", "approval_head": HEAD, "call": deploy}),
        effects={"n1": ("private_remote",), "n2": ("production_change",)},
    )
    task.steps["n1"].acts, task.approve = [TIMEOUT], None
    document = world.document()
    task.extra["drift"] = (DriftInput("eng", document, world.observe, apply=True),)
    waiting = process.run(task)
    assert (waiting.status, waiting.node_id, len(push.sent), deploy.sent) == (WAITING, "n2", 1, []), waiting
    assert world.nodes() == {"n1": ("done", 2), "n2": ("blocked", 0)} and len(task.verifier.seen) == 1
    assert [note.outcome for note in waiting.drift] == ["refreshed"] and waiting.candidates == ()
    assert [(wait.task_key, wait.node_id) for wait in waiting.waits] == [(task.key, "n2")] and waiting.counts.nodes.blocked == 1
    [asked] = task.asked
    assert (asked.action, asked.target, asked.head_sha) == ("deploy", "org/app@prod", HEAD)

    task.approve = answer()
    done = world.process().run(task)  # 다른 프로세스가 이어받는다
    assert (done.status, len(push.sent), len(deploy.sent)) == (COMPLETED, 1, 1), done
    assert done.task["completion"]["asserted_by"] == "trusted_evidence" and done.counts.nodes.done == 2 and done.waits == ()
    assert done.candidates and all(found.review_required for found in done.candidates)
    assert [(row["severity"], row["code"]) for row in world.rows("faults")] == [("P1", "timeout")]
    before = world.ledger()
    for again in (process, world.process()):
        assert ((replayed := again.run(task)).status, replayed.task["replayed"]) == (REPLAYED, True)
    assert world.ledger() == before and (len(push.sent), len(deploy.sent), len(task.steps["n2"].grants)) == (1, 1, 1)


def test_arguments_that_do_not_belong_together_raise_before_anything_is_read(world: World) -> None:  # noqa: F811
    process = world.process()
    task, other = world.task(process), world.task(process)
    before = world.ledger()
    for wrong, error in (
        (replace(task, claim=replace(task.claim, user_id="someone")), PermissionError),
        (replace(task, claim=replace(task.claim, tenant_id="another")), PermissionError),
        (replace(task, extra={"completion": other.completion}), ValueError),
        (replace(task, nodes={}), ValueError),
        (replace(task, plan=replace(task.plan, effects={"n1": ("private_remote",)})), ValueError),
        (replace(task, plan=None), TypeError),
    ):
        with pytest.raises(error):
            process.run(wrong)
    assert process.run(replace(task, plan=other.plan)).status is HELD
    assert world.ledger() == before


def test_a_fault_stops_the_task_and_its_followup_needs_a_controller(world: World) -> None:  # noqa: F811
    process, push = world.process(), External()
    task = world.task(process, (step("n1", "private_push"), PUSH | {"call": push}), effects={"n1": ("private_remote",)})
    task.steps["n1"].result = replace(task.steps["n1"].result, changed_paths=("deploy/prod.yml",))
    stopped = process.run(task)
    assert (stopped.status, stopped.reason, stopped.followup.outcome) == (STOPPED, "scope", FollowupOutcome.PENDING_APPROVAL), stopped
    assert push.sent == [] and stopped.task is None
    with pytest.raises(CompletionRefused):
        process.hub.complete_task(task.owner, task.completion)

    control = world.task(process, step(FOLLOWUP_NODE, "external_message"), effects={FOLLOWUP_NODE: ("external_send",)})
    process.runner.register(control.plan)
    _, target = followup_request(stopped.fault_ref, FaultCode.SCOPE, "personal")
    with pytest.raises(AwaitingDecision):
        process.runner.dispatch(control.plan, FOLLOWUP_NODE, holder="controller", claim=control.claim)
    token = process.runner.issue_decision(
        control.plan, FOLLOWUP_NODE, target=target, head_sha=HEAD, answer=answer(), ttl=control.inputs().decision_ttl,
        claim=control.claim)
    grant = process.runner.dispatch(control.plan, FOLLOWUP_NODE, holder="controller", tokens=[token], claim=control.claim)
    process.runner.checkpoint(control.plan, grant, last_step="built", next_action="send", head_sha=HEAD, claim=control.claim)
    bound = process.runner.evidence_binding(control.plan, grant, base_sha=BASE)
    process.runner.record_evidence(control.plan, grant, cycle_module._Pass.collect(control.verifier(bound), bound), claim=control.claim)
    authority = FollowupAuthority(process.runner, control.plan, grant, control.claim, BASE, "personal", token)
    created = world.jira.writes["create"]
    first = process.run(task, controller=authority)
    again = world.process().run(task)
    assert (first.status, first.followup.outcome) == (STOPPED, FollowupOutcome.CONFIRMED) and again.followup == first.followup
    assert world.jira.writes["create"] == created + 1 and world.jira.issues[task.key]["status"] == "진행 중"


def test_held_when_an_effect_or_the_plan_is_in_doubt(world: World) -> None:  # noqa: F811
    process, push = world.process(), External(TimeoutError("late"))
    task = world.task(process, (step("n1", "private_push"), PUSH | {"call": push}))
    assert ((held := process.run(task)).status, held.reason) == (HELD, "effect_unconfirmed"), held
    world.expire(task.key)
    assert process.run(task).status is HELD and len(push.sent) == 1 and world.rows("faults") == []  # 다시 보내지 않는다

    planned = world.task(process)
    document = world.document(doc_version="v2")
    stale = process.run(planned, drift=(DriftInput("eng", document, world.observe, plan_version="v1"),))
    assert (stale.status, stale.reason, planned.steps["n1"].grants) == (HELD, "replan", [])
    own = process.run(planned, drift=(DriftInput("eng", document, world.observe, apply=True, plan_version="v2"),))
    assert (own.status, [note.outcome for note in own.drift]) == (COMPLETED, ["refreshable"]), own  # 자기 커밋은 입력을 무효로 하지 않는다


@pytest.mark.parametrize("verifier", [Verifier(1), None])
def test_failed_or_mismatched_evidence_never_reaches_the_effect(world: World, verifier: Verifier | None) -> None:  # noqa: F811
    process, push = world.process(), External()
    task = world.task(process, (step("n1", "private_push"), PUSH | {"call": push}))
    if verifier is None:
        verifier = Verifier()
        verifier.change = lambda found: replace(found, report=found.report + b"\n")
    task.verifier = verifier
    result = process.run(task)
    assert (result.status, push.sent, world.jira.writes["move"]) == (STOPPED, [], 0), result


def test_a_broken_view_does_not_repeat_or_undo_the_completion(world: World, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    process = world.process()
    task = world.task(process)
    for name in ("counts", "waiting"):
        monkeypatch.setattr(process.cycle.port, name, lambda *_: 1 / 0)
    monkeypatch.setattr(cycle_module, "extract_candidates", lambda *_: 1 / 0)
    done = process.run(task)
    assert (done.status, done.counts, done.waits, done.candidates) == (COMPLETED, None, None, ())
    assert (world.jira.writes["move"], world.jira.writes["comment"]) == (1, 1)


def test_other_tasks_complete_in_the_ordinary_way(world: World) -> None:  # noqa: F811
    process = world.process()
    enrolled, plain = world.task(process), world.task(process)
    enrolled.verifier.change = lambda found: (_ for _ in ()).throw(KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        process.run(enrolled)
    done = process.hub.complete_task(plain.owner, plain.completion)
    assert done["completed"] and done["completion"]["asserted_by"] == "caller"
    with pytest.raises(CompletionRefused, match="held"):
        process.hub.complete_task(enrolled.owner, enrolled.completion)
    world.expire(enrolled.key)  # 죽은 시도의 lease가 풀리면 다음 호출이 이어받는다
    enrolled.verifier = Verifier()
    assert world.process().run(enrolled).status is COMPLETED and world.nodes(enrolled.key) == {"n1": ("done", 2)}
