"""실행 사이클의 경합과 우회 경로 회귀: 끝나지 않은 일의 완료, 옮겨진 이슈의 정지, 넘어가거나 만료된 선점, 틀린 완료 키.

모두 실제 PostgreSQL에서 순서를 만들어 재현한다. 거부된 호출은 외부 호출도, 원장 쓰기도 남기지 않아야 한다.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any
from uuid import uuid4

import pytest
from cycle_harness import BASE, HEAD, External, Process, Task, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from test_execution_1d import behind_lock
from test_execution_2e import answer, step
from test_execution_4a import COMPLETED, HELD, PUSH, STOPPED, TIMEOUT, WAITING, admin

from knowgate.adapters.storage.drift_refresh import read_snapshot, refresh_drift
from knowgate.tasks import cycle as cycle_module
from knowgate.tasks.breaker import CycleRefused, Failure, record_failure
from knowgate.tasks.completion import CompletionRefused, TaskStopped
from knowgate.tasks.cycle import DriftInput
from knowgate.tasks.cycle_types import ClaimRef, FaultCode
from knowgate.tasks.drift import assess_drift
from knowgate.tasks.models import ClaimTaskInput

FAULT = """INSERT INTO public.task_execution_faults (tenant_id, task_key, node_id, seq, attempt, lease_id, user_id, plan_digest, severity, code)
           VALUES (%s, %s, 'n1', 1, 9, gen_random_uuid(), 'user', repeat('c', 64), 'P0', 'scope')"""


def pushing(world: World, process: Process, **effects: Any) -> tuple[Task, External]:  # noqa: F811
    call = External()
    return world.task(process, (step("n1", "private_push"), PUSH | {"call": call}), effects=effects or {"n1": ("private_remote",)}), call


def verified(process: Process, task: Task) -> Any:
    """사이클 밖에서 러너로 노드를 돌려 독립 검증까지 통과시킨 시도."""
    process.runner.register(task.plan)
    grant = process.runner.dispatch(task.plan, "n1", holder="agent:implementer", claim=task.claim)
    process.runner.checkpoint(task.plan, grant, last_step="built", next_action="verify", head_sha=HEAD)
    bound = process.runner.evidence_binding(task.plan, grant, base_sha=BASE)
    process.runner.record_evidence(task.plan, grant, cycle_module._Pass.collect(task.verifier(bound), bound))
    return grant


def finish(process: Process, task: Task, grant: Any) -> None:
    process.runner.complete_node(
        task.plan, grant, head_sha=HEAD, changed_paths=["src/n1.py"], added_lines=1, deleted_lines=0, claim=task.claim, base_sha=BASE)


# 끝나지 않은 일


@pytest.mark.parametrize("declared", [True, False])  # 선언하지 않았어도 호출을 준 노드면 그 영수증이 있어야 한다
def test_a_verified_running_node_cannot_be_completed_before_its_effect(world: World, declared: bool) -> None:  # noqa: F811
    process, refusals = world.process(), []
    task, push = pushing(world, process, **{} if declared else {"n1": ()})

    def complete(run: Any, known: Any) -> Any:
        """증거는 통과했고 효과는 아직인 순간에 직접 완료를 부른다."""
        if task.verifier.seen:
            before = world.ledger()
            with pytest.raises(CompletionRefused, match="nodes_unfinished") as refused:
                process.hub.complete_task(task.owner, task.completion)
            refusals.append(refused)
            assert world.ledger() == before and push.sent == []
        return world.observe(run, known)

    result = process.run(task, drift=(DriftInput("eng", world.document(), complete),))
    assert (result.status, len(refusals), len(push.sent)) == (COMPLETED, 1, 1), result


def test_a_done_node_without_its_receipt_does_not_open_completion(world: World) -> None:  # noqa: F811
    process = world.process()
    task, push = pushing(world, process)
    finish(process, task, verified(process, task))
    before = world.ledger()
    result = process.run(task)
    assert (result.status, result.reason) == (HELD, "effect_missing"), result
    with pytest.raises(CompletionRefused, match="effect_missing"):
        process.hub.complete_task(task.owner, task.completion)
    assert world.ledger() == before and push.sent == []


# 옮겨진 이슈의 정지


def moved(world: World, process: Process, task: Task) -> tuple[Task, External]:  # noqa: F811
    """이슈가 새 키로 옮겨졌고, 새 키로 다시 선점해 새 계획을 세웠다."""
    new, call = f"{world.project}-{uuid4().int % 10**6 + 1000}", External()
    world.jira.issues[new] = world.jira.issues.pop(task.key)
    world.jira.moved[task.key] = new
    lease = uuid4()
    process.hub.claim_task(task.owner, ClaimTaskInput(task_key=new, device="fixture", agent="codex", lease_id=lease))
    nodes = {"n1": replace(task.nodes["n1"], call=call)}
    return replace(task, claim=ClaimRef(world.tenant, new, "user", "fixture", "codex", lease), plan=replace(task.plan, task_key=new), nodes=nodes), call


def test_a_stop_follows_the_issue_to_its_new_key(world: World) -> None:  # noqa: F811
    process = world.process()
    old, _ = pushing(world, process)
    old.steps["n1"].result = replace(old.steps["n1"].result, changed_paths=("deploy/prod.yml",))
    assert process.run(old).status is STOPPED
    task, push = moved(world, process, old)
    task.steps["n1"].result, runs = replace(old.steps["n1"].result, changed_paths=("src/n1.py",)), len(task.steps["n1"].grants)
    for each in (process, world.process()):
        result = each.run(task)
        assert (result.status, push.sent, len(task.steps["n1"].grants)) == (STOPPED, [], runs), result
    assert world.nodes(task.key) == {}
    with pytest.raises(TaskStopped):  # 사이클을 거치지 않고 러너를 직접 불러도 같다
        verified(process, task)
    other, sent = pushing(world, process)
    assert process.run(other).status is COMPLETED and len(sent.sent) == 1  # 다른 이슈의 정지는 막지 않는다


def test_a_stop_recorded_under_the_old_key_during_the_work_prevents_the_send(world: World) -> None:  # noqa: F811
    process = world.process()
    old, _ = pushing(world, process)
    process.runner.register(old.plan)
    task, push = moved(world, process, old)
    task.steps["n1"].acts = [lambda _: world.query(FAULT, world.tenant, old.key) and None]
    result = process.run(task)
    assert (result.status, push.sent, world.rows("effects")) == (STOPPED, [], []), result


# 넘어가거나 만료된 선점


def test_a_plan_is_never_registered_for_a_claim_that_was_taken_over(world: World) -> None:  # noqa: F811
    process = world.process()
    task, push = pushing(world, process)
    taken = f"UPDATE public.task_hub_state SET lease_id = gen_random_uuid(), claimed_by_agent = 'heir' WHERE task_key = '{task.key}'"
    [result] = behind_lock(world.dsn, world.tenant, taken, lambda: process.run(task), commit=True)
    assert (result.status, result.reason) == (HELD, "guard_refused"), result
    late, _ = pushing(world, process)
    [result] = expiring(world, late, "task_execution_nodes", lambda: process.run(late))
    assert (result.status, result.reason) == (HELD, "guard_refused"), result
    assert world.query("SELECT 1 FROM public.task_execution_nodes") == [] and push.sent == []  # @plan 행도 없다


def expiring(world: World, task: Task, table: str, call: Callable[[], Any]) -> list[Any]:  # noqa: F811
    """호출이 표 전체의 잠금을 기다리는 동안 선점이 끝난다. 잠금은 원장 권한 밖의 다른 세션이 쥔다."""
    with admin(world) as conn:
        dsn = f"{conn.info.dsn} password={conn.info.password}"
    world.query("UPDATE public.task_hub_state SET lease_until = clock_timestamp() + interval '1 second' WHERE task_key = %s", task.key)
    return behind_lock(dsn, world.tenant, f"LOCK TABLE public.{table} IN SHARE MODE", call, hold=1.5)


@pytest.mark.parametrize("table", ["task_execution_nodes", "task_execution_path_locks"])
def test_dispatch_is_undone_when_the_claim_runs_out_during_a_wait(world: World, table: str) -> None:  # noqa: F811
    process = world.process()
    task, _ = pushing(world, process)
    process.runner.register(task.plan)
    [result] = expiring(world, task, table, lambda: process.runner.dispatch(task.plan, "n1", holder="agent:implementer", claim=task.claim))
    assert type(result) is CycleRefused and world.nodes() == {"n1": ("pending", 0)}, result
    assert world.query("SELECT 1 FROM public.task_execution_path_locks") == []


@pytest.mark.parametrize("table", ["task_execution_faults", "task_execution_path_locks"])
def test_a_fault_is_not_recorded_when_the_claim_runs_out_during_a_wait(world: World, table: str) -> None:  # noqa: F811
    process = world.process()
    task, _ = pushing(world, process)
    grant = verified(process, task)
    failure = Failure(FaultCode.UNSAFE)
    [result] = expiring(world, task, table, lambda: record_failure(process.runner, task.plan, grant, task.claim, failure))
    assert type(result) is CycleRefused and world.rows("faults") == [] and world.nodes() == {"n1": ("running", 1)}, result


@pytest.mark.parametrize("table", ["task_execution_effects", "task_execution_path_locks"])
def test_effect_and_result_are_refused_when_the_claim_runs_out_during_a_wait(world: World, table: str) -> None:  # noqa: F811
    process = world.process()
    task, push = pushing(world, process)
    grant = verified(process, task)
    send = lambda: process.runner.perform_effect(task.plan, grant, **PUSH, base_sha=BASE, call=push, claim=task.claim)
    [result] = expiring(world, task, table, send if table.endswith("effects") else lambda: finish(process, task, grant))
    assert type(result) is CycleRefused and world.rows("effects") == push.sent == [], result
    assert world.nodes() == {"n1": ("running", 1)}


def test_a_document_is_not_marked_when_the_claim_runs_out_during_a_wait(world: World) -> None:  # noqa: F811
    process = world.process()
    task, _ = pushing(world, process)
    run = process.runner.run_ref(verified(process, task), base_sha=BASE, head_sha=HEAD)
    document, rows = world.document(), "SELECT to_jsonb(d) AS row, xmin::text FROM public.documents d WHERE tenant_id = %s"
    known = read_snapshot(process.repo, world.tenant, "eng", document)
    decision, before = assess_drift(run, *world.observe(run, known), known), world.query(rows, world.tenant)
    mark = lambda: refresh_drift(process.repo, process.cycle.guard, task.claim, run, decision, apply=True)
    [result] = expiring(world, task, "documents", mark)
    assert type(result) is CycleRefused and before and world.query(rows, world.tenant) == before, result


# 완료 입력


@pytest.mark.parametrize("changes", ["key", {"force": True}])
def test_wrong_completion_inputs_are_refused_before_any_work(world: World, changes: Any) -> None:  # noqa: F811
    process = world.process()
    task, push = pushing(world, process)
    other = world.task(process)
    before = world.ledger()
    wrong = task.completion.model_copy(update={"task_key": other.key} if changes == "key" else changes)
    result = process.run(task, completion=wrong)
    assert (result.status, result.reason) == (HELD, "moved_key" if changes == "key" else "inputs_mismatch"), result
    assert world.ledger() == before and push.sent == task.steps["n1"].grants == []
    assert process.run(task).status is COMPLETED and len(push.sent) == 1


# 결정 대기와 하니스


def test_a_retry_that_needs_a_new_answer_is_listed_as_waiting(world: World) -> None:  # noqa: F811
    process = world.process()
    task = world.task(process, (step("n1", "deploy"), {"target": "org/app@prod", "approval_head": HEAD, "call": External()}))
    answers = [answer(), None]
    task.steps["n1"].acts = [TIMEOUT]
    result = process.run(task, answer=lambda _: answers.pop(0))
    assert (result.status, world.nodes()) == (WAITING, {"n1": ("failed", 1)}), result
    assert [(wait.task_key, wait.node_id) for wait in result.waits] == [(task.key, "n1")]
    plain = world.task(process, step("n2", "file_edit"), step("n3", "file_edit"))
    plain.steps["n2"].acts, plain.steps["n3"].acts = [TIMEOUT], [TIMEOUT]
    result = process.run(plain)  # 승인이 필요 없는 재시도는 사람을 기다리지 않는다
    assert result.reason == "retry_later" and len(result.waits) == 1, result
    done = process.run(task)
    assert done.status is COMPLETED and done.waits == (), done


def test_the_ledger_snapshot_has_one_order(world: World) -> None:  # noqa: F811
    for request in [uuid4() for _ in range(30)]:
        world.query("INSERT INTO public.task_hub_create_requests (tenant_id, user_id, request_id, fingerprint) VALUES (%s, 'user', %s, 'f')",
                    world.tenant, request)
    found = [row["request_id"] for row in world.ledger()[7]]
    assert len(found) == 30 and found == sorted(found)
