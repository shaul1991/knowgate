"""실행 사이클의 정지와 후속 티켓: P0의 즉시 정지, P1의 시도 한도, 정지 하나에 티켓 하나.

모두 실제 `run_once`와 PostgreSQL 원장으로 본다. 프로세스가 죽는 것은 호스트의 어댑터가 `Killed`를 던지는 것으로 만든다.
부품 하나하나의 계약은 test_execution_3d.py에 있고, 여기서는 여러 프로세스가 같은 작업을 이어받아도 같은지를 본다.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from cycle_harness import (  # noqa: F401 - fixture를 포함한다
    BASE,
    HEAD,
    External,
    Process,
    Task,
    Verifier,
    World,
    cycle_dsn,
    world,
)
from test_execution_1d import race
from test_execution_2e import APP, answer, step
from test_execution_3a import Killed
from test_task_hub import OWNER, _mcp_call

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.tasks.breaker import FOLLOWUP_NODE, Failure, FollowupAuthority, followup_request, open_fault
from knowgate.tasks.completion import CompletionRefused, TaskStopped
from knowgate.tasks.cycle import DriftInput, StepFailed, _Pass
from knowgate.tasks.cycle_types import CycleOutcome, FaultCode, FollowupOutcome, followup_id
from knowgate.tasks.models import ClaimTaskInput, HandoffTaskInput

COMPLETED, WAITING, HELD, STOPPED, REPLAYED = CycleOutcome  # 선언한 순서
PENDING, UNSETTLED, CONFIRMED = FollowupOutcome
TIMEOUT = StepFailed(Failure(FaultCode.TIMEOUT, retry_safe=True))
UNAVAILABLE = StepFailed(Failure(FaultCode.UNAVAILABLE, retry_safe=True))
PUSH = {"target": "org/app@wip", "payload": {"branch": "wip"}}


def faults(world: World, key: str) -> list[tuple[Any, ...]]:  # noqa: F811
    """기록된 순서대로. seq와 시도 번호가 되돌아가면 여기서 보인다."""
    rows = sorted(world.rows("faults", key), key=lambda row: (row["node_id"], row["seq"]))
    return [(row["node_id"], row["seq"], row["attempt"], row["severity"], row["code"]) for row in rows]


def attempts(task: Task, node_id: str = "n1") -> list[int]:
    """실행기가 실제로 불린 시도 번호."""
    return [grant.attempt for grant in task.steps[node_id].grants]


def another_tenant(world: World) -> World:  # noqa: F811
    """같은 데이터베이스를 쓰는 다른 테넌트. Jira도 따로이고, 프로젝트가 같아서 티켓 키까지 겹친다."""
    other = World(world.dsn)
    other.project, other.repos = world.project, world.repos  # 연 저장소는 fixture가 함께 닫는다
    return other


def next_session(process: Process, task: Task) -> Task:
    """인계한 뒤 새 세션으로 다시 선점한다. 원장에 남은 것 말고는 아무것도 넘겨받지 않는다."""
    held = {"task_key": task.key, "device": task.claim.device, "agent": task.claim.agent}
    process.hub.handoff_task(task.owner, HandoffTaskInput(**held, lease_id=task.claim.hub_lease_id, summary="Stopped here", next_step="Go on"))
    lease = uuid4()
    process.hub.claim_task(task.owner, ClaimTaskInput(**held, lease_id=lease))
    return replace(task, claim=replace(task.claim, hub_lease_id=lease))


def refused_by_the_hub(process: Process, task: Task) -> None:
    """Hub로 직접 와도, 러너를 거쳐도, force를 붙여도 정지된 작업은 끝나지 않는다."""
    for complete in (process.hub.complete_task, process.runner.complete_task):
        for force in (False, True):
            with pytest.raises(CompletionRefused):
                complete(task.owner, task.completion.model_copy(update={"force": force}))


# P0


def test_p0_stop(world: World) -> None:  # noqa: F811
    """한 인스턴스의 P0가 이미 일하던 다른 인스턴스까지 바로 멈춘다. 재시도는 없고, 같은 키의 다른 테넌트는 계속한다."""
    other = another_tenant(world)
    first, second, neighbour = world.process(), world.process(), other.process()
    push = External()
    task = world.task(
        first, step("n1", "file_edit"), (step("n2", "private_push"), PUSH | {"call": push}), effects={"n2": ("private_remote",)},
    )
    theirs = other.task(neighbour, (step("n1", "deploy"), {"target": "org/app@prod", "approval_head": HEAD, "call": External()}))
    theirs.approve = None
    assert theirs.key == task.key and neighbour.run(theirs).status is WAITING  # 정지보다 먼저 시작했다
    sibling: list[Any] = []

    def broken(_: Any) -> None:
        """n1이 달리는 동안 두 번째 인스턴스는 n2의 검증까지 마치고 외부로 보내기 직전이다. 그때 n1이 범위를 벗어난다."""
        busy = second.run(task)
        assert (busy.status, busy.reason, busy.node_id) == (HELD, "node_running", "n1")
        grant = second.runner.dispatch(task.plan, "n2", holder="agent:second", claim=task.claim)
        second.runner.checkpoint(task.plan, grant, last_step="built", next_action="send", head_sha=HEAD, claim=task.claim)
        checked = second.runner.evidence_binding(task.plan, grant, base_sha=BASE)
        second.runner.record_evidence(task.plan, grant, _Pass.collect(Verifier()(checked), checked), claim=task.claim)
        sibling.append(grant)
        raise StepFailed(Failure(FaultCode.SCOPE))

    task.steps["n1"].acts = [broken]
    stopped = first.run(task)
    assert (stopped.status, stopped.reason, stopped.node_id, stopped.task) == (STOPPED, "scope", "n1", None), stopped
    assert faults(world, task.key) == [("n1", 1, 1, "P0", "scope")] and world.nodes(task.key)["n1"] == ("failed", 1)

    before, theirs_before, [grant] = world.ledger(), other.ledger(), sibling
    done = {"head_sha": HEAD, "changed_paths": ["src/n2.py"], "added_lines": 1, "deleted_lines": 0, "base_sha": BASE, "claim": task.claim}
    for process in (first, second):
        for retry in (False, True):
            with pytest.raises(TaskStopped):
                process.runner.dispatch(task.plan, "n1", holder="agent:any", retry=retry, claim=task.claim)
        with pytest.raises(TaskStopped):
            process.runner.perform_effect(task.plan, grant, **PUSH, base_sha=BASE, call=push, claim=task.claim)
        with pytest.raises(TaskStopped):
            process.runner.complete_node(task.plan, grant, **done)
    for process in (first, second, world.process(), world.process(cycle=False)):  # 재시작한 프로세스와 사이클을 끈 프로세스도 같다
        refused_by_the_hub(process, task)
        assert open_fault(process.runner.store, world.tenant, task.key) == stopped.fault_ref
        if process.cycle is not None:
            again = process.run(task)
            assert (again.status, again.reason, again.fault_ref) == (STOPPED, "scope", stopped.fault_ref), again
    assert world.ledger() == before and push.sent == [] and attempts(task) == [1] and attempts(task, "n2") == []
    assert (world.jira.writes["move"], world.jira.writes["comment"]) == (0, 0)

    assert other.ledger() == theirs_before and other.rows("faults") == []
    theirs.approve = answer()
    assert neighbour.run(theirs).status is COMPLETED and other.nodes() == {"n1": ("done", 1)}
    assert world.ledger() == before


@pytest.mark.parametrize("code", ["integrity", "scope", "unsafe", "late", "failing"])
def test_every_p0_ends_the_task_after_one_attempt(world: World, code: str) -> None:  # noqa: F811
    """무엇이 잘못됐는지 모르거나, 다시 해도 안전하다고 밝히지 않은 시간 초과도 P0다. 이유는 정해진 단어로만 남는다."""
    process, push = world.process(), External()
    task = world.task(process, (step("n1", "private_push"), PUSH | {"call": push}), effects={"n1": ("private_remote",)})
    if code == "integrity":
        task.verifier.change = lambda found: replace(found, report=found.report + b"\n")
    elif code == "scope":
        task.steps["n1"].result = replace(task.steps["n1"].result, changed_paths=("src/n1.py", "deploy/prod.yml"))
    elif code == "failing":
        task.verifier = Verifier(1)
    else:
        task.steps["n1"].acts = [RuntimeError("timeout, safe to retry") if code == "unsafe" else TimeoutError("late")]
    expected = code if code in ("integrity", "scope") else "unsafe"
    for each in (process, world.process()):
        result = each.run(task)
        assert (result.status, result.reason) == (STOPPED, expected), result
    assert faults(world, task.key) == [("n1", 1, 1, "P0", expected)]
    assert attempts(task) == [1] and push.sent == [] and world.jira.writes["move"] == 0


def test_mcp_cannot_complete_a_stopped_task(world: World) -> None:  # noqa: F811
    world.owner = OWNER  # _mcp_call이 쓰는 사용자다
    process = world.process()
    adapter = create_app(Settings(_env_file=None, **APP), task_hub=process.hub, serve_http=False).state.mcp_adapter
    task = world.task(process)
    task.steps["n1"].acts = [RuntimeError("unknown")]
    assert process.run(task).status is STOPPED
    before = world.ledger()
    for force in (False, True):
        given = task.completion.model_dump(mode="json", exclude_unset=True) | {"force": force}
        error, text = _mcp_call(adapter, "complete_task", given)
        assert error and task.key in text, text
    assert world.ledger() == before


def test_a_new_claim_does_not_lift_the_stop(world: World) -> None:  # noqa: F811
    process = world.process()
    task = world.task(process)
    task.steps["n1"].acts = [RuntimeError("unknown")]
    stopped = process.run(task)
    renewed = next_session(process, task)
    for each in (process, world.process()):
        again = each.run(renewed)
        assert (again.status, again.fault_ref) == (STOPPED, stopped.fault_ref), again
        refused_by_the_hub(each, renewed)
    assert attempts(task) == [1] and len(faults(world, task.key)) == 1


# P1


class Restarts:
    """시도 사이의 재시작. 노드를 내보내기 직전에 저장소를 보는 자리에서, 허락한 시도를 넘으면 그 프로세스가 죽는다."""

    def __init__(self, world: World) -> None:  # noqa: F811
        self.world, self.allowed, self.gate = world, 1, None
        self.drift = (DriftInput("eng", world.document(), self),)

    def __call__(self, run: Any, known: Any) -> Any:
        if run.attempt > self.allowed:
            raise Killed
        if self.gate is not None:
            self.gate.wait(timeout=20)
        return self.world.observe(run, known)


def spent(world: World, restarts: Restarts, task: Task, *errors: Exception) -> Task:  # noqa: F811
    """시도마다 한 프로세스가 P1을 남기고 다음 시도 전에 죽는다. 두 번째 뒤에는 세션도 바뀐다."""
    for number, error in enumerate(errors, 1):
        restarts.allowed, task.steps["n1"].acts = number, [error]
        process = world.process()
        with pytest.raises(Killed):
            process.run(task)
        assert [row[1:3] for row in faults(world, task.key)] == [(n, n) for n in range(1, number + 1)]
        assert world.nodes(task.key) == {"n1": ("failed", number)} and open_fault(process.runner.store, world.tenant, task.key) is None
        if number == 2:
            task = next_session(process, task)
    return task


def test_p1_ceiling(world: World) -> None:  # noqa: F811
    """재시작과 재선점을 거쳐도 한도는 이어진다. 마지막 시도를 셋이 동시에 노려도 하나만 얻고, 네 번째 실패가 멈춘다."""
    restarts = Restarts(world)
    task = world.task(world.process(), drift=restarts.drift)
    task = spent(world, restarts, task, TIMEOUT, UNAVAILABLE, TIMEOUT)

    rivals, others = [world.process() for _ in range(3)], threading.Semaphore(0)
    restarts.allowed, restarts.gate = 4, threading.Barrier(len(rivals))  # 셋 다 실패한 노드를 본 뒤에야 내보내기를 시도한다

    def last(_: Any) -> None:
        for _ in rivals[1:]:
            assert others.acquire(timeout=20), "a loser is still waiting"  # 나머지가 거절당할 때까지 시도를 쥐고 있다
        raise TIMEOUT

    def go(process: Process) -> Any:
        try:
            return process.run(task)
        finally:
            others.release()

    task.steps["n1"].acts = [last]
    results = race(*(lambda each=each: go(each) for each in rivals))
    assert not [result for result in results if isinstance(result, BaseException)], results
    [stopped] = [result for result in results if result.status is STOPPED]
    assert (stopped.reason, stopped.fault_ref.seq, stopped.followup.outcome) == ("timeout", 4, PENDING), stopped
    assert {(result.status, result.reason) for result in results if result is not stopped} == {(HELD, "node_not_ready")}, results
    history = [("n1", 1, 1, "P1", "timeout"), ("n1", 2, 2, "P1", "unavailable"), ("n1", 3, 3, "P1", "timeout"), ("n1", 4, 4, "P1", "timeout")]
    assert attempts(task) == [1, 2, 3, 4] and faults(world, task.key) == history

    # 재시작도, 새 선점도, 다시 등록한 계획도 시도를 돌려주지 않는다.
    restarts.gate, restarts.allowed = None, 99
    task = next_session(rivals[0], task)
    for process in (rivals[0], world.process()):
        again = process.run(task)
        assert (again.status, again.reason, again.fault_ref) == (STOPPED, "timeout", stopped.fault_ref), again
        process.runner.register(task.plan)
        for retry in (False, True):
            with pytest.raises(TaskStopped):
                process.runner.dispatch(task.plan, "n1", holder="agent:any", retry=retry, claim=task.claim)
        refused_by_the_hub(process, task)
    assert attempts(task) == [1, 2, 3, 4] and faults(world, task.key) == history and world.nodes(task.key) == {"n1": ("failed", 4)}


def test_the_fourth_attempt_can_still_succeed(world: World) -> None:  # noqa: F811
    restarts = Restarts(world)
    task = spent(world, restarts, world.task(world.process(), drift=restarts.drift), TIMEOUT, TIMEOUT, UNAVAILABLE)
    restarts.allowed = 4
    assert world.process().run(task).status is COMPLETED
    assert attempts(task) == [1, 2, 3, 4] and world.nodes(task.key) == {"n1": ("done", 4)} and len(faults(world, task.key)) == 3


def test_one_call_uses_the_whole_budget_and_no_more(world: World) -> None:  # noqa: F811
    task = world.task(process := world.process())
    task.steps["n1"].acts = [TIMEOUT] * 9
    stopped = process.run(task)
    assert (stopped.status, stopped.fault_ref.seq, attempts(task)) == (STOPPED, 4, [1, 2, 3, 4]), stopped


def test_an_attempt_that_vanished_after_a_retry_is_not_repeated(world: World) -> None:  # noqa: F811
    """재시도하던 프로세스가 결과를 남기지 못하고 죽으면 무엇을 했는지 아무도 모른다. 한도가 남았어도 다시 내보내지 않는다."""
    task = world.task(world.process())
    task.steps["n1"].acts = [TIMEOUT, Killed()]
    with pytest.raises(Killed):
        world.process().run(task)
    world.expire(task.key)
    for _ in range(2):
        held = world.process().run(task)
        assert (held.status, held.reason) == (HELD, "node_not_ready"), held
    assert attempts(task) == [1, 2] and len(faults(world, task.key)) == 1


def test_a_call_retries_one_node_and_each_node_has_its_own_budget(world: World) -> None:  # noqa: F811
    task = world.task(process := world.process(), step("n1", "file_edit"), step("n2", "file_edit", depends_on=("n1",)))
    task.steps["n1"].acts, task.steps["n2"].acts = [TIMEOUT] * 3, [TIMEOUT] * 3
    held = process.run(task)
    assert (held.status, held.reason, held.node_id) == (HELD, "retry_later", "n2"), held
    assert world.process().run(task).status is COMPLETED
    assert attempts(task) == attempts(task, "n2") == [1, 2, 3, 4] and len(faults(world, task.key)) == 6


# 후속 티켓


class Controller:
    """정지된 작업과, 그 후속 티켓을 보낼 별도 통제 작업."""

    def __init__(self, world: World, process: Process) -> None:  # noqa: F811
        self.world, self.process = world, process
        self.task = world.task(process)
        self.task.steps["n1"].acts = [StepFailed(Failure(FaultCode.UNSAFE))]
        self.stopped = process.run(self.task)
        self.params, self.target = followup_request(self.stopped.fault_ref, FaultCode.UNSAFE, "personal")
        self.control = world.task(process, step(FOLLOWUP_NODE, "external_message"), effects={FOLLOWUP_NODE: ("external_send",)})
        process.runner.register(self.control.plan)
        self.created, self.parent = world.jira.writes["create"], self.kept()

    def token(self, **changes: Any) -> Any:
        terms = {"target": self.target, "head_sha": HEAD, "answer": answer(), "ttl": self.control.inputs().decision_ttl}
        return self.process.runner.issue_decision(self.control.plan, FOLLOWUP_NODE, **terms | changes, claim=self.control.claim)

    def ready(self) -> FollowupAuthority:
        runner, control, token = self.process.runner, self.control, self.token()
        grant = runner.dispatch(control.plan, FOLLOWUP_NODE, holder="controller", tokens=[token], claim=control.claim)
        runner.checkpoint(control.plan, grant, last_step="built", next_action="send", head_sha=HEAD, claim=control.claim)
        checked = runner.evidence_binding(control.plan, grant, base_sha=BASE)
        runner.record_evidence(control.plan, grant, _Pass.collect(control.verifier(checked), checked), claim=control.claim)
        return FollowupAuthority(runner, control.plan, grant, control.claim, BASE, "personal", token)

    def restarted(self, authority: FollowupAuthority) -> tuple[Process, FollowupAuthority]:
        process = self.world.process()
        process.runner.register(self.control.plan)
        return process, replace(authority, runner=process.runner)

    def ask(self, authority: FollowupAuthority | None = None, process: Process | None = None) -> Any:
        result = (process or self.process).run(self.task, controller=authority)
        assert (result.status, result.fault_ref) == (STOPPED, self.stopped.fault_ref), result
        assert self.kept() == self.parent  # 부모는 다시 열리지도 닫히지도 않는다
        return result.followup

    def kept(self) -> tuple[Any, ...]:
        """후속 티켓이 바꿔서는 안 되는 부모의 상태."""
        key = self.task.key
        state = self.world.query("SELECT * FROM public.task_hub_state WHERE task_key = %s", key)
        issue = self.world.jira.issues[key]
        return self.world.nodes(key), faults(self.world, key), state, issue["status"], list(issue["comments"]), attempts(self.task)

    @property
    def children(self) -> list[str]:
        label = [key for key, issue in self.world.jira.issues.items() if self.params.title == issue["fields"]["summary"]]
        assert self.world.jira.writes["create"] == self.created + len(label)
        return label

    def effects(self) -> list[tuple[str, Any]]:
        return [(row["status"], (row["receipt"] or {}).get("issue_key")) for row in self.world.rows("effects")]

    def used(self) -> int:
        return sum(row["consumed_at"] is not None for row in self.world.rows("decisions"))


def lost() -> None:
    raise httpx.ReadTimeout("stored, then the response was lost")


def test_one_followup(world: World) -> None:  # noqa: F811
    """권한이 없으면 기다리고, 정확한 별도 승인이 있으면 한 번 보낸다. 응답을 잃으면 다시 보내지 않고 대조해서 확정한다."""
    case = Controller(world, world.process())
    asked = case.stopped.followup
    assert (asked.outcome, asked.request_id, asked.target) == (PENDING, followup_id(case.stopped.fault_ref), None)
    assert case.ask() == case.ask(process=world.process()) == asked
    authority = case.ready()
    waiting = case.ask(replace(authority, token=None))
    assert (waiting.outcome, waiting.target) == (PENDING, case.target)
    for wrong in (  # 다른 대상이나 커밋의 승인, 승인한 것과 다른 티켓
        replace(authority, token=case.token(target=f"{case.target}0")), replace(authority, token=case.token(head_sha=BASE)),
        replace(authority, area="infra"),
    ):
        assert case.ask(wrong).outcome is PENDING
    own = replace(authority, plan=case.task.plan, claim=case.task.claim)
    assert case.ask(own) is None  # 멈춘 작업이 스스로 보낼 수는 없다
    assert case.children == [] and case.effects() == [] and case.used() == 0

    world.jira.hooks["after_create"], world.jira.hidden = lost, True  # 티켓은 생겼지만 응답도 검색 결과도 없다
    assert case.ask(authority).outcome is UNSETTLED
    [child] = case.children
    process, again = case.restarted(authority)
    for given, where in ((authority, None), (None, None), (again, process), (None, process)):
        assert case.ask(given, where).outcome is UNSETTLED
    assert case.children == [child] and case.effects() == [("intended", None)] and case.used() == 1

    world.expire(case.control.key)  # 보내던 통제 작업의 lease도 끝났다. 확정은 보내는 일이 아니다
    world.jira.hidden = False
    settled = case.ask(again, process)
    assert (settled.outcome, settled.request_id, settled.issue_key) == (CONFIRMED, asked.request_id, child)
    before = world.ledger()
    for given, where in ((None, None), (again, process), (None, world.process())):
        assert case.ask(given, where) == settled
    assert world.ledger() == before and case.children == [child] and case.used() == 1
    assert case.effects() == [("confirmed", child)]
    labels = world.jira.issues[child]["fields"]["labels"]
    assert {"area:personal", "oversight:hitl"} <= set(labels)


def test_two_controllers_at_once_make_one_child(world: World) -> None:  # noqa: F811
    case = Controller(world, world.process())
    authority = case.ready()
    process, again = case.restarted(authority)
    calls: list[Callable[[], Any]] = [lambda: case.ask(authority), lambda: case.ask(again, process), lambda: case.ask(None, world.process())]
    results = race(*calls)
    assert all(getattr(result, "outcome", None) in (PENDING, UNSETTLED, CONFIRMED) for result in results), results
    final = case.ask(authority)
    assert final.outcome is CONFIRMED and case.children == [final.issue_key]
    assert case.effects() == [("confirmed", final.issue_key)] and case.used() == 1


@pytest.mark.parametrize("gone", ["lease", "stopped", "killed"])
def test_a_controller_that_is_not_live_sends_nothing(world: World, gone: str) -> None:  # noqa: F811
    case = Controller(world, world.process())
    authority = case.ready()
    if gone == "lease":
        world.expire(case.control.key)
    elif gone == "killed":
        case.process.runner.kill("external_message")
    else:
        other = world.process()
        case.control.steps[FOLLOWUP_NODE].acts = [RuntimeError("unknown")]
        world.expire(case.control.key)
        ended = other.run(case.control, nodes={FOLLOWUP_NODE: replace(
            case.control.nodes[FOLLOWUP_NODE], target=case.target, approval_head=HEAD, call=External())})
        assert (ended.status, ended.followup) == (STOPPED, None), ended  # 통제 작업의 정지에는 후속 티켓이 없다
    assert case.ask(authority) is None  # 요청하지 못했을 뿐이고, 정지는 그대로 남아 다시 물을 수 있다
    assert case.ask().outcome is PENDING and case.children == [] and case.effects() == []
