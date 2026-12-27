"""실행 사이클의 드리프트 갱신, 회고 후보, 테넌트·워크스페이스 경계.

모두 실제 `run_once`와 PostgreSQL로 본다. 문서 갱신은 더 새로운 상태를 덮지 않고, 회고는 후보만 내고 규칙에 쓰지 않으며,
키와 사용자, 문서 위치까지 같은 두 테넌트는 서로를 읽지도 바꾸지도 세지도 않는다.
부품 하나하나의 계약은 test_execution_3b.py와 test_execution_3e.py에 있다.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from cycle_harness import HEAD, External, Task, Verifier, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from test_execution_1d import race
from test_execution_2e import answer, step
from test_execution_3b import NEWER, OLD

from knowgate.adapters.storage.drift_refresh import read_snapshot
from knowgate.status.rules import PostgresOperatingRulesStore
from knowgate.tasks.breaker import Failure
from knowgate.tasks.cycle import DriftInput, StepFailed
from knowgate.tasks.cycle_types import CycleOutcome, FaultCode
from knowgate.tasks.retrospective import TEMPLATES, PostgresRetrospectiveReader, extract_candidates

COMPLETED, WAITING, HELD, STOPPED, REPLAYED = CycleOutcome  # 선언한 순서
TIMEOUT = StepFailed(Failure(FaultCode.TIMEOUT, retry_safe=True))
WARNED = {"latest_code_sha": HEAD, "drift_status": "stale_suspected"}
RULES = ("operating_rules", "operating_rule_history", "approval_requests", "approval_inbox")


# 문서 갱신


def document(world: World, document_id: UUID) -> dict[str, Any]:  # noqa: F811
    """문서 한 줄 전체와 그 줄을 마지막으로 쓴 트랜잭션. 같은 값으로 다시 쓴 것도 드러난다."""
    [row] = world.query("SELECT d.*, d.xmin::text AS written_by FROM public.documents d WHERE id = %s", document_id)
    return row


def changed(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in after.items() if before[name] != value and name not in ("updated_at", "written_by")}


@contextmanager
def ahead(world: World, statement: str, *args: Any, meanwhile: Callable[[], Any] = lambda: None, commit: bool = True) -> Iterator[None]:  # noqa: F811
    """다른 세션이 먼저 문서를 잡는다. 누군가 정말로 그 잠금을 기다리게 된 뒤에 `meanwhile`을 하고 끝낸다."""
    waited: list[bool] = []
    with psycopg.connect(world.dsn) as holder, psycopg.connect(world.dsn, autocommit=True) as watch:
        holder.execute(statement, args)

        def release() -> None:
            until = time.monotonic() + 20
            while not waited and time.monotonic() < until:
                if watch.execute("SELECT 1 FROM pg_stat_activity WHERE %s = ANY(pg_blocking_pids(pid))", (holder.info.backend_pid,)).fetchone():
                    waited.append(True)
                time.sleep(0.01)
            try:
                if waited:
                    meanwhile()
            finally:
                holder.commit() if commit else holder.rollback()

        thread = threading.Thread(target=release)
        thread.start()
        try:
            yield
        finally:
            thread.join(timeout=30)
    assert waited, "nothing waited for the document"


def linked(world: World, target: UUID, observe: Any = None, **changes: Any) -> DriftInput:  # noqa: F811
    return DriftInput(**{"workspace_id": "eng", "document_id": target, "observe": observe or world.observe, "apply": True} | changes)


def committed(world: World, **changes: Callable[[Any], Any]) -> Any:  # noqa: F811
    """노드가 커밋한 뒤의 관측만 바꾼다. 시작하기 전의 관측이 쓸 수 없으면 사이클은 노드를 내보내지도 않는다."""
    return lambda run, known: world.observe(
        run, known, **{name: make(known) for name, make in changes.items() if run.base_sha != run.head_sha})


def notes(result: Any) -> list[tuple[str, str]]:
    return [(note.outcome, note.reason) for note in result.drift]


def test_stale_refresh(world: World) -> None:  # noqa: F811
    """판정과 쓰기 사이에 더 새로운 상태가 들어오거나 관측·lease가 끝나면, 문서는 남이 쓴 그대로다."""
    process = world.process()

    def run(target: UUID, observe: Any = None) -> Any:
        return process.run(world.task(process), drift=(linked(world, target, observe),))

    # 갱신이 잠금을 기다리는 동안 먼저 커밋된 것이 이긴다.
    for change in (
        "doc_version = 'v2', updated_at = clock_timestamp()",
        f"latest_code_sha = '{NEWER}', drift_status = 'stale_suspected', updated_at = clock_timestamp()",
        "latest_code_sha = 'github-pending:abc'", "drift_status = 'needs_review'",
        f"verified_commit_sha = '{HEAD}', latest_code_sha = '{HEAD}', drift_status = 'synced', updated_at = clock_timestamp()",
    ):
        target = world.document()
        with ahead(world, f"UPDATE public.documents SET {change} WHERE id = %s", target):
            result = run(target)
        row = document(world, target)
        assert (result.status, notes(result)) == (COMPLETED, [("conflict", "document_changed")]), (change, result)
        newer = {part.split(" = ")[0].strip(): part.split(" = ")[1].strip("'") for part in change.split(", ") if "clock" not in part}
        expected = {"verified_commit_sha": OLD, "latest_code_sha": OLD, "drift_status": "synced", "doc_version": "v1"} | newer
        assert {name: row[name] for name in expected} == expected, change

    # 이미 있던 보류 표시와 검증은 사람의 것이다.
    for given, note in (
        ({"latest_code_sha": "github-pending:abc"}, ("review", "github_pending")),
        ({"drift_status": "needs_review"}, ("review", "manually_protected")),
        ({"verified_commit_sha": HEAD, "latest_code_sha": NEWER, "drift_status": "stale_suspected"}, ("review", "newer_warning")),
        ({"verified_commit_sha": HEAD, "latest_code_sha": HEAD}, ("fresh", "verified_at_head")),
    ):
        before = document(world, target := world.document(**given))
        result = run(target)
        assert (result.status, notes(result), document(world, target)) == (COMPLETED, [note], before), result

    # 관측은 300초까지다. 읽을 때 이미 지났거나, 잠금을 기다리다 지나면 쓰지 않는다.
    def aged(seconds: float) -> Any:
        return committed(world, observed_at=lambda known: known.read_at - timedelta(seconds=seconds))

    before = document(world, target := world.document())
    early = run(target, lambda run, known: world.observe(run, known, observed_at=known.read_at - timedelta(seconds=301)))
    assert (early.status, early.reason, early.refs) == (HELD, "replan", (str(target), "observation_expired")), early
    assert notes(run(target, aged(301))) == [("stale_input", "observation_expired")]
    hold = "SELECT 1 FROM public.documents WHERE id = %s FOR UPDATE"
    with ahead(world, hold, target, meanwhile=lambda: time.sleep(2.5), commit=False):
        result = run(target, aged(298))
    assert (result.status, notes(result)) == (COMPLETED, [("refused", "observation_expired")]), result
    assert document(world, target) == before

    # 기다리는 동안 실행의 lease가 끝나도 쓰지 않는다. 이어받은 프로세스가 새로 보고 갱신한다.
    task = world.task(process)
    task.extra["drift"] = (linked(world, target),)
    with ahead(world, hold, target, meanwhile=lambda: world.expire(task.key), commit=False):
        lost = process.run(task)
    assert (lost.status, lost.reason, document(world, target)) == (HELD, "stale_lease", before), lost
    taken = world.process().run(task)
    assert (taken.status, notes(taken)) == (COMPLETED, [("refreshed", "linked_paths_changed")]), taken
    assert changed(before, after := document(world, target)) == WARNED and after["updated_at"] > before["updated_at"]
    assert after["verified_commit_sha"] == OLD and world.nodes(task.key) == {"n1": ("done", 2)}
    again = run(target)  # 같은 커밋의 경고는 다시 쓰지 않는다
    assert (notes(again), document(world, target)) == ([("duplicate", "already_recorded")], after)


def test_two_cycles_refresh_one_document_once(world: World) -> None:  # noqa: F811
    process, target, together = world.process(), world.document(linked_paths=["src/n1.py", "src/n2.py"]), threading.Barrier(2)

    def observe(run: Any, known: Any) -> Any:
        if run.base_sha != run.head_sha:  # 커밋한 뒤, 쓰기 직전의 관측
            together.wait(timeout=20)
        return world.observe(run, known)

    tasks = [world.task(process, step(name, "file_edit"), drift=(linked(world, target, observe),)) for name in ("n1", "n2")]
    results = race(*(lambda task=task: world.process().run(task) for task in tasks))
    assert [result.status for result in results] == [COMPLETED, COMPLETED], results
    outcomes = sorted(notes(result)[0][0] for result in results)
    assert outcomes.count("refreshed") == 1 and set(outcomes) <= {"refreshed", "duplicate", "stale_input"}, outcomes
    row = document(world, target)
    assert (row["latest_code_sha"], row["drift_status"], row["verified_commit_sha"]) == (HEAD, "stale_suspected", OLD)


def test_a_preview_writes_nothing(world: World) -> None:  # noqa: F811
    process, target = world.process(), world.document()
    before = document(world, target)
    result = process.run(world.task(process), drift=(linked(world, target, apply=False),))
    assert (result.status, notes(result), document(world, target)) == (COMPLETED, [("preview", "linked_paths_changed")], before)


# 회고 후보


def rules(world: World) -> dict[str, list[Any]]:  # noqa: F811
    """규칙, 규칙 이력, 승인함의 모든 줄과 그 줄을 쓴 트랜잭션."""
    return {name: world.query(f"SELECT to_jsonb(t)::text AS row, t.xmin::text AS written_by FROM public.{name} t ORDER BY 1") for name in RULES}


def ended(world: World, process: Any, kind: str) -> tuple[Any, Task]:  # noqa: F811
    """정한 방식으로 끝난 작업."""
    task = world.task(process)
    acts, one = task.steps["n1"], task.steps["n1"].result
    if kind == "integrity":
        task.verifier.change = lambda found: replace(found, report=found.report + b"\n")
    elif kind == "scope":
        acts.result = replace(one, changed_paths=("deploy/prod.yml",))
    elif kind == "unsafe":
        acts.acts = [RuntimeError("password=hunter2")]
    elif kind == "failing":
        task.verifier = Verifier(1)
    elif kind in ("timeout", "recovered"):
        acts.acts = [TIMEOUT] * (4 if kind == "timeout" else 1)
    return process.run(task), task


def test_terminal_candidates(world: World) -> None:  # noqa: F811
    """끝난 작업만 후보를 낸다. 어느 프로세스가 언제 물어도 같은 후보이고, 규칙과 이력은 한 줄도 바뀌지 않는다."""
    process = world.process()
    store = PostgresOperatingRulesStore(process.repo)
    own = store.create_rule(tenant_id=world.tenant, title="다른 규칙", description="다른 내용을 확인한다.")
    store.update_rule(tenant_id=world.tenant, rule_id=own.id, description="고친 다른 내용을 확인한다.")
    before, seen = rules(world), []
    assert before["operating_rules"] and before["operating_rule_history"]
    for kind, status, expected in (
        ("verified", COMPLETED, [("verified", 1)]), ("recovered", COMPLETED, [("recovered", 2)]), ("integrity", STOPPED, [("integrity", 1)]),
        ("scope", STOPPED, [("scope", 1)]), ("unsafe", STOPPED, [("unsafe", 1)]), ("failing", STOPPED, [("unsafe", 2)]),
        ("timeout", STOPPED, [("timeout", 4)]),
    ):
        result, task = ended(world, process, kind)
        assert (result.status, [(found.kind, found.supporting_count) for found in result.candidates]) == (status, expected), (kind, result)
        [found] = result.candidates
        template = TEMPLATES[found.kind]
        assert found.review_required and (found.title, found.description, found.tags) == (template.title, template.description, template.tags)
        ledger = world.ledger()
        for each in (process, world.process()):  # 다시 부른 호출과 재시작한 프로세스
            again = each.run(task)
            assert (again.status, again.candidates) == (REPLAYED if status is COMPLETED else STOPPED, result.candidates), again
        assert world.ledger() == ledger
        text = json.dumps(asdict(found), ensure_ascii=False)
        assert not [word for word in (task.key, world.tenant, HEAD, "org/app", "src/n1.py", "hunter2") if word in text]
        seen.append(found)
    assert len({found.candidate_id for found in seen}) == len(seen)
    assert rules(world) == before


def test_unfinished_tasks_give_no_candidate(world: World) -> None:  # noqa: F811
    """승인을 기다리거나, 결과를 모르거나, 다시 시도할 수 있는 작업은 아직 끝난 것이 아니다."""
    process = world.process()
    waiting = world.task(process, (step("n1", "deploy"), {"target": "org/app@prod", "approval_head": HEAD, "call": External()}))
    waiting.approve = None
    assert ((result := process.run(waiting)).status, result.candidates) == (WAITING, ())
    unknown = world.task(process, (step("n1", "private_push"), {"target": "org/app@wip", "call": External(TimeoutError())}))
    assert ((result := process.run(unknown)).status, result.candidates) == (HELD, ())
    retried = world.task(process, step("n2", "file_edit"), step("n3", "file_edit"))
    retried.steps["n2"].acts, retried.steps["n3"].acts = [TIMEOUT], [TIMEOUT]
    assert ((result := process.run(retried)).reason, result.candidates) == ("retry_later", ())
    for task in (waiting, unknown, retried):
        assert suggestions(world, process, task) == ()


def suggestions(world: World, process: Any, task: Task, principal: Any = None) -> Any:  # noqa: F811
    reader = PostgresRetrospectiveReader(process.repo, lambda _, key: process.cycle._identity(task.claim, key))
    return extract_candidates(reader, principal or task.owner, task.plan)


def test_guidance_the_owner_turned_down_is_not_suggested_again(world: World) -> None:  # noqa: F811
    process, other = world.process(), f"t-{uuid4().hex[:12]}"
    store, template = PostgresOperatingRulesStore(process.repo), TEMPLATES["scope"]
    store.create_rule(tenant_id=other, title=template.title, description=template.description)
    result, task = ended(world, process, "scope")
    assert [found.kind for found in result.candidates] == ["scope"]  # 다른 테넌트의 규칙은 상관없다
    rule = store.create_rule(tenant_id=world.tenant, title=template.title, description=template.description)
    store.delete_rule(tenant_id=world.tenant, rule_id=rule.id)
    before = rules(world)
    assert process.run(task).candidates == () and rules(world) == before


# 테넌트와 워크스페이스


def everything(world: World, *documents: UUID) -> tuple[Any, ...]:  # noqa: F811
    """이 테넌트가 가진 것 전부: 원장, 선점, Jira, 규칙, 문서."""
    return world.ledger(), rules(world), [document(world, each) for each in documents]


def test_tenant_boundary(world: World) -> None:  # noqa: F811
    """티켓 키, 사용자, 저장소, 경로, 워크스페이스 이름이 모두 같은 두 테넌트. 한쪽의 정지와 갱신이 다른 쪽에 닿지 않는다."""
    other = World(world.dsn)
    other.project, other.repos = world.project, world.repos  # 연 저장소는 fixture가 함께 닫는다
    mine, theirs = world.process(), other.process()
    ours, ops, foreign = world.document(), world.document(workspace_id="ops"), other.document()
    task, twin = (each.task(process, (step("n1", "deploy"), {"target": "org/app@prod", "approval_head": HEAD, "call": External()}))
                  for each, process in ((world, mine), (other, theirs)))
    assert (task.key, task.owner.user_id, task.plan.plan) == (twin.key, twin.owner.user_id, twin.plan.plan) and world.tenant != other.tenant

    # 같은 키가 한쪽에서만 기다린다.
    task.approve = None
    before = everything(other, foreign)
    waiting = mine.run(task)
    assert (waiting.status, waiting.counts.nodes.blocked, [wait.task_key for wait in waiting.waits]) == (WAITING, 1, [task.key]), waiting
    assert theirs.cycle.port.waiting(other.tenant, twin.owner.user_id) == () and theirs.cycle.port.counts(other.tenant).nodes.blocked == 0

    # 내 문서만 갱신한다. 다른 워크스페이스와 다른 테넌트의 문서는 id를 알아도 없는 것이다.
    kept, task.approve = [document(world, ops), document(other, foreign)], answer()
    done = mine.run(task, drift=(linked(world, ours), linked(world, ops), linked(world, foreign), linked(world, foreign, workspace_id="ops")))
    assert (done.status, notes(done)) == (COMPLETED, [("refreshed", "linked_paths_changed"), *[("review", "document_missing")] * 3]), done
    assert document(world, ours)["latest_code_sha"] == HEAD and [document(world, ops), document(other, foreign)] == kept
    for workspace, target in (("eng", ops), ("ops", ours), ("eng", foreign)):
        assert read_snapshot(mine.repo, world.tenant, workspace, target) is None
    lying = world.task(mine)  # 다른 워크스페이스를 보고 온 관측으로는 쓰지 못한다
    result = mine.run(lying, drift=(linked(world, ops, committed(world, workspace_id=lambda _: "eng"), workspace_id="ops"),))
    assert (notes(result), document(world, ops)) == ([("stale_input", "other_workspace")], kept[0]), result
    assert everything(other, foreign) == before

    # 다른 테넌트의 같은 키는 멈춘다. 이쪽의 완료와 집계는 그대로다.
    settled = everything(world, ours, ops)
    twin.steps["n1"].acts, twin.approve = [RuntimeError("unknown")], answer()
    stopped = theirs.run(twin)
    assert (stopped.status, stopped.fault_ref.tenant_id, stopped.counts.open_stops, stopped.counts.nodes.failed) == (STOPPED, other.tenant, 1, 1)
    assert (stopped.counts.nodes.done, stopped.counts.nodes.blocked, stopped.waits) == (0, 0, ()), stopped
    replayed = mine.run(task)
    assert (replayed.status, replayed.counts.open_stops, replayed.counts.nodes.failed, replayed.counts.nodes.done) == (REPLAYED, 0, 0, 2)
    assert everything(world, ours, ops) == settled and world.rows("faults") == []

    # 후보와 근거는 섞이지 않고, 남의 신원이나 계획으로는 읽을 수 없다.
    assert [found.kind for found in replayed.candidates] == ["verified"] and [found.kind for found in stopped.candidates] == ["unsafe"]
    assert not {ref for found in replayed.candidates for ref in found.evidence_refs} & {ref for found in stopped.candidates for ref in found.evidence_refs}
    snapshot = everything(world, ours, ops), everything(other, foreign)
    assert suggestions(world, mine, task, twin.owner) == suggestions(world, mine, replace(task, plan=twin.plan)) == ()
    for process, stray in ((mine, twin), (theirs, task)):
        with pytest.raises(PermissionError):
            process.run(stray)
        for wrong in (replace(stray, owner=process_owner(process, task, twin)), replace(stray, claim=replace(stray.claim, tenant_id="another"))):
            with pytest.raises((PermissionError, ValueError)):
                process.run(wrong)
    assert (everything(world, ours, ops), everything(other, foreign)) == snapshot

    # 원장의 행 수준 보안도 같은 답을 한다. 테넌트를 정하지 않은 세션에는 아무것도 없다.
    tables = [f"task_execution_{name}" for name in ("nodes", "evidence", "decisions", "effects", "faults", "jira_intents")] + ["task_hub_state"]
    for name in tables:
        for each in (world, other):
            assert {row["tenant_id"] for row in each.query(f"SELECT tenant_id FROM public.{name}")} <= {each.tenant}, name
        with psycopg.connect(world.dsn) as conn:
            assert conn.execute(f"SELECT count(*) FROM public.{name}").fetchone() == (0,), name


def process_owner(process: Any, *tasks: Task) -> Any:
    """이 프로세스가 맡은 테넌트의 사용자. 이름은 같고 테넌트만 다르다."""
    return next(task.owner for task in tasks if task.owner.tenant_id == process.cycle.tenant_id)
