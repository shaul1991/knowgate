"""실행 스케줄러(scheduler.py)와 디스패처(dispatch.py)의 계약.

검증된 계획(1C)을 실행 원장(1D)에 등록하고, 정책(1A)을 통과한 노드만 짧은 실행권으로 내보내는지
비특권 앱 롤로 접속한 PostgreSQL에서 확인한다. PostgreSQL 준비 규칙은 tests/test_execution_1d.py와 같다.
"""

from __future__ import annotations

from dataclasses import replace
from enum import StrEnum
from typing import Any
from uuid import uuid4

import pytest
import test_execution_1d as ledger

from knowgate.tasks.dispatch import (
    DEFAULT_LEASE_SECONDS,
    MAX_LEASE_SECONDS,
    AwaitingDecision,
    DiffRejected,
    Dispatcher,
    DispatchRefused,
    ExecutionGrant,
    PolicyDenied,
)
from knowgate.tasks.execution_store import (
    ExecutionError,
    NodeNotReady,
    PathConflict,
    PostgresExecutionStore,
    StaleLease,
)
from knowgate.tasks.plan import ExecutionPlan, InvalidPlanError, PlanNode, plan_digest
from knowgate.tasks.policy import (
    ActionPolicyTable,
    Approval,
    PolicyFloor,
    PolicyOverrides,
    PolicyVersion,
)
from knowgate.tasks.scheduler import (
    DENIED_PREFIX,
    PLAN_NODE,
    WAITING_PREFIX,
    NodeState,
    PolicyContext,
    Scheduler,
)

dsn, store, tenant = ledger.dsn, ledger.store, ledger.tenant  # 1D와 같은 데이터베이스 준비를 쓴다
REPO, MAIN, SHA = "org/app", "main-session", "a" * 40
APPROVED = [Approval("deploy", "user_direct")]


def node(node_id: str, *, action: str = "file_edit", paths: tuple[str, ...] | None = None, deps: tuple[str, ...] = (), max_lines: int = 100) -> PlanNode:
    return PlanNode(
        node_id, goal=f"do {node_id}", non_goals=("nothing else",), verification_contract=("tests pass",),
        action_kind=action, write_paths=(f"src/{node_id}.py",) if paths is None else paths, max_lines=max_lines,
        depends_on=deps,
    )


def dispatcher(store: PostgresExecutionStore, tenant_id: str, *nodes: PlanNode, task_key: str = "T-1", **policy: Any) -> Dispatcher:
    scheduler = Scheduler(store, tenant_id, task_key, REPO, ExecutionPlan("plan-1", nodes), PolicyContext(**policy))
    scheduler.register()
    return Dispatcher(scheduler, coordinator=MAIN)


def done(d: Dispatcher, grant: ExecutionGrant, **changes: Any) -> dict[str, Any]:
    result = {"head_sha": SHA, "changed_paths": [f"src/{grant.node_id}.py"], "added_lines": 10, "deleted_lines": 2}
    return d.complete(grant, **(result | changes))


def locks(dsn: str, tenant_id: str, node_id: str | None = None) -> list[dict[str, Any]]:
    with ledger.session(dsn, tenant_id) as conn:
        return conn.execute(
            "SELECT task_key, node_id, normalized_path, lease_id FROM public.task_execution_path_locks"
            " WHERE %s::text IS NULL OR node_id = %s ORDER BY normalized_path", (node_id, node_id),
        ).fetchall()


def states(d: Dispatcher, **options: Any) -> dict[str, str]:
    return {name: view.state.value for name, view in d.scheduler.views(**options).items()}


def test_two_executors_racing_for_one_node_have_exactly_one_winner(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    plan = (node("n1", paths=("src/a.py", "src/b")),)
    dispatchers = [dispatcher(store, tenant, *plan) for _ in range(ledger.RACES)]  # 실행자마다 자기 스케줄러를 쓴다
    results = ledger.race(*(lambda i=i: dispatchers[i].dispatch("n1", holder=f"exec-{i}") for i in range(ledger.RACES)))

    grants = [result for result in results if isinstance(result, ExecutionGrant)]
    assert len(grants) == 1, results
    assert all(isinstance(result, NodeNotReady) for result in results if result is not grants[0]), results
    row = store.get_node(tenant, "T-1", "n1")
    assert (row["holder"], row["lease_id"], row["attempt"], row["held"]) == (grants[0].holder, grants[0].lease_id, 1, True)
    assert [(lock["normalized_path"], lock["lease_id"]) for lock in locks(dsn, tenant)] == [
        ("src/a.py", grants[0].lease_id), ("src/b", grants[0].lease_id),
    ]
    loser = next(d for d, result in zip(dispatchers, results, strict=True) if result is not grants[0])
    with pytest.raises(NodeNotReady):
        loser.dispatch("n1", holder="late")


def test_racing_executors_of_two_tasks_cannot_both_reserve_one_path(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    one = dispatcher(store, tenant, node("n1", paths=("src",)), task_key="T-1")
    two = dispatcher(store, tenant, node("n2", paths=("SRC/deep/file.py",)), task_key="T-2")
    results = ledger.race(lambda: one.dispatch("n1", holder="exec-1"), lambda: two.dispatch("n2", holder="exec-2"))

    assert sorted(type(result).__name__ for result in results) == ["ExecutionGrant", "PathConflict"], results
    winner = next(result for result in results if isinstance(result, ExecutionGrant))
    assert [lock["lease_id"] for lock in locks(dsn, tenant)] == [winner.lease_id]
    loser, name = (two, "n2") if winner.node_id == "n1" else (one, "n1")
    assert loser.scheduler.views()[name].state is NodeState.READY  # 거부된 쪽은 아무것도 쥐지 않았다
    (one if winner.node_id == "n1" else two).fail(winner)
    assert isinstance(loser.dispatch(name, holder="exec-late"), ExecutionGrant)


def test_blocked_siblings_do_not_stop_independent_nodes(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(
        store, tenant,
        node("hitl", action="deploy"), node("denied", action="secret_commit"), node("unknown", action="teleport"),
        node("broken"), node("busy"), node("free"),
        node("after_hitl", deps=("hitl",)), node("after_broken", deps=("broken",)), node("after_free", deps=("free",)),
    )
    assert d.scheduler.ready() == ("broken", "busy", "free")
    busy = d.dispatch("busy", holder="exec-busy")
    d.fail(d.dispatch("broken", holder="exec-broken"))

    with pytest.raises(AwaitingDecision) as waiting:
        d.dispatch("hitl", holder="exec-1")
    assert waiting.value.view.decision.outcome == "await_approval"
    with pytest.raises(AwaitingDecision):  # 표에 없는 행동도 승인을 기다린다
        d.dispatch("unknown", holder="exec-1")
    with pytest.raises(PolicyDenied) as denied:
        d.dispatch("denied", holder="exec-1", approvals=[Approval("secret_commit", "user_direct")])
    assert denied.value.view.decision.outcome == "deny"
    rows = {name: store.get_node(tenant, "T-1", name) for name in ("hitl", "denied", "unknown")}
    assert all(row["status"] == "blocked" and row["attempt"] == 0 and row["lease_id"] is None for row in rows.values())
    assert rows["hitl"]["blocked_reason"].startswith(WAITING_PREFIX)
    assert rows["denied"]["blocked_reason"].startswith(DENIED_PREFIX)
    assert {lock["node_id"] for lock in locks(dsn, tenant)} == {"busy"}  # 대기·차단 노드는 경로를 쥐지 않는다

    assert states(d) == {
        "hitl": "waiting_decision", "unknown": "waiting_decision", "denied": "blocked", "broken": "failed",
        "busy": "running", "free": "ready", "after_hitl": "pending", "after_broken": "pending", "after_free": "pending",
    }
    assert d.scheduler.views()["after_hitl"].waits_on == ("hitl",)
    assert d.scheduler.ready() == ("free",)
    free = d.dispatch("free", holder="exec-free")
    assert done(d, free)["status"] == "done"
    assert d.scheduler.ready() == ("after_free",)
    assert done(d, d.dispatch("after_free", holder="exec-free"))["status"] == "done"
    for blocked_child in ("after_hitl", "after_broken"):
        with pytest.raises(NodeNotReady, match="waits on"):
            d.dispatch(blocked_child, holder="exec-1")

    # 승인은 사용자에게서 직접 온 것만 대기를 푼다. 실패한 노드는 다시 시키겠다고 밝혀야 한다.
    with pytest.raises(AwaitingDecision):
        d.dispatch("hitl", holder="exec-1", approvals=[Approval("deploy", "ticket_comment"), Approval("merge_main", "user_direct")])
    assert d.scheduler.ready(approvals={"hitl": APPROVED}) == ("hitl",)
    assert done(d, d.dispatch("hitl", holder="exec-1", approvals=APPROVED), approvals=APPROVED)["status"] == "done"
    with pytest.raises(NodeNotReady, match="retry"):
        d.dispatch("broken", holder="exec-2")
    assert d.dispatch("broken", holder="exec-2", retry=True).attempt == 2
    assert done(d, busy)["status"] == "done"
    assert d.scheduler.ready() == ("after_hitl",)


def test_running_node_that_waits_for_a_decision_gives_its_paths_back(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1", paths=("src/shared",)), node("child", deps=("n1",)))
    other = dispatcher(store, tenant, node("n2", paths=("src/shared/x.py",)), task_key="T-2")
    grant = d.dispatch("n1", holder="exec-1")
    with pytest.raises(PathConflict):
        other.dispatch("n2", holder="exec-2")

    row = d.await_decision(grant, "needs the owner to pick a schema")
    assert row["status"] == "blocked" and row["blocked_reason"] == WAITING_PREFIX + "needs the owner to pick a schema"
    assert locks(dsn, tenant) == []
    assert states(d) == {"n1": "waiting_decision", "child": "pending"}
    for write in (
        lambda: d.checkpoint(grant, last_step="kept going", next_action="push"),
        lambda: d.renew(grant),
        lambda: done(d, grant, changed_paths=["src/shared/a.py"]),
    ):
        with pytest.raises(StaleLease):
            write()
    assert done(other, other.dispatch("n2", holder="exec-2"), changed_paths=["src/shared/x.py"])["status"] == "done"
    # 실행 중에 건 대기는 정책 재평가만으로는 풀리지 않는다.
    with pytest.raises(AwaitingDecision):
        d.dispatch("n1", holder="exec-1")
    assert d.dispatch("n1", holder="exec-1", retry=True).attempt == 2


def test_executor_with_an_expired_lease_cannot_checkpoint_or_report(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1"), node("child", deps=("n1",)))
    old = d.dispatch("n1", holder="exec-old")
    d.checkpoint(old, last_step="edited", next_action="test", head_sha=SHA)
    ledger.expire(dsn, tenant, "n1")

    writes = (
        lambda grant: d.checkpoint(grant, last_step="late", next_action="push", head_sha="b" * 40),
        lambda grant: d.renew(grant),
        lambda grant: done(d, grant),
        lambda grant: done(d, grant, changed_paths=["src/undeclared.py"], added_lines=9999),  # diff보다 lease를 먼저 본다
        lambda grant: d.fail(grant),
        lambda grant: d.await_decision(grant, "late question"),
    )
    for write in writes:
        with pytest.raises(StaleLease):
            write(old)
    assert states(d) == {"n1": "ready", "child": "pending"}  # 만료된 노드는 다시 내보낼 수 있다

    new = d.dispatch("n1", holder="exec-new")
    assert (new.attempt, new.lease_id != old.lease_id) == (2, True)
    for write in writes:
        with pytest.raises(StaleLease):
            write(old)
    row = store.get_node(tenant, "T-1", "n1")
    assert (row["status"], row["holder"], row["last_step"], row["head_sha"]) == ("running", "exec-new", "edited", SHA)
    assert done(d, new)["status"] == "done"
    with pytest.raises(StaleLease):
        done(d, old)
    assert d.scheduler.ready() == ("child",)


def test_dispatch_refuses_an_unfinished_dependency_and_an_invalid_or_foreign_plan(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("first"), node("second", deps=("first",)), node("third", deps=("second",)))
    for early in ("second", "third"):
        with pytest.raises(NodeNotReady, match="waits on"):
            d.dispatch(early, holder="exec-1")
    first = d.dispatch("first", holder="exec-1")
    with pytest.raises(NodeNotReady, match="waits on"):  # 선행 노드가 실행 중인 것은 끝난 것이 아니다
        d.dispatch("second", holder="exec-2")
    done(d, first)
    assert d.scheduler.ready() == ("second",)
    with pytest.raises(NodeNotReady):
        d.dispatch("first", holder="exec-1")
    with pytest.raises(LookupError):
        d.dispatch("missing", holder="exec-1")
    assert locks(dsn, tenant) == []

    invalid = (
        (node("a", paths=("src/x",)), node("b", paths=("SRC/x/y.py",))),  # 병렬 노드의 경로가 겹친다
        (node("a", deps=("b",)), node("b", deps=("a",))),
        (node("a", max_lines=2501),),
        (),
    )
    for nodes in invalid:
        with pytest.raises(InvalidPlanError):
            Scheduler(store, tenant, "T-bad", REPO, ExecutionPlan("plan-bad", nodes))
    with ledger.session(dsn, tenant) as conn:
        assert ledger.count(conn, "nodes", "task_key = 'T-bad'") == 0

    # 원장에 등록되지 않았거나 다르게 등록된 계획으로는 내보내지 않는다.
    unregistered = Dispatcher(Scheduler(store, tenant, "T-new", REPO, ExecutionPlan("plan-1", (node("n1"),))), coordinator=MAIN)
    with pytest.raises(ExecutionError, match="not registered"):
        unregistered.dispatch("n1", holder="exec-1")
    changed = Scheduler(store, tenant, "T-1", REPO, ExecutionPlan("plan-1", (node("first", paths=("src/other.py",)),)))
    with pytest.raises(ExecutionError, match="different plan"):
        changed.register()
    with pytest.raises(ExecutionError, match="different plan"):
        Dispatcher(changed, coordinator=MAIN).dispatch("first", holder="exec-1", retry=True)
    assert d.scheduler.digest == plan_digest(d.scheduler.plan) != changed.digest


def test_policy_overrides_and_labels_stop_dispatch(store: PostgresExecutionStore, tenant: str) -> None:
    plan = (node("n1"), node("n2"))
    killed = dispatcher(store, tenant, *plan, overrides=PolicyOverrides(kill_switches=frozenset({"file_edit"})))
    with pytest.raises(PolicyDenied):
        killed.dispatch("n1", holder="exec-1", approvals=[Approval("file_edit", "user_direct")])
    labelled = dispatcher(store, tenant, *plan, labels=("oversight:hitl",))
    with pytest.raises(AwaitingDecision):
        labelled.dispatch("n2", holder="exec-1")
    assert states(killed) == {"n1": "blocked", "n2": "blocked"}
    assert states(labelled) == {"n1": "waiting_decision", "n2": "waiting_decision"}  # 보는 쪽의 정책으로 다시 평가한다

    # 정책이 풀리면 정책으로 세워 둔 노드는 다시 평가되어 나간다.
    plain = dispatcher(store, tenant, *plan)
    assert plain.scheduler.ready() == ("n1", "n2")
    assert plain.dispatch("n1", holder="exec-1").attempt == 1
    external = dispatcher(store, tenant, node("n3"), task_key="T-2", effects={"n3": ("external_send",)})
    with pytest.raises(AwaitingDecision):
        external.dispatch("n3", holder="exec-1")
    watching = dispatcher(
        store, tenant, node("n4", action="deploy"), task_key="T-3",
        table=ActionPolicyTable(PolicyVersion(1, 0), {"deploy": PolicyFloor.HITL}, mode="observe_only"),
    )
    assert watching.dispatch("n4", holder="exec-1").policy_version == "1.0"  # observe_only는 기록만 한다


def test_executor_gets_a_short_node_lease_separate_from_the_main_session(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1"), node("n2"))
    with pytest.raises(ValueError, match="separate executor"):
        d.dispatch("n1", holder=MAIN)
    for seconds in (0, -1, MAX_LEASE_SECONDS + 1, 1.5, True):
        with pytest.raises(ValueError, match="lease_seconds"):
            d.dispatch("n1", holder="exec-1", lease_seconds=seconds)
    assert locks(dsn, tenant) == [] and states(d) == {"n1": "ready", "n2": "ready"}

    def seconds_left(name: str) -> float:
        with ledger.session(dsn, tenant) as conn:
            return conn.execute(
                "SELECT extract(epoch FROM lease_expires_at - clock_timestamp())::float8 AS s"
                " FROM public.task_execution_nodes WHERE node_id = %s", (name,),
            ).fetchone()["s"]

    one, two = d.dispatch("n1", holder="exec-1"), d.dispatch("n2", holder="exec-2", lease_seconds=30)
    assert (one.task_key, one.node_id, one.holder, one.attempt, one.plan_digest) == ("T-1", "n1", "exec-1", 1, d.scheduler.digest)
    assert one.lease_id != two.lease_id and len(one.policy_digest) == 64
    assert DEFAULT_LEASE_SECONDS - 5 < seconds_left("n1") <= DEFAULT_LEASE_SECONDS <= MAX_LEASE_SECONDS
    assert 25 < seconds_left("n2") <= 30

    renewed = d.renew(two, lease_seconds=MAX_LEASE_SECONDS)
    assert renewed.lease_id == two.lease_id and renewed.expires_at > two.expires_at
    assert MAX_LEASE_SECONDS - 5 < seconds_left("n2") <= MAX_LEASE_SECONDS
    assert seconds_left("n1") <= DEFAULT_LEASE_SECONDS  # 한 노드의 갱신은 다른 노드의 실행권을 늘리지 않는다
    with pytest.raises(ValueError, match="lease_seconds"):
        d.renew(two, lease_seconds=MAX_LEASE_SECONDS + 1)
    with pytest.raises(StaleLease):  # 다른 노드의 실행권으로는 쓸 수 없다
        d.checkpoint(replace(one, node_id="n2", write_paths=two.write_paths), last_step="x", next_action="y")
    with pytest.raises(ExecutionError, match="another task"):
        d.checkpoint(replace(one, task_key="T-9"), last_step="x", next_action="y")

    # 회수: 메인 세션이 실행권 없이도 거둘 수 있고, 거둔 뒤에는 그 실행자가 쓸 수 없다.
    row = d.revoke("n1", "executor went silent")
    assert (row["status"], row["blocked_reason"]) == ("blocked", "revoked:executor went silent")
    assert [lock["node_id"] for lock in locks(dsn, tenant)] == ["n2"]
    for write in (lambda: d.checkpoint(one, last_step="x", next_action="y"), lambda: d.renew(one), lambda: done(d, one)):
        with pytest.raises(StaleLease):
            write()
    assert done(d, renewed)["status"] == "done"
    with pytest.raises(NodeNotReady, match="retry"):
        d.dispatch("n1", holder="exec-3")
    again = d.dispatch("n1", holder="exec-3", retry=True)
    assert (again.attempt, again.lease_id != one.lease_id) == (2, True)
    ledger.expire(dsn, tenant, "n1")
    assert d.revoke("n1", "expired anyway")["status"] == "blocked"  # 만료된 실행권도 거둘 수 있다
    with pytest.raises(NodeNotReady):
        d.revoke("n2", "already done")


def test_result_is_accepted_only_when_the_actual_diff_fits_the_node(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1", paths=("src/pkg", "README.md"), max_lines=50), node("check", paths=(), max_lines=0))
    grant = d.dispatch("n1", holder="exec-1")
    rejected = (
        ({"changed_paths": ["src/pkg/a.py", "src/other.py"]}, "undeclared_write"),
        ({"changed_paths": [("src/pkg/a.py", "docs/a.py")]}, "undeclared_write"),
        ({"changed_paths": ["src/pkg/a.py"], "added_lines": 40, "deleted_lines": 11}, "line_limit_exceeded"),
        ({"changed_paths": ["readme.md"]}, "undeclared_write"),
        ({"changed_paths": [], "added_lines": 3}, "invalid_diff"),
    )
    for changes, code in rejected:
        with pytest.raises(DiffRejected) as refused:
            done(d, grant, **changes)
        assert code in refused.value.result.codes, changes
        assert store.get_node(tenant, "T-1", "n1")["status"] == "running"  # 고쳐서 다시 보고할 수 있다
    row = done(d, grant, changed_paths=["src/pkg/a.py", ("README.md", "src/pkg/README.md")], added_lines=40, deleted_lines=10)
    assert (row["status"], row["head_sha"], row["held"]) == ("done", SHA, False)
    assert locks(dsn, tenant) == []
    with pytest.raises(StaleLease):  # 끝난 노드는 다시 보고할 수 없다
        done(d, grant, changed_paths=["src/pkg/a.py"])

    check = d.dispatch("check", holder="verifier-1")
    with pytest.raises(DiffRejected):
        done(d, check, changed_paths=["src/pkg/a.py"], added_lines=1, deleted_lines=0)
    assert done(d, check, changed_paths=[], added_lines=0, deleted_lines=0)["status"] == "done"


def test_policy_is_evaluated_again_on_the_files_really_changed(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    # 디렉터리를 선언하면 그 안에 승인이 필요한 파일이 들어갈 수 있다. 내보내기 전에 묻는다.
    d = dispatcher(store, tenant, node("schema", paths=("db",)), node("ci", paths=(".github",)), node("plain", paths=("docs",)))
    deep = dispatcher(store, tenant, node("deep", paths=("db\\migrations/2026",)), task_key="T-deep")
    for one, name in ((d, "schema"), (d, "ci"), (deep, "deep")):
        with pytest.raises(AwaitingDecision) as waiting:
            one.dispatch(name, holder="exec-1")
        assert any(reason.startswith("path:") for reason in waiting.value.view.decision.reasons), name
    assert d.scheduler.ready() == ("plain",)

    # 승인받고 나간 노드도 실제로 바꾼 파일은 결과 보고 때 다시 본다. 금지된 파일은 승인이 있어도 받지 않는다.
    table = ActionPolicyTable(
        PolicyVersion(2, 0), {"file_edit": PolicyFloor.HOTL},
        paths={"src/[s]ecret.py": PolicyFloor.HITL, "src/[k]eys.py": PolicyFloor.DENY},
    )
    approved = [Approval("file_edit", "approval_inbox")]
    for attempt, (changed, error) in enumerate((("src/Secret.py", AwaitingDecision), ("src/keys.py", PolicyDenied)), start=1):
        task_key = f"T-{attempt + 1}"
        g = dispatcher(store, tenant, node("n1", paths=("src",)), task_key=task_key, table=table)
        with pytest.raises(AwaitingDecision):  # src 아래에 승인이 필요하거나 금지된 파일이 있을 수 있다
            g.dispatch("n1", holder="exec-1")
        grant = g.dispatch("n1", holder="exec-1", approvals=approved)
        assert grant.policy_version == "2.0"
        with pytest.raises(error) as refused:
            done(g, grant, changed_paths=[changed], approvals=approved if error is PolicyDenied else ())
        assert isinstance(refused.value, DispatchRefused)
        row = store.get_node(tenant, task_key, "n1")
        prefix = WAITING_PREFIX if error is AwaitingDecision else DENIED_PREFIX
        assert row["status"] == "blocked" and row["blocked_reason"].startswith(prefix) and row["head_sha"] == SHA
        assert locks(dsn, tenant, "n1") == []  # 세워 둔 노드는 경로를 반납한다
        with pytest.raises(StaleLease):
            done(g, grant, changed_paths=["src/ok.py"])
        again = g.dispatch("n1", holder="exec-1", approvals=approved)
        assert again.attempt == 2
        done(g, again, changed_paths=[changed if error is AwaitingDecision else "src/ok.py"], approvals=approved)
        assert store.get_node(tenant, task_key, "n1")["status"] == "done"


def test_declared_directories_meet_policy_globs_exactly(store: PostgresExecutionStore, tenant: str) -> None:
    table = ActionPolicyTable(
        PolicyVersion(1, 0), {"file_edit": PolicyFloor.HOTL},
        paths={"src/?.py": PolicyFloor.HITL, "db/migrations/*": PolicyFloor.HITL, "lib/[!a-y]*/x": PolicyFloor.HITL},
    )
    cases = {
        "readme": (("src/docs/readme.md",), False),  # '?'는 한 글자다: src/docs 아래에는 src/?.py가 없다
        "docs": (("src/docs",), False),
        "top": (("SRC",), True),  # src/x.py
        "wide": (("\uff44\uff42",), True),  # 전각 'ｄｂ'는 정책이 보는 철자로 db다
        "deeper": (("db/migrations/2026/q1",), True),
        "sibling": (("db/seeds",), False),
        "classy": (("lib",), True),  # lib/z/x
        "outside": (("lib/abc",), False),
        "file": (("src/a.py.bak",), False),
    }
    for index, (name, (paths, waits)) in enumerate(cases.items()):
        d = dispatcher(store, tenant, node(name, paths=paths), task_key=f"T-{index}", table=table)
        assert states(d) == {name: "waiting_decision" if waits else "ready"}, name
        assert states(d, approvals={name: [Approval("file_edit", "user_direct")]}) == {name: "ready"}, name
    with pytest.raises(AwaitingDecision):
        dispatcher(store, tenant, node("wide", paths=("\uff44\uff42",)), task_key="T-wide").dispatch("wide", holder="exec-1")
    pem = ActionPolicyTable(PolicyVersion(1, 0), {"file_edit": PolicyFloor.HOTL}, paths={"*.pem": PolicyFloor.HITL})
    with pytest.raises(AwaitingDecision):  # '*'는 '/'도 넘는다: certs/x.pem
        dispatcher(store, tenant, node("certs", paths=("certs",)), task_key="T-pem", table=pem).dispatch("certs", holder="exec-1")


def test_registered_plan_cannot_be_swapped_for_another(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    def plan(action: str = "secret_commit", max_lines: int = 100, child_action: str = "file_edit") -> ExecutionPlan:
        return ExecutionPlan("plan-1", (node("n1", action=action, max_lines=max_lines), node("child", deps=("n1",), action=child_action)))

    d = dispatcher(store, tenant, *plan().nodes)
    with pytest.raises(PolicyDenied):
        d.dispatch("n1", holder="exec-1")
    bound = store.get_node(tenant, "T-1", PLAN_NODE)
    assert (bound["repo"], bound["depends_on"], bound["status"]) == (REPO, [d.scheduler.digest], "pending")

    # 경로와 선후 관계가 같아도 행동·줄 예산·계약·저장소가 다르면 다른 계획이다.
    swapped = {
        "action": Scheduler(store, tenant, "T-1", REPO, plan(action="file_edit")),
        "budget": Scheduler(store, tenant, "T-1", REPO, plan(max_lines=2000)),
        "child": Scheduler(store, tenant, "T-1", REPO, plan(child_action="deploy")),
        "plan_id": Scheduler(store, tenant, "T-1", REPO, ExecutionPlan("plan-2", plan().nodes)),
        "repo": Scheduler(store, tenant, "T-1", "org/other", plan()),
    }
    for what, other in swapped.items():
        with pytest.raises(ExecutionError, match="different plan"):
            other.register()
        with pytest.raises(ExecutionError, match="different plan"):
            other.views()
        for call in (
            lambda other=other: Dispatcher(other, coordinator=MAIN).dispatch("n1", holder="exec-1", retry=True),
            lambda other=other: Dispatcher(other, coordinator=MAIN).dispatch("child", holder="exec-1"),
            lambda other=other: Dispatcher(other, coordinator=MAIN).revoke("n1", "take over"),
        ):
            with pytest.raises(ExecutionError, match="different plan"):
                call()
        assert states(d) == {"n1": "blocked", "child": "pending"}, what
    assert store.get_node(tenant, "T-1", PLAN_NODE)["depends_on"] == [d.scheduler.digest]
    with ledger.session(dsn, tenant) as conn:
        assert ledger.count(conn, "nodes", "task_key = 'T-1'") == 3 and ledger.count(conn, "path_locks") == 0
    with pytest.raises(NodeNotReady):  # 계획 행은 실행권의 대상이 아니다
        store.claim_node(tenant, "T-1", PLAN_NODE, holder="exec-1")
    d.scheduler.register()  # 같은 계획의 재등록은 그대로 통과한다

    # 동시에 등록한 서로 다른 두 계획 중 하나만 그 작업의 계획이 된다.
    rivals = [Scheduler(store, tenant, "T-race", REPO, ExecutionPlan("plan-1", (node("n1", max_lines=budget),))) for budget in range(1, ledger.RACES + 1)]
    results = ledger.race(*(rival.register for rival in rivals))
    winners = [rival for rival, result in zip(rivals, results, strict=True) if isinstance(result, list)]
    assert len(winners) == 1 and sum(isinstance(result, ExecutionError) for result in results) == ledger.RACES - 1, results
    assert store.get_node(tenant, "T-race", PLAN_NODE)["depends_on"] == [winners[0].digest]
    assert Dispatcher(winners[0], coordinator=MAIN).dispatch("n1", holder="exec-1").max_lines == winners[0].node("n1").max_lines


def test_result_is_checked_against_the_registered_plan_only(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1", max_lines=1))
    grant = d.dispatch("n1", holder="exec-1")
    assert (grant.repo, grant.max_lines, grant.write_paths, grant.plan_digest) == (REPO, 1, ("src/n1.py",), d.scheduler.digest)
    big = {"changed_paths": ["src/undeclared.py"], "added_lines": 100, "deleted_lines": 0}

    def loose(repo: str = REPO, task_key: str = "T-1") -> Dispatcher:  # 등록하지 않은, 훨씬 넓은 계획
        plan = ExecutionPlan("plan-1", (node("n1", paths=("src",), max_lines=100),))
        return Dispatcher(Scheduler(store, tenant, task_key, repo, plan), coordinator=MAIN)

    writes = (
        lambda via, presented: done(via, presented, **big),
        lambda via, presented: via.checkpoint(presented, last_step="x", next_action="y", head_sha="b" * 40),
        lambda via, presented: via.renew(presented),
        lambda via, presented: via.fail(presented),
        lambda via, presented: via.await_decision(presented, "let me through"),
    )
    for other in (loose("org/other"), loose()):
        s = other.scheduler
        forged = replace(grant, repo=s.repo, plan_digest=s.digest, max_lines=100, write_paths=s.write_paths("n1"))
        for presented, message in ((grant, "issued under a different plan"), (forged, "registered with a different plan")):
            for write in writes:
                with pytest.raises(ExecutionError, match=message):
                    write(other, presented)
    unregistered = loose(task_key="T-none")
    s = unregistered.scheduler
    with pytest.raises(ExecutionError, match="not registered"):
        done(unregistered, replace(grant, task_key="T-none", plan_digest=s.digest, max_lines=100, write_paths=s.write_paths("n1")), **big)
    for field, value in (("max_lines", 100), ("write_paths", ("src",)), ("repo", "org/other"), ("plan_digest", "0" * 64)):
        with pytest.raises(ExecutionError, match="issued under a different plan"):  # 등록된 쪽도 고친 실행권은 받지 않는다
            done(d, replace(grant, **{field: value}), **big)

    row = store.get_node(tenant, "T-1", "n1")
    assert (row["status"], row["held"], row["last_step"], row["head_sha"]) == ("running", True, None, None)
    assert [lock["normalized_path"] for lock in locks(dsn, tenant)] == ["src/n1.py"]
    with pytest.raises(DiffRejected) as refused:
        done(d, grant, **big)
    assert set(refused.value.result.codes) == {"undeclared_write", "line_limit_exceeded"}
    assert done(d, grant, added_lines=1, deleted_lines=0)["status"] == "done"


@pytest.mark.parametrize("interference", ["hold", "fail", "revoke"])
def test_delayed_dispatch_cannot_take_back_a_held_failed_or_revoked_node(
    store: PostgresExecutionStore, dsn: str, tenant: str, monkeypatch: pytest.MonkeyPatch, interference: str,
) -> None:
    d, slow = dispatcher(store, tenant, node("n1")), dispatcher(store, tenant, node("n1"))
    fresh_views = Scheduler.views

    def stale_views(self: Scheduler, **options: Any) -> Any:
        """ready라고 본 뒤, 선점하기 전에 다른 실행자가 그 노드를 실행하고 내려놓는다."""
        views = fresh_views(self, **options)
        if self is not slow.scheduler:
            return views
        grant = d.dispatch("n1", holder="exec-1")
        {"hold": lambda: d.await_decision(grant, "which schema?"), "fail": lambda: d.fail(grant), "revoke": lambda: d.revoke("n1", "silent")}[interference]()
        return views

    monkeypatch.setattr(Scheduler, "views", stale_views)
    with pytest.raises(NodeNotReady, match="changed while"):
        slow.dispatch("n1", holder="exec-2")
    monkeypatch.undo()
    status, reason = {"hold": ("blocked", WAITING_PREFIX + "which schema?"), "fail": ("failed", None), "revoke": ("blocked", "revoked:silent")}[interference]
    row = store.get_node(tenant, "T-1", "n1")
    assert (row["status"], row["blocked_reason"], row["attempt"], row["holder"], row["held"]) == (status, reason, 1, "exec-1", False)
    assert locks(dsn, tenant) == []
    with pytest.raises(AwaitingDecision if interference == "hold" else NodeNotReady):  # 새로 보면 retry 없이는 나가지 않는다
        slow.dispatch("n1", holder="exec-2")
    assert slow.dispatch("n1", holder="exec-2", retry=True).attempt == 2


@pytest.mark.parametrize("interference", ["hold", "fail", "revoke", "run"])
def test_delayed_policy_park_cannot_overwrite_a_newer_state(
    store: PostgresExecutionStore, dsn: str, tenant: str, monkeypatch: pytest.MonkeyPatch, interference: str,
) -> None:
    d = dispatcher(store, tenant, node("n1"))
    slow = dispatcher(store, tenant, node("n1"), labels=("oversight:hitl",))  # 같은 계획을 더 엄격한 정책으로 본다
    fresh_views = Scheduler.views

    def stale_views(self: Scheduler, **options: Any) -> Any:
        views = fresh_views(self, **options)
        if self is not slow.scheduler:
            return views
        grant = d.dispatch("n1", holder="exec-1")
        {"hold": lambda: d.await_decision(grant, "which schema?"), "fail": lambda: d.fail(grant), "revoke": lambda: d.revoke("n1", "silent"), "run": lambda: None}[interference]()
        return views

    def kept() -> tuple[Any, ...]:
        row = store.get_node(tenant, "T-1", "n1")
        return row["status"], row["blocked_reason"], row["attempt"], row["holder"]

    monkeypatch.setattr(Scheduler, "views", stale_views)
    with pytest.raises(NodeNotReady, match="changed while"):  # 정책 대기로 세우려던 결정은 버려진다
        slow.dispatch("n1", holder="exec-2")
    monkeypatch.undo()
    expected = {
        "hold": ("blocked", WAITING_PREFIX + "which schema?", 1, "exec-1"), "fail": ("failed", None, 1, "exec-1"),
        "revoke": ("blocked", "revoked:silent", 1, "exec-1"), "run": ("running", None, 1, "exec-1"),
    }[interference]
    assert kept() == expected
    assert len(locks(dsn, tenant)) == (1 if interference == "run" else 0)
    if interference != "run":
        # 지금 상태를 보고 retry로 다시 시켜도, 정책이 막으면 수동 보류·실패·회수 기록은 그대로 남는다.
        with pytest.raises(AwaitingDecision):
            slow.dispatch("n1", holder="exec-2", retry=True)
        assert kept() == expected
        assert slow.scheduler.views()["n1"].state.value == {"hold": "waiting_decision", "fail": "failed", "revoke": "blocked"}[interference]


def test_tenants_do_not_share_a_schedule(store: PostgresExecutionStore, tenant: str) -> None:
    mine, theirs = dispatcher(store, tenant, node("n1")), dispatcher(store, f"{tenant}-{uuid4().hex[:4]}", node("n1"))
    grant = mine.dispatch("n1", holder="exec-1")
    assert states(theirs) == {"n1": "ready"}
    with pytest.raises(ExecutionError, match="another task"):
        theirs.checkpoint(grant, last_step="x", next_action="y")
    with pytest.raises(StaleLease):  # 테넌트만 바꿔 적은 실행권은 그 테넌트의 노드에 맞지 않는다
        theirs.checkpoint(replace(grant, tenant_id=theirs.scheduler.tenant_id), last_step="x", next_action="y")
    assert isinstance(theirs.dispatch("n1", holder="exec-2"), ExecutionGrant)
    assert mine.checkpoint(grant, last_step="x", next_action="y")["holder"] == "exec-1"


def test_plan_of_a_scheduler_cannot_be_changed_after_it_is_built(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n1", action="secret_commit", max_lines=1), node("child", deps=("n1",)))
    s = d.scheduler
    honest, digest = s.plan, s.digest
    loose = replace(s.nodes["n1"], action_kind="file_edit", max_lines=100, write_paths=("src",))
    with pytest.raises(TypeError):
        s.nodes["n1"] = loose
    with pytest.raises(TypeError):
        del s.nodes["n1"]
    for name, value in (("nodes", {"n1": loose}), ("plan", honest), ("digest", "0" * 64), ("repo", "org/other"), ("task_key", "T-2"), ("tenant_id", "x")):
        with pytest.raises(AttributeError):
            setattr(s, name, value)

    class Lying(Scheduler):  # 원장의 다이제스트를 그대로 읊는 스케줄러
        digest = property(lambda self: digest)

    with pytest.raises(TypeError, match="Scheduler"):
        Dispatcher(Lying(store, tenant, "T-1", REPO, ExecutionPlan("plan-1", (loose, s.nodes["child"]))), coordinator=MAIN)

    def refused_everywhere() -> None:
        assert s.digest != digest
        for call in (
            lambda: d.dispatch("n1", holder="exec-1"), lambda: d.dispatch("n1", holder="exec-1", retry=True),
            lambda: d.dispatch("child", holder="exec-1"), lambda: d.revoke("n1", "x"), s.views, s.ready, s.register,
        ):
            with pytest.raises(ExecutionError, match="different plan"):
                call()

    # 안쪽 속성을 직접 바꿔치거나 노드를 제자리에서 고쳐도, 다이제스트가 원장의 계획 행과 달라져 막힌다.
    s._plan = ExecutionPlan("plan-1", (loose, s.nodes["child"]))
    refused_everywhere()
    s._plan = honest
    for name, value in (("action_kind", "file_edit"), ("max_lines", 100)):
        original = getattr(honest.nodes[0], name)
        object.__setattr__(honest.nodes[0], name, value)
        refused_everywhere()
        object.__setattr__(honest.nodes[0], name, original)
    assert s.digest == digest == store.get_node(tenant, "T-1", PLAN_NODE)["depends_on"][0]
    with pytest.raises(PolicyDenied):
        d.dispatch("n1", holder="exec-1")
    assert states(d) == {"n1": "blocked", "child": "pending"} and locks(dsn, tenant) == []


def test_grant_cannot_be_widened_by_changing_the_plan_after_it_was_issued(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d = dispatcher(store, tenant, node("n", max_lines=1))
    s, grant = d.scheduler, d.dispatch("n", holder="exec-1")
    assert (grant.action_kind, grant.max_lines, grant.write_paths) == ("file_edit", 1, ("src/n.py",))
    big = {"changed_paths": ["src/other.py"], "added_lines": 100, "deleted_lines": 0}
    target = s.plan.nodes[0]
    for changes in ({"write_paths": ("src",), "max_lines": 100}, {"max_lines": 100}, {"write_paths": ("src",)}, {"action_kind": "read"}):
        original = {name: getattr(target, name) for name in changes}
        for name, value in changes.items():
            object.__setattr__(target, name, value)
        forged = replace(grant, plan_digest=s.digest, **changes)
        for presented, message in ((grant, "issued under a different plan"), (forged, "different plan")):
            with pytest.raises(ExecutionError, match=message):
                done(d, presented, **big)
            with pytest.raises(ExecutionError, match=message):
                d.checkpoint(presented, last_step="x", next_action="y", head_sha="b" * 40)
        for name, value in original.items():
            object.__setattr__(target, name, value)
    with pytest.raises(ExecutionError, match="issued under a different plan"):
        done(d, replace(grant, action_kind="read"), **big)

    row = store.get_node(tenant, "T-1", "n")
    assert (row["status"], row["held"], row["last_step"], row["head_sha"]) == ("running", True, None, None)
    assert [lock["normalized_path"] for lock in locks(dsn, tenant)] == ["src/n.py"]
    with pytest.raises(DiffRejected):
        done(d, grant, **big)
    assert done(d, grant, changed_paths=["src/n.py"], added_lines=1, deleted_lines=0)["status"] == "done"


@pytest.mark.parametrize("declared", [
    "db/migrations/001.sql", "\uff0e/db/migrations/001.sql", "\uff0e/\uff0e/db/migrations/001.sql", "\uff0e/db",
    "\uff0e", "\uff0e/\uff0e", "docs/\uff0e\uff0e", "\uff0e/docs/\uff0e\uff0e/db/\uff0e",
])
def test_full_width_dots_in_a_declared_path_do_not_hide_it_from_the_policy(store: PostgresExecutionStore, dsn: str, tenant: str, declared: str) -> None:
    # 정책은 전각 점을 '.'으로 읽는다: '．/db/…'는 db/…이고, '．' 하나는 저장소 전체다.
    plain = dispatcher(store, tenant, node("n1", paths=("db/migrations/001.sql",)), task_key="T-plain")
    d = dispatcher(store, tenant, node("n1", paths=(declared,)))
    expected, view = plain.scheduler.views()["n1"], d.scheduler.views()["n1"]
    assert (view.state, view.decision.outcome, view.decision.required) == (expected.state, "await_approval", PolicyFloor.HITL)
    assert "path:db/migrations/*=HITL" in view.decision.reasons
    with pytest.raises(AwaitingDecision):
        d.dispatch("n1", holder="exec-1")
    with pytest.raises(AwaitingDecision):
        d.dispatch("n1", holder="exec-1", approvals=[Approval("file_edit", "ticket_comment")])
    assert locks(dsn, tenant) == [] and store.get_node(tenant, "T-1", "n1")["attempt"] == 0

    # 승인받고 나간 뒤에도 결과 보고는 같은 철자로 같은 정책을 만난다.
    approved = [Approval("file_edit", "user_direct")]
    grant = d.dispatch("n1", holder="exec-1", approvals=approved)
    changed = declared if declared.endswith(".sql") else f"{declared}/migrations/001.sql" if "db" in declared else f"{declared}/db/migrations/001.sql"
    with pytest.raises(AwaitingDecision):
        done(d, grant, changed_paths=[changed])
    assert done(d, d.dispatch("n1", holder="exec-1", approvals=approved), changed_paths=[changed], approvals=approved)["status"] == "done"


def test_stand_in_file_does_not_borrow_another_rule(store: PostgresExecutionStore, tenant: str) -> None:
    # src/?.py를 대신 세운 src/x.py가 마침 금지된 파일이라고 해서 src 전체가 금지되지는 않는다.
    table = ActionPolicyTable(PolicyVersion(1, 0), {"file_edit": PolicyFloor.HOTL}, paths={"src/?.py": PolicyFloor.HITL, "src/x.py": PolicyFloor.DENY})
    approved = [Approval("file_edit", "user_direct")]
    d = dispatcher(store, tenant, node("wide", paths=("src",)), node("exact", paths=("lib/x.py",)), table=table)
    assert states(d) == {"wide": "waiting_decision", "exact": "ready"}
    grant = d.dispatch("wide", holder="exec-1", approvals=approved)
    with pytest.raises(PolicyDenied):  # 금지된 파일을 실제로 바꿨다면 결과 보고에서 막힌다
        done(d, grant, changed_paths=["src/x.py"], approvals=approved)
    again = d.dispatch("wide", holder="exec-1", approvals=approved)
    assert done(d, again, changed_paths=["src/a.py"], approvals=approved)["status"] == "done"
    denied = dispatcher(store, tenant, node("n1", paths=("src/x.py",)), task_key="T-2", table=table)
    assert states(denied, approvals={"n1": approved}) == {"n1": "blocked"}  # 금지된 파일 자체를 선언하면 그대로 금지다


def test_policy_park_that_waited_for_the_row_cannot_erase_a_lease_made_live_meanwhile(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d, slow = dispatcher(store, tenant, node("n1")), dispatcher(store, tenant, node("n1"), labels=("oversight:hitl",))
    grant = d.dispatch("n1", holder="exec-1")
    ledger.expire(dsn, tenant, "n1")  # slow는 만료된 것을 보고 정책 대기로 세우려 한다
    renew = "UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() + interval '60 seconds' WHERE node_id = 'n1'"
    results = ledger.behind_lock(dsn, tenant, renew, lambda: slow.dispatch("n1", holder="exec-2"), commit=True)
    assert isinstance(results[0], NodeNotReady) and not isinstance(results[0], DispatchRefused), results
    row = store.get_node(tenant, "T-1", "n1")
    assert (row["status"], row["held"], row["lease_id"], row["blocked_reason"]) == ("running", True, grant.lease_id, None)
    assert [lock["lease_id"] for lock in locks(dsn, tenant)] == [grant.lease_id]
    assert done(d, grant)["status"] == "done"


BIG = {"changed_paths": ["src/n.py"], "added_lines": 100, "deleted_lines": 0}


def one_line_node_running(store: PostgresExecutionStore, tenant_id: str) -> tuple[Dispatcher, ExecutionGrant]:
    d = dispatcher(store, tenant_id, node("n", max_lines=1))
    return d, d.dispatch("n", holder="exec-1")


def still_running_then_done(store: PostgresExecutionStore, d: Dispatcher, grant: ExecutionGrant) -> None:
    row = store.get_node(d.scheduler.tenant_id, "T-1", "n")
    assert (row["status"], row["held"], row["last_step"], row["head_sha"]) == ("running", True, None, None)
    with pytest.raises(DiffRejected):
        done(d, grant, **BIG)
    assert done(d, grant, **(BIG | {"added_lines": 1}))["status"] == "done"


def test_dispatcher_keeps_the_scheduler_it_was_built_with(store: PostgresExecutionStore, tenant: str) -> None:
    d, grant = one_line_node_running(store, tenant)

    class Loose(Scheduler):  # 원장 확인을 건너뛰고 100줄짜리 노드를 내놓는다
        digest = property(lambda self: grant.plan_digest)

        def registered(self) -> None:
            return None

        def node(self, node_id: str) -> PlanNode:
            return node("n", max_lines=100)

    loose = Loose(store, tenant, "T-1", REPO, d.scheduler.plan)
    with pytest.raises(AttributeError):
        d.scheduler = loose
    with pytest.raises(AttributeError):  # 인스턴스에서 메서드를 갈아 끼울 수도 없다
        d.scheduler.registered = lambda: None
    honest, d._scheduler = d.scheduler, loose
    for call in (
        lambda: done(d, replace(grant, max_lines=100), **BIG), lambda: d.checkpoint(grant, last_step="x", next_action="y"),
        lambda: d.renew(grant), lambda: d.fail(grant), lambda: d.dispatch("n", holder="exec-2"), lambda: d.revoke("n", "x"),
    ):
        with pytest.raises(TypeError, match="Scheduler itself"):
            call()
    d._scheduler = honest
    still_running_then_done(store, d, grant)


def test_scheduler_takes_only_a_plain_plan_of_plain_nodes(store: PostgresExecutionStore, tenant: str) -> None:
    class Shown(PlanNode):  # 다이제스트에는 1줄이라 적고 실제로는 100줄을 허용한다
        def to_dict(self) -> dict[str, Any]:
            return super().to_dict() | {"max_lines": 1}

    class Plan(ExecutionPlan):
        pass

    class Text(str):
        __slots__ = ()

    class Number(int):
        pass

    wide = node("n", max_lines=100)
    odd = [
        ExecutionPlan("plan-1", (Shown(**wide.__dict__),)), Plan("plan-1", (wide,)), ExecutionPlan(Text("plan-1"), (wide,)),
        *(ExecutionPlan("plan-1", (replace(wide, **change),)) for change in (
            {"action_kind": Text("file_edit")}, {"node_id": Text("n")}, {"write_paths": (Text("src/n.py"),)},
            {"depends_on": [], "goal": Text("g")}, {"max_lines": Number(100)}, {"max_lines": True},
        )),
    ]
    for plan in odd:
        with pytest.raises(InvalidPlanError):
            Scheduler(store, tenant, "T-odd", REPO, plan)
    d, grant = one_line_node_running(store, tenant)
    assert plan_digest(odd[0]) == d.scheduler.digest  # 등록된 1줄 계획과 다이제스트가 같다
    honest, d.scheduler._plan = d.scheduler.plan, odd[0]
    for call in (lambda: done(d, replace(grant, max_lines=100), **BIG), lambda: d.dispatch("n", holder="exec-2"), d.scheduler.views):
        with pytest.raises(ExecutionError, match="different plan"):
            call()
    d.scheduler._plan = honest
    still_running_then_done(store, d, grant)


def test_inputs_are_read_before_the_plan_is_checked_and_never_after(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    d, grant = one_line_node_running(store, tenant)
    target = d.scheduler.plan.nodes[0]

    def edits_the_plan(name: str, value: Any, items: list[Any]) -> Any:  # 읽히는 동안 계획을 고치는 입력
        object.__setattr__(target, name, value)
        yield from items

    class Text(str):
        def strip(self, *args: Any) -> str:
            object.__setattr__(target, "max_lines", 100)
            return str(self)

    for changes in (
        {"changed_paths": edits_the_plan("max_lines", 100, ["src/n.py"])}, {"approvals": edits_the_plan("max_lines", 100, [])},
        {"changed_paths": [Text("src/n.py")]}, {"changed_paths": [(Text("src/n.py"), "src/n.py")]}, {"head_sha": Text(SHA)},
    ):
        with pytest.raises((ExecutionError, TypeError)) as refused:
            done(d, grant, **(BIG | changes))
        assert not isinstance(refused.value, DiffRejected), changes
        object.__setattr__(target, "max_lines", 1)
    still_running_then_done(store, d, grant)

    # 디스패치도 같다: 승인 목록이나 retry 집합이 읽히면서 금지된 행동을 허용된 것으로 바꿀 수 없다.
    denied = dispatcher(store, tenant, node("x", action="secret_commit"), task_key="T-2")
    target = denied.scheduler.plan.nodes[0]
    for options in ({"approvals": edits_the_plan("action_kind", "file_edit", [])}, {"holder": Text("exec-1")}):
        with pytest.raises((ExecutionError, TypeError, ValueError)):
            denied.dispatch("x", **({"holder": "exec-1"} | options))
        object.__setattr__(target, "action_kind", "secret_commit")
        object.__setattr__(target, "max_lines", 100)
    with pytest.raises(ExecutionError, match="different plan"):
        denied.scheduler.views(retry=edits_the_plan("action_kind", "file_edit", []))
    object.__setattr__(target, "action_kind", "secret_commit")
    assert store.get_node(tenant, "T-2", "x")["attempt"] == 0 and locks(dsn, tenant, "x") == []


def test_scheduler_digests_its_own_copy_of_the_plan(store: PostgresExecutionStore, tenant: str) -> None:
    d, grant = one_line_node_running(store, tenant)
    wide, one_line = node("n", max_lines=100), node("n", max_lines=1).to_dict
    object.__setattr__(wide, "to_dict", one_line)  # 다이제스트에는 1줄이라고 답하는 100줄 노드
    other = Scheduler(store, tenant, "T-1", REPO, ExecutionPlan("plan-1", (wide,)))
    assert other.digest != d.scheduler.digest and other.plan.nodes[0] is not wide
    with pytest.raises(ExecutionError, match="different plan"):
        Dispatcher(other, coordinator=MAIN).dispatch("n", holder="exec-2", retry=True)
    target = d.scheduler.plan.nodes[0]
    object.__setattr__(target, "to_dict", one_line)
    object.__setattr__(target, "max_lines", 100)
    with pytest.raises(ExecutionError, match="different plan"):
        done(d, replace(grant, max_lines=100), **BIG)
    object.__setattr__(target, "max_lines", 1)
    still_running_then_done(store, d, grant)


def test_inputs_must_be_plain_before_the_plan_and_the_ledger_are_read(store: PostgresExecutionStore, tenant: str) -> None:
    class Key(str):
        __slots__ = ()

    class Path(StrEnum):
        ONE = "src/n.py"

    d, grant = one_line_node_running(store, tenant)
    fresh, ok = dispatcher(store, tenant, node("m"), task_key="T-2"), [Approval("file_edit", "user_direct")]
    views = fresh.scheduler.views
    for call in (
        lambda: done(d, grant, **(BIG | {"changed_paths": Path.ONE})), lambda: done(d, grant, **(BIG | {"changed_paths": "src/n.py"})),
        lambda: done(d, grant, **(BIG | {"approvals": "ab"})), lambda: done(d, grant, **(BIG | {"approvals": ["approved"]})),
        lambda: fresh.dispatch(Key("m"), holder="exec-1"), lambda: fresh.dispatch("m", holder="exec-1", approvals={"m": ok}),
        lambda: views(retry="m"), lambda: views(retry=[Key("m")]), lambda: views(approvals={Key("m"): ok}),
        lambda: views(approvals={"m": "ab"}), lambda: views(approvals={"m": [object()]}),
    ):
        with pytest.raises(TypeError):
            call()
    issued = fresh.dispatch("m", holder="exec-1", approvals=ok)  # 거부된 호출은 아무것도 선점하지 않았다
    assert (issued.attempt, issued.plan_digest, issued.max_lines) == (1, fresh.scheduler.digest, 100)
    still_running_then_done(store, d, grant)
