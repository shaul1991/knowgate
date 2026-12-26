"""실행 스케줄러(scheduler.py)와 디스패처(dispatch.py)의 계약.

검증된 계획(1C)을 실행 원장(1D)에 등록하고, 정책(1A)을 통과한 노드만 짧은 실행권으로 내보내는지
비특권 앱 롤로 접속한 PostgreSQL에서 확인한다. PostgreSQL 준비 규칙은 tests/test_execution_1d.py와 같다.
"""

from __future__ import annotations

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
        d.checkpoint(ExecutionGrant(**(one.__dict__ | {"node_id": "n2"})), last_step="x", next_action="y")
    with pytest.raises(ExecutionError, match="another task"):
        d.checkpoint(ExecutionGrant(**(one.__dict__ | {"task_key": "T-9"})), last_step="x", next_action="y")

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
        ({"changed_paths": "src/pkg/a.py"}, "invalid_changed_path"),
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

    # 선언만으로 알 수 없던 파일은 결과 보고 때 걸린다.
    table = ActionPolicyTable(
        PolicyVersion(2, 0), {"file_edit": PolicyFloor.HOTL},
        paths={"src/[s]ecret.py": PolicyFloor.HITL, "src/[k]eys.py": PolicyFloor.DENY},
    )
    approved = [Approval("file_edit", "approval_inbox")]
    for attempt, (changed, error) in enumerate((("src/Secret.py", AwaitingDecision), ("src/keys.py", PolicyDenied)), start=1):
        task_key = f"T-{attempt + 1}"
        g = dispatcher(store, tenant, node("n1", paths=("src",)), task_key=task_key, table=table)
        grant = g.dispatch("n1", holder="exec-1")
        assert grant.policy_version == "2.0"
        with pytest.raises(error) as refused:
            done(g, grant, changed_paths=[changed])
        assert isinstance(refused.value, DispatchRefused)
        row = store.get_node(tenant, task_key, "n1")
        prefix = WAITING_PREFIX if error is AwaitingDecision else DENIED_PREFIX
        assert row["status"] == "blocked" and row["blocked_reason"].startswith(prefix) and row["head_sha"] == SHA
        assert locks(dsn, tenant, "n1") == []  # 세워 둔 노드는 경로를 반납한다
        with pytest.raises(StaleLease):
            done(g, grant, changed_paths=["src/ok.py"])
        again = g.dispatch("n1", holder="exec-1")  # 선언한 경로만으로는 정책에 걸리지 않으므로 다시 나간다
        if error is AwaitingDecision:
            assert done(g, again, changed_paths=[changed], approvals=approved)["status"] == "done"
        else:
            with pytest.raises(PolicyDenied):
                done(g, again, changed_paths=[changed], approvals=approved)
            assert done(g, g.dispatch("n1", holder="exec-1"), changed_paths=["src/ok.py"])["status"] == "done"


def test_tenants_do_not_share_a_schedule(store: PostgresExecutionStore, tenant: str) -> None:
    mine, theirs = dispatcher(store, tenant, node("n1")), dispatcher(store, f"{tenant}-{uuid4().hex[:4]}", node("n1"))
    grant = mine.dispatch("n1", holder="exec-1")
    assert states(theirs) == {"n1": "ready"}
    with pytest.raises(ExecutionError, match="another task"):
        theirs.checkpoint(grant, last_step="x", next_action="y")
    with pytest.raises(StaleLease):  # 테넌트만 바꿔 적은 실행권은 그 테넌트의 노드에 맞지 않는다
        theirs.checkpoint(ExecutionGrant(**(grant.__dict__ | {"tenant_id": theirs.scheduler.tenant_id})), last_step="x", next_action="y")
    assert isinstance(theirs.dispatch("n1", holder="exec-2"), ExecutionGrant)
    assert mine.checkpoint(grant, last_step="x", next_action="y")["holder"] == "exec-1"
