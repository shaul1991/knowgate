"""조건부 서킷 브레이커(tasks/breaker.py)와 정지된 작업의 후속 티켓 계약.

실패한 시도마다 041에 한 행을 남기고, P0 하나나 한 노드의 네 번째 P1이 그 작업만 멈춘다. 정지는 원장에서만 읽으므로
다른 프로세스와 재시작 뒤에도 같다. 후속 티켓은 별도 통제 작업의 승인된 외부 효과로 한 번만 만든다.
Jira는 HTTP 경계의 대역이고 서비스와 PostgreSQL은 실제다. 연결 풀은 모두 1개라 연결을 겹쳐 빌리면 멈춘다.
PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from typing import Any
from uuid import uuid4

import httpx
import hub_pg
import psycopg
import pytest
from cycle_pg import LEDGER, apply_migrations, cycle_dsn  # noqa: F401 - cycle_dsn은 fixture다
from test_execution_1d import OTHER_SHA, SHA, behind_lock, expire, race, session
from test_execution_2c import Env
from test_execution_2e import APP, KEY, answer, before_lock, bound, done, proof, step
from test_task_hub import OWNER, _mcp_call

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.tasks import JiraClient, PostgresTaskStateStore, TaskHubService
from knowgate.tasks.breaker import (
    FOLLOWUP_NODE,
    BreakerState,
    CycleRefused,
    Failure,
    FollowupAuthority,
    TaskCycleGuard,
    classify,
    ensure_followup,
    followup_request,
    open_fault,
    record_failure,
)
from knowgate.tasks.completion import CompletionRefused, TaskStopped
from knowgate.tasks.cycle_types import ClaimRef, FaultCode, FaultRef, FollowupOutcome, followup_id
from knowgate.tasks.dispatch import AwaitingDecision, DiffRejected, PolicyDenied
from knowgate.tasks.effects import EffectBlocked
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    ExecutionError,
    NodeNotReady,
    PostgresExecutionStore,
    StaleLease,
)
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput
from knowgate.tasks.runner import ExecutionRunner, RunnerRefused
from knowgate.tasks.scheduler import NodeState
from knowgate.tasks.service import TaskNotFinished

TIMEOUT = Failure(FaultCode.TIMEOUT, retry_safe=True)
UNSAFE = Failure(FaultCode.UNSAFE)
PENDING, RECONCILE, CONFIRMED = FollowupOutcome.PENDING_APPROVAL, FollowupOutcome.PENDING_RECONCILIATION, FollowupOutcome.CONFIRMED


class Died(BaseException):
    """프로세스가 그 자리에서 죽은 것의 대역. 어떤 except Exception도 잡지 못하고 열린 트랜잭션은 되돌아간다."""


class Jira:
    """Jira REST의 HTTP 대역. `created`는 만들어진 이슈, `after_create`는 저장한 뒤 응답 전에 일어나는 일이다."""

    STATUSES = {"할 일": "new", "진행 중": "indeterminate", "완료": "done"}

    def __init__(self) -> None:
        self.issues: dict[str, dict[str, Any]] = {}
        self.moved: dict[str, str] = {}
        self.created: list[str] = []
        self.after_create: Callable[[], Any] | None = None
        self.client = JiraClient("https://jira.invalid", "fixture", "fixture", client=httpx.Client(transport=httpx.MockTransport(self.handle)))

    def handle(self, request: httpx.Request) -> httpx.Response:
        parts, data = request.url.path.split("/")[4:], json.loads(request.content or b"{}")
        if parts == ["search", "jql"]:
            marker = data["jql"].split('labels = "')[-1].rstrip('"')
            return httpx.Response(200, json={"issues": [i for i in self.issues.values() if marker in i["fields"].get("labels", [])]})
        if len(parts) == 1:
            key = f"{data['fields']['project']['key']}-{len(self.created) + 1}"
            self.created.append(key)
            self.issues[key] = {"key": key, "fields": data["fields"] | {"comment": {"comments": []}}}
            self.set_status(key, "할 일")
            if self.after_create is not None:
                self.after_create()
            return httpx.Response(201, json={"key": key})
        issue = self.issues.get(self.moved.get(parts[1], parts[1]))
        if issue is None:
            return httpx.Response(404)
        if len(parts) == 2:
            return httpx.Response(200, json=issue)
        if parts[2] == "comment":
            issue["fields"]["comment"]["comments"].append({"body": data["body"]})
        elif request.method == "POST":
            self.set_status(issue["key"], data["transition"]["id"])
        return httpx.Response(200, json={"transitions": [{"id": name, "name": name, "to": {"name": name}} for name in self.STATUSES]})

    def set_status(self, key: str, name: str) -> None:
        self.issues[key]["fields"]["status"] = {"name": name, "statusCategory": {"key": self.STATUSES[name]}}


class Host(Env):
    """한 프로세스: 연결 1개짜리 풀, Task Hub, 가드가 켜진 러너. 같은 데이터베이스와 Jira에 여러 개를 띄울 수 있다."""

    def __init__(self, repo: PostgresKnowledgeRepository, dsn: str, jira: Jira, *, cycle: bool = True) -> None:
        super().__init__(TaskHubService(jira.client, PostgresTaskStateStore(repo)), jira.client, PostgresExecutionStore(repo), dsn)
        self.jira, self.enabled = jira, cycle

    def start(self, *projects: str) -> Host:
        self.runner = ExecutionRunner(self.ledger, mode="enforce", signing_key=KEY)
        self.runner.attach(self.hub)
        if self.enabled:
            self.runner.enable_cycle(TaskCycleGuard(self.runner, tenant_id=self.tenant, projects=[self.key.split("-")[0], *projects]))
        return self

    def join(self, other: Host, *projects: str) -> Host:
        """다른 인스턴스와 같은 작업을 같은 선점으로 이어받는다. 원장 말고는 아무것도 넘겨받지 않는다."""
        self.key, self.claim, self.owner = other.key, other.claim, other.owner
        self.start(*projects)
        self.runner.register(other.plan)
        self.plan = other.plan
        return self

    def planned(self, *nodes: Any, **extra: Any) -> Host:
        self.task()
        self.start()
        self.plan = bound(self, *(nodes or (step("n1", "private_push"), step("n2", "file_edit"))), **extra)
        self.runner.register(self.plan)
        return self

    @property
    def ref(self) -> ClaimRef:
        return ClaimRef(self.tenant, self.key, self.owner.user_id, self.claim["device"], self.claim["agent"], self.claim["lease_id"])

    def dispatch(self, node_id: str = "n1", **extra: Any) -> Any:
        return self.runner.dispatch(self.plan, node_id, holder="executor-1", **{"claim": self.ref} | extra)

    def verified(self, node_id: str = "n1", **extra: Any) -> Any:
        grant = self.dispatch(node_id, **extra)
        self.runner.checkpoint(self.plan, grant, last_step="built", next_action="verify", head_sha=SHA, claim=self.ref)
        self.runner.record_evidence(self.plan, grant, proof(self.runner, self.plan, grant), claim=self.ref)
        return grant

    def fail(self, grant: Any, failure: Failure = TIMEOUT, **extra: Any) -> Any:
        return record_failure(self.runner, self.plan, grant, extra.pop("claim", self.ref), failure)

    def finish(self, grant: Any, **extra: Any) -> Any:
        given = {"claim": self.ref, "base_sha": OTHER_SHA, "head_sha": SHA} | extra
        return self.runner.complete_node(self.plan, grant, changed_paths=[f"src/{grant.node_id}.py"], added_lines=1, deleted_lines=0, **given)

    def effect(self, grant: Any, call: Callable[..., Any], **extra: Any) -> Any:
        given = {"target": "org/app@wip", "payload": {}, "base_sha": OTHER_SHA, "claim": self.ref} | extra
        return self.runner.perform_effect(self.plan, grant, call=call, **given)

    def query(self, statement: str, *args: Any) -> list[Any]:
        with session(self.dsn, self.tenant) as conn:
            return conn.execute(statement, args).fetchall()

    def faults(self) -> list[tuple[Any, ...]]:
        found = self.query("SELECT * FROM public.task_execution_faults WHERE task_key = %s ORDER BY recorded_at", self.key)
        return [(row["node_id"], row["seq"], row["attempt"], row["severity"], row["code"]) for row in found]

    def nodes(self) -> dict[str, tuple[Any, ...]]:
        """노드별 상태, 시도, lease가 남았는지, 잡고 있는 경로 수. 거부된 호출은 이 중 무엇도 바꾸지 못한다."""
        found = self.query(
            """SELECT node_id, status, attempt, lease_id, lease_expires_at IS NOT NULL AS leased, (SELECT count(*) FROM
               public.task_execution_path_locks l WHERE (l.tenant_id, l.task_key, l.node_id) = (n.tenant_id, n.task_key, n.node_id)) AS paths
               FROM public.task_execution_nodes n WHERE task_key = %s AND node_id <> '@plan'""", self.key)
        return {row["node_id"]: (row["status"], row["attempt"], row["leased"], row["paths"], row["lease_id"]) for row in found}

    def seen(self) -> tuple[Any, ...]:
        return self.nodes(), self.faults(), self.observed()

    def stop(self, node_id: str = "n1", key: str = "") -> None:
        """원장에 P0를 바로 넣는다. 다른 인스턴스가 커밋한 정지의 대역이다."""
        self.query(
            """INSERT INTO public.task_execution_faults (tenant_id, task_key, node_id, seq, attempt, lease_id, user_id, plan_digest, severity, code)
               VALUES (%s, %s, %s, 1, 9, gen_random_uuid(), 'user', repeat('c', 64), 'P0', 'scope') RETURNING seq""", self.tenant, key or self.key, node_id)


@pytest.fixture
def hosts(cycle_dsn: str) -> Iterator[Callable[..., Host]]:  # noqa: F811
    repos, jira = [], Jira()

    def make(**extra: Any) -> Host:
        repos.append(PostgresKnowledgeRepository(cycle_dsn, pool_max_size=1, pool_timeout=5))
        return Host(repos[-1], cycle_dsn, jira, **extra)

    yield make
    for repo in repos:
        repo.close()


@pytest.fixture
def host(hosts: Callable[..., Host]) -> Host:
    return hosts()


@contextmanager
def unchanged(host: Host, *errors: type[BaseException], match: str | None = None) -> Iterator[None]:
    before = host.seen()
    with pytest.raises(errors, match=match):
        yield
    assert host.seen() == before


def never(*_: Any) -> Any:
    pytest.fail("the external call was made")


# 분류


@pytest.mark.parametrize(("failure", "expected"), [
    *((Failure(code, safe), ("P0", code.value)) for code in (FaultCode.INTEGRITY, FaultCode.SCOPE, FaultCode.UNSAFE) for safe in (False, True)),
    *((Failure(code, True), ("P1", code.value)) for code in (FaultCode.TIMEOUT, FaultCode.UNAVAILABLE)),
    *((Failure(code, safe), ("P0", "unsafe")) for code in (FaultCode.TIMEOUT, FaultCode.UNAVAILABLE) for safe in (False, 1, "yes", None)),
    *((Failure(code, True), ("P0", "unsafe")) for code in (None, "timeout", "P1", "Lowest")),  # 이름만 같은 문자열은 목록에 없다
    (Failure.of(TimeoutError("integrity P0"), retry_safe=True), ("P1", "timeout")),  # 문구는 읽지 않는다
    (Failure.of(RuntimeError("timeout, safe to retry"), retry_safe=True), ("P0", "unsafe")),
    (Failure.of(type("Late", (TimeoutError,), {})(), retry_safe=True), ("P0", "unsafe")),
    (Failure.of(EffectConflict("x")), ("P0", "integrity")),
    (Failure.of(DiffRejected("n1", type("R", (), {"violations": ()})())), ("P0", "scope")),
])
def test_only_listed_failures_shown_to_be_safe_are_p1(failure: Failure, expected: tuple[str, str]) -> None:
    assert classify(failure) == expected


def test_a_wait_or_a_refusal_is_not_a_failure() -> None:
    for exc in (AwaitingDecision("x", None), PolicyDenied("x", None), EffectBlocked("evidence", "x"), StaleLease("x"), RunnerRefused("x"),
                TaskStopped("x"), CycleRefused("x"), NodeNotReady("x"), DecisionRejected("x")):
        with pytest.raises(TypeError, match="not a failed attempt"):
            Failure.of(exc)
    for given in ("timeout", FaultCode.TIMEOUT, TimeoutError(), None):
        with pytest.raises(TypeError):
            classify(given)  # type: ignore[arg-type]


# 브레이커


def test_cycle_pg_3d(hosts: Callable[..., Host]) -> None:
    host, other = hosts().planned(), hosts()
    other.key, other.claim = host.key, host.claim  # 다른 테넌트의 같은 키
    other.hub.claim_task(other.owner, ClaimTaskInput(**other.claim))
    other.start()
    other.plan = replace(host.plan, tenant_id=other.tenant)
    other.runner.register(other.plan)

    first = host.fail(host.dispatch())
    assert (first.state, first.seq, first.retries_left, first.fault_ref) == (BreakerState.RETRY, 1, 3, None)
    assert host.nodes()["n1"][:4] == ("failed", 1, False, 0)  # 같은 트랜잭션에서 lease가 끝나고 경로가 풀린다
    with unchanged(host, NodeNotReady, match="retry=True"):
        host.dispatch()
    sibling, again = host.verified("n2"), host.dispatch(retry=True)
    assert again.attempt == 2

    stopped = host.fail(again, UNSAFE)
    assert (stopped.state, stopped.seq, stopped.retries_left) == (BreakerState.OPEN, 2, 0)
    assert stopped.fault_ref == FaultRef(host.tenant, host.key, "n1", again.plan_digest, 2, host.owner.user_id)
    assert host.faults() == [("n1", 1, 1, "P1", "timeout"), ("n1", 2, 2, "P0", "unsafe")]
    # 형제 노드도, 다른 인스턴스도 더 나아가지 못한다. 러너 자체는 꺼지지 않는다.
    second = hosts().join(host)
    for each in (host, second):
        with unchanged(host, TaskStopped):
            each.dispatch(retry=True)
        with unchanged(host, TaskStopped):
            each.effect(sibling, never)
        with unchanged(host, TaskStopped):
            each.finish(sibling)
        with unchanged(host, CompletionRefused, match="stopped by a recorded fault"):
            each.runner.complete_task(host.owner, done(host))
        assert each.runner.mode == "enforce" and open_fault(each.ledger, host.tenant, host.key) == stopped.fault_ref
    # 이미 달리던 형제의 실패는 사실로 남지만, 작업을 멈춘 결함은 바뀌지 않는다.
    late = second.fail(sibling, UNSAFE)
    assert (late.state, late.fault_ref) == (BreakerState.OPEN, stopped.fault_ref) and len(host.faults()) == 3

    assert other.faults() == [] and open_fault(other.ledger, other.tenant, other.key) is None
    assert other.finish(other.verified())["status"] == "done"


@pytest.mark.parametrize("ends", ["success", "failure"])
def test_restart_between_retries_keeps_the_limit(hosts: Callable[..., Host], ends: str) -> None:
    host = hosts().planned(step("n1", "file_edit"))
    for attempt in (1, 2, 3):
        result = host.fail(host.dispatch(retry=attempt > 1), Failure(FaultCode.UNAVAILABLE, True))
        assert (result.state, result.seq, result.retries_left) == (BreakerState.RETRY, attempt, 4 - attempt)
        host = hosts().join(host)
    if ends == "success":
        grant = host.verified(retry=True)
        assert grant.attempt == 4 and host.finish(grant)["status"] == "done"
        assert host.runner.complete_task(host.owner, done(host))["completion"]["asserted_by"] == "trusted_evidence"
        return
    grant = host.dispatch(retry=True)
    stopped = host.fail(grant)
    assert (stopped.state, stopped.retries_left, stopped.fault_ref.seq) == (BreakerState.OPEN, 0, 4)
    host = hosts().join(host)
    with unchanged(host, TaskStopped):
        host.dispatch(retry=True)
    assert host.fail(grant) == stopped and len(host.faults()) == 4


def test_two_dispatchers_cannot_both_use_the_final_retry(hosts: Callable[..., Host]) -> None:
    host = hosts().planned()
    for attempt in (1, 2, 3):
        host.fail(host.dispatch(retry=attempt > 1))
    results = race(*(lambda each=each: each.dispatch(retry=True) for each in (host, hosts().join(host), hosts().join(host))))
    [grant] = [result for result in results if not isinstance(result, Exception)]
    assert grant.attempt == 4 and all(isinstance(result, NodeNotReady) for result in results if result is not grant), results
    assert host.nodes()["n1"][:2] == ("running", 4)


def test_duplicate_and_conflicting_reports_add_nothing(hosts: Callable[..., Host]) -> None:
    host = hosts().planned()
    second, grant = hosts().join(host), host.dispatch()
    results = race(*(lambda each=each: each.fail(grant) for each in (host, second)))
    assert results[0] == results[1] and results[0].seq == 1 and len(host.faults()) == 1
    again = host.dispatch(retry=True)
    with unchanged(host, CycleRefused, match="another failure"):
        host.fail(grant, UNSAFE)
    before = host.seen()  # 늦게 온 같은 보고는 처음 답을 돌려주고, 새 lease는 건드리지 않는다
    assert second.fail(grant) == results[0] and host.seen() == before and host.nodes()["n1"][4] == again.lease_id


@pytest.mark.parametrize("lock", ["claim", "node", "completion"])
@pytest.mark.parametrize("lease", ["node", "claim"])
def test_lease_that_runs_out_during_a_lock_wait_records_nothing(host: Host, lock: str, lease: str) -> None:
    grant = host.planned().dispatch()
    table, column = {"node": ("task_execution_nodes", "lease_expires_at"), "claim": ("task_hub_state", "lease_until")}[lease]
    host.sql(f"UPDATE public.{table} SET {column} = clock_timestamp() + interval '600 milliseconds' WHERE task_key = %s", host.key)
    held = {
        "claim": f"SELECT 1 FROM public.task_hub_state WHERE task_key = '{host.key}' FOR UPDATE",
        "node": f"SELECT 1 FROM public.task_execution_nodes WHERE task_key = '{host.key}' FOR UPDATE",
        "completion": "LOCK TABLE public.task_execution_nodes IN SHARE MODE",  # 다른 작업의 완료가 Jira에 쓰는 동안 쥐는 잠금
    }[lock]
    before = host.nodes()
    [outcome] = behind_lock(host.dsn, host.tenant, held, lambda: host.fail(grant), hold=1.0)
    assert isinstance(outcome, (StaleLease, CycleRefused)), outcome
    assert (host.nodes(), host.faults()) == (before, [])


def test_stale_callback_after_a_takeover_leaves_the_new_lease_alone(host: Host) -> None:
    old = host.planned().dispatch()
    expire(host.dsn, host.tenant, "n1")
    new = host.dispatch()  # 첫 시도의 lease가 보고 없이 끝난 것은 한 번 이어받을 수 있다
    for failure in (TIMEOUT, UNSAFE):
        with unchanged(host, StaleLease):
            host.fail(old, failure)
    for changed in ({"attempt": 1}, {"holder": "someone"}):
        with unchanged(host, StaleLease):
            host.fail(replace(new, **changed))
    for changed in ({"agent": "other"}, {"user_id": "other"}, {"hub_lease_id": uuid4()}, {"task_key": "OTHER-1"}):
        with unchanged(host, CycleRefused):
            host.fail(new, claim=replace(host.ref, **changed))
    assert host.fail(new).seq == 1


def test_fault_node_and_paths_are_committed_together(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    grant = host.planned().dispatch()
    for error in (RuntimeError, Died):
        with monkeypatch.context() as patch, unchanged(host, error):
            def dying(self: Any, *args: Any, **options: Any) -> None:
                finish(self, *args, **options)  # 노드와 경로까지 쓴 뒤 커밋 전에 죽는다
                raise error

            finish = PostgresExecutionStore.finish_node
            patch.setattr(PostgresExecutionStore, "finish_node", dying)
            host.fail(grant)
    assert host.fail(grant).seq == 1


def test_an_attempt_that_ended_without_a_report_is_not_recycled(host: Host) -> None:
    host.planned()
    host.fail(host.dispatch())
    host.dispatch(retry=True)
    expire(host.dsn, host.tenant, "n1")
    for retry in (False, True):  # 재시도의 결과를 아무도 모른다
        with unchanged(host, NodeNotReady, match="Reconcile"):
            host.dispatch(retry=retry)
    grant = host.dispatch("n2")
    host.ledger.finish_node(host.tenant, host.key, "n2", grant.lease_id, status="failed")  # 결함 기록 없이 실패한 노드
    with unchanged(host, NodeNotReady, match="Reconcile"):
        host.dispatch("n2", retry=True)


def test_an_unconfirmed_effect_is_reconciled_before_any_retry(host: Host) -> None:
    grant = host.planned().verified()

    def lost(_: Any) -> Any:
        raise TimeoutError

    with pytest.raises(TimeoutError):
        host.effect(grant, lost)
    before = host.seen()
    result = host.fail(grant)
    assert (result.state, result.seq, result.retries_left) == (BreakerState.RECONCILE, 0, 0) and host.seen() == before
    expire(host.dsn, host.tenant, "n1")
    with unchanged(host, NodeNotReady, match="Reconcile"):
        host.dispatch(retry=True)
    assert host.query("SELECT retry_count FROM public.task_execution_effects") == [{"retry_count": 0}]


def test_policy_wait_uses_no_retry(host: Host) -> None:
    host.planned(step("n1", "deploy"))
    decision = {"target": "org/app@production", "head_sha": SHA, "answer": answer(), "ttl": timedelta(minutes=5)}
    for retry in (True, False, True):
        with pytest.raises(AwaitingDecision):
            host.dispatch(retry=retry)
    assert host.nodes()["n1"][:2] == ("blocked", 0) and host.faults() == []
    token = host.runner.issue_decision(host.plan, "n1", **decision, claim=host.ref)
    assert host.fail(host.dispatch(tokens=[token], retry=True)).retries_left == 3
    for _ in range(2):  # 실패한 뒤 승인을 기다리는 동안에도 남은 재시도는 그대로다
        with unchanged(host, AwaitingDecision):
            host.dispatch(retry=True)
    waiting = host.verified(tokens=[token], retry=True)
    with pytest.raises(AwaitingDecision):  # 결과를 증표 없이 보고해도 실패가 아니라 대기다
        host.finish(waiting)
    resumed = host.dispatch(tokens=[token], retry=True)
    assert resumed.attempt == 3 and host.fail(resumed).retries_left == 2


def test_guard_survives_attach_and_kill_and_cannot_be_replaced(host: Host) -> None:
    grant = host.planned().verified()
    guard = host.runner._guard
    host.runner.attach(host.hub)
    host.runner.kill("payment")
    host.runner.enable_cycle(guard)
    with pytest.raises(RunnerRefused, match="not replaced"):
        host.runner.enable_cycle(TaskCycleGuard(host.runner, tenant_id=host.tenant, projects=["OTHER"]))
    assert host.runner._guard is guard and host.hub.completion_gate._resolve is not None
    with unchanged(host, CycleRefused, match="policy has changed"):
        host.finish(grant)
    with unchanged(host, CycleRefused, match="policy has changed"):
        host.effect(grant, never)
    # 다른 정책에서 안전하다고 본 재시도는 지금 정책에서는 근거가 없다.
    first = host.fail(grant)
    assert first.state is BreakerState.OPEN and host.faults() == [("n1", 1, 1, "P0", "unsafe")] and host.fail(grant) == first
    host.runner.stop()
    with unchanged(host, RunnerRefused):
        host.fail(grant, UNSAFE)


def test_cycle_is_opt_in_and_needs_the_control_ledger(hosts: Callable[..., Host]) -> None:
    host = hosts(cycle=False).planned()
    with pytest.raises(TypeError, match="cycle guard"):  # 아무도 확인하지 않을 선점은 받지 않는다
        host.dispatch()
    grant = host.dispatch(claim=None)
    with unchanged(host, RunnerRefused, match="cycle guard"):
        host.fail(grant)
    with pytest.raises(TypeError):
        host.runner.enable_cycle(object())  # type: ignore[arg-type]
    assert host.hub.completion_gate._resolve is None

    guarded = hosts().planned()
    for claim in (None, replace(guarded.ref, tenant_id="other"), "claim"):
        with unchanged(guarded, RunnerRefused):
            guarded.dispatch(claim=claim)
    if not (admin_url := os.getenv(hub_pg.ADMIN_ENV)):
        pytest.skip(f"everything else passed; a database without 041 needs {hub_pg.ADMIN_ENV}")
    with hub_pg.provisioned_dsn(admin_url) as made:
        apply_migrations(admin_url, made, LEDGER)
        with PostgresKnowledgeRepository(made, pool_max_size=1) as repo:
            runner = ExecutionRunner(PostgresExecutionStore(repo), mode="enforce", signing_key=KEY)
            with pytest.raises(ExecutionError, match="041"):
                runner.enable_cycle(TaskCycleGuard(runner, tenant_id="t", projects=["EXE"]))
            assert runner._guard is None


@pytest.mark.parametrize(("when", "event"), [  # _still_held에서는 같은 트랜잭션이 선점 행을 잠그고 있어 선점이 바뀔 수 없다
    ("_held", "stop"), ("_held", "claim"), ("_still_held", "stop"), ("list_evidence", "stop"), ("list_evidence", "claim"),
])
def test_stop_or_lost_claim_while_an_effect_waits_makes_no_call(host: Host, monkeypatch: pytest.MonkeyPatch, when: str, event: str) -> None:
    grant = host.planned().verified()
    before_lock(monkeypatch, when, {
        "stop": lambda: host.stop("n2"),
        "claim": lambda: host.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() WHERE task_key = %s", host.key),
    }[event])
    with pytest.raises((TaskStopped, CycleRefused)):
        host.effect(grant, never)
    assert host.query("SELECT status FROM public.task_execution_effects") == ([{"status": "intended"}] if when == "list_evidence" else [])


def test_guard_refuses_whatever_is_missing_or_not_current(host: Host) -> None:
    grant = host.planned().verified()
    guard, run = host.runner._guard, host.runner.run_ref(grant, base_sha=OTHER_SHA, head_sha=SHA)

    def ask(claim: Any = None, run: Any = run, operation: Any = "effect", tenant: str = "") -> None:
        with host.ledger._tx(tenant or host.tenant) as cur:
            guard.check(cur, claim or host.ref, run, operation=operation)

    for operation in ("refresh", "effect", "finish", "followup"):
        ask(operation=operation)
    for operation in ("refresh", "dispatch", "finish"):
        ask(run=None, operation=operation)
    refused = [
        {"operation": "deploy"}, {"operation": "dispatch"}, {"run": None}, {"run": None, "operation": "followup"}, {"claim": "x"}, {"run": "x"},
        {"tenant": "other"}, *({"claim": replace(host.ref, **{name: "OTHER-1"})} for name in ("tenant_id", "task_key", "user_id", "device", "agent")),
        {"claim": replace(host.ref, hub_lease_id=uuid4())},
        *({"run": replace(run, **changed)} for changed in (
            {"task_key": "OTHER-1"}, {"node_id": "n2"}, {"node_id": "n9"}, {"repo": "org/other"}, {"attempt": 2}, {"lease_id": uuid4()},
            {"head_sha": OTHER_SHA}, {"plan_digest": "c" * 64}, {"policy_digest": "c" * 64})),
    ]
    for given in refused:
        with pytest.raises(ValueError):
            ask(**given)
    with unchanged(host, StaleLease):  # 체크포인트하지 않은 커밋은 끝낼 수 없다
        host.finish(grant, head_sha=OTHER_SHA)
    fresh = ExecutionRunner(host.ledger, mode="enforce", signing_key=KEY)
    with host.ledger._tx(host.tenant) as cur, pytest.raises(CycleRefused, match="registered"):
        TaskCycleGuard(fresh, tenant_id=host.tenant, projects=[host.key.split("-")[0]]).check(cur, host.ref, None, operation="dispatch")
    host.query("DELETE FROM public.task_execution_path_locks WHERE task_key = %s RETURNING 1", host.key)
    with pytest.raises(StaleLease):
        ask()
    for bad in ({"projects": []}, {"projects": "EXE"}, {"projects": ["exe"]}, {"tenant_id": " "}):
        with pytest.raises(ValueError):
            TaskCycleGuard(host.runner, **{"tenant_id": "t", "projects": ["EXE"]} | bad)


def test_faults_out_of_sequence_hold_the_task(host: Host) -> None:
    host.planned()
    host.query("""INSERT INTO public.task_execution_faults (tenant_id, task_key, node_id, seq, attempt, lease_id, user_id, plan_digest, severity, code)
                  VALUES (%s, %s, 'n2', 2, 2, gen_random_uuid(), 'user', repeat('c', 64), 'P1', 'timeout') RETURNING seq""", host.tenant, host.key)
    with unchanged(host, TaskStopped, match="sequence"):
        host.dispatch()


# 완료 게이트


@pytest.mark.parametrize("alias", [False, True])
@pytest.mark.parametrize("path", ["fresh", "stored"])
def test_a_stop_closes_fresh_and_stored_completions(host: Host, monkeypatch: pytest.MonkeyPatch, path: str, alias: bool) -> None:
    host.planned(step("n1", "file_edit"))
    host.finish(host.verified())
    params, old = CompleteTaskInput(**host.claim, summary="Done"), f"OLD-{uuid4().int % 10**8}"
    if path == "stored":
        with monkeypatch.context() as patch, pytest.raises(TaskNotFinished):
            patch.setattr(host.hub.state_store, "complete", lambda **_: (_ for _ in ()).throw(RuntimeError("write lost")))
            host.hub.complete_task(host.owner, params)
    # 이 이슈와 무관한 작업의 정지는 막지 않는다. 완료가 끝나기 전에 이 이슈의 옛 키에 정지가 생기면 막는다.
    unrelated = host.tracker.create_issue(project_key="ZZZ", summary="Other").key
    host.ledger.add_node(host.tenant, unrelated, "n1", repo="org/zzz", write_paths=["a"])
    host.stop(key=unrelated)
    if alias:
        host.jira.moved[old] = host.key
        host.ledger.add_node(host.tenant, old, "n1", repo="org/old", write_paths=["b"])
    host.stop(key=old if alias else host.key)
    before = host.observed()
    with pytest.raises(CompletionRefused, match="stopped by a recorded fault"):
        host.hub.complete_task(host.owner, params)
    assert host.observed() == before


def test_an_unrelated_stop_leaves_a_stored_completion_open(host: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    host.planned(step("n1", "file_edit"))
    host.finish(host.verified())
    with monkeypatch.context() as patch, pytest.raises(TaskNotFinished):
        patch.setattr(host.hub.state_store, "complete", lambda **_: (_ for _ in ()).throw(RuntimeError("write lost")))
        host.hub.complete_task(host.owner, done(host))
    unrelated = host.tracker.create_issue(project_key="ZZZ", summary="Other").key
    host.ledger.add_node(host.tenant, unrelated, "n1", repo="org/zzz", write_paths=["a"])
    host.stop(key=unrelated)
    assert host.hub.complete_task(host.owner, done(host))["completion"]["asserted_by"] == "trusted_evidence"


def test_mcp_completion_cannot_release_a_stopped_task(host: Host) -> None:
    host.owner = OWNER  # _mcp_call이 쓰는 테넌트다
    host.planned(step("n1", "file_edit"))
    adapter = create_app(Settings(_env_file=None, **APP), task_hub=host.hub, serve_http=False).state.mcp_adapter
    host.finish(host.verified())
    host.stop()
    before = host.observed()
    for force in (False, True):
        payload = {**host.claim, "lease_id": str(host.claim["lease_id"]), "summary": "Done", "force": force}
        error, text = _mcp_call(adapter, "complete_task", payload)
        assert error and "stopped by a recorded fault" in text, text
        assert host.observed() == before


# 후속 티켓


class Followup:
    """정지된 작업과, 그 후속 티켓을 보낼 별도 통제 작업."""

    def __init__(self, hosts: Callable[..., Host], *, node: Any = None, effects: Any = ("external_send",)) -> None:
        self.make = hosts
        parent = hosts().planned()
        self.parent, self.fault = parent, parent.fail(parent.dispatch(), UNSAFE).fault_ref
        self.control = hosts()
        self.control.owner = parent.owner
        self.control.planned(node or step(FOLLOWUP_NODE, "external_message"), effects={(node.node_id if node else FOLLOWUP_NODE): effects})
        self.params, self.target = followup_request(self.fault, FaultCode.UNSAFE, "oss")
        self.before = parent.seen()
        self.made = len(parent.jira.created)

    def token(self, **changes: Any) -> Any:
        terms = {"target": self.target, "head_sha": SHA, "answer": answer(), "ttl": timedelta(minutes=5)} | changes
        return self.control.runner.issue_decision(self.control.plan, self.control.plan.plan.nodes[0].node_id, **terms, claim=self.control.ref)

    def ready(self) -> FollowupAuthority:
        token = self.token()
        grant = self.control.verified(self.control.plan.plan.nodes[0].node_id, tokens=[token])
        return FollowupAuthority(self.control.runner, self.control.plan, grant, self.control.ref, OTHER_SHA, "oss", token)

    def ensure(self, authority: Any, host: Host | None = None, **changes: Any) -> Any:
        given = {"fault_ref": self.fault, "principal": self.parent.owner, "hub": (host or self.control).hub} | changes
        return ensure_followup(authority=authority, **given)

    def restarted(self, authority: FollowupAuthority) -> tuple[FollowupAuthority, Host]:
        host = self.make().join(self.control)
        return replace(authority, runner=host.runner), host

    def children(self) -> list[str]:
        return self.parent.jira.created[self.made:]

    def ledger(self) -> tuple[list[Any], int]:
        effects = self.parent.query("SELECT status, receipt FROM public.task_execution_effects")
        used = self.parent.query("SELECT count(*) AS n FROM public.task_execution_decisions WHERE consumed_at IS NOT NULL")[0]["n"]
        return effects, used


def test_followup_waits_for_approval_and_is_created_once(hosts: Callable[..., Host]) -> None:
    case = Followup(hosts)
    asked = case.ensure(None)
    assert (asked.outcome, asked.request_id, asked.target) == (PENDING, followup_id(case.fault), None)
    authority = case.ready()
    waiting = case.ensure(replace(authority, token=None))
    assert (waiting.outcome, waiting.target) == (PENDING, case.target) and case.children() == [] and case.ledger() == ([], 0)
    result = case.ensure(authority)
    [child] = case.children()
    assert (result.outcome, result.issue_key) == (CONFIRMED, child)
    assert case.ledger() == ([{"status": "confirmed", "receipt": {"request_id": str(result.request_id), "issue_key": child}}], 1)
    # 승인 없이 다시 물어도, 재시작한 뒤에도 같은 티켓을 답하고 더 보내지 않는다.
    assert case.ensure(None) == case.ensure(authority) == case.ensure(*case.restarted(authority)) == result
    issue = case.parent.tracker.get_issue(child)
    assert {"area:oss", "oversight:hitl", "req:any"} < set(issue.labels) and issue.priority is None and issue.parent_key is None
    assert case.fault.task_key in issue.description and "unsafe" in issue.description
    assert case.children() == [child] and case.parent.seen() == case.before  # 부모는 닫히지 않는다


def test_invalid_authority_sends_nothing(hosts: Callable[..., Host]) -> None:
    case = Followup(hosts)
    authority = case.ready()
    stranger = Principal(user_id="someone-else", roles=[], tenant_id=case.parent.tenant, workspace_id="main")
    for error, given in (
        (PermissionError, {"principal": stranger}),
        (PermissionError, {"principal": stranger.model_copy(update={"user_id": case.parent.owner.user_id, "tenant_id": "other"})}),
        (PermissionError, {"authority": replace(authority, claim=replace(authority.claim, user_id="someone-else"))}),
        (PermissionError, {"authority": replace(authority, plan=case.parent.plan, claim=case.parent.ref)}),  # 실패한 작업 자신
        (PermissionError, {"authority": replace(authority, grant=replace(authority.grant, action_kind="file_edit"))}),
        (CycleRefused, {"hub": case.parent.hub}), (TypeError, {"authority": "me"}), (TypeError, {"hub": object()}),
        (ValueError, {"fault_ref": replace(case.fault, seq=2)}), (ValueError, {"fault_ref": replace(case.fault, node_id="n2")}),
        (ExecutionError, {"authority": replace(authority, claim=replace(authority.claim, hub_lease_id=uuid4()))}),
        (ExecutionError, {"authority": replace(authority, grant=replace(authority.grant, lease_id=uuid4()))}),
    ):
        with pytest.raises(error):
            case.ensure(**{"authority": authority} | given)
    for token in (case.token(target="task-followup:other"), case.token(head_sha=OTHER_SHA), replace(authority.token, target="other")):
        assert case.ensure(replace(authority, token=token)).outcome is PENDING
    assert case.ensure(replace(authority, area="infra")).outcome is PENDING  # 승인한 내용과 다른 티켓
    case.control.runner.kill("external_message")
    with pytest.raises(ExecutionError):
        case.ensure(authority)
    assert case.children() == [] and case.ledger() == ([], 0) and case.parent.seen() == case.before


@pytest.mark.parametrize("wrong", [{"node": step("send", "external_message")}, {"node": step(FOLLOWUP_NODE, "deploy")}, {"effects": ()}])
def test_controller_plan_must_declare_the_send(hosts: Callable[..., Host], wrong: dict[str, Any]) -> None:
    case = Followup(hosts, **wrong)
    with pytest.raises(PermissionError, match=FOLLOWUP_NODE):
        case.ensure(case.ready())
    assert case.children() == [] and case.ledger()[1] == 0


@pytest.mark.parametrize("stale", ["evidence", "claim", "lease", "stopped"])
def test_followup_needs_a_live_controller(hosts: Callable[..., Host], stale: str) -> None:
    case = Followup(hosts)
    authority, control = case.ready(), case.control
    if stale == "evidence":
        control.runner.checkpoint(control.plan, authority.grant, last_step="x", next_action="y", head_sha=OTHER_SHA, claim=control.ref)
    elif stale == "claim":
        control.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() WHERE task_key = %s", control.key)
    elif stale == "lease":
        control.sql("UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() WHERE task_key = %s AND status = 'running'", control.key)
    else:
        control.stop(FOLLOWUP_NODE)
    if stale == "evidence":
        assert case.ensure(authority).outcome is PENDING  # 승인도 이전 커밋의 것이다
    else:
        with pytest.raises(ExecutionError):
            case.ensure(authority)
    assert case.children() == [] and case.ledger() == ([], 0)


def test_two_followup_workers_make_one_child(hosts: Callable[..., Host]) -> None:
    case = Followup(hosts)
    authority = case.ready()
    results = race(lambda: case.ensure(authority), lambda: case.ensure(*case.restarted(authority)))
    assert {result.outcome for result in results} <= {CONFIRMED, RECONCILE}, results
    final = case.ensure(authority)
    assert case.children() == [final.issue_key] and final.outcome is CONFIRMED
    effects, used = case.ledger()
    assert [row["status"] for row in effects] == ["confirmed"] and used == 1


@pytest.mark.parametrize("died", ["before_create", "after_jira", "after_saved"])
def test_followup_recovers_after_a_crash_without_a_second_child(hosts: Callable[..., Host], monkeypatch: pytest.MonkeyPatch, died: str) -> None:
    case = Followup(hosts)
    authority, jira = case.ready(), case.parent.jira

    def die(*_: Any, **__: Any) -> Any:
        raise Died

    with monkeypatch.context() as patch, pytest.raises(Died):
        if died == "before_create":
            patch.setattr(case.control.hub, "create_task", die)
        elif died == "after_jira":
            patch.setattr(jira, "after_create", die)
        else:
            patch.setattr(PostgresExecutionStore, "confirm_effect", die)
        case.ensure(authority)
    assert len(case.children()) == (0 if died == "before_create" else 1)
    [row], used = case.ledger()
    assert (row["status"], used) == ("intended", 1) and case.ensure(None).outcome is RECONCILE
    again, host = case.restarted(authority)
    if died == "after_saved":  # 티켓이 이미 저장됐다면 사실만 확정한다. 통제 작업의 lease가 끝나도 된다
        host.sql("UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() WHERE task_key = %s AND status = 'running'", host.key)
    result = case.ensure(again, host)
    assert result.outcome is CONFIRMED and case.children() == [result.issue_key]
    [row], used = case.ledger()
    assert (row["status"], used) == ("confirmed", 1) and case.parent.seen() == case.before


@pytest.mark.parametrize("blocked", ["search_delay", "lease", "killed", "area"])
def test_unsettled_followup_is_reported_and_never_sent_again(hosts: Callable[..., Host], blocked: str) -> None:
    case = Followup(hosts)
    authority, jira = case.ready(), case.parent.jira

    def lose_response() -> None:
        raise httpx.ReadTimeout("stored, then the response was lost")

    jira.after_create = lose_response
    assert case.ensure(authority).outcome is RECONCILE and len(case.children()) == 1
    jira.after_create = None
    [child] = case.children()
    labels = jira.issues[child]["fields"]["labels"]
    if blocked == "search_delay":
        jira.issues[child]["fields"]["labels"] = []  # 검색 색인에 아직 없다
    elif blocked == "lease":
        case.control.sql("UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() WHERE task_key = %s AND status = 'running'", case.control.key)
    elif blocked == "killed":
        case.control.runner.kill("external_message")
    else:
        authority = replace(authority, area="infra")
    for _ in range(2):
        assert case.ensure(authority).outcome is RECONCILE
    assert case.children() == [child] and case.ledger()[1] == 1
    if blocked == "search_delay":
        jira.issues[child]["fields"]["labels"] = labels
        assert case.ensure(authority).issue_key == child and case.children() == [child]


def test_a_remediation_gets_no_followup_of_its_own(hosts: Callable[..., Host]) -> None:
    case = Followup(hosts)
    authority, control = case.ready(), case.control
    child = case.ensure(authority).issue_key
    stopped = control.fail(authority.grant, UNSAFE)
    with pytest.raises(ValueError, match="remediation"):
        ensure_followup(stopped.fault_ref, control.owner, control.hub, None)
    worker = hosts()
    worker.owner, worker.key = control.owner, child
    worker.claim = {"task_key": child, "device": "fixture", "agent": "codex", "lease_id": uuid4()}
    worker.hub.claim_task(worker.owner, ClaimTaskInput(**worker.claim))
    worker.start()
    worker.plan = bound(worker, step("n1", "file_edit"), repo="org/child")
    worker.runner.register(worker.plan)
    with pytest.raises(ValueError, match="remediation"):
        ensure_followup(worker.fail(worker.dispatch(), UNSAFE).fault_ref, worker.owner, worker.hub, None)
    assert case.children() == [child]


def test_faults_are_append_only_for_the_app_role(host: Host) -> None:
    host.planned()
    host.fail(host.dispatch(), UNSAFE)
    for statement in ("DELETE FROM public.task_execution_faults", "UPDATE public.task_execution_faults SET severity = 'P1'"):
        with unchanged(host, psycopg.errors.InsufficientPrivilege):
            host.sql(statement)
