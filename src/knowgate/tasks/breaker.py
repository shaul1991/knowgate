"""Conditional circuit breaker for one execution cycle, and the one follow-up a stopped task gets.

A failed attempt is classified from an allowlist (`classify`), never from an exception's text or a ticket's
priority. Integrity, scope and unsafe failures are P0 and stop the task at once. A timeout or an unavailable
service is P1 only when the caller has shown that running it again is safe; the first three P1 of a node each allow
one more dispatch, the fourth stops the task. Everything else is unsafe.

`record_failure` writes the fault, the failed node and the released write paths in one transaction, so none exists
without the others. Whether a task is stopped, and whether a node may go out again, is always read from those rows
(completion.open_stops, runner._may_go_out), never from this process. Nothing here lifts a stop.

`TaskCycleGuard` is the guard a host gives to `ExecutionRunner.enable_cycle`. `ensure_followup` asks the Task Hub for
one ticket about the stop, as an approved external effect of a separate controller task.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import UUID

from knowgate.domain.models import Principal
from knowgate.tasks.completion import _STOPPED_KEYS, TaskStopped, open_stops, task_faults
from knowgate.tasks.cycle_types import (
    MAX_FAULTS,
    ClaimRef,
    CycleOperation,
    FaultCode,
    FaultRef,
    FaultSeverity,
    FollowupOutcome,
    RunRef,
    cycle_operation,
    followup_id,
)
from knowgate.tasks.decision import DecisionToken
from knowgate.tasks.dispatch import (
    DiffRejected,
    DispatchRefused,
    ExecutionGrant,
    _OpenTransaction,
)
from knowgate.tasks.effects import EffectBlocked
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    ExecutionError,
    NodeNotReady,
    PathConflict,
    PostgresExecutionStore,
    Row,
    StaleLease,
    _digest,
)
from knowgate.tasks.jira_client import JiraClientError
from knowgate.tasks.models import PROJECT_KEY_RE, TASK_KEY_RE, AreaType, CreateTaskInput
from knowgate.tasks.plan import InvalidPlanError
from knowgate.tasks.runner import (
    UNRESOLVED,
    ExecutionRunner,
    PlanBinding,
    RunnerRefused,
    lock_for_cycle,
)
from knowgate.tasks.scheduler import PLAN_NODE
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import PostgresTaskStateStore

FOLLOWUP_NODE = "cycle-followup"  # the controller plan's node that sends the follow-up
FOLLOWUP_ACTION, FOLLOWUP_EFFECT = "external_message", "external_send"
_P0 = frozenset({FaultCode.INTEGRITY, FaultCode.SCOPE, FaultCode.UNSAFE})
_CODES = {DiffRejected: FaultCode.SCOPE, EffectConflict: FaultCode.INTEGRITY, InvalidPlanError: FaultCode.INTEGRITY, TimeoutError: FaultCode.TIMEOUT}
# A wait, a refusal or a lease that is gone: the attempt did not fail, so there is no fault to record.
_NOT_FAILURES = (DispatchRefused, EffectBlocked, DecisionRejected, NodeNotReady, PathConflict, StaleLease, RunnerRefused, TaskStopped)

_CLAIMED = """SELECT 1 FROM public.task_hub_state WHERE tenant_id = %s AND task_key = %s AND claimed_by_user = %s
    AND claimed_by_device = %s AND claimed_by_agent = %s AND lease_id = %s AND lease_until > clock_timestamp()"""
_PLAN = "SELECT repo, depends_on FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s AND node_id = %s"
_LIVE_RUN = """SELECT 1 FROM public.task_execution_nodes n
    WHERE tenant_id = %s AND task_key = %s AND node_id = %s AND status = 'running' AND lease_expires_at > clock_timestamp()
      AND btrim(holder) <> '' AND repo = %s AND attempt = %s AND lease_id = %s AND head_sha = %s
      AND ARRAY(SELECT l.repo || ':' || l.normalized_path FROM public.task_execution_path_locks l
                WHERE (l.tenant_id, l.task_key, l.node_id, l.lease_id) = (n.tenant_id, n.task_key, n.node_id, n.lease_id) ORDER BY 1)
        = ARRAY(SELECT n.repo || ':' || path FROM unnest(n.write_paths) path ORDER BY 1)"""
_ADD_FAULT = """INSERT INTO public.task_execution_faults
    (tenant_id, task_key, node_id, seq, attempt, lease_id, user_id, plan_digest, severity, code)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *"""
# A controller task, or a ticket that was itself created as a follow-up: neither gets a follow-up of its own.
_REMEDIATION = """SELECT 1 WHERE EXISTS (SELECT 1 FROM public.task_execution_nodes WHERE tenant_id = %(tenant)s AND task_key = %(key)s
    AND node_id = %(node)s) OR EXISTS (SELECT 1 FROM public.task_execution_effects WHERE tenant_id = %(tenant)s
    AND node_id = %(node)s AND action = %(action)s AND receipt->>'issue_key' = %(key)s)"""
_SENT = """SELECT * FROM public.task_execution_effects WHERE tenant_id = %s AND node_id = %s AND action = %s AND starts_with(target, %s)
    ORDER BY (status = 'confirmed') DESC, intended_at, effect_key"""
_CREATED = "SELECT issue_key FROM public.task_hub_create_requests WHERE tenant_id = %s AND user_id = %s AND request_id = %s"


class CycleRefused(ExecutionError):
    """The guard found a claim, plan, policy, mode or run that is not the current one. Nothing was written or called."""


class BreakerState(StrEnum):
    RETRY = "retry"  # the node may go out once more, with retry=True
    OPEN = "open"  # the task is stopped
    RECONCILE = "reconcile"  # an external effect is unconfirmed; nothing was recorded, report again once it is settled


@dataclass(frozen=True, slots=True)
class Failure:
    """What went wrong, as the host knows it. `retry_safe` says that it was shown to have changed nothing outside."""

    code: FaultCode | None  # None: unknown
    retry_safe: bool = False

    @classmethod
    def of(cls, exc: BaseException, *, retry_safe: bool = False) -> Failure:
        """By the exact type of the exception; its text is not read. A wait or a refusal is not a failure."""
        if isinstance(exc, (*_NOT_FAILURES, CycleRefused)):
            raise TypeError(f"{type(exc).__name__} is a wait or a refusal, not a failed attempt")
        return cls(_CODES.get(type(exc)), retry_safe)


@dataclass(frozen=True, slots=True)
class BreakerResult:
    state: BreakerState
    seq: int  # the node's faults so far
    retries_left: int
    fault_ref: FaultRef | None = None  # the fault that stopped the task, when it is stopped


def classify(failure: Failure) -> tuple[FaultSeverity, FaultCode]:
    """The severity and the code to record. Whatever is not on the list, or not shown to be safe, is P0 unsafe."""
    if type(failure) is not Failure:
        raise TypeError("A failure is reported as a Failure.")
    if type(failure.code) is not FaultCode or (failure.code not in _P0 and failure.retry_safe is not True):
        return FaultSeverity.P0, FaultCode.UNSAFE
    return (FaultSeverity.P0 if failure.code in _P0 else FaultSeverity.P1), failure.code


def _claimed(cur: Any, claim: ClaimRef) -> None:
    held = (claim.tenant_id, claim.task_key, claim.user_id, claim.device, claim.agent, claim.hub_lease_id)
    if cur.execute(_CLAIMED, held).fetchone() is None:
        raise CycleRefused(f"{claim.task_key} is not claimed by this session, or the claim has run out.")


def _stop_ref(faults: list[Row]) -> FaultRef | None:
    """The first fault that stopped the task. Later ones, of siblings still at work, do not replace it."""
    stops = open_stops(faults)
    return FaultRef(*(stops[0][name] for name in FaultRef.__slots__)) if stops else None


def open_fault(store: PostgresExecutionStore, tenant_id: str, task_key: str) -> FaultRef | None:
    """What stopped the task, from the ledger: the same answer in every process and after every restart."""
    with store._tx(tenant_id) as cur:
        return _stop_ref(task_faults(cur, tenant_id, [task_key]))


def _result(faults: list[Row], node_id: str, seq: int) -> BreakerResult:
    if (ref := _stop_ref(faults)) is not None:
        return BreakerResult(BreakerState.OPEN, seq, 0, ref)
    return BreakerResult(BreakerState.RETRY, seq, MAX_FAULTS - seq)


def record_failure(
    runner: ExecutionRunner, plan: PlanBinding, grant: ExecutionGrant, claim: ClaimRef, failure: Failure,
) -> BreakerResult:
    """End the grant's attempt as failed and say what may follow. Reporting the same failure again changes nothing.

    StaleLease: the attempt is no longer the node's live one; the lease that replaced it is not touched. A P1 while
    an effect of the node is unconfirmed is not recorded (RECONCILE). A P1 after the policy changed is unsafe: what
    was shown to be safe to retry was shown under another policy.
    """
    runner._enforcing()
    severity, code = classify(failure)
    if runner._guard is None:
        raise RunnerRefused("Failures are counted only for a runner with a cycle guard.")
    plan, grant = runner._binding(plan), runner._grant(grant)
    if type(claim) is not ClaimRef or (claim.tenant_id, claim.task_key) != (plan.tenant_id, plan.task_key):
        raise CycleRefused("A failure is reported under the ClaimRef of the plan's own task.")
    _, _, held = runner._dispatcher(plan)._held(grant)  # the registered plan, and a grant issued under it
    where = held[:3]
    with runner.store._tx(claim.tenant_id) as cur:
        lock_for_cycle(runner.store, cur, *where)  # every wait is over from here on
        faults = task_faults(cur, claim.tenant_id, [claim.task_key])
        mine = [row for row in faults if row["node_id"] == grant.node_id]
        recorded = next((row for row in mine if row["attempt"] == grant.attempt), None)
        if recorded is not None:
            same = (recorded["lease_id"], recorded["user_id"], recorded["plan_digest"]) == (grant.lease_id, claim.user_id, grant.plan_digest)
            stricter = severity is FaultSeverity.P1 and recorded["code"] == FaultCode.UNSAFE  # as recorded after a policy change
            if not same or not (stricter or (recorded["severity"], recorded["code"]) == (severity, code)):
                raise CycleRefused(f"Attempt {grant.attempt} of {grant.node_id} is already recorded as another failure.")
            return _result(faults, grant.node_id, recorded["seq"])
        node = runner.store._held(cur, *held)
        if (node["attempt"], node["holder"]) != (grant.attempt, grant.holder):
            raise StaleLease("The grant does not name the node's live attempt and holder.")
        _claimed(cur, claim)
        if len(mine) >= MAX_FAULTS:
            raise TaskStopped(f"{claim.task_key}/{grant.node_id} has no attempt left.")
        if severity is FaultSeverity.P1:
            if cur.execute(UNRESOLVED, where).fetchone() is not None:
                return BreakerResult(BreakerState.RECONCILE, len(mine), 0)
            if grant.policy_digest != runner.policy_digest:
                severity, code = FaultSeverity.P0, FaultCode.UNSAFE
        added = cur.execute(_ADD_FAULT, (
            *where, len(mine) + 1, grant.attempt, grant.lease_id, claim.user_id, grant.plan_digest, severity.value, code.value,
        )).fetchone()
        _OpenTransaction(cur).finish_node(*held, status="failed")
        _claimed(cur, claim)  # again: each of these writes can wait for a table lock
        return _result([*faults, added], grant.node_id, added["seq"])


class TaskCycleGuard:
    """Lets an operation go on only for a live claim on an allowed project, under the runner's current plan, policy and mode.

    A stopped task is refused whatever the operation. Everything is read without waiting, on the caller's cursor.
    A moved issue is still stopped by the faults under its earlier keys. Only the tracker knows those keys, and it is
    not asked inside a transaction: `prepare` asks before one is opened, and `check` refuses while a stopped key is
    left that nobody has asked about.
    """

    __slots__ = ("_projects", "_runner", "_same_issue", "_tenant_id")

    def __init__(self, runner: ExecutionRunner, *, tenant_id: str, projects: Iterable[str]) -> None:
        if type(runner) is not ExecutionRunner:
            raise TypeError("A TaskCycleGuard needs the ExecutionRunner itself")
        allowed = frozenset() if isinstance(projects, str) else frozenset(projects)
        if type(tenant_id) is not str or not tenant_id.strip() or not allowed:
            raise ValueError("tenant_id and at least one allowed project are required")
        if not all(type(key) is str and PROJECT_KEY_RE.fullmatch(key) for key in allowed):
            raise ValueError("projects are Jira project keys")
        self._runner, self._tenant_id, self._projects = runner, tenant_id, allowed
        self._same_issue: dict[tuple[str, str], bool] = {}  # (claimed key, stopped key); two keys never change that

    def _stopped_keys(self, cur: Any, claim: ClaimRef) -> list[str]:
        found = cur.execute(_STOPPED_KEYS, (claim.tenant_id, MAX_FAULTS)).fetchall()
        return sorted(row["task_key"] for row in found if row["task_key"] != claim.task_key)

    def prepare(self, claim: ClaimRef) -> bool:
        """Ask the tracker which stopped keys of the tenant are this issue's. True when it is stopped under one of them.

        A key the tracker cannot resolve raises: it is not known to be another issue. No transaction may be open.
        """
        if type(claim) is not ClaimRef or claim.tenant_id != self._tenant_id:
            raise CycleRefused("The guard needs a ClaimRef of its own tenant.")
        with self._runner.store._tx(claim.tenant_id) as cur:
            stopped = self._stopped_keys(cur, claim)
        if unknown := [key for key in stopped if (claim.task_key, key) not in self._same_issue]:
            if (hub := self._runner._hub) is None:
                raise CycleRefused("Without a Task Hub nobody can tell whether a stopped task is this one.")
            current = hub.tracker.get_issue(claim.task_key).key
            for key in unknown:
                self._same_issue[claim.task_key, key] = hub.tracker.get_issue(key).key == current
        return any(self._same_issue[claim.task_key, key] for key in stopped)

    def check(self, cur: Any, claim: ClaimRef, run_or_none: RunRef | None, *, operation: CycleOperation) -> None:
        cycle_operation(operation)
        run, runner = run_or_none, self._runner
        if type(claim) is not ClaimRef or not (run is None or type(run) is RunRef):
            raise CycleRefused("The guard needs a ClaimRef, and a RunRef or None.")
        if run is None and operation in ("effect", "followup") or run is not None and operation == "dispatch":
            raise CycleRefused(f"{operation} {'needs' if run is None else 'cannot have'} a run.")
        if runner.mode != "enforce":
            raise CycleRefused("The execution runner does not enforce any more.")
        if claim.tenant_id != self._tenant_id or claim.task_key.partition("-")[0] not in self._projects:
            raise CycleRefused("The task is outside the tenant and projects of this execution cycle.")
        scope = cur.execute("SELECT current_setting('app.tenant_id', true) AS tenant").fetchone()["tenant"]
        if scope != claim.tenant_id:
            raise CycleRefused("The transaction is not scoped to the claim's tenant.")
        key = (claim.tenant_id, claim.task_key)
        repo, digest, nodes = runner._plans.get(key, (None, None, frozenset()))
        bound = cur.execute(_PLAN, (*key, PLAN_NODE)).fetchone()
        if digest is None or bound is None or (bound["repo"], bound["depends_on"]) != (repo, [digest]):
            raise CycleRefused(f"The plan of {claim.task_key} is not the one this runner registered.")
        if run is not None:
            if (run.tenant_id, run.task_key, run.repo, run.plan_digest) != (*key, repo, digest) or run.node_id not in nodes:
                raise CycleRefused("The run belongs to another task or plan.")
            if run.policy_digest != runner.policy_digest:
                raise CycleRefused("The policy has changed since the run was started.")
        if stops := open_stops(task_faults(cur, claim.tenant_id, [claim.task_key])):
            raise TaskStopped(f"{claim.task_key} is stopped by {stops[0]['severity']} {stops[0]['code']} of {stops[0]['node_id']}.")
        for other in self._stopped_keys(cur, claim):
            if (same := self._same_issue.get((claim.task_key, other))) is None:
                raise CycleRefused(f"{other} was stopped just now and may be an earlier key of {claim.task_key}; call again.")
            if same:
                raise TaskStopped(f"{claim.task_key} is stopped under its earlier key {other}.")
        _claimed(cur, claim)
        if run is not None:
            live = (*key, run.node_id, run.repo, run.attempt, run.lease_id, run.head_sha)
            if cur.execute(_LIVE_RUN, live).fetchone() is None:
                raise StaleLease(f"{claim.task_key}/{run.node_id} is not running under this lease at this checkpoint.")


@dataclass(frozen=True, slots=True)
class FollowupAuthority:
    """A live grant on a separate controller task, supplied by the host once that task is authorized.

    The controller's plan declares FOLLOWUP_NODE with the action external_message and the effect external_send.
    `token` is the user's decision for exactly FollowupResult.target at the controller's checkpointed commit.
    """

    runner: ExecutionRunner
    plan: PlanBinding
    grant: ExecutionGrant
    claim: ClaimRef
    base_sha: str
    area: AreaType  # the stopped task's own area
    token: DecisionToken | None = None


@dataclass(frozen=True, slots=True)
class FollowupResult:
    outcome: FollowupOutcome
    request_id: UUID
    target: str | None = None  # what the user is asked to approve; None without an authority
    issue_key: str | None = None  # set when confirmed


def _target(ref: FaultRef) -> str:
    return f"task-followup:{ref.task_key.partition('-')[0]}:{followup_id(ref)}:"


def followup_request(ref: FaultRef, code: FaultCode, area: AreaType) -> tuple[CreateTaskInput, str]:
    """The one ticket for this fault and the target its approval names. Fixed text: no error message and no node output."""
    code, project = FaultCode(code), ref.task_key.partition("-")[0]
    params = CreateTaskInput(
        title=f"Resolve the execution stop of {ref.task_key} ({code.value})",
        description=(
            f"An automated execution stopped and will not continue by itself.\n\nFault code: {code.value}\n"
            f"Find the cause and decide how {ref.task_key} goes on. This ticket does not close it.\n\nFollow-up from {ref.task_key}"
        ),
        project_key=project, area=area, oversight="hitl", requires=["any"], request_id=followup_id(ref),
    )
    return params, f"{_target(ref)}sha256:{_digest(params.model_dump(mode='json'))}"


def _check_authority(ref: FaultRef, principal: Principal, hub: TaskHubService, authority: FollowupAuthority) -> None:
    if type(authority) is not FollowupAuthority or type(authority.runner) is not ExecutionRunner:
        raise TypeError("authority is a FollowupAuthority with the runner itself")
    runner, claim = authority.runner, authority.claim
    plan, grant = runner._binding(authority.plan), runner._grant(authority.grant)
    if runner._hub is not hub or runner._guard is None:
        raise CycleRefused("The controller's runner must have a cycle guard and be attached to this Task Hub.")
    if type(claim) is not ClaimRef or (claim.tenant_id, claim.user_id) != (principal.tenant_id, principal.user_id):
        raise PermissionError("The controller task must be claimed by the same user in the same tenant.")
    if (plan.tenant_id, plan.task_key) != (claim.tenant_id, claim.task_key) or plan.task_key == ref.task_key:
        raise PermissionError("A follow-up is sent by a separate controller task, not by the stopped one.")
    if (grant.node_id, grant.action_kind, plan.effects.get(FOLLOWUP_NODE)) != (FOLLOWUP_NODE, FOLLOWUP_ACTION, (FOLLOWUP_EFFECT,)):
        raise PermissionError(f"The controller's grant must be for {FOLLOWUP_NODE}: {FOLLOWUP_ACTION} with {FOLLOWUP_EFFECT}.")


def ensure_followup(
    fault_ref: FaultRef, principal: Principal, hub: TaskHubService, authority: FollowupAuthority | None,
) -> FollowupResult:
    """Create the follow-up of a stopped task once it is approved, or say what it waits for. Safe to call again.

    The committed fault is what schedules it, so a host that died asks again with `open_fault`. The request id is the
    same every time and TaskHubService reserves it before it sends, so concurrent and repeated calls make one ticket.
    An intent without a receipt is looked at first: with a ticket already saved under the request id nothing is sent
    and the receipt is completed. Otherwise only the same live grant goes on, through every gate again, and the Task
    Hub sends only if the request was never reserved. Whatever stays open is PENDING_RECONCILIATION.
    """
    request_id = followup_id(fault_ref)
    if (principal.tenant_id, principal.user_id) != (fault_ref.tenant_id, fault_ref.user_id):
        raise PermissionError("A follow-up is requested by the user whose attempt failed.")
    if not isinstance(hub, TaskHubService) or not isinstance(hub.state_store, PostgresTaskStateStore):
        raise TypeError("A follow-up needs the TaskHubService on the PostgreSQL ledger")
    hub._authorize(principal)
    store, tenant_id = PostgresExecutionStore(hub.state_store.repo), fault_ref.tenant_id
    with store._tx(tenant_id) as cur:
        faults = task_faults(cur, tenant_id, [fault_ref.task_key])
        if _stop_ref(faults) != fault_ref:
            raise ValueError("fault_ref is not the fault that stopped the task")
        remediation = {"tenant": tenant_id, "key": fault_ref.task_key, "node": FOLLOWUP_NODE, "action": FOLLOWUP_ACTION}
        if cur.execute(_REMEDIATION, remediation).fetchone() is not None:
            raise ValueError(f"{fault_ref.task_key} is itself a remediation; its failure gets no follow-up")
    params = target = None
    if authority is not None:
        _check_authority(fault_ref, principal, hub, authority)
        params, target = followup_request(fault_ref, open_stops(faults)[0]["code"], authority.area)
    waiting = FollowupResult(FollowupOutcome.PENDING_APPROVAL, request_id, target)
    unsettled = FollowupResult(FollowupOutcome.PENDING_RECONCILIATION, request_id, target)

    def confirmed(row: Row) -> FollowupResult:
        if row["receipt"].get("request_id") != str(request_id):
            raise ValueError("The follow-up's effect was confirmed for another request.")
        return FollowupResult(FollowupOutcome.CONFIRMED, request_id, row["target"], row["receipt"]["issue_key"])

    def create(_: object = None) -> dict[str, Any]:
        key = hub.create_task(principal, params)["task"]["key"]
        if type(key) is not str or not TASK_KEY_RE.fullmatch(key) or key.partition("-")[0] != params.project_key or key == fault_ref.task_key:
            raise ValueError("The Task Hub did not name a new ticket of the project.")
        return {"request_id": str(request_id), "issue_key": key}

    def sent() -> Row | None:
        with store._tx(tenant_id) as cur:
            return cur.execute(_SENT, (tenant_id, FOLLOWUP_NODE, FOLLOWUP_ACTION, _target(fault_ref))).fetchone()

    earlier = sent()  # by the request, whichever controller sent it
    if earlier is not None and earlier["status"] == "confirmed":
        return confirmed(earlier)
    if earlier is not None and authority is not None:
        with store._tx(tenant_id) as cur:
            saved = cur.execute(_CREATED, (tenant_id, principal.user_id, request_id)).fetchone()
        if saved is not None and saved["issue_key"] is not None:  # never cleared again, so create_task only reads
            try:
                return confirmed(store.confirm_effect(tenant_id, earlier["effect_key"], create()))
            except (ValueError, LookupError, JiraClientError):
                return unsettled
    if authority is None or authority.token is None:
        return waiting if earlier is None else unsettled
    runner, plan, grant = authority.runner, authority.plan, authority.grant
    try:
        node = runner.store.get_node(plan.tenant_id, plan.task_key, grant.node_id)
        run = runner.run_ref(grant, base_sha=authority.base_sha, head_sha=(node or {}).get("head_sha") or "")
        runner._cycle(plan, authority.claim, "followup", run)
        return confirmed(runner.perform_effect(
            plan, grant, target=target, payload=params.model_dump(mode="json"), base_sha=authority.base_sha, call=create,
            token=authority.token, claim=authority.claim,
        ))
    except (ValueError, LookupError, JiraClientError) as exc:
        if (now := sent()) is not None:  # the intent is committed: whether it was sent is no longer this call's to say
            return confirmed(now) if now["status"] == "confirmed" else unsettled
        if isinstance(exc, DecisionRejected) or isinstance(exc, EffectBlocked) and exc.gate == "approval":
            return waiting
        raise
