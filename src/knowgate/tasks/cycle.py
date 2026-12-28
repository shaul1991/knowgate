"""One opt-in pass over one declared task: reconcile, check the inputs, run its nodes, complete it, report.

`ExecutionCycle` joins the parts that each guard one step: reconcile.py (Jira), drift.py and drift_refresh.py (the
documents), runner.py (dispatch, evidence, decisions, effects), breaker.py (failures and the follow-up),
status/execution.py (counts and waits) and retrospective.py (suggestions). It decides nothing they decide: it fixes
the order, hands each part the same claim and guard, and turns every expected refusal into a `CycleResult`.

Nothing starts by itself. A host in this process calls `run_once` for a task it has claimed. The ledger is the only
state, so a call after a crash goes on from there: what is confirmed is not repeated, and what nobody can know is held.
The same inputs have to be given again; their functions are the host's trusted adapters.

A plan that a cycle has registered is completed only in the managed way. `complete_task` of the attached Task Hub is
routed there for such a task, whoever calls it: the host, the runner or MCP. Every other task takes the ordinary path.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

import psycopg

from knowgate.adapters.storage.drift_refresh import read_snapshot, refresh_drift
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import DriftStatus, GitSyncSignal, Principal
from knowgate.improve.plan_binding import record_plan
from knowgate.status.execution import ExecutionCounts, ExecutionReadPort, ExecutionWait
from knowgate.tasks.breaker import (
    FOLLOWUP_NODE,
    BreakerState,
    CycleRefused,
    Failure,
    FollowupAuthority,
    FollowupResult,
    TaskCycleGuard,
    _claimed,
    ensure_followup,
    followup_request,
    open_fault,
    record_failure,
)
from knowgate.tasks.collect import CollectError, Expectation, collect_ci, collect_local
from knowgate.tasks.completion import (
    CHECK,
    CompletionRefused,
    TaskStopped,
    open_stops,
    require_control_ledger,
    task_faults,
)
from knowgate.tasks.cycle_types import (
    ClaimRef,
    CycleOutcome,
    DriftOutcome,
    FaultCode,
    FaultRef,
    FollowupOutcome,
    ReconcileOutcome,
    RunRef,
)
from knowgate.tasks.decision import ApprovalAnswer, DecisionToken
from knowgate.tasks.dispatch import (
    DEFAULT_LEASE_SECONDS,
    AwaitingDecision,
    DiffRejected,
    ExecutionGrant,
    PolicyDenied,
)
from knowgate.tasks.drift import DriftObservation, DriftSnapshot, assess_drift
from knowgate.tasks.effects import EffectBlocked
from knowgate.tasks.evidence import EvidenceBinding, EvidenceOutcome, EvidenceRecord
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    ExecutionError,
    NodeNotReady,
    PathConflict,
    StaleLease,
    _digest,
)
from knowgate.tasks.jira_client import JiraClientError
from knowgate.tasks.models import CompleteTaskInput, TaskItem
from knowgate.tasks.plan import plan_digest, validate_actual_diff, validate_plan
from knowgate.tasks.reconcile import (
    EXTERNAL_EFFECTS,
    EffectTerms,
    FollowupEffect,
    ReconcileReason,
    ReconcileResult,
    check_completion,
    confirm_followup,
    inspect_jira,
    resume_completion,
)
from knowgate.tasks.retrospective import (
    Candidate,
    PostgresRetrospectiveReader,
    TaskIdentity,
    extract_candidates,
)
from knowgate.tasks.runner import ExecutionRunner, PlanBinding, RunnerRefused
from knowgate.tasks.scheduler import NodeState
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import PostgresTaskStateStore

if TYPE_CHECKING:
    from knowgate.config import Settings

logger = logging.getLogger(__name__)
_S, _R = CycleOutcome, ReconcileReason
_REFUSALS = {
    CycleRefused: "guard_refused", RunnerRefused: "runner_refused", StaleLease: "stale_lease", NodeNotReady: "node_not_ready",
    PathConflict: "path_conflict", EffectBlocked: "effect_blocked", DecisionRejected: "decision_rejected",
}
_UNAVAILABLE = (psycopg.Error, JiraClientError, LookupError, RuntimeError)  # the repository reports a lost database as RuntimeError
_P0 = (FaultCode.INTEGRITY, FaultCode.SCOPE, FaultCode.UNSAFE)
# What the app role must be able to do, and what it must not: a role that can rewrite the control ledger can lift a stop.
_ROLE = """SELECT count(*) FILTER (WHERE c.oid IS NULL OR NOT has_table_privilege(c.oid, wanted.may)) AS missing,
                  count(*) FILTER (WHERE has_table_privilege(c.oid, wanted.may_not)) AS excess
           FROM (VALUES %s) wanted(name, may, may_not) LEFT JOIN pg_class c ON c.oid = to_regclass('public.' || wanted.name)""" % ", ".join(  # noqa: UP031 - as in the other queries
    f"('{name}', '{privilege}', {forbidden})"
    for names, privileges, forbidden in (
        ("task_execution_jira_intents task_execution_faults", "SELECT INSERT", "'UPDATE, DELETE, TRUNCATE'"),
        ("task_execution_evidence task_execution_decisions task_execution_effects", "SELECT INSERT", "'DELETE, TRUNCATE'"),
        ("task_execution_nodes", "SELECT INSERT UPDATE", "NULL"), ("task_execution_path_locks", "SELECT INSERT DELETE", "NULL"),
        ("task_hub_state task_hub_create_requests", "SELECT INSERT UPDATE DELETE", "NULL"), ("documents", "SELECT UPDATE", "NULL"),
    ) for name in names.split() for privilege in privileges.split()
)
# Columns that later migrations added to older tables; the managed completion writes both.
_COLUMNS = """SELECT count(*) AS n FROM pg_attribute WHERE NOT attisdropped AND (attrelid, attname) IN (
    (to_regclass('public.task_hub_state'), 'worklog_attempt'), (to_regclass('public.task_hub_create_requests'), 'jira_context'))"""
_LATEST = """SELECT head_sha FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s AND status = 'done'
             ORDER BY updated_at DESC, node_id LIMIT 1"""
_EFFECTS = """SELECT status, target, target_version, intent_digest FROM public.task_execution_effects
              WHERE tenant_id = %s AND task_key = %s AND node_id = %s"""


class StepFailed(Exception):
    """Raised by an adapter that knows how its step failed. Any other exception is judged by its type alone."""

    def __init__(self, failure: Failure) -> None:
        super().__init__("the step failed")
        self.failure = failure


@dataclass(frozen=True, slots=True)
class WorkResult:
    """What an attempt really changed, as the host read it from the repository."""

    head_sha: str
    changed_paths: tuple[Any, ...]  # a path, or (old, new) for a rename
    added_lines: int
    deleted_lines: int


@dataclass(frozen=True, slots=True)
class NodeInput:
    """How the host carries out one node.

    `target` and `approval_head` are what the user is asked about when the node needs approval, so that commit has to
    exist before the node starts. `call` makes the external effect on `target` and returns its receipt. It must
    not be given for a node without one.
    """

    execute: Callable[[ExecutionGrant], WorkResult]
    target: str = ""
    approval_head: str | None = None
    payload: Any = None
    call: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None


@dataclass(frozen=True, slots=True)
class LocalEvidence:
    """The isolated verifier's own files: its manifest and the raw JUnit report."""

    manifest: Mapping[str, Any]
    report: bytes
    verifier: str


@dataclass(frozen=True, slots=True)
class CiEvidence:
    """GitHub's answers about one finished run and the artifact it uploaded (collect.observe_ci)."""

    run: Mapping[str, Any]
    artifact: Mapping[str, Any]
    archive: bytes
    verifier: str
    check_run: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class DecisionRequest:
    """The exact action the user is asked to approve."""

    task_key: str
    node_id: str
    action: str
    target: str
    head_sha: str
    policy_version: str
    policy_digest: str
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DriftInput:
    """One linked document. `observe` looks at the repository for the run and returns the signal with what it saw.

    Before a node starts the run is provisional: base_sha to the commit the node starts from, under a lease that does
    not exist, so nothing can be written with it. `apply` permits the metadata update.
    `plan_version` is set when the plan relied on the document at that version. Such a document is never updated here,
    and any other version, warning or doubt about it ends the pass for a new plan. That the plan's own commits touch
    what the document describes is only noted.
    """

    workspace_id: str
    document_id: UUID
    observe: Callable[[RunRef, DriftSnapshot], tuple[GitSyncSignal, DriftObservation]]
    apply: bool = False
    plan_version: str | None = None


@dataclass(frozen=True, slots=True)
class CycleInputs:
    """`verify` returns once the independent check has finished. `answer` returns None until the user has answered."""

    completion: CompleteTaskInput
    base_sha: str
    holder: str
    nodes: Mapping[str, NodeInput]
    verify: Callable[[EvidenceBinding], LocalEvidence | CiEvidence]
    answer: Callable[[DecisionRequest], ApprovalAnswer | None] = lambda request: None
    drift: tuple[DriftInput, ...] = ()
    controller: FollowupAuthority | None = None
    lease_seconds: int = DEFAULT_LEASE_SECONDS
    decision_ttl: timedelta = timedelta(minutes=10)
    allowed_workspaces: list[str] | None = None


@dataclass(frozen=True, slots=True)
class DriftNote:
    document_id: UUID
    outcome: str  # a RefreshOutcome when a refresh was tried, otherwise the DriftOutcome
    reason: str


@dataclass(frozen=True, slots=True)
class CycleResult:
    """How the pass ended. `reason` is one of a fixed set of words; no error text leaves with a result.

    A projection that could not be read is None and says nothing about the task. `task` is what complete_task returns.
    """

    status: CycleOutcome
    reason: str
    node_id: str | None = None
    counts: ExecutionCounts | None = None
    waits: tuple[ExecutionWait, ...] | None = None
    candidates: tuple[Candidate, ...] = ()
    drift: tuple[DriftNote, ...] = ()
    fault_ref: FaultRef | None = None
    followup: FollowupResult | None = None  # None for a stopped task: it could not be asked for; the fault keeps it due
    refs: tuple[str, ...] = ()
    task: Mapping[str, Any] | None = field(default=None, repr=False)


class _End(Exception):
    def __init__(self, status: CycleOutcome, reason: str, node_id: str | None = None, **found: Any) -> None:
        super().__init__(reason)
        self.status, self.reason, self.node_id, self.found = status, str(reason), node_id, found


def _held(reason: str, node_id: str | None = None, **found: Any) -> _End:
    return _End(_S.HELD, reason, node_id, **found)


def _adapter(call: Callable[..., Any], *args: Any) -> Any:
    """Run the host's code. Whatever it raises is a failed step, never a refusal of the ledger."""
    try:
        return call(*args)
    except StepFailed:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.warning("A step of the execution cycle failed: %s", type(exc).__name__)
        try:
            failure = Failure.of(exc)
        except TypeError:
            failure = Failure(None)
        raise StepFailed(failure) from None


class ExecutionCycle:
    """The composition for one tenant and its allowed projects. Creating one enables the guard on the runner for good."""

    def __init__(
        self, runner: ExecutionRunner | None, hub: TaskHubService | None, repo: object, *, tenant_id: str,
        projects: Iterable[str], profile: str = "", record_plans: bool = False,
    ) -> None:
        """Refuses unless everything the cycle relies on is there. `repo` holds the documents, the ledger and the Task Hub.

        `record_plans` keeps the plans of personal tasks for the improvement loop (improve/plan_binding.py).
        """
        if type(runner) is not ExecutionRunner or runner.mode != "enforce" or runner._key is None:
            raise RuntimeError("The execution cycle needs an execution runner in enforce mode with its signing key.")
        if not isinstance(hub, TaskHubService):
            raise RuntimeError("The execution cycle needs the Task Hub.")  # noqa: TRY004 - a missing part, like the others
        state = hub.state_store
        if not isinstance(repo, PostgresKnowledgeRepository) or not isinstance(state, PostgresTaskStateStore) or not (
            state.repo is repo and runner.store.repo is repo
        ):
            raise RuntimeError("The execution cycle needs the documents, the Task Hub and the ledger in one PostgreSQL repository.")
        if runner._hub is not hub or hub.allowed_tenant not in (None, tenant_id):
            raise RuntimeError("The execution cycle needs the runner attached to the Task Hub of its own tenant.")
        with runner.store._tx(tenant_id) as cur:  # opening the repository refuses a role that bypasses RLS
            role = cur.execute(_ROLE).fetchone()
            if role["missing"] or role["excess"] or cur.execute(_COLUMNS).fetchone()["n"] != 2:
                raise RuntimeError(
                    "The execution cycle needs migrations 013, 032, 035, 036, 037, 038 and 041, and the app role with exactly their "
                    "privileges."
                )
            require_control_ledger(cur)
        self.projects = frozenset(projects)
        self.guard = TaskCycleGuard(runner, tenant_id=tenant_id, projects=self.projects)
        runner.enable_cycle(self.guard, managed=True)
        if runner._guard is not self.guard:
            raise RuntimeError("The execution cycle needs its guard on the runner.")
        self.runner, self.hub, self.repo, self.tenant_id, self.profile = runner, hub, repo, tenant_id, profile
        self.record_plans = record_plans
        self.port = ExecutionReadPort(repo, mode=runner.mode)
        self._enrolled: dict[str, tuple[PlanBinding, Mapping[str, EffectTerms]]] = {}  # and the external effects it was given
        self._ordinary = hub.complete_task
        hub.complete_task = self.complete_task  # type: ignore[method-assign]

    @classmethod
    def from_settings(
        cls, cfg: Settings, repo: object, runner: ExecutionRunner | None, hub: TaskHubService | None,
    ) -> ExecutionCycle | None:
        if not cfg.execution_cycle_enabled:
            return None
        projects = (hub.default_project,) if isinstance(hub, TaskHubService) else ()
        return cls(runner, hub, repo, tenant_id=cfg.knowgate_default_tenant, projects=projects, profile=cfg.knowgate_jev_profile,
                   record_plans=cfg.improvement_mode != "off")

    def complete_task(
        self, principal: Principal, params: CompleteTaskInput, *, allowed_workspaces: list[str] | None = None,
    ) -> dict[str, Any]:
        """TaskHubService.complete_task, with an enrolled task completed in the managed way.

        A plan is enrolled only by a `run_once` of this process. Until then, after a restart or when the plan was only
        registered with the runner, the completion gate refuses the task: a planned task has no ordinary completion.
        """
        key = params.task_key
        if self._enrolled and principal.tenant_id == self.tenant_id and key not in self._enrolled:
            key = self.hub.tracker.get_issue(key).key  # an earlier key of an enrolled issue
        enrolled = self._enrolled.get(key) if principal.tenant_id == self.tenant_id else None
        if enrolled is None:
            return self._ordinary(principal, params, allowed_workspaces=allowed_workspaces)
        binding, required = enrolled
        self.hub._authorize(principal)
        if params.lease_id is None:
            raise CompletionRefused(f"{key} is run by an execution cycle and needs the session lease. Nothing was changed.")
        claim = ClaimRef(principal.tenant_id, key, principal.user_id, params.device, params.agent, params.lease_id)
        done = resume_completion(
            self.hub, principal, claim, binding, params, self.guard, allowed_workspaces=allowed_workspaces, required=required,
        )
        if done.task is None:
            raise CompletionRefused(
                f"{key} is run by an execution cycle and its completion is held ({done.reason.value}); any lease is kept. "
                "Call again with identical inputs once that is settled."
            )
        return dict(done.task)

    def run_once(self, principal: Principal, claim: ClaimRef, binding: PlanBinding, inputs: CycleInputs) -> CycleResult:
        """Take the task as far as it can go now. Safe to call again with the same arguments, in any process.

        completed         the task was completed by this call
        replayed          it had been completed before with these inputs; nothing was written
        waiting_approval  `node_id` waits for the user's answer
        stopped           a fault stopped the task; `followup` says how far its ticket is
        held              `reason` has to be settled first; the task is still claimed
        Arguments that do not belong together raise, before anything is read.
        """
        one = _Pass(self, principal, claim, binding, inputs)
        try:
            end = one.run()
        except _End as ended:
            end = ended
        except AwaitingDecision:
            end = _End(_S.WAITING_APPROVAL, "awaiting_decision", one.node_id)
        except TaskStopped:  # the faults themselves are out of sequence
            end = _End(_S.STOPPED, "stopped")
        except ExecutionError as exc:
            logger.info("The execution cycle was refused: %s", type(exc).__name__)
            end = _held(next((word for kind, word in _REFUSALS.items() if isinstance(exc, kind)), "execution_refused"), one.node_id)
        except _UNAVAILABLE as exc:
            logger.warning("The execution cycle could not go on: %s", type(exc).__name__)
            end = _held("unavailable", one.node_id)
        return self._result(one, end)

    def _result(self, one: _Pass, end: _End) -> CycleResult:
        """Add the read-only views. The task's own outcome is final by now, so nothing here may raise."""
        tenant, user = one.claim.tenant_id, one.claim.user_id

        def view(read: Callable[..., Any], *args: Any) -> Any:
            try:
                return read(*args)
            except Exception as exc:  # noqa: BLE001
                logger.warning("A view of the execution cycle is unavailable: %s", type(exc).__name__)
                return None

        candidates: tuple[Candidate, ...] = ()
        if end.status in (_S.COMPLETED, _S.REPLAYED, _S.STOPPED):
            reader = PostgresRetrospectiveReader(self.repo, lambda _, key: self._identity(one.claim, key))
            candidates = view(extract_candidates, reader, one.principal, one.binding) or ()
        return CycleResult(
            end.status, end.reason, end.node_id, view(self.port.counts, tenant), view(self.port.waiting, tenant, user), candidates,
            tuple(one.notes), **end.found,
        )

    def _record(self, one: _Pass) -> None:
        """Keep the enrolled plan for the improvement loop. The task goes on without it: then it only teaches nothing."""
        if not self.record_plans:
            return
        try:
            issue = self.hub.tracker.get_issue(one.claim.task_key)
            record_plan(self.runner.store, one.principal, self._vouch(one.claim, issue), one.binding, issue)
        except Exception as exc:  # noqa: BLE001 - the text may hold private data
            logger.warning("The plan was not kept for the improvement loop: %s", type(exc).__name__)

    def _identity(self, claim: ClaimRef, key: str) -> TaskIdentity | None:
        return self._vouch(claim, self.hub.tracker.get_issue(key))

    def _vouch(self, claim: ClaimRef, issue: TaskItem) -> TaskIdentity | None:
        if issue.key != claim.task_key or issue.key.partition("-")[0] not in self.projects:
            return None
        return TaskIdentity(claim.tenant_id, issue.key, claim.user_id, self.profile, tuple(issue.labels))


class _Pass:
    """One call of run_once."""

    def __init__(self, cycle: ExecutionCycle, principal: Principal, claim: ClaimRef, binding: PlanBinding, inputs: CycleInputs) -> None:
        if type(claim) is not ClaimRef or type(binding) is not PlanBinding or type(inputs) is not CycleInputs:
            raise TypeError("run_once needs a ClaimRef, a PlanBinding and CycleInputs")
        cycle.hub._authorize(principal)
        if (principal.tenant_id, principal.user_id) != (claim.tenant_id, claim.user_id) or claim.tenant_id != cycle.tenant_id:
            raise PermissionError("The claim must be the caller's own, in the tenant of the execution cycle.")
        done, nodes = inputs.completion, {node.node_id: node for node in binding.plan.nodes}
        if binding.tenant_id != claim.tenant_id or (done.device, done.agent, done.lease_id) != (claim.device, claim.agent, claim.hub_lease_id):
            raise ValueError("The plan, the claim and the completion must belong to the same task and session.")
        if set(inputs.nodes) != set(nodes):
            raise ValueError("inputs.nodes needs exactly the nodes of the plan")
        if missing := sorted(name for name, step in inputs.nodes.items() if EXTERNAL_EFFECTS & set(binding.effects.get(name, ())) and step.call is None):
            raise ValueError(f"nodes with an external effect need its call: {', '.join(missing)}")
        self.cycle, self.runner, self.hub, self.store = cycle, cycle.runner, cycle.hub, cycle.runner.store
        self.principal, self.claim, self.binding, self.inputs, self.nodes = principal, claim, binding, inputs, nodes
        self.task = (claim.tenant_id, claim.task_key)
        self.calls: dict[str, EffectTerms] = {
            name: (step.target, _digest(step.payload)) for name, step in inputs.nodes.items() if step.call is not None
        }
        self.node_id: str | None = None
        self.retried: str | None = None  # the one node whose failures this call has retried
        self.notes: list[DriftNote] = []

    def run(self) -> _End:
        # First of all: inputs that can never complete this issue must not cost a run, an effect or a follow-up.
        wrong = check_completion(self.hub, self.principal, self.claim, self.binding, self.inputs.completion)
        if wrong is not None:
            raise _held(wrong.reason.value, refs=wrong.refs)
        try:
            if open_fault(self.store, *self.task) is not None:
                return self.stopped()
            if self.cycle.guard.prepare(self.claim):
                raise TaskStopped("The issue is stopped under an earlier key.")
            found = self.inspect()
            if found.reason is not _R.COMPLETED:
                if found.reason in (_R.NOT_ENROLLED, _R.PLAN_MISMATCH):  # new, or a registration that was cut off
                    self.register()
                    self.settled(found := self.inspect())
                else:
                    self.settled(found)
                    self.register()
                if found.outcome is ReconcileOutcome.CONSISTENT:
                    self.work()
                self.work_finished()
            return self.complete()
        except TaskStopped:  # here or in another instance
            self.node_id = None
            return self.stopped()

    # 1. What earlier calls left behind

    def inspect(self) -> ReconcileResult:
        return inspect_jira(self.hub, self.principal, self.claim, self.binding)

    @staticmethod
    def settled(found: ReconcileResult) -> None:
        if found.reason is _R.STOPPED:
            raise TaskStopped("The task is stopped under one of its keys.")
        if found.outcome in (ReconcileOutcome.NEEDS_REVIEW, ReconcileOutcome.UNAVAILABLE):
            raise _held(found.reason.value, refs=found.refs)

    def register(self) -> None:
        """Enrol the plan for this live claim. The same plan again changes nothing; another one is refused.

        The claim is locked and looked at in the transaction that writes the plan, so a session that has taken the task
        over never finds a plan of the old one.
        """
        if self.binding.task_key != self.claim.task_key:  # planned under an earlier key: no lease can be given out for it
            raise _held(_R.MOVED_KEY.value)
        if self.claim.task_key.partition("-")[0] not in self.cycle.projects:
            raise CycleRefused("The task is outside the projects of this execution cycle.")
        try:
            self.runner.register(self.binding, check=lambda cur: _claimed(cur, self.claim))
        except (RunnerRefused, CycleRefused):
            raise
        except ExecutionError:
            raise _held(_R.PLAN_MISMATCH.value) from None
        self.cycle._enrolled[self.claim.task_key] = (self.binding, self.calls)
        self.cycle._record(self)

    # 2. The documents

    def before_dispatch(self, node_id: str, attempt: int) -> None:
        if not self.inputs.drift:
            return
        with self.store._tx(self.claim.tenant_id) as cur:
            latest = cur.execute(_LATEST, self.task).fetchone()
        run = RunRef(
            *self.task, node_id, self.binding.repo, attempt, uuid4(), self.inputs.base_sha,
            latest["head_sha"] if latest else self.inputs.base_sha, plan_digest(self.binding.bound), self.runner.policy_digest,
        )
        for document in self.inputs.drift:
            outcome, reason, _ = self.assess(document, run)
            if outcome is DriftOutcome.STALE_INPUT or self.invalid(document, outcome):
                raise _held("replan", node_id, refs=(str(document.document_id), reason))

    def under_checkpoint(self, run: RunRef) -> None:
        """Refresh what the run has made out of date. It has fresh evidence by now, and no external effect yet."""
        for document in self.inputs.drift:
            outcome, reason, decision = self.assess(document, run)
            if outcome is DriftOutcome.REFRESHABLE and document.plan_version is None:
                done = refresh_drift(self.cycle.repo, self.cycle.guard, self.claim, run, decision, apply=document.apply)
                outcome, reason = done.outcome, done.reason  # a conflict means that a newer state won: it stays
            self.notes.append(DriftNote(document.document_id, str(outcome), reason))
            if reason == "head_moved" or (outcome is not DriftOutcome.STALE_INPUT and self.invalid(document, outcome)):
                raise StepFailed(Failure(FaultCode.INTEGRITY))
            if self.invalid(document, outcome):  # it could not be observed; nothing has happened outside
                raise StepFailed(Failure(FaultCode.UNAVAILABLE, retry_safe=True))

    @staticmethod
    def invalid(document: DriftInput, outcome: object) -> bool:
        return document.plan_version is not None and outcome in (DriftOutcome.REVIEW, DriftOutcome.STALE_INPUT)

    def assess(self, document: DriftInput, run: RunRef) -> tuple[DriftOutcome, str, Any]:
        where = (self.cycle.repo, self.claim.tenant_id, document.workspace_id, document.document_id)
        if (known := read_snapshot(*where)) is None:
            return DriftOutcome.REVIEW, "document_missing", None
        try:
            signal, seen = _adapter(document.observe, run, known)
        except (StepFailed, TypeError, ValueError):
            return DriftOutcome.STALE_INPUT, "observation_unavailable", None
        if (current := read_snapshot(*where)) is None:  # read after the observation, so that its age can be told
            return DriftOutcome.REVIEW, "document_missing", None
        if document.plan_version is not None and (current.doc_version, current.drift_status) != (document.plan_version, DriftStatus.SYNCED):
            return DriftOutcome.REVIEW, "document_changed", None
        decision = assess_drift(run, signal, seen, current)
        return decision.outcome, decision.reason, decision

    # 3. and 4. The nodes

    def work(self) -> None:
        for wave in validate_plan(self.binding.bound).waves:
            for node_id in wave:
                self.node_id = node_id
                while not self.attempted(node_id):
                    if self.retried not in (None, node_id):
                        raise _held("retry_later", node_id)
                    self.retried = node_id
        self.node_id = None

    def attempted(self, node_id: str) -> bool:
        """True when the node is done. False when its attempt failed and one more is allowed."""
        view = self.runner.views(self.binding)[node_id]
        if view.state is NodeState.DONE:
            return True
        if view.state is NodeState.RUNNING:  # under a lease this call does not hold; it can be taken over once it has run out
            raise _held("node_running", node_id)
        self.before_dispatch(node_id, view.seen[1] + 1)
        grant, token = self.dispatch(node_id, retry=view.state is NodeState.FAILED)
        try:
            self.perform(node_id, grant, token)
            return True
        except StepFailed as exc:
            failure = exc.failure
        except (DiffRejected, EffectConflict) as exc:
            failure = Failure.of(exc)
        except CollectError as exc:
            logger.warning("The evidence for a node could not be accepted: %s", exc.code)
            failure = Failure(FaultCode.INTEGRITY)
        result = record_failure(self.runner, self.binding, grant, self.claim, failure)
        if result.state is BreakerState.OPEN:
            raise TaskStopped("The attempt stopped the task.")
        if result.state is BreakerState.RECONCILE:
            raise _held("effect_unconfirmed", node_id)
        return False

    def dispatch(self, node_id: str, *, retry: bool) -> tuple[ExecutionGrant, DecisionToken | None]:
        def send(*tokens: DecisionToken) -> ExecutionGrant:
            return self.runner.dispatch(
                self.binding, node_id, holder=self.inputs.holder, tokens=tokens, lease_seconds=self.inputs.lease_seconds,
                retry=retry, claim=self.claim,
            )

        try:
            return send(), None
        except PolicyDenied:
            raise _held("policy_denied", node_id) from None
        except AwaitingDecision as exc:  # the node is parked now, so the wait is in the owner's list
            decision = exc.view.decision
        step = self.inputs.nodes[node_id]
        if decision is None or not step.target or step.approval_head is None:
            raise _held("decision_terms_missing", node_id)
        try:
            answer = _adapter(self.inputs.answer, DecisionRequest(
                self.claim.task_key, node_id, decision.action, step.target, step.approval_head, decision.policy_version,
                decision.policy_digest, decision.reasons,
            ))
        except StepFailed:
            raise _held("answer_unavailable", node_id) from None
        if answer is None:
            raise _End(_S.WAITING_APPROVAL, "awaiting_decision", node_id)
        token = self.runner.issue_decision(
            self.binding, node_id, target=step.target, head_sha=step.approval_head, answer=answer, ttl=self.inputs.decision_ttl,
            claim=self.claim,
        )
        return send(token), token

    def perform(self, node_id: str, grant: ExecutionGrant, token: DecisionToken | None) -> None:
        runner, binding, base, step = self.runner, self.binding, self.inputs.base_sha, self.inputs.nodes[node_id]
        made = _adapter(step.execute, grant)
        try:
            run = runner.run_ref(grant, base_sha=base, head_sha=made.head_sha)
        except (AttributeError, TypeError, ValueError):
            raise StepFailed(Failure(None)) from None
        if token is not None and token.head_sha != made.head_sha:  # not the commit that was approved
            raise StepFailed(Failure(FaultCode.SCOPE))
        # complete_node checks the diff again, but only after the effect; an effect of a wrong diff cannot be taken back.
        diff = validate_actual_diff(self.nodes[node_id], made.changed_paths, made.added_lines, made.deleted_lines)
        if not diff.ok:
            raise DiffRejected(node_id, diff)
        runner.checkpoint(binding, grant, last_step="built", next_action="verify", head_sha=made.head_sha, claim=self.claim)
        bound = runner.evidence_binding(binding, grant, base_sha=base)
        record = self.collect(_adapter(self.inputs.verify, bound), bound)
        runner.record_evidence(binding, grant, record, claim=self.claim)
        if record.outcome is not EvidenceOutcome.PASSED:
            raise StepFailed(Failure(None))
        self.under_checkpoint(run)
        if step.call is not None and not self.confirmed(node_id, made.head_sha):
            self.effect(step, grant, token)
        runner.complete_node(
            binding, grant, head_sha=made.head_sha, changed_paths=made.changed_paths, added_lines=made.added_lines,
            deleted_lines=made.deleted_lines, tokens=() if token is None else (token,), claim=self.claim, base_sha=base,
        )

    @staticmethod
    def collect(found: object, bound: EvidenceBinding) -> EvidenceRecord:
        if type(found) not in (LocalEvidence, CiEvidence):
            raise CollectError("evidence_missing")
        want = Expectation(binding=bound, check_name=CHECK, verifier=found.verifier)
        if type(found) is LocalEvidence:
            return collect_local(found.manifest, found.report, want)
        return collect_ci(found.run, found.artifact, found.archive, want, found.check_run)

    def effect(self, step: NodeInput, grant: ExecutionGrant, token: DecisionToken | None) -> None:
        def call(intent: Mapping[str, Any]) -> dict[str, Any]:
            receipt = _adapter(step.call, intent)
            if not isinstance(receipt, dict):
                raise StepFailed(Failure(None))
            return receipt

        try:
            self.runner.perform_effect(
                self.binding, grant, target=step.target, payload=step.payload, base_sha=self.inputs.base_sha, call=call,
                token=token, claim=self.claim,
            )
        except StepFailed as exc:
            if exc.failure.code in _P0:
                raise
            # The intent is committed and nobody knows whether the effect happened: neither a failure nor a retry.
            raise _held("effect_unconfirmed", grant.node_id) from None

    def confirmed(self, node_id: str, head_sha: str | None) -> bool:
        """Whether the ledger has the receipt of the node's very effect: the same target, payload and commit."""
        with self.store._tx(self.claim.tenant_id) as cur:
            rows = cur.execute(_EFFECTS, (*self.task, node_id)).fetchall()
        return any(
            (row["status"], row["target_version"], row["target"], row["intent_digest"]) == ("confirmed", head_sha, *self.calls[node_id])
            for row in rows
        )

    # 5. The end

    def work_finished(self) -> None:
        for node_id, view in self.runner.views(self.binding).items():
            if view.state is not NodeState.DONE:
                raise _held(_R.NODES_UNFINISHED.value, node_id)
            if node_id in self.calls and not self.confirmed(node_id, self.store.get_node(*self.task, node_id)["head_sha"]):
                raise _held(_R.EFFECT_MISSING.value, node_id)

    def complete(self) -> _End:
        done = resume_completion(
            self.hub, self.principal, self.claim, self.binding, self.inputs.completion, self.cycle.guard,
            allowed_workspaces=self.inputs.allowed_workspaces, required=self.calls,
        )
        if done.task is None:
            self.settled(done)
            return _held(done.reason.value, refs=done.refs)
        return _End(_S.REPLAYED if done.task["replayed"] else _S.COMPLETED, done.reason.value, refs=done.refs, task=done.task)

    def stopped(self) -> _End:
        with self.store._tx(self.claim.tenant_id) as cur:
            stops = open_stops(task_faults(cur, self.claim.tenant_id, [self.claim.task_key]))
        ref, followup = open_fault(self.store, *self.task), None
        if ref is None:  # stopped under an earlier key of the issue
            return _End(_S.STOPPED, "stopped")
        code = FaultCode(stops[0]["code"])
        try:
            followup = self.followup(ref, code)
        except (ValueError, PermissionError, *_UNAVAILABLE) as exc:
            logger.warning("The follow-up of a stopped task could not be asked for: %s", type(exc).__name__)
        return _End(_S.STOPPED, code.value, ref.node_id, fault_ref=ref, followup=followup)

    def followup(self, ref: FaultRef, code: FaultCode) -> FollowupResult:
        authority = self.inputs.controller
        asked = ensure_followup(ref, self.principal, self.hub, authority)
        if asked.outcome is not FollowupOutcome.PENDING_RECONCILIATION or authority is None or authority.token is None:
            return asked
        # Its lease may be gone, but the issue may be there: confirm that from Jira without sending anything.
        params, target = followup_request(ref, code, authority.area)
        sent = FollowupEffect(
            authority.plan.task_key, FOLLOWUP_NODE, target, authority.token.head_sha, params.model_dump(mode="json"),
            authority.token.decision_id,
        )
        found = confirm_followup(self.hub, self.principal, params, sent)
        if found.reason is not _R.CONFIRMED:
            return asked
        settled = ensure_followup(ref, self.principal, self.hub, None)  # reads the receipt that was just stored
        return settled if settled.issue_key == found.refs[1] else asked
