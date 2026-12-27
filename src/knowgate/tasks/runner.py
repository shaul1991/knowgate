"""Execution runner: one entry point that takes a plan from registration to a managed completion.

It joins the pieces that each guard one step: the plan validator (plan.py), the approval policy
(policy.py), the ledger (execution_store.py), scheduler and dispatcher (scheduler.py, dispatch.py),
decision tokens and external effects (decision.py, effects.py), evidence (evidence.py, collect.py)
and the completion gate of the Task Hub (completion.py, service.py). The mode decides what it does:

off      Every call is refused. Nothing is read, written or called. This is the default.
observe  `observe` evaluates a plan, the policy and any evidence shown to it and keeps the result
         in memory. It never writes to the ledger, to Jira or to an external system: every call
         that would is refused, whatever approvals, callbacks or Task Hub are passed to it.
enforce  The whole pipeline. A node that needs approval waits until a token issued here from the
         user's own answer is presented; a caller-made Approval is not accepted anywhere. An
         effect is judged on the evidence the ledger holds, never on records the caller passes.

`stop` turns a running runner off and `kill` denies an action, both from the next call on. Neither
can be undone in the process: only the configuration, read at start, relaxes anything.

The scheduler keeps a task's plan digest in a ledger row of its own (scheduler.PLAN_NODE) that is
never claimed. The plan it is given here carries a digest of the binding's labels, delegation and
effects in its id, so that row fixes the policy inputs with the plan: a binding that drops a label
is another plan and is refused. The completion gate reads every row of a task as a node, so
`attach` gives the Task Hub a gate that leaves the plan row out for a task key only when this
runner registered the key's plan and the ledger holds exactly that plan: its digest, its repo and
every one of its nodes. Any other plan row closes completion, whatever lease or evidence it has.
A plan registered by another process is registered again here first; that changes nothing.

`enable_cycle` adds a cycle guard (cycle_types.CycleGuard), once and for good. From then on a dispatch, an effect
and a node completion each need the caller's Task Hub claim, and the guard is asked before anything else, again
under the node's locks, and for an effect once more right before the call. A failed node goes out again only on the
fault recorded for exactly its last attempt, and the completion gate refuses a stopped task. Without a guard
nothing of this applies.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks.collect import CollectError, store_evidence
from knowgate.tasks.completion import _EVIDENCE as EVIDENCE_ROWS
from knowgate.tasks.completion import _LOCK_CLAIM as LOCK_CLAIM
from knowgate.tasks.completion import _REQUIREMENT as REQUIREMENT
from knowgate.tasks.completion import (
    CHECK,
    CompletionGate,
    CompletionRefused,
    require_control_ledger,
    task_faults,
)
from knowgate.tasks.completion import _record as ledger_record
from knowgate.tasks.cycle_types import ClaimRef, CycleGuard, CycleOperation, RunRef
from knowgate.tasks.decision import (
    ApprovalAnswer,
    DecisionService,
    DecisionToken,
    ledger_decision,
    verify_token,
)
from knowgate.tasks.decision import _signing_key as check_signing_key
from knowgate.tasks.dispatch import DEFAULT_LEASE_SECONDS, Dispatcher, ExecutionGrant, _OpenTransaction
from knowgate.tasks.effects import EffectBlocked, EffectRequest, perform_effect
from knowgate.tasks.evidence import EvidenceBinding, EvidenceRecord, evaluate_evidence
from knowgate.tasks.execution_store import (
    DecisionRejected,
    ExecutionError,
    NodeNotReady,
    PostgresExecutionStore,
    Row,
    StaleLease,
)
from knowgate.tasks.plan import (
    ExecutionPlan,
    normalize_write_path,
    plan_digest,
    validate_plan,
)
from knowgate.tasks.policy import (
    DEFAULT_TABLE,
    ActionPolicyTable,
    Approval,
    PolicyFloor,
    PolicyOverrides,
    policy_digest,
)
from knowgate.tasks.scheduler import (
    DENIED_PREFIX,
    PLAN_NODE,
    WAITING_PREFIX,
    NodeView,
    PolicyContext,
    Scheduler,
    plain_approvals,
    policy_reason,
)
from knowgate.tasks.scheduler import _plain as plain_plan
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import PostgresTaskStateStore

if TYPE_CHECKING:
    from knowgate.config import Settings

logger = logging.getLogger(__name__)
Mode = Literal["off", "observe", "enforce"]
MODES: tuple[str, ...] = ("off", "observe", "enforce")
EvidenceCase = tuple[EvidenceBinding, str, Iterable[EvidenceRecord]]  # the current binding, the implementer, the records
_TEXT = (str, bytes, bytearray)
_ONE_VALUE = (*_TEXT, Mapping)  # one of these is not a collection of items
_KEPT_OBSERVATIONS = 256


class RunnerRefused(ExecutionError):
    """The runner is off, stopped or only observing. Nothing was written and nothing was called."""


@dataclass(frozen=True)
class PlanBinding:
    """One task's plan with what the policy needs to judge it. Every input is read once, here, into plain values."""

    tenant_id: str
    task_key: str
    repo: str
    plan: ExecutionPlan
    labels: tuple[str, ...] = ()
    delegation: object = None
    effects: Mapping[str, tuple[str, ...]] = field(default_factory=dict)  # each node's real effects, by node_id

    def __post_init__(self) -> None:
        for name in ("tenant_id", "task_key", "repo"):
            value = getattr(self, name)
            if type(value) is not str:  # a subclass could answer differently each time it is read
                raise TypeError(f"{name} must be a plain string")
            if not value.strip():
                raise ValueError(f"{name} is required")
        if isinstance(self.labels, _ONE_VALUE) or not isinstance(self.effects, Mapping):
            raise TypeError("labels is a collection of strings and effects maps a node_id to its effects")
        labels, effects = tuple(self.labels), {}
        for node_id, kinds in dict(self.effects).items():
            if type(node_id) is not str or isinstance(kinds, _ONE_VALUE):
                raise TypeError("effects maps a node_id to a collection of effect names")
            effects[node_id] = tuple(kinds)
        if not all(type(item) is str for item in (*labels, *(kind for kinds in effects.values() for kind in kinds))):
            raise TypeError("labels and effect names are plain strings")
        for name, value in (("plan", plain_plan(self.plan)), ("labels", labels), ("effects", MappingProxyType(effects))):
            object.__setattr__(self, name, value)


    @property
    def bound(self) -> ExecutionPlan:
        """The plan as the ledger keeps it: its id ends in a digest of the labels, the delegation and the effects.

        An invalid plan is returned as given, so it is refused for what is wrong with it (a blank id stays blank).
        """
        if not validate_plan(self.plan).ok:
            return self.plan
        delegation = None if self.delegation is None else PolicyFloor.strict(self.delegation).name
        inputs = [sorted(set(self.labels)), delegation, sorted((node_id, sorted(set(kinds))) for node_id, kinds in self.effects.items())]
        digest = hashlib.sha256(json.dumps(inputs, separators=(",", ":")).encode("utf-8")).hexdigest()
        return ExecutionPlan(f"{self.plan.plan_id}+policy:{digest}", self.plan.nodes)


@dataclass(frozen=True)
class NodeObservation:
    node_id: str
    action: str
    required: str  # the policy floor: HOOTL, HOTL, HITL or DENY
    outcome: str
    would_dispatch: bool
    effect_gate: str | None  # the gate that would stop the node's external effect before any evidence is read
    evidence: Literal["satisfied", "unsatisfied", "not_given"]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Observation:
    """What enforcement would do with a plan. `differences` lists where that is not an unattended run to completion."""

    tenant_id: str
    task_key: str
    mode: str
    policy_digest: str
    plan_digest: str | None  # None for a plan that fails validation
    violations: tuple[str, ...]
    waves: tuple[tuple[str, ...], ...]
    nodes: tuple[NodeObservation, ...]
    differences: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CompletionObservation:
    """How a complete_task call that went straight to the Task Hub ended."""

    tenant_id: str
    task_key: str
    outcome: str  # "completed:<asserted_by>" or "refused:<error type>"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


Registered = dict[tuple[str, str], tuple[str, str, frozenset[str]]]  # (tenant, task key) -> repo, plan digest, node ids


class _WithoutPlanRow:
    """A cursor as the completion gate reads it, minus the plan row of each task key whose plan is registered in full.

    The row is left out only when the runner registered a plan for that very key, the row is untouched and holds
    that plan's digest and repo, and the key's other rows are exactly the plan's nodes. Any other row under the
    plan row's name refuses the completion: one someone else wrote, one under an earlier key of the issue, one
    whose nodes are not all there, and one that was claimed and verified like a work node.
    """

    def __init__(self, cur: Any, plans: Registered) -> None:
        self._cur, self._plans = cur, plans

    def execute(self, *args: Any) -> _WithoutPlanRow:
        self._cur.execute(*args)
        return self

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        rows = self._cur.fetchall()
        nodes = [row for row in rows if "depends_on" in row]  # node rows; the gate's other reads pass through
        there: dict[tuple[str, str], set[str]] = {}
        for row in nodes:
            there.setdefault((row["tenant_id"], row["task_key"]), set()).add(row["node_id"])
        for row in (row for row in nodes if row["node_id"] == PLAN_NODE):
            key = (row["tenant_id"], row["task_key"])
            found = (row["repo"], row["depends_on"], there[key] - {PLAN_NODE}, row["status"], row["attempt"], row["lease_id"], row["write_paths"])
            repo, digest, planned = self._plans.get(key, (None, None, None))
            if found != (repo, [digest], planned, "pending", 0, None, []):
                raise CompletionRefused(
                    f"{row['task_key']}/{PLAN_NODE} is not the untouched plan row of a plan this runner registered in full, "
                    "so the task cannot be completed. Nothing was changed and any lease is kept."
                )
        return [row for row in rows if "depends_on" not in row or row["node_id"] != PLAN_NODE]


class PlanAwareGate(CompletionGate):
    """The completion gate for tasks the scheduler registered. Every check on the real nodes is the gate's own."""

    def __init__(
        self, *, policy_digest: str, plans: Registered, resolve: Callable[[str], str] | None = None, managed: bool = False,
    ) -> None:
        super().__init__(policy_digest=policy_digest, resolve=resolve)
        self._plans, self._managed = plans, managed

    def check(self, cur: Any, *args: Any, **options: Any) -> Any:
        return super().check(_WithoutPlanRow(cur, self._plans), *args, **options)

    def refuse_ordinary(self, cur: Any, tenant_id: str, trusted: Any) -> None:
        """Under an execution cycle a planned task is completed by the cycle alone.

        Evidence says that the work was verified, not that its nodes are done and its effects have happened. Only the
        cycle knows which effects it was given. The plan is read from the ledger: anyone may have registered it here.
        """
        if not self._managed:
            return
        keys = sorted({name.rpartition("/")[0] for name in trusted.nodes})
        if planned := cur.execute(_PLANNED, (tenant_id, keys, PLAN_NODE)).fetchall():
            raise CompletionRefused(
                f"{planned[0]['task_key']} has a plan of the execution cycle and is completed only by run_once with that plan. "
                "Nothing was changed and any lease is kept."
            )


_PLANNED = """SELECT task_key FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = ANY(%s) AND node_id = %s
              ORDER BY task_key LIMIT 1"""


_OWN_EFFECT = """SELECT 1 FROM public.task_execution_effects WHERE tenant_id = %s AND effect_key = %s AND decision_id = %s
    AND task_key = %s AND node_id = %s AND action = %s AND target = %s AND target_version = %s AND lease_id = %s"""


_STILL_HELD = """SELECT 1 FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s AND node_id = %s
    AND lease_id = %s AND lease_expires_at > clock_timestamp() AND attempt = %s AND head_sha = %s"""


def _live(cur: Any, tokens: Iterable[DecisionToken], done: tuple[str, Any] | None = None) -> None:
    """Refuse a token that cannot open what is asked, by the database clock as it is now that `cur` got this far.

    To start a node (no `done`) the token must be unused and unexpired. To report a result (`done` is the reported
    commit and the reporting lease) it must be for that commit, and may be past its time only if the effect it was
    used for is in the ledger as this attempt's own: the token's node, action and target, at that commit, under that lease.
    """
    for token in tokens:
        row = ledger_decision(cur, token)
        if done is None:
            dead = row["consumed_at"] is not None or row["expired"]
        else:
            own = (token.tenant_id, row["consumed_by_effect_key"], token.decision_id, token.task_key, token.node_id, token.action, token.target, *done)
            dead = token.head_sha != done[0] or (row["expired"] and cur.execute(_OWN_EFFECT, own).fetchone() is None)
        if dead:
            raise DecisionRejected(f"Decision {token.decision_id} is used up, expired or for another commit; ask for a new one.")


UNRESOLVED = """SELECT 1 FROM public.task_execution_effects
                WHERE tenant_id = %s AND task_key = %s AND node_id = %s AND status = 'intended' LIMIT 1"""


def lock_for_cycle(store: PostgresExecutionStore, cur: Any, tenant_id: str, task_key: str, node_id: str) -> Row:
    """Lock the task's claim, then the node, then the right to write nodes, and only then read the node.

    The claim comes first, as in the completion gate, so the two cannot wait for each other. The table lock is the
    one the UPDATE will need; a completion holds it off while it writes to Jira, and that wait has to be over
    before any lease is compared with the clock.
    """
    cur.execute(LOCK_CLAIM, (tenant_id, task_key))
    PostgresExecutionStore._locked_node(store, cur, tenant_id, task_key, node_id)
    cur.execute("LOCK TABLE public.task_execution_nodes IN ROW EXCLUSIVE MODE")
    return store._node(cur, tenant_id, task_key, node_id)


class _Checked(PostgresExecutionStore):
    """The ledger with one more look each time a node is locked: `check(cur, node)` runs under the lock, before any write.

    What ran out, was committed or was switched off while the lock was waited for is then what the caller sees.
    A write can wait as well, for a table lock or for a row of the same key. So with `settled` such a transaction ends
    with one more look, after its last write and right before the commit; what that raises rolls everything back.
    """

    def __init__(
        self, store: PostgresExecutionStore, check: Callable[[Any, Row], None], settled: Callable[[Any], None] | None = None,
    ) -> None:
        self.repo, self._check, self._settled, self._cycle, self._entered = store.repo, check, settled, settled is not None, False

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[Any]:
        with super()._tx(tenant_id) as cur:
            self._entered = False
            yield cur
            if self._entered and self._settled is not None:  # not for a receipt: what happened outside stays a fact
                self._settled(cur)

    def _locked_node(self, cur: Any, *args: Any, **options: Any) -> Row:
        node = lock_for_cycle(self, cur, *args) if self._cycle else super()._locked_node(cur, *args, **options)
        self._check(cur, node)
        self._entered = True
        return node

    def issue_decision(self, tenant_id: str, task_key: str, *args: Any, **terms: Any) -> Row:
        """An approval locks no node, so the claim is locked and looked at here, and again after the write."""
        with self._tx(tenant_id) as cur:
            cur.execute(LOCK_CLAIM, (tenant_id, task_key))
            self._settled(cur)
            self._entered = True
            return PostgresExecutionStore.issue_decision(_OpenTransaction(cur), tenant_id, task_key, *args, **terms)


def _may_go_out(cur: Any, node: Row) -> None:
    """Refuse to dispatch the locked node unless its last attempt ended in a way that allows another one.

    A failed attempt needs a fault recorded for that very attempt, so each fault allows one dispatch: the claim
    raises the attempt. A wait for the policy or the user is not a failure and uses none up. A lease that ran out
    without a report is taken over only from the first attempt; after that nobody knows what the retry did.
    Whether the task is stopped is the guard's question.
    """
    if node["attempt"] == 0:
        return
    where = (node["tenant_id"], node["task_key"], node["node_id"])
    faults = [row for row in task_faults(cur, where[0], [where[1]]) if row["node_id"] == where[2]]
    latest = max((row["attempt"] for row in faults), default=0)
    allowed = {
        "failed": latest == node["attempt"],
        "blocked": latest < node["attempt"] and (node["blocked_reason"] or "").startswith((WAITING_PREFIX, DENIED_PREFIX)),
        "running": node["attempt"] == 1 and not faults,
    }.get(node["status"], False)
    if not allowed or cur.execute(UNRESOLVED, where).fetchone() is not None:
        raise NodeNotReady(
            f"{where[1]}/{where[2]} is not dispatched again: attempt {node['attempt']} ended without a recorded fault, or an "
            "external effect of the node is unconfirmed. Reconcile it first."
        )


class _LedgerEvidence:
    """A node's evidence rows as last read from the ledger, given as records each time they are iterated."""

    def __init__(self) -> None:
        self.rows: list[Row] = []

    def __iter__(self) -> Iterator[EvidenceRecord]:
        try:
            return iter([ledger_record(row) for row in self.rows])
        except ValueError:  # a row that cannot be read might be a failure, so it cannot be skipped
            raise EffectBlocked("evidence", "The ledger holds evidence for the node that cannot be read.") from None


class ExecutionRunner:
    __slots__ = ("_guard", "_hub", "_key", "_lock", "_managed", "_mode", "_overrides", "_plans", "coordinator", "observations", "store", "table")

    def __init__(
        self, store: PostgresExecutionStore | None, *, mode: str, signing_key: bytes | None = None,
        kill_switches: Iterable[str] = (), table: ActionPolicyTable = DEFAULT_TABLE, coordinator: str = "knowgate-runner",
    ) -> None:
        """`signing_key` is the decision issuer's secret, at least 32 bytes. It is kept here and never shown."""
        if type(mode) is not str or mode not in MODES:
            raise ValueError(f"execution mode must be one of {MODES}")
        if signing_key is not None or mode == "enforce":
            check_signing_key(signing_key)  # its message never holds the key
        if store is not None and type(store) is not PostgresExecutionStore:
            raise TypeError("store must be a PostgresExecutionStore itself")
        if mode == "enforce" and store is None:
            raise ValueError("enforce mode needs the PostgreSQL execution ledger")
        # A table in observe_only mode lets an unapproved action through the scheduler, so it cannot be enforced
        # and would not show what enforcement does.
        if type(table) is not ActionPolicyTable or table.mode != "enforce":
            raise ValueError("the runner needs an ActionPolicyTable in enforce mode")
        if type(coordinator) is not str or not coordinator.strip():
            raise ValueError("coordinator is required")
        self.store, self.table, self.coordinator = store, table, coordinator.strip()
        self._mode, self._key, self._hub, self._lock = mode, signing_key, None, threading.Lock()
        self._overrides, self._plans = PolicyOverrides(kill_switches=kill_switches), {}
        self._guard: CycleGuard | None = None
        self._managed = False
        self.observations: deque[Observation | CompletionObservation] = deque(maxlen=_KEPT_OBSERVATIONS)

    @classmethod
    def from_settings(cls, cfg: Settings, repo: object, task_hub: TaskHubService | None = None) -> ExecutionRunner | None:
        """The runner the settings ask for, or None when the mode is off. Enforce without a PostgreSQL ledger is an error.

        The ledger is the database the Task Hub keeps its state in, so that a completion and the ledger it is
        checked against are one transaction; without a Task Hub in PostgreSQL it is the application's repository.
        """
        if cfg.execution_mode == "off":
            return None
        state = getattr(task_hub, "state_store", None)
        ledger = state.repo if isinstance(state, PostgresTaskStateStore) else repo
        store = PostgresExecutionStore(ledger) if isinstance(ledger, PostgresKnowledgeRepository) else None
        if cfg.execution_mode == "enforce" and store is None:
            raise RuntimeError("EXECUTION_MODE=enforce needs the PostgreSQL execution ledger (KNOWGATE_STORAGE_BACKEND=postgres).")
        runner = cls(
            store, mode=cfg.execution_mode, signing_key=cfg.execution_signing_key_bytes(),
            kill_switches=cfg.execution_policy_kill_switches,
        )
        if cfg.execution_mode == "enforce" and task_hub is not None:
            runner.attach(task_hub)
        return runner

    def __repr__(self) -> str:
        return f"ExecutionRunner(mode={self._mode!r}, kill_switches={sorted(self._overrides.kill_switches)!r})"

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def policy_digest(self) -> str:
        """Of the table and the kill switches as they are now. Evidence and decisions are bound to it."""
        return policy_digest(self.table, self._overrides)

    def status(self) -> dict[str, Any]:
        return {
            "mode": self._mode, "kill_switches": sorted(self._overrides.kill_switches),
            "policy_version": str(self.table.version), "policy_digest": self.policy_digest,
            "signing_key": "set" if self._key is not None else "unset", "ledger": self.store is not None,
            "task_hub": self._hub is not None, "observations": len(self.observations),
        }

    # Switches

    def stop(self) -> None:
        """Turn the runner off. Calls already past their last check finish; every later one is refused."""
        self._mode = "off"
        logger.warning("The execution runner was stopped.")

    def kill(self, *actions: str) -> None:
        """Deny these actions from now on. Evidence recorded under the policy as it was no longer counts."""
        with self._lock:
            self._overrides = self._overrides.changed(actor=self.coordinator, kill=actions)
            self._sync_gate()
        logger.warning("Execution kill switches are now %s.", sorted(self._overrides.kill_switches))

    def attach(self, hub: TaskHubService) -> None:
        """Make `hub` complete managed tasks through this runner's gate, for direct complete_task calls too."""
        self._enforcing()
        if not isinstance(hub, TaskHubService):
            raise TypeError("attach needs the TaskHubService")
        state = hub.state_store
        if hub.completion_gate is None or not isinstance(state, PostgresTaskStateStore) or state.repo is not self.store.repo:
            raise ValueError("The Task Hub must keep its state in the same PostgreSQL database as the execution ledger.")
        with self._lock:
            self._hub = hub
            self._sync_gate()

    def enable_cycle(self, guard: CycleGuard, *, managed: bool = False) -> None:
        """Ask `guard` before every dispatch, effect and node completion from now on, and close completion on a stop.

        With `managed` a planned task has no ordinary completion any more: the caller completes it with resume_completion.
        It cannot be replaced or removed. Refused unless the ledger has migration 041.
        """
        self._enforcing()
        if not callable(getattr(guard, "check", None)):
            raise TypeError("enable_cycle needs a CycleGuard")
        with self.store._tx(self.coordinator) as cur:  # reads the catalog only
            require_control_ledger(cur)
        with self._lock:
            if self._guard is not None and self._guard is not guard:
                raise RunnerRefused("The runner already has a cycle guard; it is not replaced.")
            self._guard, self._managed = guard, self._managed or managed
            self._sync_gate()

    def _sync_gate(self) -> None:
        if (hub := self._hub) is not None:
            resolve = None if self._guard is None else lambda key: hub.tracker.get_issue(key).key
            hub.completion_gate = PlanAwareGate(policy_digest=self.policy_digest, plans=self._plans, resolve=resolve, managed=self._managed)

    def _cycle(self, plan: PlanBinding, claim: object, operation: CycleOperation, run: RunRef | None = None) -> Callable[[Any], None] | None:
        """The guard's question about this operation, asked once here before anything else is done. None without a guard."""
        guard = self._guard
        if guard is None:
            if claim is not None:  # nothing would check it
                raise TypeError("A claim is given only to a runner with a cycle guard.")
            return None
        if type(claim) is not ClaimRef or (claim.tenant_id, claim.task_key) != (plan.tenant_id, plan.task_key):
            raise RunnerRefused("The execution cycle needs the ClaimRef of the plan's own task; nothing was written or called.")

        def ask(cur: Any) -> None:
            guard.check(cur, claim, run, operation=operation)

        self._prepare(claim)
        with self.store._tx(plan.tenant_id) as cur:
            ask(cur)
        return ask

    def _prepare(self, claim: ClaimRef) -> None:
        """Let the guard ask the tracker what it cannot ask inside a transaction."""
        if callable(prepare := getattr(self._guard, "prepare", None)):
            prepare(claim)

    def _settled(self, claim: ClaimRef | None) -> Callable[[Any], None] | None:
        """The guard's last look before a commit. Without a run: the write may just have ended or started it."""
        guard = self._guard
        return None if guard is None else lambda cur: guard.check(cur, claim, None, operation="finish")

    def _recorder(self, plan: PlanBinding, claim: ClaimRef | None) -> PostgresExecutionStore:
        """The ledger for a checkpoint, evidence or an approval: under a cycle guard only for the task's live claim."""
        cycle = self._cycle(plan, claim, "finish")
        return self.store if cycle is None else _Checked(self.store, lambda cur, _: cycle(cur), self._settled(claim))

    @staticmethod
    def run_ref(grant: ExecutionGrant, *, base_sha: str, head_sha: str) -> RunRef:
        """The grant's attempt at a commit, under the policy the grant was given out under."""
        return RunRef(
            grant.tenant_id, grant.task_key, grant.node_id, grant.repo, grant.attempt, grant.lease_id, base_sha, head_sha,
            grant.plan_digest, grant.policy_digest,
        )

    def _on(self) -> str:
        mode = self._mode
        if mode == "off":
            raise RunnerRefused("The execution runner is off; nothing was read, written or called.")
        return mode

    def _enforcing(self) -> None:
        if self._on() != "enforce":
            raise RunnerRefused("The execution runner only observes; nothing was written or called.")

    @staticmethod
    def _binding(plan: object) -> PlanBinding:
        if type(plan) is not PlanBinding:
            raise TypeError("A plan is given as a PlanBinding.")
        return plan

    @staticmethod
    def _grant(grant: object) -> ExecutionGrant:
        if type(grant) is not ExecutionGrant:
            raise TypeError("A grant is an ExecutionGrant itself.")
        return grant

    def _dispatcher(
        self, plan: PlanBinding, check: Callable[[Any, Row], None] | None = None, claim: ClaimRef | None = None,
        store: PostgresExecutionStore | None = None,
    ) -> Dispatcher:
        """A dispatcher for the plan under the policy as it is now. `check` runs under each node lock it takes."""
        context = PolicyContext(self.table, self._overrides, plan.labels, plan.delegation, plan.effects)
        store = store or (self.store if check is None else _Checked(self.store, check, self._settled(claim)))
        scheduler = Scheduler(store, plan.tenant_id, plan.task_key, plan.repo, plan.bound, context)  # refuses an invalid plan
        return Dispatcher(scheduler, coordinator=self.coordinator)

    @staticmethod
    def _tokens(tokens: object) -> tuple[DecisionToken, ...]:
        found = None if isinstance(tokens, _ONE_VALUE) else tuple(tokens)
        if found is None or not all(type(token) is DecisionToken for token in found):
            raise TypeError("tokens is a collection of DecisionToken objects")
        return found

    def _approvals(self, s: Scheduler, node_id: str, tokens: tuple[DecisionToken, ...], done: tuple[str, Any] | None = None) -> list[Approval]:
        """The approvals the presented tokens prove. Only a token this runner's key issued for the node counts.

        They are looked at here, before anything else is done, and again under the node's locks (`_live`).
        """
        if not tokens:
            return []
        decision = s.policy.decide(s.node(node_id))
        for token in tokens:
            verify_token(
                token, signing_key=self._key, tenant_id=s.tenant_id, task_key=s.task_key, node_id=node_id, policy=decision,
                target=token.target, head_sha=token.head_sha,
            )
            with self.store._tx(s.tenant_id) as cur:
                _live(cur, [token], done)
        return [Approval(decision.action, token.source) for token in tokens]

    # Enforce: the ledger

    def register(self, plan: PlanBinding, *, check: Callable[[Any], None] | None = None) -> list[Row]:
        """Record the plan in the ledger and remember it as this task key's plan. Registering again changes nothing.

        With `check` the whole plan is one transaction under the lock of the task's claim. `check(cur)` is asked once
        that lock is held and again after the last write, and what it raises leaves nothing of the plan behind.
        """
        self._enforcing()
        plan = self._binding(plan)
        if check is None:
            scheduler = self._dispatcher(plan).scheduler
            rows = scheduler.register()  # raises before the plan is remembered unless every node is in the ledger
        else:
            with self.store._tx(plan.tenant_id) as cur:
                cur.execute(LOCK_CLAIM, (plan.tenant_id, plan.task_key))
                check(cur)
                scheduler = self._dispatcher(plan, store=_OpenTransaction(cur)).scheduler
                rows = scheduler.register()
                check(cur)
        self._plans[(plan.tenant_id, plan.task_key)] = (plan.repo, scheduler.digest, frozenset(scheduler.nodes))
        return rows

    def views(self, plan: PlanBinding) -> dict[str, NodeView]:
        self._enforcing()
        return self._dispatcher(self._binding(plan)).scheduler.views()

    def dispatch(
        self, plan: PlanBinding, node_id: str, *, holder: str, tokens: Iterable[DecisionToken] = (),
        lease_seconds: int = DEFAULT_LEASE_SECONDS, retry: bool = False, claim: ClaimRef | None = None,
    ) -> ExecutionGrant:
        """Give the node to `holder`. A node that needs approval is parked (AwaitingDecision) unless a token covers it."""
        self._enforcing()
        plan, tokens = self._binding(plan), self._tokens(tokens)  # a token that runs out while the locks are waited for starts nothing
        cycle = self._cycle(plan, claim, "dispatch")

        def under_lock(cur: Any, node: Row) -> None:
            _live(cur, tokens)
            if cycle is not None:  # last: reading a token can wait
                _may_go_out(cur, node)
                cycle(cur)

        dispatcher = self._dispatcher(plan, under_lock, claim)
        approvals = self._approvals(dispatcher.scheduler, node_id, tokens)
        return dispatcher.dispatch(node_id, holder=holder, approvals=approvals, lease_seconds=lease_seconds, retry=retry)

    def checkpoint(
        self, plan: PlanBinding, grant: ExecutionGrant, *, last_step: str, next_action: str, head_sha: str | None = None,
        claim: ClaimRef | None = None,
    ) -> Row:
        """Save where the work stands. A cycle guard also needs the claim, as for evidence and approvals."""
        self._enforcing()
        store = self._recorder(self._binding(plan), claim)
        return self._dispatcher(plan, store=store).checkpoint(grant, last_step=last_step, next_action=next_action, head_sha=head_sha)

    def complete_node(
        self, plan: PlanBinding, grant: ExecutionGrant, *, head_sha: str, changed_paths: Iterable[object], added_lines: int,
        deleted_lines: int, tokens: Iterable[DecisionToken] = (), claim: ClaimRef | None = None, base_sha: str | None = None,
    ) -> Row:
        """Report the node's result. A cycle guard also needs the claim and `base_sha`, and `head_sha` checkpointed before."""
        self._enforcing()
        plan, tokens, done = self._binding(plan), self._tokens(tokens), (head_sha, self._grant(grant).lease_id)
        run = None if self._guard is None else self.run_ref(grant, base_sha=base_sha, head_sha=head_sha)
        cycle = self._cycle(plan, claim, "finish", run)

        def under_lock(cur: Any, node: Row) -> None:
            _live(cur, tokens, done)
            if cycle is not None:
                cycle(cur)

        dispatcher = self._dispatcher(plan, under_lock, claim)
        approvals = self._approvals(dispatcher.scheduler, grant.node_id, tokens, done)
        return dispatcher.complete(
            grant, head_sha=head_sha, changed_paths=changed_paths, added_lines=added_lines, deleted_lines=deleted_lines,
            approvals=approvals,
        )

    # Enforce: evidence, decisions and effects

    def evidence_binding(self, plan: PlanBinding, grant: ExecutionGrant, *, base_sha: str, head_sha: str | None = None) -> EvidenceBinding:
        """What evidence for the grant's attempt must be bound to. Without `head_sha` it is the node's checkpointed commit."""
        self._on()
        plan, grant = self._binding(plan), self._grant(grant)
        if head_sha is None:
            self._enforcing()
            _, _, held = self._dispatcher(plan)._held(grant)
            head_sha = self.store.get_node(*held[:3])["head_sha"] or ""
        return EvidenceBinding(
            tenant_id=grant.tenant_id, task_key=grant.task_key, node_id=grant.node_id, attempt=grant.attempt,
            lease_id=str(grant.lease_id), repo=grant.repo, base_sha=base_sha, head_sha=head_sha,
            contract_digest=f"sha256:{grant.plan_digest}", policy_digest=f"sha256:{self.policy_digest}",
        )

    def record_evidence(self, plan: PlanBinding, grant: ExecutionGrant, record: EvidenceRecord, *, claim: ClaimRef | None = None) -> Row:
        """Keep a trusted verifier's result for the grant's attempt at its checkpointed commit, under the current policy."""
        self._enforcing()
        if type(record) is not EvidenceRecord or type(record.binding) is not EvidenceBinding:
            raise TypeError("record must be an EvidenceRecord")
        if type(record.check_name) is not str or record.check_name != CHECK:  # the ledger keeps no check name: any row it holds counts as this one check
            raise CollectError("check_name_invalid", f"only {CHECK} can be recorded")
        expected = self.evidence_binding(plan, grant, base_sha=record.binding.base_sha)
        if differs := expected.mismatched_fields(record.binding):
            raise CollectError("binding_mismatch", ",".join(differs))
        return store_evidence(self._recorder(plan, claim), record)

    def issue_decision(
        self, plan: PlanBinding, node_id: str, *, target: str, head_sha: str, answer: ApprovalAnswer, ttl: timedelta,
        claim: ClaimRef | None = None,
    ) -> DecisionToken:
        """Turn the user's own answer into a single-use token for the node's action on `target` at `head_sha`."""
        self._enforcing()
        scheduler = self._dispatcher(self._binding(plan)).scheduler
        scheduler.registered()
        decision = scheduler.policy.decide(scheduler.node(node_id))
        return DecisionService(self._recorder(plan, claim), self._key).issue(
            plan.tenant_id, plan.task_key, node_id, policy=decision, target=target, head_sha=head_sha, answer=answer, ttl=ttl,
        )

    def perform_effect(
        self, plan: PlanBinding, grant: ExecutionGrant, *, target: str, payload: Any, base_sha: str,
        call: Callable[[Mapping[str, Any]], dict[str, Any]], token: DecisionToken | None = None, claim: ClaimRef | None = None,
    ) -> Row:
        """Perform the node's action on `target` at its checkpointed commit, once. Returns the confirmed ledger row.

        The policy, the token and the evidence are judged by effects.reserve_effect; the evidence is what the
        ledger holds for the node once it is locked. `call` runs only after the intent is committed, and only if the
        runner still enforces the same policy and the evidence still passes.
        """
        self._enforcing()
        if not callable(call):
            raise TypeError("call is the function that makes the external call")
        plan = self._binding(plan)
        scheduler, node, held = self._dispatcher(plan)._held(self._grant(grant))
        decision = scheduler.policy.decide(node)
        if decision.required is PolicyFloor.DENY:
            raise EffectBlocked("policy", f"{node.action_kind!r} is denied ({', '.join(decision.reasons)}); no decision allows it.")
        head_sha = self.store.get_node(*held[:3])["head_sha"]
        if not head_sha:
            raise EffectBlocked("evidence", "The node has no checkpointed commit, so no evidence can cover it; checkpoint first.")
        run = None if self._guard is None else self.run_ref(grant, base_sha=base_sha, head_sha=head_sha)
        cycle = self._cycle(plan, claim, "effect", run)
        digest, current = policy_digest(self.table, scheduler.policy.overrides), self.evidence_binding(plan, grant, base_sha=base_sha, head_sha=head_sha)

        def recheck() -> None:
            self._enforcing()
            if self.policy_digest != digest:
                raise EffectBlocked("policy", "The policy changed while the effect was under way; nothing was called.")

        seen = _LedgerEvidence()

        def under_lock(cur: Any, _: Row) -> None:
            recheck()
            seen.rows = cur.execute(EVIDENCE_ROWS, held[:3]).fetchall()
            if cycle is not None:
                cycle(cur)

        ledger = _Checked(self.store, under_lock, self._settled(claim))
        # The floor the node was dispatched and approved under: its declared paths and what the policy guards below them.
        declared = [normalize_write_path(raw) for raw in node.write_paths]
        request = EffectRequest(
            tenant_id=plan.tenant_id, task_key=plan.task_key, node_id=grant.node_id, lease_id=grant.lease_id,
            action=decision.action, target=target, target_version=head_sha, payload=payload, base_sha=base_sha,
            contract_digest=f"sha256:{grant.plan_digest}", requirement=REQUIREMENT, records=seen,
            effects=plan.effects.get(grant.node_id, ()), paths=(*declared, *scheduler.policy._inside(declared)),
            labels=plan.labels, delegation=plan.delegation, table=self.table, overrides=scheduler.policy.overrides, token=token,
        )

        def guarded(intent: Mapping[str, Any]) -> dict[str, Any]:
            """The last look, after the intent is committed: no failure since, the same lease, attempt and commit, still
            enforcing, the same policy."""
            seen.rows = self.store.list_evidence(*held[:3])
            if not evaluate_evidence(requirement=REQUIREMENT, current=current, implementer=grant.holder, records=seen).satisfied:
                raise EffectBlocked("evidence", "A check no longer passes for the node's attempt; nothing was called.")
            if cycle is not None:
                self._prepare(claim)
            with self.store._tx(plan.tenant_id) as cur:  # by the database clock, after the wait for the evidence
                if cur.execute(_STILL_HELD, (*held, grant.attempt, head_sha)).fetchone() is None:
                    raise StaleLease("The node's lease ran out or was taken over, or its commit changed, while the effect was under way; nothing was called.")
                if cycle is not None:  # the claim, and a stop another instance has recorded since
                    cycle(cur)
            with self._lock:  # after the reads, which can wait: kill() and stop() until this moment are seen
                recheck()
            return call(intent)

        return perform_effect(ledger, request, guarded, signing_key=self._key)

    # Enforce: completion

    def complete_task(self, principal: Any, params: Any, **options: Any) -> dict[str, Any]:
        """Complete the task through the attached Task Hub, whose gate asks for a live claim and trusted evidence."""
        self._enforcing()
        if self._hub is None:
            raise RunnerRefused("No Task Hub is attached to the execution runner; nothing was changed.")
        return self._hub.complete_task(principal, params, **options)

    # Observe

    def observe(
        self, plan: PlanBinding, *, approvals: Mapping[str, Iterable[Approval]] | None = None,
        evidence: Mapping[str, EvidenceCase] | None = None,
    ) -> Observation:
        """Say what enforcement would do with the plan, and keep that. Pure: it reads only its arguments."""
        mode, plan, overrides = self._on(), self._binding(plan), self._overrides
        if isinstance(approvals, _TEXT) or isinstance(evidence, _TEXT):
            raise TypeError("approvals and evidence are given by node_id")
        given = {name: plain_approvals(found) for name, found in dict(approvals or {}).items()}
        shown = {name: (current, implementer, tuple(records)) for name, (current, implementer, records) in dict(evidence or {}).items()}
        result = validate_plan(plan.bound)
        context = PolicyContext(self.table, overrides, plan.labels, plan.delegation, plan.effects)
        nodes: list[NodeObservation] = []
        differences: list[str] = []
        for node in sorted(plan.plan.nodes, key=lambda item: item.node_id) if result.ok else ():
            decision, state = context.decide(node, given.get(node.node_id, [])), "not_given"
            if node.node_id in shown:
                current, implementer, records = shown[node.node_id]
                verdict = evaluate_evidence(requirement=REQUIREMENT, current=current, implementer=implementer, records=records)
                state = "satisfied" if verdict.satisfied else "unsatisfied"
            if decision.blocks:
                differences.append(f"{node.node_id}: dispatch would stop ({policy_reason(decision)})")
            if state != "satisfied":
                differences.append(f"{node.node_id}: completion would be refused (evidence {state})")
            gate = "policy" if decision.required is PolicyFloor.DENY else "approval" if decision.blocks else None
            nodes.append(NodeObservation(
                node.node_id, decision.action, decision.required.name, decision.outcome, not decision.blocks, gate, state,
                decision.reasons,
            ))
        seen = Observation(
            plan.tenant_id, plan.task_key, mode, policy_digest(self.table, overrides),
            plan_digest(plan.bound) if result.ok else None, result.codes, result.waves, tuple(nodes), tuple(differences),
        )
        self._keep(seen, f"{len(nodes)} node(s), {len(differences)} difference(s), {len(result.violations)} plan violation(s)")
        return seen

    def watching(self, complete: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        """`complete` (TaskHubService.complete_task) with each outcome noted. Its arguments, result and error pass through."""

        def watched(principal: Any, params: Any, **options: Any) -> dict[str, Any]:
            try:
                result = complete(principal, params, **options)
            except Exception as exc:
                self._note(principal, params, f"refused:{type(exc).__name__}")
                raise
            self._note(principal, params, "completed", result)
            return result

        return watched

    def _note(self, principal: Any, params: Any, outcome: str, result: Any = None) -> None:
        """Never raises: watching a completion must not be able to change how it ends."""
        try:
            if result is not None:
                outcome += f":{result['completion']['asserted_by']}"
            if self._mode != "off":
                self._keep(CompletionObservation(str(principal.tenant_id), str(params.task_key), outcome), outcome)
        except Exception as exc:  # noqa: BLE001
            logger.warning("A completion could not be noted: %s", type(exc).__name__)

    def _keep(self, seen: Observation | CompletionObservation, summary: str) -> None:
        self.observations.append(seen)
        logger.info("execution %s %s/%s: %s", self._mode, seen.tenant_id, seen.task_key, summary)
