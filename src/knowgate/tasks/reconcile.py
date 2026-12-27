"""Compare one enrolled task with Jira, and finish a completion whose answer from Jira was lost.

`inspect_jira` only reads. `resume_completion` completes a task of a registered plan in two phases, 'move' and
'comment'. Before Jira is written to, the phase is committed as an intent (041_task_execution_control.sql), and only
the call that inserted the intent sends it. A phase that is reserved but not visible in Jira is therefore never sent
again under that lease: a person has to look. That is the price of not repeating a Jira write.

An intent proves nothing by itself. The completion gate is asked again in every transaction that writes to Jira or
records the completion, and answers with the pass it stored for this very request or with a full new check. Its locks
last until that transaction ends. Every write to Jira is made by TaskHubService.

Notifications are hints: nothing here needs one, and each call reads the issue, the claim and the ledger afresh.
A new lease is a new completion: claiming the task moved the issue back to In Progress and the old lease cannot finish.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, TypeVar
from uuid import UUID, uuid5

import psycopg

from knowgate.domain.models import Principal
from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.cycle_types import MAX_FAULTS, ClaimRef, CycleGuard, ReconcileOutcome
from knowgate.tasks.effects import build_effect_key
from knowgate.tasks.execution_store import PostgresExecutionStore, _digest
from knowgate.tasks.jira_client import JiraClientError, JiraCommentsIncomplete, JiraWriteRejected
from knowgate.tasks.models import CompleteTaskInput, CreateTaskInput, HandoffTaskInput, TaskItem, TaskState, TrustedVerification
from knowgate.tasks.plan import plan_digest
from knowgate.tasks.scheduler import PLAN_NODE
from knowgate.tasks.service import _DONE_STATUSES, TaskHubService, TaskNotFinished
from knowgate.tasks.store import PostgresTaskStateStore, ReleaseGuard, TaskClaimConflict

if TYPE_CHECKING:
    from knowgate.tasks.runner import PlanBinding

logger = logging.getLogger(__name__)
_T = TypeVar("_T")
_MAX_STEPS = 5  # look, move, look, comment, look: every step either advances or ends the call
_BACKOFF = (0.05, 0.1, 0.2, 0.4, 0.8, 1.6)
FOLLOWUP_ACTION = "external_message"
# Declared effects outside this machine. A node that has one is not finished before the effect's receipt is stored.
EXTERNAL_EFFECTS = frozenset({"private_remote", "public_remote", "external_send", "production_change", "spend"})
EffectTerms = tuple[str, str]  # the target and the payload digest an effect was asked for with

_STATE = """SELECT *, cardinality(lease_ids) > 0 AS has_lease_history, COALESCE(
    lease_until > clock_timestamp() AND claimed_by_user = %s AND claimed_by_device = %s AND claimed_by_agent = %s
    AND lease_id = %s, false) AS live FROM public.task_hub_state WHERE tenant_id = %s AND task_key = %s"""
_NODES = """SELECT task_key, node_id, repo, status, depends_on, write_paths, attempt, lease_id, head_sha
    FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s"""
_PENDING = """SELECT effect_key FROM public.task_execution_effects
    WHERE tenant_id = %s AND task_key = ANY(%s) AND status = 'intended' ORDER BY effect_key LIMIT 20"""
_CONFIRMED = """SELECT node_id, target_version, target, intent_digest FROM public.task_execution_effects
    WHERE tenant_id = %s AND task_key = %s AND status = 'confirmed'"""
_STOPPED = """SELECT EXISTS (SELECT 1 FROM public.task_execution_faults
    WHERE tenant_id = %s AND task_key = ANY(%s) AND (severity = 'P0' OR seq >= %s)) AS stopped"""
_INTENTS = """SELECT * FROM public.task_execution_jira_intents
    WHERE tenant_id = %s AND (hub_lease_id = %s OR (user_id = %s AND request_id = %s))"""
_RECEIPT = """SELECT fingerprint, issue_key, jira_context FROM public.task_hub_create_requests
    WHERE tenant_id = %s AND user_id = %s AND request_id = %s"""
_INSERT = """INSERT INTO public.task_execution_jira_intents
    (tenant_id, task_key, hub_lease_id, user_id, request_id, phase, fingerprint, plan_digest, policy_digest,
     expected_status, comment_digest) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING"""


class ReconcileReason(StrEnum):
    COMPLETED = "completed"
    HANDED_OFF = "handed_off"
    CONFIRMED = "confirmed"
    IN_PROGRESS = "in_progress"
    READY = "ready"  # every work node is done and nothing was sent yet
    COMMENT_MISSING = "comment_missing"  # Jira is done and no comment was reserved
    COMMENT_CONFIRMED = "comment_confirmed"  # the comment is in Jira, the local record is not
    CLAIM_LOST = "claim_lost"
    INPUTS_MISMATCH = "inputs_mismatch"
    NOT_ENROLLED = "not_enrolled"
    PLAN_MISMATCH = "plan_mismatch"
    POLICY_CHANGED = "policy_changed"
    INTENT_MISMATCH = "intent_mismatch"
    STOPPED = "stopped"
    EFFECT_PENDING = "effect_pending"
    EFFECT_MISMATCH = "effect_mismatch"
    NODES_UNFINISHED = "nodes_unfinished"
    EFFECT_MISSING = "effect_missing"  # a finished node's required external effect has no receipt with its commit, target and payload
    GATE_REFUSED = "gate_refused"
    GUARD_REFUSED = "guard_refused"
    MOVED_KEY = "moved_key"
    ISSUE_MISSING = "issue_missing"
    STATUS_UNKNOWN = "status_unknown"
    STATUS_CHANGED = "status_changed"
    NOT_IN_PROGRESS = "not_in_progress"
    DONE_EARLY = "done_early"  # someone finished the issue in Jira before the plan was done
    REOPENED = "reopened"
    MOVE_UNCONFIRMED = "move_unconfirmed"
    MOVE_REJECTED = "move_rejected"
    COMMENT_UNCONFIRMED = "comment_unconfirmed"
    COMMENT_REJECTED = "comment_rejected"
    COMMENT_EDITED = "comment_edited"
    COMMENT_DUPLICATED = "comment_duplicated"
    COMMENTS_INCOMPLETE = "comments_incomplete"
    BODY_MISMATCH = "body_mismatch"
    CREATION_UNCONFIRMED = "creation_unconfirmed"
    HANDOFF_UNCONFIRMED = "handoff_unconfirmed"
    WORKLOG_UNCONFIRMED = "worklog_unconfirmed"
    JIRA_UNAVAILABLE = "jira_unavailable"
    LEDGER_UNAVAILABLE = "ledger_unavailable"
    BUSY = "busy"


_O, _R = ReconcileOutcome, ReconcileReason


@dataclass(frozen=True, slots=True)
class ReconcileResult:
    """`refs` are opaque ids: a request, an effect or an issue key. `task` is what complete_task would have returned."""

    outcome: ReconcileOutcome
    reason: ReconcileReason
    refs: tuple[str, ...] = ()
    task: Mapping[str, Any] | None = None


class _Stop(Exception):
    """Ends the call with a result. It is no Jira or value error, so a Task Hub mutation it leaves is rolled back."""

    def __init__(self, reason: ReconcileReason, *refs: str, outcome: ReconcileOutcome = _O.NEEDS_REVIEW) -> None:
        super().__init__(reason.value)
        self.result = ReconcileResult(outcome, reason, refs)


@dataclass(frozen=True)
class _Ledger:
    state: TaskState | None
    live: bool
    worklog_open: bool
    nodes: list[dict[str, Any]]
    pending: tuple[str, ...]
    confirmed: frozenset[tuple[Any, ...]]  # node_id, commit, target, payload digest
    stopped: bool
    intents: list[dict[str, Any]]
    receipt: dict[str, Any] | None  # of the completion comment

    def intent(self, phase: str) -> dict[str, Any] | None:
        return next((row for row in self.intents if row["phase"] == phase), None)


def _guarded(work: Callable[[], _T]) -> _T | ReconcileResult:
    """Run the work and turn every expected failure into a result. No error text leaves with it."""
    try:
        return work()
    except _Stop as stop:
        return stop.result
    except CompletionRefused as exc:
        logger.info("Reconciliation was refused by the completion gate: %s", exc)
        reason, outcome = _R.GATE_REFUSED, _O.NEEDS_REVIEW
    except TaskClaimConflict:
        reason, outcome = _R.CLAIM_LOST, _O.NEEDS_REVIEW
    except JiraCommentsIncomplete:
        reason, outcome = _R.COMMENTS_INCOMPLETE, _O.NEEDS_REVIEW
    except JiraClientError:
        reason, outcome = _R.JIRA_UNAVAILABLE, _O.UNAVAILABLE
    except LookupError:
        reason, outcome = _R.ISSUE_MISSING, _O.NEEDS_REVIEW
    except psycopg.Error as exc:
        logger.warning("Reconciliation could not use the ledger: %s", type(exc).__name__)
        reason, outcome = _R.LEDGER_UNAVAILABLE, _O.UNAVAILABLE
    return ReconcileResult(outcome, reason)


def _is_done(issue: TaskItem) -> bool:
    """Whether Jira counts the issue as finished. A missing category, or one the name contradicts, is not an answer."""
    category = issue.status_category.strip().lower()
    if category == "done":
        return True
    if category in ("new", "indeterminate") and issue.status not in _DONE_STATUSES:
        return False
    raise _Stop(_R.STATUS_UNKNOWN)


def _same_status(one: object, other: str) -> bool:
    return isinstance(one, str) and one.strip().casefold() == other.strip().casefold()


def _receipt_comment(hub: TaskHubService, issue_key: str, request_id: UUID, digest: object) -> ReconcileReason:
    """COMMENT_CONFIRMED when exactly one comment carries the receipt's marker line and it is the one that was reserved."""
    read = getattr(hub.tracker, "read_comments", None)
    if not callable(read):
        raise _Stop(_R.COMMENTS_INCOMPLETE)
    marker = f"[TaskHub Receipt {request_id}]"
    marked = [comment.body for comment in read(issue_key) if marker in comment.body.splitlines()]
    if not marked:
        return _R.COMMENT_UNCONFIRMED
    if len(marked) > 1:
        return _R.COMMENT_DUPLICATED
    return _R.COMMENT_CONFIRMED if hub._comment_digest(marked[0]) == digest else _R.COMMENT_EDITED


class _Task:
    """One task under one claim and one plan. With `params` it is a completion, without them only a comparison."""

    def __init__(
        self, hub: TaskHubService, principal: Principal, claim: ClaimRef, binding: PlanBinding,
        params: CompleteTaskInput | None = None, guard: CycleGuard | None = None, required: Mapping[str, EffectTerms] | None = None,
    ) -> None:
        from knowgate.tasks.runner import PlanBinding  # the runner imports the service; a sibling must stay importable alone

        if not isinstance(hub, TaskHubService) or type(claim) is not ClaimRef or type(binding) is not PlanBinding:
            raise TypeError("reconciliation needs a TaskHubService, a ClaimRef and a PlanBinding")
        hub._authorize(principal)
        if not isinstance(hub.state_store, PostgresTaskStateStore) or hub.completion_gate is None:
            raise _Stop(_R.LEDGER_UNAVAILABLE, outcome=_O.UNAVAILABLE)
        if (principal.tenant_id, principal.user_id, binding.tenant_id) != (claim.tenant_id, claim.user_id, claim.tenant_id):
            raise _Stop(_R.INPUTS_MISMATCH)
        self.hub, self.store, self.principal, self.claim, self.binding = hub, hub.state_store, principal, claim, binding
        self.tenant, self.key, self.names = claim.tenant_id, claim.task_key, sorted({claim.task_key, binding.task_key})
        self.plan = plan_digest(binding.bound)
        # A declared effect whose terms were not given matches no receipt: nobody can say that the right thing happened.
        self.required = {name: (None, None) for name, kinds in binding.effects.items() if EXTERNAL_EFFECTS & set(kinds)} | dict(required or {})
        self.policy = (hub.completion_gate.policy_digest or "").removeprefix("sha256:")
        release = ReleaseGuard(None, claim.hub_lease_id)
        self.request_id = hub._finish_request_id(principal, self.key, "completion", release)
        self.scope = (self.tenant, principal.user_id, self.request_id)
        self.gate_receipt = (*self.scope[:2], uuid5(self.request_id, "completion-gate"))
        self.params, self.guard, self.fingerprint = None, guard, None
        if params is not None:
            self.params = params = params.model_copy(deep=True)  # nobody can change it between the two phases
            if (
                (params.device, params.agent, params.lease_id) != (claim.device, claim.agent, claim.hub_lease_id)
                or params.force or params.followups or (params.verification and params.verification.result != "passed")
            ):
                raise _Stop(_R.INPUTS_MISMATCH)
            if not self.policy:
                raise _Stop(_R.NOT_ENROLLED)
            self.fingerprint = hub._finish_receipt_key(principal, self.key, "completion", release, params)[1]
        for name in {*self.names, *([params.task_key] if params else [])} - {self.key}:  # each must be this very issue
            if self.hub.tracker.get_issue(name).key != self.key:
                raise _Stop(_R.MOVED_KEY)

    # Reading

    def issue(self) -> TaskItem:
        issue = self.hub.tracker.get_issue(self.key)
        if issue.key != self.key:
            raise _Stop(_R.MOVED_KEY)
        return issue

    def ledger(self, cur: Any) -> _Ledger:
        c = self.claim
        state = cur.execute(_STATE, (c.user_id, c.device, c.agent, c.hub_lease_id, self.tenant, self.key)).fetchone()
        return _Ledger(
            state=self.store._row_to_state(state) if state else None, live=bool(state and state["live"]),
            worklog_open=bool(state and state["worklog_attempt"]),
            nodes=cur.execute(_NODES, (self.tenant, self.binding.task_key)).fetchall(),
            pending=tuple(row["effect_key"] for row in cur.execute(_PENDING, (self.tenant, self.names)).fetchall()),
            confirmed=frozenset(
                (row["node_id"], row["target_version"], row["target"], row["intent_digest"])
                for row in cur.execute(_CONFIRMED, (self.tenant, self.binding.task_key)).fetchall()
            ),
            stopped=cur.execute(_STOPPED, (self.tenant, self.names, MAX_FAULTS)).fetchone()["stopped"],
            intents=cur.execute(_INTENTS, (self.tenant, c.hub_lease_id, *self.scope[1:])).fetchall(),
            receipt=cur.execute(_RECEIPT, self.scope).fetchone(),
        )

    def enrolled(self, seen: _Ledger) -> None:
        """Refuse unless the ledger holds exactly this plan, with its plan row untouched."""
        rows = {row["node_id"]: row for row in seen.nodes}
        plan = rows.pop(PLAN_NODE, None)
        if plan is None:
            raise _Stop(_R.NOT_ENROLLED)
        found = (plan["repo"], plan["depends_on"], plan["status"], plan["attempt"], plan["lease_id"], plan["write_paths"])
        if found != (self.binding.repo, [self.plan], "pending", 0, None, []) or set(rows) != {n.node_id for n in self.binding.plan.nodes}:
            raise _Stop(_R.PLAN_MISMATCH)

    def allowed(self, seen: _Ledger) -> None:
        """Refuse whatever forbids to go on, whichever phase the completion is in."""
        self.enrolled(seen)
        if not seen.live:
            raise _Stop(_R.CLAIM_LOST)
        if seen.stopped:
            raise _Stop(_R.STOPPED)
        if seen.pending:
            raise _Stop(_R.EFFECT_PENDING, *seen.pending)
        for row in seen.intents:
            own = (self.binding.task_key, self.claim.hub_lease_id, self.principal.user_id, self.request_id, self.plan)
            if (row["task_key"], row["hub_lease_id"], row["user_id"], row["request_id"], row["plan_digest"]) != own or (
                self.fingerprint not in (None, row["fingerprint"])
            ):
                raise _Stop(_R.INTENT_MISMATCH, str(row["request_id"]))
            if self.policy and row["policy_digest"] != self.policy:
                raise _Stop(_R.POLICY_CHANGED, str(row["request_id"]))
        if seen.receipt and self.fingerprint not in (None, seen.receipt["fingerprint"]):
            raise _Stop(_R.INPUTS_MISMATCH)
        if self.params is None:
            return
        work = [row for row in seen.nodes if row["node_id"] != PLAN_NODE]
        if not all(row["status"] == "done" for row in work):  # the gate alone would let a verified running node pass
            raise _Stop(_R.NODES_UNFINISHED)
        if any(row["node_id"] in self.required and (row["node_id"], row["head_sha"], *self.required[row["node_id"]]) not in seen.confirmed for row in work):
            raise _Stop(_R.EFFECT_MISSING)

    @staticmethod
    def reserved_comment(seen: _Ledger) -> tuple[str, str] | None:
        """The status and the digest the comment was reserved with, in 041, in 032 or in both alike."""
        intent, context = seen.intent("comment"), (seen.receipt or {}).get("jira_context") or {}
        found = {(intent["expected_status"], intent["comment_digest"])} if intent else set()
        if seen.receipt:
            found.add((str(context.get("status")), str(context.get("comment_digest"))))
        if len(found) > 1:
            raise _Stop(_R.INTENT_MISMATCH)
        return next(iter(found), None)

    def look(self) -> tuple[ReconcileResult, TaskItem, _Ledger]:
        """The state of the task now. The ledger is read first: what Jira shows after that cannot be older."""
        with self.store._cursor(self.tenant) as cur:
            seen = self.ledger(cur)
        issue = self.issue()
        return self.judge(issue, seen), issue, seen

    def judge(self, issue: TaskItem, seen: _Ledger) -> ReconcileResult:
        done, ref, state = _is_done(issue), str(self.request_id), seen.state
        if state and state.lease_until is None and state.completion and state.updated_at == state.completion.recorded_at:
            self.enrolled(seen)
            if not seen.receipt or seen.receipt["issue_key"] != self.key:
                raise _Stop(_R.CLAIM_LOST)  # completed, but not by this claim
            if not done:
                raise _Stop(_R.REOPENED, ref)
            if self.params is None and seen.worklog_open:
                raise _Stop(_R.WORKLOG_UNCONFIRMED, ref)
            return ReconcileResult(_O.CONSISTENT, _R.COMPLETED, (ref,))
        self.allowed(seen)
        if (reserved := self.reserved_comment(seen)) is not None:
            if not done or not _same_status(reserved[0], issue.status):
                raise _Stop(_R.STATUS_CHANGED, ref)
            comment = _receipt_comment(self.hub, self.key, self.request_id, reserved[1])
            if comment is not _R.COMMENT_CONFIRMED:
                raise _Stop(comment, ref)
            return ReconcileResult(_O.RECOVER_RECEIPT, comment, (ref,))
        finished = all(row["status"] == "done" for row in seen.nodes if row["node_id"] != PLAN_NODE)
        moving = seen.intent("move") is not None
        if done:
            if self.params is None and not moving and not finished:
                raise _Stop(_R.DONE_EARLY)
            return ReconcileResult(_O.RESUME_COMMENT, _R.COMMENT_MISSING, (ref,))
        if moving:  # it was reserved, and maybe sent, but Jira does not show it
            raise _Stop(_R.MOVE_UNCONFIRMED, ref)
        if issue.status_category.strip().lower() != "indeterminate":
            raise _Stop(_R.NOT_IN_PROGRESS)
        if finished:
            return ReconcileResult(_O.RESUME_MOVE, _R.READY, (ref,))
        return ReconcileResult(_O.CONSISTENT, _R.IN_PROGRESS)

    # Finishing

    @contextmanager
    def mutation(self, *, patient: bool = False) -> Iterator[None]:
        """The task's Hub mutation. The holder of a new intent waits a little for it; anyone else comes back later."""
        with ExitStack() as stack:
            for wait in (*(_BACKOFF if patient else ()), None):
                try:
                    stack.enter_context(self.store.mutation(self.tenant, self.key))
                    break
                except TaskClaimConflict:
                    if wait is None:
                        raise _Stop(_R.BUSY, outcome=_O.UNAVAILABLE) from None
                    time.sleep(wait)
            yield

    def cleared(self, issue: TaskItem) -> tuple[TrustedVerification, _Ledger]:
        """Pass the gate and then the guard. The caller runs it in a savepoint, so a refusal leaves no stored pass."""
        with self.store._cursor(self.tenant) as cur:  # the receipt of the comment is written next, right before the call
            cur.execute("LOCK TABLE public.task_hub_create_requests IN ROW EXCLUSIVE MODE")
        trusted = self.hub._trusted_evidence(
            self.principal, self.params, issue, self.gate_receipt[2], self.fingerprint, resumed=False, reserved=True,
        )
        if trusted is None:
            raise _Stop(_R.NOT_ENROLLED)
        with self.store._cursor(self.tenant) as cur:
            return trusted, self.guarded(cur)

    def guarded(self, cur: Any) -> _Ledger:
        """Ask the guard, and then the ledger last: the claim is compared with the database clock after every wait."""
        try:
            self.guard.check(cur, self.claim, None, operation="finish")
        except Exception as exc:  # noqa: BLE001 - the host's guard says no with whatever error it has
            logger.info("The cycle guard refused a completion: %s", type(exc).__name__)
            raise _Stop(_R.GUARD_REFUSED) from None
        seen = self.ledger(cur)
        self.allowed(seen)
        return seen

    def reserve(self, phase: str, issue: TaskItem, comment_digest: str | None = None) -> bool:
        """Insert the phase's intent. False when it is there already: then someone else sends it, or has.

        The insert can wait for a table lock, so everything is looked at once more before the caller commits.
        """
        with self.store._cursor(self.tenant) as cur:
            cur.execute(_INSERT, (
                self.tenant, self.binding.task_key, self.claim.hub_lease_id, self.principal.user_id, self.request_id, phase,
                self.fingerprint, self.plan, self.policy, issue.status, comment_digest,
            ))
            mine = cur.rowcount == 1
            self.guarded(cur)
            return mine

    def lines(self, trusted: TrustedVerification) -> list[str]:
        return self.hub._completion_lines(self.params, trusted)

    def body_digest(self, trusted: TrustedVerification) -> str:
        return self.hub._comment_digest(self.hub._finish_body(self.scope, self.lines(trusted)))

    def move(self) -> None:
        with self.mutation():
            issue = self.issue()
            if _is_done(issue):
                return
            with self.store._cursor(self.tenant):
                self.cleared(issue)
                # Only a look ahead, so that missing evidence does not use the intent up. No pass outlives it:
                # a stored pass would say that this check covered a move which has not been made.
                self.store.clear_rejected_creation(*self.gate_receipt)
                mine = self.reserve("move", issue)
        if not mine:
            return
        with self.mutation(patient=True):
            current = self.issue()
            if _is_done(current):
                return
            if not _same_status(issue.status, current.status):
                raise _Stop(_R.STATUS_CHANGED, str(self.request_id))
            with self.store._cursor(self.tenant):
                self.cleared(current)
            sent = self.hub._send_managed_move(current, self.gate_receipt)
        if not sent:
            raise _Stop(_R.MOVE_REJECTED, str(self.request_id))

    def comment(self) -> dict[str, Any] | None:
        with self.mutation():
            issue = self.issue()
            if not _is_done(issue):
                return None
            with self.store._cursor(self.tenant):
                trusted, seen = self.cleared(issue)
                if self.reserved_comment(seen) is not None:
                    return None
                digest = self.body_digest(trusted)
                mine = self.reserve("comment", issue, digest)
        if not mine:
            return None
        rejected = False
        with self.mutation(patient=True):
            current = self.issue()
            if not _is_done(current) or not _same_status(issue.status, current.status):
                raise _Stop(_R.STATUS_CHANGED, str(self.request_id))
            with self.store._cursor(self.tenant):
                trusted, _ = self.cleared(current)
                if self.body_digest(trusted) != digest:
                    raise _Stop(_R.BODY_MISMATCH, str(self.request_id))
            try:
                self.hub._send_managed_comment(current, self.scope, self.fingerprint, self.lines(trusted), self.gate_receipt)
            except JiraWriteRejected:
                rejected = True
            except (JiraClientError, LookupError):
                return None  # it may be there: the reservation is kept and the comments are read next
            if not rejected:
                return self.finished(current, trusted)
        raise _Stop(_R.COMMENT_REJECTED, str(self.request_id))

    def recover(self) -> dict[str, Any]:
        """Finish locally from the comment that is in Jira. Nothing is written to Jira."""
        with self.mutation():
            issue = self.issue()
            with self.store._cursor(self.tenant):
                trusted, seen = self.cleared(issue)
                found = self.judge(issue, seen)  # again, now under the locks
                if found.outcome is not _O.RECOVER_RECEIPT:
                    raise _Stop(_R.BUSY, outcome=_O.UNAVAILABLE)
                status, digest = self.reserved_comment(seen)
                if self.body_digest(trusted) != digest:
                    raise _Stop(_R.BODY_MISMATCH, str(self.request_id))
                self.store.reserve_creation(*self.scope, self.fingerprint, {"status": status, "followups": [], "comment_digest": digest})
                self.store.record_creation(*self.scope, self.key)
            return self.finished(issue, trusted)

    def finished(self, issue: TaskItem, trusted: TrustedVerification) -> dict[str, Any]:
        return {"issue": issue, "result": self.hub._record_managed_completion(self.principal, self.params, issue, trusted)}

    def run(self, allowed_workspaces: list[str] | None) -> ReconcileResult:
        for _ in range(_MAX_STEPS):
            found, issue, seen = self.look()
            made: dict[str, Any] | None = None
            if found.reason is _R.COMPLETED:
                result = self.hub._replayed_completion(issue, seen.state, self.hub._completion_fingerprint(self.principal, self.params))
                if result is None:
                    raise _Stop(_R.INPUTS_MISMATCH)
                made = {"issue": issue, "result": result}
            elif found.outcome is _O.RECOVER_RECEIPT:
                made = self.recover()
            elif found.outcome is _O.RESUME_COMMENT:
                made = self.comment()
            else:
                self.move()
            if made is not None:
                task = self.hub._with_worklog(self.principal, self.params, made["issue"], made["result"], allowed_workspaces)
                return ReconcileResult(_O.CONSISTENT, _R.COMPLETED, (str(self.request_id),), task)
        raise _Stop(_R.BUSY, outcome=_O.UNAVAILABLE)


def inspect_jira(hub: TaskHubService, principal: Principal, claim: ClaimRef, binding: PlanBinding) -> ReconcileResult:
    """Compare the task's record with Jira and say what is left to do. Reads one task and changes nothing."""
    return _guarded(lambda: _Task(hub, principal, claim, binding).look()[0])


def check_completion(
    hub: TaskHubService, principal: Principal, claim: ClaimRef, binding: PlanBinding, params: CompleteTaskInput,
) -> ReconcileResult | None:
    """Why resume_completion could never take these inputs for this task, or None. For before any work is done."""
    def work() -> None:
        _Task(hub, principal, claim, binding, params)

    return _guarded(work)


def resume_completion(
    hub: TaskHubService, principal: Principal, claim: ClaimRef, binding: PlanBinding, params: CompleteTaskInput,
    guard: CycleGuard, *, allowed_workspaces: list[str] | None = None, required: Mapping[str, EffectTerms] | None = None,
) -> ReconcileResult:
    """Complete an enrolled task, or go on with the completion where an earlier call with the same inputs stopped.

    CONSISTENT/COMPLETED is the only success. Any other result left the task held, and repeating the call is safe.
    Nothing is sent before every node is done and has the receipt of its external effect. `required` gives the target
    and the payload digest by node, and the receipt must be for these and the node's commit. A node that declares an
    external effect is held without them.
    `allowed_workspaces` limits where the worklog may be written, as for TaskHubService.complete_task.
    """
    if type(params) is not CompleteTaskInput or not callable(getattr(guard, "check", None)):
        raise TypeError("resume_completion needs a CompleteTaskInput and a guard; there is no guard by default")
    return _guarded(lambda: _Task(hub, principal, claim, binding, params, guard, required).run(allowed_workspaces))


def resume_handoff(hub: TaskHubService, principal: Principal, claim: ClaimRef, params: HandoffTaskInput) -> ReconcileResult:
    """Finish a handoff whose comment is in Jira although its answer was lost. It never writes to Jira."""
    if not isinstance(hub, TaskHubService) or type(claim) is not ClaimRef or type(params) is not HandoffTaskInput:
        raise TypeError("resume_handoff needs a TaskHubService, a ClaimRef and a HandoffTaskInput")

    def work() -> ReconcileResult:
        hub._authorize(principal)
        given = (principal.tenant_id, principal.user_id, params.device, params.agent, params.lease_id, params.force)
        if given != (claim.tenant_id, claim.user_id, claim.device, claim.agent, claim.hub_lease_id, False):
            raise _Stop(_R.INPUTS_MISMATCH)
        issue, store = hub.tracker.get_issue(params.task_key), hub.state_store
        if issue.key != claim.task_key:
            raise _Stop(_R.MOVED_KEY)
        scope, fingerprint = hub._finish_receipt_key(principal, issue.key, "handoff", ReleaseGuard(None, claim.hub_lease_id), params)
        ref, target = str(scope[2]), (params.target_status or "").strip().casefold()
        try:
            receipt = store.get_creation_receipt(*scope, fingerprint)
            moved = store.get_creation_receipt(*scope[:2], uuid5(scope[2], f"handoff-transition:{target}"), target) if target else None
        except ValueError:
            raise _Stop(_R.INPUTS_MISMATCH, ref) from None
        if receipt is None:  # nothing shows that a comment was ever reserved, so finishing would have to write one
            raise _Stop(_R.HANDOFF_UNCONFIRMED, ref)
        context = receipt[1] or {}
        if not all(_same_status((row[1] or {}).get("status"), issue.status) for row in (receipt, moved) if row is not None):
            raise _Stop(_R.STATUS_CHANGED, ref)
        comment = _receipt_comment(hub, issue.key, scope[2], context.get("comment_digest"))
        if comment is not _R.COMMENT_CONFIRMED:
            raise _Stop(comment, ref)
        state = store.get_state(principal.tenant_id, issue.key)
        if receipt[0] == issue.key and state and state.lease_until is None and (
            (state.handoff_summary, state.next_step) == (params.summary, params.next_step)
        ):
            return ReconcileResult(_O.CONSISTENT, _R.HANDED_OFF, (ref,))
        try:  # a committed reservation is never taken back, so this can only confirm it and release the lease
            hub.handoff_task(principal, params)
        except TaskNotFinished:
            raise _Stop(_R.HANDOFF_UNCONFIRMED, ref) from None
        return ReconcileResult(_O.CONSISTENT, _R.HANDED_OFF, (ref,))

    return _guarded(work)


@dataclass(frozen=True, slots=True)
class FollowupEffect:
    """The exact terms under which the follow-up's creation was approved and recorded as an effect."""

    task_key: str
    node_id: str
    target: str
    target_version: str
    payload: Any
    decision_id: UUID


class _OpenTransaction(PostgresExecutionStore):
    """The ledger on a transaction that is already open, so that the check and the confirmation are one."""

    def __init__(self, cur: Any) -> None:
        self._cur = cur

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[Any]:
        yield self._cur


def confirm_followup(hub: TaskHubService, principal: Principal, params: CreateTaskInput, effect: FollowupEffect) -> ReconcileResult:
    """Confirm a follow-up's recorded effect once Jira shows the one issue that its request created. Creates nothing.

    An answer that did not come is no proof either way: without the marked issue the effect stays pending.
    The effect has to be the one of this very request: its target names the request id and its payload is `params`.
    """
    if not isinstance(hub, TaskHubService) or type(params) is not CreateTaskInput or type(effect) is not FollowupEffect or params.request_id is None:
        raise TypeError("confirm_followup needs a TaskHubService, a CreateTaskInput with a request_id and a FollowupEffect")
    tenant, ref = principal.tenant_id, str(params.request_id)
    key = build_effect_key(
        tenant, effect.node_id, FOLLOWUP_ACTION, effect.target_version, task_key=effect.task_key, target=effect.target,
    )

    def work() -> ReconcileResult:
        if not isinstance(hub.state_store, PostgresTaskStateStore):
            raise _Stop(_R.LEDGER_UNAVAILABLE, outcome=_O.UNAVAILABLE)
        try:
            child = hub.recover_creation(principal, params)
        except ValueError:
            raise _Stop(_R.INPUTS_MISMATCH, ref) from None
        if child is None:
            raise _Stop(_R.CREATION_UNCONFIRMED, ref)
        with hub.state_store._cursor(tenant) as cur:
            ledger = _OpenTransaction(cur)
            row = ledger._locked_effect(cur, tenant, key)
            used = cur.execute(
                "SELECT * FROM public.task_execution_decisions WHERE tenant_id = %s AND decision_id = %s", (tenant, effect.decision_id),
            ).fetchone()
            stored = cur.execute(_RECEIPT + " FOR UPDATE", (tenant, principal.user_id, params.request_id)).fetchone()
            terms = {"task_key": effect.task_key, "node_id": effect.node_id, "action": FOLLOWUP_ACTION, "target": effect.target}
            approved = terms | {"head_sha": effect.target_version, "consumed_by_effect_key": key}
            recorded = terms | {
                "target_version": effect.target_version, "intent_digest": _digest(params.model_dump(mode="json")), "decision_id": effect.decision_id,
            }
            receipt = {"request_id": ref, "issue_key": child.key}
            if (
                ref not in effect.target.split(":") or _digest(effect.payload) != recorded["intent_digest"]
                or row is None or used is None or stored is None or stored["issue_key"] != child.key or used["consumed_at"] is None
                or any(row[name] != value for name, value in recorded.items()) or any(used[name] != value for name, value in approved.items())
                or (row["status"] == "confirmed" and row["receipt_digest"] != _digest(receipt))
            ):
                raise _Stop(_R.EFFECT_MISMATCH, key)
            ledger.confirm_effect(tenant, key, receipt)
        return ReconcileResult(_O.CONSISTENT, _R.CONFIRMED, (key, child.key))

    return _guarded(work)
