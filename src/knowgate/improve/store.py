"""PostgreSQL store of the improvement loop (db/migrations/042_improvement_loop.sql).

Every write is one transaction: it takes the tenant's lock, reads the facts and the database clock, asks policy.py,
and saves the new status together with its event. Two writes of one tenant never overlap, so the limits are counted
on what is really there. A refusal is a ForbiddenTransition and leaves nothing behind. A day is a UTC calendar day.

The target of a change lives in another store. The caller passes functions that get the open cursor: one reads the
current version (and should lock that row), one changes it. They must not end the transaction.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from psycopg import Connection, Cursor, Rollback
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.improve import policy
from knowgate.improve.types import (
    POLICY_VERSION,
    Actor,
    ApprovalBinding,
    ApprovalContext,
    BudgetSnapshot,
    CandidateStatus,
    ForbiddenTransition,
    ImprovementCandidate,
    ImprovementEvent,
    ImprovementMode,
    IssuedApprovalRecord,
    LimitedAction,
    LoopLimits,
    Name,
    ObservationDecision,
    ObservationOutcome,
    ObservationSnapshot,
    Reason,
    RollbackResult,
    VerificationReport,
)

logger = logging.getLogger(__name__)
_ROLLING_BACK = "rollback_in_progress:"
Row = dict[str, Any]
TargetFn = Callable[[Cursor[Row]], Any]
_S, _O = CandidateStatus, ObservationOutcome
_NAME, _REASON = TypeAdapter(Name), TypeAdapter(Reason)
MAX_APPROVAL_TTL = timedelta(days=7)
# The changes that need no proof from outside. The others have a method of their own that collects it.
_PLAIN_MOVES = frozenset({_S.PROPOSED, _S.AWAITING_OWNER, _S.REJECTED, _S.EXPIRED})
_ENDS = {
    _O.KEPT: _S.KEPT, _O.BLOCK_MANUAL_EDIT: _S.OWNER_MODIFIED, _O.ROLLED_BACK: _S.ROLLED_BACK,
    _O.ROLLBACK_FAILED_HALT: _S.ROLLBACK_FAILED_HALT,
}
_DAILY = """SELECT count(*) FILTER (WHERE from_status IS NULL) AS create,
                   count(*) FILTER (WHERE to_status IN ('verified','verification_failed')) AS verify,
                   count(*) FILTER (WHERE to_status = 'applied') AS apply
            FROM public.improvement_events
            WHERE tenant_id = %s AND occurred_at >= date_trunc('day', clock_timestamp(), 'UTC')"""
_STATE = """SELECT COALESCE(s.mode, 'off') AS mode, s.halted_reason, s.halted_at, s.updated_at, v.halt_id::text AS halt_id,
                   COALESCE(v.state_version, 0) AS state_version
            FROM (SELECT %s::text AS tenant_id) AS t LEFT JOIN public.improvement_control_state s USING (tenant_id)
                 LEFT JOIN public.improvement_mode_versions v USING (tenant_id)"""
_APPROVAL = f"SELECT {', '.join(IssuedApprovalRecord.model_fields)} FROM public.improvement_approvals" \
            " WHERE tenant_id = %s AND approval_id = %s"


class LoopUnavailable(RuntimeError):
    """The loop must not run now: it is off, or another run of the same tenant has not ended."""


@dataclass(frozen=True)
class ObservedSignals:
    """What the caller found out about an applied candidate. The versions and times come from the store."""

    same_signal_recurrence: int
    safety_gate_failed: bool | None  # None: the gate has not run
    p0_incident: bool
    owner_rejected: bool
    owner_modified_after_apply: bool


class PostgresImprovementStore:
    def __init__(self, repo: PostgresKnowledgeRepository, limits: LoopLimits = LoopLimits()) -> None:  # noqa: B008 - frozen
        self.repo, self.limits = repo, limits

    @contextmanager
    def _tx(self, tenant_id: str, conn: Connection[Any] | None = None, *, write: bool = True) -> Iterator[Cursor[Row]]:
        """A transaction for one tenant, or a savepoint when the caller's connection is already in one."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id is required")
        with (self.repo._connect() if conn is None else nullcontext(conn)) as used, used.transaction(), \
                used.cursor(row_factory=dict_row) as cur:
            state = cur.execute("""SELECT current_setting('app.tenant_id', true) AS tenant,
                                          current_setting('transaction_isolation') AS isolation""").fetchone()
            if state["tenant"] not in (None, "", tenant_id):
                raise ValueError("the connection is in a transaction of another tenant")
            if state["isolation"] != "read committed":  # an older snapshot would hide what the lock waited for
                raise ValueError(f"the store needs read committed isolation, not {state['isolation']}")
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            if write:
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended('knowgate.improve.write:' || %s, 0))", (tenant_id,))
            yield cur

    @contextmanager
    def loop_run(self, tenant_id: str) -> Iterator[ImprovementMode]:
        """Hold this for a whole run of the loop. Raises LoopUnavailable when it is off or already running.

        It keeps a second connection in a transaction, which also works behind a transaction pooler. If that
        connection breaks, the writes are still safe: each one takes a lock of its own.
        """
        with self._tx(tenant_id, write=False) as cur:
            if not cur.execute("SELECT pg_try_advisory_xact_lock(hashtextextended('knowgate.improve.loop:' || %s, 0)) AS ok",
                               (tenant_id,)).fetchone()["ok"]:
                raise LoopUnavailable("another run is active")
            if (mode := self._mode(cur, tenant_id)) is ImprovementMode.OFF:
                raise LoopUnavailable("the loop is off")
            yield mode

    # --- reading ---

    @staticmethod
    def _mode(cur: Cursor[Row], tenant_id: str) -> ImprovementMode:
        row = cur.execute("SELECT mode FROM public.improvement_control_state WHERE tenant_id = %s", (tenant_id,)).fetchone()
        return ImprovementMode(row["mode"]) if row else ImprovementMode.OFF

    @staticmethod
    def _now(cur: Cursor[Row]) -> datetime:
        return cur.execute("SELECT clock_timestamp() AS now").fetchone()["now"]

    @staticmethod
    def _blocked(cur: Cursor[Row], tenant_id: str, proposal_digest: str) -> bool:
        return cur.execute("SELECT 1 FROM public.improvement_blocked_digests WHERE tenant_id = %s AND proposal_digest = %s",
                           (tenant_id, proposal_digest)).fetchone() is not None

    @staticmethod
    def _last_applied(cur: Cursor[Row], tenant_id: str, target_key: str) -> datetime | None:
        return cur.execute("SELECT max(applied_at) AS at FROM public.improvement_candidates"
                           " WHERE tenant_id = %s AND target_key = %s", (tenant_id, target_key)).fetchone()["at"]

    @staticmethod
    def _candidate(row: Row) -> ImprovementCandidate:
        return ImprovementCandidate.model_validate_json(json.dumps({**row["payload_json"], "status": row["status"]}))

    def _locked(self, cur: Cursor[Row], tenant_id: str, candidate_id: str) -> tuple[ImprovementCandidate, Row]:
        row = cur.execute("SELECT * FROM public.improvement_candidates WHERE tenant_id = %s AND candidate_id = %s FOR UPDATE",
                          (tenant_id, candidate_id)).fetchone()
        if row is None:
            raise LookupError(f"unknown candidate {candidate_id}")
        return self._candidate(row), row

    def _budget(self, cur: Cursor[Row], candidate: ImprovementCandidate, attempts: int = 0) -> BudgetSnapshot:
        tenant_id, digest = candidate.scope.tenant_id, candidate.proposal_digest
        today = cur.execute(_DAILY, (tenant_id,)).fetchone()
        active = cur.execute("SELECT count(*) AS n FROM public.improvement_candidates WHERE tenant_id = %s AND status = 'applied'",
                             (tenant_id,)).fetchone()["n"]
        return BudgetSnapshot(
            tenant_id=tenant_id, candidate_id=candidate.candidate_id, target_key=candidate.target_key,
            mode=self._mode(cur, tenant_id), created_today=today["create"], verified_today=today["verify"],
            applied_today=today["apply"], active_observations=active, verification_attempts=attempts,
            target_last_applied_at=self._last_applied(cur, tenant_id, candidate.target_key),
            # policy.py only looks for this candidate's own digest, so the others are not loaded.
            blocked_proposal_digests=frozenset({digest} if self._blocked(cur, tenant_id, digest) else ()))

    def get_control_state(self, tenant_id: str) -> Row:
        """The switch without its version: a rollback that goes back to an earlier state still counts as a write."""
        state = self.get_versioned_state(tenant_id)
        del state["state_version"]
        return state

    def get_versioned_state(self, tenant_id: str) -> Row:
        """The switch with the state_version that switch_mode asks for. 0 is a switch that was never written."""
        with self._tx(tenant_id, write=False) as cur:
            return cur.execute(_STATE, (tenant_id,)).fetchone()

    def get_candidate(self, tenant_id: str, candidate_id: str) -> ImprovementCandidate | None:
        with self._tx(tenant_id, write=False) as cur:
            row = cur.execute("SELECT status, payload_json FROM public.improvement_candidates"
                              " WHERE tenant_id = %s AND candidate_id = %s", (tenant_id, candidate_id)).fetchone()
            return self._candidate(row) if row else None

    def get_active_observation(self, tenant_id: str) -> ImprovementCandidate | None:
        with self._tx(tenant_id, write=False) as cur:
            row = cur.execute("SELECT status, payload_json FROM public.improvement_candidates"
                              " WHERE tenant_id = %s AND status = 'applied'", (tenant_id,)).fetchone()
            return self._candidate(row) if row else None

    def count_daily_actions(self, tenant_id: str) -> dict[LimitedAction, int]:
        """How often each limited action happened since 00:00 UTC."""
        with self._tx(tenant_id, write=False) as cur:
            return {LimitedAction(name): count for name, count in cur.execute(_DAILY, (tenant_id,)).fetchone().items()}

    def is_proposal_blocked(self, tenant_id: str, proposal_digest: str) -> bool:
        with self._tx(tenant_id, write=False) as cur:
            return self._blocked(cur, tenant_id, proposal_digest)

    def get_cooldown_until(self, tenant_id: str, target_key: str) -> datetime | None:
        """When the target may be changed again, or None if it may be now."""
        with self._tx(tenant_id, write=False) as cur:
            last = self._last_applied(cur, tenant_id, target_key)
            until = last + self.limits.target_cooldown if last else None
            return until if until and until > self._now(cur) else None

    # --- writing ---

    def set_mode(self, tenant_id: str, mode: ImprovementMode, *, actor: Actor, reason: str | None = None) -> None:
        """Switch the loop from inside the host, whatever the state is. The owner's commands go through switch_mode.

        Every 'off' is a halt with an id of its own, also with the same reason, so a running rollback does not undo it."""
        with self._tx(tenant_id) as cur:
            if not policy.can_transition_mode(self._mode(cur, tenant_id), mode, actor):
                raise PermissionError("only the owner may switch the loop on")
            self._set_mode(cur, tenant_id, mode, reason or f"{actor.value}_off:{uuid4().hex}")

    def switch_mode(
        self, tenant_id: str, target: ImprovementMode, *, expected: ImprovementMode, expected_version: int,
        ceiling: ImprovementMode, reason: str, acknowledge_halt: bool = False, expected_halted_reason: str | None = None,
    ) -> Row:
        """The owner's switch: compare, change and record in one transaction. Returns what was saved.

        expected_version is the state_version the owner saw. Any write since then refuses the switch, also one that left
        the mode as it was. The caller has authenticated the owner. A refusal is a ForbiddenTransition. The owner's
        reason goes to the history only: the halt gets a reason of its own.
        """
        target, expected, ceiling = (ImprovementMode(mode) for mode in (target, expected, ceiling))
        reason, owner = _REASON.validate_python(reason), Actor.OWNER
        with self._tx(tenant_id) as cur:
            row = cur.execute(_STATE, (tenant_id,)).fetchone()
            current, halted = ImprovementMode(row["mode"]), row["halted_reason"]
            if refused := policy.validate_mode_switch(
                    current, halted, target, expected=expected, version=row["state_version"], expected_version=expected_version,
                    ceiling=ceiling, acknowledge_halt=acknowledge_halt, expected_halted_reason=expected_halted_reason):
                raise ForbiddenTransition(None, target, refused)
            self._set_mode(cur, tenant_id, target, f"{owner.value}_off:{uuid4().hex}")
            reasons = [reason, *([f"halt:{halted}"] if halted else [])]
            cur.execute("""INSERT INTO public.improvement_events
                               (tenant_id, from_status, to_status, actor, occurred_at, policy_version, reasons, force_mode)
                           VALUES (%s, %s, %s, %s, clock_timestamp(), %s, %s, %s)""",
                        (tenant_id, f"mode:{current}", f"mode:{target}", owner.value, POLICY_VERSION, reasons, target.value))
            return cur.execute(_STATE, (tenant_id,)).fetchone()

    @staticmethod
    def _set_mode(cur: Cursor[Row], tenant_id: str, mode: ImprovementMode, reason: str) -> None:
        """The reason is kept only with 'off'. A trigger counts the write and gives an 'off' its halt_id."""
        cur.execute(
            """INSERT INTO public.improvement_control_state AS s (tenant_id, mode, halted_reason, halted_at)
               VALUES (%(tenant)s, %(mode)s, %(reason)s::text, CASE WHEN %(reason)s::text IS NOT NULL THEN clock_timestamp() END)
               ON CONFLICT (tenant_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = clock_timestamp(),
                   halted_reason = EXCLUDED.halted_reason, halted_at = EXCLUDED.halted_at""",
            {"tenant": tenant_id, "mode": mode.value, "reason": reason if mode is ImprovementMode.OFF else None})

    def _save(
        self, cur: Cursor[Row], candidate: ImprovementCandidate, event: ImprovementEvent, *,
        report: VerificationReport | None = None, applied_version: str | None = None, owner_modified: bool = False,
    ) -> ImprovementEvent:
        """Save an allowed change: the status, what follows from it, and the event."""
        at, tenant_id = event.occurred_at, event.tenant_id
        saved = cur.execute(
            """UPDATE public.improvement_candidates SET status = %(to)s, updated_at = %(at)s,
                   verification_attempts = verification_attempts + %(attempt)s,
                   report_json = COALESCE(%(report)s, report_json),
                   applied_version = COALESCE(%(version)s, applied_version),
                   applied_at = COALESCE(%(applied)s, applied_at), observed_until = COALESCE(%(until)s, observed_until),
                   owner_modified_after_apply = owner_modified_after_apply OR %(edited)s
               WHERE tenant_id = %(tenant)s AND candidate_id = %(candidate)s AND status = %(from)s""",
            {"to": event.to_status.value, "from": candidate.status.value, "at": at, "tenant": tenant_id,
             "candidate": event.candidate_id, "attempt": int(report is not None),
             "report": Jsonb(report.model_dump(mode="json")) if report else None, "version": applied_version,
             "applied": at if applied_version else None,
             "until": at + self.limits.observation_window if applied_version else None, "edited": owner_modified}).rowcount
        if saved != 1:
            raise RuntimeError("the candidate changed during the transaction")
        if event.to_status in policy.BLOCKING_STATUSES:
            cur.execute("""INSERT INTO public.improvement_blocked_digests
                               (tenant_id, proposal_digest, candidate_id, reason, created_at)
                           VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                        (tenant_id, candidate.proposal_digest, event.candidate_id, event.to_status.value, at))
        if event.force_mode is not None:
            self._set_mode(cur, tenant_id, event.force_mode, ", ".join(event.reasons) or f"halt:{uuid4().hex}")
        return self._record(cur, event)

    @staticmethod
    def _record(cur: Cursor[Row], event: ImprovementEvent) -> ImprovementEvent:
        values = event.model_dump(mode="json")
        cur.execute(f"INSERT INTO public.improvement_events ({', '.join(values)})"
                    f" VALUES ({', '.join(f'%({name})s' for name in values)})", values)
        return event

    def propose(self, candidate: ImprovementCandidate, *, actor: Actor = Actor.LOOP) -> ImprovementEvent:
        scope = candidate.scope
        with self._tx(scope.tenant_id) as cur:
            event = policy.authorize_proposal(candidate, self._budget(cur, candidate), self.limits, actor=actor, now=self._now(cur))
            row = {
                "tenant_id": scope.tenant_id, "candidate_id": candidate.candidate_id, "workspace_id": scope.workspace_id,
                "kind": candidate.kind.value, "status": event.to_status.value, "target_key": candidate.target_key,
                "target_version": candidate.target_version, "proposal_digest": candidate.proposal_digest,
                "content_digest": event.content_digest, "evidence_digest": event.evidence_digest,
                "acl_signature": scope.acl_signature, "trust_level": event.trust_level.value,
                "origin_candidate_id": next((e.origin_candidate_id for e in candidate.evidence if e.origin_candidate_id), None),
                "payload_json": Jsonb(candidate.model_dump(mode="json", exclude={"status"})),
                "created_at": event.occurred_at, "updated_at": event.occurred_at,
            }
            cur.execute(f"INSERT INTO public.improvement_candidates ({', '.join(row)})"
                        f" VALUES ({', '.join(f'%({name})s' for name in row)})", row)
            return self._record(cur, event)

    def record_verification(self, tenant_id: str, report: VerificationReport, *, actor: Actor = Actor.LOOP) -> ImprovementEvent:
        """Finish one attempt to verify a candidate, passed or not."""
        with self._tx(tenant_id) as cur:
            candidate, row = self._locked(cur, tenant_id, report.candidate_id)
            event = policy.authorize_transition(
                candidate, _S.VERIFIED if report.passed else _S.VERIFICATION_FAILED, actor=actor, now=self._now(cur),
                limits=self.limits, budget=self._budget(cur, candidate, row["verification_attempts"]), report=report)
            return self._save(cur, candidate, event, report=report)

    def transition(self, tenant_id: str, candidate_id: str, target: CandidateStatus, *, actor: Actor) -> ImprovementEvent:
        """Try again, submit to the owner, reject or expire. Rejecting and expiring also work while the loop is off."""
        with self._tx(tenant_id) as cur:
            candidate, row = self._locked(cur, tenant_id, candidate_id)
            if target not in _PLAIN_MOVES:
                raise ForbiddenTransition(candidate.status, target, ("needs_its_own_method",))
            return self._save(cur, candidate, policy.authorize_transition(
                candidate, target, actor=actor, now=self._now(cur), limits=self.limits,
                budget=self._budget(cur, candidate, row["verification_attempts"]), report=self._report(row)))

    @staticmethod
    def _report(row: Row) -> VerificationReport | None:
        return VerificationReport.model_validate_json(json.dumps(row["report_json"])) if row["report_json"] else None

    def issue_approval(
        self, tenant_id: str, candidate_id: str, *, owner_id: str, ttl: timedelta = timedelta(days=1),
        conn: Connection[Any] | None = None,
    ) -> ApprovalBinding:
        """Issue a one-time approval of exactly this candidate. owner_id comes from the authenticated session."""
        if not timedelta(0) < ttl <= MAX_APPROVAL_TTL:
            raise ValueError(f"ttl must be positive and at most {MAX_APPROVAL_TTL}")
        with self._tx(tenant_id, conn) as cur:
            candidate, _ = self._locked(cur, tenant_id, candidate_id)
            now = self._now(cur)
            reasons = policy.evaluate_limits(LimitedAction.SUBMIT, candidate, self._budget(cur, candidate), self.limits, now=now)
            if candidate.status is not _S.AWAITING_OWNER:
                reasons = ("not_awaiting_owner", *reasons)
            if reasons:
                raise ForbiddenTransition(candidate.status, _S.APPLIED, reasons)
            approval = ApprovalBinding(
                purpose="improvement_approval", approval_id=str(uuid4()), owner_id=owner_id, tenant_id=tenant_id,
                candidate_id=candidate_id, target_key=candidate.target_key, target_version=candidate.target_version,
                content_digest=candidate.content_digest, evidence_digest=candidate.evidence_digest,
                policy_version=POLICY_VERSION, expires_at=now + ttl)
            values = {**approval.model_dump(), "created_at": now}
            cur.execute(f"INSERT INTO public.improvement_approvals ({', '.join(values)})"
                        f" VALUES ({', '.join(f'%({name})s' for name in values)})", values)
            return approval

    def apply_with_approval(
        self, conn: Connection[Any] | None, tenant_id: str, candidate_id: str, approval: ApprovalBinding, *,
        owner_id: str, read_version_fn: TargetFn, apply_target_fn: TargetFn,
    ) -> ImprovementEvent:
        """Use the approval, change the target and start the observation: all of it or nothing.

        With conn the change becomes part of the caller's transaction; None takes a connection of the store.
        owner_id is the authenticated owner. The version is read again after the change, so a function that
        changed nothing is an error and does not use up the approval.
        """
        with self._tx(tenant_id, conn) as cur:
            candidate, row = self._locked(cur, tenant_id, candidate_id)
            key = (tenant_id, str(getattr(approval, "approval_id", "")))
            # A used approval cannot be locked (042), so it is read without a lock to name the right reason.
            issued = cur.execute(_APPROVAL + " FOR UPDATE", key).fetchone() or cur.execute(_APPROVAL, key).fetchone()
            context = ApprovalContext(owner_id=owner_id, tenant_id=tenant_id, current_target_version=read_version_fn(cur))
            event = policy.authorize_transition(
                candidate, _S.APPLIED, actor=Actor.OWNER, now=self._now(cur), limits=self.limits,
                budget=self._budget(cur, candidate, row["verification_attempts"]), report=self._report(row),
                approval=approval, issued=IssuedApprovalRecord(**issued) if issued else None, context=context)
            if cur.execute("UPDATE public.improvement_approvals SET consumed_at = clock_timestamp()"
                           " WHERE tenant_id = %s AND approval_id = %s AND consumed_at IS NULL", key).rowcount != 1:
                raise RuntimeError("the approval changed during the transaction")
            apply_target_fn(cur)
            version = _NAME.validate_python(read_version_fn(cur))
            if version == context.current_target_version:
                raise RuntimeError("the target has the same version as before, so nothing was applied")
            return self._save(cur, candidate, event, applied_version=version)

    def issue_and_apply_with_approval(
        self, tenant_id: str, candidate_id: str, *, owner_id: str, ttl: timedelta, read_version_fn: TargetFn,
        apply_target_fn: TargetFn,
    ) -> ImprovementEvent:
        """Issue an approval and use it in one transaction, so that a refusal or an error leaves no unused one behind."""
        with self._tx(tenant_id) as cur:
            approval = self.issue_approval(tenant_id, candidate_id, owner_id=owner_id, ttl=ttl, conn=cur.connection)
            return self.apply_with_approval(
                cur.connection, tenant_id, candidate_id, approval, owner_id=owner_id, read_version_fn=read_version_fn,
                apply_target_fn=apply_target_fn)

    # --- after the change ---

    @staticmethod
    def _try_version(cur: Cursor[Row], read_version_fn: TargetFn) -> str | None:
        """The current version, or None when it cannot be read: that stops the loop instead of failing on the way."""
        try:
            with cur.connection.transaction():
                return _NAME.validate_python(read_version_fn(cur))
        except Exception as exc:  # noqa: BLE001
            logger.warning("improvement target version is unreadable: %s", type(exc).__name__)
            return None

    @staticmethod
    def _try_rollback(cur: Cursor[Row], rollback_target_fn: TargetFn) -> RollbackResult:
        """Run the rollback. Unless it reports success, what it wrote to the database is undone."""
        result = RollbackResult.FAILED
        try:
            with cur.connection.transaction():
                result = rollback_target_fn(cur)
                if result is not RollbackResult.SUCCEEDED:
                    raise Rollback()
        except Exception as exc:  # noqa: BLE001
            logger.warning("improvement rollback failed: %s", type(exc).__name__)
            return RollbackResult.FAILED
        return result if isinstance(result, RollbackResult) else RollbackResult.UNKNOWN

    def _halt_for_rollback(self, tenant_id: str, candidate_id: str) -> Row | None:
        """Commit a halt before the target is touched, also if the loop is off already.
        Returns the state to go back to and, as own_halt_id, the halt that this rollback started."""
        with self._tx(tenant_id) as cur:
            candidate, _ = self._locked(cur, tenant_id, candidate_id)
            if candidate.status is not _S.APPLIED:
                raise ForbiddenTransition(candidate.status, _S.ROLLED_BACK, ("not_applied",))
            before = cur.execute(_STATE, (tenant_id,)).fetchone()
            if before["updated_at"] is None:  # off, and no other rollback has a halt to undo
                return None
            self._set_mode(cur, tenant_id, ImprovementMode.OFF, f"{_ROLLING_BACK}{candidate_id}:{uuid4().hex}")
            return {**before, "own_halt_id": cur.execute(_STATE, (tenant_id,)).fetchone()["halt_id"]}

    @staticmethod
    def _undo_halt(cur: Cursor[Row], tenant_id: str, before: Row | None) -> None:
        """Go back to the state before the rollback, but only from this very halt: another one stays.

        The halt of another rollback is not brought back either, because that one would then undo this halt."""
        if before and not (before["halted_reason"] or "").startswith(_ROLLING_BACK):
            undone = cur.execute(
                """UPDATE public.improvement_control_state AS s
                   SET mode = %(mode)s, updated_at = %(updated_at)s, halted_reason = %(halted_reason)s, halted_at = %(halted_at)s
                   WHERE tenant_id = %(tenant)s AND mode = 'off' AND EXISTS (
                       SELECT FROM public.improvement_mode_versions v
                       WHERE v.tenant_id = s.tenant_id AND v.halt_id = %(own_halt_id)s::uuid)""",
                {**before, "tenant": tenant_id}).rowcount
            if undone and before["halt_id"]:  # it is the halt of before again, not a new one
                cur.execute("UPDATE public.improvement_mode_versions SET halt_id = %s::uuid WHERE tenant_id = %s",
                            (before["halt_id"], tenant_id))

    def _seen(
        self, cur: Cursor[Row], candidate: ImprovementCandidate, row: Row, signals: ObservedSignals, read_version_fn: TargetFn,
    ) -> ObservationSnapshot:
        if candidate.status is not _S.APPLIED:
            raise ForbiddenTransition(candidate.status, "observed", ("not_applied",))
        found = asdict(signals)
        found["owner_modified_after_apply"] |= row["owner_modified_after_apply"]
        return ObservationSnapshot(
            tenant_id=row["tenant_id"], candidate_id=row["candidate_id"], applied_at=row["applied_at"],
            applied_version=row["applied_version"], version_before_rollback=self._try_version(cur, read_version_fn),
            version_after_rollback=None, rollback_result=RollbackResult.NOT_ATTEMPTED, **found)

    def _end(self, cur: Cursor[Row], candidate: ImprovementCandidate, seen: ObservationSnapshot, outcome: ObservationOutcome,
             now: datetime, actor: Actor) -> ImprovementEvent:
        event = policy.authorize_transition(candidate, _ENDS[outcome], actor=actor, now=now, limits=self.limits, seen=seen)
        return self._save(cur, candidate, event, owner_modified=outcome is _O.BLOCK_MANUAL_EDIT)

    def record_observation(
        self, tenant_id: str, candidate_id: str, signals: ObservedSignals, *, read_version_fn: TargetFn,
        actor: Actor = Actor.LOOP,
    ) -> ObservationDecision:
        """Decide about an applied candidate and save the end of the observation, if this is one.

        CONTINUE changes nothing. AUTO_ROLLBACK does not either: call record_rollback.
        """
        with self._tx(tenant_id) as cur:
            candidate, row = self._locked(cur, tenant_id, candidate_id)
            seen, now = self._seen(cur, candidate, row, signals, read_version_fn), self._now(cur)
            decision = policy.evaluate_observation(seen, self.limits, now=now)
            if decision.outcome in _ENDS:
                self._end(cur, candidate, seen, decision.outcome, now, actor)
            return decision

    def record_rollback(
        self, tenant_id: str, candidate_id: str, signals: ObservedSignals, *, read_version_fn: TargetFn,
        rollback_target_fn: TargetFn, actor: Actor = Actor.LOOP,
    ) -> ImprovementEvent:
        """Roll the target back if there is a reason to and nobody edited it since, and save how that ended.

        Two transactions of the store. The first switches the loop off, so that a lost connection or a dead process
        leaves it off, whatever became of the target. The second changes the target and switches the loop back only
        together with a rollback that succeeded, or when nothing was attempted. After an interruption the mode before
        is not known any more: only the owner switches the loop on again.

        rollback_target_fn returns a RollbackResult. An exception counts as FAILED, any other value as UNKNOWN; both
        keep the loop off. Without a reason, or after an edit, ForbiddenTransition is raised and rollback_target_fn
        is not called. It is raised as well if rollback_target_fn returns NOT_ATTEMPTED, because the target changed.
        """
        before, refused = self._halt_for_rollback(tenant_id, candidate_id), None
        with self._tx(tenant_id) as cur:
            if self._mode(cur, tenant_id) is not ImprovementMode.OFF:
                raise ForbiddenTransition(_S.APPLIED, _S.ROLLED_BACK, ("loop_switched_on",))
            candidate, row = self._locked(cur, tenant_id, candidate_id)
            seen, now = self._seen(cur, candidate, row, signals, read_version_fn), self._now(cur)
            decision = policy.evaluate_observation(seen, self.limits, now=now)
            if decision.outcome is _O.AUTO_ROLLBACK:
                result = self._try_rollback(cur, rollback_target_fn)
                if result is RollbackResult.NOT_ATTEMPTED:
                    refused = ("target_changed", *decision.reasons)
                else:
                    after = self._try_version(cur, read_version_fn) if result is RollbackResult.SUCCEEDED else None
                    seen = seen.model_copy(update={"rollback_result": result, "version_after_rollback": after})
                    decision = policy.evaluate_observation(seen, self.limits, now=now)
            elif decision.outcome is not _O.ROLLBACK_FAILED_HALT:
                refused = decision.reasons or ("rollback_without_trigger",)
            event = None if refused else self._end(cur, candidate, seen, decision.outcome, now, actor)
            if refused or decision.outcome is _O.ROLLED_BACK:
                self._undo_halt(cur, tenant_id, before)
        if event is None:  # after the commit, which the exception would have undone
            raise ForbiddenTransition(_S.APPLIED, _S.ROLLED_BACK, refused)
        return event
