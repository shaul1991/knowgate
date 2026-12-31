"""One run of self-healing: look, plan, act on each target, verify, record.

The host passes the ledger, the probes and the executors; this module knows none of them. The report holds fixed codes
and ids. The message of an exception goes nowhere, because it can hold the text of a row or a password. What libraries
log about the same errors is for the host to silence.

Limits of the run lock. It is asked for before each `started` and before each end event, so a run that lost it starts
no further target and records no success. Between such an answer and the write after it, and during an `execute` that has
begun, another run may be at work on the same target. Then it is not this lock that keeps the data right, but the check
that every executor makes in the transaction in which it writes. A target can thus be done although it is reported as
failed with `run_lock_lost`; the next run looks again.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal, Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, computed_field

from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    CircuitBreakerState,
    HealingActionKind,
    HealingActor,
    HealingDecision,
    HealingEvent,
    HealingEventKind,
    HealingExecutorPort,
    HealingLedgerPort,
    HealingMode,
    HealingOutcomeStatus,
    HealingPlan,
    HealingVerdict,
    HealthProbePort,
    HealthProbeResult,
    ProbeStatus,
    TargetChangedError,
)
from knowgate.domain.healing_policy import (
    DEFAULT_BLAST_RADIUS_LIMITS,
    automatic_action,
    plan_healing,
)
from knowgate.domain.knowledge_engine import to_utc

# A quarantined reservation still needs the owner; a repaired document needs nobody.
_SUCCESS = {
    HealingActionKind.QUARANTINE_STALE_RESERVATION: HealingOutcomeStatus.CONTAINED,
    HealingActionKind.BACKFILL_LEDGER_DOCUMENTS: HealingOutcomeStatus.HEALED,
}
# In a row, by one action: the cause is then hardly the targets, and going on would open the breaker of every one.
_FAILURES_TO_GIVE_UP = 5
_Breakers = Mapping[tuple[HealingActionKind, str], CircuitBreakerState]


class HealingRunLedger(HealingLedgerPort, Protocol):
    def database_time(self) -> datetime: ...
    def holds_run_lock(self, tenant_id: str) -> bool:
        """Whether the session that took the lock is still there. False if that cannot be said."""

    def chronic_actions(self, tenant_id: str) -> frozenset[HealingActionKind]: ...


class _Report(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ProbeSummary(_Report):
    probe: str
    status: ProbeStatus
    anomaly_count: int
    truncated: bool
    examined: int | None


class HealingItem(_Report):
    kind: AnomalyKind
    target_key: str
    detail_code: str
    count: int
    verdict: HealingVerdict
    action: HealingActionKind | None
    status: HealingOutcomeStatus
    reason_code: str
    verified: bool


class HealingRunReport(_Report):
    run_id: UUID | None = None  # None: nothing was looked at
    tenant_id: str
    mode: HealingMode
    apply: bool
    evaluated_at: datetime | None = None  # by the database
    errors: tuple[str, ...] = ()
    probes: tuple[ProbeSummary, ...] = ()
    items: tuple[HealingItem, ...] = ()
    chronic_actions: tuple[HealingActionKind, ...] = ()

    @computed_field
    @property
    def exit_code(self) -> int:
        """2: the run could not do or see everything. 1: a person has to look. 0: neither."""
        if self.errors:
            return 2
        return int(bool(self.chronic_actions) or any(item.status is not HealingOutcomeStatus.HEALED for item in self.items))

    @computed_field
    @property
    def status(self) -> Literal["ok", "attention", "error", "disabled"]:
        return "disabled" if self.mode is HealingMode.OFF else ("ok", "attention", "error")[self.exit_code]


@dataclass
class _Run:
    """What one run has found and done so far."""

    tenant_id: str
    mode: HealingMode
    apply: bool
    run_id: UUID = field(default_factory=uuid4)
    now: datetime | None = None
    errors: dict[str, None] = field(default_factory=dict)  # each once, in order
    probes: list[HealthProbeResult] = field(default_factory=list)
    items: list[HealingItem] = field(default_factory=list)
    chronic: frozenset[HealingActionKind] = frozenset()
    stopped: bool = False
    began: float = field(default_factory=time.monotonic)
    failures: Counter[HealingActionKind] = field(default_factory=Counter)  # in a row, up to now

    def error(self, code: str) -> None:
        self.errors[code] = None

    def stop(self, code: str) -> None:
        self.error(code)
        self.stopped = True


class HealingRunner:
    def __init__(self, ledger: HealingRunLedger, probes: Sequence[HealthProbePort], executors: Iterable[HealingExecutorPort],
                 *, withheld: Mapping[HealingActionKind, str] | None = None,
                 time_limit: timedelta = timedelta(minutes=30)) -> None:
        """`withheld`: actions that the host does not allow now, each with the reason code to report.

        After `time_limit` no further target is started, so that an hourly run finds the lock free. What was begun is
        finished.
        """
        if not probes:  # it would find nothing and look healthy
            raise ValueError("a run needs a probe")
        self._ledger, self._probes = ledger, tuple(probes)
        self._executors = {executor.action: executor for executor in executors}
        self._withheld = dict(withheld or {})
        self._time_limit = time_limit.total_seconds()

    def run_once(self, tenant_id: str, *, mode: HealingMode, apply: bool) -> HealingRunReport:
        """Without `apply` it only reads. It still takes the lock: otherwise an attempt that is running counts as failed."""
        mode = HealingMode(mode)
        if mode is HealingMode.OFF:
            return HealingRunReport(tenant_id=tenant_id, mode=mode, apply=apply)
        if apply and mode is not HealingMode.HEAL:
            return HealingRunReport(tenant_id=tenant_id, mode=mode, apply=apply, errors=("apply_needs_heal_mode",))
        run, entered = _Run(tenant_id, mode, apply), False
        try:
            with self._ledger.run_lock(tenant_id) as held:
                entered = True
                if held is True:
                    self._run_locked(run)
                else:
                    run.error("run_lock_busy")
        except Exception:  # noqa: BLE001 - the end of the lock fails if its session is gone
            run.error("run_lock_lost" if entered else "database_unavailable")
        return HealingRunReport(
            run_id=run.run_id, tenant_id=tenant_id, mode=mode, apply=apply, evaluated_at=run.now, errors=tuple(run.errors),
            probes=tuple(ProbeSummary(probe=found.probe, status=found.status, anomaly_count=len(found.anomalies),
                                      truncated=found.truncated, examined=found.examined) for found in run.probes),
            items=tuple(run.items), chronic_actions=tuple(sorted(run.chronic)))

    def _run_locked(self, run: _Run) -> None:
        for probe in self._probes:
            run.probes.append(_look(probe, run.tenant_id))
        if any(found.status is ProbeStatus.UNAVAILABLE for found in run.probes):
            run.error("probe_unavailable")
        breakers: _Breakers | None = None
        try:
            breakers = dict(self._ledger.breakers(run.tenant_id))
        except Exception:  # noqa: BLE001
            run.error("ledger_unreadable")
        try:
            run.now = to_utc(self._ledger.database_time())
        except Exception:  # noqa: BLE001
            run.error("database_unavailable")
        if breakers is not None and run.now is not None:
            for decision in self._checked_plan(run, breakers, run.now):
                self._handle(run, decision)
        try:  # after the work, so that the successes of this run count
            run.chronic = frozenset(self._ledger.chronic_actions(run.tenant_id))
        except Exception:  # noqa: BLE001
            run.error("ledger_unreadable")

    def _checked_plan(self, run: _Run, breakers: _Breakers, now: datetime) -> tuple[HealingDecision, ...]:
        """No decision at all if one of them is not allowed: then none of the others can be trusted either."""
        try:
            plan = HealingPlan.model_validate(plan_healing(  # model_copy skips validation
                run_id=run.run_id, tenant_id=run.tenant_id, mode=run.mode, probes=run.probes,
                breakers=breakers, now=now))
            allowed = _is_allowed(plan, run, breakers, now)
        except Exception:  # noqa: BLE001
            allowed = False
        if allowed:
            return plan.decisions
        run.error("plan_refused")
        return ()

    def _handle(self, run: _Run, decision: HealingDecision) -> None:
        action, target_key = decision.action, decision.anomaly.target_key

        def item(status: HealingOutcomeStatus, reason_code: str) -> None:
            anomaly = decision.anomaly
            run.items.append(HealingItem(
                kind=anomaly.kind, target_key=anomaly.target_key, detail_code=anomaly.detail_code,
                count=anomaly.count, verdict=decision.verdict,
                action=action, status=status, reason_code=reason_code, verified=status in _SUCCESS.values()))

        if decision.verdict is not HealingVerdict.HEAL or action is None:
            item(HealingOutcomeStatus.SKIPPED, decision.reason_code)
        elif action in self._withheld:
            item(HealingOutcomeStatus.SKIPPED, self._withheld[action])
        elif action not in self._executors:
            item(HealingOutcomeStatus.SKIPPED, "no_executor")
        elif any(done.verdict is HealingVerdict.HEAL and (done.action, done.target_key) == (action, target_key)
                 for done in run.items):
            item(HealingOutcomeStatus.SKIPPED, "duplicate_target")
        elif not run.apply:
            item(HealingOutcomeStatus.PLANNED, decision.reason_code)
        elif run.stopped:
            item(HealingOutcomeStatus.SKIPPED, "run_stopped")
        elif run.failures[action] >= _FAILURES_TO_GIVE_UP:
            item(HealingOutcomeStatus.SKIPPED, "too_many_failures")
        elif time.monotonic() - run.began >= self._time_limit:
            run.stop("time_limit_reached")
            item(HealingOutcomeStatus.SKIPPED, "run_stopped")
        else:
            status, reason_code = self._attempt(run, action, target_key, decision.reason_code)
            run.failures[action] = run.failures[action] + 1 if status is HealingOutcomeStatus.FAILED else 0
            item(status, reason_code)

    def _attempt(self, run: _Run, action: HealingActionKind, target_key: str,
                 reason_code: str) -> tuple[HealingOutcomeStatus, str]:
        attempt_id = uuid4()

        def record(kind: HealingEventKind, reason_code: str) -> bool:
            try:
                self._ledger.append(HealingEvent(
                    tenant_id=run.tenant_id, event_id=uuid4(), run_id=run.run_id, attempt_id=attempt_id, event_kind=kind,
                    action_kind=action, target_key=target_key, reason_code=reason_code, actor=HealingActor.LOOP,
                    occurred_at=run.now))
            except Exception:  # noqa: BLE001
                run.stop("ledger_write_failed")
                return False
            return True

        if not self._holds_lock(run):
            return HealingOutcomeStatus.SKIPPED, "run_stopped"
        if not record(HealingEventKind.STARTED, reason_code):
            return HealingOutcomeStatus.SKIPPED, "started_not_recorded"
        status, reason_code = self._execute(run.tenant_id, action, target_key)
        if not self._holds_lock(run):
            # Another run may be at work by now, and a success recorded here would clear the failures it records.
            return HealingOutcomeStatus.FAILED, "run_lock_lost"
        record(HealingEventKind(status.value), reason_code)
        return status, reason_code

    def _execute(self, tenant_id: str, action: HealingActionKind, target_key: str) -> tuple[HealingOutcomeStatus, str]:
        executor = self._executors[action]
        try:
            executor.execute(tenant_id, target_key)
        except TargetChangedError:
            return HealingOutcomeStatus.SKIPPED, "target_changed"
        except Exception:  # noqa: BLE001
            return HealingOutcomeStatus.FAILED, "execute_failed"
        try:
            verified = executor.verify(tenant_id, target_key) is True
        except Exception:  # noqa: BLE001
            verified = False
        return (_SUCCESS[action], "verified") if verified else (HealingOutcomeStatus.FAILED, "verify_failed")

    def _holds_lock(self, run: _Run) -> bool:
        try:
            held = self._ledger.holds_run_lock(run.tenant_id) is True
        except Exception:  # noqa: BLE001
            held = False
        if not held:
            run.stop("run_lock_lost")
        return held


def _look(probe: HealthProbePort, tenant_id: str) -> HealthProbeResult:
    """What is not a valid answer counts as none: the probe could not look."""
    try:
        answer = probe.probe(tenant_id)
        if isinstance(answer, HealthProbeResult):
            found = HealthProbeResult.model_validate(answer)  # model_copy skips validation
            if found.status is ProbeStatus.ANOMALOUS or (found.status is ProbeStatus.OK and not found.truncated):
                return found
    except Exception:  # noqa: BLE001, S110 - the answer below says it
        pass
    return HealthProbeResult(probe=probe.name, status=ProbeStatus.UNAVAILABLE, anomalies=())


def _is_allowed(plan: HealingPlan, run: _Run, breakers: _Breakers, now: datetime) -> bool:
    """Checked apart from plan_healing, so that a mistake there does not reach an executor."""
    found: list[Anomaly] = [anomaly for probe in run.probes for anomaly in probe.anomalies]
    if (plan.run_id, plan.tenant_id) != (run.run_id, run.tenant_id):
        return False
    if Counter(decision.anomaly for decision in plan.decisions) != Counter(found):
        return False
    counts = Counter(automatic_action(anomaly.kind) for anomaly in found)
    cut = {automatic_action(anomaly.kind) for probe in run.probes if probe.truncated for anomaly in probe.anomalies}
    for decision in plan.decisions:
        if decision.verdict is not HealingVerdict.HEAL:
            continue
        action = decision.action
        if action is None or action is not automatic_action(decision.anomaly.kind):
            return False
        if action in cut or counts[action] > DEFAULT_BLAST_RADIUS_LIMITS[action]:
            return False
        breaker = breakers.get((action, decision.anomaly.target_key))
        if breaker and (breaker.open or (breaker.retry_after and now < breaker.retry_after)):
            return False
    return True
