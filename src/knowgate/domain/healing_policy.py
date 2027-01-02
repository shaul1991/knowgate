"""Rules of self-healing: which anomaly may be healed, when to wait, and when to leave it to a person.

Pure functions. The caller passes the events of one tenant and the time.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime, timedelta
from uuid import UUID

from knowgate.domain.healing import (
    AUTOMATIC_ACTIONS,
    Anomaly,
    AnomalyKind,
    CircuitBreakerState,
    HealingActionKind,
    HealingDecision,
    HealingEvent,
    HealingEventKind,
    HealingMode,
    HealingPlan,
    HealingVerdict,
    HealthProbeResult,
)
from knowgate.domain.knowledge_engine import to_utc

DEFAULT_BLAST_RADIUS_LIMITS: Mapping[HealingActionKind, int] = {
    HealingActionKind.QUARANTINE_STALE_RESERVATION: 5,
    HealingActionKind.BACKFILL_LEDGER_DOCUMENTS: 50,
}
_COOLDOWNS = {1: timedelta(hours=1), 2: timedelta(hours=4)}  # by consecutive failures
FAILURES_TO_OPEN = 3
CHRONIC_WINDOW = timedelta(days=7)
_CHRONIC_DAYS = 3
_SUCCESSES = frozenset({HealingEventKind.HEALED, HealingEventKind.CONTAINED})
_ENDS = _SUCCESSES | {HealingEventKind.FAILED, HealingEventKind.SKIPPED}


def automatic_action(kind: AnomalyKind) -> HealingActionKind | None:
    """What may be done about it without a person; None if nothing may."""
    return AUTOMATIC_ACTIONS.get(kind)


def compute_circuit_breaker_states(
    events: Iterable[HealingEvent], *, now: datetime,
) -> dict[tuple[HealingActionKind, str], CircuitBreakerState]:
    """The breaker of every action and target that has events, in whatever order the events come.

    An attempt that started and never ended counts as a failure, so call this while holding the run lock: otherwise
    an attempt that is still running counts too. A retry_after in the past stays; plan_healing compares it.
    Events of more than one tenant are refused, because one tenant's reset would hide the failures of another.
    """
    events, now = tuple(events), to_utc(now)  # an iterator can be read only once
    if len({event.tenant_id for event in events}) > 1:
        raise ValueError("the events must belong to one tenant")
    by_target: defaultdict[tuple[HealingActionKind, str], list[HealingEvent]] = defaultdict(list)
    for event in events:
        by_target[event.action_kind, event.target_key].append(event)
    return {key: _breaker_state(*key, own, now) for key, own in by_target.items()}


def _breaker_state(
    action: HealingActionKind, target_key: str, events: list[HealingEvent], now: datetime,
) -> CircuitBreakerState:
    ended = {event.attempt_id for event in events if event.event_kind in _ENDS}

    def failed(event: HealingEvent) -> bool:
        return event.event_kind is HealingEventKind.FAILED or (
            event.event_kind is HealingEventKind.STARTED and event.attempt_id not in ended)

    def clears(event: HealingEvent, failures: int) -> bool:
        if event.occurred_at > now:  # a clock that ran ahead must not hide failures; those count at any time
            return False
        return event.event_kind is HealingEventKind.BREAKER_RESET or (
            event.event_kind in _SUCCESSES and failures < FAILURES_TO_OPEN)  # only the owner closes an open breaker

    failures, last_failure = 0, None
    # At the same time a failure comes last, so that the order of the input cannot hide it.
    for event in sorted(events, key=lambda event: (event.occurred_at, failed(event))):
        if failed(event):
            failures, last_failure = failures + 1, event.occurred_at
        elif clears(event, failures):
            failures, last_failure = 0, None
    return breaker_from_failures(action, target_key, failures, last_failure)


def breaker_from_failures(
    action: HealingActionKind, target_key: str, failures: int, last_failure: datetime | None,
) -> CircuitBreakerState:
    """Use the same cooldown for a replayed history and for a streak counted by the database."""
    wait = _COOLDOWNS.get(failures)
    return CircuitBreakerState(
        action=action, target_key=target_key, consecutive_failures=failures, open=failures >= FAILURES_TO_OPEN,
        retry_after=to_utc(last_failure) + wait if last_failure and wait else None)


def detect_chronic_recurrence(events: Sequence[HealingEvent], *, now: datetime) -> frozenset[HealingActionKind]:
    """Actions that succeeded on three UTC days of the last seven: a hint at a root cause, not a reason to stop."""
    now = to_utc(now)
    days: defaultdict[HealingActionKind, set[date]] = defaultdict(set)
    for event in events:
        if event.event_kind in _SUCCESSES and now - CHRONIC_WINDOW <= event.occurred_at <= now:
            days[event.action_kind].add(event.occurred_at.date())
    return frozenset(action for action, found in days.items() if len(found) >= _CHRONIC_DAYS)


def plan_healing(
    *, run_id: UUID, tenant_id: str, mode: HealingMode, probes: Iterable[HealthProbeResult],
    breakers: Mapping[tuple[HealingActionKind, str], CircuitBreakerState], now: datetime,
) -> HealingPlan:
    """One decision for each anomaly, in the order given; none while the mode is off.

    observe and heal get the same plan: whether anything is written is up to the caller. The plan does not show that a
    probe was unavailable, so the caller has to look at the status of the probes too.
    """
    probes, now = tuple(probes), to_utc(now)  # an iterator can be read only once
    if mode is HealingMode.OFF:
        return HealingPlan(run_id=run_id, tenant_id=tenant_id, decisions=())
    # Blocked and waiting targets count too: they are broken as well. A truncated list hides the real number.
    counts: Counter[HealingActionKind] = Counter()
    truncated: set[HealingActionKind] = set()
    for probe in probes:
        actions = [AUTOMATIC_ACTIONS[anomaly.kind] for anomaly in probe.anomalies if anomaly.kind in AUTOMATIC_ACTIONS]
        counts.update(actions)
        if probe.truncated:
            truncated.update(actions)
    exceeded = truncated | {action for action, count in counts.items() if count > DEFAULT_BLAST_RADIUS_LIMITS[action]}
    return HealingPlan(run_id=run_id, tenant_id=tenant_id, decisions=tuple(
        _decide(anomaly, exceeded, breakers, now) for probe in probes for anomaly in probe.anomalies))


def _decide(
    anomaly: Anomaly, exceeded: set[HealingActionKind],
    breakers: Mapping[tuple[HealingActionKind, str], CircuitBreakerState], now: datetime,
) -> HealingDecision:
    def decision(verdict: HealingVerdict, reason_code: str, action: HealingActionKind | None = None) -> HealingDecision:
        return HealingDecision(anomaly=anomaly, verdict=verdict, action=action, reason_code=reason_code)

    action = automatic_action(anomaly.kind)
    if action is None:
        return decision(HealingVerdict.ESCALATE, "no_automatic_action")
    if action in exceeded:
        return decision(HealingVerdict.ESCALATE, "blast_radius_exceeded")
    breaker = breakers.get((action, anomaly.target_key))
    if breaker and breaker.open:
        return decision(HealingVerdict.BLOCKED, "circuit_breaker_open", action)
    if breaker and breaker.retry_after and now < breaker.retry_after:
        return decision(HealingVerdict.COOLDOWN, "cooldown_active", action)
    return decision(HealingVerdict.HEAL, "action_allowed", action)
