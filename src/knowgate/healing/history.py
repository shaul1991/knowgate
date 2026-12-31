"""What the owner may read of the healing ledger while runs go on. It only reads, and it takes no lock.

Without the lock nobody can tell an attempt that is still running from one that died. Both count as failures, as in
compute_circuit_breaker_states, and `unfinished_attempts` says how many of the failures that may be. The errors of the
database reach the caller as they are; they can quote a row, so the caller must not show them.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from psycopg import Cursor
from pydantic import BaseModel, ConfigDict

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    CircuitBreakerState,
    HealingActionKind,
    HealingEvent,
    HealingEventKind,
)
from knowgate.domain.healing_policy import (
    CHRONIC_WINDOW,
    compute_circuit_breaker_states,
    detect_chronic_recurrence,
)
from knowgate.domain.metabolism import Count, Moment

# Without the note: the words of the owner stay in the database.
_COLUMNS = ", ".join(name for name in HealingEvent.model_fields if name != "note")
_SUCCESSES = [HealingEventKind.HEALED, HealingEventKind.CONTAINED]
_ENDS = [*_SUCCESSES, HealingEventKind.FAILED, HealingEventKind.SKIPPED]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)


class FailedTarget(_Frozen):
    breaker: CircuitBreakerState
    unfinished_attempts: Count  # of its consecutive failures, those without an end: they may still be running


class HealingOverview(_Frozen):
    evaluated_at: Moment
    last_event_at: Moment | None
    failed_targets: tuple[FailedTarget, ...]  # every one with failures that no success or reset has cleared
    chronic_actions: frozenset[HealingActionKind]


class PostgresHealingHistory:
    """One connection for each call. A statement that takes longer than `statement_timeout` fails."""

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta = timedelta(seconds=5),
                 max_events: int = 10_000) -> None:
        """`max_events`: of the targets that ever failed. More is an error, because a part could hide a failure."""
        self._repo, self._timeout_ms, self._max_events = repo, statement_timeout // timedelta(milliseconds=1), max_events

    @contextmanager
    def _reading(self, tenant_id: str) -> Iterator[Cursor[Any]]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():  # row security would answer with no events
            raise ValueError("tenant_id is required")
        with self._repo._connect() as conn, conn.cursor() as cur:
            # One snapshot: an attempt that ends between two statements would otherwise be there in one and not in the other.
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = {self._timeout_ms:d}")
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield cur

    def overview(self, tenant_id: str) -> HealingOverview:
        with self._reading(tenant_id) as cur:
            # The end of an attempt counts only for the target it names, as in compute_circuit_breaker_states.
            rows = cur.execute(
                f"""SELECT {_COLUMNS} FROM public.healing_events
                    WHERE tenant_id = %(tenant)s AND (action_kind, target_key) IN (
                        SELECT action_kind, target_key FROM public.healing_events WHERE tenant_id = %(tenant)s
                        GROUP BY action_kind, target_key, attempt_id
                        HAVING bool_or(event_kind = %(failed)s)
                            OR (bool_or(event_kind = %(started)s) AND NOT bool_or(event_kind = ANY(%(ends)s))))
                    LIMIT %(most)s""",
                {"tenant": tenant_id, "failed": HealingEventKind.FAILED, "started": HealingEventKind.STARTED,
                 "ends": _ENDS, "most": self._max_events + 1}).fetchall()
            if len(rows) > self._max_events:
                raise RuntimeError("the targets that failed have too many events to read")
            # The clock is read after the events, so that none of them lies in the future.
            times = cur.execute(
                """SELECT clock_timestamp() AS now, (SELECT max(occurred_at) FROM public.healing_events
                       WHERE tenant_id = %s) AS last""", (tenant_id,)).fetchone()
            successes = cur.execute(  # one for each action and UTC day is enough for detect_chronic_recurrence
                f"""SELECT DISTINCT ON (action_kind, (occurred_at AT TIME ZONE 'UTC')::date) {_COLUMNS}
                    FROM public.healing_events
                    WHERE tenant_id = %s AND event_kind = ANY(%s) AND occurred_at BETWEEN %s AND %s
                    ORDER BY action_kind, (occurred_at AT TIME ZONE 'UTC')::date""",
                (tenant_id, _SUCCESSES, times["now"] - CHRONIC_WINDOW, times["now"])).fetchall()
        return HealingOverview(
            evaluated_at=times["now"], last_event_at=times["last"],
            failed_targets=_failed_targets([_event(row) for row in rows], times["now"]),
            chronic_actions=detect_chronic_recurrence([_event(row) for row in successes], now=times["now"]))

    def events(self, tenant_id: str, *, limit: int, before: tuple[datetime, UUID] | None = None) -> tuple[HealingEvent, ...]:
        """The newest first, without their notes. `before` is the time and id of the last event of the page before."""
        older = "" if before is None else "AND (occurred_at, event_id) < (%s, %s)"
        with self._reading(tenant_id) as cur:
            rows = cur.execute(
                f"""SELECT {_COLUMNS} FROM public.healing_events WHERE tenant_id = %s {older}
                    ORDER BY occurred_at DESC, event_id DESC LIMIT %s""", (tenant_id, *(before or ()), limit)).fetchall()
        return tuple(_event(row) for row in rows)


def _failed_targets(events: list[HealingEvent], now: datetime) -> tuple[FailedTarget, ...]:
    by_target: defaultdict[tuple[HealingActionKind, str], list[HealingEvent]] = defaultdict(list)
    for event in events:
        by_target[event.action_kind, event.target_key].append(event)

    def unfinished(own: list[HealingEvent], failures: int) -> int:
        ended = {event.attempt_id for event in own if event.event_kind in _ENDS}
        failed = sorted((event for event in own if event.event_kind is HealingEventKind.FAILED or (
            event.event_kind is HealingEventKind.STARTED and event.attempt_id not in ended)), key=lambda event: event.occurred_at)
        return sum(event.event_kind is HealingEventKind.STARTED for event in failed[-failures:])

    return tuple(
        FailedTarget(breaker=breaker, unfinished_attempts=unfinished(by_target[key], breaker.consecutive_failures))
        for key, breaker in compute_circuit_breaker_states(events, now=now).items() if breaker.consecutive_failures)


def _event(row: dict[str, Any]) -> HealingEvent:
    return HealingEvent.model_validate(row, strict=False)  # the enums are stored as text
