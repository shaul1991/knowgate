"""What the owner may read of the healing ledger while runs go on. It only reads, and it takes no lock.

Without the lock nobody can tell an attempt that is still running from one that died. Both count as failures, as in
compute_circuit_breaker_states, and `unfinished_attempts` says how many of the failures that may be. The errors of the
database reach the caller as they are; they can quote a row, so the caller must not show them.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from psycopg import Cursor
from pydantic import BaseModel, ConfigDict, TypeAdapter

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    CircuitBreakerState,
    HealingActionKind,
    HealingEvent,
    HealingEventKind,
    TargetKey,
)
from knowgate.domain.healing_policy import (
    CHRONIC_WINDOW,
    FAILURES_TO_OPEN,
    breaker_from_failures,
    detect_chronic_recurrence,
)
from knowgate.domain.metabolism import Count, Moment

# Without the note: the words of the owner stay in the database.
_COLUMNS = ", ".join(name for name in HealingEvent.model_fields if name != "note")
_SUCCESSES = [HealingEventKind.HEALED, HealingEventKind.CONTAINED]
_ENDS = [*_SUCCESSES, HealingEventKind.FAILED, HealingEventKind.SKIPPED]
_TARGET_KEY = TypeAdapter(TargetKey, config=ConfigDict(hide_input_in_errors=True))

# Match each start to ends in its own target, even when the last reset falls between them.
# RANGE includes successes at the same time as a failure, so that failure begins the next streak.
# Once a streak opens the breaker, all later failures count, even across successes.
_FAILED_TARGETS = """
WITH timeline AS (
    SELECT action_kind, target_key, occurred_at, event_kind,
           event_kind = %(failed)s OR (event_kind = %(started)s AND NOT bool_or(event_kind = ANY(%(ends)s))
               OVER (PARTITION BY action_kind, target_key, attempt_id)) AS failed,
           max(occurred_at) FILTER (WHERE event_kind = %(reset)s AND occurred_at <= %(now)s) OVER target AS reset_at,
           count(*) FILTER (WHERE event_kind = ANY(%(successes)s) AND occurred_at <= %(now)s)
               OVER (target ORDER BY occurred_at RANGE UNBOUNDED PRECEDING) AS streak
    FROM public.healing_events WHERE tenant_id = %(tenant)s
    WINDOW target AS (PARTITION BY action_kind, target_key)),
attempts AS (
    SELECT *, failed AND (reset_at IS NULL OR occurred_at >= reset_at) AS counts
    FROM timeline),
streaks AS (
    SELECT action_kind, target_key, streak, bool_or(failed) AS had_failure,
           count(*) FILTER (WHERE counts) AS failures,
           count(*) FILTER (WHERE counts AND event_kind = %(started)s) AS unfinished,
           max(occurred_at) FILTER (WHERE counts) AS last_failure
    FROM attempts
    GROUP BY action_kind, target_key, streak),
retained AS (
    SELECT *, bool_or(had_failure) OVER target AS ever_failed,
           min(streak) FILTER (WHERE failures >= %(threshold)s) OVER target AS first_open,
           max(streak) OVER target AS latest
    FROM streaks WINDOW target AS (PARTITION BY action_kind, target_key))
SELECT action_kind, target_key, sum(failures)::bigint AS failures, sum(unfinished)::bigint AS unfinished,
       max(last_failure) AS last_failure
FROM retained WHERE ever_failed AND streak >= coalesce(first_open, latest)
GROUP BY action_kind, target_key"""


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
        """`max_events` limits targets with outstanding failures. Never return a partial set."""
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
            # The snapshot is already fixed. Read its clock once for both resets and chronic recurrence.
            # Fetch both extremes so an out-of-range timestamp cannot disappear into an aggregate.
            times = cur.execute(
                """SELECT clock_timestamp() AS now, min(occurred_at) AS first, max(occurred_at) AS last
                   FROM public.healing_events WHERE tenant_id = %s""", (tenant_id,)).fetchone()
            failed_targets = self._failed_targets(cur, tenant_id, times["now"])
            successes = cur.execute(  # one for each action and UTC day is enough for detect_chronic_recurrence
                f"""SELECT DISTINCT ON (action_kind, (occurred_at AT TIME ZONE 'UTC')::date) {_COLUMNS}
                    FROM public.healing_events
                    WHERE tenant_id = %s AND event_kind = ANY(%s) AND occurred_at BETWEEN %s AND %s
                    ORDER BY action_kind, (occurred_at AT TIME ZONE 'UTC')::date""",
                (tenant_id, _SUCCESSES, times["now"] - CHRONIC_WINDOW, times["now"])).fetchall()
        return HealingOverview(
            evaluated_at=times["now"], last_event_at=times["last"],
            failed_targets=failed_targets,
            chronic_actions=detect_chronic_recurrence([_event(row) for row in successes], now=times["now"]))

    def _failed_targets(self, cur: Cursor[Any], tenant_id: str, now: datetime) -> tuple[FailedTarget, ...]:
        # A reset or success clears the count, not the obligation to validate the key. Stream
        # one row per previously failed target in this snapshot, retaining only outstanding ones.
        targets = []
        with cur.connection.cursor(name="healing_targets") as reader:
            reader.itersize = 256
            reader.execute(_FAILED_TARGETS, {
                "tenant": tenant_id, "now": now, "failed": HealingEventKind.FAILED,
                "started": HealingEventKind.STARTED, "reset": HealingEventKind.BREAKER_RESET, "ends": _ENDS,
                "successes": _SUCCESSES, "threshold": FAILURES_TO_OPEN,
            })
            for row in reader:
                key = _TARGET_KEY.validate_python(row["target_key"])
                if not row["failures"]:
                    continue
                if len(targets) >= self._max_events:
                    raise RuntimeError("too many targets with outstanding failures")
                targets.append(FailedTarget(
                    breaker=breaker_from_failures(HealingActionKind(row["action_kind"]), key, row["failures"], row["last_failure"]),
                    unfinished_attempts=row["unfinished"]))
        return tuple(targets)

    def events(self, tenant_id: str, *, limit: int, before: tuple[datetime, UUID] | None = None) -> tuple[HealingEvent, ...]:
        """The newest first, without their notes. `before` is the time and id of the last event of the page before."""
        older = "" if before is None else "AND (occurred_at, event_id) < (%s, %s)"
        with self._reading(tenant_id) as cur:
            rows = cur.execute(
                f"""SELECT {_COLUMNS} FROM public.healing_events WHERE tenant_id = %s {older}
                    ORDER BY occurred_at DESC, event_id DESC LIMIT %s""", (tenant_id, *(before or ()), limit)).fetchall()
        return tuple(_event(row) for row in rows)


def _event(row: dict[str, Any]) -> HealingEvent:
    return HealingEvent.model_validate(row, strict=False)  # the enums are stored as text
