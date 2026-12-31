"""PostgreSQL ledger of self-healing (db/migrations/050_healing_ledger.sql).

The database sets the time of every event. Its errors reach the caller as they are: an empty answer would look like a
target that never failed. Only the code keeps the loop from resetting a breaker: the loop and the owner share one
database role, so SQL run as that role can write a reset.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import psycopg
from psycopg import Cursor
from pydantic import TypeAdapter, ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    CircuitBreakerState,
    HealingActionKind,
    HealingActor,
    HealingEvent,
    HealingEventKind,
)
from knowgate.domain.healing_policy import (
    CHRONIC_WINDOW,
    compute_circuit_breaker_states,
    detect_chronic_recurrence,
)
from knowgate.improve.types import Reason

_TIME_IS_SET_BY_THE_DATABASE = datetime(1970, 1, 1, tzinfo=UTC)  # the model needs a time before there is one
_COLUMNS = ", ".join(HealingEvent.model_fields)  # not *: a column that a later version adds must not stop this one


class PostgresHealingLedger:
    """A HealingLedgerPort. It needs two connections during a run: one holds the lock, one does the work.

    A statement that takes longer than `statement_timeout` fails and rolls back. Otherwise one locked table would keep
    the run lock taken, and with it every later run out.
    """

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        self._repo, self._timeout_ms = repo, statement_timeout // timedelta(milliseconds=1)
        self._locks: dict[str, Cursor[Any]] = {}  # of the run locks that this object holds, by tenant

    @contextmanager
    def _cursor(self) -> Iterator[Cursor[Any]]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = {self._timeout_ms:d}")
            yield cur

    @contextmanager
    def _transaction(self, tenant_id: str) -> Iterator[Cursor[Any]]:
        _require(tenant_id)
        with self._cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield cur

    @contextmanager
    def run_lock(self, tenant_id: str) -> Iterator[bool]:
        """Yields False at once if another run of the tenant holds the lock. It ends with its transaction.

        That is also its limit. If the session of the lock ends, another run can take the lock while this one goes on.
        Ask holds_run_lock before each step that needs it. What happens between that answer and the end of the step is
        not protected, so an executor has to be safe without this lock.
        """
        _require(tenant_id)
        with self._cursor() as cur:
            # The transaction is open for the whole run. A snapshot in it would keep VACUUM from removing dead rows, in
            # every table. Under repeatable read it would stay; under read committed it goes with the next statement.
            cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            locked = cur.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS locked",
                                 (f"knowgate.healing.run:{tenant_id}",)).fetchone()["locked"]
            cur.execute("SELECT 1")  # without parameters: with some, its portal would hold a snapshot again
            if not locked:
                yield False
                return
            self._locks[tenant_id] = cur
            try:
                yield True
            finally:
                self._locks.pop(tenant_id, None)

    def holds_run_lock(self, tenant_id: str) -> bool:
        """Whether this object still holds the lock. It asks the session that took it: in pg_locks, the lock of another
        run looks the same. If the network drops packets in silence, the answer can take long."""
        cur = self._locks.get(tenant_id)
        if cur is None:
            return False
        try:
            cur.execute("SELECT 1")
        except psycopg.Error:
            return False
        return True

    def database_time(self) -> datetime:
        with self._cursor() as cur:
            return cur.execute("SELECT clock_timestamp() AS at").fetchone()["at"]

    def breakers(self, tenant_id: str) -> Mapping[tuple[HealingActionKind, str], CircuitBreakerState]:
        """From every event of the tenant: a limit would forget failures. An event that cannot be read is an error.

        Call it while holding the run lock, or an attempt that is still running counts as a failure.
        """
        with self._transaction(tenant_id) as cur:
            rows = cur.execute(f"SELECT {_COLUMNS} FROM public.healing_events WHERE tenant_id = %s",
                               (tenant_id,)).fetchall()
            # Read after the events, so that none of them lies in the future.
            now = cur.execute("SELECT clock_timestamp() AS at").fetchone()["at"]
        return compute_circuit_breaker_states(map(_event, rows), now=now)

    def chronic_actions(self, tenant_id: str) -> frozenset[HealingActionKind]:
        """Actions that keep succeeding, by detect_chronic_recurrence. It reads only the successes of its window."""
        with self._transaction(tenant_id) as cur:
            rows = cur.execute(
                f"""SELECT {_COLUMNS} FROM public.healing_events WHERE tenant_id = %s AND event_kind IN (%s, %s)
                       AND occurred_at >= clock_timestamp() - make_interval(secs => %s)""",
                (tenant_id, HealingEventKind.HEALED, HealingEventKind.CONTAINED, CHRONIC_WINDOW.total_seconds())).fetchall()
            now = cur.execute("SELECT clock_timestamp() AS at").fetchone()["at"]
        return detect_chronic_recurrence([_event(row) for row in rows], now=now)

    def append(self, event: HealingEvent) -> None:
        """Committed when it returns. The event's own occurred_at is not used, and a reset is refused."""
        event = HealingEvent.model_validate(event)  # model_copy skips validation
        if event.event_kind is HealingEventKind.BREAKER_RESET:
            raise ValueError("only reset_breaker records a reset")
        self._insert(event)

    def reset_breaker(self, tenant_id: str, action: HealingActionKind, target_key: str, *, reason: str) -> HealingEvent:
        """For the owner, and so not part of the port. The caller makes sure that it is the owner who asks.

        The reason follows the rule of `budget resolve` and is stored trimmed. No event is ever removed.
        """
        try:
            reason = TypeAdapter(Reason).validate_python(reason, strict=True)
        except ValidationError:  # not chained: it holds the text, which may be a secret
            raise ValueError("a reset needs a reason: one line of 1 to 500 visible characters without a secret") from None
        return self._insert(HealingEvent(
            tenant_id=tenant_id, event_id=uuid4(), run_id=uuid4(), attempt_id=uuid4(),
            event_kind=HealingEventKind.BREAKER_RESET, action_kind=action, target_key=target_key,
            reason_code="owner_reset", actor=HealingActor.OWNER, note=reason, occurred_at=_TIME_IS_SET_BY_THE_DATABASE))

    def _insert(self, event: HealingEvent) -> HealingEvent:
        with self._transaction(event.tenant_id) as cur:
            return _event(cur.execute(
                f"""INSERT INTO public.healing_events (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind,
                       target_key, reason_code, actor, note)
                   VALUES (%(tenant_id)s, %(event_id)s, %(run_id)s, %(attempt_id)s, %(event_kind)s, %(action_kind)s,
                       %(target_key)s, %(reason_code)s, %(actor)s, %(note)s)
                   RETURNING {_COLUMNS}""", event.model_dump()).fetchone())


def _require(tenant_id: str) -> None:
    if not isinstance(tenant_id, str) or not tenant_id.strip():  # row security would answer with no events
        raise ValueError("tenant_id is required")


def _event(row: dict[str, Any]) -> HealingEvent:
    return HealingEvent.model_validate(row, strict=False)  # the enums are stored as text
