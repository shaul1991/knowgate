"""Monthly KRW limit for paid model calls, checked before a call is made. Every unclear case means no call.

The caller reserves the most a call can cost, makes the call only if `may_call` is true, then settles the real cost:

    held = guard.reserve(request)      # raises BudgetDeniedError: do not call
    guard.settle(held.reservation_id, cost)  # cost=None when the result is unclear, also after a timeout
    guard.release(held.reservation_id)       # only when the call was never started
    guard.resolve_unsettled(reservation_id, cost, reason=...)  # the owner looked up what an unclear call cost

If the process died in between, the reservation stays pending, and after an hour it blocks every call. Nobody but the
owner knows the cost, so all that can be done without them is to mark it as unclear, which keeps the calls blocked:

    guard.quarantine_stale_pending(reservation_id)

The rules are in MonthlyBudgetGuard. A store only keeps rows and runs one transaction at a time for a tenant.
Every caller of one API key has to use the same tenant and store, or each of them gets a limit of its own.
An approval_id is only checked for presence, and a monthly approval only for whether it fits the request: the host has
to verify both against what the owner approved before it reserves.
db/migrations/043_paid_call_reservations.sql creates the table of PostgresBudgetStore; without it every reservation is
refused. Without the columns of 046 only manual calls of the general scope are possible.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, datetime, timedelta
from decimal import ROUND_FLOOR, Decimal
from typing import TYPE_CHECKING, Any, Protocol
from uuid import uuid4

from pydantic import TypeAdapter, ValidationError

from knowgate.domain.budget import (
    _CONTEXT,
    METABOLISM_DEFAULT_MONTHLY_CAP_KRW,
    MONTHLY_CAP_KRW,
    ApprovalRequiredError,
    AutomatedPaidCallDeniedError,
    BudgetDeniedError,
    BudgetError,
    BudgetReservation,
    BudgetReservationRequest,
    BudgetScope,
    BudgetStatus,
    BudgetTotals,
    BudgetUnavailableError,
    EstimateUnknownError,
    MonthlyCapExceededError,
    MonthlyPreApproval,
    RequestConflictError,
    ReservationStateError,
    ReservationStatus,
    Total,
    UnsettledReservationError,
    _Frozen,
    _krw,
    _micro,
    _rounded_up,
    kst_month_key,
    max_cost_krw,
)
from knowgate.improve.types import Count, Reason, to_utc

if TYPE_CHECKING:
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

# A released reservation can still be settled: if the call was made after all, its cost must not get lost.
_NEXT = {
    ReservationStatus.PENDING: frozenset(ReservationStatus) - {ReservationStatus.PENDING},
    ReservationStatus.UNSETTLED_UNKNOWN: frozenset({ReservationStatus.SETTLED}),
    ReservationStatus.RELEASED: frozenset({ReservationStatus.SETTLED, ReservationStatus.UNSETTLED_UNKNOWN}),
    ReservationStatus.SETTLED: frozenset(),
}


class BudgetLedger(Protocol):
    """The rows of one tenant inside one transaction."""

    def now(self) -> datetime: ...
    def by_request(self, request_id: str) -> BudgetReservation | None: ...
    def get(self, reservation_id: str) -> BudgetReservation | None: ...
    def totals(self, month_key: str, *, budget_scope: BudgetScope | None = None) -> BudgetTotals: ...
    def blocking(self, stale_before: datetime, *, limit: int, with_unknown: bool) -> Sequence[BudgetReservation]:
        """One read: what is pending since before that time, the oldest first, then what is unsettled_unknown."""

    def save(self, reservation: BudgetReservation) -> None: ...

    def quarantine_by_owner(self, pending: BudgetReservation) -> None:
        """Change the pending row and record the time together, or fail the transaction."""


class BudgetStore(Protocol):
    def transaction(self, tenant_id: str) -> AbstractContextManager[BudgetLedger]:
        """Wait for all other transactions of the tenant, then commit on a normal exit and roll back on an error."""

    def reading(self, tenant_id: str) -> AbstractContextManager[BudgetLedger]:
        """Only to look. It does not wait for the transactions of the tenant and gives up after a short time."""


def _cap_micro(name: str, cap: object, highest: Decimal) -> int:
    if not isinstance(cap, Decimal) or not cap.is_finite() or not 0 <= cap <= highest:
        raise ValueError(f"{name} must be a Decimal from 0 to {highest}")
    return _micro(cap.quantize(Decimal("0.000001"), ROUND_FLOOR, _CONTEXT))  # never up


def checked_resolution(reservation_id: str, actual_krw: Decimal, reason: str | None) -> tuple[Decimal, str | None]:
    """The amount as it is stored and the trimmed reason. ValueError, without the given text, if one is not valid."""
    if not isinstance(reservation_id, str) or not reservation_id.strip():
        raise ValueError("the reservation_id is blank")
    amount = _rounded_up(actual_krw)
    if amount is None or amount >= 10**12:  # rounding can reach the limit of the column
        raise ValueError("actual_krw must be a Decimal from 0 to below 10^12")
    if reason is None:
        if amount == 0:
            raise ValueError("an amount of 0 needs a reason, such as the invoice that shows it")
        return amount, None
    try:
        return amount, TypeAdapter(Reason).validate_python(reason, strict=True)
    except ValidationError:  # not chained: it holds the text, which may be a secret
        raise ValueError("the reason must be one line of 1 to 500 visible characters without a secret") from None


class MonthlyBudgetGuard:
    """Decides on every paid call of one tenant. Another tenant is refused, as it would have a limit of its own."""

    def __init__(self, store: BudgetStore, tenant_id: str, *, monthly_cap_krw: Decimal = MONTHLY_CAP_KRW,
                 metabolism_cap_krw: Decimal | None = None, pending_timeout: timedelta = timedelta(hours=1),
                 record_owner_quarantine: bool = False) -> None:
        self._store, self._tenant_id = store, tenant_id
        self._cap = _cap_micro("monthly_cap_krw", monthly_cap_krw, MONTHLY_CAP_KRW)
        if metabolism_cap_krw is None:
            metabolism_cap_krw = min(monthly_cap_krw, METABOLISM_DEFAULT_MONTHLY_CAP_KRW)
        self._metabolism_cap = _cap_micro("metabolism_cap_krw", metabolism_cap_krw, monthly_cap_krw)
        self._pending_timeout = pending_timeout  # after this a pending call counts as unclear: its process is gone
        self._record_owner_quarantine = record_owner_quarantine

    @contextmanager
    def _transaction(
        self, begin: Callable[[str], AbstractContextManager[BudgetLedger]] | None = None,
    ) -> Iterator[BudgetLedger]:
        try:
            with (begin or self._store.transaction)(self._tenant_id) as ledger:
                yield ledger
        except BudgetError:
            raise
        except Exception as exc:
            raise BudgetUnavailableError("the budget store failed") from exc

    def _snapshot(self, ledger: BudgetLedger, now: datetime) -> BudgetStatus:
        month = kst_month_key(now)
        totals = BudgetTotals.model_validate(ledger.totals(month).model_dump())
        oldest = totals.oldest_pending_at
        left = self._cap - _micro(totals.actual_spent_krw) - _micro(totals.held_krw)
        return BudgetStatus(
            month_key=month, monthly_cap_krw=_krw(self._cap), actual_spent_krw=totals.actual_spent_krw,
            held_krw=totals.held_krw, remaining_krw=_krw(max(left, 0)),
            has_unsettled=totals.unknown_count > 0 or (oldest is not None and now - oldest > self._pending_timeout))

    def _metabolism_left(self, ledger: BudgetLedger, month: str, approval: MonthlyPreApproval | None) -> int:
        used = BudgetTotals.model_validate(ledger.totals(month, budget_scope=BudgetScope.METABOLISM).model_dump())
        cap = self._metabolism_cap if approval is None else min(self._metabolism_cap, _micro(approval.cap_krw))
        return max(cap - _micro(used.actual_spent_krw) - _micro(used.held_krw), 0)

    def snapshot(self) -> BudgetStatus:
        with self._transaction() as ledger:
            return self._snapshot(ledger, to_utc(ledger.now()))

    def list_blocking(self, *, limit: int) -> tuple[Sequence[BudgetReservation], datetime]:
        """The reservations for which reserve() refuses every call, and the time of the store when it looked.

        What is pending for too long comes first, so that a limit never hides it behind what is unsettled_unknown.
        """
        return self._blocking(limit, with_unknown=True)

    def list_stale_pending(self, *, limit: int) -> Sequence[BudgetReservation]:
        """The oldest first."""
        return self._blocking(limit, with_unknown=False)[0]

    def _blocking(self, limit: int, *, with_unknown: bool) -> tuple[Sequence[BudgetReservation], datetime]:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        with self._transaction(self._store.reading) as ledger:
            now = to_utc(ledger.now())
            return ledger.blocking(now - self._pending_timeout, limit=limit, with_unknown=with_unknown), now

    def reserve(self, request: BudgetReservationRequest) -> BudgetReservation:
        automatic = getattr(request, "is_automatic", None)
        if automatic is not False and (
                automatic is not True or getattr(request, "budget_scope", None) is not BudgetScope.METABOLISM):
            raise AutomatedPaidCallDeniedError("automatic work makes no paid model call")
        try:  # model_construct() and model_copy() skip validation
            fields = {name: getattr(request, name) for name in BudgetReservationRequest.model_fields}
            request = BudgetReservationRequest.model_validate(fields)
        except (AttributeError, ValidationError) as exc:
            raise EstimateUnknownError("the request or its estimate is not valid") from exc
        if automatic and request.caller_path.casefold().startswith("improve"):
            raise AutomatedPaidCallDeniedError("the improvement loop makes no automatic paid model call")
        if request.approval_id is None:
            raise ApprovalRequiredError("a paid model call needs an approval")
        if request.tenant_id != self._tenant_id:
            raise BudgetDeniedError("this guard keeps the budget of another tenant")
        approval = request.monthly_approval
        if approval is None:
            if automatic:
                raise ApprovalRequiredError("an automatic call needs an approval for the month")
        elif (approval.approval_id, approval.tenant_id, approval.scope, request.budget_scope) != (
                request.approval_id, request.tenant_id, BudgetScope.METABOLISM, BudgetScope.METABOLISM):
            raise ApprovalRequiredError("the monthly approval is for something else")
        with self._transaction() as ledger:
            if earlier := ledger.by_request(request.request_id):
                if any(getattr(earlier, name) != value for name, value in fields.items()):
                    raise RequestConflictError("the request_id was used for another request")
                return earlier.model_copy(update={"replayed": True})
            now = to_utc(ledger.now())
            budget = self._snapshot(ledger, now)
            left = _micro(budget.remaining_krw)
            if request.budget_scope is BudgetScope.METABOLISM:
                # Read before the month is compared: a table without the columns of 046 refuses here.
                left = min(left, self._metabolism_left(ledger, budget.month_key, approval))
            if approval is not None and approval.month_kst != budget.month_key:
                raise ApprovalRequiredError(f"the approval is for {approval.month_kst}, not for {budget.month_key}")
            if budget.has_unsettled:
                raise UnsettledReservationError("the cost of an earlier call is not known")
            if _micro(request.max_estimated_krw) > left:
                raise MonthlyCapExceededError(f"at most {_krw(left)} KRW is left for {budget.month_key}")
            reservation = BudgetReservation(
                **fields, reservation_id=uuid4().hex, month_key=budget.month_key, reserved_at=now)
            ledger.save(reservation)
        return reservation  # after the commit

    def settle(self, reservation_id: str, actual_krw: Decimal | None) -> BudgetReservation:
        """Record the real cost. Anything but an amount of zero or more leaves the cost unknown."""
        amount = _rounded_up(actual_krw)
        status = ReservationStatus.UNSETTLED_UNKNOWN if amount is None else ReservationStatus.SETTLED
        return self._close(reservation_id, status, amount)

    def release(self, reservation_id: str) -> BudgetReservation:
        """Give the reservation back. Only for a call that was never started."""
        return self._close(reservation_id, ReservationStatus.RELEASED, None)

    def resolve_unsettled(self, reservation_id: str, actual_krw: Decimal, *,
                          reason: str | None = None) -> BudgetReservation:
        """Settle a call of unknown cost with the amount the owner looked up. An amount of 0 needs a reason.

        Only from unsettled_unknown, so that it cannot rewrite any other reservation. The reason is checked and not
        stored: the table has no column for it.
        """
        amount, _ = checked_resolution(reservation_id, actual_krw, reason)
        return self._close(reservation_id, ReservationStatus.SETTLED, amount, only=ReservationStatus.UNSETTLED_UNKNOWN)

    def quarantine_stale_pending(self, reservation_id: str) -> BudgetReservation:
        """Mark a call as one of unknown cost, because its process is gone. No amount changes and calls stay refused.

        Only from pending, and only when it is pending for too long at the time of the change. settle(id, None) would
        also take a reservation that was released meanwhile, and block it again.
        """
        return self._close(reservation_id, ReservationStatus.UNSETTLED_UNKNOWN, None, only=ReservationStatus.PENDING,
                           only_stale=True)

    def _close(self, reservation_id: str, status: ReservationStatus, amount: Decimal | None, *,
               only: ReservationStatus | None = None, only_stale: bool = False) -> BudgetReservation:
        with self._transaction() as ledger:
            current = ledger.get(reservation_id)
            if current is None:
                raise ReservationStateError("unknown reservation")
            if only not in (None, current.status):
                raise ReservationStateError(f"the reservation is {current.status}, not {only}")
            if only_stale and to_utc(ledger.now()) - current.reserved_at <= self._pending_timeout:
                raise ReservationStateError("the reservation is not stale yet")
            if (current.status, current.actual_krw) == (status, amount):
                return current
            if status not in _NEXT[current.status]:
                raise ReservationStateError(f"a reservation cannot go from {current.status} to {status}")
            closed = current.model_copy(update={"status": status, "actual_krw": amount})
            if only_stale and self._record_owner_quarantine:
                ledger.quarantine_by_owner(current)
            else:
                ledger.save(closed)
        return closed


class FullReindexReport(_Frozen):
    """What the owner is told before a full reindex. It is no approval and reserves nothing."""

    document_count: Count
    chunk_count: Count
    estimated_krw: Total | None
    remaining_krw: Total | None
    uncertainties: tuple[str, ...]  # empty: nothing is uncertain
    fits_budget: bool | None  # None: cannot be said


def estimate_full_reindex_report(guard: MonthlyBudgetGuard, *, document_count: int, chunk_count: int,
                                 input_tokens: int | None, usd_per_million_input: Decimal | None,
                                 krw_per_usd: Decimal | None) -> FullReindexReport:
    uncertainties, estimate, remaining = [], None, None
    if input_tokens == 0 and chunk_count:
        input_tokens = None  # chunks without tokens: nobody counted them
    try:
        prices = None if usd_per_million_input is None else (usd_per_million_input, Decimal(0))
        estimate = max_cost_krw(input_tokens, 0, prices, krw_per_usd)
    except EstimateUnknownError as exc:
        uncertainties.append(str(exc))
    try:
        budget = guard.snapshot()
        remaining = budget.remaining_krw
        if budget.has_unsettled:
            uncertainties.append("the cost of an earlier call is not known")
    except BudgetUnavailableError as exc:
        uncertainties.append(str(exc))
    return FullReindexReport(
        document_count=document_count, chunk_count=chunk_count, estimated_krw=estimate, remaining_krw=remaining,
        uncertainties=tuple(uncertainties), fits_budget=None if uncertainties else _micro(estimate) <= _micro(remaining))


class MemoryBudgetStore:
    """For tests and a single process. Another process does not see its rows, and a restart loses them."""

    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._clock, self._lock = clock, threading.Lock()
        self._rows: dict[tuple[str, str], BudgetReservation] = {}

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._lock:
            draft = dict(self._rows)
            yield _MemoryLedger(tenant_id, draft, self._clock)
            self._rows = draft

    @contextmanager
    def reading(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._lock:
            rows = dict(self._rows)
        yield _MemoryLedger(tenant_id, rows, self._clock)


class _MemoryLedger:
    def __init__(self, tenant_id: str, rows: dict[tuple[str, str], BudgetReservation], clock: Any) -> None:
        self._tenant_id, self._rows, self.now = tenant_id, rows, clock

    def _own(self) -> list[BudgetReservation]:
        return [row for (tenant_id, _), row in self._rows.items() if tenant_id == self._tenant_id]

    def by_request(self, request_id: str) -> BudgetReservation | None:
        return next((row for row in self._own() if row.request_id == request_id), None)

    def get(self, reservation_id: str) -> BudgetReservation | None:
        return self._rows.get((self._tenant_id, reservation_id))

    def totals(self, month_key: str, *, budget_scope: BudgetScope | None = None) -> BudgetTotals:
        rows = [row for row in self._own() if budget_scope in (None, row.budget_scope)]
        pending = [row for row in rows if row.status is ReservationStatus.PENDING]
        unknown = [row for row in rows if row.status is ReservationStatus.UNSETTLED_UNKNOWN]
        return BudgetTotals(
            actual_spent_krw=_krw(sum(_micro(row.actual_krw) for row in rows if row.status is ReservationStatus.SETTLED
                                      and row.month_key == month_key)),
            held_krw=_krw(sum(_micro(row.max_estimated_krw) for row in pending + unknown)),
            unknown_count=len(unknown), oldest_pending_at=min((row.reserved_at for row in pending), default=None))

    def blocking(self, stale_before: datetime, *, limit: int, with_unknown: bool) -> Sequence[BudgetReservation]:
        found = [row for row in self._own()
                 if (row.status is ReservationStatus.PENDING and row.reserved_at < stale_before)
                 or (with_unknown and row.status is ReservationStatus.UNSETTLED_UNKNOWN)]
        found.sort(key=lambda row: (row.status is not ReservationStatus.PENDING, row.reserved_at, row.reservation_id))
        return found[:limit]

    def save(self, reservation: BudgetReservation) -> None:
        self._rows[self._tenant_id, reservation.reservation_id] = reservation

    def quarantine_by_owner(self, pending: BudgetReservation) -> None:
        raise BudgetUnavailableError("owner quarantine requires persistent storage")


_COLUMNS_046 = ("is_automatic", "budget_scope", "pre_approval_month_kst", "pre_approval_cap_krw")
_COLUMNS_043 = tuple(name for name in BudgetReservation.model_fields
                     if name not in (*_COLUMNS_046, "monthly_approval", "replayed"))
_TOTALS = """SELECT coalesce(sum(actual_krw) FILTER (WHERE status = 'settled' AND month_key = %s), 0) AS actual_spent_krw,
                    coalesce(sum(max_estimated_krw) FILTER (WHERE status IN ('pending', 'unsettled_unknown')), 0) AS held_krw,
                    count(*) FILTER (WHERE status = 'unsettled_unknown') AS unknown_count,
                    min(reserved_at) FILTER (WHERE status = 'pending') AS oldest_pending_at
             FROM public.paid_call_reservations WHERE tenant_id = %s"""


class PostgresBudgetStore:
    """Shared by all processes. The time is the database's, read after the wait for the lock.

    `statement_timeout` limits every wait, also the one for the lock of the tenant: the transaction then rolls back.
    Without it only reading() has a limit, because a paid call has to wait its turn.
    """

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta | None = None) -> None:
        self._repo, self._timeout = repo, statement_timeout

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            if self._timeout is not None:
                self._limit(cur, self._timeout)
            isolation = cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"]
            if isolation != "read committed":  # an older snapshot would hide what was reserved during the wait
                raise RuntimeError(f"the budget needs read committed isolation, not {isolation}")
            # A lock on the tenant, not on rows: the first reservation has no row that FOR UPDATE could lock.
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.paid_budget:{tenant_id}",))
            yield _PostgresLedger(cur, tenant_id)

    @contextmanager
    def reading(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            self._limit(cur, self._timeout or timedelta(seconds=10))
            yield _PostgresLedger(cur, tenant_id)

    @staticmethod
    def _limit(cur: Any, timeout: timedelta) -> None:
        cur.execute("SELECT set_config('statement_timeout', %s, true)", (f"{timeout // timedelta(milliseconds=1)}ms",))


class _PostgresLedger:
    def __init__(self, cur: Any, tenant_id: str) -> None:
        self._cur, self._tenant_id = cur, tenant_id
        present = {row["attname"] for row in cur.execute(
            "SELECT attname FROM pg_attribute WHERE attrelid = 'public.paid_call_reservations'::regclass"
            " AND attnum > 0 AND NOT attisdropped").fetchall()}
        self._has_046 = present.issuperset(_COLUMNS_046)
        self._columns = _COLUMNS_043 + _COLUMNS_046 if self._has_046 else _COLUMNS_043

    def now(self) -> datetime:
        return self._cur.execute("SELECT clock_timestamp() AS now").fetchone()["now"]

    def _one(self, column: str, value: str) -> BudgetReservation | None:
        row = self._cur.execute(
            f"SELECT {', '.join(self._columns)} FROM public.paid_call_reservations WHERE tenant_id = %s AND {column} = %s",
            (self._tenant_id, value)).fetchone()
        return None if row is None else self._reservation(row)

    def _reservation(self, row: dict[str, Any]) -> BudgetReservation:
        scope = BudgetScope(row.get("budget_scope", BudgetScope.GENERAL))
        month, cap = row.get("pre_approval_month_kst"), row.get("pre_approval_cap_krw")
        return BudgetReservation(
            **{name: row[name] for name in _COLUMNS_043 if name != "status"}, status=ReservationStatus(row["status"]),
            is_automatic=row.get("is_automatic", False), budget_scope=scope,
            monthly_approval=None if month is None else MonthlyPreApproval(
                approval_id=row["approval_id"], tenant_id=row["tenant_id"], scope=scope, month_kst=month, cap_krw=cap))

    def by_request(self, request_id: str) -> BudgetReservation | None:
        return self._one("request_id", request_id)

    def get(self, reservation_id: str) -> BudgetReservation | None:
        return self._one("reservation_id", reservation_id)

    def totals(self, month_key: str, *, budget_scope: BudgetScope | None = None) -> BudgetTotals:
        query, values = _TOTALS, (month_key, self._tenant_id)
        if budget_scope is not None:
            self._require_046()
            query, values = f"{_TOTALS} AND budget_scope = %s", (*values, budget_scope)
        return BudgetTotals(**self._cur.execute(query, values).fetchone())

    def blocking(self, stale_before: datetime, *, limit: int, with_unknown: bool) -> Sequence[BudgetReservation]:
        return [self._reservation(row) for row in self._cur.execute(
            f"""SELECT {', '.join(self._columns)} FROM public.paid_call_reservations
                WHERE tenant_id = %s AND ((status = 'pending' AND reserved_at < %s) OR (%s AND status = 'unsettled_unknown'))
                ORDER BY status = 'pending' DESC, reserved_at, reservation_id LIMIT %s""",
            (self._tenant_id, stale_before, with_unknown, limit)).fetchall()]

    def save(self, reservation: BudgetReservation) -> None:
        if reservation.is_automatic or reservation.budget_scope is not BudgetScope.GENERAL:
            self._require_046()
        approval = reservation.monthly_approval
        row = {**reservation.model_dump(exclude={"monthly_approval"}),
               "pre_approval_month_kst": approval and approval.month_kst,
               "pre_approval_cap_krw": approval and approval.cap_krw}
        self._cur.execute(
            f"""INSERT INTO public.paid_call_reservations ({', '.join(self._columns)})
                VALUES ({', '.join(['%s'] * len(self._columns))})
                ON CONFLICT (tenant_id, reservation_id)
                DO UPDATE SET status = excluded.status, actual_krw = excluded.actual_krw""",
            [row[name] for name in self._columns])

    def _require_046(self) -> None:
        if not self._has_046:
            raise BudgetUnavailableError("the table has no budget scope; apply db/migrations/046_paid_call_automatic_scope.sql")

    def quarantine_by_owner(self, pending: BudgetReservation) -> None:
        # Only this command requires 051. A database still at 050 must reject the entire change.
        row = self._cur.execute(
            """UPDATE public.paid_call_reservations
               SET status = 'unsettled_unknown', owner_quarantined_at = clock_timestamp()
               WHERE tenant_id = %s AND reservation_id = %s AND reserved_at = %s
                 AND status = 'pending' AND owner_quarantined_at IS NULL
               RETURNING status, owner_quarantined_at""",
            (self._tenant_id, pending.reservation_id, pending.reserved_at)).fetchone()
        marked = row and row["owner_quarantined_at"]
        if not isinstance(marked, datetime) or marked.utcoffset() is None or row["status"] != ReservationStatus.UNSETTLED_UNKNOWN:
            raise BudgetUnavailableError("could not record the owner quarantine")
