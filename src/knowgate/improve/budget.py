"""Monthly KRW limit for paid model calls, checked before a call is made. Every unclear case means no call.

The caller reserves the most a call can cost, makes the call only if `may_call` is true, then settles the real cost:

    held = guard.reserve(request)      # raises BudgetDeniedError: do not call
    guard.settle(held.reservation_id, cost)  # cost=None when the result is unclear, also after a timeout
    guard.release(held.reservation_id)       # only when the call was never started

The rules are in MonthlyBudgetGuard. A store only keeps rows and runs one transaction at a time for a tenant.
Every caller of one API key has to use the same tenant and store, or each of them gets a limit of its own.
An approval_id is only checked for presence: the host has to verify it against the approval before it reserves.
No migration creates the table of PostgresBudgetStore yet; tests/test_wave54b_improve_budget.py has its definition.
Without the table every reservation is refused.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import ROUND_CEILING, ROUND_FLOOR, Context, Decimal
from enum import StrEnum
from typing import TYPE_CHECKING, Annotated, Any, Protocol
from uuid import uuid4
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from knowgate.improve.types import Count, Moment, Name, to_utc

if TYPE_CHECKING:
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

MONTHLY_CAP_KRW = Decimal("5000")  # the owner's decision; configuration can only lower it
# Amounts are added and compared as whole millionths of a won. Decimal arithmetic would follow the precision of the
# calling thread, where 5000 + 0.000001 can be 5000. What does not fit is rounded up; no trap: the result is checked.
_CONTEXT = Context(prec=28, rounding=ROUND_CEILING, traps=[])
Krw = Annotated[Decimal, Field(ge=0, max_digits=18, decimal_places=6)]
Total = Annotated[Decimal, Field(ge=0)]


class BudgetError(Exception):
    """The budget refused a request."""


class BudgetDeniedError(BudgetError, PermissionError):
    """No paid call may be made."""


class AutomatedPaidCallDeniedError(BudgetDeniedError):
    """Automatic work makes no paid call, whatever is left of the budget (decision D3-A)."""


class ApprovalRequiredError(BudgetDeniedError):
    """The call has no approval."""


class EstimateUnknownError(BudgetDeniedError):
    """The price, the exchange rate or the highest possible cost is not known."""


class BudgetUnavailableError(BudgetDeniedError):
    """The store could not be read or written."""


class UnsettledReservationError(BudgetDeniedError):
    """What an earlier call cost is not known. Settle it with the real amount to go on."""


class MonthlyCapExceededError(BudgetDeniedError):
    """The call could go over the monthly limit."""


class RequestConflictError(BudgetDeniedError):
    """The request_id was already used for another request."""


class ReservationStateError(BudgetError):
    """The reservation does not exist, or its status does not allow this change."""


class ReservationStatus(StrEnum):
    PENDING = "pending"
    SETTLED = "settled"
    RELEASED = "released"
    UNSETTLED_UNKNOWN = "unsettled_unknown"  # keeps the full estimate and stops further calls


# A released reservation can still be settled: if the call was made after all, its cost must not get lost.
_NEXT = {
    ReservationStatus.PENDING: frozenset(ReservationStatus) - {ReservationStatus.PENDING},
    ReservationStatus.UNSETTLED_UNKNOWN: frozenset({ReservationStatus.SETTLED}),
    ReservationStatus.RELEASED: frozenset({ReservationStatus.SETTLED, ReservationStatus.UNSETTLED_UNKNOWN}),
    ReservationStatus.SETTLED: frozenset(),
}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class BudgetReservationRequest(_Frozen):
    tenant_id: Name
    caller_path: Name  # "gemini_generate", "gemini_embed", "gemini_rerank", "eval_live", "reindex", "improve_llm", ...
    model_id: Name
    max_estimated_krw: Annotated[Krw, Field(gt=0)]
    is_automatic: bool
    approval_id: Name | None
    request_id: Name  # one for each paid call; a retry of the same reserve() uses it again


class BudgetReservation(BudgetReservationRequest):
    reservation_id: Name
    month_key: str  # the KST month of the reservation; its cost stays in that month
    reserved_at: Moment
    status: ReservationStatus = ReservationStatus.PENDING
    actual_krw: Krw | None = None
    replayed: bool = False  # this request_id had reserved before, so its call may already have been made

    @property
    def may_call(self) -> bool:
        return self.status is ReservationStatus.PENDING and not self.replayed


class BudgetTotals(_Frozen):
    """Sums of one tenant. Open reservations count in every month, because their cost is still to come."""

    actual_spent_krw: Total  # settled reservations of the month
    held_krw: Total  # estimates of all pending and unsettled_unknown reservations
    unknown_count: Count
    oldest_pending_at: Moment | None


class BudgetStatus(_Frozen):
    month_key: str
    monthly_cap_krw: Total
    actual_spent_krw: Total
    held_krw: Total
    remaining_krw: Total
    has_unsettled: bool  # calls are refused until this is cleared


class BudgetLedger(Protocol):
    """The rows of one tenant inside one transaction."""

    def now(self) -> datetime: ...
    def by_request(self, request_id: str) -> BudgetReservation | None: ...
    def get(self, reservation_id: str) -> BudgetReservation | None: ...
    def totals(self, month_key: str) -> BudgetTotals: ...
    def save(self, reservation: BudgetReservation) -> None: ...


class BudgetStore(Protocol):
    def transaction(self, tenant_id: str) -> AbstractContextManager[BudgetLedger]:
        """Wait for all other transactions of the tenant, then commit on a normal exit and roll back on an error."""


class BudgetGuard(Protocol):
    """What the code that makes paid calls is given."""

    def reserve(self, request: BudgetReservationRequest) -> BudgetReservation: ...
    def settle(self, reservation_id: str, actual_krw: Decimal | None) -> BudgetReservation: ...
    def release(self, reservation_id: str) -> BudgetReservation: ...


def kst_month_key(now_utc: datetime) -> str:
    """The month in Korea, as YYYY-MM. A time without a time zone is refused."""
    return to_utc(now_utc).astimezone(ZoneInfo("Asia/Seoul")).strftime("%Y-%m")


def max_cost_krw(input_tokens: int | None, max_output_tokens: int | None,
                 usd_per_million: tuple[Decimal, Decimal] | None, krw_per_usd: Decimal | None) -> Decimal:
    """The highest cost of a call, rounded up. `usd_per_million` holds the input and the output price.

    Cached and any other tokens belong to one of the two counts. Tokens without a price above zero have no known cost.
    """
    prices = usd_per_million if isinstance(usd_per_million, tuple) and len(usd_per_million) == 2 else (None, None)
    if not all(type(count) is int and count >= 0 for count in (input_tokens, max_output_tokens)):
        raise EstimateUnknownError("the token count is not known")
    if not all(isinstance(value, Decimal) and value.is_finite() and value >= 0 for value in (*prices, krw_per_usd)) \
            or krw_per_usd == 0 or not any(prices) \
            or any(count and not price for count, price in zip((input_tokens, max_output_tokens), prices)):
        # zero stands for a value that nobody filled in
        raise EstimateUnknownError("the price or the exchange rate is not known")
    usd_millionths = _CONTEXT.add(_CONTEXT.multiply(prices[0], input_tokens),
                                  _CONTEXT.multiply(prices[1], max_output_tokens))
    cost = _rounded_up(_CONTEXT.scaleb(_CONTEXT.multiply(usd_millionths, krw_per_usd), -6))
    if cost is None:
        raise EstimateUnknownError("the cost is out of range")
    return cost


def _micro(krw: Decimal) -> int:
    """Millionths of a won, rounded up."""
    return int(_CONTEXT.to_integral_value(_CONTEXT.scaleb(krw, 6)))


def _krw(micro: int) -> Decimal:
    return _CONTEXT.scaleb(Decimal(micro), -6)


def _rounded_up(amount: object) -> Decimal | None:
    """The amount in the stored precision, or None if it is not a usable amount."""
    if not isinstance(amount, Decimal) or not amount.is_finite() or not 0 <= amount < 10**12:
        return None
    return _krw(_micro(amount))


class MonthlyBudgetGuard:
    """Decides on every paid call of one tenant. Another tenant is refused, as it would have a limit of its own."""

    def __init__(self, store: BudgetStore, tenant_id: str, *, monthly_cap_krw: Decimal = MONTHLY_CAP_KRW,
                 pending_timeout: timedelta = timedelta(hours=1)) -> None:
        if not isinstance(monthly_cap_krw, Decimal) or not monthly_cap_krw.is_finite() \
                or not 0 <= monthly_cap_krw <= MONTHLY_CAP_KRW:
            raise ValueError(f"monthly_cap_krw must be a Decimal from 0 to {MONTHLY_CAP_KRW}")
        self._store, self._tenant_id = store, tenant_id
        self._cap = _micro(monthly_cap_krw.quantize(Decimal("0.000001"), ROUND_FLOOR, _CONTEXT))  # never up
        self._pending_timeout = pending_timeout  # after this a pending call counts as unclear: its process is gone

    @contextmanager
    def _transaction(self) -> Iterator[BudgetLedger]:
        try:
            with self._store.transaction(self._tenant_id) as ledger:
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

    def snapshot(self) -> BudgetStatus:
        with self._transaction() as ledger:
            return self._snapshot(ledger, to_utc(ledger.now()))

    def reserve(self, request: BudgetReservationRequest) -> BudgetReservation:
        if getattr(request, "is_automatic", True) is not False:
            raise AutomatedPaidCallDeniedError("automatic work makes no paid model call")
        try:  # model_construct() and model_copy() skip validation
            fields = {name: getattr(request, name) for name in BudgetReservationRequest.model_fields}
            request = BudgetReservationRequest.model_validate(fields)
        except (AttributeError, ValidationError) as exc:
            raise EstimateUnknownError("the request or its estimate is not valid") from exc
        if request.approval_id is None:
            raise ApprovalRequiredError("a paid model call needs an approval")
        if request.tenant_id != self._tenant_id:
            raise BudgetDeniedError("this guard keeps the budget of another tenant")
        with self._transaction() as ledger:
            if earlier := ledger.by_request(request.request_id):
                if any(getattr(earlier, name) != value for name, value in fields.items()):
                    raise RequestConflictError("the request_id was used for another request")
                return earlier.model_copy(update={"replayed": True})
            now = to_utc(ledger.now())
            budget = self._snapshot(ledger, now)
            if budget.has_unsettled:
                raise UnsettledReservationError("the cost of an earlier call is not known")
            if _micro(request.max_estimated_krw) > _micro(budget.remaining_krw):
                raise MonthlyCapExceededError(f"at most {budget.remaining_krw} KRW is left for {budget.month_key}")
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

    def _close(self, reservation_id: str, status: ReservationStatus, amount: Decimal | None) -> BudgetReservation:
        with self._transaction() as ledger:
            current = ledger.get(reservation_id)
            if current is None:
                raise ReservationStateError("unknown reservation")
            if (current.status, current.actual_krw) == (status, amount):
                return current
            if status not in _NEXT[current.status]:
                raise ReservationStateError(f"a reservation cannot go from {current.status} to {status}")
            closed = current.model_copy(update={"status": status, "actual_krw": amount})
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

    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self._clock, self._lock = clock, threading.Lock()
        self._rows: dict[tuple[str, str], BudgetReservation] = {}

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._lock:
            draft = dict(self._rows)
            yield _MemoryLedger(tenant_id, draft, self._clock)
            self._rows = draft


class _MemoryLedger:
    def __init__(self, tenant_id: str, rows: dict[tuple[str, str], BudgetReservation], clock: Any) -> None:
        self._tenant_id, self._rows, self.now = tenant_id, rows, clock

    def _own(self) -> list[BudgetReservation]:
        return [row for (tenant_id, _), row in self._rows.items() if tenant_id == self._tenant_id]

    def by_request(self, request_id: str) -> BudgetReservation | None:
        return next((row for row in self._own() if row.request_id == request_id), None)

    def get(self, reservation_id: str) -> BudgetReservation | None:
        return self._rows.get((self._tenant_id, reservation_id))

    def totals(self, month_key: str) -> BudgetTotals:
        rows = self._own()
        pending = [row for row in rows if row.status is ReservationStatus.PENDING]
        unknown = [row for row in rows if row.status is ReservationStatus.UNSETTLED_UNKNOWN]
        return BudgetTotals(
            actual_spent_krw=_krw(sum(_micro(row.actual_krw) for row in rows if row.status is ReservationStatus.SETTLED
                                      and row.month_key == month_key)),
            held_krw=_krw(sum(_micro(row.max_estimated_krw) for row in pending + unknown)),
            unknown_count=len(unknown), oldest_pending_at=min((row.reserved_at for row in pending), default=None))

    def save(self, reservation: BudgetReservation) -> None:
        self._rows[self._tenant_id, reservation.reservation_id] = reservation


_COLUMNS = tuple(name for name in BudgetReservation.model_fields if name not in ("is_automatic", "replayed"))
_SELECT = f"SELECT {', '.join(_COLUMNS)} FROM public.paid_call_reservations WHERE tenant_id = %s"
_SAVE = f"""INSERT INTO public.paid_call_reservations ({', '.join(_COLUMNS)})
            VALUES ({', '.join(f'%({name})s' for name in _COLUMNS)})
            ON CONFLICT (tenant_id, reservation_id) DO UPDATE SET status = excluded.status, actual_krw = excluded.actual_krw"""
_TOTALS = """SELECT coalesce(sum(actual_krw) FILTER (WHERE status = 'settled' AND month_key = %s), 0) AS actual_spent_krw,
                    coalesce(sum(max_estimated_krw) FILTER (WHERE status IN ('pending', 'unsettled_unknown')), 0) AS held_krw,
                    count(*) FILTER (WHERE status = 'unsettled_unknown') AS unknown_count,
                    min(reserved_at) FILTER (WHERE status = 'pending') AS oldest_pending_at
             FROM public.paid_call_reservations WHERE tenant_id = %s"""


class PostgresBudgetStore:
    """Shared by all processes. The time is the database's, read after the wait for the lock."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[BudgetLedger]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            isolation = cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"]
            if isolation != "read committed":  # an older snapshot would hide what was reserved during the wait
                raise RuntimeError(f"the budget needs read committed isolation, not {isolation}")
            # A lock on the tenant, not on rows: the first reservation has no row that FOR UPDATE could lock.
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.paid_budget:{tenant_id}",))
            yield _PostgresLedger(cur, tenant_id)


class _PostgresLedger:
    def __init__(self, cur: Any, tenant_id: str) -> None:
        self._cur, self._tenant_id = cur, tenant_id

    def now(self) -> datetime:
        return self._cur.execute("SELECT clock_timestamp() AS now").fetchone()["now"]

    def _one(self, column: str, value: str) -> BudgetReservation | None:
        row = self._cur.execute(f"{_SELECT} AND {column} = %s", (self._tenant_id, value)).fetchone()
        return row and BudgetReservation(**{**row, "status": ReservationStatus(row["status"])}, is_automatic=False)

    def by_request(self, request_id: str) -> BudgetReservation | None:
        return self._one("request_id", request_id)

    def get(self, reservation_id: str) -> BudgetReservation | None:
        return self._one("reservation_id", reservation_id)

    def totals(self, month_key: str) -> BudgetTotals:
        return BudgetTotals(**self._cur.execute(_TOTALS, (month_key, self._tenant_id)).fetchone())

    def save(self, reservation: BudgetReservation) -> None:
        self._cur.execute(_SAVE, reservation.model_dump(include=set(_COLUMNS)))
