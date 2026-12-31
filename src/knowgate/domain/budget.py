"""Contracts of the monthly KRW limit for paid model calls. Nothing here reads a database, the clock or the network.

Code that makes paid calls depends on BudgetPort only; the host gives it a guard (knowgate/improve/budget.py).
"""

from __future__ import annotations

from datetime import datetime
from decimal import ROUND_CEILING, Context, Decimal
from enum import StrEnum
from typing import Annotated, Any, Protocol, runtime_checkable
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from knowgate.improve.types import Count, Moment, Name, Reason, to_utc

MONTHLY_CAP_KRW = Decimal(50000)  # the owner's decision; configuration can only lower it
METABOLISM_DEFAULT_MONTHLY_CAP_KRW = Decimal(30000)  # the part of it that cleanup work may use unless configured
# Amounts are added and compared as whole millionths of a won. Decimal arithmetic would follow the precision of the
# calling thread, where 50000 + 0.000001 can be 50000. What does not fit is rounded up; no trap: the result is checked.
_CONTEXT = Context(prec=28, rounding=ROUND_CEILING, traps=[])
Krw = Annotated[Decimal, Field(ge=0, max_digits=18, decimal_places=6)]
Total = Annotated[Decimal, Field(ge=0)]
MonthKst = Annotated[str, StringConstraints(pattern=r"^[0-9]{4}-(0[1-9]|1[0-2])$")]


class BudgetError(Exception):
    """The budget refused a request."""


class BudgetDeniedError(BudgetError, PermissionError):
    """No paid call may be made."""


class AutomatedPaidCallDeniedError(BudgetDeniedError):
    """Automatic work makes no paid call (decision D3-A), except cleanup that was approved for the month."""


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


class MonthlyApprovalConflictError(BudgetError):
    """The month has an active approval already, or the approval was revoked before. The message is a reason code."""


class MonthlyApprovalNotFoundError(BudgetError):
    """The tenant has no such monthly approval."""


class PaidCallNotStartedError(Exception):
    """The request never reached the provider, so nothing can have been charged. Only this allows a release."""


class BudgetScope(StrEnum):
    """What a call is for."""

    GENERAL = "general"
    IMPROVE = "improve"
    METABOLISM = "metabolism"  # cleanup of stored knowledge


class ReservationStatus(StrEnum):
    PENDING = "pending"
    SETTLED = "settled"
    RELEASED = "released"
    UNSETTLED_UNKNOWN = "unsettled_unknown"  # keeps the full estimate and stops further calls


class _Frozen(BaseModel):
    # A nested model is validated again as well, because model_copy() and model_construct() skip validation.
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, revalidate_instances="always")


class MonthlyPreApproval(_Frozen):
    """The owner's approval of automatic cleanup calls in one month."""

    approval_id: Name
    tenant_id: Name
    scope: BudgetScope
    month_kst: MonthKst
    cap_krw: Annotated[Krw, Field(gt=0, le=MONTHLY_CAP_KRW)]


class MonthlyApprovalStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class MonthlyApprovalRecord(_Frozen):
    """A monthly approval with who issued it and, if it was, who revoked it."""

    model_config = ConfigDict(hide_input_in_errors=True)

    approval_id: Name
    tenant_id: Name
    scope: BudgetScope = BudgetScope.METABOLISM
    month_kst: MonthKst
    cap_krw: Annotated[Krw, Field(gt=0, le=MONTHLY_CAP_KRW)]
    actor: Name
    reason: Reason
    issued_at: Moment
    status: MonthlyApprovalStatus
    revoked_at: Moment | None = None
    revoked_by: Name | None = None
    revoked_reason: Reason | None = None


class BudgetReservationRequest(_Frozen):
    tenant_id: Name
    caller_path: Name  # "gemini_generate", "gemini_embed", "gemini_rerank", "eval_live", "reindex", "improve_llm", ...
    model_id: Name
    max_estimated_krw: Annotated[Krw, Field(gt=0)]
    is_automatic: bool
    approval_id: Name | None
    request_id: Name  # one for each paid call; a retry of the same reserve() uses it again
    budget_scope: BudgetScope = BudgetScope.GENERAL
    monthly_approval: MonthlyPreApproval | None = None  # required for an automatic call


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


@runtime_checkable
class BudgetPort(Protocol):
    """What the code that makes paid calls is given."""

    def snapshot(self) -> BudgetStatus: ...
    def reserve(self, request: BudgetReservationRequest) -> BudgetReservation: ...
    def settle(self, reservation_id: str, actual_krw: Decimal | None) -> BudgetReservation: ...
    def release(self, reservation_id: str) -> BudgetReservation: ...


class PaidJsonRequest(_Frozen):
    model_config = ConfigDict(hide_input_in_errors=True)

    system_prompt: Annotated[str, Field(pattern=r"\S")]
    user_prompt: Annotated[str, Field(pattern=r"\S", repr=False)]
    response_schema: Annotated[dict[str, Any], Field(min_length=1)]
    max_output_tokens: Annotated[int, Field(ge=1)]  # reasoning tokens count too
    temperature: Annotated[float, Field(ge=0, le=2)] = 0.0


class PaidJsonResponse(_Frozen):
    model_config = ConfigDict(hide_input_in_errors=True)

    payload: Annotated[dict[str, Any], Field(repr=False)]
    model_id: Name
    input_tokens: Count | None = None
    output_tokens: Count | None = None  # with the reasoning tokens
    actual_cost_krw: Krw | None = None  # None: the provider did not say what was used


@runtime_checkable
class PaidJsonModelPort(Protocol):
    """A paid model that answers with one JSON object."""

    @property
    def model_id(self) -> str: ...

    def estimate_max_cost_krw(self, request: PaidJsonRequest) -> Decimal:
        """The most that generate_json() can cost. Makes no call; EstimateUnknownError if it cannot be known."""

    def generate_json(self, request: PaidJsonRequest) -> PaidJsonResponse:
        """One attempt. PaidCallNotStartedError if nothing was sent; after any other error the cost is unknown."""


@runtime_checkable
class MonthlyApprovalPort(Protocol):
    def get_active_approval(self, tenant_id: str, month_kst: str, *,
                            scope: BudgetScope = BudgetScope.METABOLISM) -> MonthlyPreApproval | None: ...


@runtime_checkable
class MonthlyApprovalStorePort(MonthlyApprovalPort, Protocol):
    """What the owner's inbox is given. Values that are not valid raise ValueError. A refusal writes nothing."""

    def issue_approval(self, tenant_id: str, *, month_kst: str, cap_krw: Decimal, actor: str, reason: str,
                       now: datetime | None = None) -> MonthlyApprovalRecord: ...
    def revoke_approval(self, tenant_id: str, approval_id: str, *, actor: str, reason: str,
                        now: datetime | None = None) -> MonthlyApprovalRecord: ...
    def list_approvals(self, tenant_id: str, *, month_kst: str | None = None) -> tuple[MonthlyApprovalRecord, ...]: ...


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
