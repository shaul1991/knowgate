"""The monthly limit for paid model calls, mostly attempts to get a call past it.

The guard tests run on both stores. PostgreSQL needs KNOWGATE_LIVE_PG_ADMIN_URL (see hub_pg.py) and is skipped otherwise.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import ROUND_DOWN, Decimal as D, Inexact, localcontext
from threading import Barrier
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.improve import budget as b
from knowgate.improve.budget import ReservationStatus as S

NOW = datetime(2026, 12, 15, 3, tzinfo=timezone.utc)
PATHS = ("gemini_generate", "gemini_embed", "gemini_rerank", "eval_live", "reindex", "improve_llm")
# The table PostgresBudgetStore expects, for the migration that adds it. Rows are never deleted by the app.
TABLE = """
CREATE TABLE public.paid_call_reservations (
    tenant_id text NOT NULL, reservation_id text NOT NULL, request_id text NOT NULL,
    month_key text NOT NULL CHECK (month_key ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    caller_path text NOT NULL, model_id text NOT NULL, approval_id text NOT NULL,
    max_estimated_krw numeric(18, 6) NOT NULL CHECK (max_estimated_krw > 0 AND max_estimated_krw < 'Infinity'),
    actual_krw numeric(18, 6) CHECK (actual_krw >= 0 AND actual_krw < 'Infinity'),
    status text NOT NULL CHECK (status IN ('pending', 'settled', 'released', 'unsettled_unknown')),
    reserved_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, reservation_id), UNIQUE (tenant_id, request_id),
    CHECK ((status = 'settled') = (actual_krw IS NOT NULL))
);
REVOKE ALL ON TABLE public.paid_call_reservations FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.paid_call_reservations TO knowgate_app;
ALTER TABLE public.paid_call_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.paid_call_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY paid_call_reservations_tenant ON public.paid_call_reservations FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
"""


@pytest.fixture(scope="module")
def pg_repo():
    if not (admin_url := os.getenv(hub_pg.ADMIN_ENV)):
        pytest.skip(f"needs {hub_pg.ADMIN_ENV}")
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
            admin.execute(TABLE)
        repo = PostgresKnowledgeRepository(dsn)
        yield repo
        repo.close()


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    return b.MemoryBudgetStore() if request.param == "memory" else b.PostgresBudgetStore(request.getfixturevalue("pg_repo"))


@pytest.fixture
def tenant():
    return f"t-{uuid4().hex}"


@pytest.fixture
def guard(store, tenant):
    return b.MonthlyBudgetGuard(store, tenant)


def ask(guard, krw="1000", **changes):
    return b.BudgetReservationRequest(**{
        "tenant_id": guard._tenant_id, "caller_path": "gemini_generate", "model_id": "gemini-x",
        "max_estimated_krw": D(krw), "is_automatic": False, "approval_id": "a1", "request_id": uuid4().hex, **changes})


def at(moment, tenant="t1"):
    clock = [moment]
    return b.MonthlyBudgetGuard(b.MemoryBudgetStore(lambda: clock[0]), tenant), clock


class NoStore:
    """Fails the test when it is touched, unless told to break in some way."""

    def __init__(self, broken=None):
        self.broken = broken

    @contextmanager
    def transaction(self, tenant_id):
        assert self.broken, "the store was used"
        if self.broken == "open":
            raise OSError("no connection")
        yield self
        raise OSError("commit failed")

    def now(self):
        return NOW if self.broken != "clock" else NOW.replace(tzinfo=None)

    def by_request(self, request_id):
        return None

    def totals(self, month_key):
        if self.broken == "nan":
            return b.BudgetTotals.model_construct(
                actual_spent_krw=D("NaN"), held_krw=D(0), unknown_count=0, oldest_pending_at=None)
        return b.BudgetTotals(actual_spent_krw=D(0), held_krw=D(0), unknown_count=0, oldest_pending_at=None)

    def save(self, reservation):
        assert self.broken == "commit"


@pytest.mark.parametrize("moment, month", [
    ("2026-12-31T14:59:59Z", "2026-12"), ("2026-12-31T15:00:00Z", "2027-01"),
    ("2026-12-31T23:59:59+09:00", "2026-12"), ("2026-12-31T10:00:00-05:00", "2027-01"),
    ("2028-02-29T14:59:59.999999Z", "2028-02"), ("2028-02-29T15:00:00Z", "2028-03")])
def test_month_changes_at_midnight_in_korea(moment, month):
    assert b.kst_month_key(datetime.fromisoformat(moment)) == month
    with pytest.raises(ValueError):
        b.kst_month_key(datetime.fromisoformat(moment).replace(tzinfo=None))


@pytest.mark.parametrize("path", PATHS)
def test_automatic_work_never_gets_a_call(path):
    guard = b.MonthlyBudgetGuard(NoStore(), "t1")
    for request in (ask(guard, "0.01", is_automatic=True, caller_path=path), object(),
                    *(ask(guard).model_copy(update={"is_automatic": value}) for value in (None, 0))):
        with pytest.raises(b.AutomatedPaidCallDeniedError):
            guard.reserve(request)


def test_a_monthly_approval_on_a_manual_call_has_to_fit_as_well():
    """The store keeps only the month and the cap of it, so one that is for something else would come back changed."""
    approval = b.MonthlyPreApproval(approval_id="a1", tenant_id="t1", scope=b.BudgetScope.METABOLISM, month_kst="2026-12",
                                    cap_krw=D(1000))
    guard = b.MonthlyBudgetGuard(NoStore(), "t1")
    for changes in ({}, {"budget_scope": b.BudgetScope.METABOLISM, "approval_id": "a2"}):
        with pytest.raises(b.ApprovalRequiredError):
            guard.reserve(ask(guard, monthly_approval=approval, **changes))
    guard, _ = at(NOW)
    cleanup = {"budget_scope": b.BudgetScope.METABOLISM}
    guard.reserve(ask(guard, "600", **cleanup))
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, "400.01", monthly_approval=approval, **cleanup))
    assert guard.reserve(ask(guard, "400", monthly_approval=approval, **cleanup)).may_call


def test_a_call_needs_an_approval_and_the_tenant_of_the_guard():
    guard = b.MonthlyBudgetGuard(NoStore(), "t1")
    with pytest.raises(b.ApprovalRequiredError):
        guard.reserve(ask(guard, approval_id=None))
    with pytest.raises(b.BudgetDeniedError, match="another tenant"):
        guard.reserve(ask(guard, tenant_id="t2"))


@pytest.mark.parametrize("amount", [None, D(0), D(-1), D("NaN"), D("sNaN"), D("Infinity"), 1000, 1000.0, "1000", True,
                                    D("0.0000001"), D("1e30")])
def test_an_unknown_estimate_is_refused_twice(amount):
    guard = b.MonthlyBudgetGuard(NoStore(), "t1")
    with pytest.raises(ValidationError):
        ask(guard, max_estimated_krw=amount)
    with pytest.raises(b.EstimateUnknownError):
        guard.reserve(ask(guard).model_copy(update={"max_estimated_krw": amount}))


PRICES = (D("0.10"), D("0.40"))


@pytest.mark.parametrize("arguments", [
    (None, 1, PRICES, D(1400)), (1, None, PRICES, D(1400)), (-1, 1, PRICES, D(1400)), (True, 1, PRICES, D(1400)),
    (1, 1, None, D(1400)), (1, 1, (D("0.1"), None), D(1400)), (1, 1, (D("NaN"), D(1)), D(1400)),
    (1, 1, (D(0), D(0)), D(1400)), (1, 1, (0.1, 0.4), D(1400)), (1, 1, PRICES, None), (1, 1, PRICES, D(0)),
    (1, 1, PRICES, D("Infinity")), (10**18, 1, PRICES, D(1400))])
def test_an_unknown_price_or_exchange_rate_gives_no_estimate(arguments):
    with pytest.raises(b.EstimateUnknownError):
        b.max_cost_krw(*arguments)


def test_used_tokens_need_a_price_above_zero():
    """With 600 KRW left, a missing price would let a call of 700 KRW pass as one of 140 or 560."""
    guard, _ = at(NOW)
    guard.reserve(ask(guard, "49400"))
    for prices in ((PRICES[0], D(0)), (D(0), PRICES[1])):
        with pytest.raises(b.EstimateUnknownError):
            b.max_cost_krw(1_000_000, 1_000_000, prices, D(1400))
    cost = b.max_cost_krw(1_000_000, 1_000_000, PRICES, D(1400))
    assert cost == 700
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, max_estimated_krw=cost))
    assert b.max_cost_krw(1_000_000, 0, (PRICES[0], D(0)), D(1400)) == 140  # no output, so no price needed


@pytest.mark.parametrize("trap", [False, True])
def test_the_precision_of_the_caller_does_not_change_the_limit(guard, trap):
    with localcontext() as caller:
        caller.prec, caller.rounding, caller.traps[Inexact] = 10, ROUND_DOWN, trap
        for krw in ("49999.999999", "0.000001"):
            assert guard.reserve(ask(guard, krw)).may_call
        assert (guard.snapshot().held_krw, guard.snapshot().remaining_krw) == (50000, 0)
        with pytest.raises(b.MonthlyCapExceededError):
            guard.reserve(ask(guard, "0.000001"))


def test_the_precision_of_the_caller_does_not_change_costs(guard):
    with localcontext() as caller:
        caller.prec, caller.rounding = 3, ROUND_DOWN
        assert b.max_cost_krw(1_234_567, 1, (D(1), D(1)), D(1000)) == D("1234.568")
        held = guard.reserve(ask(guard, "2000"))
        assert guard.settle(held.reservation_id, D("1234.5678901")).actual_krw == D("1234.567891")
        assert guard.snapshot().remaining_krw == D("48765.432109")


def test_a_limit_with_more_digits_is_rounded_down():
    guard = b.MonthlyBudgetGuard(b.MemoryBudgetStore(), "t1", monthly_cap_krw=D("9.9999999"))
    assert guard.snapshot().monthly_cap_krw == D("9.999999")
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, "10"))


def test_the_estimate_is_rounded_up():
    assert b.max_cost_krw(1_000_000, 500_000, PRICES, D(1400)) == D(420)
    assert b.max_cost_krw(1, 0, (D("0.0001"), D(0)), D(1)) == D("0.000001")


@pytest.mark.parametrize("broken", ["open", "clock", "nan", "commit"])
def test_a_failing_store_gives_no_call(broken):
    guard = b.MonthlyBudgetGuard(NoStore(broken), "t1")
    with pytest.raises(b.BudgetUnavailableError):
        guard.reserve(ask(guard))


def test_exactly_the_limit_is_allowed_and_no_more(guard):
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, "50000.01"))
    assert guard.reserve(ask(guard, "50000")).may_call
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, "0.000001"))


def test_all_paths_share_one_limit(guard):
    for path in ("gemini_generate", "gemini_rerank", "reindex", "eval_live"):
        held = guard.reserve(ask(guard, "12500", caller_path=path, model_id=path))
        assert held.may_call
        guard.settle(held.reservation_id, D("12499.99"))
    status = guard.snapshot()
    assert (status.actual_spent_krw, status.held_krw, status.remaining_krw) == (D("49999.96"), 0, D("0.04"))
    for path in PATHS:
        with pytest.raises(b.MonthlyCapExceededError):
            guard.reserve(ask(guard, "0.05", caller_path=path))


@pytest.mark.parametrize("cap", [D("50000.01"), D(-1), D("NaN"), D("Infinity"), 50000, None])
def test_configuration_can_only_lower_the_limit(cap):
    with pytest.raises(ValueError):
        b.MonthlyBudgetGuard(NoStore(), "t1", monthly_cap_krw=cap)


@pytest.mark.parametrize("cost", [None, D("NaN"), D("Infinity"), D(-1), 1.5, D("1e40")])
def test_an_unclear_result_stops_further_calls_until_it_is_settled(guard, cost):
    held = guard.reserve(ask(guard, "10"))
    assert guard.settle(held.reservation_id, cost).status is S.UNSETTLED_UNKNOWN
    assert guard.settle(held.reservation_id, None).status is S.UNSETTLED_UNKNOWN
    with pytest.raises(b.UnsettledReservationError):
        guard.reserve(ask(guard, "0.01"))
    with pytest.raises(b.ReservationStateError):
        guard.release(held.reservation_id)
    assert (guard.snapshot().held_krw, guard.snapshot().has_unsettled) == (10, True)
    guard.settle(held.reservation_id, D(3))
    assert guard.reserve(ask(guard, "49997")).may_call


def test_a_cost_over_the_estimate_is_recorded_in_full(guard):
    held = guard.reserve(ask(guard, "10"))
    guard.settle(held.reservation_id, D(60000))
    assert (guard.snapshot().actual_spent_krw, guard.snapshot().remaining_krw) == (60000, 0)
    with pytest.raises(b.MonthlyCapExceededError):
        guard.reserve(ask(guard, "0.01"))


def test_release_gives_the_amount_back_but_a_later_cost_still_counts(guard):
    held = guard.reserve(ask(guard, "50000"))
    guard.release(held.reservation_id)
    assert guard.snapshot().remaining_krw == 50000
    guard.settle(held.reservation_id, D(49000))
    assert guard.snapshot().remaining_krw == 1000


def test_a_settled_cost_does_not_change(guard):
    held = guard.reserve(ask(guard))
    assert guard.settle(held.reservation_id, D(5)) == guard.settle(held.reservation_id, D(5))
    for change in (lambda: guard.settle(held.reservation_id, D(4)), lambda: guard.settle(held.reservation_id, None),
                   lambda: guard.release(held.reservation_id), lambda: guard.settle("missing", D(1))):
        with pytest.raises(b.ReservationStateError):
            change()
    assert guard.snapshot().actual_spent_krw == 5


def test_a_repeated_request_reserves_once_and_allows_one_call(guard):
    request = ask(guard, "3000")
    first, again = guard.reserve(request), guard.reserve(request)
    assert (again.reservation_id, first.may_call, again.may_call) == (first.reservation_id, True, False)
    assert guard.snapshot().held_krw == 3000
    guard.settle(first.reservation_id, D(1))
    assert not guard.reserve(request).may_call
    for changes in ({"max_estimated_krw": D(1)}, {"caller_path": "reindex"}, {"approval_id": "a2"}, {"model_id": "m"}):
        with pytest.raises(b.RequestConflictError):
            guard.reserve(request.model_copy(update=changes))


def race(store, tenant, request=None):
    """Reserve in 20 threads at once, each with a guard of its own: the store has to do the locking."""
    barrier = Barrier(20)
    def run(_):
        guard = b.MonthlyBudgetGuard(store, tenant)
        barrier.wait()
        try:
            return guard.reserve(request or ask(guard, "10000"))
        except b.MonthlyCapExceededError:
            return None

    with ThreadPoolExecutor(20) as pool:
        return [item for item in pool.map(run, range(20)) if item]


def test_twenty_threads_cannot_go_over_the_limit(store, tenant):
    held = race(store, tenant)
    assert len(held) == len({item.reservation_id for item in held}) == 5
    assert b.MonthlyBudgetGuard(store, tenant).snapshot().held_krw == 50000


def test_twenty_threads_with_one_request_get_one_call(guard, store, tenant):
    held = race(store, tenant, ask(guard))
    assert (len(held), sum(item.may_call for item in held), guard.snapshot().held_krw) == (20, 1, 1000)


def test_a_new_month_starts_empty_but_open_reservations_move_along():
    guard, clock = at(datetime(2026, 12, 31, 14, 59, 59, tzinfo=timezone.utc))
    guard.settle(guard.reserve(ask(guard, "4000")).reservation_id, D(4000))
    held = guard.reserve(ask(guard, "1000"))
    clock[0] += timedelta(seconds=1)
    assert (guard.snapshot().month_key, guard.snapshot().remaining_krw) == ("2027-01", 49000)
    guard.settle(held.reservation_id, None)
    clock[0] += timedelta(days=60)
    with pytest.raises(b.UnsettledReservationError):
        guard.reserve(ask(guard, "1"))
    assert guard.settle(held.reservation_id, D(900)).month_key == "2026-12"
    assert guard.snapshot().remaining_krw == 50000


def test_an_abandoned_reservation_counts_as_unclear():
    guard, clock = at(NOW)
    held = guard.reserve(ask(guard, "1"))
    clock[0] += timedelta(hours=1)
    guard.release(guard.reserve(ask(guard, "1")).reservation_id)
    clock[0] += timedelta(seconds=1)
    with pytest.raises(b.UnsettledReservationError):
        guard.reserve(ask(guard, "1"))
    guard.settle(held.reservation_id, D(0))
    assert guard.reserve(ask(guard, "1")).may_call


def reindex(guard, **changes):
    return b.estimate_full_reindex_report(guard, **{
        "document_count": 10, "chunk_count": 200, "input_tokens": 1_000_000, "usd_per_million_input": D("0.15"),
        "krw_per_usd": D(1400), **changes})


def test_the_reindex_report_states_cost_rest_and_doubts():
    guard, _ = at(NOW)
    report = reindex(guard)
    assert (report.estimated_krw, report.remaining_krw, report.fits_budget, report.uncertainties) == (210, 50000, True, ())
    assert reindex(guard, input_tokens=1_000_000_000).fits_budget is False
    for unknown in ({"input_tokens": None}, {"input_tokens": 0}, {"usd_per_million_input": None}, {"krw_per_usd": None}):
        report = reindex(guard, **unknown)
        assert (report.estimated_krw, report.fits_budget, len(report.uncertainties)) == (None, None, 1)
    guard.settle(guard.reserve(ask(guard)).reservation_id, None)
    assert (reindex(guard).remaining_krw, reindex(guard).fits_budget) == (49000, None)
    report = reindex(b.MonthlyBudgetGuard(NoStore("open"), "t1"))
    assert (report.remaining_krw, report.fits_budget, report.uncertainties) == (None, None, ("the budget store failed",))


def test_postgres_hides_the_rows_of_another_tenant(pg_repo, tenant):
    guard = b.MonthlyBudgetGuard(b.PostgresBudgetStore(pg_repo), tenant)
    held = guard.reserve(ask(guard))
    other = b.MonthlyBudgetGuard(b.PostgresBudgetStore(pg_repo), tenant + "-other")
    assert other.snapshot().held_krw == 0
    with pytest.raises(b.ReservationStateError):
        other.release(held.reservation_id)
