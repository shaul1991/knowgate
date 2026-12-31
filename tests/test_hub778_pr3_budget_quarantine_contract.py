"""HUB-778 PR 3 failing contract tests, part 1: find and quarantine a stuck reservation without touching any money.

Written before the implementation. What they freeze:

1. `MonthlyBudgetGuard.list_stale_pending(limit=...)` and `quarantine_stale_pending(reservation_id)`: only `pending`, only
   over one hour by the time of the store, only the tenant of the guard. The status changes and nothing else does.
2. New calls stay refused after a quarantine, until the owner or a late settlement gives the real cost.
3. `knowgate.improve.healing_probe`: `BudgetHealthProbe(store)` (a HealthProbePort) and `StaleReservationQuarantine(store)`
   (a HealingExecutorPort). What could not be read is `unavailable`, never `ok`. The probe also reports what is
   `unsettled_unknown` (BUDGET_UNSETTLED, which nothing heals), so that a quarantine does not end the alarm.
4. `knowgate.domain.healing.TargetChangedError`: the target no longer needs the action. It is no failure.

The new names are looked up inside the tests, so that a missing one fails the tests that need it and not the collection.
The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

from __future__ import annotations

import importlib
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from threading import Barrier
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import psycopg
import pytest
from healing_pg import pg  # noqa: F401 - fixture

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.improve import budget as b
from knowgate.improve.budget import ReservationStatus as S

CLOCK = datetime(2019, 5, 31, 14, 30, tzinfo=UTC)  # far from the clock of this machine, and just before a month ends in Korea
MINUTE, HOUR = timedelta(minutes=1), timedelta(hours=1)
STALE, FRESH = 61 * MINUTE, 59 * MINUTE
QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
CANARY = "canary-of-a-row"


def _tenant() -> str:
    return f"hub778-pr3-{uuid4().hex[:12]}"


@pytest.fixture
def clock() -> list[datetime]:
    return [CLOCK]


@pytest.fixture(params=["memory", "postgres"])
def store(request: pytest.FixtureRequest, clock: list[datetime]) -> Any:
    if request.param == "memory":
        return b.MemoryBudgetStore(lambda: clock[0])
    return b.PostgresBudgetStore(request.getfixturevalue("pg").repo)


@pytest.fixture
def tenant() -> str:
    return _tenant()


def _put(store: Any, tenant: str, age: timedelta, status: S = S.PENDING, actual: str | None = None,
         **changes: Any) -> b.BudgetReservation:
    """A reservation made `age` ago by the time of the store."""
    with store.transaction(tenant) as ledger:
        at = ledger.now() - age
        reservation = b.BudgetReservation(**{
            "tenant_id": tenant, "caller_path": "gemini_generate", "model_id": "gemini-x",
            "max_estimated_krw": Decimal("123.456789"), "is_automatic": False, "approval_id": "a1",
            "request_id": uuid4().hex, "reservation_id": uuid4().hex, "month_key": b.kst_month_key(at), "reserved_at": at,
            "status": status, "actual_krw": None if actual is None else Decimal(actual)} | changes)
        ledger.save(reservation)
    return reservation


def _get(store: Any, tenant: str, reservation_id: str) -> b.BudgetReservation | None:
    with store.transaction(tenant) as ledger:
        return ledger.get(reservation_id)


def _ask(guard: b.MonthlyBudgetGuard, tenant: str, **changes: Any) -> b.BudgetReservation:
    return guard.reserve(b.BudgetReservationRequest(**{
        "tenant_id": tenant, "caller_path": "gemini_generate", "model_id": "gemini-x", "max_estimated_krw": Decimal(1),
        "is_automatic": False, "approval_id": "a1", "request_id": uuid4().hex} | changes))


def _module() -> Any:
    return importlib.import_module("knowgate.improve.healing_probe")


def _probe(store: Any) -> Any:
    return _module().BudgetHealthProbe(store)


def _executor(store: Any) -> Any:
    return _module().StaleReservationQuarantine(store)


# --- 1. The guard ----------------------------------------------------------------------------------------------------


def test_only_a_pending_reservation_of_more_than_an_hour_is_quarantined(store: Any, tenant: str) -> None:
    guard = b.MonthlyBudgetGuard(store, tenant)
    fresh, stale = _put(store, tenant, FRESH), _put(store, tenant, STALE)
    ended = [_put(store, tenant, STALE, S.SETTLED, "5"), _put(store, tenant, STALE, S.RELEASED),
             _put(store, tenant, STALE, S.UNSETTLED_UNKNOWN)]
    assert [found.reservation_id for found in guard.list_stale_pending(limit=10)] == [stale.reservation_id]
    for other in (fresh, *ended):  # settle(id, None) would block a released reservation again
        with pytest.raises(b.ReservationStateError):
            guard.quarantine_stale_pending(other.reservation_id)
        assert _get(store, tenant, other.reservation_id) == other
    with pytest.raises(b.ReservationStateError):
        guard.quarantine_stale_pending("unknown")

    closed = guard.quarantine_stale_pending(stale.reservation_id)
    assert closed == stale.model_copy(update={"status": S.UNSETTLED_UNKNOWN}), "only the status changes"
    assert _get(store, tenant, stale.reservation_id) == closed
    assert list(guard.list_stale_pending(limit=10)) == []
    with pytest.raises(b.ReservationStateError):
        guard.quarantine_stale_pending(stale.reservation_id)


def test_exactly_an_hour_is_not_over_an_hour(clock: list[datetime]) -> None:
    """The same limit at which reserve() starts to refuse, by the clock of the store."""
    store = b.MemoryBudgetStore(lambda: clock[0])
    guard, held = b.MonthlyBudgetGuard(store, "t"), _put(store, "t", HOUR)
    assert list(guard.list_stale_pending(limit=10)) == [] and guard.snapshot().has_unsettled is False
    with pytest.raises(b.ReservationStateError):
        guard.quarantine_stale_pending(held.reservation_id)
    clock[0] += timedelta(microseconds=1)
    assert guard.snapshot().has_unsettled is True
    assert [found.reservation_id for found in guard.list_stale_pending(limit=10)] == [held.reservation_id]
    assert guard.quarantine_stale_pending(held.reservation_id).status is S.UNSETTLED_UNKNOWN


def test_the_list_is_the_oldest_first_and_ends_at_the_limit(store: Any, tenant: str) -> None:
    guard = b.MonthlyBudgetGuard(store, tenant)
    held = [_put(store, tenant, HOUR + n * MINUTE).reservation_id for n in (3, 1, 4, 2)]
    oldest = [held[2], held[0], held[3], held[1]]
    assert [found.reservation_id for found in guard.list_stale_pending(limit=10)] == oldest
    assert [found.reservation_id for found in guard.list_stale_pending(limit=2)] == oldest[:2]


def test_a_quarantine_opens_no_call_and_changes_no_amount(store: Any, tenant: str, clock: list[datetime]) -> None:
    guard, spent = b.MonthlyBudgetGuard(store, tenant), _put(store, tenant, STALE, S.SETTLED, "7")
    stale = _put(store, tenant, STALE)
    before = guard.snapshot()
    assert before.has_unsettled is True and before.held_krw == stale.max_estimated_krw
    with pytest.raises(b.UnsettledReservationError):
        _ask(guard, tenant)
    guard.quarantine_stale_pending(stale.reservation_id)
    assert guard.snapshot() == before, "nothing spent, held or left has changed, and calls are still refused"
    with pytest.raises(b.UnsettledReservationError):
        _ask(guard, tenant)
    replayed = _ask(guard, tenant, request_id=stale.request_id, max_estimated_krw=stale.max_estimated_krw)
    assert replayed.may_call is False and replayed.reservation_id == stale.reservation_id
    clock[0] += timedelta(days=40)  # a new month does not help either; PostgreSQL has its own clock
    with pytest.raises(b.UnsettledReservationError):
        _ask(guard, tenant)

    guard.resolve_unsettled(stale.reservation_id, Decimal("1.5"))
    assert _get(store, tenant, stale.reservation_id).actual_krw == Decimal("1.5")
    assert _get(store, tenant, spent.reservation_id) == spent
    assert _ask(guard, tenant).may_call is True, "only the owner's amount opens it again"


def test_a_late_cost_is_recorded_after_a_quarantine_and_a_late_release_is_not(store: Any, tenant: str) -> None:
    guard = b.MonthlyBudgetGuard(store, tenant)
    stale = _put(store, tenant, STALE)
    guard.quarantine_stale_pending(stale.reservation_id)
    with pytest.raises(b.ReservationStateError):
        guard.release(stale.reservation_id)
    assert _get(store, tenant, stale.reservation_id).status is S.UNSETTLED_UNKNOWN
    guard.settle(stale.reservation_id, Decimal("9.25"))
    late = _get(store, tenant, stale.reservation_id)
    assert (late.status, late.actual_krw, late.month_key) == (S.SETTLED, Decimal("9.25"), stale.month_key)


def test_another_tenant_is_never_listed_or_changed(store: Any, tenant: str) -> None:
    other, shared = _tenant(), uuid4().hex
    mine, theirs = _put(store, tenant, STALE, reservation_id=shared), _put(store, other, STALE, reservation_id=shared)
    alone = _put(store, other, STALE)
    guard = b.MonthlyBudgetGuard(store, tenant)
    assert [found.tenant_id for found in guard.list_stale_pending(limit=10)] == [tenant]
    with pytest.raises(b.ReservationStateError):
        guard.quarantine_stale_pending(alone.reservation_id)
    guard.quarantine_stale_pending(mine.reservation_id)
    assert _get(store, other, shared) == theirs and _get(store, other, alone.reservation_id) == alone


def test_pg_tenants_stay_apart_for_a_role_without_row_security(pg: SimpleNamespace, tenant: str) -> None:  # noqa: F811
    other = _tenant()
    with PostgresKnowledgeRepository(pg.admin_dsn, allow_privileged_role=True) as privileged:
        store = b.PostgresBudgetStore(privileged)
        mine, theirs = _put(store, tenant, STALE), _put(store, other, STALE)
        found = _probe(store).probe(tenant)
        assert [anomaly.target_key for anomaly in found.anomalies] == [mine.reservation_id]
        with pytest.raises(b.ReservationStateError):
            b.MonthlyBudgetGuard(store, tenant).quarantine_stale_pending(theirs.reservation_id)
        assert _get(store, other, theirs.reservation_id) == theirs


# --- 2. The executor -------------------------------------------------------------------------------------------------


def test_executor_and_probe_are_the_ports_and_do_not_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected too early"))
    store = b.PostgresBudgetStore(PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none"))
    assert isinstance(_executor(store), h.HealingExecutorPort) and _executor(store).action is QUARANTINE
    assert isinstance(_probe(store), h.HealthProbePort) and _probe(store).name == "budget"


def test_executor_quarantines_and_verifies_by_reading_again(store: Any, tenant: str) -> None:
    executor, stale = _executor(store), _put(store, tenant, STALE)
    assert executor.verify(tenant, stale.reservation_id) is False, "pending is not contained"
    assert executor.execute(tenant, stale.reservation_id) is None
    assert executor.verify(tenant, stale.reservation_id) is True
    assert _get(store, tenant, stale.reservation_id) == stale.model_copy(update={"status": S.UNSETTLED_UNKNOWN})
    b.MonthlyBudgetGuard(store, tenant).settle(stale.reservation_id, Decimal(3))
    assert executor.verify(tenant, stale.reservation_id) is False, "verify remembers nothing"
    released = _put(store, tenant, STALE, S.RELEASED)
    assert [executor.verify(tenant, target) for target in (released.reservation_id, "unknown")] == [False, False]
    assert executor.verify(_tenant(), stale.reservation_id) is False


def test_executor_says_that_the_target_changed_and_leaves_it(store: Any, tenant: str) -> None:
    executor = _executor(store)
    for other in (_put(store, tenant, FRESH), _put(store, tenant, STALE, S.SETTLED, "5"),
                  _put(store, tenant, STALE, S.RELEASED), _put(store, tenant, STALE, S.UNSETTLED_UNKNOWN)):
        with pytest.raises(h.TargetChangedError):
            executor.execute(tenant, other.reservation_id)
        assert _get(store, tenant, other.reservation_id) == other
    with pytest.raises(h.TargetChangedError):
        executor.execute(tenant, "unknown")


@pytest.mark.parametrize("winner, actual", [("released", None), ("settled", "4")])
def test_pg_a_competitor_that_is_first_wins(pg: SimpleNamespace, tenant: str, winner: str, actual: str | None) -> None:  # noqa: F811
    """The competitor has the budget lock and has not committed yet, so the executor still sees `pending` before it waits."""
    store = b.PostgresBudgetStore(pg.repo)
    stale = _put(store, tenant, STALE)
    with ThreadPoolExecutor(1) as pool:
        with pg.admin.transaction():
            pg.admin.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.paid_budget:{tenant}",))
            pg.admin.execute("UPDATE public.paid_call_reservations SET status = %s, actual_krw = %s WHERE tenant_id = %s",
                             (winner, actual, tenant))
            late = pool.submit(_executor(store).execute, tenant, stale.reservation_id)
            time.sleep(0.5)
            assert not late.done(), "it has to wait for the budget lock of the tenant"
        with pytest.raises(h.TargetChangedError):
            late.result(timeout=20)
    row = _get(store, tenant, stale.reservation_id)
    assert (row.status, row.actual_krw) == (S(winner), actual and Decimal(actual))


def test_two_executors_at_once_change_it_once(store: Any, tenant: str) -> None:
    stale, start = _put(store, tenant, STALE), Barrier(2)

    def run(_: int) -> str:
        start.wait(timeout=20)
        try:
            _executor(store).execute(tenant, stale.reservation_id)
        except h.TargetChangedError:
            return "changed"
        return "done"

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(run, range(2))) == ["changed", "done"]


def test_pg_a_failing_database_is_a_failure_and_not_a_changed_target(pg: SimpleNamespace, tenant: str) -> None:  # noqa: F811
    store = b.PostgresBudgetStore(pg.repo)
    stale = _put(store, tenant, STALE)
    pg.admin.execute("ALTER TABLE public.paid_call_reservations RENAME TO reservations_away")
    try:
        with pytest.raises(Exception) as failed:
            _executor(store).execute(tenant, stale.reservation_id)
        assert not isinstance(failed.value, h.TargetChangedError)
        with pytest.raises(Exception):  # noqa: B017 - any error will do, but no answer
            _executor(store).verify(tenant, stale.reservation_id)
        found = _probe(store).probe(tenant)
        assert (found.status, found.anomalies) == (h.ProbeStatus.UNAVAILABLE, ())
    finally:
        pg.admin.execute("ALTER TABLE public.reservations_away RENAME TO paid_call_reservations")
    assert _get(store, tenant, stale.reservation_id) == stale


# --- 3. The probe ----------------------------------------------------------------------------------------------------


def test_probe_reports_the_stale_reservations_and_changes_nothing(store: Any, tenant: str) -> None:
    probe = _probe(store)
    fresh = _put(store, tenant, FRESH)
    _put(store, tenant, STALE, S.SETTLED, "5"), _put(store, tenant, STALE, S.RELEASED)
    assert probe.probe(tenant) == h.HealthProbeResult(probe="budget", status=h.ProbeStatus.OK, anomalies=())
    stale = _put(store, tenant, STALE)
    with store.transaction(tenant) as ledger:
        before = ledger.now()
    found = probe.probe(tenant)
    with store.transaction(tenant) as ledger:
        after = ledger.now()
    (anomaly,) = found.anomalies
    assert (found.probe, found.status, found.truncated) == ("budget", h.ProbeStatus.ANOMALOUS, False)
    assert (anomaly.kind, anomaly.target_key) == (h.AnomalyKind.BUDGET_PENDING_STALE, stale.reservation_id)
    assert before <= anomaly.observed_at <= after, "the time of the store, not of this machine"
    assert _get(store, tenant, stale.reservation_id) == stale and _get(store, tenant, fresh.reservation_id) == fresh


def test_probe_keeps_reporting_a_call_of_unknown_cost_until_it_is_settled(store: Any, tenant: str) -> None:
    """Otherwise the run after a quarantine would find nothing and exit 0 while every paid call is refused."""
    guard, probe, stale = b.MonthlyBudgetGuard(store, tenant), _probe(store), _put(store, tenant, STALE)
    guard.quarantine_stale_pending(stale.reservation_id)
    (anomaly,) = probe.probe(tenant).anomalies
    assert (anomaly.kind, anomaly.target_key) == (h.AnomalyKind.BUDGET_UNSETTLED, stale.reservation_id)
    guard.resolve_unsettled(stale.reservation_id, Decimal(2))
    assert probe.probe(tenant).status is h.ProbeStatus.OK


def test_probe_bounds_its_answer_and_says_that_there_is_more(store: Any, tenant: str) -> None:
    for _ in range(6):
        _put(store, tenant, STALE)
    six = _probe(store).probe(tenant)
    assert len(six.anomalies) == 6 or six.truncated, "one more than may be healed has to be visible"
    for _ in range(144):
        _put(store, tenant, STALE)
    many = _probe(store).probe(tenant)
    assert many.truncated is True and 5 < len(many.anomalies) <= 100


def test_probe_never_hides_a_stale_reservation_behind_those_of_unknown_cost(store: Any, tenant: str) -> None:
    """All of one read, so none is reported twice. Those of unknown cost are older here, and still come second."""
    for _ in range(7):
        _put(store, tenant, 5 * HOUR, S.UNSETTLED_UNKNOWN)
    stale = _put(store, tenant, STALE)
    found = _probe(store).probe(tenant)
    kinds = [anomaly.kind for anomaly in found.anomalies]
    assert kinds == [h.AnomalyKind.BUDGET_PENDING_STALE] + [h.AnomalyKind.BUDGET_UNSETTLED] * 7
    assert found.truncated is False and len({anomaly.target_key for anomaly in found.anomalies}) == 8
    for _ in range(143):
        _put(store, tenant, 5 * HOUR, S.UNSETTLED_UNKNOWN)
    many = _probe(store).probe(tenant)
    assert many.anomalies[0].target_key == stale.reservation_id
    assert many.truncated is True and len(many.anomalies) <= 100


@pytest.mark.parametrize("blank", ["", "  ", None])
def test_a_blank_tenant_is_not_a_healthy_tenant(store: Any, blank: Any) -> None:
    """Row security answers an empty tenant with no rows, which looks like no stuck reservation."""
    try:
        found = _probe(store).probe(blank)
    except ValueError:
        return
    assert found.status is h.ProbeStatus.UNAVAILABLE


def test_a_store_that_breaks_is_unavailable_without_its_message(tenant: str, caplog: pytest.LogCaptureFixture,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    class Broken:
        def transaction(self, tenant_id: str) -> Any:
            raise psycopg.OperationalError(f"host {CANARY}")

    found = _probe(Broken()).probe(tenant)
    assert (found.status, found.anomalies) == (h.ProbeStatus.UNAVAILABLE, ())
    out = capsys.readouterr()
    assert CANARY not in f"{found!r}{caplog.text}{out.out}{out.err}"


def test_pg_probe_gives_up_on_a_table_that_is_locked(pg: SimpleNamespace, tenant: str) -> None:  # noqa: F811
    with PostgresKnowledgeRepository(pg.dsn, pool_max_size=1) as repo, ThreadPoolExecutor(1) as pool:
        probe = _probe(b.PostgresBudgetStore(repo))
        with pg.admin.transaction():
            pg.admin.execute("LOCK TABLE public.paid_call_reservations IN ACCESS EXCLUSIVE MODE")
            found = pool.submit(probe.probe, tenant)
            try:
                status = found.result(timeout=30).status
            except TimeoutError:
                status = None
        assert status is h.ProbeStatus.UNAVAILABLE, "it needs a statement_timeout of less than 30 seconds"
        assert probe.probe(tenant).status is h.ProbeStatus.OK
        with repo._connect() as conn:  # the only connection of the pool
            left = conn.execute("""SELECT current_setting('statement_timeout') AS timeout,
                current_setting('transaction_read_only') AS read_only, current_setting('app.tenant_id', true) AS tenant""").fetchone()
        assert (left["timeout"], left["read_only"], left["tenant"] or "") == ("0", "off", ""), "a setting outlived its transaction"
