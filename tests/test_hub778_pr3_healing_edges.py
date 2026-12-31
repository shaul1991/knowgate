"""HUB-778 PR 3, what the contract tests leave open: reads that do not wait, choices of the implementation, wrong hosts."""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from functools import partial
from threading import Timer
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from healing_pg import pg  # noqa: F401 - fixture
from psycopg.conninfo import make_conninfo
from test_hub778_pr3_heal_cli_contract import (  # noqa: F401 - box, heal and no_connection are fixtures
    QUARANTINE,
    SECRET,
    _end_the_lock_session,
    _event,
    _settings,
    box,
    heal,
    no_connection,
)
from test_hub778_pr3_healing_runner_contract import (
    BACKFILL,
    HEAL,
    OBSERVE,
    UNRECORDED,
    World,
    _anomaly,
    _boom,
    _items,
)

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain import healing_policy as policy
from knowgate.healing.ledger import PostgresHealingLedger
from knowgate.improve import budget as b
from knowgate.improve.healing_probe import (
    BudgetHealthProbe,
    StaleReservationQuarantine,
)

# --- The budget ------------------------------------------------------------------------------------------------------


def test_pg_the_probe_does_not_wait_for_a_paid_call_that_holds_the_budget_lock(box: SimpleNamespace) -> None:  # noqa: F811
    stale = box.put()
    with box.pg.admin.transaction():
        box.pg.admin.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.paid_budget:{box.tenant}",))
        started = time.monotonic()
        found = BudgetHealthProbe(b.PostgresBudgetStore(box.pg.repo)).probe(box.tenant)
        assert time.monotonic() - started < 5
    assert [anomaly.target_key for anomaly in found.anomalies] == [stale]


def test_pg_what_is_only_for_reading_cannot_write(box: SimpleNamespace) -> None:  # noqa: F811
    stale, before = box.put(), box.reservations()
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction), \
            b.PostgresBudgetStore(box.pg.repo).reading(box.tenant) as ledger:
        ledger.save(ledger.get(stale).model_copy(update={"status": b.ReservationStatus.UNSETTLED_UNKNOWN}))
    assert box.reservations() == before


def test_a_limit_below_one_is_refused() -> None:
    for limit in (0, -1):  # a negative one would cut the newest off the end of a list
        with pytest.raises(ValueError):
            b.MonthlyBudgetGuard(b.MemoryBudgetStore(), "tenant").list_stale_pending(limit=limit)


def test_pg_a_database_in_repeatable_read_quarantines_nothing_and_says_so(box: SimpleNamespace) -> None:  # noqa: F811
    """The budget store refuses to write there. The reservation stays as it is, and the failure is recorded."""
    box.put()
    before = box.reservations()
    dsn = make_conninfo(box.pg.dsn, options=r"-c default_transaction_isolation=repeatable\ read")
    found = box.heal(box.cfg(dsn=dsn), "--once", "--apply")
    assert found.code == 1
    assert [(item["status"], item["reason_code"]) for item in found.json["items"]] == [("failed", "execute_failed")]
    assert box.reservations() == before and [row["event_kind"] for row in box.events()] == ["started", "failed"]


# --- The runner ------------------------------------------------------------------------------------------------------


def test_the_public_table_is_the_one_the_plan_uses() -> None:
    for kind in h.AnomalyKind:
        plan = policy.plan_healing(
            run_id=_event("t", "failed").run_id, tenant_id="t", mode=HEAL, breakers={}, now=_anomaly().observed_at,
            probes=[h.HealthProbeResult(probe="p", status=h.ProbeStatus.ANOMALOUS, anomalies=(_anomaly(kind=kind),))])
        assert plan.decisions[0].action is policy.automatic_action(kind)


def test_a_preview_shows_a_repeated_target_as_the_run_would_treat_it() -> None:
    assert _items(World(_anomaly(), _anomaly()).run(OBSERVE, apply=False), "status", "reason_code") == [
        ("planned", "action_allowed"), ("skipped", "duplicate_target")]


def test_an_action_without_an_executor_is_shown_and_not_recorded() -> None:
    from knowgate.healing.runner import HealingRunner

    world = World(_anomaly("doc-1", UNRECORDED))
    report = HealingRunner(world, [world.probe()], [world.executor(QUARANTINE)]).run_once("tenant", mode=HEAL, apply=True)
    assert [(item.action, item.status, item.reason_code) for item in report.items] == [(BACKFILL, "skipped", "no_executor")]
    assert report.exit_code == 1 and world.events == []


def test_a_policy_that_breaks_heals_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("knowgate.healing.runner.plan_healing", _boom)
    world = World(_anomaly())
    report = world.run()
    assert (report["errors"], report["items"], world.events) == (["plan_refused"], [], [])


def test_a_failure_after_the_lock_was_lost_is_not_recorded_either() -> None:
    """The attempt stays open and counts as one failure, so a second record of it is not needed."""
    world = World(_anomaly())

    def fail(target: str) -> None:
        world.lost = True
        _boom(target)

    world.on["execute"] = fail
    assert _items(world.run(), "status", "reason_code") == [("failed", "run_lock_lost")] and world.kinds() == ["started"]


def test_pg_a_second_lock_of_the_same_object_leaves_the_first_alone(box: SimpleNamespace) -> None:  # noqa: F811
    with box.ledger.run_lock(box.tenant):
        with box.ledger.run_lock(box.tenant) as second:
            assert second is False
        assert box.ledger.holds_run_lock(box.tenant) is True


# --- The command -----------------------------------------------------------------------------------------------------


def test_a_secret_target_is_not_repeated_by_an_error_about_something_else(heal: Any, no_connection: None) -> None:  # noqa: F811
    for changes, reason in (({}, "checked"), ({"healing_mode": "heal"}, " ")):
        found = heal(_settings(**changes), "reset", QUARANTINE.value, f"res {SECRET}", "--reason", reason)
        assert found.code == 2 and found.json["target_key"] is None


def test_pg_the_hint_names_the_tenant_that_was_looked_at(box: SimpleNamespace) -> None:  # noqa: F811
    """Without it, `budget resolve` would look for the reservation in the default tenant."""
    other = f"{box.tenant}$b"
    box.put(owner=other, age=timedelta(hours=2))
    assert box.heal(box.cfg(), "--once", "--apply", "--tenant", other).code == 1
    assert f"--tenant '{other}'" in box.heal(box.cfg(), "--once", "--tenant", other, text=True).out


def test_pg_a_reset_that_cannot_read_or_write_the_ledger_says_which(box: SimpleNamespace) -> None:  # noqa: F811
    argv = ("reset", QUARANTINE.value, "res-1", "--reason", "checked")
    box.ledger.append(_event(box.tenant, "failed"))
    read_only = make_conninfo(box.pg.dsn, options="-c default_transaction_read_only=on")
    assert box.heal(box.cfg(dsn=read_only), *argv).json["errors"] == ["ledger_write_failed"]
    box.pg.admin.execute("ALTER TABLE public.healing_events RENAME TO events_away")
    try:
        assert box.heal(box.cfg(), *argv).json["errors"] == ["ledger_unreadable"]
    finally:
        box.pg.admin.execute("ALTER TABLE public.events_away RENAME TO healing_events")
    assert len(box.events()) == 1


@pytest.mark.parametrize("tenant", [" p", "p ", "p q", "\uc5c6\uc74c", "p" * 201], ids=ascii)
def test_a_tenant_that_can_have_no_reservation_is_refused(heal: Any, no_connection: None, tenant: str) -> None:  # noqa: F811
    for argv in (("--once",), ("reset", QUARANTINE.value, "res-1", "--reason", "checked")):
        assert heal(_settings(healing_mode="heal"), *argv, "--tenant", tenant).json["errors"] == ["invalid_tenant"]


def test_pg_a_reset_during_a_run_changes_nothing(box: SimpleNamespace) -> None:  # noqa: F811
    """The attempt that is running would look like a failure, and the reset would hide how it ends."""
    argv = ("reset", QUARANTINE.value, "res-1", "--reason", "checked")
    with box.ledger.run_lock(box.tenant):
        box.ledger.append(_event(box.tenant, "started"))
        busy = box.heal(box.cfg(), *argv)
    assert (busy.code, busy.json["errors"], len(box.events())) == (2, ["run_lock_busy"], 1)
    assert box.heal(box.cfg(), *argv).code == 0


@pytest.mark.parametrize("moment, code, resets", [("before", 2, 0), ("after", 0, 1)])
def test_pg_a_reset_that_loses_its_lock_tells_what_was_written(
        box: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, moment: str, code: int, resets: int) -> None:  # noqa: F811
    name = "breakers" if moment == "before" else "reset_breaker"
    real = getattr(PostgresHealingLedger, name)

    def cut(self: Any, *args: Any, **options: Any) -> Any:
        done = real(self, *args, **options)
        _end_the_lock_session(box)
        return done

    box.ledger.append(_event(box.tenant, "failed"))
    monkeypatch.setattr(PostgresHealingLedger, name, cut)
    assert box.heal(box.cfg(), "reset", QUARANTINE.value, "res-1", "--reason", "checked").code == code
    assert [row["event_kind"] for row in box.events()].count("breaker_reset") == resets


# --- Nothing but fixed text on stderr --------------------------------------------------------------------------------


with_and_without_a_root_handler = pytest.mark.parametrize("attached", [False, True])


@contextmanager
def _logging(attached: bool) -> Iterator[None]:
    """Without a handler, Python writes warnings to stderr itself. The handlers of pytest would hide that."""
    before, logging.root.handlers = logging.root.handlers, [logging.StreamHandler(sys.stderr)] if attached else []
    try:
        yield
    finally:
        logging.root.handlers = before


def _assert_only_fixed_text(found: Any) -> None:
    assert found.err.splitlines() == [f"ERROR: {cli._HEAL_ERRORS[code]} ({code})" for code in found.json["errors"]]


@with_and_without_a_root_handler
def test_pg_a_pool_that_cannot_connect_does_not_say_why(
        box: SimpleNamespace, attached: bool, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    role = f"{box.tenant}-limited"
    box.pg.admin.execute(f"""CREATE ROLE "{role}" LOGIN CONNECTION LIMIT 1 PASSWORD 'ephemeral' IN ROLE knowgate_app""")
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", partial(PostgresKnowledgeRepository, pool_timeout=1))
    try:
        for argv in (("--once",), ("reset", QUARANTINE.value, "res-1", "--reason", "checked")):
            with _logging(attached):
                found = box.heal(box.cfg(dsn=make_conninfo(box.pg.dsn, user=role, password="ephemeral")), *argv)
            assert found.code == 2
            _assert_only_fixed_text(found)
    finally:
        box.pg.admin.execute(f'DROP ROLE "{role}"')
    assert logging.root.manager.disable == logging.NOTSET, "other commands keep their logs"


@with_and_without_a_root_handler
def test_pg_a_session_that_ends_does_not_show_its_connection(
        box: SimpleNamespace, attached: bool, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    box.put()
    monkeypatch.setattr(StaleReservationQuarantine, "verify", lambda *_: _end_the_lock_session(box))
    with _logging(attached):
        found = box.heal(box.cfg(), "--once", "--apply")
    assert found.json["errors"] == ["run_lock_lost"]
    _assert_only_fixed_text(found)


# --- Nothing waits without a limit -----------------------------------------------------------------------------------


@contextmanager
def _held(box: SimpleNamespace, statement: str) -> Iterator[None]:  # noqa: F811
    """Another session holds a lock. It lets go after eight seconds, so that a wait without a limit fails and ends."""
    with psycopg.connect(box.pg.admin_dsn) as other:
        other.execute(statement)
        release = Timer(8, other.close)
        release.start()
        try:
            yield
        finally:
            release.cancel()


@pytest.fixture
def short(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_HEAL_STATEMENT_TIMEOUT", timedelta(milliseconds=300), raising=False)


def test_pg_a_quarantine_gives_up_on_the_budget_lock(box: SimpleNamespace, short: None) -> None:  # noqa: F811
    for _ in range(5):
        box.put()
    before = box.reservations()
    with _held(box, f"SELECT pg_advisory_xact_lock(hashtextextended('knowgate.paid_budget:{box.tenant}', 0))"):
        found = box.heal(box.cfg(), "--once", "--apply")
    assert (found.code, found.json["errors"]) == (1, [])
    assert [(item["status"], item["reason_code"]) for item in found.json["items"]] == [("failed", "execute_failed")] * 5
    assert box.reservations() == before and [row["event_kind"] for row in box.events()] == ["started", "failed"] * 5


@pytest.mark.parametrize("lock, argv, error", [
    ("ACCESS EXCLUSIVE", ("--once",), "ledger_unreadable"), ("SHARE", ("--once", "--apply"), "ledger_write_failed"),
    ("ACCESS EXCLUSIVE", ("reset", QUARANTINE.value, "res-1", "--reason", "checked"), "ledger_unreadable")])
def test_pg_the_ledger_gives_up_on_a_locked_table(
        box: SimpleNamespace, short: None, lock: str, argv: tuple[str, ...], error: str) -> None:  # noqa: F811
    box.put()
    before = box.reservations()
    with _held(box, f"LOCK TABLE public.healing_events IN {lock} MODE"):
        found = box.heal(box.cfg(), *argv)
    assert (found.code, found.json["errors"]) == (2, [error])
    assert box.reservations() == before and box.events() == []


def test_pg_a_quarantine_that_was_done_but_not_verified_in_time_is_reported_by_the_next_run(
        box: SimpleNamespace, short: None, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    stale, real = box.put(), StaleReservationQuarantine.verify

    def verify(self: Any, *args: str) -> bool:
        with _held(box, "LOCK TABLE public.paid_call_reservations IN ACCESS EXCLUSIVE MODE"):
            return real(self, *args)

    monkeypatch.setattr(StaleReservationQuarantine, "verify", verify)
    found = box.heal(box.cfg(), "--once", "--apply")
    assert (found.code, found.json["items"][0]["reason_code"]) == (1, "verify_failed")
    assert box.reservations()[0]["status"] == "unsettled_unknown"
    again = box.heal(box.cfg(), "--once", "--apply")
    assert (again.code, again.json["next_steps"]) == (1, ["resolve_budget"])
    assert [(item["kind"], item["target_key"]) for item in again.json["items"]] == [("budget_unsettled", stale)]


def test_pg_the_limit_ends_with_its_transaction_and_is_not_for_paid_calls(box: SimpleNamespace) -> None:  # noqa: F811
    def limit(cur: Any) -> str:
        return cur.execute("SELECT current_setting('statement_timeout') AS value").fetchone()["value"]

    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        bounded = b.PostgresBudgetStore(repo, statement_timeout=timedelta(seconds=7))
        ledger = PostgresHealingLedger(repo, statement_timeout=timedelta(seconds=7))
        with bounded.transaction(box.tenant) as held:
            assert limit(held._cur) == "7s"
        ledger.breakers(box.tenant), ledger.database_time()
        with ledger.run_lock(box.tenant):
            assert limit(ledger._locks[box.tenant]) == "7s"
        with b.PostgresBudgetStore(repo).transaction(box.tenant) as held:
            assert limit(held._cur) == "0", "reserve, settle, release and budget resolve wait as before"
