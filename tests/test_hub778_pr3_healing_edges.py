"""HUB-778 PR 3, what the contract tests leave open: reads that do not wait, choices of the implementation, wrong hosts."""

from __future__ import annotations

import time
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from healing_pg import pg  # noqa: F401 - fixture
from psycopg.conninfo import make_conninfo
from test_hub778_pr3_heal_cli_contract import (  # noqa: F401 - box, heal and no_connection are fixtures
    QUARANTINE,
    SECRET,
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

from knowgate.domain import healing as h
from knowgate.domain import healing_policy as policy
from knowgate.improve import budget as b
from knowgate.improve.healing_probe import BudgetHealthProbe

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
