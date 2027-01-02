"""HUB-778 PR 3 failing contract tests, part 3: the setting, `knowgate heal`, the ledger additions and PostgreSQL.

Written before the implementation. What they freeze:

1. `KNOWGATE_HEALING_MODE` = off (default) | observe | heal. An unknown value is refused when the settings load.
2. `knowgate heal --once [--scope budget|ledger|all] [--tenant T] [--apply] [--json]` and
   `knowgate heal reset <action> <target> --reason R [--tenant T] [--json]`: exit codes, JSON, and no connection at all
   when the answer is known without one.
3. The quarantine runs only while KNOWGATE_METABOLISM_MODE=propose, because only then the owner can settle it afterwards.
4. `PostgresHealingLedger`: `database_time`, `holds_run_lock`, `chronic_actions`; a run lock that does not keep the
   database from cleaning up; a reset reason under the rule of `budget resolve`; no invisible characters in a target.
5. Boundaries: no other command, route or tool, no migration, no new exception.

The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterator
from contextlib import suppress
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from healing_pg import pg, rows  # noqa: F401 - pg is a fixture
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import TypeAdapter, ValidationError

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain import healing as h
from knowgate.domain.secret_text import contains_secret
from knowgate.healing.ledger import PostgresHealingLedger
from knowgate.improve import budget as b
from knowgate.improve.types import Reason

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "knowgate"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
# SHA-256 over sorted "<name> <file-sha256>\n" lines for db/migrations/001..050*.sql. The one value of the contract that
# the implementer fills in, after the rebase onto the commit that edits the comments of 050 and before anything else.
MIGRATIONS_001_050_SHA256: str | None = "738a75929ed39da773b315f69b586275ec6f10f1c38602fa488bb3fdadeccc86"

QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
MINUTE = timedelta(minutes=1)
CANARY = "canary-of-a-row"
SECRET = "sk" + "-proj-" + "hub778canary0123456789abcdef"  # assembled, so that this file holds no secret
RUN_KEYS = {"schema_version", "scope", "metabolism_mode", "next_steps", "run_id", "tenant_id", "mode", "apply",
            "evaluated_at", "status", "exit_code", "errors", "probes", "not_checked", "items", "chronic_actions"}
RESET_KEYS = {"schema_version", "tenant_id", "action", "target_key", "status", "exit_code", "errors", "occurred_at"}


def _settings(**changes: Any) -> Settings:
    return Settings(**{"_env_file": None, "knowgate_storage_backend": "postgres", "knowgate_default_tenant": "tenant",
                       "knowgate_database_url": "postgresql://nobody@127.0.0.1:1/none"} | changes)


@pytest.fixture
def heal(capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture) -> Callable[..., Any]:
    """Runs `knowgate heal ...` and checks what is true of every answer."""
    def run(cfg: Settings, *argv: str, text: bool = False) -> Any:
        assert "heal" in cli._build_parser(cfg).format_usage(), "missing `knowgate heal`"
        capsys.readouterr()
        try:
            code = cli.main(["heal", *argv, *([] if text else ["--json"])], cfg)
        except SystemExit as exit_:
            code = exit_.code
        out = capsys.readouterr()
        shown = out.out + out.err + caplog.text
        password = conninfo_to_dict(cfg.knowgate_database_url).get("password")
        for hidden in (CANARY, SECRET, "DETAIL", "Traceback", "postgresql://", *([password] if password else [])):
            assert hidden not in shown, hidden
        if text:
            return SimpleNamespace(code=code, out=out.out, err=out.err)
        if not out.out:  # argparse
            return SimpleNamespace(code=code, json=None, err=out.err)
        report = json.loads(out.out)  # one document and nothing else
        assert set(report) == (RESET_KEYS if "reset" in argv else RUN_KEYS)
        assert (report["exit_code"], report["schema_version"]) == (code, 1)
        assert bool(report["errors"]) == (code == 2) == bool(out.err), "stderr says it too"
        return SimpleNamespace(code=code, json=report, err=out.err)
    return run


@pytest.fixture
def no_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected"))
    monkeypatch.setattr(psycopg, "connect", lambda *_, **__: pytest.fail("connected"))


# --- 1. The setting --------------------------------------------------------------------------------------------------


def test_healing_mode_is_off_unless_set_and_refuses_what_it_does_not_know(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KNOWGATE_HEALING_MODE", "HEALING_MODE"):
        monkeypatch.delenv(name, raising=False)
    assert Settings(_env_file=None).healing_mode == "off"
    for given, mode in (("", "off"), ("  ", "off"), ("off", "off"), (" Observe ", "observe"), ("HEAL", "heal")):
        monkeypatch.setenv("KNOWGATE_HEALING_MODE", given)
        assert Settings(_env_file=None).healing_mode == mode
    for unknown in ("on", "true", "propose", "heal,observe", "auto"):
        monkeypatch.setenv("KNOWGATE_HEALING_MODE", unknown)
        with pytest.raises(ValidationError):
            Settings(_env_file=None)


def test_an_unknown_mode_stops_the_command_without_being_repeated(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_connection: None) -> None:
    monkeypatch.setenv("KNOWGATE_HEALING_MODE", CANARY)
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(_env_file=None))
    assert cli.main(["heal", "--once"]) == 2
    out = capsys.readouterr()
    assert "healing_mode" in out.err and CANARY not in out.out + out.err


# --- 2. Answers without a connection ---------------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ["postgres", "memory"])
@pytest.mark.parametrize("extra", [(), ("--apply",)], ids=["preview", "apply"])
def test_off_does_not_connect_and_says_that_it_is_off(heal: Any, no_connection: None, backend: str, extra: tuple[str, ...]) -> None:
    """The schedule keeps its --apply when the owner switches the mode off, so that is no error."""
    cfg = _settings(knowgate_storage_backend=backend)
    found = heal(cfg, "--once", *extra)
    assert (found.code, found.json["status"], found.json["mode"], found.json["run_id"], found.json["probes"]) == (
        0, "disabled", "off", None, [])
    assert "off" in heal(cfg, "--once", *extra, text=True).out


@pytest.mark.parametrize("changes, argv, error", [
    ({"healing_mode": "observe"}, ("--once", "--apply"), "apply_needs_heal_mode"),
    ({"healing_mode": "observe", "knowgate_storage_backend": "memory"}, ("--once",), "not_postgres"),
    ({"healing_mode": "heal", "knowgate_storage_backend": "memory"}, ("--once", "--apply"), "not_postgres"),
    ({"healing_mode": "heal"}, ("--once", "--tenant", " "), "invalid_tenant"),
    ({}, ("reset", QUARANTINE.value, "res-1", "--reason", "checked"), "reset_needs_heal_mode"),
    ({"healing_mode": "observe"}, ("reset", QUARANTINE.value, "res-1", "--reason", "checked"), "reset_needs_heal_mode"),
    ({"healing_mode": "heal", "knowgate_storage_backend": "memory"},
     ("reset", QUARANTINE.value, "res-1", "--reason", "checked"), "not_postgres"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", " "), "invalid_reason"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", f"rotated {SECRET}"), "invalid_reason"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", "ok\nsecond line"), "invalid_reason"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", "\u200b"), "invalid_reason"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", "n" * 501), "invalid_reason"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, f"res {SECRET}", "--reason", "checked"), "invalid_target"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res\u202e1", "--reason", "checked"), "invalid_target"),
    ({"healing_mode": "heal"}, ("reset", QUARANTINE.value, "res-1", "--reason", "checked", "--tenant", ""), "invalid_tenant"),
], ids=lambda value: None if isinstance(value, dict) else ascii(value)[:40])
def test_what_is_refused_beforehand_does_not_connect(
        heal: Any, no_connection: None, changes: dict[str, Any], argv: tuple[str, ...], error: str) -> None:
    found = heal(_settings(**changes), *argv)
    assert (found.code, found.json["errors"], found.json["status"]) == (2, [error], "error")


@pytest.mark.parametrize("argv", [
    (), ("--apply",), ("--once", "reset", QUARANTINE.value, "res-1", "--reason", "checked"),
    ("--apply", "reset", QUARANTINE.value, "res-1", "--reason", "checked"),
    ("reset", QUARANTINE.value, "res-1"), ("reset", QUARANTINE.value, "--reason", "checked"),
    ("reset", "purge", "res-1", "--reason", "checked"), ("reset", QUARANTINE.value, "res-1", "--reason", "checked", "--apply"),
    ("--once", "--mode", "heal"), ("--once", "--force"),
    ("--once", "--scope", "rebuild"), ("--once", "--scope", ""),
], ids=" ".join)
def test_the_command_line_is_refused(heal: Any, no_connection: None, argv: tuple[str, ...]) -> None:
    found = heal(_settings(healing_mode="heal"), *argv)
    assert found.code == 2 and found.json is None


def test_a_database_that_cannot_be_reached_is_an_error_without_its_message(heal: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any) -> None:
        raise RuntimeError(f"connection to {CANARY} with {SECRET} failed")

    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", fail)
    for argv in (("--once",), ("--once", "--apply"), ("reset", QUARANTINE.value, "res-1", "--reason", "checked")):
        found = heal(_settings(healing_mode="heal", metabolism_mode="propose"), *argv)
        assert (found.code, found.json["errors"]) == (2, ["database_unavailable"])
        assert heal(_settings(healing_mode="heal"), *argv, text=True).err.startswith("ERROR: ")


# --- 3. The command on PostgreSQL ------------------------------------------------------------------------------------


@pytest.fixture
def box(pg: SimpleNamespace, heal: Any) -> Iterator[SimpleNamespace]:  # noqa: F811
    tenant = f"hub778-pr3-{uuid4().hex[:12]}"
    store = b.PostgresBudgetStore(pg.repo)

    def put(age: timedelta = 61 * MINUTE, owner: str = tenant, **changes: Any) -> str:
        with store.transaction(owner) as ledger:
            at = ledger.now() - age
            reservation = b.BudgetReservation(**{
                "tenant_id": owner, "caller_path": "gemini_generate", "model_id": "gemini-x",
                "max_estimated_krw": Decimal(100), "is_automatic": False, "approval_id": "a1", "request_id": uuid4().hex,
                "reservation_id": uuid4().hex, "month_key": b.kst_month_key(at), "reserved_at": at} | changes)
            ledger.save(reservation)
        return reservation.reservation_id

    def cfg(healing: str = "heal", metabolism: str = "propose", dsn: str = pg.dsn) -> Settings:
        return _settings(healing_mode=healing, metabolism_mode=metabolism, knowgate_database_url=dsn,
                         knowgate_default_tenant=tenant, knowgate_db_pool_max=1)  # a run needs two connections anyway

    yield SimpleNamespace(
        pg=pg, tenant=tenant, put=put, cfg=cfg, heal=heal, guard=b.MonthlyBudgetGuard(store, tenant),
        ledger=PostgresHealingLedger(pg.repo),
        reservations=lambda owner=tenant: rows(pg, "paid_call_reservations", owner, "reserved_at, reservation_id"),
        events=lambda owner=tenant: rows(pg, "healing_events", owner, "occurred_at"))


def _items(found: Any, *names: str) -> list[tuple[Any, ...]]:
    return [tuple(item[name] for name in names) for item in found.json["items"]]


def test_pg_with_metabolism_on_observe_nothing_is_quarantined(box: SimpleNamespace) -> None:
    """KNOWGATE_METABOLISM_MODE=observe: the owner could not settle a quarantined call, so it stays as it is."""
    healthy = box.heal(box.cfg("observe", "observe"), "--once")
    assert (healthy.code, healthy.json["status"], healthy.json["items"], healthy.json["next_steps"]) == (0, "ok", [], [])
    assert healthy.json["probes"] == [{"probe": "budget", "status": "ok", "anomaly_count": 0, "truncated": False,
                                         "examined": None}]
    assert (healthy.json["scope"], healthy.json["metabolism_mode"], healthy.json["apply"]) == ("budget", "observe", False)
    assert UUID(healthy.json["run_id"]) and healthy.json["evaluated_at"]

    stale, before = box.put(), box.reservations()
    for healing, metabolism, extra in (("observe", "observe", ()), ("heal", "observe", ()), ("heal", "observe", ("--apply",)),
                                       ("heal", "off", ("--apply",))):
        found = box.heal(box.cfg(healing, metabolism), "--once", *extra)
        assert (found.code, found.json["status"], found.json["next_steps"]) == (1, "attention", ["set_metabolism_propose"])
        assert _items(found, "kind", "target_key", "verdict", "action", "status", "reason_code", "verified") == [
            ("budget_pending_stale", stale, "heal", QUARANTINE.value, "skipped", "metabolism_mode_not_propose", False)]
    text = box.heal(box.cfg("observe", "observe"), "--once", text=True)
    assert text.code == 1 and stale in text.out and "KNOWGATE_METABOLISM_MODE=propose" in text.out
    assert box.reservations() == before and box.events() == []


@pytest.mark.parametrize("healing", ["observe", "heal"])
def test_pg_a_preview_works_in_a_database_that_refuses_every_write(box: SimpleNamespace, healing: str) -> None:
    stale = box.put()
    cfg = box.cfg(healing, dsn=make_conninfo(box.pg.dsn, options="-c default_transaction_read_only=on"))
    found = box.heal(cfg, "--once")
    assert (found.code, found.json["errors"]) == (1, []) and _items(found, "target_key", "status") == [(stale, "planned")]
    if healing == "heal":
        found = box.heal(cfg, "--once", "--apply")
        assert (found.code, found.json["errors"]) == (2, ["ledger_write_failed"])
        assert _items(found, "status", "verified") == [("skipped", False)]
    assert [row["status"] for row in box.reservations()] == ["pending"] and box.events() == []


def test_pg_from_a_stuck_reservation_to_the_owner_and_back_to_normal(box: SimpleNamespace) -> None:
    fresh, stale = box.put(59 * MINUTE), box.put()
    before = {row["reservation_id"]: row for row in box.reservations()}
    found = box.heal(box.cfg(), "--once", "--apply")
    assert (found.code, found.json["errors"], found.json["next_steps"]) == (1, [], ["resolve_budget"])
    assert _items(found, "kind", "target_key", "status", "verified") == [("budget_pending_stale", stale, "contained", True)]
    after = {row["reservation_id"]: row for row in box.reservations()}
    assert after == before | {stale: before[stale] | {"status": "unsettled_unknown"}}, "one status, no amount, no other row"
    started, ended = box.events()
    assert (started["event_kind"], ended["event_kind"], started["target_key"], ended["target_key"]) == (
        "started", "contained", stale, stale)
    assert started["attempt_id"] == ended["attempt_id"] and str(started["run_id"]) == found.json["run_id"]

    for metabolism, steps in (("propose", ["resolve_budget"]), ("observe", ["set_metabolism_propose", "resolve_budget"])):
        for extra in (("--apply",), ()):
            again = box.heal(box.cfg(metabolism=metabolism), "--once", *extra)
            assert (again.code, again.json["next_steps"]) == (1, steps), "calls stay blocked, so the alarm stays"
            assert _items(again, "kind", "target_key", "verdict", "status") == [("budget_unsettled", stale, "escalate", "skipped")]
        text = box.heal(box.cfg(metabolism=metabolism), "--once", text=True).out
        assert "knowgate metabolism budget resolve" in text and stale in text
        assert ("KNOWGATE_METABOLISM_MODE=propose" in text) is (metabolism == "observe")
    assert len(box.events()) == 2

    assert cli.main(["metabolism", "budget", "resolve", stale, "--actual-krw", "3"], box.cfg()) == 0
    healthy = box.heal(box.cfg(), "--once", "--apply")
    assert (healthy.code, healthy.json["status"], healthy.json["items"]) == (0, "ok", [])
    assert box.guard.snapshot().has_unsettled is False and fresh in {row["reservation_id"] for row in box.reservations()}


def test_pg_six_stuck_reservations_change_nothing(box: SimpleNamespace) -> None:
    for _ in range(6):
        box.put()
    before = box.reservations()
    found = box.heal(box.cfg(), "--once", "--apply")
    assert found.code == 1 and set(_items(found, "status", "reason_code")) == {("skipped", "blast_radius_exceeded")}
    assert box.reservations() == before and box.events() == []


def test_pg_a_long_list_says_that_it_was_cut(box: SimpleNamespace) -> None:
    for _ in range(150):
        box.put(status=b.ReservationStatus.UNSETTLED_UNKNOWN)
    found = box.heal(box.cfg(), "--once", "--apply")
    assert found.code == 1 and found.json["probes"][0]["truncated"] is True and box.events() == []


def test_pg_only_the_named_tenant_is_touched(box: SimpleNamespace) -> None:
    other = f"{box.tenant}-b"
    theirs, _ = box.put(owner=other), box.put()
    before = box.reservations(other)
    assert box.heal(box.cfg(), "--once", "--apply").json["tenant_id"] == box.tenant
    assert box.reservations(other) == before and box.events(other) == []
    found = box.heal(box.cfg(), "--once", "--apply", "--tenant", other)
    assert found.json["tenant_id"] == other and _items(found, "target_key") == [(theirs,)]


def test_pg_what_cannot_be_read_is_exit_2(box: SimpleNamespace) -> None:
    box.put()
    for table, error in (("paid_call_reservations", "probe_unavailable"), ("healing_events", "ledger_unreadable")):
        box.pg.admin.execute(f"ALTER TABLE public.{table} RENAME TO {CANARY.replace('-', '_')}")
        try:
            for extra in ((), ("--apply",)):
                found = box.heal(box.cfg(), "--once", *extra)
                assert found.code == 2 and error in found.json["errors"]
        finally:
            box.pg.admin.execute(f"ALTER TABLE public.{CANARY.replace('-', '_')} RENAME TO {table}")
    assert [row["status"] for row in box.reservations()] == ["pending"] and box.events() == []


def test_pg_a_reservation_id_that_cannot_be_shown_is_not_skipped_in_silence(box: SimpleNamespace) -> None:
    box.put(reservation_id="pass" + "word=" + CANARY)
    found = box.heal(box.cfg(), "--once", "--apply")
    assert (found.code, found.json["errors"]) == (2, ["probe_unavailable"])
    assert [row["status"] for row in box.reservations()] == ["pending"]


def test_pg_a_second_run_leaves_at_once(box: SimpleNamespace) -> None:
    box.put()
    with box.ledger.run_lock(box.tenant) as held:
        assert held is True
        found = box.heal(box.cfg(), "--once", "--apply")
    assert (found.code, found.json["errors"], found.json["items"]) == (2, ["run_lock_busy"], [])
    assert box.events() == []


# --- 4. The owner's reset --------------------------------------------------------------------------------------------


def _event(tenant: str, kind: str, target: str = "res-1", action: h.HealingActionKind = QUARANTINE) -> h.HealingEvent:
    return h.HealingEvent.model_validate({
        "tenant_id": tenant, "event_id": uuid4(), "run_id": uuid4(), "attempt_id": uuid4(), "event_kind": kind,
        "action_kind": action, "target_key": target, "reason_code": "some_reason", "actor": "loop",
        "occurred_at": "2026-01-01T00:00:00Z"}, strict=False)


def test_pg_reset_closes_the_breaker_and_the_next_run_heals(box: SimpleNamespace) -> None:
    stale = box.put()
    for _ in range(3):
        box.ledger.append(_event(box.tenant, "failed", stale))
    blocked = box.heal(box.cfg(), "--once", "--apply")
    assert blocked.code == 1 and _items(blocked, "verdict", "status") == [("blocked", "skipped")]
    for metabolism in ("observe", "propose"):  # it settles nothing, so it does not depend on that mode
        box.ledger.append(_event(box.tenant, "failed", stale))
        done = box.heal(box.cfg(metabolism=metabolism), "reset", QUARANTINE.value, stale, "--reason", "원인 확인 후 해제")
        assert (done.code, done.json["status"], done.json["errors"]) == (0, "reset", [])
        assert (done.json["tenant_id"], done.json["action"], done.json["target_key"]) == (box.tenant, QUARANTINE.value, stale)
    last = box.events()[-1]
    assert (last["event_kind"], last["actor"], last["note"]) == ("breaker_reset", "owner", "원인 확인 후 해제")
    assert _items(box.heal(box.cfg(), "--once", "--apply"), "status") == [("contained",)]


def test_pg_reset_of_what_has_no_failure_writes_nothing(box: SimpleNamespace) -> None:
    """A typo would answer `done` while the real breaker stays open."""
    for _ in range(3):
        box.ledger.append(_event(box.tenant, "failed"))
    box.ledger.append(_event(box.tenant, "healed", "res-2"))
    before = box.events()
    for action, target in ((QUARANTINE, "res-9"), (BACKFILL, "res-1"), (QUARANTINE, "res-2")):
        found = box.heal(box.cfg(), "reset", action.value, target, "--reason", "checked")
        assert (found.code, found.json["errors"]) == (2, ["nothing_to_reset"])
    assert box.heal(box.cfg(), "reset", QUARANTINE.value, "res-1", "--reason", "x", "--tenant", f"{box.tenant}-b").code == 2
    assert box.events() == before and box.events(f"{box.tenant}-b") == []


def test_pg_reset_does_not_fall_back_to_the_default_tenant(box: SimpleNamespace) -> None:
    """argparse lets the default of a subcommand win over what was given before it."""
    box.ledger.append(_event(box.tenant, "failed"))
    found = box.heal(box.cfg(), "--tenant", f"{box.tenant}-b", "reset", QUARANTINE.value, "res-1", "--reason", "checked")
    assert found.code == 2 and len(box.events()) == 1


# --- 5. What the ledger adds -----------------------------------------------------------------------------------------


def _end_the_lock_session(box: SimpleNamespace) -> None:
    ended = box.pg.admin.execute(
        """SELECT pg_terminate_backend(pid, 5000) AS ended FROM pg_locks WHERE locktype = 'advisory' AND granted
           AND database = (SELECT oid FROM pg_database WHERE datname = current_database())""").fetchall()
    assert ended == [{"ended": True}], "exactly the run lock is held"


def test_pg_holds_run_lock_asks_the_session_of_the_lock(box: SimpleNamespace) -> None:
    ledger = box.ledger
    assert ledger.holds_run_lock(box.tenant) is False
    with ledger.run_lock(box.tenant) as held:
        assert held is True and ledger.holds_run_lock(box.tenant) is True and ledger.holds_run_lock("another") is False
        other = PostgresHealingLedger(box.pg.repo)
        with other.run_lock(box.tenant) as second:
            assert second is False and other.holds_run_lock(box.tenant) is False
    assert ledger.holds_run_lock(box.tenant) is False
    with suppress(psycopg.Error), ledger.run_lock(box.tenant):  # it may raise when it ends, or know already
        _end_the_lock_session(box)
        assert ledger.holds_run_lock(box.tenant) is False
        with PostgresHealingLedger(box.pg.repo).run_lock(box.tenant) as taken:
            assert taken is True and ledger.holds_run_lock(box.tenant) is False, "another run has it now"
    with ledger.run_lock(box.tenant) as again:
        assert again is True and ledger.holds_run_lock(box.tenant) is True


@pytest.mark.parametrize("moment", ["before", "after"])
def test_pg_a_run_whose_lock_session_ends_stops_before_the_next_started(box: SimpleNamespace, moment: str) -> None:
    from knowgate.healing.runner import HealingRunner
    from knowgate.improve.healing_probe import (
        BudgetHealthProbe,
        StaleReservationQuarantine,
    )

    first, second = box.put(63 * MINUTE), box.put(62 * MINUTE)
    store = b.PostgresBudgetStore(box.pg.repo)

    class Cut(StaleReservationQuarantine):
        def execute(self, tenant_id: str, target_key: str) -> None:
            if moment == "before":
                _end_the_lock_session(box)
            super().execute(tenant_id, target_key)
            if moment == "after":
                _end_the_lock_session(box)

    report = HealingRunner(box.ledger, [BudgetHealthProbe(store)], [Cut(store)]).run_once(
        box.tenant, mode=h.HealingMode.HEAL, apply=True)
    assert report.exit_code == 2 and list(report.errors) == ["run_lock_lost"]
    assert {row["reservation_id"]: row["status"] for row in box.reservations()} == {
        first: "unsettled_unknown", second: "pending"}
    events = box.events()
    assert [row["target_key"] for row in events if row["event_kind"] == "started"] == [first]
    assert not {"contained", "healed"} & {row["event_kind"] for row in events}
    assert box.ledger.breakers(box.tenant)[QUARANTINE, first].consecutive_failures == 1


@pytest.mark.parametrize("isolation", ["read committed", "repeatable read"])
def test_pg_the_run_lock_does_not_keep_dead_rows(box: SimpleNamespace, isolation: str) -> None:
    dsn = make_conninfo(box.pg.dsn, options=f"-c default_transaction_isolation={isolation.replace(' ', chr(92) + ' ')}")
    admin, notices = box.pg.admin, []
    handler = lambda diagnostic: notices.append(diagnostic.message_primary)
    admin.add_notice_handler(handler)
    admin.execute("CREATE TABLE public.vacuum_check AS SELECT generate_series(1, 1000) AS n")
    try:
        with PostgresKnowledgeRepository(dsn, pool_max_size=2) as repo:
            ledger = PostgresHealingLedger(repo)
            with ledger.run_lock(box.tenant) as held:
                assert held is True
                for _ in range(2):  # as soon as it is held, and after it was asked for
                    assert admin.execute(
                        """SELECT backend_xmin::text AS xmin FROM pg_stat_activity JOIN pg_locks USING (pid) WHERE locktype = 'advisory'
                           AND database = (SELECT oid FROM pg_database WHERE datname = current_database())""").fetchall() == [
                               {"xmin": None}], "the lock keeps a snapshot"
                    assert ledger.holds_run_lock(box.tenant) is True
                admin.execute("DELETE FROM public.vacuum_check")
                admin.execute("SET client_min_messages = info")
                admin.execute("VACUUM (VERBOSE, TRUNCATE false) public.vacuum_check")
        assert "1000 removed" in " ".join(notices) and " 0 are dead but not yet removable" in " ".join(notices)
    finally:
        admin.remove_notice_handler(handler)
        admin.execute("RESET client_min_messages")
        admin.execute("DROP TABLE public.vacuum_check")


def test_pg_time_and_recurrence_come_from_the_database_and_the_tenant(box: SimpleNamespace) -> None:
    def now() -> Any:
        return box.pg.admin.execute("SELECT clock_timestamp() AS at").fetchone()["at"]

    before = now()
    assert before <= box.ledger.database_time() <= now()

    def past(tenant: str, kind: str, days: int, action: h.HealingActionKind = BACKFILL) -> None:
        box.pg.admin.execute(
            """INSERT INTO public.healing_events (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind,
                   target_key, reason_code, actor, occurred_at)
               VALUES (%s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), %s, %s, 'doc-1', 'some_reason', 'loop',
                   clock_timestamp() - %s * interval '1 day')""", (tenant, kind, action, days))

    for days in (1, 2, 3):
        past(f"{box.tenant}-b", "healed", days)
        past(box.tenant, "failed", days)
    past(box.tenant, "healed", 1), past(box.tenant, "healed", 2), past(box.tenant, "healed", 8)
    past(box.tenant, "contained", 3, QUARANTINE)
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:  # without row security
        for ledger in (box.ledger, PostgresHealingLedger(privileged)):
            assert ledger.chronic_actions(box.tenant) == frozenset()
    past(box.tenant, "contained", 4)
    assert box.ledger.chronic_actions(box.tenant) == {BACKFILL}
    for blank in ("", " ", None):
        with pytest.raises(ValueError):
            box.ledger.chronic_actions(blank)
    found = box.heal(box.cfg("observe"), "--once")
    assert (found.code, found.json["chronic_actions"]) == (1, [BACKFILL.value])


def test_pg_a_reset_reason_follows_the_rule_of_budget_resolve(box: SimpleNamespace) -> None:
    """What is stored here is never removed, so it is refused before it is stored."""
    for reason in ("checked", "원인 확인", "  trimmed  ", "ok\nsecond", "ok\x1b[31m", "\u200b", "\u2800", "nul\x00", "tab\there",
                   "n" * 500, "n" * 501, f"rotated {SECRET}"):
        try:
            expected = TypeAdapter(Reason).validate_python(reason, strict=True)
        except ValidationError:
            with pytest.raises(ValueError):
                box.ledger.reset_breaker(box.tenant, QUARANTINE, "res-1", reason=reason)
        else:
            assert box.ledger.reset_breaker(box.tenant, QUARANTINE, "res-1", reason=reason).note == expected
    assert {row["note"] for row in box.events()} == {"checked", "원인 확인", "trimmed", "n" * 500}


@pytest.mark.parametrize("char", ["\u202e", "\u2066", "\u200b", "\u200e", "\ufeff", "\u00ad"], ids=ascii)
def test_target_key_refuses_characters_that_do_not_show(char: str) -> None:
    for target in (f"x{char}gnp", f"{char}res-1", f"res-1{char}"):
        with pytest.raises(ValidationError):
            _event("tenant", "failed", target)
        with pytest.raises(ValidationError):
            h.Anomaly.model_validate({"kind": "budget_pending_stale", "target_key": target, "detail_code": "some_detail",
                                      "observed_at": "2026-01-01T00:00:00Z"}, strict=False)


# --- 6. Boundaries, exposure, hygiene --------------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            found |= {base, *(f"{base}.{alias.name}" for alias in node.names)}
    return found


def test_the_new_modules_are_registered_and_the_boundary_check_passes() -> None:
    config = tomllib.loads((ROOT / "tools" / "boundaries" / "blocks.toml").read_text(encoding="utf-8"))
    assert "knowgate.healing.runner" in config["blocks"]["healing"]["modules"]
    assert "knowgate.improve.healing_probe" in config["blocks"]["improve"]["modules"]
    assert [entry for entry in config["allow"] if "healing" in entry["from"] + entry["to"]] == []
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "check_boundaries.py"), "--runtime-check", "--json"],
                          cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    report = json.loads(done.stdout)
    assert report["problems"] == [] and sum(report["known"].values()) == 0


def test_the_probe_knows_its_own_block_and_core_and_only_the_hosts_know_healing() -> None:
    probe = SRC / "improve" / "healing_probe.py"
    for name in _imports(probe):
        if name.startswith("knowgate"):
            assert name.startswith(("knowgate.domain", "knowgate.improve")), name
    calls = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
             for node in ast.walk(ast.parse(probe.read_text(encoding="utf-8"))) if isinstance(node, ast.Call)}
    assert not calls & {"utcnow", "today", "time", "time_ns", "import_module", "__import__"}
    users = {path.relative_to(SRC).as_posix() for path in SRC.rglob("*.py") if path.parent.name != "healing" and any(
        f"{name}.".startswith("knowgate.healing.") for name in _imports(path))}
    assert users == {"cli.py", "api/app.py"}, "no tool, no schedule; the two routes of PR 6 only read"
    assert "healing" not in (SRC / "mcp" / "server.py").read_text(encoding="utf-8").lower()


def test_no_new_migration_and_001_to_050_are_unchanged() -> None:
    files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    assert files.pop().name == "053_project_log.sql"  # has its own tests
    order = files.pop()
    assert order.name == "052_memory_predecessor.sql"
    order_sql = re.sub(r"--[^\n]*", "", order.read_text(encoding="utf-8"))
    assert " ".join(order_sql.split()) == (
        "ALTER TABLE public.documents ADD COLUMN IF NOT EXISTS memory_predecessor uuid[] "
        "CHECK (cardinality(memory_predecessor) = 0 OR (array_ndims(memory_predecessor) = 1 "
        "AND array_lower(memory_predecessor, 1) = 1 AND cardinality(memory_predecessor) = 1));")
    latest = files.pop()
    assert latest.name == "051_paid_call_owner_quarantine.sql"
    sql = re.sub(r"--[^\n]*", "", latest.read_text(encoding="utf-8"))
    assert " ".join(sql.split()) == (
        "ALTER TABLE public.paid_call_reservations ADD COLUMN IF NOT EXISTS owner_quarantined_at timestamptz;")
    assert files[-1].name == "050_healing_ledger.sql"
    listing = "".join(f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n" for path in files)
    assert MIGRATIONS_001_050_SHA256 is not None, "fill in MIGRATIONS_001_050_SHA256 after the rebase"
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_050_SHA256


@pytest.mark.parametrize("path", [
    SRC / "healing" / "runner.py", SRC / "improve" / "healing_probe.py", ROOT / "tests" / "healing_pg.py",
    *sorted((ROOT / "tests").glob("test_hub778_pr3_*.py"))], ids=lambda path: path.name)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", text), "an email address"
