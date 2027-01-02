"""HUB-778 PR 5 failing contract tests, part 2: `knowgate heal --scope all` and `metabolism budget quarantine`.

Written before the implementation. What they freeze:

1. `--scope all` runs the five probes that only detect too. `budget` stays the default and looks at nothing else: it runs
   every hour. PR 4 adds the probe `ledger` to `all`, so that is no closed list here and either PR can be merged first.
2. The JSON gets one more key, `not_checked`: [{"probe": ..., "reason_code": "feature_off"}] for each probe of the scope that
   was not made because its feature is off. That is no error. A feature that is on and cannot be read is `unavailable`: 2.
3. Whatever the new probes find or fail to read, the quarantine goes on.
4. `knowgate metabolism budget quarantine <reservation id> [--tenant T] [--json]`: the owner's way out when more than five
   reservations are stuck. One at a time, under the conditions of `budget resolve`, with fixed messages only. It is not in
   healing_events: 050 knows an owner only as the actor of a reset, and `loop` would be untrue.
5. Before a settlement a person has to make sure that the process of the call has ended.

The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import importlib
import inspect
import json
import logging
import re
import socket
import tomllib
from collections.abc import Callable
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from detect_box import CANARY, PROBES, TABLES, Box
from healing_pg import pg  # noqa: F401 - a fixture
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_hub778_pr3_heal_cli_contract import (  # noqa: F401 - budget, heal and no_connection are fixtures
    MINUTE,
    ROOT,
    SECRET,
    SRC,
    _imports,
    _settings,
    heal,
    no_connection,
)
from test_hub778_pr3_heal_cli_contract import (
    box as budget,  # noqa: F401
)
from test_hub778_pr3_healing_edges import _held
from test_hub778_pr3_healing_runner_contract import World

from knowgate import cli
from knowgate.config import Settings
from knowgate.domain import healing as h
from knowgate.domain.budget import UnsettledReservationError
from knowgate.domain.secret_text import contains_secret
from knowgate.healing.runner import HealingRunner
from knowgate.improve import budget as b

ALL = ("--once", "--scope", "all")
TOKEN = "hub778-pr5-" + "token"
ON = {"execution_mode": "observe", "improvement_mode": "observe", "knowgate_memory_github_token": TOKEN,
      "knowgate_memory_github_repos": json.dumps({"w": f"{CANARY}/repo"})}
SWITCHED = {"memory_publish", "execution", "improvement"}  # the features that can be off
QUARANTINE_KEYS = {"schema_version", "tenant_id", "reservation_id", "status", "exit_code", "errors", "next_steps"}


@pytest.fixture
def docs(budget: SimpleNamespace) -> Box:
    """The documents, runs and candidates of the same tenant as `budget`."""
    return Box(budget.pg, budget.tenant, recorded=True)


@pytest.fixture
def cfg(budget: SimpleNamespace) -> Callable[..., Settings]:
    def make(healing: str = "heal", metabolism: str = "propose", **changes: Any) -> Settings:
        base = {"healing_mode": healing, "metabolism_mode": metabolism, "knowgate_database_url": budget.pg.dsn,
                "knowgate_default_tenant": budget.tenant}
        return _settings(**(base | ON | changes))
    return make


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """psycopg connects in C and is not touched by this."""
    for client in (httpx.Client, httpx.AsyncClient):
        monkeypatch.setattr(client, "send", lambda *_, **__: pytest.fail("a call to the outside"))
    monkeypatch.setattr(socket, "create_connection", lambda *_, **__: pytest.fail("a call to the outside"))


def _probes(answer: Any) -> dict[str, str]:
    return {probe["probe"]: probe["status"] for probe in answer.json["probes"]}


def _found(answer: Any) -> dict[str, str]:
    return {item["target_key"]: item["status"] for item in answer.json["items"]}


def _known(answer: Any) -> dict[str, str]:
    """Without the probes that other work has added."""
    return {name: status for name, status in _probes(answer).items() if name in ("budget", *PROBES)}


def _not_checked(answer: Any) -> dict[str, str]:
    return {entry["probe"]: entry["reason_code"] for entry in answer.json["not_checked"]}


# --- 1. The scopes ---------------------------------------------------------------------------------------------------


def test_pg_a_tenant_in_order_is_ok(budget: SimpleNamespace, docs: Box, cfg: Any, no_network: None) -> None:
    docs.doc(), docs.memo(waits=False), docs.running(attempt=1), docs.switch("observe")
    answer = budget.heal(cfg(), *ALL)
    assert (answer.code, answer.json["status"], answer.json["scope"], answer.json["items"]) == (0, "ok", "all", [])
    assert _known(answer) == dict.fromkeys(["budget", *PROBES], "ok") and answer.json["not_checked"] == []


@pytest.mark.parametrize("extra", [(), ("--apply",)], ids=["preview", "apply"])
def test_pg_what_is_detected_is_only_reported(
        budget: SimpleNamespace, docs: Box, cfg: Any, no_network: None, extra: tuple[str, ...]) -> None:
    targets = {docs.break_one(name) for name in PROBES}
    before = docs.everything()
    answer = budget.heal(cfg(), *ALL, *extra)
    assert (answer.code, answer.json["status"], answer.json["errors"]) == (1, "attention", [])
    assert _known(answer) == dict.fromkeys(PROBES, "anomalous") | {"budget": "ok"} and _found(answer) == dict.fromkeys(targets, "skipped")
    assert {(item["verdict"], item["action"], item["reason_code"]) for item in answer.json["items"]} == {
        ("escalate", None, "no_automatic_action")}
    assert docs.everything() == before, "no attempt is recorded either"
    text = budget.heal(cfg(), *ALL, *extra, text=True)  # the fixture looks for the canary in all that is shown
    assert text.code == 1 and all(target in text.out for target in targets) and TOKEN not in text.out + text.err


def test_pg_the_hourly_run_looks_at_the_budget_only(
        budget: SimpleNamespace, docs: Box, cfg: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in PROBES:
        docs.break_one(name)
    for module, attribute in PROBES.values():
        monkeypatch.setattr(importlib.import_module(module), attribute, lambda *_, **__: pytest.fail("made"))
    for argv in (("--once",), ("--once", "--scope", "budget"), ("--once", "--apply")):
        answer = budget.heal(cfg(execution_mode="off"), *argv)
        assert (answer.code, _probes(answer), answer.json["not_checked"]) == (0, {"budget": "ok"}, [])


def test_all_answers_like_budget_when_nothing_may_be_done(heal: Any, no_connection: None) -> None:
    off = heal(_settings(), *ALL, "--apply")
    assert (off.code, off.json["status"], off.json["scope"], off.json["not_checked"]) == (0, "disabled", "all", [])
    for changes, extra, error in (({"healing_mode": "observe"}, ("--apply",), "apply_needs_heal_mode"),
                                  ({"healing_mode": "heal"}, ("--tenant", "테넌트"), "invalid_tenant")):
        assert heal(_settings(**changes), *ALL, *extra).json["errors"] == [error]


def test_what_is_only_reported_is_not_cut_by_the_limits_of_the_actions() -> None:
    """PR 4 gives a run a time limit and stops an action that fails again and again. Neither is about these findings."""
    class Detects:
        name = "embeddings"

        def probe(self, tenant_id: str) -> h.HealthProbeResult:
            return h.HealthProbeResult(probe=self.name, status=h.ProbeStatus.ANOMALOUS, anomalies=tuple(h.Anomaly.model_validate({
                "kind": "embedding_gap", "target_key": f"doc-{n}", "detail_code": "no_chunks",
                "observed_at": "2026-01-01T00:00:00Z"}, strict=False) for n in range(20)))

    limit = {"time_limit": timedelta(0)} if "time_limit" in inspect.signature(HealingRunner).parameters else {}
    report = HealingRunner(World(), [Detects()], [], **limit).run_once("tenant", mode=h.HealingMode.HEAL, apply=True)
    assert (report.exit_code, report.errors) == (1, ())
    assert [(item.status.value, item.reason_code) for item in report.items] == [("skipped", "no_automatic_action")] * 20


# --- 2. Off is not broken --------------------------------------------------------------------------------------------


def test_pg_a_feature_that_is_off_is_named_and_is_no_error(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    """Also if its tables are not there, or hold what was left over when it was switched off."""
    for name in SWITCHED:
        docs.break_one(name)
    off = {"execution_mode": "off", "improvement_mode": "off", "knowgate_memory_github_repos": "{}"}
    docs.sql("ALTER TABLE public.task_execution_nodes RENAME TO moved_away")
    try:
        answer = budget.heal(cfg(**off), *ALL)
    finally:
        docs.sql("ALTER TABLE public.moved_away RENAME TO task_execution_nodes")
    assert (answer.code, answer.json["status"], answer.json["items"]) == (0, "ok", [])
    assert _not_checked(answer) == dict.fromkeys(SWITCHED, "feature_off") and not SWITCHED & set(_probes(answer))
    text = budget.heal(cfg(**off), *ALL, text=True)
    assert text.code == 0 and all(name in text.out for name in SWITCHED), "a person sees it too"


@pytest.mark.parametrize("changes, off", [
    ({"execution_mode": "off"}, "execution"), ({"improvement_mode": "off"}, "improvement"),
    ({"knowgate_memory_github_repos": "{}"}, "memory_publish"),
    ({"knowgate_memory_github_repos": ""}, "memory_publish")], ids=str)
def test_pg_each_feature_has_its_own_switch(budget: SimpleNamespace, docs: Box, cfg: Any, changes: dict[str, Any], off: str) -> None:
    targets = {name: docs.break_one(name) for name in PROBES}
    answer = budget.heal(cfg(**changes), *ALL)
    assert _not_checked(answer) == {off: "feature_off"} and set(_known(answer)) == {"budget", *PROBES} - {off}
    assert set(_found(answer)) == set(targets.values()) - {targets[off]}


@pytest.mark.parametrize("name", PROBES)
def test_pg_a_feature_that_is_on_and_cannot_be_read_is_exit_2_and_hides_nothing(
        budget: SimpleNamespace, docs: Box, cfg: Any, name: str) -> None:
    table = TABLES[name]
    blind = {probe for probe in PROBES if TABLES[probe] == table} | ({"room2_guards", "embeddings"} if table == "documents" else set())
    targets = {probe: docs.break_one(probe) for probe in PROBES}
    stale = budget.put()
    docs.sql(f"ALTER TABLE public.{table} RENAME TO moved_away")
    try:
        answer = budget.heal(cfg(), *ALL, "--apply")
    finally:
        docs.sql(f"ALTER TABLE public.moved_away RENAME TO {table}")
    assert (answer.code, answer.json["status"], answer.json["errors"]) == (2, "error", ["probe_unavailable"])
    assert {probe for probe, status in _probes(answer).items() if status == "unavailable"} >= blind and answer.json["not_checked"] == []
    assert _found(answer).items() >= ({targets[probe]: "skipped" for probe in PROBES if probe not in blind} | {stale: "contained"}).items()


@pytest.mark.parametrize("repos", ["{", "[]", f'"{SECRET}"', json.dumps({"w": "no-repository-name"})], ids=ascii)
def test_pg_repositories_that_make_no_sense_are_broken_and_not_off(budget: SimpleNamespace, docs: Box, cfg: Any, repos: str) -> None:
    docs.break_one("memory_publish")
    answer = budget.heal(cfg(knowgate_memory_github_repos=repos), *ALL)
    assert (answer.code, answer.json["errors"], answer.json["not_checked"]) == (2, ["probe_unavailable"], [])
    assert {name for name, status in _probes(answer).items() if status == "unavailable"} == {"memory_publish"}


# --- 3. The quarantine goes on ---------------------------------------------------------------------------------------


def test_pg_a_long_and_cut_list_of_findings_does_not_stop_the_quarantine(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    for name in ("room2_guards", "embeddings"):
        for _ in range(101):
            docs.break_one(name)
    stale = budget.put()
    answer = budget.heal(cfg(), *ALL, "--apply")
    assert {probe["probe"] for probe in answer.json["probes"] if probe["truncated"]} == {"room2_guards", "embeddings"}
    assert (answer.code, _found(answer)[stale], len(budget.events())) == (1, "contained", 2)


# --- 4. The owner's quarantine ---------------------------------------------------------------------------------------


@pytest.fixture
def quarantine(capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture) -> Callable[..., Any]:
    """Runs `knowgate metabolism budget quarantine ...` and checks what is true of every answer."""
    def run(cfg: Settings, *argv: str, text: bool = False) -> Any:
        capsys.readouterr()
        try:
            code = cli.main(["metabolism", "budget", "quarantine", *argv, *([] if text else ["--json"])], cfg)
        except SystemExit as exit_:
            code = exit_.code
        out = capsys.readouterr()
        password = conninfo_to_dict(cfg.knowgate_database_url).get("password")
        for hidden in (CANARY, SECRET, "DETAIL", "Traceback", "postgresql://", *([password] if password else [])):
            assert hidden not in out.out + out.err + caplog.text, hidden
        if text or not out.out:
            return SimpleNamespace(code=code, json=None, out=out.out, err=out.err)
        report = json.loads(out.out)
        assert set(report) == QUARANTINE_KEYS and (report["schema_version"], report["exit_code"]) == (1, code)
        assert (report["status"], bool(report["errors"]), bool(out.err)) == (("error", True, True) if code else ("quarantined", False, False))
        assert all(code_ in out.err for code_ in report["errors"]) and len(out.err.splitlines()) == len(report["errors"])
        return SimpleNamespace(code=code, json=report, out=out.out, err=out.err)
    return run


def _reserve(budget: SimpleNamespace) -> b.BudgetReservation:
    return budget.guard.reserve(b.BudgetReservationRequest(
        tenant_id=budget.tenant, caller_path="gemini_generate", model_id="gemini-x", max_estimated_krw=Decimal(1),
        is_automatic=False, approval_id="a1", request_id=uuid4().hex))


@pytest.mark.parametrize("healing", ["off", "heal"])
def test_pg_six_stuck_reservations_have_a_way_out(budget: SimpleNamespace, cfg: Any, quarantine: Any, healing: str) -> None:
    """More than five are not touched automatically. The command does not depend on the mode of the healing."""
    stuck = [budget.put() for _ in range(6)]
    before = {row["reservation_id"]: row for row in budget.reservations()}
    refused = budget.heal(cfg(), "--once", "--apply")
    assert (refused.code, refused.json["next_steps"]) == (1, ["quarantine_reservation"]) and set(_found(refused).values()) == {"skipped"}
    text = budget.heal(cfg(), "--once", "--apply", text=True).out
    assert f"knowgate metabolism budget quarantine <예약 ID> --tenant {budget.tenant}" in text and "프로세스" in text

    assert before[stuck[0]]["owner_quarantined_at"] is None
    start = budget.ledger.database_time()
    done = quarantine(cfg(healing), stuck[0])
    assert (done.code, done.json["tenant_id"], done.json["reservation_id"], done.json["next_steps"]) == (
        0, budget.tenant, stuck[0], ["resolve_budget"])
    after = {row["reservation_id"]: row for row in budget.reservations()}
    marked = after[stuck[0]]["owner_quarantined_at"]
    assert start <= marked <= budget.ledger.database_time()
    assert after == before | {stuck[0]: before[stuck[0]] | {
        "status": "unsettled_unknown", "owner_quarantined_at": marked}}, "one status and time, no amount, no other row"
    assert budget.events() == []
    with pytest.raises(UnsettledReservationError):
        _reserve(budget)
    assert quarantine(cfg(healing), stuck[0]).code == 2, "it is not pending any more"

    rest = budget.heal(cfg(), "--once", "--apply")  # five are left, and the quarantine is automatic again
    assert rest.json["next_steps"] == ["resolve_budget"] and [_found(rest)[key] for key in stuck[1:]] == ["contained"] * 5
    for key in stuck:
        assert cli.main(["metabolism", "budget", "resolve", key, "--actual-krw", "3"], cfg()) == 0
    assert _reserve(budget).may_call and budget.heal(cfg(), "--once").code == 0


def test_pg_a_quarantine_by_hand_works_without_the_healing_ledger(budget: SimpleNamespace, cfg: Any, quarantine: Any) -> None:
    stale = budget.put()
    budget.pg.admin.execute("ALTER TABLE public.healing_events RENAME TO moved_away")
    try:
        assert quarantine(cfg(), stale).code == 0
    finally:
        budget.pg.admin.execute("ALTER TABLE public.moved_away RENAME TO healing_events")


def test_pg_a_reservation_that_is_not_stuck_is_left_as_it_is(budget: SimpleNamespace, cfg: Any, quarantine: Any) -> None:
    other, status = f"{budget.tenant}-b", b.ReservationStatus
    targets = [budget.put(59 * MINUTE), budget.put(status=status.SETTLED, actual_krw=Decimal(3)), budget.put(status=status.RELEASED),
               budget.put(status=status.UNSETTLED_UNKNOWN), budget.put(owner=other), uuid4().hex]
    before = budget.reservations(), budget.reservations(other)
    answers = [quarantine(cfg(), target) for target in targets]
    assert {(answer.code, *answer.json["errors"], *answer.json["next_steps"]) for answer in answers} == {(2, "not_quarantinable")}
    assert len({answer.err for answer in answers}) == 1, "it does not tell that another tenant has the reservation"
    assert (budget.reservations(), budget.reservations(other)) == before
    assert quarantine(cfg(), targets[4], "--tenant", other).json["tenant_id"] == other
    assert [row["status"] for row in budget.reservations(other)] == ["unsettled_unknown"] and budget.reservations() == before[0]


@pytest.mark.parametrize("changes, argv, error", [
    ({"metabolism_mode": "observe"}, ("res-1",), "metabolism_mode_not_propose"),
    ({"metabolism_mode": "off", "healing_mode": "heal"}, ("res-1",), "metabolism_mode_not_propose"),
    ({"knowgate_storage_backend": "memory"}, ("res-1",), "not_postgres"),
    ({}, ("res-1", "--tenant", " "), "invalid_tenant"), ({}, ("res-1", "--tenant", "테넌트"), "invalid_tenant"),
    ({}, (" ",), "invalid_reservation_id"), ({}, ("res\u202e1",), "invalid_reservation_id"), ({}, (SECRET,), "invalid_reservation_id"),
], ids=ascii)
def test_what_is_refused_beforehand_does_not_connect(
        quarantine: Any, no_connection: None, changes: dict[str, Any], argv: tuple[str, ...], error: str) -> None:
    answer = quarantine(_settings(**({"metabolism_mode": "propose"} | changes)), *argv)
    assert (answer.code, answer.json["errors"]) == (2, [error])
    assert answer.json["reservation_id"] == (None if error == "invalid_reservation_id" else argv[0])


@pytest.mark.parametrize("argv", [(), ("res-1", "res-2"), ("--all",), ("res-1", "--actual-krw", "0"), ("res-1", "--force")], ids=" ".join)
def test_it_takes_one_reservation_and_no_amount(
        no_connection: None, capsys: pytest.CaptureFixture[str], argv: tuple[str, ...]) -> None:
    with pytest.raises(SystemExit) as refused:
        cli.main(["metabolism", "budget", "quarantine", *argv], _settings(metabolism_mode="propose"))
    assert refused.value.code == 2 and "invalid choice" not in capsys.readouterr().err, "missing `budget quarantine`"


def test_pg_it_waits_for_no_lock_without_a_limit_and_shows_no_error_of_the_database(
        budget: SimpleNamespace, cfg: Any, quarantine: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    stale, before = budget.put(), budget.reservations()
    monkeypatch.setattr(cli, "_HEAL_STATEMENT_TIMEOUT", timedelta(milliseconds=300))
    with _held(budget, f"SELECT pg_advisory_xact_lock(hashtextextended('knowgate.paid_budget:{budget.tenant}', 0))"):
        assert quarantine(cfg(), stale).json["errors"] == ["database_unavailable"]
    nowhere = make_conninfo(budget.pg.dsn, dbname=CANARY)
    assert quarantine(cfg(knowgate_database_url=nowhere), stale).json["errors"] == ["database_unavailable"]
    read_only = make_conninfo(budget.pg.dsn, options="-c default_transaction_read_only=on")
    assert quarantine(cfg(knowgate_database_url=read_only), stale).json["errors"] == ["database_unavailable"]

    def fail(self: Any, reservation_id: str) -> None:
        logging.getLogger("psycopg.pool").warning("the pool logs %s in a thread of its own", CANARY)
        raise RuntimeError(CANARY)

    monkeypatch.setattr(b.MonthlyBudgetGuard, "quarantine_stale_pending", fail)
    assert quarantine(cfg(), stale).json["errors"] == ["database_unavailable"]
    assert budget.reservations() == before


# --- 5. What a person reads before a settlement ----------------------------------------------------------------------


def test_pg_every_hint_to_settle_asks_for_the_process_first(
        budget: SimpleNamespace, cfg: Any, quarantine: Any, capsys: pytest.CaptureFixture[str]) -> None:
    """A call that still runs would settle with its own cost afterwards, and the amount of the owner would stand."""
    stale, second = budget.put(), budget.put()
    shown = [quarantine(cfg(), stale, text=True).out, budget.heal(cfg(), "--once", "--apply", text=True).out,
             budget.heal(cfg(metabolism="observe"), "--once", text=True).out]
    for text in shown:
        hint = next(line for line in text.splitlines() if "budget resolve" in line)
        assert "프로세스" in hint and hint.index("프로세스") < hint.index("budget resolve"), "first"
        assert f"--tenant {budget.tenant}" in hint
    assert second in shown[1]
    with pytest.raises(SystemExit):
        cli.main(["metabolism", "budget", "resolve", "--help"], cfg())
    assert "프로세스" in capsys.readouterr().out


def test_pg_the_next_steps_are_in_the_order_in_which_they_can_be_done(budget: SimpleNamespace, cfg: Any) -> None:
    budget.put(status=b.ReservationStatus.UNSETTLED_UNKNOWN)
    for _ in range(6):
        budget.put()
    assert budget.heal(cfg(), "--once").json["next_steps"] == ["quarantine_reservation", "resolve_budget"]
    steps = budget.heal(cfg(metabolism="observe"), "--once").json["next_steps"]
    order = ["set_metabolism_propose", "quarantine_reservation", "resolve_budget"]  # then `review_ledger_sync` of PR 4
    assert steps[0] == order[0] and steps == [step for step in order if step in steps]


# --- 6. Boundaries and hygiene ---------------------------------------------------------------------------------------


def test_each_probe_is_in_the_block_that_owns_what_it_reads() -> None:
    """The boundary check itself runs in the tests of PR 3. No new exception, and nothing of PR 4 is needed."""
    config = tomllib.loads((ROOT / "tools" / "boundaries" / "blocks.toml").read_text(encoding="utf-8"))
    for block, module in (("metabolism", "guard_probe"), ("status", "healing_probe"), ("improve", "stall_probe")):
        assert f"knowgate.{block}.{module}" in config["blocks"][block]["modules"]
        used = _imports(SRC / block / f"{module}.py")
        assert not [name for name in used if name.startswith(("knowgate.healing", "knowgate.metabolism.healing_probe", "httpx"))]
    assert not [entry for entry in config["allow"] if "probe" in entry["from"] + entry["to"]], "no new exception"
    assert not [name for block in config["blocks"].values() for name in block.get("planned", ()) if "probe" in name]


@pytest.mark.parametrize("path", [
    SRC / "metabolism" / "guard_probe.py", SRC / "status" / "healing_probe.py", SRC / "improve" / "stall_probe.py",
    ROOT / "tests" / "detect_box.py",
    *sorted((ROOT / "tests").glob("test_hub778_pr5_*.py"))], ids=lambda path: path.name)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", text), "an email address"
