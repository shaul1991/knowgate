"""HUB-778 PR 4 failing contract tests, part 3: `knowgate heal --scope ledger|all` and the time limit of a run.

Written before the implementation. What they freeze:

1. `--scope budget` stays the default. `ledger` looks at the ledger, `all` at both. A scope that could not be looked at
   makes the run an error (2) and never hides what the other one found.
2. The ledger may be healed while KNOWGATE_METABOLISM_MODE is observe or propose, the budget only in propose. When it is
   off, there is no ledger to look at: `--scope ledger` is 2, `probe_unavailable`, and `all` names it in `not_checked`. The
   action is withheld as `metabolism_mode_off`.
3. The name of a tenant follows the rule of what is looked at: printable ASCII without spaces for the budget and `all`,
   anything that is not blank for the ledger. The same for `heal reset`, by its action.
4. What a person has to look at in the ledger comes with the next step `review_ledger_sync`.
5. `HealingRunner(..., time_limit=timedelta(minutes=30))`: after it, no further target is started, and the run ends as an
   error (2, `time_limit_reached`). 50 documents that all run into their limits would otherwise take hours.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import inspect
import time
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - ledger_pg is a fixture
    CANARY,
    UNRECORDED,
    UNSAFE,
    Box,
    ledger_pg,
    new_module,
)
from test_hub778_pr3_heal_cli_contract import (  # noqa: F401 - budget, heal and no_connection are fixtures
    BACKFILL,
    QUARANTINE,
    _event,
    _settings,
    heal,
    no_connection,
)
from test_hub778_pr3_heal_cli_contract import (
    box as budget,  # noqa: F401
)
from test_hub778_pr3_healing_edges import _held

from knowgate import cli
from knowgate.domain import healing as h
from knowgate.healing.ledger import PostgresHealingLedger
from knowgate.healing.runner import HealingRunner

LEDGER_SCOPE, ALL = ("--once", "--scope", "ledger"), ("--once", "--scope", "all")
KOREAN = "원장 테넌트"


@pytest.fixture
def ledger(ledger_pg: SimpleNamespace, budget: SimpleNamespace) -> Box:
    """The documents of the same tenant as `budget`, in the same database."""
    made = Box(ledger_pg)
    made.tenant = budget.tenant
    return made


def _found(answer: Any) -> dict[str, tuple[str, str]]:
    return {item["target_key"]: (item["status"], item["reason_code"]) for item in answer.json["items"]}


def _probes(answer: Any) -> dict[str, str]:
    return {probe["probe"]: probe["status"] for probe in answer.json["probes"]}


# --- 1. What is looked at --------------------------------------------------------------------------------------------


def test_pg_each_scope_looks_at_its_own(budget: SimpleNamespace, ledger: Box) -> None:
    """Later probes may join `all`, so that is not a closed list here."""
    stale, target = budget.put(), ledger.put()
    before = ledger.everything()
    for argv, scope, found in ((("--once",), "budget", {stale}), (("--once", "--scope", "budget"), "budget", {stale}),
                               (LEDGER_SCOPE, "ledger", {target}), (ALL, "all", {stale, target})):
        answer = budget.heal(budget.cfg(), *argv)
        assert (answer.code, answer.json["scope"], answer.json["errors"]) == (1, scope, [])
        assert {key: status for key, (status, _) in _found(answer).items()} == dict.fromkeys(found, "planned")
        if scope == "all":
            assert _probes(answer).items() >= {"budget": "anomalous", "ledger": "anomalous"}.items()
        else:
            assert _probes(answer) == {scope: "anomalous"}
    assert ledger.everything() == before, "a preview writes nothing"


def test_pg_all_heals_both_and_the_second_run_finds_a_tenant_in_order(budget: SimpleNamespace, ledger: Box) -> None:
    documents = {ledger.put() for _ in range(3)}
    healed = budget.heal(budget.cfg(), *ALL, "--apply")
    assert (healed.code, healed.json["status"]) == (0, "ok")
    assert _found(healed) == dict.fromkeys(documents, ("healed", "verified"))
    assert {document_id: len(ledger.events(document_id)) for document_id in documents} == dict.fromkeys(documents, 1)
    again = budget.heal(budget.cfg(), *ALL, "--apply")
    assert (again.code, again.json["items"]) == (0, [])
    stale, document = budget.put(), ledger.put()
    both = budget.heal(budget.cfg(), *ALL, "--apply")
    assert (both.code, _found(both)) == (1, {stale: ("contained", "verified"), document: ("healed", "verified")})
    assert both.json["next_steps"] == ["resolve_budget"]


@pytest.mark.parametrize("table, unseen, seen", [
    ("knowledge_events", "ledger", "budget"), ("paid_call_reservations", "budget", "ledger")])
def test_pg_a_scope_that_cannot_be_looked_at_hides_nothing(
        budget: SimpleNamespace, ledger: Box, table: str, unseen: str, seen: str) -> None:
    targets = {"budget": budget.put(), "ledger": ledger.put()}
    ledger.admin.execute(f"ALTER TABLE public.{table} RENAME TO moved_away")
    try:
        both, alone = budget.heal(budget.cfg(), *ALL), budget.heal(budget.cfg(), "--once", "--scope", unseen)
    finally:
        ledger.admin.execute(f"ALTER TABLE public.moved_away RENAME TO {table}")
    assert (both.code, both.json["errors"], both.json["status"]) == (2, ["probe_unavailable"], "error")
    assert _probes(both).items() >= {unseen: "unavailable", seen: "anomalous"}.items() and set(_found(both)) == {targets[seen]}
    assert (alone.code, alone.json["errors"], alone.json["items"]) == (2, ["probe_unavailable"], [])


# --- 2. The mode of the metabolism -----------------------------------------------------------------------------------


def test_pg_in_observe_the_ledger_is_healed_and_the_budget_is_not(budget: SimpleNamespace, ledger: Box) -> None:
    stale, document = budget.put(), ledger.put()
    answer = budget.heal(budget.cfg("heal", "observe"), *ALL, "--apply")
    assert answer.code == 1 and answer.json["next_steps"] == ["set_metabolism_propose"]
    assert _found(answer) == {stale: ("skipped", "metabolism_mode_not_propose"), document: ("healed", "verified")}
    assert {row["action_kind"] for row in budget.events()} == {BACKFILL.value}


@pytest.mark.parametrize("extra", [(), ("--apply",)], ids=["preview", "apply"])
def test_pg_without_a_metabolism_the_ledger_is_not_ok_and_not_touched(
        budget: SimpleNamespace, ledger: Box, extra: tuple[str, ...]) -> None:
    stale, _ = budget.put(), ledger.put()
    before, cfg = ledger.everything(), budget.cfg("heal", "off")
    alone, both = budget.heal(cfg, *LEDGER_SCOPE, *extra), budget.heal(cfg, *ALL, *extra)
    assert (alone.code, alone.json["errors"], alone.json["items"]) == (2, ["probe_unavailable"], [])
    assert (both.code, both.json["errors"]) == (1, []), "PR 5: in `all`, a feature that is off is no error"
    assert {"probe": "ledger", "reason_code": "feature_off"} in both.json["not_checked"] and "ledger" not in _probes(both)
    assert _found(both) == {stale: ("skipped", "metabolism_mode_not_propose")}, "the budget is still looked at"
    assert ledger.everything() == before


def test_pg_without_a_metabolism_the_action_is_withheld_even_if_the_probe_finds_something(
        budget: SimpleNamespace, ledger: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    """Otherwise every run would record an attempt that has to fail, and the third one opens the breaker."""
    target, found = ledger.put(), ledger.probe()
    monkeypatch.setattr(new_module().LedgerHealthProbe, "probe", lambda self, tenant_id: found)
    answer = budget.heal(budget.cfg("heal", "off"), *LEDGER_SCOPE, "--apply")
    assert (answer.code, _found(answer)) == (1, {target: ("skipped", "metabolism_mode_off")})
    assert budget.events() == [] and ledger.events() == []


# --- 3. The name of a tenant -----------------------------------------------------------------------------------------


def test_pg_a_tenant_that_only_the_ledger_can_have_is_healed(budget: SimpleNamespace, ledger: Box) -> None:
    ledger.tenant = f"{KOREAN} {uuid4().hex}"
    target = ledger.put()
    answer = budget.heal(budget.cfg(), *LEDGER_SCOPE, "--apply", "--tenant", ledger.tenant)
    assert (answer.code, _found(answer)) == (0, {target: ("healed", "verified")})
    assert len(ledger.events(target)) == 1
    budget.ledger.append(_event(ledger.tenant, "failed").model_copy(update={"action_kind": BACKFILL, "target_key": target}))
    reset = budget.heal(budget.cfg(), "reset", BACKFILL.value, target, "--reason", "checked", "--tenant", ledger.tenant)
    assert (reset.code, reset.json["status"]) == (0, "reset")


@pytest.mark.parametrize("argv", [
    ("--once", "--scope", "budget", "--tenant", KOREAN), ("--once", "--scope", "all", "--tenant", KOREAN),
    ("--once", "--scope", "all", "--apply", "--tenant", "p "), ("--once", "--scope", "ledger", "--tenant", " "),
    ("--once", "--scope", "ledger", "--tenant", ""), ("--once", "--scope", "all", "--tenant", ""),
    ("reset", QUARANTINE.value, "res-1", "--reason", "checked", "--tenant", KOREAN),
    ("reset", BACKFILL.value, "res-1", "--reason", "checked", "--tenant", " "),
], ids=lambda argv: ascii(" ".join(argv))[1:60])
def test_a_tenant_that_a_scope_cannot_have_is_refused_before_connecting(
        heal: Any, no_connection: None, argv: tuple[str, ...]) -> None:
    """`all` would call the budget of such a tenant ok without having a budget. The message names the way out."""
    answer = heal(_settings(healing_mode="heal", metabolism_mode="propose"), *argv)
    assert (answer.code, answer.json["errors"]) == (2, ["invalid_tenant"]) and "ledger" in answer.err


@pytest.mark.parametrize("scope", ["ledger", "all"])
def test_every_scope_answers_the_same_when_nothing_may_be_done(heal: Any, no_connection: None, scope: str) -> None:
    off = heal(_settings(), "--once", "--scope", scope, "--apply")
    assert (off.code, off.json["status"], off.json["scope"]) == (0, "disabled", scope)
    for changes, extra, error in (({"healing_mode": "observe"}, ("--apply",), "apply_needs_heal_mode"),
                                  ({"healing_mode": "heal", "knowgate_storage_backend": "memory"}, (), "not_postgres")):
        assert heal(_settings(**changes), "--once", "--scope", scope, *extra).json["errors"] == [error]


# --- 4. For a person -------------------------------------------------------------------------------------------------


def test_pg_what_is_unsafe_is_reported_with_the_command_that_shows_it(budget: SimpleNamespace, ledger: Box) -> None:
    unsafe, healable = ledger.put(recorded=True), ledger.put()
    ledger.change(unsafe, tier="company")
    answer = budget.heal(budget.cfg(), *LEDGER_SCOPE, "--apply")
    assert (answer.code, answer.json["next_steps"]) == (1, ["review_ledger_sync"])
    assert _found(answer)[healable] == ("healed", "verified") and _found(answer)[unsafe][0] == "skipped"
    assert {item["target_key"]: item["kind"] for item in answer.json["items"]} == {healable: UNRECORDED, unsafe: UNSAFE}
    text = budget.heal(budget.cfg(), *LEDGER_SCOPE, text=True)
    assert text.code == 1 and unsafe in text.out and "knowgate metabolism ledger-sync" in text.out
    assert CANARY not in str(answer.json) + answer.err + text.out + text.err
    assert len(ledger.events(unsafe)) == 1


def test_pg_fifty_are_healed_in_one_run_and_fifty_one_are_left_to_a_person(budget: SimpleNamespace, ledger: Box) -> None:
    for _ in range(25):
        ledger.put()
        ledger.change(ledger.put(recorded=True), status="archived")
    one_more = ledger.put()
    before = ledger.everything()
    refused = budget.heal(budget.cfg(), *ALL, "--apply")
    assert (refused.code, refused.json["next_steps"]) == (1, ["review_ledger_sync"])
    assert set(_found(refused).values()) == {("skipped", "blast_radius_exceeded")} and len(refused.json["items"]) == 51
    assert ledger.everything() == before, "no healing event either"
    ledger.record(one_more)
    healed = budget.heal(budget.cfg(), *ALL, "--apply")
    assert (healed.code, healed.json["next_steps"]) == (0, [])
    assert set(_found(healed).values()) == {("healed", "verified")} and len(healed.json["items"]) == 50


# --- 5. Time ---------------------------------------------------------------------------------------------------------


def test_pg_the_command_limits_the_statements_of_the_ledger_too(
        budget: SimpleNamespace, ledger: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_HEAL_STATEMENT_TIMEOUT", timedelta(milliseconds=300))
    documents = {ledger.put() for _ in range(3)}
    with _held(budget, f"SELECT pg_advisory_xact_lock(hashtextextended('knowgate.metabolism.ledger:{ledger.tenant}', 0))"):
        answer = budget.heal(budget.cfg(), *LEDGER_SCOPE, "--apply")
    assert (answer.code, answer.json["errors"], _found(answer)) == (1, [], dict.fromkeys(documents, ("failed", "execute_failed")))
    assert ledger.events() == []
    with _held(budget, "LOCK TABLE public.documents IN ACCESS EXCLUSIVE MODE"):
        answer = budget.heal(budget.cfg(), *LEDGER_SCOPE)
    assert (answer.code, answer.json["errors"]) == (2, ["probe_unavailable"])


class _Slow:
    """A probe that finds six documents and an executor that needs 0.2 seconds for each."""

    name, action = "ledger", BACKFILL

    def __init__(self) -> None:
        self.executed: list[str] = []

    def probe(self, tenant_id: str) -> h.HealthProbeResult:
        return h.HealthProbeResult(probe=self.name, status=h.ProbeStatus.ANOMALOUS, anomalies=tuple(h.Anomaly.model_validate({
            "kind": UNRECORDED, "target_key": f"doc-{n}", "detail_code": "some_detail", "observed_at": "2026-01-01T00:00:00Z"},
            strict=False) for n in range(6)))

    def execute(self, tenant_id: str, target_key: str) -> None:
        self.executed.append(target_key)
        time.sleep(0.2)

    def verify(self, tenant_id: str, target_key: str) -> bool:
        return True


def test_pg_after_its_time_limit_a_run_starts_no_further_target(budget: SimpleNamespace) -> None:
    default = inspect.signature(HealingRunner).parameters["time_limit"].default
    assert timedelta(minutes=5) <= default <= timedelta(minutes=30), "the next hourly run finds the lock free"

    def run(limit: timedelta, apply: bool = True) -> tuple[Any, _Slow]:
        slow = _Slow()
        return HealingRunner(PostgresHealingLedger(budget.pg.repo), [slow], [slow], time_limit=limit).run_once(
            budget.tenant, mode=h.HealingMode.HEAL, apply=apply), slow

    report, slow = run(timedelta(milliseconds=300))
    done = len(slow.executed)
    assert 1 <= done < 6, "what was begun is finished"
    assert (report.errors, report.exit_code) == (("time_limit_reached",), 2)
    assert [(item.status.value, item.reason_code) for item in report.items] == [
        ("healed", "verified")] * done + [("skipped", "run_stopped")] * (6 - done)
    assert [row["event_kind"] for row in budget.events()] == ["started", "healed"] * done, "the rest is no failure"
    report, slow = run(timedelta(minutes=1))
    assert (report.exit_code, len(slow.executed)) == (0, 6)
    report, slow = run(timedelta(0), apply=False)
    assert (report.errors, slow.executed, {item.status.value for item in report.items}) == ((), [], {"planned"})


def test_pg_the_command_says_that_its_time_is_over(
        budget: SimpleNamespace, ledger: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    """With a clock that jumps ahead at the first document."""
    first, second = sorted((ledger.put(), ledger.put()))
    executor, ahead, clock = new_module().LedgerBackfillExecutor, [0.0], time.monotonic
    execute = executor.execute

    def slow(self: Any, tenant_id: str, target_key: str) -> None:
        execute(self, tenant_id, target_key)
        ahead[0] = 7200.0

    monkeypatch.setattr(executor, "execute", slow)
    monkeypatch.setattr(time, "monotonic", lambda: clock() + ahead[0])
    answer = budget.heal(budget.cfg(), *LEDGER_SCOPE, "--apply")
    assert (answer.code, answer.json["errors"]) == (2, ["time_limit_reached"]) and answer.err.startswith("ERROR: ")
    assert sorted(_found(answer).values()) == [("healed", "verified"), ("skipped", "run_stopped")]
    assert len(ledger.events(first)) + len(ledger.events(second)) == 1


def test_no_other_way_to_heal_was_added() -> None:
    parser = cli._build_parser(_settings())
    text = next(action for action in parser._actions if action.dest == "command").choices["heal"].format_help()
    assert all(scope in text for scope in ("budget", "ledger", "all"))
    assert _settings().healing_mode == "off", "deploying this heals nothing"
