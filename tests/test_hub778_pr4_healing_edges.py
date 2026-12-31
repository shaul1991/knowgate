"""HUB-778 PR 4, what the contract tests leave open: one cause for many failures, and choices of the implementation."""

# ruff: noqa: F811 - box and ledger_pg are fixtures
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - box and ledger_pg are fixtures
    DAY,
    UNSAFE,
    Box,
    box,
    ledger_pg,
)
from psycopg.conninfo import make_conninfo
from test_hub778_pr3_healing_runner_contract import (
    STALE,
    UNRECORDED,
    World,
    _anomaly,
    _boom,
    _items,
)
from test_hub778_pr4_ledger_backfill_contract import _wait_until_blocked

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.metabolism import LedgerEventKind

LEFT = ("skipped", "too_many_failures")

# --- One cause for many failures -------------------------------------------------------------------------------------


def _documents(count: int) -> list[h.Anomaly]:
    return [_anomaly(f"doc-{number}", UNRECORDED) for number in range(count)]


@pytest.mark.parametrize("step, answer, reason", [
    ("execute", _boom, "execute_failed"), ("verify", _boom, "verify_failed"), ("verify", lambda _: False, "verify_failed")])
def test_after_five_failures_in_a_row_an_action_starts_no_further_target(step: str, answer: Any, reason: str) -> None:
    """A lock that is held for hours would otherwise open the breakers of 50 documents, each for the owner to reset."""
    world = World(*_documents(50))
    world.on[step] = answer
    report = world.run()
    assert (report["exit_code"], report["errors"]) == (1, [])
    assert _items(report, "status", "reason_code") == [("failed", reason)] * 5 + [LEFT] * 45
    assert _items(report, "verdict") == ["heal"] * 50
    assert world.kinds() == ["started", "failed"] * 5, "what was left alone has no event, so it is no failure"
    assert len(world.breakers("tenant")) == 5


def test_the_other_action_goes_on() -> None:
    world = World(*_documents(7), *(_anomaly(f"res-{number}") for number in range(5)))
    world.on["execute"] = lambda target: _boom() if target.startswith("doc") else None
    assert _items(world.run(), "status", "reason_code") == [
        ("failed", "execute_failed")] * 5 + [LEFT] * 2 + [("contained", "verified")] * 5


def test_failures_of_two_actions_are_not_added_up() -> None:
    mixed = [_anomaly(f"{kind}-{number}", kind) for number in range(4) for kind in (UNRECORDED, STALE)]
    world = World(*mixed)
    world.on["execute"] = _boom
    assert _items(world.run(), "status") == ["failed"] * 8


@pytest.mark.parametrize("between", ["healed", "changed"])
def test_only_failures_in_a_row_count(between: str) -> None:
    def execute(target: str) -> None:
        if target != "doc-4":
            _boom()
        if between == "changed":
            raise h.TargetChangedError

    world = World(*_documents(11))
    world.on["execute"] = execute
    found = _items(world.run(), "status", "reason_code")
    fifth = ("healed", "verified") if between == "healed" else ("skipped", "target_changed")
    assert found == [("failed", "execute_failed")] * 4 + [fifth] + [("failed", "execute_failed")] * 5 + [LEFT]


def test_a_new_run_starts_to_count_again() -> None:
    world = World(*_documents(6))
    world.on["execute"] = _boom
    world.run()
    world.on.clear()
    found = _items(world.run(), "status", "reason_code")
    assert found == [("skipped", "cooldown_active")] * 5 + [("healed", "verified")]


# --- The ledger ------------------------------------------------------------------------------------------------------


def test_pg_a_database_in_repeatable_read_still_judges_what_is_there_after_the_wait(box: Box) -> None:
    """There, a snapshot from before the lock would miss the event that somebody else wrote meanwhile."""
    text = "shared text"
    sibling, target = box.put(recorded=True, text=text), box.put(text=text)
    dsn = make_conninfo(box.pg.dsn, options=r"-c lock_timeout=10000 -c default_transaction_isolation=repeatable\ read")
    with PostgresKnowledgeRepository(dsn) as repo, ThreadPoolExecutor(1) as pool:
        executor = box.executor(repo)
        with box.ledger._transaction(box.tenant, write=True) as rows:
            running = pool.submit(executor.execute, box.tenant, target)
            assert _wait_until_blocked(box, running)
            box.add_event(sibling, LedgerEventKind.INCINERATED, rows=rows)
        with pytest.raises(h.TargetChangedError):
            running.result(20)
    assert box.events(target) == []


def test_pg_a_sibling_that_was_burned_without_being_recorded_is_unsafe(box: Box) -> None:
    """Its only event is the burn, and a folder file has no text to compare."""
    folder = box.put_folder_file(age=3 * DAY)
    source = box.put(recorded=True)
    box.add_event(source, LedgerEventKind.INCINERATED, document_id=folder)
    assert box.found()[folder] is UNSAFE
    box.refuses(folder)


def test_pg_what_was_demoted_on_both_sides_stays_no_alarm_after_its_burn(box: Box) -> None:
    target = box.put(recorded=True)
    box.demote(target, "quarantine")
    box.change(target, status="archived", metabolism_status="quarantine")
    box.add_event(target, LedgerEventKind.INCINERATED)
    assert box.found() == {}
    box.refuses(target)


def test_pg_a_demotion_that_the_owner_took_back_is_an_ordinary_document_again(box: Box) -> None:
    target = box.put(recorded=True)
    box.demote(target, "quarantine")
    box.demote(target, "active")
    assert box.found() == {}
    box.change(target, status="archived")
    box.heal(target)
    assert box.executor().verify(box.tenant, target) is True


def test_pg_a_purge_that_was_taken_back_is_over(box: Box) -> None:
    target = box.put(status="archived", allowed_roles=["dev", "ops"])
    box.recorder.retire_for_purge(box.doc(target))
    box.change(target, status="active")
    box.record(target)
    box.change(target, status="archived", allowed_roles=["dev"])
    box.heal(target)
    assert box.found() == {} and len(box.events(target)) == 3


def test_pg_the_ledger_of_a_healed_document_goes_on_with_the_next_save(box: Box) -> None:
    """The event is the one that the save would have written, so the save after it adds nothing."""
    target = box.put()
    box.heal(target)
    before = box.everything()
    box.record(target)
    assert box.everything() == before
