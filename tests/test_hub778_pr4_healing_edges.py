"""HUB-778 PR 4, what the contract tests leave open: one cause for many failures, and choices of the implementation."""

# ruff: noqa: F811 - box and ledger_pg are fixtures
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - box and ledger_pg are fixtures
    BEHIND,
    CANARY,
    DAY,
    HOUR,
    UNSAFE,
    Box,
    box,
    ledger_pg,
)
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb
from pydantic import ValidationError
from test_hub778_pr3_heal_cli_contract import (  # noqa: F401 - budget and heal are fixtures
    box as budget,
)
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub778_pr3_healing_runner_contract import (
    STALE,
    UNRECORDED,
    World,
    _anomaly,
    _boom,
    _items,
)
from test_hub778_pr4_heal_scope_contract import LEDGER_SCOPE, ledger  # noqa: F401 - ledger is a fixture
from test_hub778_pr4_ledger_backfill_contract import _wait_until_blocked

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain import healing_policy as policy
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


# --- Chunks that say something else than their document --------------------------------------------------------------


GUARDS = [{"tier": "personal"}, {"tier": "company"}, {"allowed_roles": ["dev", "hr"]}, {"scope_labels": {"env": "prod"}},
          {"tenant_id": "another"}, {"owner_id": "another"}, {"workspace_id": "another"}, {"doc_status": "archived"}]


def _chunks(box: Box, document_id: str, count: int = 2, **last: Any) -> None:
    """`count` chunks as a save makes them; the last one with other guards."""
    for number in range(count):
        box.admin.execute(
            """INSERT INTO public.document_chunks (document_id, tenant_id, workspace_id, chunk_index, section_path, raw_text,
                   contextual_text, embedding, tier, owner_id, allowed_roles, scope_labels, doc_status)
               SELECT id, tenant_id, workspace_id, %s, '', 'text', 'text', array_fill(0.5, ARRAY[768])::vector, tier, owner_id,
                   allowed_roles, scope_labels, status FROM public.documents WHERE id = %s""", (number, document_id))
    for column, value in last.items():
        box.admin.execute(f"UPDATE public.document_chunks SET {column} = %s WHERE document_id = %s AND chunk_index = %s",
                          (Jsonb(value) if isinstance(value, dict) else value, document_id, count - 1))


def _details(box: Box) -> dict[str, tuple[Any, str]]:
    return {anomaly.target_key: (anomaly.kind, anomaly.detail_code) for anomaly in box.probe().anomalies}


@pytest.mark.parametrize("guards", GUARDS, ids=lambda guards: next(iter(guards)))
def test_pg_a_document_whose_chunk_differs_is_for_a_person(box: Box, guards: dict[str, Any]) -> None:
    """A rebuild gives the chunks the access of a recorded document, and it leaves an unrecorded one alone."""
    unrecorded, behind = box.put(), box.put(recorded=True, allowed_roles=["dev", "ops"])
    box.change(behind, allowed_roles=["dev"])
    in_order = box.put()
    for document_id in (unrecorded, behind):
        _chunks(box, document_id, **guards)
    _chunks(box, in_order)
    assert _details(box) == {unrecorded: (UNSAFE, "chunks_differ"), behind: (UNSAFE, "chunks_differ"),
                             in_order: (UNRECORDED, "never_recorded")}
    for document_id in (unrecorded, behind):
        box.refuses(document_id)
    box.heal(in_order)


def test_pg_an_archived_document_whose_chunks_are_still_found_is_for_a_person(box: Box) -> None:
    target = box.put(recorded=True)
    _chunks(box, target)
    box.change(target, status="archived")
    assert _details(box) == {target: (UNSAFE, "chunks_differ")}
    box.refuses(target)
    box.admin.execute("UPDATE public.document_chunks SET doc_status = 'archived' WHERE document_id = %s", (target,))
    assert box.found() == {target: BEHIND}
    box.heal(target)


def test_pg_chunks_that_change_while_it_waits_for_the_document_are_seen(box: Box) -> None:
    """Every path that writes chunks takes the row of the document first, so its lock covers them too."""
    target = box.put()
    _chunks(box, target)
    assert box.found() == {target: UNRECORDED}
    with psycopg.connect(box.pg.admin_dsn) as writer, ThreadPoolExecutor(1) as pool:
        writer.execute("SELECT 1 FROM public.documents WHERE id = %s FOR UPDATE", (target,))
        running = pool.submit(box.executor().execute, box.tenant, target)
        assert _wait_until_blocked(box, running)
        writer.execute("UPDATE public.document_chunks SET tier = 'personal' WHERE document_id = %s", (target,))
        writer.commit()
        with pytest.raises(h.TargetChangedError):
            running.result(20)
    assert box.events(target) == []


def test_pg_the_right_to_read_every_chunk_ends_with_the_transaction(box: Box) -> None:
    """With it, the next search on this connection would find the chunks of everybody."""
    good, bad = box.put(), box.put()
    _chunks(box, good, tier="group")
    _chunks(box, bad, tier="personal")
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        def left() -> tuple[str, int]:
            with repo._connect() as conn:
                return tuple(conn.execute("""SELECT coalesce(current_setting('app.admin_sync', true), '') AS sync,
                    (SELECT count(*) FROM public.document_chunks WHERE tenant_id = %s) AS seen""", (box.tenant,)).fetchone().values())

        assert box.probe(repo).anomalies and left() == ("", 0)
        executor = box.executor(repo)
        with pytest.raises(h.TargetChangedError):
            executor.execute(box.tenant, bad)
        assert left() == ("", 0)
        executor.execute(box.tenant, good)
        assert executor.verify(box.tenant, good) is True and left() == ("", 0)


# --- What was not looked at ------------------------------------------------------------------------------------------


def test_pg_a_probe_says_how_many_documents_it_looked_at(box: Box) -> None:
    assert (box.probe().status, box.probe().examined) == ("ok", 0)
    box.put(recorded=True), box.put(), box.put(age=HOUR / 60), box.put(tenant=f"{box.tenant}-b")
    assert box.probe().examined == 3
    assert box.probe(mode="off").examined is None


@pytest.mark.parametrize("ahead", ["30 days", "11 minutes", "infinity"])
@pytest.mark.parametrize("column", ["created_at", "updated_at"])
def test_pg_a_time_that_lies_ahead_hides_nothing(box: Box, column: str, ahead: str) -> None:
    """It would otherwise be hidden until that time comes. No event can hold infinity, so that needs a person."""
    unrecorded, wider, file = box.put(), box.put(recorded=True), box.put_folder_file()
    box.change(wider, tier="company")
    for document_id in (unrecorded, wider, file):
        when = "'infinity'" if ahead == "infinity" else f"now() + interval '{ahead}'"
        box.admin.execute(f"UPDATE public.documents SET {column} = {when} WHERE id = %s", (document_id,))
    first = (UNSAFE, "time_unreadable") if ahead == "infinity" else (UNRECORDED, "never_recorded")
    assert _details(box) == {unrecorded: first, wider: (UNSAFE, "access_is_wider"), file: (UNSAFE, "folder_file_not_recorded")}
    if ahead != "infinity":
        box.heal(unrecorded)
        return box.refuses(wider)
    for document_id in (unrecorded, wider):  # psycopg cannot load the time, so box.refuses cannot compare the rows
        with pytest.raises(h.TargetChangedError):
            box.heal(document_id)
    assert len(box.events()) == 1
    box.admin.execute("DELETE FROM public.documents WHERE tenant_id = %s", (box.tenant,))


def test_pg_a_clock_that_is_a_little_ahead_is_still_a_moment_ago(box: Box) -> None:
    target = box.put()
    box.admin.execute("UPDATE public.documents SET updated_at = now() + interval '9 minutes' WHERE id = %s", (target,))
    assert box.found() == {}
    box.refuses(target)


def test_pg_documents_with_row_security_are_unavailable(box: Box) -> None:
    """The database leaves out what the role may not see, and says nothing."""
    box.put()
    box.admin.execute("ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY")
    try:
        assert box.probe().status is h.ProbeStatus.UNAVAILABLE
    finally:
        box.admin.execute("ALTER TABLE public.documents DISABLE ROW LEVEL SECURITY")
    assert box.probe().status is h.ProbeStatus.ANOMALOUS


# --- One anomaly for many --------------------------------------------------------------------------------------------


def test_an_anomaly_for_many_is_never_one_that_is_healed() -> None:
    """It would count as one towards the limit of its action."""
    for kind in h.AnomalyKind:
        one = _anomaly(kind=kind)
        assert one.count == 1
        for count in (0, -1, True, 1.0):
            with pytest.raises(ValidationError):
                h.Anomaly(**{**one.model_dump(), "count": count})
        if policy.automatic_action(kind) is None:
            assert h.Anomaly(**{**one.model_dump(), "count": 7}).count == 7
        else:
            with pytest.raises(ValidationError):
                h.Anomaly(**{**one.model_dump(), "count": 2})
            with pytest.raises(ValidationError):  # model_copy skips validation, a result does not
                h.HealthProbeResult(probe="p", status="anomalous", anomalies=(one.model_copy(update={"count": 2}),))


def test_pg_a_group_says_how_many_it_stands_for(box: Box) -> None:
    """A newer change of an old one would otherwise hide that another was added."""
    old = box.put(source_type="upload", raw_content=None)
    for number in range(2, 4):
        box.put(source_type="upload", raw_content=None, age=number * DAY)
        found = [(anomaly.target_key, anomaly.count) for anomaly in box.probe().anomalies]
        assert found == [(old, number)]
    box.put_folder_file(age=2 * DAY)
    assert sorted(anomaly.count for anomaly in box.probe().anomalies) == [1, 3]


def test_pg_the_command_shows_what_was_seen_and_why(budget: SimpleNamespace, ledger: Box) -> None:
    empty = budget.heal(budget.cfg(), *LEDGER_SCOPE)
    assert (empty.code, empty.json["status"], empty.json["probes"][0]["examined"]) == (0, "ok", 0)
    assert "살펴본 문서가 0건" in budget.heal(budget.cfg(), *LEDGER_SCOPE, text=True).out
    wider, *_ = ledger.put(recorded=True), ledger.put(source_type="upload", raw_content=None), ledger.put(
        source_type="upload", raw_content=None)
    ledger.change(wider, tier="company")
    found = budget.heal(budget.cfg(), *LEDGER_SCOPE)
    assert (found.code, found.json["probes"][0]["examined"]) == (1, 3)
    assert {item["detail_code"]: item["count"] for item in found.json["items"]} == {"access_is_wider": 1, "text_not_stored": 2}
    text = budget.heal(budget.cfg(), *LEDGER_SCOPE, text=True).out
    assert "access_is_wider" in text and "text_not_stored" in text and "2건" in text and "3건" in text
    assert "살펴본 문서가 0건" not in text and CANARY not in text
