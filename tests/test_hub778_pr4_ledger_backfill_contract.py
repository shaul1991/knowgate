"""HUB-778 PR 4 failing contract tests, part 2: `LedgerBackfillExecutor`, the filter of `backfill_ledger`, and boundaries.

Written before the implementation. What they freeze:

    LedgerBackfillExecutor(repo, *, mode, statement_timeout=timedelta(seconds=10))
        a HealingExecutorPort, action BACKFILL_LEDGER_DOCUMENTS

1. The ledger can only be added to, so `execute` does not trust the probe. In the transaction that writes, with the ledger
   of the tenant and the row of the document locked, it checks again all that made the document a target.
2. It returns only after it wrote. If the document is no target (any more), it raises TargetChangedError and wrote nothing.
   An error of the database stays another error, without the text of the document in it.
3. `verify` reads both rooms again. True only if the ledger knows the document and says the same as it.
4. `backfill_ledger(..., document_ids=...)` looks only at these documents. None is every document, as before, and an empty
   collection is none.
5. No statement of `execute` or `verify` waits longer than `statement_timeout`, and one document takes a few statements,
   so a stuck session cannot keep every later run out. Saves and `ledger-sync` wait as before.
6. No embedding, no paid call, no rebuild, no purge, no migration, no new exception to the boundaries.
"""

# ruff: noqa: F811 - box and ledger_pg are fixtures
from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - box and ledger_pg are fixtures
    BEHIND,
    CANARY,
    CHANGES,
    DAY,
    HOUR,
    MINUTE,
    UNRECORDED,
    Box,
    box,
    ledger_pg,
    lets_in,
    new_module,
    shown,
)

from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.healing_policy import plan_healing
from knowgate.domain.metabolism import (
    LedgerEventKind,
    access_of,
    fingerprint_content,
    plan_ledger_events,
)
from knowgate.domain.models import DocumentRecord
from knowgate.domain.secret_text import contains_secret
from knowgate.metabolism.backfill import BackfillReport, backfill_ledger
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    PostgresMetabolismLedger,
    deserialize_access_envelope,
)
from knowgate.metabolism.recorder import MetabolismLedgerRecorder

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "knowgate"
PROBE_PATH = SRC / "metabolism" / "healing_probe.py"
# SHA-256 over sorted "<name> <file-sha256>\n" lines for db/migrations/001..050*.sql.
MIGRATIONS_001_050_SHA256 = "738a75929ed39da773b315f69b586275ec6f10f1c38602fa488bb3fdadeccc86"
GROUP = {"allowed_roles": ["dev", "ops"], "scope_labels": {"env": "prod"}}


# --- 1. What it writes -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["observe", "propose"])
def test_pg_a_document_that_was_never_recorded_is_recorded_once(box: Box, mode: str) -> None:
    executor = box.executor(mode=mode)
    assert isinstance(executor, h.HealingExecutorPort)
    assert executor.action is h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
    target, untouched = box.put(text="the text", **GROUP), box.put()
    before = box.everything()
    assert executor.verify(box.tenant, target) is False
    assert executor.execute(box.tenant, target) is None
    (event,), doc = box.events(target), box.doc(target)
    assert (event["event_kind"], event["content_fingerprint"], event["target_status"]) == (
        "recorded", fingerprint_content("the text"), None)
    assert deserialize_access_envelope(event["access_envelope"]) == access_of(doc) and event["occurred_at"] == doc.updated_at
    assert box.bodies(target) == ["the text"] and box.events(untouched) == []
    assert executor.verify(box.tenant, target) is True and target not in box.found()
    after = box.everything()
    assert [after[table] for table in ("documents", "document_chunks", "healing_events")] == [
        before[table] for table in ("documents", "document_chunks", "healing_events")]
    box.refuses(target)


def test_pg_an_archived_document_is_recorded_as_retired_and_a_file_without_a_second_copy(box: Box) -> None:
    archived = box.put(status="archived")
    copied = box.put(source_type="local_sync", source_filename="mcp/a.md")
    for document_id in (archived, copied):
        box.heal(document_id)
        assert box.executor().verify(box.tenant, document_id) is True
    assert [(e["target_status"], e["reason"]) for e in box.events(archived)] == [("cold_archive", "retired:archived")]
    assert len(box.events(copied)) == 1 and box.bodies(copied) == [] and len(box.bodies(archived)) == 1


@pytest.mark.parametrize("change", [name for name, (_, kind) in CHANGES.items() if kind is BEHIND])
@pytest.mark.parametrize("stored", [True, False], ids=["with text", "without text"])
def test_pg_the_ledger_follows_a_document_that_got_narrower(box: Box, change: str, stored: bool) -> None:
    make: Callable[..., str] = box.put if stored else box.put_folder_file
    target = make(recorded=True, **GROUP)
    box.change(target, **CHANGES[change][0])
    before = box.events()
    box.heal(target)
    *kept, added = box.events()
    assert kept == before and added["document_id"] == target
    assert deserialize_access_envelope(added["access_envelope"]) == access_of(box.doc(target))
    assert (added["target_status"] == "cold_archive") is ("status" in CHANGES[change][0])
    assert box.executor().verify(box.tenant, target) is True and box.found() == {}
    box.refuses(target)


def test_pg_no_pair_of_access_makes_the_ledger_wider(box: Box) -> None:
    """289 pairs. What a rebuild could show afterwards is readable by nobody who could not read it before."""
    pairs, executor, healed = box.put_access_pairs(), box.executor(), 0
    for doc_id, (old, new) in pairs.items():
        try:
            executor.execute(box.tenant, doc_id)
        except h.TargetChangedError:
            assert len(box.events(doc_id)) == 1
        else:
            healed += 1
            assert not lets_in(old, new), (old, new)
            assert deserialize_access_envelope(box.events(doc_id)[-1]["access_envelope"]) == new
    assert healed > 20


def test_pg_any_tenant_that_the_ledger_takes_is_looked_at_and_healed(box: Box) -> None:
    """The budget takes only printable ASCII without spaces. The ledger takes every name that is not blank."""
    box.tenant = f"원장 테넌트 {uuid4().hex} " + "x" * 200
    target = box.put()
    assert box.found() == {target: UNRECORDED}
    box.heal(target)
    assert box.executor().verify(box.tenant, target) is True and box.found() == {}


# --- 2. What it refuses ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("change", [name for name, (_, kind) in CHANGES.items() if kind is not BEHIND])
def test_pg_what_lets_anybody_in_or_has_another_text_is_never_written(box: Box, change: str) -> None:
    target = box.put(recorded=True, **GROUP)
    box.change(target, **CHANGES[change][0])
    box.refuses(target)
    assert box.executor().verify(box.tenant, target) is False


def test_pg_what_is_no_target_is_refused(box: Box) -> None:
    reactivated = box.put(recorded=True, status="archived")
    box.change(reactivated, status="active")
    young, young_change = box.put(age=9 * MINUTE + timedelta(seconds=40)), box.put(recorded=True)
    box.change(young_change, status="archived", age=9 * MINUTE + timedelta(seconds=40), created=DAY)
    unreadable = box.put(recorded=True)
    box.change(unreadable, scope_labels={"env": [CANARY]})
    targets = {
        "in order": box.put(recorded=True), "active again": reactivated, "young": young, "changed just now": young_change,
        "upload without text": box.put(source_type="upload", raw_content=None), "file without text": box.put_folder_file(age=9 * DAY),
        "old file without text": box.put_folder_file(age=9 * DAY, status="archived"), "labels no model reads": unreadable,
        "empty role": box.put(allowed_roles=[""]), "never there": str(uuid4()),
    }
    for name, target in targets.items():
        box.refuses(target)
        assert box.executor().verify(box.tenant, target) is (name == "in order"), name


@pytest.mark.parametrize("how", ["quarantine", "cold_archive", "composted"])
def test_pg_a_demoted_document_gets_no_event_and_no_body(box: Box, how: str) -> None:
    """`composted` is only written in the event of the summary, which the plan of one document does not see."""
    for columns in ({"status": "archived"}, {"allowed_roles": ["dev"]}, {"status": "archived", "metabolism_status": how},
                    {"status": "archived", "metabolism_status": how, "allowed_roles": ["dev"]}):
        target = box.put(recorded=True, **GROUP)
        box.demote(target, how)
        box.change(target, **columns)
        box.refuses(target)
    never_recorded = box.put(status="archived")
    box.change(never_recorded, metabolism_status=how)
    box.refuses(never_recorded)


def test_pg_burned_content_does_not_come_back_through_a_sibling(box: Box) -> None:
    """The save of a sibling would add its event without the text. Healing adds nothing: a person has to see it."""
    text = f"{CANARY} burned"
    burned = box.put(recorded=True, text=text)
    never_recorded, archived = box.put(text=text), box.put(recorded=True, text=text)
    folder = box.put_folder_file(recorded=True, text=text)
    box.add_event(burned, LedgerEventKind.INCINERATED)
    for document_id in (burned, archived, folder):
        box.change(document_id, status="archived")
    for document_id in (burned, never_recorded, archived, folder):
        box.refuses(document_id)
        assert box.executor().verify(box.tenant, document_id) is False
    assert box.bodies(never_recorded) == []


def test_pg_a_purge_that_was_recorded_gets_no_other_event(box: Box) -> None:
    target = box.put(status="archived", **GROUP)
    box.recorder.retire_for_purge(box.doc(target))
    for columns in ({"allowed_roles": ["dev"]}, {"status": "active"}):
        box.change(target, **columns)
        box.refuses(target)


def test_pg_a_document_of_another_tenant_is_not_there(box: Box) -> None:
    """get_document and append_planned take the tenant of the document, not that of the call."""
    other = f"{box.tenant}-b"
    theirs, mine = box.put(tenant=other), box.put()
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:  # no row security
        for repo in (box.repo, privileged):
            executor, before = box.executor(repo), box.everything()
            for tenant, target in ((box.tenant, theirs), (other, mine)):
                with pytest.raises(h.TargetChangedError):
                    executor.execute(tenant, target)
                assert executor.verify(tenant, target) is False
            assert box.everything() == before


def test_without_a_ledger_a_tenant_or_an_id_it_does_not_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    module = new_module()
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected"))
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "observe")  # the host decides, not the environment
    repo, target = PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none"), str(uuid4())
    for mode, tenant, key in (("off", "tenant", target), ("observe", "", target), ("observe", " ", target),
                              ("observe", "tenant", f"docs/{CANARY}.md"), ("observe", "tenant", "")):
        executor = module.LedgerBackfillExecutor(repo, mode=mode)
        for step in (executor.execute, executor.verify):
            with pytest.raises((ValueError, PermissionError)) as refused:  # MetabolismForbiddenTransition is the latter
                step(tenant, key)
            assert CANARY not in shown(refused.value)


# --- 3. Between the probe and the write ------------------------------------------------------------------------------


def _wait_until_blocked(box: Box, running: Any) -> bool:
    """Until the executor waits for a lock. False if it finished without waiting."""
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and not running.done():
        if box.admin.execute("SELECT 1 FROM pg_stat_activity WHERE usename = %s AND wait_event_type = 'Lock'",
                             (box.pg.role,)).fetchone():
            return True
        time.sleep(0.01)
    return False


def _save_a_newer_state(box: Box, target: str, rows: Any) -> None:
    for event in plan_ledger_events(box.doc(target), rows.events(target), next_sequence=rows.last_sequence() + 1):
        rows.add_event(event)


RACES: dict[str, Callable[[Box, str, Any], None]] = {
    "to everybody": lambda box, target, rows: box.change(target, tier="company"),
    "one more role": lambda box, target, rows: box.change(target, allowed_roles=["dev", "ops", "hr"]),
    "another text": lambda box, target, rows: box.change(target, raw_content=f"{CANARY} other"),
    "saved again": lambda box, target, rows: box.change(target, age=timedelta(seconds=1), created=DAY),
    "recorded by the save itself": _save_a_newer_state,
    "burned": lambda box, target, rows: box.add_event(target, LedgerEventKind.INCINERATED, rows=rows),
    "demoted": lambda box, target, rows: box.add_event(
        target, LedgerEventKind.STATUS_CHANGED, rows=rows, target_status="quarantine"),
    "demoted, room 2 first": lambda box, target, rows: box.change(target, metabolism_status="quarantine"),
    "gone": lambda box, target, rows: box.admin.execute("DELETE FROM public.documents WHERE id = %s", (target,)),
}


@pytest.mark.parametrize("race", RACES)
def test_pg_what_changes_while_it_waits_for_the_ledger_is_seen(box: Box, race: str) -> None:
    """The probe found it, `execute` was called, and the change commits before `execute` gets the lock of the ledger."""
    target = box.put(recorded=True, **GROUP)
    box.change(target, status="archived")
    assert box.found() == {target: BEHIND}
    _race(box, target, race)


@pytest.mark.parametrize("race", ["another text", "saved again", "recorded by the save itself", "gone", "burned sibling"])
def test_pg_the_same_for_a_document_that_was_never_recorded(box: Box, race: str) -> None:
    text = f"{CANARY} shared"
    sibling, target = box.put(recorded=True, text=text), box.put(text=text)
    assert box.found() == {target: UNRECORDED}
    if race == "another text":  # it is still unrecorded, and what is recorded has to be the new text
        executor = box.executor()
        with ThreadPoolExecutor(1) as pool:
            with box.ledger._transaction(box.tenant, write=True):
                running = pool.submit(executor.execute, box.tenant, target)
                assert _wait_until_blocked(box, running), "it writes without the lock of the ledger"
                box.change(target, raw_content="the new text")
            running.result(20)
        assert box.bodies(target) == ["the new text"]
        assert [event["content_fingerprint"] for event in box.events(target)] == [fingerprint_content("the new text")]
        return
    _race(box, target, race, sibling)


def _race(box: Box, target: str, race: str, sibling: str | None = None) -> None:
    executor = box.executor()
    with ThreadPoolExecutor(1) as pool:
        with box.ledger._transaction(box.tenant, write=True) as rows:
            running = pool.submit(executor.execute, box.tenant, target)
            assert _wait_until_blocked(box, running), "it writes without the lock of the ledger"
            if race == "burned sibling":
                box.add_event(sibling, LedgerEventKind.INCINERATED, rows=rows)
            else:
                RACES[race](box, target, rows)
            expected = [event.event_id for event in rows.events(None)]
        with pytest.raises(h.TargetChangedError):
            running.result(20)
    assert [event["event_id"] for event in box.events()] == expected, "it added an event about what is no longer so"
    assert len(box.bodies(target)) == (1 if sibling is None else 0)


@pytest.mark.parametrize("column, value", [("tier", "company"), ("raw_content", f"{CANARY} other"), ("status", "active")])
def test_pg_a_change_that_is_not_committed_yet_is_waited_for(box: Box, column: str, value: str) -> None:
    """Without a lock on the row, it would record what the document said before."""
    target, executor = box.put(recorded=True, **GROUP), box.executor()
    box.change(target, status="archived")
    before = box.events()
    with psycopg.connect(box.pg.admin_dsn) as writer, ThreadPoolExecutor(1) as pool:
        writer.execute(f"UPDATE public.documents SET {column} = %s WHERE id = %s", (value, target))
        running = pool.submit(executor.execute, box.tenant, target)
        waited = _wait_until_blocked(box, running)
        writer.commit()
        with pytest.raises(h.TargetChangedError):
            running.result(20)
    assert waited and box.events() == before


def test_pg_two_at_once_write_one_event(box: Box) -> None:
    targets, module, gate = [box.put() for _ in range(5)], new_module(), threading.Barrier(2)

    def run(target: str) -> str:
        gate.wait(10)
        try:
            module.LedgerBackfillExecutor(box.repo, mode="observe").execute(box.tenant, target)
        except h.TargetChangedError:
            return "changed"
        return "written"

    with ThreadPoolExecutor(2) as pool:
        for target in targets:
            assert sorted(pool.map(run, [target, target])) == ["changed", "written"]
            assert len(box.events(target)) == 1


# --- 4. Errors and verification --------------------------------------------------------------------------------------


def test_pg_an_error_of_the_database_is_no_change_of_the_target_and_shows_no_text(box: Box) -> None:
    """PostgreSQL leaves the row out of the detail while the table has row security. This keeps it that way."""
    target, executor = box.put(), box.executor()
    for table, column in (("knowledge_bodies", "raw_content"), ("knowledge_events", "document_id")):
        box.admin.execute(f"ALTER TABLE public.{table} ADD CONSTRAINT refuse_all CHECK (length({column}) < 0) NOT VALID")
        before = box.everything()
        try:
            with pytest.raises(Exception) as failed:
                executor.execute(box.tenant, target)
        finally:
            box.admin.execute(f"ALTER TABLE public.{table} DROP CONSTRAINT refuse_all")
        assert not isinstance(failed.value, h.TargetChangedError)
        assert CANARY not in shown(failed.value) and CANARY not in repr(failed.value.__context__) + str(failed.value.__context__)
        assert box.everything() == before, "the event and the body are written both or neither"
    box.admin.execute("ALTER TABLE public.knowledge_events RENAME TO moved_away")
    try:
        with pytest.raises(Exception) as failed:
            executor.execute(box.tenant, target)
        assert not isinstance(failed.value, h.TargetChangedError)
        try:
            assert executor.verify(box.tenant, target) is False
        except Exception as error:  # noqa: BLE001 - it may also say so
            assert CANARY not in shown(error)
    finally:
        box.admin.execute("ALTER TABLE public.moved_away RENAME TO knowledge_events")
    box.heal(target)


_CHILD = """
import os, sys
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.metabolism.healing_probe import LedgerBackfillExecutor, LedgerHealthProbe

tenant, *targets = sys.argv[1:]
with PostgresKnowledgeRepository(os.environ["TEST_DSN"]) as repo:
    print(LedgerHealthProbe(repo, mode="observe").probe(tenant).status)
    executor = LedgerBackfillExecutor(repo, mode="observe")
    for step in (executor.execute, executor.verify):
        for target in targets:
            try:
                print(step(tenant, target))
            except Exception as error:
                print(type(error).__name__)
"""


@pytest.mark.parametrize("broken", ["", "knowledge_bodies", "knowledge_events", "documents"])
def test_pg_nothing_is_written_to_stderr(box: Box, broken: str) -> None:
    """In a process of its own: without a handler, Python prints warnings to stderr, and pytest would hide that."""
    new_module()
    wider = box.put(recorded=True)
    box.change(wider, tier="company")
    targets = [box.put(), wider, box.put(allowed_roles=[""]), f"docs/{CANARY}.md", str(uuid4())]
    if broken:
        box.admin.execute(f"ALTER TABLE public.{broken} RENAME TO moved_away")
    try:
        done = subprocess.run([sys.executable, "-c", _CHILD, box.tenant, *targets], capture_output=True, text=True, timeout=60,
                              check=False, env={**os.environ, "TEST_DSN": box.pg.dsn, "PYTHONPATH": str(SRC.parent)})
    finally:
        if broken:
            box.admin.execute(f"ALTER TABLE public.moved_away RENAME TO {broken}")
    assert (done.returncode, done.stderr) == (0, "")
    assert len(done.stdout.splitlines()) == 11 and CANARY not in done.stdout


def test_pg_verify_reads_both_rooms_again(box: Box) -> None:
    target, executor = box.put(**GROUP), box.executor()
    executor.execute(box.tenant, target)
    before = box.everything()
    assert executor.verify(box.tenant, target) is True and box.everything() == before
    box.change(target, allowed_roles=["dev"], age=timedelta(0))  # not settled yet, but not in order either
    assert executor.verify(box.tenant, target) is False
    box.change(target, allowed_roles=["dev", "ops"])
    assert executor.verify(box.tenant, target) is True
    box.admin.execute("DELETE FROM public.documents WHERE id = %s", (target,))
    assert executor.verify(box.tenant, target) is False


def test_pg_from_the_probe_to_a_tenant_in_order(box: Box) -> None:
    """What the run of PR 3 does with it, one connection at a time. A second round finds nothing to do."""
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        executor = box.executor(repo)
        healable = [box.put(), box.put(recorded=True), box.put_folder_file(recorded=True)]
        for document_id in healable[1:]:
            box.change(document_id, status="archived")
        unsafe = box.put(recorded=True)
        box.change(unsafe, tier="company")
        plan = plan_healing(run_id=uuid4(), tenant_id=box.tenant, mode=h.HealingMode.HEAL, probes=[box.probe(repo)],
                            breakers={}, now=datetime.now(UTC))
        targets = [decision.anomaly.target_key for decision in plan.decisions if decision.verdict is h.HealingVerdict.HEAL]
        assert sorted(targets) == sorted(healable)
        for target in targets:
            executor.execute(box.tenant, target)
            assert executor.verify(box.tenant, target) is True
        before = box.everything()
        assert {anomaly.target_key for anomaly in box.probe(repo).anomalies} == {unsafe} and box.everything() == before
        assert len(box.events()) == 3 + 3  # recorded before, healed


# --- 5. Waiting ------------------------------------------------------------------------------------------------------


LOCKS = {
    "the ledger of the tenant": "SELECT pg_advisory_xact_lock(hashtextextended('knowgate.metabolism.ledger:{tenant}', 0))",
    "the documents": "SELECT 1 FROM public.documents WHERE tenant_id = '{tenant}' FOR UPDATE",
    "all documents": "LOCK TABLE public.documents IN ACCESS EXCLUSIVE MODE",
    "all events": "LOCK TABLE public.knowledge_events IN ACCESS EXCLUSIVE MODE",
    "all bodies": "LOCK TABLE public.knowledge_bodies IN ACCESS EXCLUSIVE MODE",
}


@pytest.mark.parametrize("lock", LOCKS)
def test_pg_a_lock_that_nobody_releases_is_given_up(box: Box, lock: str) -> None:
    """Another session took it and hangs. That is a failure of the action and no change of the target."""
    targets, module, before = [box.put() for _ in range(3)], new_module(), box.everything()
    answers: list[Any] = []
    with PostgresKnowledgeRepository(box.pg.plain_dsn, pool_max_size=1) as repo:
        executor = module.LedgerBackfillExecutor(repo, mode="observe", statement_timeout=timedelta(milliseconds=300))

        def run() -> None:
            for step in (executor.execute, executor.verify):
                for target in targets:
                    try:
                        answers.append(step(box.tenant, target))
                    except Exception as error:  # noqa: BLE001 - judged below
                        answers.append(error)

        with psycopg.connect(box.pg.admin_dsn) as blocker:
            blocker.execute(LOCKS[lock].format(tenant=box.tenant))
            running = threading.Thread(target=run, daemon=True)
            running.start()
            running.join(15)
            blocker.rollback()
        assert len(answers) == 6, "it waits for as long as the lock is held"
        for error in answers[:3]:
            assert isinstance(error, Exception) and not isinstance(error, h.TargetChangedError)
            assert CANARY not in shown(error)
        assert all(answer is False or isinstance(answer, Exception) for answer in answers[3:])
        assert box.everything() == before
        executor.execute(box.tenant, targets[0])  # the connection is still good
        assert executor.verify(box.tenant, targets[0]) is True


def test_pg_one_slow_document_ends_within_minutes(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    """The most that one can take: every statement uses up its time. Their number must not grow with the tenant.
    With the limit of the whole run, no hourly run is still at work when the next one starts."""
    module, counted, execute = new_module(), [], psycopg.Cursor.execute
    for made in (module.LedgerBackfillExecutor, module.LedgerHealthProbe):
        assert timedelta(0) < inspect.signature(made).parameters["statement_timeout"].default <= timedelta(seconds=10)
    limit = inspect.signature(module.LedgerBackfillExecutor).parameters["statement_timeout"].default
    target, executor = box.put(), box.executor()
    for _ in range(60):
        box.put(recorded=True)

    def spy(cursor: Any, *args: Any, **kwargs: Any) -> Any:
        counted.append(cursor)
        return execute(cursor, *args, **kwargs)

    monkeypatch.setattr(psycopg.Cursor, "execute", spy)
    executor.execute(box.tenant, target)
    assert executor.verify(box.tenant, target) is True
    monkeypatch.undo()
    assert counted and len(counted) * limit <= timedelta(minutes=5), len(counted)


def test_pg_a_save_and_a_ledger_sync_wait_as_before(box: Box) -> None:
    """A save that gave up would leave a document without its event, which is what healing is there to repair."""
    saved, synced = box.put(), box.put()
    with PostgresKnowledgeRepository(box.pg.plain_dsn, pool_max_size=1) as repo:
        ledger = PostgresMetabolismLedger(repo, "observe")
        executor = new_module().LedgerBackfillExecutor(repo, mode="observe", statement_timeout=timedelta(milliseconds=200))
        for wait in (
            lambda: MetabolismLedgerRecorder(ledger).sync_document(repo.get_document(UUID(saved))),
            lambda: backfill_ledger(repo, ledger, tenant_id=box.tenant, apply=True),
        ):
            with ThreadPoolExecutor(1) as pool:
                with box.ledger._transaction(box.tenant, write=True):
                    gave_up = pool.submit(executor.execute, box.tenant, synced).exception(8)
                    assert gave_up is not None and not isinstance(gave_up, h.TargetChangedError)
                    waiting = pool.submit(wait)
                    time.sleep(0.8)
                    assert not waiting.done(), "it gave up as well"
                waiting.result(20)
        with ledger._transaction(box.tenant, write=True) as rows:
            limits = rows._cur.execute("SELECT current_setting('statement_timeout') AS a, current_setting('lock_timeout') AS b")
            assert tuple(limits.fetchone().values()) == ("0", "0")
    assert len(box.events(saved)) == len(box.events(synced)) == 1


# --- 6. The filter of backfill_ledger --------------------------------------------------------------------------------


REPORT_KEYS = {"mode", "tenant_id", "workspace_id", "apply", "batch_size", "batches_processed", "scanned_documents",
               "recordable_count", "recorded_count", "already_recorded_count", "missing_raw_content_count",
               "skipped_demoted_count", "events_appended", "bodies_stored", "estimated_body_bytes", "items"}


def _memory_room(count: int = 5) -> tuple[InMemoryKnowledgeRepository, InMemoryMetabolismLedger, list[UUID]]:
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger("observe")
    docs = [DocumentRecord(id=UUID(int=n + 1), tenant_id="tenant", workspace_id="a" if n % 2 else "b", title="title", tier="group",
                           owner_id="owner", source_type="mcp_memory", source_filename=f"{n}.md", raw_content=f"text {n}")
            for n in range(count)]
    for doc in docs:
        repo.save_document(doc, [])
    return repo, ledger, [doc.id for doc in docs]


def test_the_filter_limits_what_is_looked_at_and_written() -> None:
    repo, ledger, ids = _memory_room()
    chosen = [ids[3], ids[1]]
    for given in (chosen, tuple(map(str, chosen)), {*chosen}, [*chosen, chosen[0], uuid4()]):
        report = backfill_ledger(repo, ledger, tenant_id="tenant", document_ids=given, batch_size=1)
        assert [item.document_id for item in report.items] == sorted(map(str, chosen)) and report.recordable_count == 2
    assert backfill_ledger(repo, ledger, tenant_id="tenant", workspace_id="b", document_ids=chosen).items == ()
    assert backfill_ledger(repo, ledger, tenant_id="other", document_ids=chosen, apply=True).items == ()
    report = backfill_ledger(repo, ledger, tenant_id="tenant", document_ids=chosen, apply=True)
    assert (report.scanned_documents, report.recorded_count, report.events_appended) == (2, 2, 2)
    assert {event.document_id for event in ledger.list_events("tenant")} == set(map(str, chosen))


@pytest.mark.parametrize("apply", [False, True])
def test_an_empty_filter_is_no_document_and_none_is_every_document(apply: bool) -> None:
    for empty in ([], (), set(), frozenset()):
        repo, ledger, _ = _memory_room()
        report = backfill_ledger(repo, ledger, tenant_id="tenant", document_ids=empty, apply=apply)
        assert (report.scanned_documents, report.items, ledger.list_events("tenant")) == (0, (), ())
    reports = []
    for arguments in ({}, {"document_ids": None}):
        repo, ledger, ids = _memory_room()
        report = backfill_ledger(repo, ledger, tenant_id="tenant", apply=apply, batch_size=2, **arguments)
        reports.append(report)
        assert [item.document_id for item in report.items] == list(map(str, ids)) and report.batches_processed == 3
    assert reports[0] == reports[1] and set(BackfillReport.model_fields) == REPORT_KEYS, "the JSON of ledger-sync stays as it is"


def test_pg_the_filter_reads_only_these_rows(box: Box) -> None:
    first, second, other = box.put(), box.put(), box.put()
    theirs = box.put(tenant=f"{box.tenant}-b")
    assert backfill_ledger(box.repo, box.ledger, tenant_id=box.tenant, document_ids=[], apply=True).scanned_documents == 0
    report = backfill_ledger(box.repo, box.ledger, tenant_id=box.tenant, document_ids=[first, UUID(second), theirs], apply=True,
                             batch_size=1)
    assert report.recorded_count == report.scanned_documents == 2
    assert {event["document_id"] for event in box.events()} == {first, second}
    assert backfill_ledger(box.repo, box.ledger, tenant_id=box.tenant).recordable_count == 1 and box.events(other) == []


def test_pg_the_owner_can_still_record_what_healing_refuses(box: Box) -> None:
    """`ledger-sync --apply` is a person's decision and keeps its behaviour; only healing is stricter."""
    target = box.put(recorded=True)
    box.change(target, tier="company")
    box.refuses(target)
    assert backfill_ledger(box.repo, box.ledger, tenant_id=box.tenant, apply=True).recorded_count == 1
    assert box.events(target)[-1]["access_envelope"]["tier"] == "company" and box.found() == {}


# --- 7. Boundaries and hygiene ---------------------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "spell the module out"
            found |= {node.module, *(f"{node.module}.{alias.name}" for alias in node.names)}
    return found


def test_the_module_knows_its_block_and_core_and_nothing_that_costs_or_deletes() -> None:
    allowed = ("knowgate.domain.", "knowgate.metabolism.", "knowgate.adapters.storage.postgres_repo.")
    banned = ("rebuild", "purge", "composter", "compost_runner", "model_bridge", "ablation", "pruner", "web")
    for name in _imports(PROBE_PATH):
        if name.startswith("knowgate") and name not in ("knowgate.domain", "knowgate.metabolism"):
            assert f"{name}.".startswith(allowed), name
            assert not f"{name}.".startswith(tuple(f"knowgate.metabolism.{module}." for module in banned)), name
    tree = ast.parse(PROBE_PATH.read_text(encoding="utf-8"))
    calls = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
             for node in ast.walk(tree) if isinstance(node, ast.Call)}
    assert not calls & {"now", "utcnow", "today", "time", "time_ns", "import_module", "__import__"}, "the database has the clock"
    for name in ("backfill", "ledger", "recorder", "rebuild", "purge", "apply"):
        assert "knowgate.domain.healing" not in _imports(SRC / "metabolism" / f"{name}.py")


def test_the_module_is_registered_and_the_boundary_check_passes() -> None:
    config = tomllib.loads((ROOT / "tools" / "boundaries" / "blocks.toml").read_text(encoding="utf-8"))
    assert "knowgate.metabolism.healing_probe" in config["blocks"]["metabolism"]["modules"]
    assert [entry for entry in config["allow"] if "healing" in entry["from"] + entry["to"]] == []
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "check_boundaries.py"), "--runtime-check", "--json"],
                          cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    report = json.loads(done.stdout)
    assert report["problems"] == [] and sum(report["known"].values()) == 0


def test_no_new_migration_and_001_to_050_are_unchanged() -> None:
    listing = "".join(f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
                      for path in sorted((ROOT / "db" / "migrations").glob("*.sql")))
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_050_SHA256


@pytest.mark.parametrize("path", [PROBE_PATH, ROOT / "tests" / "ledger_heal_box.py",
                                  *sorted((ROOT / "tests").glob("test_hub778_pr4_*.py"))], ids=lambda path: path.name)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", text), "an email address"
