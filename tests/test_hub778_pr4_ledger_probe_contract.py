"""HUB-778 PR 4 failing contract tests, part 1: what `LedgerHealthProbe` reports.

Written before the implementation. What they freeze:

    LedgerHealthProbe(repo, *, mode, statement_timeout=timedelta(seconds=10))
        a HealthProbePort, name "ledger", in knowgate.metabolism.healing_probe

1. LEDGER_DOCUMENT_UNRECORDED and LEDGER_STATE_BEHIND are only what may be healed without a person: the text is stored, or
   the ledger is wider than the document. Everything else that differs is LEDGER_DRIFT_UNSAFE, one finding a document.
2. A demotion, a burn and a purge are respected, also when the ledger names them on another document: the summary that
   composted this one, or a sibling with the same content.
3. Nothing is reported until 10 minutes after the last change, by the clock of the database.
4. Documents that nobody can repair one by one, because their text was never stored, are one finding for all.
5. What may be healed comes first and a list that is cut says so, so 51 can never look like 50.
6. One read-only transaction. If it cannot look, it is `unavailable` and never `ok`.
"""

# ruff: noqa: F811 - box and ledger_pg are fixtures
from __future__ import annotations

import threading
import time
import tracemalloc
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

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
    UNSAFE,
    Box,
    box,
    ledger_pg,
    lets_in,
    new_module,
)
from psycopg.conninfo import make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.healing_policy import plan_healing
from knowgate.domain.metabolism import (
    AccessEnvelope,
    LedgerEventKind,
    access_widens,
)
from knowgate.domain.models import KnowledgeTier

BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS


def _heals(probe: h.HealthProbeResult) -> int:
    plan = plan_healing(run_id=uuid4(), tenant_id="tenant", mode=h.HealingMode.HEAL, probes=[probe], breakers={},
                        now=datetime.now(UTC))
    return sum(decision.verdict is h.HealingVerdict.HEAL for decision in plan.decisions)


# --- 1. The kinds ----------------------------------------------------------------------------------------------------


def test_pg_a_tenant_in_order_is_ok(box: Box) -> None:
    assert isinstance(new_module().LedgerHealthProbe(box.repo, mode="observe"), h.HealthProbePort)
    assert box.probe().status is h.ProbeStatus.OK
    box.put(recorded=True)
    box.put(recorded=True, status="archived")
    box.put(recorded=True, status="deprecated", tier="personal")
    box.put_folder_file(recorded=True)
    result = box.probe()
    assert (result.status, result.anomalies, result.truncated) == (h.ProbeStatus.OK, (), False)


def test_pg_a_document_with_its_text_that_was_never_recorded_can_be_healed(box: Box) -> None:
    expected = {box.put(): UNRECORDED, box.put(status="archived"): UNRECORDED, box.put(workspace_id="another"): UNRECORDED,
                box.put(source_type="local_sync", source_filename="mcp/a.md"): UNRECORDED}
    before = datetime.now(UTC) - HOUR
    result = box.probe()
    assert {anomaly.target_key: anomaly.kind for anomaly in result.anomalies} == expected
    assert result.status is h.ProbeStatus.ANOMALOUS and result.anomalies[0].observed_at > before


@pytest.mark.parametrize("change", CHANGES)
def test_pg_only_what_narrows_can_be_healed(box: Box, change: str) -> None:
    columns, kind = CHANGES[change]
    target = box.put(recorded=True, allowed_roles=["dev", "ops"], scope_labels={"env": "prod"})
    box.put(recorded=True)
    box.change(target, **columns)
    assert box.found() == {target: kind}


def test_pg_a_retired_document_that_is_active_again_is_unsafe(box: Box) -> None:
    target, narrower = (box.put(recorded=True, status="archived", allowed_roles=["dev", "ops"]) for _ in range(2))
    box.change(target, status="active")
    box.change(narrower, status="active", allowed_roles=["dev"])
    still_retired = box.put(recorded=True, status="archived", allowed_roles=["dev", "ops"])
    box.change(still_retired, status="deprecated", allowed_roles=["dev"])
    assert box.found() == {target: UNSAFE, narrower: UNSAFE, still_retired: BEHIND}


def test_pg_a_folder_file_is_compared_without_its_text(box: Box) -> None:
    archived, wider = box.put_folder_file(recorded=True), box.put_folder_file(recorded=True)
    box.change(archived, status="archived")
    box.change(wider, tier="company")
    assert box.found() == {archived: BEHIND, wider: UNSAFE}


def test_pg_no_change_of_access_that_lets_anybody_in_is_ever_healed(box: Box) -> None:
    """Every pair of 17 kinds of access, judged by who can read and not by the rule that the probe uses."""
    pairs = box.put_access_pairs()
    found = box.found()
    for doc_id, (old, new) in pairs.items():
        assert not lets_in(old, new) or access_widens(old, new)
        expected = None if old == new else UNSAFE if access_widens(old, new) else BEHIND
        assert found.get(doc_id) is expected, (old, new)
    assert Counter(found.values())[BEHIND] > 20 and Counter(found.values())[UNSAFE] > 100


def test_pg_access_is_only_compared_within_one_tenant(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    """access_widens does not look at the tenants. The document id is also in the ledger of another tenant here."""
    target = box.put(recorded=True, allowed_roles=["dev", "ops"])
    other = Box(box.pg)
    other.tenant = f"{box.tenant}-b"
    with other.ledger._transaction(other.tenant, write=True) as rows:
        event = box.ledger.list_events(box.tenant)[0]
        rows.add_event(event.model_copy(update={"access": event.access.model_copy(
            update={"tenant_id": other.tenant, "tier": KnowledgeTier.COMPANY})}))
    module, compared = new_module(), []

    def spy(current: AccessEnvelope, candidate: AccessEnvelope) -> bool:
        compared.append((current.tenant_id, candidate.tenant_id))
        return access_widens(current, candidate)

    monkeypatch.setattr(module, "access_widens", spy, raising=False)
    box.change(target, tier="company")
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:  # no row security
        for repo in (box.repo, privileged):
            assert [(a.target_key, a.kind) for a in box.probe(repo).anomalies] == [(target, UNSAFE)]
            assert other.probe(repo).status is h.ProbeStatus.OK, "the other tenant has no document"
    assert set(compared) <= {(box.tenant, box.tenant)}


# --- 2. Demoted, burned, purged --------------------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["quarantine", "cold_archive", "composted"])
def test_pg_a_demotion_is_no_drift_and_its_undoing_is_unsafe(box: Box, how: str) -> None:
    demoted, active, archived, narrower = (box.put(recorded=True, allowed_roles=["dev", "ops"]) for _ in range(4))
    for document_id in (demoted, active, archived, narrower):
        box.demote(document_id, how)
    box.change(demoted, status="archived", metabolism_status=how)
    box.change(archived, status="archived")  # as after restoring an old backup of room 2
    box.change(narrower, allowed_roles=["dev"])
    found = box.found()
    assert demoted not in found
    assert found[active] is UNSAFE, "the owner took it out of search, and it is back"
    assert found[narrower] is UNSAFE
    assert found.get(archived) not in (UNRECORDED, BEHIND)


def test_pg_burned_content_is_unsafe_wherever_it_is(box: Box) -> None:
    text = f"{CANARY} burned"
    burned = box.put(recorded=True, text=text)
    sibling, archived, folder = box.put(text=text), box.put(text=text, status="archived"), box.put_folder_file(recorded=True, text=text)
    box.change(folder, status="archived")
    assert box.found() == {sibling: UNRECORDED, archived: UNRECORDED, folder: BEHIND}
    box.add_event(burned, LedgerEventKind.INCINERATED)
    box.change(burned, status="archived")
    assert box.found() == dict.fromkeys((burned, sibling, archived, folder), UNSAFE)


def test_pg_a_purge_that_was_recorded_is_final(box: Box) -> None:
    waiting, restored, narrower = (box.put(status="archived", allowed_roles=["dev", "ops"]) for _ in range(3))
    for document_id in (waiting, restored, narrower):
        box.recorder.retire_for_purge(box.doc(document_id))
    box.change(restored, status="active")
    box.change(narrower, allowed_roles=["dev"])
    found = box.found()
    assert waiting not in found, "the next purge removes it"
    assert found[restored] is UNSAFE and found.get(narrower) not in (UNRECORDED, BEHIND)


# --- 3. Ten minutes --------------------------------------------------------------------------------------------------


def test_pg_nothing_is_reported_within_ten_minutes_of_the_last_change(box: Box) -> None:
    """A save writes the document first and the ledger after it, so a young difference is no failure yet."""
    drifts = ({"status": "archived"}, {"tier": "company"})

    def put_all(age: timedelta, created: timedelta) -> list[str]:
        made = [box.put(), box.put(source_type="upload", raw_content=None), *(box.put(recorded=True) for _ in drifts)]
        for document_id, columns in zip(made[2:], drifts, strict=True):
            box.change(document_id, **columns)
        for document_id in made:
            box.change(document_id, age=age, created=created)
        return made

    put_all(9 * MINUTE + timedelta(seconds=40), 90 * DAY)  # updated_at counts, not created_at
    assert box.found() == {}
    late = put_all(10 * MINUTE + timedelta(seconds=1), 10 * MINUTE + timedelta(seconds=1))
    assert box.found() == dict(zip(late, (UNRECORDED, UNSAFE, BEHIND, UNSAFE), strict=True))


# --- 4. Texts that were never stored ---------------------------------------------------------------------------------


def test_pg_uploads_without_their_text_are_one_finding_that_names_the_newest(box: Box) -> None:
    """They need an upload each, so one alarm for all of them; a new one changes the alarm."""
    old = box.put(source_type="upload", raw_content=None, age=90 * DAY)
    assert box.found() == {old: UNSAFE}
    for days in range(5, 65):
        box.put(source_type="notion" if days % 2 else "upload", raw_content=None, age=days * DAY)
    newest = box.put(source_type="upload", raw_content=None, age=HOUR)
    result = box.probe()
    assert [(a.target_key, a.kind) for a in result.anomalies] == [(newest, UNSAFE)] and result.truncated is False
    healable = box.put()
    assert box.found() == {newest: UNSAFE, healable: UNRECORDED} and _heals(box.probe()) == 1


def test_pg_folder_files_that_no_sync_recorded_are_one_finding_after_a_day(box: Box) -> None:
    """The next sync records an unchanged file too, but only if the file is still there and still belongs to its folder."""
    box.put_folder_file(age=23 * HOUR)
    assert box.found() == {}
    for days in range(3, 63):
        box.put_folder_file(age=days * DAY)
    newest = box.put_folder_file(age=25 * HOUR, text="the text of the file")
    result = box.probe()
    assert [(a.target_key, a.kind) for a in result.anomalies] == [(newest, UNSAFE)] and result.truncated is False
    upload = box.put(source_type="upload", raw_content=None)
    details = {a.target_key: a.detail_code for a in box.probe().anomalies}
    assert details.keys() == {newest, upload} and details[newest] != details[upload], "another person's job"
    box.record(newest, "the text of the file")
    assert newest not in box.found() and len(box.found()) == 2


def test_pg_an_old_version_without_text_is_no_alarm(box: Box) -> None:
    """Every file that changed before the ledger was switched on left one. Nothing finds, rebuilds or can repair it."""
    archived = box.put_folder_file(age=90 * DAY, status="archived"), box.put(
        age=90 * DAY, status="archived", source_type="upload", raw_content=None)
    assert box.found() == {}
    for document_id in archived:
        box.change(document_id, status="active")
    assert box.found() == dict.fromkeys(archived, UNSAFE)


# --- 5. The limit ----------------------------------------------------------------------------------------------------


def test_pg_fifty_are_healed_and_fifty_one_are_not(box: Box) -> None:
    behind = [box.put(recorded=True) for _ in range(20)]
    for document_id in behind:
        box.change(document_id, status="archived")
    for _ in range(30):
        box.put()
    assert _heals(box.probe()) == 50
    box.put()
    result = box.probe()
    assert len(result.anomalies) == 51 or result.truncated
    assert _heals(result) == 0, "both kinds count towards the same limit"


def test_pg_a_long_list_says_that_it_was_cut_and_keeps_what_can_be_healed(box: Box) -> None:
    def many(count: int, columns: str, values: str) -> None:
        box.admin.execute(
            f"""INSERT INTO public.documents (tenant_id, title, tier, owner_id, source_type, source_filename, created_at, updated_at, {columns})
                SELECT %s, 'title', 'company', 'owner', 'mcp_memory', 'a.md', now() - interval '1 day', now() - interval '1 day', {values}
                FROM generate_series(1, %s) n""", (box.tenant, count))

    burned = box.put(recorded=True, text="burned")
    box.add_event(burned, LedgerEventKind.INCINERATED)
    healable = {box.put(), box.put()}
    many(1100, "raw_content", "'burned'")
    result = box.probe()
    assert result.truncated is True and len(result.anomalies) <= 1000
    assert {a.target_key for a in result.anomalies[:2]} == healable
    assert _heals(result) == 0, "the rest was not seen, so nothing is done"
    box.admin.execute("DELETE FROM public.documents WHERE tenant_id = %s AND raw_content = 'burned'", (box.tenant,))
    many(1100, "raw_content", "'text ' || n")
    result = box.probe()
    assert (len(result.anomalies) > 50 or result.truncated) and _heals(result) == 0


# --- 6. Reading ------------------------------------------------------------------------------------------------------


def test_pg_one_document_that_cannot_be_read_does_not_hide_the_others(box: Box) -> None:
    """An empty role can be saved, but no ledger event can hold it: the save of its event failed as well."""
    blank_role, blank_owner = box.put(allowed_roles=[""]), box.put(owner_id=" ")
    number = box.put(recorded=True)
    box.change(number, scope_labels={"env": 1})
    healable = box.put()
    assert box.found() == {blank_role: UNSAFE, blank_owner: UNSAFE, number: UNSAFE, healable: UNRECORDED}


@pytest.mark.parametrize("document_id", [f"docs/{CANARY}.md", "n" * 300, "a\u202eb", "\u200b", "pass" + "word: hunter2hunter2", "line\nbreak"],
                         ids=["path", "long", "direction", "invisible", "secret", "line break"])
def test_pg_an_odd_id_in_the_ledger_stops_nothing(box: Box, document_id: str) -> None:
    """documents.id is a uuid. The ledger takes any text, so what only the ledger knows is no target."""
    healable = box.put()
    source = box.put(recorded=True)
    box.add_event(source, LedgerEventKind.RECORDED, document_id=document_id, approval_id=None, reason=None)
    assert box.found() == {healable: UNRECORDED}


def test_pg_a_ledger_that_contradicts_itself_is_never_ok_and_heals_nothing(box: Box) -> None:
    broken = box.put(recorded=True)
    box.add_event(broken, LedgerEventKind.REVERIFIED, content_fingerprint=f"sha256:{'0' * 64}")
    box.change(broken, status="archived")
    result = box.probe()
    assert result.status is h.ProbeStatus.UNAVAILABLE or [(a.target_key, a.kind) for a in result.anomalies] == [(broken, UNSAFE)]


def test_pg_korean_text_has_the_same_fingerprint_in_the_database(box: Box) -> None:
    box.put(recorded=True, text="원장 보정 \U0001f600 \\ ' \t 끝\r\n")
    assert box.found() == {}


@contextmanager
def _watched(repo: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, Any]]]:
    """The settings of every transaction, asked right before it ends."""
    seen, connect = [], repo._connect

    @contextmanager
    def watched() -> Iterator[Any]:
        with connect() as conn:
            yield conn
            seen.append(conn.execute("""SELECT current_setting('transaction_read_only') AS read_only,
                current_setting('statement_timeout') AS statement_timeout, current_setting('app.tenant_id', true) AS tenant""").fetchone())

    monkeypatch.setattr(repo, "_connect", watched)
    yield seen
    monkeypatch.setattr(repo, "_connect", connect)


def test_pg_it_reads_in_a_read_only_transaction_and_leaves_no_setting_behind(
        box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    box.put(), box.put(recorded=True, tier="company")
    before = box.everything()
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        with _watched(repo, monkeypatch) as seen:
            assert box.probe(repo).status is h.ProbeStatus.ANOMALOUS
        assert seen and {row["read_only"] for row in seen} == {"on"}
        assert all(row["statement_timeout"] != "0" for row in seen)
        with _watched(repo, monkeypatch) as seen, repo._connect() as conn:
            conn.execute("SELECT 1")
        assert (seen[0]["read_only"], seen[0]["statement_timeout"], seen[0]["tenant"] or "") == ("off", "0", "")
    assert box.everything() == before
    with PostgresKnowledgeRepository(make_conninfo(box.pg.plain_dsn, options="-c default_transaction_read_only=on")) as repo:
        assert box.probe(repo).status is h.ProbeStatus.ANOMALOUS


@pytest.mark.parametrize("table", ["documents", "knowledge_events"])
def test_pg_what_cannot_be_read_is_unavailable(box: Box, table: str) -> None:
    box.put(recorded=True)
    box.admin.execute(f"ALTER TABLE public.{table} RENAME TO moved_away")
    try:
        result = box.probe()
    finally:
        box.admin.execute(f"ALTER TABLE public.moved_away RENAME TO {table}")
    assert (result.status, result.anomalies) == (h.ProbeStatus.UNAVAILABLE, ())
    assert box.probe().status is h.ProbeStatus.OK


@pytest.mark.parametrize("table", ["documents", "knowledge_events"])
def test_pg_a_locked_table_is_given_up_by_itself(box: Box, table: str) -> None:
    module = new_module()
    with PostgresKnowledgeRepository(box.pg.plain_dsn) as repo, psycopg.connect(box.pg.admin_dsn) as blocker:
        blocker.execute(f"LOCK TABLE public.{table} IN ACCESS EXCLUSIVE MODE")
        found: list[h.HealthProbeResult] = []
        looking = threading.Thread(
            target=lambda: found.append(module.LedgerHealthProbe(
                repo, mode="observe", statement_timeout=timedelta(milliseconds=300)).probe(box.tenant)), daemon=True)
        started = time.monotonic()
        looking.start()
        looking.join(8)
        blocker.rollback()
        assert found and time.monotonic() - started < 8, "it waits for as long as the lock is held"
        assert found[0].status is h.ProbeStatus.UNAVAILABLE


@pytest.mark.parametrize("mode, tenant", [("off", "tenant"), ("observe", ""), ("observe", "  ")])
def test_without_a_ledger_or_a_tenant_it_does_not_look_and_does_not_say_ok(
        mode: str, tenant: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected"))
    repo = PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none")
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "observe")  # the host decides, not the environment
    assert new_module().LedgerHealthProbe(repo, mode=mode).probe(tenant).status is h.ProbeStatus.UNAVAILABLE


def test_a_database_that_cannot_be_reached_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any) -> None:
        raise RuntimeError(CANARY)

    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", fail)
    result = new_module().LedgerHealthProbe(
        PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none"), mode="propose").probe("tenant")
    assert result.status is h.ProbeStatus.UNAVAILABLE and CANARY not in repr(result)


def test_pg_the_texts_are_not_loaded(box: Box) -> None:
    module = new_module()
    for number in range(40):
        box.put(recorded=number % 2 == 0, text=f"{number} " + "x" * 1_000_000)
    probe = module.LedgerHealthProbe(box.repo, mode="observe")
    probe.probe(box.tenant)  # what is loaded once does not count
    tracemalloc.start()
    try:
        assert len(probe.probe(box.tenant).anomalies) == 20
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 5_000_000, f"{peak:,} bytes for documents of 40,000,000"
