"""Cases of `knowgate.metabolism.{signals,pruner}` next to their frozen contract tests: documents that would be proposed
for a wrong reason, rows that belong to someone else, and what the real SQL of PostgreSQL 16 returns."""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from uuid import uuid4

import psycopg
import pytest
from psycopg.types.json import Jsonb
from test_wave6_pr4_pruner_contract import (
    DAY,
    FP_DUP,
    NOW,
    FakeConnection,
    FakeRepo,
    _make_access,
    _make_doc_input,
    _make_explicit_signal,
    _make_wrong_answer,
    _pg_doc_row,
    _pg_trace_row,
    _settings,
    pg_047,  # noqa: F401 - fixture
)

from knowgate import cli
from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentRecord, DriftStatus, KnowledgeTier
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import pruner, signals

Kind = dom.KnowledgeKind
Action = dom.MetabolismAction
EXPIRED = (NOW - 2 * DAY).date()


def collect(*documents, workspace_id="ws-core", mode="propose", **rows):
    return signals.collect_signals_from_snapshot(
        tenant_id="tenant-alpha", workspace_id=workspace_id, documents=documents, now=NOW, mode=mode, **rows)


def proposed(collected) -> dict[str, tuple]:
    report = pruner.prune_collected(collected, mode="propose")
    return {proposal.document_id: (proposal.recommended_action, *proposal.reasons) for proposal in report.proposals}


def read(documents=(), traces=(), *, ledger=None, workspace_id="ws-core"):
    repo = FakeRepo(FakeConnection(document_rows=documents, trace_rows=traces))
    return signals.PostgresMetabolismSignalReader(repo, ledger=ledger, mode="observe").collect(
        "tenant-alpha", workspace_id=workspace_id, now=NOW)


def two_reports(document_id) -> list[dict]:
    return [_pg_trace_row(document_id=document_id, created_at=NOW - offset * DAY) for offset in (2, 1)]


# --- signals ---------------------------------------------------------------


@pytest.mark.parametrize(("valid_until", "expired"), [
    (NOW.date(), False), (NOW.date() - DAY, True), (date.max, False), (None, False)])
def test_a_document_is_valid_through_its_last_day(valid_until, expired):
    found = collect(_make_doc_input(signals, valid_until=valid_until)).signals
    assert [signal.kind for signal in found] == [dom.SignalKind.STALE_UNVERIFIED] * expired
    assert all(signal.observed_at == datetime(2027, 6, 15, tzinfo=UTC) for signal in found)


def test_an_evergreen_copy_is_not_replaced_by_a_newer_one_that_will_age():
    collected = collect(
        _make_doc_input(signals, document_id="old", content_fingerprint=FP_DUP, knowledge_kind=Kind.EVERGREEN,
                        last_verified_at=NOW - 90 * DAY),
        _make_doc_input(signals, document_id="new", content_fingerprint=FP_DUP, last_verified_at=NOW - DAY))
    assert proposed(collected) == {"new": (Action.DEMOTE_QUARANTINE, "explicit_supersession")}


def test_one_copy_always_stays_and_a_demoted_copy_does_not_count():
    same_time = [_make_doc_input(signals, document_id=name, content_fingerprint=FP_DUP) for name in "abc"]
    assert set(proposed(collect(*same_time))) == {"a", "b"}
    demoted = _make_doc_input(signals, document_id="z", content_fingerprint=FP_DUP, status=dom.Room2Status.QUARANTINE)
    assert proposed(collect(same_time[0], demoted)) == {}


def test_a_report_of_another_workspace_does_not_count_when_all_workspaces_are_read():
    doc = _make_doc_input(signals, valid_until=EXPIRED)
    reports = [_make_wrong_answer(signals, trace_id="q-1"),
               _make_wrong_answer(signals, trace_id="q-2", workspace_id="ws-other")]
    assert proposed(collect(doc, workspace_id=None, wrong_answers=reports)) == {}
    reports[1] = _make_wrong_answer(signals, trace_id="q-2")
    assert proposed(collect(doc, workspace_id=None, wrong_answers=reports)) == {
        "doc-1": (Action.DEMOTE_QUARANTINE, "wrong_answer_reports", "stale_unverified")}


def test_rows_that_do_not_fit_together_are_refused():
    foreign = _make_doc_input(signals, access=_make_access(tenant_id="tenant-beta"))
    with pytest.raises(signals.ScopeViolation):
        collect(foreign)
    with pytest.raises(signals.ScopeViolation):
        collect(_make_doc_input(signals), explicit_signals=[_make_explicit_signal(signals, tenant_id="tenant-beta")])
    with pytest.raises(ValueError, match="twice"):
        collect(_make_doc_input(signals), _make_doc_input(signals))
    with pytest.raises(ValueError):  # a code drift is not something a person stated
        _make_doc_input(signals, explicit_signals=(dom.SignalKind.CODE_DRIFT,))
    with pytest.raises(ValueError):
        signals.collect_signals_from_snapshot(tenant_id="t", documents=(), now=datetime(2027, 1, 1), mode="observe")


def test_an_explicit_signal_on_the_document_itself_counts():
    doc = _make_doc_input(signals, knowledge_kind=Kind.EVERGREEN, updated_at=NOW - DAY,
                          explicit_signals=(dom.SignalKind.EXPLICIT_DEPRECATION,))
    assert proposed(collect(doc)) == {"doc-1": (Action.DEMOTE_QUARANTINE, "explicit_deprecation")}


# --- rows of the database --------------------------------------------------


def test_age_never_counts_against_a_document_the_ledger_does_not_know():
    old = {"created_at": NOW - 400 * DAY, "updated_at": NOW - 300 * DAY}
    quiet = _pg_doc_row(**old)
    drifting = _pg_doc_row(**old | {"updated_at": NOW - 3 * DAY}, drift_status="needs_review")
    found = proposed(read([quiet, drifting], [*two_reports(quiet["id"]), *two_reports(drifting["id"])]))
    assert found == {str(drifting["id"]): (Action.DEMOTE_QUARANTINE, "wrong_answer_reports", "code_drift")}


def test_verifying_a_document_the_ledger_does_not_know_settles_earlier_reports():
    doc = _pg_doc_row(updated_at=NOW - 3 * DAY, valid_until=EXPIRED)
    earlier = [_pg_trace_row(document_id=doc["id"], created_at=NOW - offset * DAY) for offset in (5, 4)]
    assert proposed(read([doc], earlier)) == {}
    assert set(proposed(read([doc], two_reports(doc["id"])))) == {str(doc["id"])}


def test_the_ledger_decides_kind_and_status_and_the_document_row_decides_access():
    ledger = ledger_mod.InMemoryMetabolismLedger(mode="observe")

    def save(kind, **saved) -> DocumentRecord:
        doc = DocumentRecord(
            tenant_id="tenant-alpha", workspace_id="ws-core", title="t", tier=KnowledgeTier.COMPANY, owner_id="owner-1",
            source_type="upload", source_filename="n.md", raw_content=uuid4().hex)
        ledger.record_document_saved(doc, knowledge_kind=kind, occurred_at=NOW - 40 * DAY, **saved)
        return doc

    docs = {"evergreen": save(Kind.EVERGREEN), "ephemeral": save(Kind.EPHEMERAL),
            "done": save(Kind.WORKING, completed_at=NOW - 20 * DAY), "demoted": save(Kind.EPHEMERAL)}
    last = ledger.list_events("tenant-alpha")[-1]
    ledger.append_event(last.model_copy(update={
        "event_id": "demote", "sequence": last.sequence + 1, "kind": dom.LedgerEventKind.STATUS_CHANGED,
        "target_status": dom.Room2Status.QUARANTINE, "approval_id": "a1"}))
    collected = read([_pg_doc_row(doc_id=doc.id) for doc in docs.values()], ledger=ledger)
    assert proposed(collected) == {
        str(docs["ephemeral"].id): (Action.DEMOTE_COLD_ARCHIVE, "ephemeral_half_life_exceeded"),
        str(docs["done"].id): (Action.COMPOST, "working_grace_period_exceeded")}
    assert {record.access.tier for record in collected.records} == {KnowledgeTier.GROUP}


def test_a_foreign_ledger_event_or_an_inactive_document_stops_the_read():
    class ForeignLedger(ledger_mod.InMemoryMetabolismLedger):
        def list_events(self, tenant_id, *, document_id=None):
            return super().list_events("tenant-beta")

    ledger = ForeignLedger(mode="observe")
    ledger.record_document_saved(DocumentRecord(
        tenant_id="tenant-beta", workspace_id="ws-core", title="t", tier=KnowledgeTier.COMPANY, owner_id="o",
        source_filename="n.md", raw_content="x"))
    with pytest.raises(signals.ScopeViolation):
        read(ledger=ledger)
    with pytest.raises(signals.ScopeViolation):
        read([_pg_doc_row(status="archived")])


# --- pruner ----------------------------------------------------------------


def test_the_lower_mode_wins_and_an_answer_for_another_scope_is_refused():
    source = signals.InMemoryMetabolismSignalReader(documents=[_make_doc_input(signals)], mode="observe")
    report = pruner.FirstPassPruner(source, mode="propose").run("tenant-alpha", now=NOW)
    assert (report.mode, report.bundle, report.scanned_documents) == ("observe", None, 1)

    class Stuck:
        mode = ledger_mod.MetabolismMode.OBSERVE

        def collect(self, tenant_id, *, workspace_id=None, now=None):
            return collect()

    with pytest.raises(signals.ScopeViolation):
        pruner.FirstPassPruner(Stuck(), mode="observe").run("tenant-beta", workspace_id="ws-core", now=NOW)


def test_the_same_findings_get_the_same_bundle_id_later_and_other_findings_another():
    old = [_make_doc_input(signals, document_id=name, last_verified_at=NOW - 25 * DAY,
                           content_fingerprint=dom.fingerprint_content(name)) for name in "ab"]

    def bundle_id(*documents, now=NOW):
        return pruner.prune_collected(collect(*documents), mode="propose", now=now).bundle.bundle_id

    assert bundle_id(*old) == bundle_id(*old, now=NOW + DAY) != bundle_id(old[0])
    empty = pruner.prune_collected(collect(), mode="propose").bundle
    assert (empty.proposals, empty.action_counts) == ((), {})


def test_a_policy_changes_what_is_proposed():
    collected = collect(_make_doc_input(signals, last_verified_at=NOW - 16 * DAY))
    strict = dom.HalfLifePolicy(ephemeral_half_life=timedelta(days=14))
    assert pruner.prune_collected(collected, mode="observe").candidate_count == 0
    assert pruner.prune_collected(collected, mode="observe", policy=strict).candidate_count == 1


# --- settings and command --------------------------------------------------


def test_a_blank_setting_is_off_and_a_blank_scope_is_an_error(monkeypatch, capsys):
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", " ")
    assert _settings().metabolism_mode == "off"
    assert cli.main(["metabolism", "prune", "--tenant", " "], _settings()) == 2
    assert capsys.readouterr().err.startswith("ERROR: ")


# --- PostgreSQL 16 ---------------------------------------------------------


@pytest.fixture
def seeded(pg_047):  # noqa: F811
    """One tenant with two drifting documents, both retrieved for two reported questions."""
    tenant, now = f"pr4-edge-{uuid4().hex[:8]}", datetime.now(UTC)
    docs = [DocumentRecord(
        tenant_id=tenant, workspace_id="ws-one", title="Doc", tier=KnowledgeTier.COMPANY, owner_id="owner-1",
        source_type="mcp_memory", source_filename=f"{name}.md", drift_status=DriftStatus.STALE_SUSPECTED)
        for name in ("cited", "retrieved")]
    for doc in docs:
        pg_047.repo.save_document(doc, [])
    pg_047.admin.execute("UPDATE public.documents SET created_at = %s WHERE tenant_id = %s", (now - 9 * DAY, tenant))

    def report(citations, *, feedback="down", workspace="ws-one"):
        pg_047.admin.execute(
            """INSERT INTO public.query_traces (tenant_id, workspace_id, user_id, query_text, abstained, feedback,
                   feedback_reason, mcp_evidence_document_ids, mcp_citations, created_at)
               VALUES (%s, %s, 'owner-1', 'synthetic', false, %s, 'free text of a person', %s, %s, %s)""",
            (tenant, workspace, feedback, [doc.id for doc in docs], citations, now - DAY))

    return tenant, [str(doc.id) for doc in docs], report, now


def test_pg16_a_report_counts_only_against_what_the_answer_cited(pg_047, seeded):  # noqa: F811
    tenant, (cited, retrieved), report, now = seeded
    reader = signals.PostgresMetabolismSignalReader(pg_047.repo, mode="observe")

    def reported() -> list[tuple[str, str]]:
        found = reader.collect(tenant, workspace_id=None, now=now).signals
        return sorted((signal.document_id, signal.detail) for signal in found if signal.query_id)

    report(Jsonb([{"title": "Doc", "document_id": cited}]))
    report(Jsonb([{"title": "Doc", "document_id": cited}]), feedback="up")
    assert reported() == [(cited, "OTHER")]  # what the person wrote is not read
    report(Jsonb([]))
    report(None)
    assert reported() == sorted([(cited, "OTHER")] * 3 + [(retrieved, "OTHER")] * 2)


def test_pg16_the_reader_cannot_write_and_leaves_the_pooled_connection_writable(pg_047, seeded):  # noqa: F811
    tenant, _, _, now = seeded
    statements = []

    class SpyRepo:
        @contextmanager
        def _connect(self):
            with pg_047.repo._connect() as conn:
                yield conn
                statements.append(conn.execute("SELECT current_setting('transaction_isolation') AS level").fetchone())
                with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
                    conn.execute("DELETE FROM public.documents WHERE tenant_id = %s", (tenant,))
                conn.rollback()

    signals.PostgresMetabolismSignalReader(SpyRepo(), mode="observe").collect(tenant, workspace_id="ws-one", now=now)
    assert statements == [{"level": "repeatable read"}]
    with pg_047.repo._connect() as conn:
        assert conn.execute("SHOW transaction_read_only").fetchone() == {"transaction_read_only": "off"}


def test_pg16_command_prints_the_candidates_and_reports_a_database_error_in_one_line(pg_047, seeded, capsys):  # noqa: F811
    tenant, (cited, _), report, _ = seeded
    for _ in range(2):
        report(Jsonb([{"document_id": cited}]))
    cfg = _settings(knowgate_storage_backend="postgres", knowgate_database_url=pg_047.dsn, metabolism_mode="propose")
    command = ["metabolism", "prune", "--tenant", tenant, "--workspace", "ws-one"]
    assert cli.main(command, cfg) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "metabolism (propose): 문서 2건 중 후보 1건"
    assert lines[1] == f"  {cited}: demote_quarantine (wrong_answer_reports, code_drift)"
    assert cli.main([*command, "--json"], cfg) == 0
    assert [item["document_id"] for item in json.loads(capsys.readouterr().out)["proposals"]] == [cited]

    pg_047.admin.execute("ALTER TABLE public.knowledge_events RENAME TO knowledge_events_away")  # as before 047
    try:
        assert cli.main(command, cfg) == 2
    finally:
        pg_047.admin.execute("ALTER TABLE public.knowledge_events_away RENAME TO knowledge_events")
    captured = capsys.readouterr()
    assert captured.out == "" and len(captured.err.splitlines()) == 1 and captured.err.startswith("ERROR: ")
