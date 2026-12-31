"""HUB-744 PR 3 edge cases beyond the contract: paging, burned content, saves that come during a run, repeated
completions, and what the CLI refuses and prints. PG16 tests need the live PG env."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import psycopg
import pytest
from pydantic import ValidationError
from test_hub744_pr3_backfill_contract import (
    DAY,
    NOW,
    _append_demotion,
    _ContextInMemoryRepo,
    _fresh_tenant,
    _ingest_req,
    _make_doc,
    _settings,
    _SpyLedger,
    pg_048,  # noqa: F401
    pg_admin_url,  # noqa: F401
)

from knowgate import cli
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism.backfill import (
    BackfillStatus,
    backfill_ledger,
    complete_document,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.pruner import FirstPassPruner
from knowgate.metabolism.recorder import MetabolismLedgerRecorder
from knowgate.metabolism.signals import (
    DocumentCandidateInput,
    InMemoryMetabolismSignalReader,
    PostgresMetabolismSignalReader,
)
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService

Status = BackfillStatus
DONE = datetime(2027, 9, 1, 9, 0, tzinfo=UTC)
CANARY = "CANARY_744_BACKFILL_BODY"


@pytest.fixture(params=["memory", "postgres"])
def box(request):
    """The same documents and ledger on both backends. `svc` saves with the ledger and `plain` without it."""
    if request.param == "memory":
        repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(MetabolismMode.PROPOSE)
    else:
        repo = request.getfixturevalue("pg_048").repo
        ledger = PostgresMetabolismLedger(repo, mode=MetabolismMode.PROPOSE)
    parts = repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter()
    return SimpleNamespace(
        repo=repo, ledger=ledger, plain=KnowledgeService(*parts, ledger=None),
        svc=KnowledgeService(*parts, ledger=MetabolismLedgerRecorder(ledger)))


def save(box, doc):
    return box.repo.save_document(doc, [])


def events_of(box, doc):
    return box.ledger.list_events(doc.tenant_id, document_id=str(doc.id))


def burn(box, doc):
    last = events_of(box, doc)[-1]
    box.ledger.append_event(last.model_copy(update={
        "event_id": uuid4().hex, "sequence": box.ledger.list_events(doc.tenant_id)[-1].sequence + 1,
        "kind": dom.LedgerEventKind.INCINERATED, "approval_id": "appr-1", "reason": "approved", "body_ref": None,
        "occurred_at": NOW, "completed_at": None}))
    box.ledger.delete_body(doc.tenant_id, str(doc.id), last.content_fingerprint)


def only_item(report):
    (item,) = report.items
    return item


# --- backfill_ledger ---


def test_a_tenant_without_documents_gives_an_empty_report(box):
    for apply in (False, True):
        report = backfill_ledger(box.repo, box.ledger, tenant_id=_fresh_tenant("empty"), apply=apply)
        assert (report.batches_processed, report.scanned_documents, report.items) == (0, 0, ())


@pytest.mark.parametrize("bad", [{"tenant_id": " "}, {"workspace_id": ""}, {"batch_size": 0}, {"batch_size": True}])
def test_bad_arguments_are_refused_before_anything_is_read(bad):
    spy = _SpyLedger(MetabolismMode.PROPOSE)
    with pytest.raises(ValueError):
        backfill_ledger(None, spy, **{"tenant_id": "t", "apply": True} | bad)
    assert spy.calls == []


@pytest.mark.parametrize(("count", "size", "batches"), [(23, 1, 23), (6, 3, 2), (7, 3, 3), (2, 50, 1)])
def test_paging_takes_every_document_once_in_the_order_of_its_id(box, count, size, batches):
    tenant = _fresh_tenant("paging")
    ids = {save(box, _make_doc(tenant_id=tenant, raw_content=f"page body {n}")).id for n in range(count)}
    report = backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=True, batch_size=size)
    assert [UUID(item.document_id) for item in report.items] == sorted(ids)
    assert (report.batches_processed, report.recorded_count, report.bodies_stored) == (batches, count, count)
    assert [event.sequence for event in box.ledger.list_events(tenant)] == list(range(1, count + 1))
    assert backfill_ledger(
        box.repo, box.ledger, tenant_id=tenant, apply=True, batch_size=size).already_recorded_count == count


def test_text_that_was_burned_in_another_document_is_recorded_without_its_body(box):
    tenant, text = _fresh_tenant("burned-twin"), "burned twin text"
    burned, _ = box.svc.ingest_document(_ingest_req(tenant, "Burned", text))
    burn(box, burned)
    twin = save(box, _make_doc(tenant_id=tenant, raw_content=text))
    before = events_of(box, burned)
    for apply in (False, True):
        report = backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=apply)
        assert (report.recordable_count, report.skipped_demoted_count) == (1, 1)
        assert (report.estimated_body_bytes, report.bodies_stored) == (0, 0)
    (event,) = events_of(box, twin)
    assert event.body_ref is None
    assert box.ledger.get_body(tenant, str(twin.id), event.content_fingerprint) is None
    assert events_of(box, burned) == before


def test_an_empty_text_is_a_body_of_zero_bytes(box):
    tenant = _fresh_tenant("empty-text")
    doc = save(box, _make_doc(tenant_id=tenant, raw_content=""))
    report = backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=True)
    assert (report.recorded_count, report.bodies_stored, report.estimated_body_bytes) == (1, 1, 0)
    assert box.ledger.get_body(tenant, str(doc.id), dom.fingerprint_content("")).raw_content == ""


def test_an_upload_the_ledger_knows_follows_its_document_although_the_text_is_gone(box):
    tenant = _fresh_tenant("known-upload")
    doc, _ = box.svc.ingest_document(_ingest_req(
        tenant, "Upload", "uploaded text", source_type="upload", source_filename="u.md"))
    box.plain.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    report = backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=True)
    assert (report.recorded_count, report.bodies_stored, report.estimated_body_bytes) == (1, 0, 0)
    record = dom.replay_document_events(events_of(box, doc))
    assert record.retired and record.content_fingerprint == dom.fingerprint_content("uploaded text")
    assert box.ledger.get_body(tenant, str(doc.id), record.content_fingerprint).raw_content == "uploaded text"


def test_a_save_during_the_run_is_not_overwritten_with_what_was_read_before(box):
    tenant = _fresh_tenant("race")
    doc = save(box, _make_doc(tenant_id=tenant, raw_content="old text"))
    recorder = MetabolismLedgerRecorder(box.ledger)

    class SavesInBetween(_SpyLedger):
        """The other process saves after the run has read the document and before it records it."""

        def list_events(self, tenant_id, *, document_id=None):
            return box.ledger.list_events(tenant_id, document_id=document_id)

        def append_planned(self, doc, plan, **kwargs):
            recorder.record_saved(doc.model_copy(update={"raw_content": "new text"}))
            return box.ledger.append_planned(doc, plan, **kwargs)

    report = backfill_ledger(box.repo, SavesInBetween(MetabolismMode.PROPOSE), tenant_id=tenant, apply=True)
    assert (only_item(report).status, only_item(report).reason) == (Status.ALREADY_RECORDED, "recorded_during_run")
    assert (report.recorded_count, report.events_appended, report.bodies_stored, report.estimated_body_bytes) == (0,) * 4
    (event,) = events_of(box, doc)
    assert event.content_fingerprint == dom.fingerprint_content("new text")


# --- complete_document ---


def test_another_time_is_a_new_event_and_the_same_instant_is_not(box):
    tenant = _fresh_tenant("times")
    doc, _ = box.svc.ingest_document(_ingest_req(tenant, "Work", "work text"))

    def complete(moment):
        return complete_document(
            box.repo, box.ledger, tenant_id=tenant, document_id=str(doc.id), completed_at=moment).appended

    assert complete(DONE)
    assert not complete(DONE.astimezone(timezone(timedelta(hours=9))))
    assert complete(DONE + DAY)
    assert complete(DONE)  # back to the first time: that is a change again
    assert len(events_of(box, doc)) == 4
    assert dom.replay_document_events(events_of(box, doc)).completed_at == DONE


def test_the_time_of_completion_defaults_to_now(box):
    tenant = _fresh_tenant("now")
    doc, _ = box.svc.ingest_document(_ingest_req(tenant, "Work", "work text"))
    before = datetime.now(UTC)
    result = complete_document(box.repo, box.ledger, tenant_id=tenant, document_id=doc.id)
    assert before <= result.completed_at <= datetime.now(UTC)


def test_a_completion_does_not_record_text_that_the_ledger_missed(box):
    tenant = _fresh_tenant("missed")
    doc = save(box, _make_doc(tenant_id=tenant, raw_content="current text"))
    MetabolismLedgerRecorder(box.ledger).record_saved(doc, raw_content="earlier text")
    before = events_of(box, doc)
    with pytest.raises(dom.MetabolismForbiddenTransition, match="content_differs_from_ledger"):
        complete_document(box.repo, box.ledger, tenant_id=tenant, document_id=doc.id, completed_at=DONE)
    assert events_of(box, doc) == before
    backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=True)
    assert complete_document(box.repo, box.ledger, tenant_id=tenant, document_id=doc.id, completed_at=DONE).appended


def test_an_archived_document_stays_retired_when_it_is_completed(box):
    tenant = _fresh_tenant("retired")
    doc = save(box, _make_doc(tenant_id=tenant, status=DocumentStatus.ARCHIVED, raw_content="archived text"))
    backfill_ledger(box.repo, box.ledger, tenant_id=tenant, apply=True)
    complete_document(box.repo, box.ledger, tenant_id=tenant, document_id=doc.id, completed_at=DONE)
    record = dom.replay_document_events(events_of(box, doc))
    assert (record.retired, record.completed_at) == (True, DONE)


def test_a_completed_upload_becomes_a_compost_candidate_after_the_grace_period(box):
    tenant = _fresh_tenant("compost")
    doc, _ = box.svc.ingest_document(_ingest_req(
        tenant, "Upload", "uploaded task notes", source_type="upload", source_filename="task.md"))
    complete_document(box.repo, box.ledger, tenant_id=tenant, document_id=doc.id, completed_at=DONE)
    if isinstance(box.repo, PostgresKnowledgeRepository):
        source = PostgresMetabolismSignalReader(box.repo, ledger=box.ledger, mode="propose")
    else:
        record = dom.replay_document_events(events_of(box, doc))
        source = InMemoryMetabolismSignalReader(mode="propose", documents=[DocumentCandidateInput(
            tenant_id=tenant, workspace_id=doc.workspace_id, **{field: getattr(record, field) for field in (
                "document_id", "content_fingerprint", "knowledge_kind", "access", "last_verified_at", "completed_at")})])
    for days, expected in ((13, []), (15, [(str(doc.id), dom.MetabolismAction.COMPOST)])):
        report = FirstPassPruner(source, mode="propose").run(tenant, workspace_id="ws-core", now=DONE + days * DAY)
        assert [(found.document_id, found.recommended_action) for found in report.proposals] == expected


# --- folder sync ---


def test_a_dry_run_of_the_folder_sync_never_calls_the_ledger(tmp_path):
    repo, spy = InMemoryKnowledgeRepository(), _SpyLedger(MetabolismMode.PROPOSE)
    parts = repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter()
    (tmp_path / "a.md").write_text("# A\n\ntext\n", encoding="utf-8")
    scope = {"tenant_id": "t", "workspace_id": "ws"}
    sync_markdown_folder(KnowledgeService(*parts, ledger=None), tmp_path, **scope)
    service = KnowledgeService(*parts, ledger=MetabolismLedgerRecorder(spy))
    assert sync_markdown_folder(service, tmp_path, **scope, dry_run=True).unchanged == 1
    assert spy.calls == []
    sync_markdown_folder(service, tmp_path, **scope)
    assert spy.calls == ["append_planned"]


# --- CLI ---


def run_cli(argv, cfg):
    try:
        return cli.main(["metabolism", *argv], cfg)
    except SystemExit as exc:  # argparse
        return exc.code


@pytest.mark.parametrize("argv", [["ledger-sync", "--apply"], ["complete", str(uuid4())]])
@pytest.mark.parametrize("cfg", [
    {"knowgate_storage_backend": "postgres", "metabolism_mode": "off"},
    {"knowgate_storage_backend": "memory", "metabolism_mode": "propose"},
], ids=["off", "memory"])
def test_the_cli_exits_with_2_before_it_makes_a_repository(monkeypatch, capsys, argv, cfg):
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: pytest.fail("the database was touched"))
    assert run_cli(argv, _settings(**cfg)) == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("argv", [
    ["ledger-sync", "--batch-size", "0"], ["ledger-sync", "--batch-size", "x"], ["complete"],
    ["complete", "not-a-uuid"], ["complete", str(uuid4()), "--completed-at", "2027-09-01T09:00:00"],
    ["complete", str(uuid4()), "--completed-at", "yesterday"],
])
def test_the_cli_refuses_arguments_it_cannot_read(monkeypatch, argv):
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: pytest.fail("the database was touched"))
    assert run_cli(argv, _settings(knowgate_storage_backend="postgres", metabolism_mode="propose")) == 2


@pytest.fixture
def memory_cli(monkeypatch):
    repo, ledger = _ContextInMemoryRepo(), InMemoryMetabolismLedger(MetabolismMode.OBSERVE)
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_, **__: ledger)
    cfg = _settings(knowgate_storage_backend="postgres", metabolism_mode="observe", knowgate_default_tenant="t-cli")
    return SimpleNamespace(repo=repo, ledger=ledger, cfg=cfg)


def test_the_cli_takes_the_short_names_and_covers_all_workspaces_by_default(memory_cli, capsys):
    for workspace in ("ws-1", "ws-2"):
        save(memory_cli, _make_doc(tenant_id="t-cli", workspace_id=workspace, raw_content=f"{CANARY} {workspace}"))
    assert run_cli(["ledger-sync", "--tenant", "t-cli", "--workspace", "ws-1", "--json"], memory_cli.cfg) == 0
    assert json.loads(capsys.readouterr().out)["scanned_documents"] == 1
    assert run_cli(["ledger-sync", "--apply"], memory_cli.cfg) == 0
    out = capsys.readouterr().out
    assert len(memory_cli.ledger.list_events("t-cli")) == 2 and "기록 2건" in out and CANARY not in out


def test_the_cli_names_what_was_not_recorded_and_why(memory_cli, capsys):
    rawless = save(memory_cli, _make_doc(tenant_id="t-cli", source_type="notion", raw_content=None))
    demoted = save(memory_cli, _make_doc(tenant_id="t-cli", raw_content="demoted"))
    memory_cli.ledger.record_document_saved(demoted)
    _append_demotion(memory_cli.ledger, demoted)
    before = memory_cli.ledger.list_events("t-cli")
    assert run_cli(["ledger-sync"], memory_cli.cfg) == 0
    out = capsys.readouterr().out
    assert f"{rawless.id} [notion]: missing_raw_content" in out
    assert f"{demoted.id} [mcp_memory]: skipped_demoted (document_demoted)" in out
    for doc, code in ((rawless, "source_not_supported"), (demoted, "document_demoted")):
        assert run_cli(["complete", str(doc.id)], memory_cli.cfg) == 2
        assert code in capsys.readouterr().err
    assert memory_cli.ledger.list_events("t-cli") == before


def test_cli_errors_do_not_show_values_of_a_row(memory_cli, monkeypatch, capsys):
    with pytest.raises(ValidationError) as invalid:
        dom.AccessEnvelope.model_validate({"tenant_id": 5, "owner_id": [CANARY]})
    for error in (invalid.value, psycopg.OperationalError("connection refused")):
        def fail(*_args, _error=error, **_kwargs):
            raise _error

        monkeypatch.setattr(memory_cli.ledger, "list_events", fail)
        assert run_cli(["ledger-sync"], memory_cli.cfg) == 2
        assert CANARY not in capsys.readouterr().err


# --- PG16 ---


def test_postgres_errors_leave_out_the_failing_row(pg_048):  # noqa: F811
    with pytest.raises(psycopg.errors.CheckViolation) as failed:
        pg_048.admin.execute(
            "CREATE TEMP TABLE t (body text CHECK (length(body) < 3)); INSERT INTO t VALUES ('" + CANARY + "')")
    assert CANARY in str(failed.value) and CANARY not in cli._without_row_values(failed.value)


def test_postgres_row_security_hides_the_events_and_bodies_of_another_tenant(pg_048, capsys):  # noqa: F811
    repo, ledger = pg_048.repo, PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    box = SimpleNamespace(repo=repo, ledger=ledger)
    mine, theirs = _fresh_tenant("rls-a"), _fresh_tenant("rls-b")
    own = save(box, _make_doc(tenant_id=mine, raw_content="same text"))
    foreign = save(box, _make_doc(tenant_id=theirs, raw_content="same text"))
    cfg = _settings(knowgate_storage_backend="postgres", knowgate_database_url=pg_048.dsn, metabolism_mode="observe")
    for tenant, doc in ((mine, own), (theirs, foreign)):
        assert run_cli(["ledger-sync", "--apply", "--tenant", tenant, "--json"], cfg) == 0
        assert [item["document_id"] for item in json.loads(capsys.readouterr().out)["items"]] == [str(doc.id)]
    assert run_cli(["complete", str(foreign.id), "--tenant", mine], cfg) == 2
    assert "document_not_found" in capsys.readouterr().err
    with psycopg.connect(pg_048.dsn) as conn:  # the role of the application, asking for every row
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (mine,))
        for table in ("knowledge_events", "knowledge_bodies"):
            assert conn.execute(f"SELECT DISTINCT tenant_id FROM public.{table}").fetchall() == [(mine,)]
    assert len(events_of(box, foreign)) == 1
