"""HUB-744 PR 2 edge cases beyond the contract: sequences across documents and threads, demoted documents, what the
logs may say, partial purges, and hooks behind repositories that behave unusually. PG16 tests need the live PG env."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from test_hub744_pr2_ledger_hooks_contract import (
    DAY,
    NOW,
    _build_memory_stack,
    _FailingDocumentLedger,
    _fresh_tenant,
    _ingest_req,
    _make_doc,
    _mem_input,
    _NonAtomicRepoWrapper,
    pg_048,  # noqa: F401
    pg_admin_url,  # noqa: F401
)

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    DocumentPatchRequest,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.recorder import MetabolismLedgerRecorder, build_document_ledger
from knowgate.services.folder_sync import restore_archived_folder, sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter

Kind, Status = dom.LedgerEventKind, dom.Room2Status
ARCHIVE = DocumentPatchRequest(status=DocumentStatus.ARCHIVED)
CANARY = "CANARY_744_EDGE_BODY"
SECRET = "sk" + "-proj-" + "edge0123456789abcdef0123456789ab"


@pytest.fixture(params=["memory", "postgres"])
def box(request):
    """The same service on both backends, with its ledger and a recorder in front of it."""
    if request.param == "memory":
        return _build_memory_stack(mode=MetabolismMode.OBSERVE)
    repo = request.getfixturevalue("pg_048").repo
    ledger = PostgresMetabolismLedger(repo, mode=MetabolismMode.OBSERVE)
    recorder = MetabolismLedgerRecorder(ledger)
    parts = MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter()
    return SimpleNamespace(repo=repo, ledger=ledger, recorder=recorder, svc=KnowledgeService(repo, *parts, ledger=recorder))


def with_ledger(box, ledger, repo=None) -> KnowledgeService:
    return KnowledgeService(repo or box.repo, box.svc.connector, box.svc.embedder, box.svc.freshness, ledger=ledger)


def events_of(box, doc):
    return box.ledger.list_events(doc.tenant_id, document_id=str(doc.id))


def owner_of(tenant_id: str) -> Principal:
    return Principal(user_id="owner-1", roles=["owner"], tenant_id=tenant_id, workspace_id="main")


def writer_of(svc: KnowledgeService, tenant_id: str) -> PersonalMemoryWriter:
    return PersonalMemoryWriter(svc, allowed_tenant=tenant_id, allowed_workspaces=["main"], default_workspace="main")


def demote(box, doc, kind=Kind.STATUS_CHANGED, **values):
    """What an approved batch writes about a document that is in the ledger."""
    last = events_of(box, doc)[-1]
    box.ledger.append_event(last.model_copy(update={
        "event_id": uuid4().hex, "sequence": box.ledger.list_events(doc.tenant_id)[-1].sequence + 1, "kind": kind,
        "approval_id": "appr-1", "reason": "approved", "occurred_at": NOW} | values))


def test_sequences_grow_across_the_documents_of_a_tenant_and_start_anew_in_another(box):
    tenant, other = _fresh_tenant("seq-a"), _fresh_tenant("seq-b")
    docs = [box.svc.ingest_document(_ingest_req(tenant, f"D{n}", f"body {n}"))[0] for n in range(3)]
    foreign, _ = box.svc.ingest_document(_ingest_req(other, "Other", "other body"))
    box.svc.patch_document(docs[0].id, ARCHIVE)  # the first document again, after events of the others
    box.svc.verify_document(docs[1].id)
    assert [event.sequence for event in box.ledger.list_events(tenant)] == [1, 2, 3, 4, 5]
    assert [event.sequence for event in events_of(box, docs[0])] == [1, 4]
    assert [event.sequence for event in events_of(box, foreign)] == [1]


def test_concurrent_saves_of_a_tenant_lose_no_event(box):
    tenant = _fresh_tenant("race")
    docs = [_make_doc(tenant_id=tenant, raw_content=f"concurrent {n}") for n in range(12)]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(box.recorder.record_saved, docs))
    assert [event.sequence for event in box.ledger.list_events(tenant)] == list(range(1, 13))


def test_concurrent_saves_of_one_document_record_it_once(box):
    doc = _make_doc(tenant_id=_fresh_tenant("race-one"), raw_content="same document")
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(box.recorder.record_saved, [doc] * 8))
    assert len(events_of(box, doc)) == 1


@pytest.mark.parametrize("target", [Status.QUARANTINE, Status.COLD_ARCHIVE])
@pytest.mark.parametrize("marked", [True, False], ids=["marked-in-room-2", "only-in-the-ledger"])
def test_new_content_adds_nothing_to_a_demoted_document(box, target, marked):
    doc = _make_doc(tenant_id=_fresh_tenant("demoted"), raw_content="original")
    box.recorder.record_saved(doc)
    demote(box, doc, target_status=target)
    before = events_of(box, doc)
    if marked:
        doc = doc.model_copy(update={"status": DocumentStatus.ARCHIVED, "metabolism_status": target.value})
    for record in (box.recorder.record_saved, box.recorder.sync_document, box.recorder.record_verified):
        record(doc, raw_content="brand new content")
    box.recorder.retire_for_purge(doc)
    assert events_of(box, doc) == before
    assert box.ledger.get_body(doc.tenant_id, str(doc.id), dom.fingerprint_content("brand new content")) is None


def test_a_verification_adds_nothing_to_burned_content(box):
    doc = _make_doc(tenant_id=_fresh_tenant("burned"), raw_content="burned text")
    box.recorder.record_saved(doc)
    demote(box, doc, Kind.INCINERATED, body_ref=None)
    before = events_of(box, doc)
    box.recorder.record_verified(doc)
    assert events_of(box, doc) == before


def test_content_that_another_document_burned_is_recorded_without_its_body(box):
    tenant, text = _fresh_tenant("twin"), "text of two documents"
    first, twin = (_make_doc(tenant_id=tenant, source_type="upload", raw_content=None) for _ in range(2))
    box.recorder.record_saved(first, raw_content=text)
    demote(box, first, Kind.INCINERATED, body_ref=None)
    box.recorder.record_saved(twin, raw_content=text)
    event, = events_of(box, twin)
    assert event.body_ref is None and box.ledger.get_body(tenant, str(twin.id), event.content_fingerprint) is None


def test_a_document_without_known_content_is_skipped_and_can_still_be_purged(box):
    tenant = _fresh_tenant("unknown")
    doc, _ = with_ledger(box, None).ingest_document(_ingest_req(tenant, "Old", "saved while off", source_type="upload"))
    box.svc.verify_document(doc.id)
    box.svc.patch_document(doc.id, ARCHIVE)
    assert events_of(box, doc) == ()
    assert box.svc.purge_archived_documents(tenant, "ws-core")["documents"] == 1
    assert events_of(box, doc) == ()


def test_a_verification_first_records_what_the_ledger_missed(box):
    tenant = _fresh_tenant("behind")
    doc, _ = box.svc.ingest_document(_ingest_req(tenant, "Behind", "behind body"))
    box.repo.patch_document(doc.id, DocumentPatchRequest(scope_labels={"env": "prod"}))  # narrower, and its hook was lost
    verified = box.svc.verify_document(doc.id)
    events = events_of(box, doc)
    assert [event.kind for event in events] == [Kind.RECORDED, Kind.RECORDED, Kind.REVERIFIED]
    assert events[-1].access.scope_labels == (("env", "prod"),) and events[-1].occurred_at == verified.updated_at


def test_drift_does_not_count_as_a_verification():
    box = _build_memory_stack()
    doc = _make_doc(tenant_id=_fresh_tenant("drift")).model_copy(update={"drift_status": DriftStatus.STALE_SUSPECTED})
    box.recorder.record_saved(doc)
    assert events_of(box, doc)[0].occurred_at == doc.created_at != doc.updated_at


def test_logs_name_the_document_and_the_error_type_only(box, caplog):
    tenant = _fresh_tenant("logs")
    svc = with_ledger(box, _FailingDocumentLedger(f"boom {CANARY} {SECRET}"))
    with caplog.at_level(logging.DEBUG, logger="knowgate"):
        doc, _ = svc.ingest_document(_ingest_req(tenant, CANARY, f"{CANARY} text", source_type="upload"))
        svc.patch_document(doc.id, ARCHIVE)
        svc.verify_document(doc.id)
        assert svc.purge_archived_documents(tenant, "ws-core") == {"documents": 0, "chunks": 0}
    records = [record for record in caplog.records if "Ledger write failed" in record.getMessage()]
    assert len(records) == 4
    assert {record.getMessage() for record in records} == {f"Ledger write failed for document {doc.id} (RuntimeError)"}
    assert all(record.exc_info is None for record in records)
    assert CANARY not in caplog.text and SECRET not in caplog.text


def test_a_partial_purge_deletes_only_what_was_retired(box):
    tenant = _fresh_tenant("partial")
    lost, gone, kept = (box.svc.ingest_document(_ingest_req(tenant, name, f"{name} body"))[0] for name in "abc")
    for doc in (lost, gone):
        box.repo.patch_document(doc.id, ARCHIVE)
    svc = with_ledger(box, _FailingDocumentLedger("down", fail_doc_ids={lost.id}, delegate=box.recorder))
    result = svc.purge_archived_documents(tenant, "ws-core")
    assert result["documents"] == 1 and result["chunks"] >= 1
    assert box.repo.get_document(gone.id) is None and box.repo.get_document(kept.id) is not None
    assert box.repo.get_document(lost.id) is not None and box.repo.document_embedding_models([lost.id])[lost.id]
    assert events_of(box, gone)[-1].reason == "retired:purged" and len(events_of(box, lost)) == 1


def test_a_refused_or_empty_purge_does_not_touch_the_ledger(box):
    tenant, spy = _fresh_tenant("refused"), _FailingDocumentLedger("must not be called")
    doc, _ = box.svc.ingest_document(_ingest_req(tenant, "Fresh", "fresh body"))
    svc = with_ledger(box, spy)
    assert svc.purge_archived_documents(tenant, "ws-core") == {"documents": 0, "chunks": 0}  # it is active
    box.repo.patch_document(doc.id, ARCHIVE)
    for bad in (-1, 10**9):
        with pytest.raises(ValueError, match="older_than_days"):
            svc.purge_archived_documents(tenant, "ws-core", older_than_days=bad)
    assert svc.purge_archived_documents(tenant, "ws-core", older_than_days=7) == {"documents": 0, "chunks": 0}
    assert spy.calls == [] and box.repo.get_document(doc.id) is not None


def test_the_repository_deletes_only_named_documents_that_are_archived(box):
    tenant = _fresh_tenant("named")
    first, second, active = (box.svc.ingest_document(_ingest_req(tenant, name, f"{name} body"))[0] for name in "abc")
    for doc in (first, second):
        box.repo.patch_document(doc.id, ARCHIVE)
    assert box.repo.purge_archived_documents(tenant, "ws-core", doc_ids=[]) == {"documents": 0, "chunks": 0}
    assert box.repo.purge_archived_documents(tenant, "ws-core", doc_ids=[first.id, active.id])["documents"] == 1
    assert box.repo.get_document(first.id) is None
    assert box.repo.get_document(second.id) is not None and box.repo.get_document(active.id) is not None


def test_a_document_restored_during_a_purge_stays_and_is_active_in_the_ledger(box):
    tenant = _fresh_tenant("restored")
    doc, _ = box.svc.ingest_document(_ingest_req(tenant, "Back", "back body"))
    box.svc.patch_document(doc.id, ARCHIVE)

    class RestoredMeanwhile(_FailingDocumentLedger):
        def retire_for_purge(self, target, *, reason="purged"):
            box.svc.patch_document(target.id, DocumentPatchRequest(status=DocumentStatus.ACTIVE))
            super().retire_for_purge(target, reason=reason)

    svc = with_ledger(box, RestoredMeanwhile("", fail_doc_ids=set(), delegate=box.recorder))
    assert svc.purge_archived_documents(tenant, "ws-core")["documents"] == 0
    assert box.repo.get_document(doc.id).status is DocumentStatus.ACTIVE
    record = dom.replay_document_events(events_of(box, doc))
    assert record.status is Status.ACTIVE and not record.retired


@pytest.mark.parametrize("atomic", [True, False], ids=["atomic", "fallback"])
def test_a_replaced_memo_is_retired_once_as_replaced(atomic):
    box, tenant = _build_memory_stack(), _fresh_tenant("memo")
    svc = with_ledger(box, box.recorder, None if atomic else _NonAtomicRepoWrapper(box.repo))
    writer = writer_of(svc, tenant)
    ids = [writer.save_memory(owner_of(tenant), _mem_input("M", f"v{n}", memory_key="memo"))["document_id"] for n in "12"]
    assert [event.reason for event in box.ledger.list_events(tenant, document_id=ids[0])] == [None, "retired:replaced"]
    assert [event.reason for event in box.ledger.list_events(tenant, document_id=ids[1])] == [None]


def test_the_fallback_saves_the_memo_and_archives_the_previous_one_while_the_ledger_fails():
    box, tenant = _build_memory_stack(), _fresh_tenant("memo-down")
    failing = _FailingDocumentLedger(SECRET)
    writer = writer_of(with_ledger(box, failing, _NonAtomicRepoWrapper(box.repo)), tenant)
    first, second = (
        UUID(writer.save_memory(owner_of(tenant), _mem_input("M", f"v{n}", memory_key="memo"))["document_id"]) for n in "12")
    assert box.repo.get_document(first).status is DocumentStatus.ARCHIVED
    assert box.repo.get_document(second).status is DocumentStatus.ACTIVE
    assert failing.calls == [("record_saved", first), ("record_saved", second), ("sync_document", first)]


def test_archived_doc_ids_names_the_previous_memos_only_after_a_save(box):
    tenant = _fresh_tenant("ids")
    key = {"tenant_id": tenant, "workspace_id": "main", "owner_id": "owner-1", "source_filename": "mcp/ssot/m.md"}
    docs = [_make_doc(tenant_id=tenant, workspace_id="main", source_filename=key["source_filename"], tier=KnowledgeTier.PERSONAL)
            for _ in range(3)]

    def fail(*_):
        raise RuntimeError("builder failed")

    ids: list[UUID] = []
    for doc, archive in zip(docs, (True, False, True), strict=True):
        box.repo.atomic_upsert_memory(
            **key, archive_previous=archive, builder=lambda *_, doc=doc: (doc, []), archived_doc_ids=ids)
        if doc is not docs[2]:
            assert ids == []
    assert set(ids) == {docs[0].id, docs[1].id}
    with pytest.raises(RuntimeError):
        box.repo.atomic_upsert_memory(**key, archive_previous=True, builder=fail, archived_doc_ids=ids)
    assert len(ids) == 2


def test_a_restore_goes_on_when_the_ledger_fails_for_one_document(box, tmp_path, caplog):
    tenant = _fresh_tenant("restore")
    for name in ("one", "two", "stays"):
        (tmp_path / f"{name}.md").write_text(f"# {name}\n\n{name} body\n", encoding="utf-8")
    where = {"tenant_id": tenant, "workspace_id": "main"}
    sync_markdown_folder(box.svc, tmp_path, **where)
    for name in ("one", "two"):
        (tmp_path / f"{name}.md").unlink()
    assert sync_markdown_folder(box.svc, tmp_path, prune=True, **where).archived == 2
    docs = {doc.source_filename: doc for doc in box.repo.list_documents(**where)}
    lost, found = docs["one.md"], docs["two.md"]
    svc = with_ledger(box, _FailingDocumentLedger(SECRET, fail_doc_ids={lost.id}, delegate=box.recorder))
    span = {"since": lost.updated_at - timedelta(minutes=1), "until": found.updated_at + timedelta(minutes=1)}
    assert restore_archived_folder(svc, tmp_path, dry_run=False, **span, **where).restored == 2
    assert all(box.repo.get_document(doc.id).status is DocumentStatus.ACTIVE for doc in (lost, found))
    assert events_of(box, found)[-1].reason == "reinstated:folder_restore"
    assert events_of(box, lost)[-1].reason == "retired:archived"
    assert str(lost.id) in caplog.text and SECRET not in caplog.text


def test_a_failure_between_event_and_body_leaves_neither(pg_048, monkeypatch):  # noqa: F811
    doc = _make_doc(tenant_id=_fresh_tenant("atomic"), raw_content="both or neither")
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.OBSERVE)
    from knowgate.metabolism import ledger as module

    monkeypatch.setattr(module, "_ADD_BODY", "SELECT 1/0")
    with pytest.raises(Exception, match="division by zero"):
        MetabolismLedgerRecorder(ledger).record_saved(doc)
    assert ledger.list_events(doc.tenant_id) == ()


@pytest.mark.parametrize("mode", [None, "", "  ", "off", " OFF "])
def test_every_way_to_write_off_builds_nothing(mode, monkeypatch):
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "propose")
    assert build_document_ledger(object(), mode=mode) is None


def test_an_unknown_mode_is_refused():
    with pytest.raises(ValueError):
        build_document_ledger(object(), mode="on")


def test_a_ledger_in_mode_off_records_nothing_even_when_asked_directly():
    doc = _make_doc(updated_at=NOW - DAY)
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OFF)
    assert ledger.append_planned(doc, lambda *_: pytest.fail("planned")) == ()
