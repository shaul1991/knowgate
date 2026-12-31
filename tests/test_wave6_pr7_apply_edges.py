"""Cases of `knowgate.metabolism.apply` next to its contract tests: failures late in a batch, summaries of several
documents, stale ledger entries, two calls at once, and the ways a demoted document could come back."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest
from test_wave6_pr7_apply_contract import (  # noqa: F401  (the fixtures are used by name)
    APPLY_PATH,
    HOUR,
    NOW,
    OWNER,
    PROPOSALS_PATH,
    ROLLBACK_PATH,
    _build_inbox_app,
    _doc_access,
    _fresh_tenant,
    _ingest_and_record,
    _make_approval,
    _make_proposal,
    _open_stack,
    backend,
    pg_048,
    pg_admin_url,
)

from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus, KnowledgeTier
from knowgate.metabolism import apply as mod
from knowgate.metabolism.backfill import backfill_ledger
from knowgate.services.folder_sync import restore_archived_folder, sync_markdown_folder

QUARANTINE, COMPOST = dom.MetabolismAction.DEMOTE_QUARANTINE, dom.MetabolismAction.COMPOST


@pytest.fixture
def box(backend, request):  # noqa: F811
    stack = _open_stack(mod, backend, request)
    stack.tenant = _fresh_tenant("edge")
    return stack


def add(box, title="Doc", action=QUARANTINE, **kwargs):
    doc, fingerprint = _ingest_and_record(
        box, tenant_id=box.tenant, title=title, content=f"content of {title}", **kwargs)
    return doc, _make_proposal(doc, fingerprint, action)


def summary_of(proposal, *docs, access=None, text="one lesson"):
    return {proposal.proposal_id: mod.CompostPromotionSpec(
        proposal_id=proposal.proposal_id, title="Lesson", summary=dom.CompostSummary(
            summary_lines=(text,), source_document_ids=tuple(str(doc.id) for doc in docs),
            access=access or _doc_access(docs[0])))}


def apply(box, *proposals, **kwargs):
    approval = _make_approval(tuple(proposal.proposal_id for proposal in proposals), tenant_id=box.tenant)
    return box.applier.apply_batch(proposals, approval, tenant_id=box.tenant, owner_id="owner-1", now=NOW, **kwargs)


def undo(box, batch, **kwargs):
    return box.applier.rollback_batch(
        batch.batch_id, **{"tenant_id": box.tenant, "owner_id": "owner-1", "now": NOW + HOUR} | kwargs)


def state(box):
    """Everything a refused call must leave alone."""
    return (sorted((str(doc.id), doc.status, doc.metabolism_status, doc.updated_at)
                   for doc in box.repo.list_documents(box.tenant, "ws-core")),
            box.ledger.list_events(box.tenant), box.applier.list_batches(box.tenant),
            box.applier.list_staged(box.tenant))


def replayed(box):
    return {record.document_id: record.status
            for record in dom.rebuild_room2_state(box.ledger.list_events(box.tenant)).records}


def test_failure_in_the_last_write_undoes_documents_summary_ledger_and_batch(box, backend, monkeypatch):  # noqa: F811
    (_, p1), (source, p2) = add(box, "a"), add(box, "b", COMPOST)
    box.applier.stage_proposals(box.tenant, [p1, p2], compost_promotions=summary_of(p2, source))
    before, rows = state(box), mod._MemoryRows if backend == "memory" else mod._PostgresRows

    def fail(*_args):
        raise RuntimeError("late failure")

    with monkeypatch.context() as patch:
        patch.setattr(rows, "mark_proposals", fail)
        with pytest.raises(RuntimeError, match="late failure"):
            apply(box, p1, p2)
    assert state(box) == before

    batch = apply(box, p1, p2)
    before = state(box)
    monkeypatch.setattr(rows, "mark_proposals", fail)
    with pytest.raises(RuntimeError, match="late failure"):
        undo(box, batch)
    assert state(box) == before


def test_one_summary_can_replace_several_documents_and_goes_back_with_them(box):
    (a, p1), (b, p2) = add(box, "a", COMPOST), add(box, "b", COMPOST)
    batch = apply(box, p1, p2, compost_promotions=summary_of(p1, a, b))
    assert len(batch.promoted_document_ids) == len(batch.ledger_event_ids) == 1
    summary = box.repo.get_document(UUID(batch.promoted_document_ids[0]))
    assert replayed(box) == {str(a.id): "composted", str(b.id): "composted", str(summary.id): "active"}
    assert box.ledger.get_body(box.tenant, str(summary.id), dom.fingerprint_content("one lesson")) is not None

    result = undo(box, batch)
    assert set(result.restored_document_ids) == {str(a.id), str(b.id)}
    assert len(result.ledger_event_ids) == 3
    assert replayed(box) == {str(a.id): "active", str(b.id): "active", str(summary.id): "cold_archive"}


def test_summary_has_to_cover_exactly_the_composted_documents_of_the_batch(box):
    (a, p1), (b, p2), (c, _) = add(box, "a", COMPOST), add(box, "b", COMPOST), add(box, "c")
    before = state(box)
    for proposals, promotions in (
        ([p1], {}),
        ([p1, p2], summary_of(p1, a)),
        ([p1], summary_of(p1, a, c)),  # c would leave the search without an approval
        ([p1, p2], summary_of(p1, a, b) | summary_of(p2, b)),
        ([p1], {"another": summary_of(p1, a)[p1.proposal_id]}),
    ):
        with pytest.raises(mod.BatchConflictError):
            apply(box, *proposals, compost_promotions=promotions)
    assert state(box) == before


def test_summary_is_checked_against_the_access_the_document_has_now(box):
    doc, proposal = add(box, action=COMPOST)
    recorded = _doc_access(doc)
    box.svc.patch_document(doc.id, DocumentPatchRequest(allowed_roles=["admins"]))  # not in the ledger
    with pytest.raises(dom.AclViolationError):
        apply(box, proposal, compost_promotions=summary_of(proposal, doc, access=recorded))
    doc = box.repo.get_document(doc.id)
    backfill_ledger(box.repo, box.ledger, tenant_id=box.tenant, apply=True)  # the owner confirms who can read it
    apply(box, proposal, compost_promotions=summary_of(proposal, doc))
    assert replayed(box)[str(doc.id)] == "composted"  # replaying compares the same access


def test_scope_label_that_a_document_cannot_hold_is_refused(box):
    doc, proposal = add(box, action=COMPOST)
    access = _doc_access(doc)
    access = access.model_copy(update={"scope_labels": tuple(sorted((*access.scope_labels, ("env", "dev"))))})
    with pytest.raises(dom.AclViolationError, match="target_repeats_scope_label"):
        apply(box, proposal, compost_promotions=summary_of(proposal, doc, access=access))


def test_document_without_ledger_entry_or_with_other_content_is_refused(box):
    doc, proposal = add(box)
    other = proposal.model_copy(update={"content_fingerprint": dom.fingerprint_content("something else")})
    with pytest.raises(mod.BatchConflictError, match="document_content_changed"):
        apply(box, other)
    unknown = box.svc.repo.save_document(doc.model_copy(update={"id": UUID(int=doc.id.int ^ 1)}), [])
    with pytest.raises(mod.BatchConflictError, match="document_not_in_ledger"):
        apply(box, _make_proposal(unknown, proposal.content_fingerprint, QUARANTINE))
    with pytest.raises(mod.BatchConflictError, match="document_not_found"):
        apply(box, proposal.model_copy(update={"document_id": "not-a-uuid"}))


def test_burned_content_neither_returns_as_a_summary_nor_by_a_rollback(box):
    (_, p1), (source, p2) = add(box, "burned"), add(box, "source", COMPOST)
    batch, events = apply(box, p1), box.ledger.list_events(box.tenant)
    box.ledger.append_event(events[0].model_copy(update={
        "event_id": "burn", "sequence": events[-1].sequence + 1, "kind": dom.LedgerEventKind.INCINERATED,
        "approval_id": "a", "reason": "wrong"}))
    before = state(box)
    with pytest.raises(mod.BatchConflictError, match="content_incinerated"):
        undo(box, batch)
    with pytest.raises(dom.MetabolismForbiddenTransition, match="content_incinerated"):
        apply(box, p2, compost_promotions=summary_of(p2, source, text="content of burned"))
    assert state(box) == before


def test_rollback_is_refused_for_another_owner_an_edited_summary_and_a_newer_version(box):
    doc, proposal = add(box, action=COMPOST)
    batch = apply(box, proposal, compost_promotions=summary_of(proposal, doc))
    with pytest.raises(mod.BatchConflictError, match="batch_of_another_owner"):
        undo(box, batch, owner_id="owner-2")
    box.svc.patch_document(UUID(batch.promoted_document_ids[0]), DocumentPatchRequest(title="Edited"))
    with pytest.raises(mod.BatchConflictError, match="document_changed_since_apply"):
        undo(box, batch)

    old, proposal = add(box, "v1", source_filename="notes/same.md")
    batch = apply(box, proposal)
    add(box, "v2", source_filename="notes/same.md")
    with pytest.raises(mod.BatchConflictError, match="document_has_newer_version"):
        undo(box, batch)
    assert box.repo.get_document(old.id).status is DocumentStatus.ARCHIVED


def test_proposal_is_staged_once_and_neither_changed_nor_offered_again(box):
    _, proposal = add(box)
    assert box.applier.stage_proposals(box.tenant, [proposal]) == (proposal,)
    changed = proposal.model_copy(update={"reasons": ("another",)})
    assert box.applier.stage_proposals(box.tenant, [changed]) == ()
    with pytest.raises(mod.BatchConflictError, match="proposal_not_pending"):
        apply(box, changed)
    undo(box, apply(box, proposal))
    assert box.applier.stage_proposals(box.tenant, [proposal]) == ()
    assert box.applier.list_proposals(box.tenant) == ()
    assert box.applier.list_proposals(box.tenant, status="rolled_back") == (proposal,)
    with pytest.raises(mod.BatchConflictError, match="proposal_not_pending"):
        apply(box, proposal)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        box.applier.stage_proposals(_fresh_tenant(), [proposal])


def test_nothing_is_embedded_for_a_batch_that_is_refused(box):
    doc, proposal = add(box, action=COMPOST)
    box.applier._embedder = SimpleNamespace()  # any use raises AttributeError
    wider = _doc_access(doc).model_copy(update={"tier": KnowledgeTier.COMPANY})
    with pytest.raises(dom.AclViolationError):
        apply(box, proposal, compost_promotions=summary_of(proposal, doc, access=wider))
    with pytest.raises(AttributeError):
        apply(box, proposal, compost_promotions=summary_of(proposal, doc))
    assert box.repo.get_document(doc.id).status is DocumentStatus.ACTIVE


def test_two_calls_at_once_use_an_approval_once_and_undo_a_batch_once(box):
    proposals = [add(box, str(number))[1] for number in range(2)]
    approval = _make_approval(tuple(proposal.proposal_id for proposal in proposals), tenant_id=box.tenant)

    def both(call, arguments):
        def one(argument):
            try:
                return call(argument)
            except (mod.BatchConflictError, dom.MetabolismForbiddenTransition) as refused:
                return refused
        with ThreadPoolExecutor(2) as pool:
            return [result for result in pool.map(one, arguments) if not isinstance(result, Exception)]

    batch, = both(lambda proposal: box.applier.apply_batch(
        [proposal], approval, tenant_id=box.tenant, owner_id="owner-1", now=NOW), proposals)
    assert len(both(lambda _: undo(box, batch), range(2))) == 1
    assert box.applier.get_rollback_rate(box.tenant).total_rolled_back == 1


def test_sync_does_not_revive_a_demoted_file_after_a_model_change_or_an_edit_that_was_undone(box, tmp_path):
    note, text = tmp_path / "note.md", "# Note\nthe demoted text\n"
    note.write_text(text, encoding="utf-8")
    scope = {"tenant_id": box.tenant, "workspace_id": "ws-core"}

    def sync(**kwargs):
        report = sync_markdown_folder(box.svc, tmp_path, owner_id="owner-1", **scope, **kwargs)
        return report.files[0].action, report.archived

    def active():
        return [doc.id for doc in box.repo.list_documents(**scope) if doc.status is DocumentStatus.ACTIVE]

    sync()
    doc = box.repo.get_document(active()[0])
    box.ledger.record_document_saved(doc, raw_content=text, occurred_at=NOW)
    apply(box, _make_proposal(doc, dom.fingerprint_content(text), QUARANTINE))

    old_model, box.svc.embedder = box.svc.embedder, type(box.embedder)(model_name="another-model")
    assert sync() == ("skipped_demoted", 0)
    box.svc.embedder = old_model

    note.write_text("# Note\nnew text\n", encoding="utf-8")
    assert sync() == ("created", 0)
    edited = active()
    note.write_text(text, encoding="utf-8")
    assert sync(dry_run=True) == ("skipped_demoted", 1)
    assert active() == edited
    assert sync() == ("skipped_demoted", 1)
    assert sync() == ("skipped_demoted", 0)
    assert active() == []


def test_folder_restore_leaves_a_demoted_document_to_the_batch_rollback(box, tmp_path):
    (tmp_path / "note.md").write_text("# Note\ntext\n", encoding="utf-8")
    scope = {"tenant_id": box.tenant, "workspace_id": "ws-core"}
    sync_markdown_folder(box.svc, tmp_path, owner_id="owner-1", **scope)
    doc, = box.repo.list_documents(**scope)
    box.ledger.record_document_saved(doc, raw_content="text", occurred_at=NOW)
    apply(box, _make_proposal(doc, dom.fingerprint_content("text"), QUARANTINE))
    demoted_at = box.repo.get_document(doc.id).updated_at
    report = restore_archived_folder(
        box.svc, tmp_path, since=demoted_at - timedelta(minutes=1), until=demoted_at + timedelta(minutes=1),
        dry_run=False, **scope)
    assert [item.action for item in report.files] == ["skipped_demoted"]
    assert box.repo.get_document(doc.id).status is DocumentStatus.ARCHIVED


def test_inbox_applies_the_staged_summary_and_takes_a_large_batch(pg_048, request):  # noqa: F811
    box = _open_stack(mod, "postgres", request)
    box.tenant = _fresh_tenant("edge-http")
    doc, compost = add(box, action=COMPOST)
    others = [add(box, str(number))[1] for number in range(30)]
    box.applier.stage_proposals(box.tenant, [compost, *others], compost_promotions=summary_of(compost, doc))
    inbox = _build_inbox_app(pg_048.dsn, box.tenant, metabolism_mode="propose")
    try:
        listed = inbox.send("GET", PROPOSALS_PATH).json()["proposals"]
        shown = next(item for item in listed if item["proposal_id"] == compost.proposal_id)
        assert shown["compost_promotion"]["summary"]["summary_lines"] == ["one lesson"]
        body = {"proposal_ids": [item["proposal_id"] for item in listed],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {item["proposal_id"]: item["content_fingerprint"] for item in listed}}
        applied = inbox.send("POST", APPLY_PATH, body=body)
        assert applied.status_code == 200, applied.text
        assert (applied.json()["applied_count"], applied.json()["owner_id"]) == (31, OWNER)
        assert len(applied.json()["promoted_document_ids"]) == 1
        assert inbox.send("POST", APPLY_PATH, body=body).status_code == 404  # no longer pending
        assert inbox.send(
            "POST", ROLLBACK_PATH.format(batch_id="unknown"), body={"expected_batch_version": 1}).status_code == 404
    finally:
        inbox.app.state.repo.close()
