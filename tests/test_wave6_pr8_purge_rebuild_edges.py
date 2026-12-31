"""Cases of `knowgate.metabolism.purge` and `.rebuild` next to their contract tests: failures in the last write, two calls
at once, documents that changed outside the ledger, and what a rebuild must not make visible."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import psycopg
import pytest
from test_wave6_pr8_purge_rebuild_contract import (  # noqa: F401  (the fixtures are used by name)
    DAY,
    HOUR,
    NOW,
    _chunk_count,
    _corrupt_room2_status_to_active,
    _delete_from_room2,
    _demote_doc,
    _fresh_tenant,
    _ingest_and_record,
    _make_incineration_approval,
    _open_stack,
    _room2_snapshot,
    _search_doc_ids,
    backend,
    pg_048,
    pg_admin_url,
)

from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism.rebuild import RebuildActionKind as Kind

REFUSED = dom.MetabolismForbiddenTransition


@pytest.fixture
def box(backend, request):  # noqa: F811
    stack = _open_stack(backend, request, with_purge=True, with_rebuild=True)
    stack.tenant = _fresh_tenant("edge8")
    return stack


def add(box, text="some note", **kwargs):
    return _ingest_and_record(box, tenant_id=box.tenant, title=text, content=text, **kwargs)


def request_burn(box, doc, days=31):
    return box.purger.request_incineration(str(doc.id), tenant_id=box.tenant, reason="wrong", now=NOW - days * DAY)


def add_burnable(box, text="burn me", **kwargs):
    doc, fingerprint = add(box, text, **kwargs)
    _demote_doc(box, doc, fingerprint)
    request_burn(box, doc)
    return doc, fingerprint


def burn(box, doc, fingerprint, **kwargs):
    approval = _make_incineration_approval(str(doc.id), fingerprint, tenant_id=box.tenant, **kwargs)
    return box.purger.execute_incineration(str(doc.id), approval, tenant_id=box.tenant, owner_id="owner-1", now=NOW)


def rebuild(box, **kwargs):
    kwargs = {"dry_run": False, "now": NOW} | kwargs
    if not kwargs["dry_run"]:
        kwargs["expected_plan_hash"] = box.rebuilder.rebuild(box.tenant, **kwargs | {"dry_run": True}).plan_hash
    return box.rebuilder.rebuild(box.tenant, **kwargs)


def everything(box):
    return _room2_snapshot(box, box.tenant), box.ledger.list_events(box.tenant)


def rows_class(backend):  # noqa: F811
    return apply_mod._MemoryRows if backend == "memory" else apply_mod._PostgresRows


def fail(*_args, **_kwargs):
    raise RuntimeError("late failure")


def test_failure_in_the_last_step_of_a_burn_brings_event_body_and_document_back(box, backend, monkeypatch):  # noqa: F811
    doc, fingerprint = add_burnable(box)
    before, remove = everything(box), rows_class(backend).remove_document

    def remove_and_fail(rows, document_id):
        remove(rows, document_id)
        fail()

    with monkeypatch.context() as patch:
        patch.setattr(rows_class(backend), "remove_document", remove_and_fail)
        with pytest.raises(RuntimeError, match="late failure"):
            burn(box, doc, fingerprint)
    assert everything(box) == before
    assert box.ledger.get_body(box.tenant, str(doc.id), fingerprint) is not None
    assert burn(box, doc, fingerprint).body_deleted


def test_two_burns_at_once_use_one_approval_once(box):
    docs = [add_burnable(box, f"burn {number}") for number in range(2)]
    approval_id = f"once-{uuid4().hex}"

    def one(entry):
        try:
            return burn(box, *entry, approval_id=approval_id)
        except REFUSED as refused:
            return refused

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(one, docs))
    assert sorted(isinstance(result, REFUSED) for result in results) == [False, True]
    assert len(box.purger.list_tombstones(box.tenant)) == 1


def test_grace_period_starts_once_and_only_for_a_demoted_document(box):
    doc, fingerprint = add(box)
    with pytest.raises(REFUSED, match="document_still_active"):
        request_burn(box, doc)
    batch = _demote_doc(box, doc, fingerprint)
    request_burn(box, doc)
    with pytest.raises(REFUSED, match="grace_period_already_started"):
        request_burn(box, doc, days=1)

    # A rollback takes the request back, so the next demotion waits its own 30 days.
    box.applier.rollback_batch(batch.batch_id, tenant_id=box.tenant, owner_id="owner-1", now=NOW - 20 * DAY)
    with pytest.raises(REFUSED, match="document_still_active"):
        burn(box, doc, fingerprint)
    _demote_doc(box, doc, fingerprint, now=NOW - 19 * DAY)
    with pytest.raises(REFUSED, match="grace_period_not_started"):
        burn(box, doc, fingerprint)
    request_burn(box, doc, days=18)
    with pytest.raises(REFUSED, match="grace_period_not_over"):
        burn(box, doc, fingerprint)


def test_document_that_somebody_brought_back_is_not_burned(box):
    doc, fingerprint = add_burnable(box)
    _corrupt_room2_status_to_active(box, doc.id)
    before = everything(box)
    with pytest.raises(REFUSED, match="document_still_active"):
        burn(box, doc, fingerprint)
    assert everything(box) == before


def test_burn_without_a_stored_body_or_without_a_document_still_leaves_a_tombstone(box):
    synced, fp_synced = add_burnable(box, "synced", source_type="local_sync")
    result = burn(box, synced, fp_synced)
    assert (result.body_deleted, result.room2_document_deleted) == (False, True)

    gone, fp_gone = add_burnable(box, "gone")
    _delete_from_room2(box, gone.id)
    result = burn(box, gone, fp_gone)
    assert (result.body_deleted, result.room2_document_deleted, result.room2_chunks_deleted) == (True, False, 0)
    assert len(box.purger.list_tombstones(box.tenant)) == 2


def test_failure_in_a_rebuild_leaves_room_2_as_it_was(box, backend, monkeypatch):  # noqa: F811
    lost, _ = add(box, "lost")
    drifted, fingerprint = add(box, "drifted")
    _demote_doc(box, drifted, fingerprint)
    _delete_from_room2(box, lost.id)
    _corrupt_room2_status_to_active(box, drifted.id)
    before, add_document = everything(box), rows_class(backend).add_document

    def add_and_fail(*args):
        add_document(*args)
        fail()

    monkeypatch.setattr(rows_class(backend), "add_document", add_and_fail)
    with pytest.raises(RuntimeError, match="late failure"):
        rebuild(box, allow_create_document_ids=[str(lost.id)])
    assert everything(box) == before


def test_rebuild_does_not_show_what_was_hidden_or_narrowed_outside_the_ledger(box):
    replaced, _ = add(box, "old version")
    box.svc.patch_document(replaced.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    narrowed, _ = add(box, "narrowed", allowed_roles=["ops", "dev"])
    box.svc.patch_document(narrowed.id, DocumentPatchRequest(allowed_roles=["dev"]))
    scoped, _ = add(box, "scoped")
    box.svc.patch_document(scoped.id, DocumentPatchRequest(scope_labels={"env": "prod", "region": "kr", "team": "a"}))
    unknown, _ = add(box, "unknown", record_in_ledger=False)
    before = everything(box)

    report = rebuild(box)
    assert {item.document_id: (item.action, item.reason) for item in report.items} == {
        str(replaced.id): (Kind.UNCHANGED, "not_active_outside_ledger"),
        str(narrowed.id): (Kind.UNCHANGED, "ledger_access_is_wider"),
        str(scoped.id): (Kind.UNCHANGED, "ledger_access_is_wider")}
    assert box.repo.get_document(unknown.id) is not None
    assert everything(box) == before


@pytest.mark.parametrize("roles", [["secops"], []])
def test_rebuild_does_not_give_a_group_document_back_to_an_owner_outside_the_group(box, roles):
    doc, _ = add(box, "alice private note", tier=KnowledgeTier.PERSONAL, owner_id="alice", allowed_roles=[])
    box.svc.patch_document(doc.id, DocumentPatchRequest(tier=KnowledgeTier.GROUP, allowed_roles=roles))
    alice = Principal(user_id="alice", roles=["dev"], tenant_id=box.tenant, workspace_id="ws-core",
                      context={"env": "prod", "region": "kr"})
    before = everything(box)
    assert _search_doc_ids(box, alice, "alice private note") == set()

    report = rebuild(box)
    item, = report.items
    assert (item.action, item.reason, report.writes_performed) == (Kind.UNCHANGED, "ledger_access_is_wider", 0)
    assert _search_doc_ids(box, alice, "alice private note") == set()
    assert everything(box) == before


def test_rebuild_takes_back_access_that_grew_outside_the_ledger(box):
    company, _ = add(box, "to company")
    box.svc.patch_document(company.id, DocumentPatchRequest(tier=KnowledgeTier.COMPANY))
    roles, _ = add(box, "more roles")
    box.svc.patch_document(roles.id, DocumentPatchRequest(allowed_roles=["ops", "dev"], scope_labels={}))
    assert rebuild(box).updated_count == 2
    for doc in (company, roles):
        repaired = box.repo.get_document(doc.id)
        assert (repaired.tier, repaired.allowed_roles, repaired.scope_labels) == (
            KnowledgeTier.GROUP, ["ops"], {"env": "prod", "region": "kr"})
    assert rebuild(box).writes_performed == 0


def test_rebuild_repairs_a_chunk_that_differs_from_its_document(box, backend):  # noqa: F811
    doc, fingerprint = add(box)
    _demote_doc(box, doc, fingerprint)
    healthy = _room2_snapshot(box, box.tenant)
    if backend == "memory":
        for chunk_id, chunk in box.repo._chunks.items():
            box.repo._chunks[chunk_id] = chunk.model_copy(update={"doc_status": DocumentStatus.ACTIVE})
    else:
        box.pg.admin.execute("UPDATE document_chunks SET doc_status = 'active' WHERE document_id = %s", (doc.id,))
    assert _room2_snapshot(box, box.tenant) != healthy
    assert rebuild(box).updated_count == 1
    assert _room2_snapshot(box, box.tenant) == healthy
    assert rebuild(box).writes_performed == 0


def test_lost_demoted_document_comes_back_demoted_and_can_then_be_burned(box):
    doc, fingerprint = add_burnable(box, "# Runbook\nline")
    _delete_from_room2(box, doc.id)
    assert rebuild(box, allow_create_document_ids=[str(doc.id)]).created_count == 1
    made = box.repo.get_document(doc.id)
    assert (made.title, made.status, made.metabolism_status) == ("Runbook", DocumentStatus.ARCHIVED, "cold_archive")
    assert burn(box, doc, fingerprint).room2_chunks_deleted >= 1
    assert _chunk_count(box, doc.id) == 0


def test_document_edited_to_other_content_is_neither_burned_nor_changed(box, backend):  # noqa: F811
    doc, fingerprint = add_burnable(box)
    if backend == "memory":
        box.repo._docs[doc.id] = box.repo._docs[doc.id].model_copy(update={"raw_content": "edited"})
    else:
        box.pg.admin.execute("UPDATE documents SET raw_content = 'edited' WHERE id = %s", (doc.id,))
    with pytest.raises(REFUSED, match="document_content_changed"):
        burn(box, doc, fingerprint)
    item, = rebuild(box).items
    assert (item.action, item.reason) == (Kind.UNCHANGED, "content_differs_from_ledger")


def test_rebuild_refuses_labels_that_a_document_cannot_hold(box):
    doc, _ = add(box)
    event, = box.ledger.list_events(box.tenant)
    labels = (("env", "dev"), ("env", "prod"))
    box.ledger.append_event(event.model_copy(update={
        "event_id": "labels", "sequence": 2, "access": event.access.model_copy(update={"scope_labels": labels})}))
    _delete_from_room2(box, doc.id)
    for dry_run in (True, False):
        with pytest.raises(dom.AclViolationError, match="target_repeats_scope_label"):
            rebuild(box, dry_run=dry_run, allow_create_document_ids=[str(doc.id)])
    assert box.repo.get_document(doc.id) is None


def test_rebuild_stops_when_the_ledger_changes_while_it_embeds(box):
    doc, _ = add(box)
    chunks_of = box.rebuilder._chunks
    _delete_from_room2(box, doc.id)

    def narrow_meanwhile(planned):
        box.ledger.record_document_saved(
            planned.model_copy(update={"allowed_roles": ["admins"]}), raw_content="some note", occurred_at=NOW)
        return chunks_of(planned)

    box.rebuilder._chunks = narrow_meanwhile
    with pytest.raises(apply_mod.BatchConflictError, match="ledger_changed_during_rebuild"):
        rebuild(box, allow_create_document_ids=[str(doc.id)])
    assert box.repo.get_document(doc.id) is None
    box.rebuilder._chunks = chunks_of
    rebuild(box, allow_create_document_ids=[str(doc.id)])
    assert box.repo.get_document(doc.id).allowed_roles == ["admins"]


def test_dry_run_neither_embeds_nor_needs_an_embedder(box):
    doc, _ = add(box)
    _delete_from_room2(box, doc.id)
    box.rebuilder._embedder = None
    assert rebuild(box, dry_run=True, allow_create_document_ids=[str(doc.id)]).created_count == 1
    with pytest.raises(ValueError, match="embedder"):
        rebuild(box, allow_create_document_ids=[str(doc.id)])


def test_app_role_cannot_burn_a_body_without_the_event_or_touch_another_tenant(pg_048, request):  # noqa: F811
    box = _open_stack("postgres", request, with_purge=True)
    box.tenant = _fresh_tenant("edge8-rls")
    doc, fingerprint = add_burnable(box)
    with psycopg.connect(pg_048.dsn) as conn:
        role = conn.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
        assert role == (False,)
        for tenant in (box.tenant, _fresh_tenant("other")):
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            assert conn.execute("DELETE FROM knowledge_bodies WHERE document_id = %s", (str(doc.id),)).rowcount == 0
    assert burn(box, doc, fingerprint).body_deleted
    left = pg_048.admin.execute(
        "SELECT count(*) FROM knowledge_bodies WHERE document_id = %s", (str(doc.id),)).fetchone()
    assert left == (0,)
    assert box.repo.get_document(doc.id) is None
