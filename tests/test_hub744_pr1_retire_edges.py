"""Cases of retiring and reinstating next to their contract tests: other content, burned content, approved changes of a
retired document, and what a rebuild does with one that is still there."""

from __future__ import annotations

import pytest
from test_hub744_pr1_retire_contract import (  # noqa: F401  (the fixtures are used by name)
    DAY,
    FP_B,
    FP_SUMMARY,
    HOUR,
    NOW,
    _append_recorded_transition,
    _doc_access,
    _fresh_tenant,
    _ingest_and_record,
    _make_doc,
    _make_event,
    _open_stack,
    backend,
    pg_048,
    pg_admin_url,
)

from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus, DriftStatus
from knowgate.metabolism.purge import InMemoryMetabolismPurger, PostgresMetabolismPurger
from knowgate.metabolism.rebuild import RebuildActionKind

Kind, Status = dom.LedgerEventKind, dom.Room2Status
RETIRE = {"target_status": Status.COLD_ARCHIVE, "reason": "retired:archived"}
REINSTATE = {"target_status": Status.ACTIVE, "reason": "reinstated:unarchived"}
TEXT_A, TEXT_B = "alpha retirement rule body", "beta updated retirement rule body"


def replayed(*events):
    record, = dom.rebuild_room2_state(events).records
    assert dom.replay_document_events(events) == record
    return record.status, record.retired


@pytest.mark.parametrize("change", [RETIRE, REINSTATE])
def test_other_content_does_not_lift_an_approved_demotion(change):
    demoted = [_make_event(1), _make_event(2, Kind.STATUS_CHANGED, target_status=Status.QUARANTINE, approval_id="a")]
    other = _make_event(3, content_fingerprint=FP_B, **change)
    assert replayed(*demoted, other) == (Status.QUARANTINE, False)
    assert replayed(*demoted, other, _make_event(4, content_fingerprint=FP_B, **REINSTATE)) == (
        Status.QUARANTINE, False)


def test_an_approved_change_of_a_retired_document_needs_an_approval_to_be_undone():
    demoted = [_make_event(1), _make_event(2, **RETIRE),
               _make_event(3, Kind.STATUS_CHANGED, target_status=Status.COLD_ARCHIVE, approval_id="a")]
    assert replayed(*demoted, _make_event(4, **REINSTATE)) == (Status.COLD_ARCHIVE, False)

    composted = [_make_event(1), _make_event(2, **RETIRE), _make_event(
        3, Kind.COMPOST_PROMOTED, document_id="sum", content_fingerprint=FP_SUMMARY, source_document_ids=("doc-1",),
        approval_id="a"), _make_event(4, **REINSTATE)]
    source = dom.rebuild_room2_state(composted).records[0]
    assert (source.status, source.retired) == (Status.COMPOSTED, False)


@pytest.mark.parametrize("values", [
    {"target_status": Status.COLD_ARCHIVE}, {"target_status": Status.COLD_ARCHIVE, "reason": "reinstated:x"},
    {"target_status": Status.QUARANTINE, "reason": "retired:x"}, {"reason": "retired:x"}, RETIRE | {"approval_id": "a"},
])
def test_only_the_exact_form_retires_a_document(values):
    assert replayed(_make_event(1), _make_event(2, **values)) == (Status.ACTIVE, False)


def test_reinstating_an_active_document_keeps_its_grace_period():
    record = dom.replay_document_events(
        [_make_event(1), _make_event(2, Kind.INCINERATION_REQUESTED), _make_event(3, **REINSTATE)])
    assert record.room3_status is dom.Room3Status.GRACE_PENDING


def plan_twice(doc, history, **values):
    """What is planned, after checking that planning again adds nothing."""
    planned = dom.plan_ledger_events(doc, history, **values)
    assert dom.plan_ledger_events(doc, (*history, *planned), **values) == ()
    return planned


def history_of(doc, *changes):
    return tuple(_make_event(number, change.pop("kind", Kind.RECORDED), document_id=str(doc.id),
                             access=_doc_access(doc), **change)
                 for number, change in enumerate(({}, *map(dict, changes)), start=1))


@pytest.mark.parametrize(("retired", "status", "expected"), [
    (False, DocumentStatus.ACTIVE, (None, Status.ACTIVE)),
    (False, DocumentStatus.DEPRECATED, (Status.COLD_ARCHIVE, Status.COLD_ARCHIVE)),
    (True, DocumentStatus.ARCHIVED, (Status.COLD_ARCHIVE, Status.COLD_ARCHIVE)),
    (True, DocumentStatus.ACTIVE, (Status.ACTIVE, Status.ACTIVE)),
])
@pytest.mark.parametrize("update", [{"raw_content": TEXT_B}, {"allowed_roles": ["security"]}])
def test_content_and_access_follow_the_document_whatever_its_status(retired, status, expected, update):
    doc = _make_doc(raw_content=TEXT_A)
    history = history_of(doc, *([RETIRE] if retired else []))
    changed = doc.model_copy(update={"status": status} | update)
    event, = plan_twice(changed, history)
    record = dom.replay_document_events((*history, event))
    assert (event.target_status, record.status) == expected
    assert record.retired is (status is not DocumentStatus.ACTIVE)
    assert record.access == _doc_access(changed)
    assert record.content_fingerprint == dom.fingerprint_content(changed.raw_content)


def test_burned_content_is_not_planned_again_but_new_content_is():
    doc = _make_doc(raw_content=TEXT_A, tags=["ssot"])
    history = history_of(doc, RETIRE, {"kind": Kind.INCINERATED, "approval_id": "a", "reason": "wrong"})
    for content in (TEXT_A, None):
        assert dom.plan_ledger_events(doc.model_copy(update={"raw_content": content}), history) == ()
    event, = plan_twice(doc.model_copy(update={"raw_content": TEXT_B}), history)
    assert (event.content_fingerprint, event.knowledge_kind) == (FP_B, dom.KnowledgeKind.WORKING)


def test_completion_is_planned_once_and_the_time_of_a_plan_comes_from_the_document():
    doc = _make_doc(raw_content=TEXT_A)
    first, = plan_twice(doc, ())
    assert first.occurred_at == doc.updated_at
    drifting = doc.model_copy(update={"drift_status": DriftStatus.NEEDS_REVIEW})
    assert dom.plan_ledger_events(drifting, ())[0].occurred_at == doc.created_at
    done, = plan_twice(doc, (first,), completed_at=NOW)
    assert dom.replay_document_events((first, done)).completed_at == NOW
    assert first.event_id != done.event_id


def test_events_of_another_document_or_tenant_are_refused():
    doc = _make_doc()
    for event in (_make_event(1), _make_event(1, document_id=str(doc.id), tenant_id="other")):
        with pytest.raises(ValueError, match="another document"):
            dom.plan_ledger_events(doc, (event,))


@pytest.mark.parametrize("source_type", ["upload", "local_sync"])
def test_a_planned_event_says_what_the_ledger_records_for_the_same_save(backend, request, source_type):  # noqa: F811
    box = _open_stack(backend, request)
    doc = _make_doc(tenant_id=_fresh_tenant(), source_type=source_type, tags=["research"])
    planned, = dom.plan_ledger_events(doc, (), occurred_at=NOW)
    saved = box.ledger.record_document_saved(doc, occurred_at=NOW)
    assert planned.model_dump(exclude={"event_id"}) == saved.model_dump(exclude={"event_id"})

    archived = doc.model_copy(update={"status": DocumentStatus.ARCHIVED})
    for wanted in (archived, doc):
        for event in dom.plan_ledger_events(wanted, box.ledger.list_events(doc.tenant_id, document_id=str(doc.id))):
            box.ledger.append_event(event)
        stored = box.ledger.list_events(doc.tenant_id, document_id=str(doc.id))
        assert dom.plan_ledger_events(wanted, stored) == ()
    assert [event.target_status for event in stored] == [None, Status.COLD_ARCHIVE, Status.ACTIVE]


def add_retired(box, tenant, text="retired note", status=DocumentStatus.ARCHIVED, **kwargs):
    doc, fingerprint = _ingest_and_record(box, tenant_id=tenant, title=text, content=text, **kwargs)
    box.svc.patch_document(doc.id, DocumentPatchRequest(status=status))
    _append_recorded_transition(box.ledger, doc, fingerprint, **RETIRE)
    return doc, fingerprint


def test_rebuild_keeps_a_retired_document_deprecated_and_still_narrows_its_access(backend, request):  # noqa: F811
    box, tenant = _open_stack(backend, request), _fresh_tenant()
    doc, _ = add_retired(box, tenant, status=DocumentStatus.DEPRECATED)
    item, = box.rebuilder.rebuild(
        tenant, dry_run=False, now=NOW, expected_plan_hash=box.rebuilder.rebuild(tenant).plan_hash).items
    assert item.action is RebuildActionKind.UNCHANGED
    box.svc.patch_document(doc.id, DocumentPatchRequest(allowed_roles=["ops", "dev"]))
    assert box.rebuilder.rebuild(
        tenant, dry_run=False, now=NOW, expected_plan_hash=box.rebuilder.rebuild(tenant).plan_hash).updated_count == 1
    kept = box.repo.get_document(doc.id)
    assert (kept.status, kept.metabolism_status, kept.allowed_roles) == (DocumentStatus.DEPRECATED, None, ["ops"])


def test_body_of_a_retired_document_can_be_burned_after_the_document_was_purged(backend, request):  # noqa: F811
    box, tenant = _open_stack(backend, request), _fresh_tenant()
    doc, fingerprint = add_retired(box, tenant)
    box.repo.purge_archived_documents(tenant, "ws-core", older_than_days=None, dry_run=False)
    item, = box.rebuilder.rebuild(tenant, now=NOW, allow_create_document_ids=[str(doc.id)]).items
    assert (item.action, item.reason) == (RebuildActionKind.UNCHANGED, "retired")

    purger = (InMemoryMetabolismPurger if backend == "memory" else PostgresMetabolismPurger)(
        box.repo, box.ledger, mode="propose")
    purger.request_incineration(str(doc.id), tenant_id=tenant, reason="old", now=NOW - 31 * DAY)
    burned = purger.execute_incineration(str(doc.id), dom.IncinerationApproval(
        approval_id="burn", owner_id="owner-1", tenant_id=tenant, approved_at=NOW - HOUR, expires_at=NOW + HOUR,
        purpose="metabolism_incineration_approval", document_id=str(doc.id), content_fingerprint=fingerprint,
        reason="old"), tenant_id=tenant, owner_id="owner-1", now=NOW)
    assert (burned.body_deleted, burned.room2_document_deleted) == (True, False)
    assert box.ledger.get_body(tenant, str(doc.id), fingerprint) is None


def test_rebuild_reports_each_reason_for_not_creating_a_document(backend, request):  # noqa: F811
    box, tenant = _open_stack(backend, request), _fresh_tenant()
    saved = {name: _make_doc(tenant_id=tenant, raw_content=name, source_type=source)
             for name, source in (("unlisted", "upload"), ("no body", "local_sync"))}
    for doc in saved.values():
        box.ledger.record_document_saved(doc, occurred_at=NOW)
    report = box.rebuilder.rebuild(tenant, now=NOW, allow_create_document_ids=[str(saved["no body"].id)])
    assert {item.document_id: (item.action, item.reason) for item in report.items} == {
        str(saved["unlisted"].id): (RebuildActionKind.UNCHANGED, "create_not_allowed"),
        str(saved["no body"].id): (RebuildActionKind.SKIP_MISSING_BODY, "body_not_in_ledger")}
