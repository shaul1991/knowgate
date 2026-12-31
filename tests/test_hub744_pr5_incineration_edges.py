"""HUB-744 PR 5 edge cases beyond the contract: what counts as a sibling, what is left after an earlier burn, failures
in the middle, and what the HTTP routes refuse. PG16 tests need the live PG env."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from test_hub744_pr5_incineration_contract import (
    DAY,
    INCINERATIONS_PATH,
    NOW,
    OWNER,
    TOMBSTONES_PATH,
    URL,
    _build_memory_web_app,
    _chunk_count,
    _corrupt_room2_active,
    _count_bodies_for_fingerprint,
    _demote_doc,
    _execute_path,
    _fresh_tenant,
    _ingest_and_record,
    _make_incineration_approval,
    _open_stack,
    _request_path,
    _retire_doc,
    _room2_snapshot,
    backend,  # noqa: F401
    pg_048,  # noqa: F401
    pg_admin_url,  # noqa: F401
)

from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
)
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism.apply import BatchConflictError
from knowgate.metabolism.ledger import KnowledgeBody

REFUSED = dom.MetabolismForbiddenTransition
TEXT = "CANARY_744_PR5_BODY 한글"
REASON = "wrong"


@pytest.fixture
def box(backend, request):  # noqa: F811
    stack = _open_stack(backend, request)
    stack.tenant = _fresh_tenant("edge5")
    return stack


def add(box, text=TEXT, **kwargs):
    return _ingest_and_record(box, **{"tenant_id": box.tenant, "title": "note", "content": text} | kwargs)


def add_retired(box, text=TEXT, **kwargs):
    doc, _ = add(box, text, **kwargs)
    return _retire_doc(box, doc, text)


def add_unrecorded(box, status, text=TEXT):
    """In room 2 only: saved while the metabolism was off."""
    doc, _ = box.svc.ingest_document(DocumentCreateRequest(
        tenant_id=box.tenant, workspace_id="ws-core", title="unrecorded", content=text, owner_id="owner-1",
        allowed_roles=["ops"], source_type="mcp_memory", source_filename=f"notes/{uuid4().hex}.md"))
    return doc if status is DocumentStatus.ACTIVE else box.svc.patch_document(doc.id, DocumentPatchRequest(status=status))


def request_burn(box, doc, days=31):
    return box.purger.request_incineration(str(doc.id), tenant_id=box.tenant, reason=REASON, now=NOW - days * DAY)


def add_burnable(box, text=TEXT):
    doc, fingerprint = add(box, text)
    _demote_doc(box, doc, fingerprint)
    request_burn(box, doc)
    return doc, fingerprint


def burn(box, doc, fingerprint, *, approval_id=None, **expected):
    approval = _make_incineration_approval(
        str(doc.id), fingerprint, tenant_id=box.tenant, approval_id=approval_id, reason=REASON)
    return box.purger.execute_incineration(
        str(doc.id), approval, tenant_id=box.tenant, owner_id="owner-1", now=NOW, **expected)


def ids(*docs):
    return tuple(sorted(str(doc.id) for doc in docs))


def everything(box, fingerprint=None):
    return (_room2_snapshot(box, box.tenant), box.ledger.list_events(box.tenant),
            fingerprint and _count_bodies_for_fingerprint(box, box.tenant, fingerprint))


def burned_documents(box):
    return sorted(tombstone.document_id for tombstone in box.purger.list_tombstones(box.tenant))


def remove_from_room2(box, doc):
    with box.applier._transaction(box.tenant, write=True) as rows:
        rows.remove_document(doc.id)


def burn_alone(box, doc, fingerprint):
    """As it was before siblings were burned together."""
    with box.applier._transaction(box.tenant, write=True) as rows:
        apply_mod._append(
            rows, apply_mod._content_event(rows, str(doc.id)), dom.LedgerEventKind.INCINERATED, NOW - DAY,
            body_ref=None, reason=REASON, approval_id="alone")
        rows.ledger.remove_body(str(doc.id), fingerprint)
        rows.remove_document(doc.id)


# --- what is active ---


def test_sibling_that_is_active_only_in_room_2_stops_request_and_burn(box):
    doc, fingerprint = add(box)
    _demote_doc(box, doc, fingerprint)
    sibling = add_retired(box)
    _corrupt_room2_active(box, sibling.id)
    before = everything(box, fingerprint)
    with pytest.raises(REFUSED, match="^sibling_still_active$"):
        request_burn(box, doc)
    assert everything(box, fingerprint) == before

    box.svc.patch_document(sibling.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    request_burn(box, doc)
    _corrupt_room2_active(box, sibling.id)
    before = everything(box, fingerprint)
    with pytest.raises(REFUSED, match="^sibling_still_active$"):
        burn(box, doc, fingerprint)
    assert everything(box, fingerprint) == before


@pytest.mark.parametrize("gone", [False, True], ids=["archived", "not_in_room_2"])
def test_sibling_that_is_active_only_in_the_ledger_stops_request_and_burn(box, gone):
    doc, fingerprint = add_burnable(box)
    other, _ = add_burnable(box, "another content")
    sibling, _ = add(box)
    if gone:
        remove_from_room2(box, sibling)
    else:
        box.svc.patch_document(sibling.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    before = everything(box, fingerprint)
    for refused in (request_burn, lambda *_: burn(box, doc, fingerprint)):
        with pytest.raises(REFUSED, match="^sibling_still_active$"):
            refused(box, doc)
    assert everything(box, fingerprint) == before
    assert {item.document_id: item.sibling_document_ids for item in box.purger.list_incinerations(box.tenant)} == {
        str(doc.id): ids(doc, sibling), str(other.id): ids(other)}


def test_document_that_the_ledger_does_not_know_is_a_sibling_too(box):
    doc, fingerprint = add_burnable(box)
    unknown = add_unrecorded(box, DocumentStatus.ACTIVE)
    with pytest.raises(REFUSED, match="^sibling_still_active$"):
        burn(box, doc, fingerprint)
    box.svc.patch_document(unknown.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    result = burn(box, doc, fingerprint)
    assert result.incinerated_document_ids == ids(doc, unknown)
    assert (result.bodies_deleted_count, result.room2_documents_deleted_count) == (1, 2)
    assert box.repo.get_document(unknown.id) is None
    event = box.ledger.list_events(box.tenant, document_id=str(unknown.id))[-1]
    assert (event.kind, event.access) == (dom.LedgerEventKind.INCINERATED, dom.access_of(unknown))


def test_active_copy_of_another_tenant_neither_stops_a_burn_nor_is_touched(box):
    other = _fresh_tenant("edge5-other")
    theirs, _ = add(box, tenant_id=other)
    doc, fingerprint = add_burnable(box)
    before = _room2_snapshot(box, other), box.ledger.list_events(other)
    assert burn(box, doc, fingerprint).sibling_document_ids == ids(doc)
    assert (_room2_snapshot(box, other), box.ledger.list_events(other)) == before
    assert _count_bodies_for_fingerprint(box, other, fingerprint) == 1
    assert box.repo.get_document(theirs.id).status is DocumentStatus.ACTIVE


# --- documents that hold something else now ---


def test_body_of_an_earlier_version_is_burned_and_the_document_stays(box):
    doc, fingerprint = add_burnable(box)
    newer, newer_fingerprint = add(box, "a later version")
    with box.applier._transaction(box.tenant, write=True) as rows:
        rows.ledger.add_body(KnowledgeBody(
            tenant_id=box.tenant, document_id=str(newer.id), content_fingerprint=fingerprint, body_ref="body:old",
            source_type="mcp_memory", raw_content=TEXT, recorded_at=NOW))
    result = burn(box, doc, fingerprint)
    assert result.incinerated_document_ids == ids(doc, newer)
    assert (result.bodies_deleted_count, result.room2_documents_deleted_count) == (2, 1)
    assert _count_bodies_for_fingerprint(box, box.tenant, fingerprint) == 0
    assert box.repo.get_document(newer.id).status is DocumentStatus.ACTIVE
    assert box.ledger.get_body(box.tenant, str(newer.id), newer_fingerprint) is not None
    record, = dom.rebuild_room2_state(box.ledger.list_events(box.tenant)).records
    assert (record.document_id, record.status) == (str(newer.id), dom.Room2Status.ACTIVE)


def test_sibling_that_was_edited_outside_the_ledger_stops_the_burn(box):
    doc, fingerprint = add_burnable(box)
    sibling = add_retired(box)
    if box.backend == "memory":
        box.repo._docs[sibling.id] = box.repo._docs[sibling.id].model_copy(update={"raw_content": "edited"})
    else:
        box.admin.execute("UPDATE documents SET raw_content = 'edited' WHERE id = %s", (sibling.id,))
    before = everything(box, fingerprint)
    with pytest.raises(REFUSED, match="^sibling_content_changed$"):
        burn(box, doc, fingerprint)
    assert everything(box, fingerprint) == before


# --- what an earlier burn left behind ---


def test_rest_of_a_burned_content_is_burned_with_a_new_approval(box):
    doc, fingerprint = add_burnable(box)
    recorded, unrecorded = add_retired(box), add_unrecorded(box, DocumentStatus.ARCHIVED)
    burn_alone(box, doc, fingerprint)
    first, = box.purger.list_tombstones(box.tenant)
    assert box.purger.list_incinerations(box.tenant) == ()
    before = everything(box, fingerprint)
    with pytest.raises(REFUSED, match="^approval_consumed$"):
        burn(box, doc, fingerprint, approval_id="alone")
    with pytest.raises(BatchConflictError, match="^sibling_documents_mismatch$"):
        burn(box, doc, fingerprint, expected_sibling_document_ids=ids(recorded, unrecorded))
    assert everything(box, fingerprint) == before

    result = burn(box, doc, fingerprint, approval_id=f"rest-{box.tenant}", expected_reason=f" {REASON} ",
                  expected_sibling_document_ids=ids(doc, recorded, unrecorded))
    assert result.incinerated_document_ids == ids(recorded, unrecorded)
    assert (result.body_deleted, result.room2_document_deleted) == (False, False)
    assert (result.bodies_deleted_count, result.room2_documents_deleted_count) == (1, 2)
    assert result.tombstone == first  # what the ledger says about this document did not change
    assert burned_documents(box) == list(ids(doc, recorded, unrecorded))
    assert [box.repo.get_document(rest.id) for rest in (recorded, unrecorded)] == [None, None]
    assert _count_bodies_for_fingerprint(box, box.tenant, fingerprint) == 0
    with pytest.raises(REFUSED, match="^content_incinerated$"):
        burn(box, doc, fingerprint)


def test_failure_while_the_rest_is_burned_brings_everything_back(box, monkeypatch):
    doc, fingerprint = add_burnable(box)
    rest = add_retired(box), add_retired(box)
    burn_alone(box, doc, fingerprint)
    fail_on_second_call(monkeypatch, rows_class(box, apply_mod), "remove_document")
    before = everything(box, fingerprint)
    with pytest.raises(RuntimeError, match="late failure"):
        burn(box, doc, fingerprint)
    monkeypatch.undo()
    assert everything(box, fingerprint) == before
    assert burn(box, doc, fingerprint).incinerated_document_ids == ids(*rest)


def test_sibling_with_nothing_left_does_not_reopen_a_burned_content(box):
    doc, fingerprint = add_burnable(box)
    synced = add_retired(box, source_type="local_sync")
    remove_from_room2(box, synced)
    burn_alone(box, doc, fingerprint)
    with pytest.raises(REFUSED, match="^content_incinerated$"):
        burn(box, doc, fingerprint)


# --- all or nothing ---


def rows_class(box, module):
    return module._MemoryRows if box.backend == "memory" else module._PostgresRows


def fail_on_second_call(monkeypatch, owner, name):
    original, calls = getattr(owner, name), []

    def wrapped(*args):
        calls.append(args)
        if len(calls) == 2:
            raise RuntimeError("late failure")
        return original(*args)

    monkeypatch.setattr(owner, name, wrapped)


@pytest.mark.parametrize("module,name", [
    (ledger_mod, "add_event"), (ledger_mod, "remove_body"), (apply_mod, "remove_document")],
    ids=["event", "body", "room_2"])
def test_failure_at_the_second_sibling_brings_events_bodies_and_documents_back(box, monkeypatch, module, name):
    doc, fingerprint = add_burnable(box)
    sibling = add_retired(box)
    before = everything(box, fingerprint)
    fail_on_second_call(monkeypatch, rows_class(box, module), name)
    with pytest.raises(RuntimeError, match="late failure"):
        burn(box, doc, fingerprint, approval_id=f"retry-{box.tenant}")
    monkeypatch.undo()
    assert everything(box, fingerprint) == before
    assert before[2] == 2 and _chunk_count(box, sibling.id) > 0
    # Nothing was written, so the approval was not used either.
    assert burn(box, doc, fingerprint, approval_id=f"retry-{box.tenant}").incinerated_document_ids == ids(doc, sibling)


def test_approval_that_burned_siblings_burns_nothing_else(box):
    doc, fingerprint = add_burnable(box)
    add_retired(box)
    other, other_fingerprint = add_burnable(box, "another content")
    burn(box, doc, fingerprint, approval_id=f"once-{box.tenant}")
    before = everything(box, other_fingerprint)
    for target, content, code in ((other, other_fingerprint, "approval_consumed"),
                                  (doc, fingerprint, "content_incinerated")):
        with pytest.raises(REFUSED, match=f"^{code}$"):
            burn(box, target, content, approval_id=f"once-{box.tenant}")
    assert everything(box, other_fingerprint) == before


# --- HTTP ---


@pytest.fixture
def web(request):
    stack = _open_stack("memory", request)
    stack.tenant = _fresh_tenant("edge5-web")
    app = _build_memory_web_app(stack.tenant, applier=stack.applier, purger=stack.purger)
    stack.send, stack.auth, stack.client = app.send, app.auth, app.client
    return stack


def seen(doc, fingerprint, **changes):
    return {"expected_content_fingerprint": fingerprint, "expected_sibling_document_ids": [str(doc.id)],
            "reason": REASON} | changes


@pytest.mark.parametrize("document_id", ["not-a-uuid", "%00", "%20", "a'%20OR%20'1'='1", str(uuid4())])
def test_unknown_document_id_is_a_conflict_and_changes_nothing(web, document_id):
    doc, fingerprint = add_burnable(web)
    before = everything(web, fingerprint)
    for path, body in ((_request_path(document_id), {"reason": REASON}),
                       (_execute_path(document_id), seen(doc, fingerprint))):
        response = web.send("POST", path, body=body)
        assert (response.status_code, response.json().get("reasons")) == (409, ["document_not_in_ledger"])
    assert everything(web, fingerprint) == before


def test_reason_is_limited_to_500_characters(web):
    doc, fingerprint = add(web)
    _demote_doc(web, doc, fingerprint, owner_id=OWNER)
    assert web.send("POST", _request_path(doc.id), body={"reason": "x" * 501}).status_code == 422
    assert web.send("POST", _execute_path(doc.id), body=seen(doc, fingerprint, reason="x" * 501)).status_code == 422
    assert web.send("POST", _request_path(doc.id), body={"reason": "x" * 500}).status_code == 200


@pytest.mark.parametrize("headers", [
    [("Referer", URL.replace("https", "http") + "/")],
    [("Referer", URL + ":8443/")],
    [("Referer", URL + "/"), ("Referer", URL + "/")],
    [("Origin", URL), ("Origin", URL)],
    [("Origin", URL), ("Referer", URL + "/"), ("Referer", "https://evil.example/")],
], ids=["other_scheme", "other_port", "two_referers", "two_origins", "second_referer_is_foreign"])
def test_cross_site_request_never_reaches_the_ledger(web, headers):
    doc, fingerprint = add_burnable(web)
    before = everything(web, fingerprint)
    session = ("Authorization", f"Bearer {web.auth.open_manage_session(OWNER).session}")
    for path, body in ((_request_path(doc.id), {"reason": REASON}), (_execute_path(doc.id), seen(doc, fingerprint))):
        assert web.client.post(path, json=body, headers=[session, *headers]).status_code == 403
    assert everything(web, fingerprint) == before


def test_lists_and_results_show_no_content_and_no_title(web):
    now = datetime.now(UTC)
    doc, fingerprint = add(web, title="TITLE_CANARY")
    sibling = add_retired(web, title="TITLE_CANARY")
    _demote_doc(web, doc, fingerprint, owner_id=OWNER)
    web.purger.request_incineration(str(doc.id), tenant_id=web.tenant, reason=REASON, now=now - 31 * DAY)
    responses = [
        web.send("GET", INCINERATIONS_PATH),
        web.send("POST", _execute_path(doc.id), body=seen(
            doc, fingerprint, expected_sibling_document_ids=list(ids(doc, sibling)))),
        web.send("GET", TOMBSTONES_PATH)]
    assert [response.status_code for response in responses] == [200] * 3
    for response in responses:
        assert "CANARY" not in response.text and "raw_content" not in response.text
    tombstones = responses[-1].json()["tombstones"]
    assert [set(tombstone) for tombstone in tombstones] == [
        {"document_id", "content_fingerprint", "reason", "incinerated_at", "approval_id"}] * 2
