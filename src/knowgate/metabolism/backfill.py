"""Fills room 1 with the documents that were saved without the ledger, and records when a task was completed.

`backfill_ledger` only counts unless apply=True. Every event comes from plan_ledger_events, so it has the time of the
document and not of the run, and a second run adds nothing. Each document is a transaction of its own: an interrupted
run keeps what it recorded, and the next one does the rest.

A document whose text is not known and that the ledger has never seen stays out of it. Joining its chunks would give
the fingerprint of a text that nobody wrote.

`backfill_ledger` is how a person confirms an access that is wider than the recorded one, so it records it as it is and
the preview says which documents that are. `complete_document` does not confirm one.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Iterator, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.metabolism import (
    Count,
    Digest,
    KnowledgeKind,
    LedgerEvent,
    LedgerEventKind,
    MetabolismForbiddenTransition,
    Moment,
    Name,
    Room2Record,
    Room2Status,
    access_is_wider,
    access_of,
    fingerprint_content,
    plan_ledger_events,
    replay_document_events,
)
from knowgate.domain.models import DocumentRecord
from knowgate.metabolism.ledger import (
    MetabolismLedgerPort,
    MetabolismMode,
    should_persist_body,
    warn_access_held_back,
)

if TYPE_CHECKING:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository


class BackfillStatus(StrEnum):
    RECORDABLE = "recordable"  # what apply=True would record
    RECORDED = "recorded"
    ALREADY_RECORDED = "already_recorded"
    MISSING_RAW_CONTENT = "missing_raw_content"
    SKIPPED_DEMOTED = "skipped_demoted"  # by an approved batch, or burned


class _Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, revalidate_instances="always")


class BackfillItem(_Value):
    document_id: Name
    workspace_id: Name
    source_type: str
    status: BackfillStatus
    estimated_body_bytes: Count = 0
    events_appended: Count = 0
    reason: str | None = None
    access_is_wider: bool = False  # recording it lets more people in than the ledger does now


class BackfillReport(_Value):
    """recordable_count includes what was recorded, so a preview and the run after it have the same one."""

    mode: MetabolismMode
    tenant_id: Name
    workspace_id: Name | None = None  # None is every workspace of the tenant
    apply: bool
    batch_size: int = Field(ge=1)
    batches_processed: Count = 0
    scanned_documents: Count = 0
    recordable_count: Count = 0
    recorded_count: Count = 0
    already_recorded_count: Count = 0
    missing_raw_content_count: Count = 0
    skipped_demoted_count: Count = 0
    events_appended: Count = 0
    bodies_stored: Count = 0
    estimated_body_bytes: Count = 0
    access_is_wider_count: Count = 0  # of the recordable ones
    items: tuple[BackfillItem, ...] = ()


class CompletionResult(_Value):
    tenant_id: Name
    document_id: Name
    completed_at: Moment
    event_id: Name | None = None  # None if this time was recorded before
    appended: bool
    knowledge_kind: KnowledgeKind
    content_fingerprint: Digest


def backfill_ledger(
    repo: InMemoryKnowledgeRepository | PostgresKnowledgeRepository, ledger: MetabolismLedgerPort, *,
    tenant_id: str, workspace_id: str | None = None, apply: bool = False, batch_size: int = 50,
) -> BackfillReport:
    if ledger.mode is MetabolismMode.OFF:
        raise MetabolismForbiddenTransition("mode_off")
    scope = {"mode": ledger.mode, "tenant_id": tenant_id, "workspace_id": workspace_id, "apply": apply,
             "batch_size": batch_size}
    BackfillReport(**scope)  # refuses bad arguments before anything is read

    # Read before the documents, so that _record notices every save that came after a document was read.
    events = ledger.list_events(tenant_id)
    burned = {event.content_fingerprint for event in events if event.kind is LedgerEventKind.INCINERATED}
    known: defaultdict[str, list[LedgerEvent]] = defaultdict(list)
    for event in events:
        known[event.document_id].append(event)

    batches = bodies_stored = 0
    items: list[BackfillItem] = []
    for page in _pages(repo, tenant_id, workspace_id, batch_size):
        batches += 1
        for doc in page:
            existing = tuple(known[str(doc.id)])
            status, reason = _classify(doc, existing)
            appended: tuple[LedgerEvent, ...] = ()
            wider = status is BackfillStatus.RECORDABLE and _confirms_wider(doc, existing)
            new_body = status is BackfillStatus.RECORDABLE and _is_new_body(doc, burned, ledger)
            if apply and status is BackfillStatus.RECORDABLE:
                appended = _record(doc, existing, ledger)
                if appended:
                    status = BackfillStatus.RECORDED
                    new_body = new_body and appended[-1].body_ref is not None  # None if burned since the start
                else:
                    status, reason, new_body = BackfillStatus.ALREADY_RECORDED, "recorded_during_run", False
                    wider = False
                bodies_stored += new_body
            items.append(BackfillItem(
                document_id=str(doc.id), workspace_id=doc.workspace_id, source_type=doc.source_type, status=status,
                estimated_body_bytes=len(doc.raw_content.encode("utf-8")) if new_body else 0,
                events_appended=len(appended), reason=reason, access_is_wider=wider))
    counts = Counter(item.status for item in items)
    return BackfillReport(
        **scope, batches_processed=batches, scanned_documents=len(items),
        recordable_count=counts[BackfillStatus.RECORDABLE] + counts[BackfillStatus.RECORDED],
        recorded_count=counts[BackfillStatus.RECORDED],
        already_recorded_count=counts[BackfillStatus.ALREADY_RECORDED],
        missing_raw_content_count=counts[BackfillStatus.MISSING_RAW_CONTENT],
        skipped_demoted_count=counts[BackfillStatus.SKIPPED_DEMOTED],
        events_appended=sum(item.events_appended for item in items), bodies_stored=bodies_stored,
        estimated_body_bytes=sum(item.estimated_body_bytes for item in items),
        access_is_wider_count=sum(item.access_is_wider for item in items), items=tuple(items))


def complete_document(
    repo: InMemoryKnowledgeRepository | PostgresKnowledgeRepository, ledger: MetabolismLedgerPort, *,
    tenant_id: str, document_id: UUID | str, completed_at: datetime | None = None,
) -> CompletionResult:
    """Record that the task of a document is done, which starts the grace period before it may be composted."""
    if ledger.mode is MetabolismMode.OFF:
        raise MetabolismForbiddenTransition("mode_off")
    done_at = completed_at or datetime.now(UTC)
    if done_at.utcoffset() is None:
        raise ValueError("completed_at needs a time zone")
    done_at = done_at.astimezone(UTC)
    doc = repo.get_document(document_id if isinstance(document_id, UUID) else UUID(document_id))
    if doc is None or doc.tenant_id != tenant_id:  # the same answer: that another tenant has it is not told
        raise MetabolismForbiddenTransition("document_not_found")
    if not should_persist_body(doc.source_type):
        raise MetabolismForbiddenTransition("source_not_supported")
    if doc.metabolism_status is not None:
        raise MetabolismForbiddenTransition("document_demoted")

    current: Room2Record | None = None
    held_back = False

    def plan(
        existing: tuple[LedgerEvent, ...], next_sequence: int, doc: DocumentRecord | None,
    ) -> Sequence[LedgerEvent]:
        nonlocal current, held_back
        if doc is None:
            raise MetabolismForbiddenTransition("document_not_found")
        if doc.metabolism_status is not None:
            raise MetabolismForbiddenTransition("document_demoted")
        if not existing:
            raise MetabolismForbiddenTransition("document_not_recorded")
        if refusal := _refusal(existing):
            raise MetabolismForbiddenTransition(refusal)
        current = replay_document_events(existing)
        if doc.raw_content is not None and fingerprint_content(doc.raw_content) != current.content_fingerprint:
            # The ledger missed a save. A completion must not record content.
            raise MetabolismForbiddenTransition("content_differs_from_ledger")
        held_back = access_is_wider(current.access, access_of(doc))
        return plan_ledger_events(doc, existing, completed_at=done_at, next_sequence=next_sequence, requested=())

    appended = ledger.append_planned(doc, plan, reread=True)
    if held_back:
        warn_access_held_back(str(doc.id))
    return CompletionResult(
        tenant_id=tenant_id, document_id=str(doc.id), completed_at=done_at,
        event_id=appended[-1].event_id if appended else None, appended=bool(appended),
        knowledge_kind=current.knowledge_kind, content_fingerprint=current.content_fingerprint)


def _refusal(existing: Sequence[LedgerEvent]) -> str | None:
    """Why nothing may be added to a document that the ledger knows."""
    record = replay_document_events(existing)
    if record is None:
        return "content_incinerated"
    return "document_demoted" if record.status is not Room2Status.ACTIVE and not record.retired else None


def _classify(doc: DocumentRecord, existing: tuple[LedgerEvent, ...]) -> tuple[BackfillStatus, str | None]:
    if doc.metabolism_status is not None:
        return BackfillStatus.SKIPPED_DEMOTED, "document_demoted"
    if existing and (refusal := _refusal(existing)):
        return BackfillStatus.SKIPPED_DEMOTED, refusal
    if not existing and doc.raw_content is None:
        return BackfillStatus.MISSING_RAW_CONTENT, "raw_content_not_stored"
    if plan_ledger_events(doc, existing):
        return BackfillStatus.RECORDABLE, None
    if doc.raw_content is not None and any(
            event.kind is LedgerEventKind.INCINERATED
            and event.content_fingerprint == fingerprint_content(doc.raw_content) for event in existing):
        return BackfillStatus.SKIPPED_DEMOTED, "content_incinerated"  # an earlier version, which came back
    return BackfillStatus.ALREADY_RECORDED, None


def _confirms_wider(doc: DocumentRecord, existing: tuple[LedgerEvent, ...]) -> bool:
    return plan_ledger_events(doc, existing) != plan_ledger_events(doc, existing, requested=())


def _is_new_body(doc: DocumentRecord, burned: Collection[str], ledger: MetabolismLedgerPort) -> bool:
    if doc.raw_content is None or not should_persist_body(doc.source_type):
        return False
    fingerprint = fingerprint_content(doc.raw_content)
    return fingerprint not in burned and ledger.get_body(doc.tenant_id, str(doc.id), fingerprint) is None


def _record(
    doc: DocumentRecord, known: tuple[LedgerEvent, ...], ledger: MetabolismLedgerPort,
) -> tuple[LedgerEvent, ...]:
    def plan(existing: tuple[LedgerEvent, ...], next_sequence: int) -> Sequence[LedgerEvent]:
        # A save during the run may have recorded something newer than doc, which must not be overwritten.
        return plan_ledger_events(doc, existing, next_sequence=next_sequence) if existing == known else ()

    return ledger.append_planned(doc, plan)


def _pages(
    repo: InMemoryKnowledgeRepository | PostgresKnowledgeRepository, tenant_id: str, workspace_id: str | None,
    size: int,
) -> Iterator[list[DocumentRecord]]:
    """The documents in the order of their id. No transaction stays open between two pages."""
    after: UUID | None = None
    while page := _page(repo, tenant_id, workspace_id, after, size):
        yield page
        if len(page) < size:
            return
        after = page[-1].id


# `documents` has no row level security, so the statement names the tenant.
_PAGE = """SELECT * FROM public.documents
    WHERE tenant_id = %(tenant)s AND (%(workspace)s::text IS NULL OR workspace_id = %(workspace)s)
      AND (%(after)s::uuid IS NULL OR id > %(after)s)
    ORDER BY id LIMIT %(size)s"""


def _page(
    repo: InMemoryKnowledgeRepository | PostgresKnowledgeRepository, tenant_id: str, workspace_id: str | None,
    after: UUID | None, size: int,
) -> list[DocumentRecord]:
    if isinstance(repo, PostgresKnowledgeRepository):
        with repo._connect() as conn:
            rows = conn.execute(_PAGE, {
                "tenant": tenant_id, "workspace": workspace_id, "after": after, "size": size}).fetchall()
        return [DocumentRecord(**row) for row in rows]
    by_id = {
        doc.id: doc for doc in repo._docs.values()
        if doc.tenant_id == tenant_id and workspace_id in (None, doc.workspace_id) and (after is None or doc.id > after)}
    return [by_id[doc_id] for doc_id in sorted(by_id)[:size]]
