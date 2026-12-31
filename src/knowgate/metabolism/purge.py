"""Room 3: burns the content of a demoted document, 30 days after the request and with an approval of its own.

The rules are in _Purger. A burn takes the content from every document of the tenant that shares its fingerprint, and
is refused while one of them is active. One transaction adds an `incinerated` event for each, deletes the bodies and
removes the documents from room 2, so a burn happens completely or not at all. The events stay as tombstones:
fingerprint, reason, time and approval. An approval works once, because the ledger keeps its id.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from knowgate.domain.metabolism import (
    Count,
    Digest,
    DistinctNames,
    HalfLifePolicy,
    IncinerationApproval,
    IncinerationTombstone,
    LedgerEvent,
    LedgerEventKind,
    MetabolismForbiddenTransition,
    Moment,
    Name,
    Room2Record,
    Room2Status,
    Room3Status,
    Text,
    access_of,
    authorize_incineration,
    fingerprint_content,
    rebuild_room2_state,
)
from knowgate.domain.models import DocumentRecord, DocumentStatus
from knowgate.metabolism.apply import (
    BatchConflictError,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
    _append,
    _content_event,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
    resolve_metabolism_mode,
)

if TYPE_CHECKING:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository


INCINERATION_SCOPE_NOTICE = (
    "동일 지문의 원장 원문과 Room 2 문서만 삭제됩니다. "
    "이어쓰기로 다른 메모에 포함된 문구, GitHub 기록, DB 백업, 질의 기록은 삭제되지 않습니다.")


class _Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, revalidate_instances="always")


class IncinerationGraceReceipt(_Value):
    tenant_id: Name
    document_id: Name
    content_fingerprint: Digest
    requested_at: Moment
    eligible_at: Moment
    ledger_event_id: Name
    room3_status: Literal[Room3Status.GRACE_PENDING] = Room3Status.GRACE_PENDING
    reason: Text
    sibling_document_ids: DistinctNames  # all that share the content, this one included
    scope_notice: Text = INCINERATION_SCOPE_NOTICE


class IncinerationResult(_Value):
    tenant_id: Name
    document_id: Name
    content_fingerprint: Digest
    ledger_event_id: Name
    tombstone: IncinerationTombstone
    body_deleted: bool  # False if the ledger never held the text, as for a synced file
    room2_document_deleted: bool
    room2_chunks_deleted: Count  # of all siblings
    incinerated_at: Moment
    sibling_document_ids: DistinctNames
    incinerated_document_ids: tuple[Name, ...]  # without those that were burned before
    ledger_event_ids: tuple[Name, ...]
    bodies_deleted_count: Count
    room2_documents_deleted_count: Count
    remaining_bodies_count: Literal[0] = 0


@runtime_checkable
class MetabolismPurgerPort(Protocol):
    """While the mode is off, nothing is read or written. Only `propose` requests or burns; anything else is refused
    with MetabolismForbiddenTransition and changes nothing."""

    @property
    def mode(self) -> MetabolismMode: ...

    def request_incineration(
        self, document_id: str, *, tenant_id: str, reason: str, now: datetime | None = None,
    ) -> IncinerationGraceReceipt:
        """Start the grace period of a demoted document. A second request is refused, so it cannot move the date.
        So is one while a document with the same content is active."""

    def list_incinerations(self, tenant_id: str) -> tuple[IncinerationGraceReceipt, ...]:
        """The requests that were not carried out yet, with the siblings of now."""

    def execute_incineration(
        self, document_id: str, approval: IncinerationApproval | None, *, tenant_id: str, owner_id: str,
        expected_content_fingerprint: str | None = None, expected_sibling_document_ids: Sequence[str] | None = None,
        expected_reason: str | None = None, now: datetime | None = None,
    ) -> IncinerationResult:
        """Burn it for good, with all its siblings. tenant_id and owner_id come from the authenticated session.

        What the owner saw is given as expected_*; if one of them is no longer so, BatchConflictError. A document that
        was burned already can be given again to burn siblings that were left behind."""

    def list_tombstones(self, tenant_id: str) -> tuple[IncinerationTombstone, ...]: ...


@dataclass(frozen=True)
class _Siblings:
    """The documents of one tenant that share one content, with what is left of it."""

    document_ids: tuple[str, ...]
    burned: frozenset[str]  # have their `incinerated` event
    bodies: frozenset[str]  # have a body in the ledger, maybe of an earlier version
    documents: dict[str, DocumentRecord]  # hold the content in room 2
    active: frozenset[str]  # in the ledger or in room 2
    changed: frozenset[str]  # hold something else in room 2 than the ledger says

    def refuse_unless_burnable(self, document_id: str) -> None:
        for found, problem in ((self.active, "still_active"), (self.changed, "content_changed")):
            if found:
                raise MetabolismForbiddenTransition(f"{'document' if document_id in found else 'sibling'}_{problem}")


def _records(events: Sequence[LedgerEvent]) -> dict[str, Room2Record]:
    """Also those whose content was burned, which rebuild_room2_state leaves out."""
    return {record.document_id: record for record in rebuild_room2_state(
        [event for event in events if event.kind is not LedgerEventKind.INCINERATED]).records}


def _record(records: Mapping[str, Room2Record], events: Sequence[LedgerEvent], document_id: str) -> Room2Record:
    if document_id not in records:
        known = any(event.document_id == document_id for event in events)
        raise MetabolismForbiddenTransition("content_incinerated" if known else "document_not_in_ledger")
    return records[document_id]


def _request_event(events: Sequence[LedgerEvent], record: Room2Record) -> LedgerEvent | None:
    """The request that started the current grace period."""
    if record.room3_status is None:
        return None
    return next(event for event in reversed(events)
                if event.document_id == record.document_id and event.kind is LedgerEventKind.INCINERATION_REQUESTED)


def _uuids(document_ids: Iterable[str]) -> list[UUID]:
    found = []
    for document_id in document_ids:
        with suppress(ValueError):  # an id that room 2 cannot hold
            found.append(UUID(document_id))
    return found


def _find_siblings(
    rows: Any, events: Sequence[LedgerEvent], records: Mapping[str, Room2Record], fingerprints: Collection[str], *,
    lock: bool,
) -> dict[str, _Siblings]:
    """By fingerprint. Room 2 is searched by content too: a rebuild removes every document that holds burned content,
    also one that the ledger does not know."""
    recorded, bodies = ({fingerprint: set() for fingerprint in fingerprints} for _ in range(2))
    for record in records.values():
        if record.content_fingerprint in recorded:
            recorded[record.content_fingerprint].add(record.document_id)
    for document_id, fingerprint in rows.ledger.body_owners(fingerprints):
        bodies[fingerprint].add(document_id)
    stored = {}
    for doc in rows.documents_holding(fingerprints, _uuids(set().union(*recorded.values(), *bodies.values())), lock=lock):
        record = records.get(str(doc.id))
        stored[str(doc.id)] = doc, fingerprint_content(doc.raw_content) if doc.raw_content is not None else (
            record and record.content_fingerprint)
    siblings = {}
    for fingerprint in fingerprints:
        documents = {document_id: doc for document_id, (doc, holds) in stored.items() if holds == fingerprint}
        siblings[fingerprint] = _Siblings(
            document_ids=tuple(sorted({*recorded[fingerprint], *bodies[fingerprint], *documents})),
            burned=frozenset(event.document_id for event in events if event.kind is LedgerEventKind.INCINERATED
                             and event.content_fingerprint == fingerprint),
            bodies=frozenset(bodies[fingerprint]), documents=documents,
            active=frozenset(
                {document_id for document_id in recorded[fingerprint]
                 if records[document_id].status is Room2Status.ACTIVE}
                | {document_id for document_id, doc in documents.items() if doc.status is DocumentStatus.ACTIVE}),
            changed=frozenset(recorded[fingerprint] & stored.keys() - documents.keys()))
    return siblings


class _Purger:
    def __init__(
        self, mode: MetabolismMode | str | None, policy: HalfLifePolicy | None,
        transaction: Callable[..., AbstractContextManager[Any]],
    ) -> None:
        self._mode, self._policy = resolve_metabolism_mode(mode), policy or HalfLifePolicy()
        self._transaction = transaction  # the one of a batch: documents and ledger, all or nothing

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def _require_propose(self) -> None:
        if self._mode is not MetabolismMode.PROPOSE:
            raise MetabolismForbiddenTransition("metabolism_off" if self._mode is MetabolismMode.OFF else "observe_only")

    def _receipt(self, event: LedgerEvent, siblings: _Siblings) -> IncinerationGraceReceipt:
        return IncinerationGraceReceipt(
            tenant_id=event.access.tenant_id, document_id=event.document_id,
            content_fingerprint=event.content_fingerprint, requested_at=event.occurred_at,
            eligible_at=event.occurred_at + self._policy.incineration_grace_period, ledger_event_id=event.event_id,
            reason=event.reason, sibling_document_ids=siblings.document_ids)

    def list_incinerations(self, tenant_id: str) -> tuple[IncinerationGraceReceipt, ...]:
        if self._mode is MetabolismMode.OFF:
            return ()
        with self._transaction(tenant_id) as rows:
            events = rows.ledger.events(None)
            requests = [request for record in rebuild_room2_state(events).records
                        if (request := _request_event(events, record))]
            if not requests:
                return ()
            siblings = _find_siblings(
                rows, events, _records(events), {request.content_fingerprint for request in requests}, lock=False)
            return tuple(self._receipt(request, siblings[request.content_fingerprint]) for request in requests)

    def request_incineration(
        self, document_id: str, *, tenant_id: str, reason: str, now: datetime | None = None,
    ) -> IncinerationGraceReceipt:
        self._require_propose()
        now = now or datetime.now(UTC)
        with self._transaction(tenant_id, write=True) as rows:
            events = rows.ledger.events(None)
            records = _records(events)
            record = _record(records, events, document_id)
            fingerprint = record.content_fingerprint
            if fingerprint in rebuild_room2_state(events).incinerated_fingerprints:
                raise MetabolismForbiddenTransition("content_incinerated")
            siblings = _find_siblings(rows, events, records, {fingerprint}, lock=True)[fingerprint]
            siblings.refuse_unless_burnable(document_id)
            if record.room3_status is not None:
                raise MetabolismForbiddenTransition("grace_period_already_started")
            return self._receipt(_append(
                rows, _content_event(rows, document_id), LedgerEventKind.INCINERATION_REQUESTED, now, reason=reason,
            ), siblings)

    def execute_incineration(
        self, document_id: str, approval: IncinerationApproval | None, *, tenant_id: str, owner_id: str,
        expected_content_fingerprint: str | None = None, expected_sibling_document_ids: Sequence[str] | None = None,
        expected_reason: str | None = None, now: datetime | None = None,
    ) -> IncinerationResult:
        self._require_propose()
        now = now or datetime.now(UTC)
        with self._transaction(tenant_id, write=True) as rows:
            events = rows.ledger.events(None)
            records = _records(events)
            record = _record(records, events, document_id)
            fingerprint = record.content_fingerprint
            siblings = _find_siblings(rows, events, records, {fingerprint}, lock=True)[fingerprint]
            unburned = [sibling for sibling in siblings.document_ids if sibling not in siblings.burned]
            if fingerprint in rebuild_room2_state(events).incinerated_fingerprints and not any(
                    sibling in siblings.bodies or sibling in siblings.documents for sibling in unburned):
                raise MetabolismForbiddenTransition("content_incinerated")
            siblings.refuse_unless_burnable(document_id)

            request = _request_event(events, record)
            if differs := [code for code, wrong in (
                ("content_fingerprint_mismatch", expected_content_fingerprint not in (None, fingerprint)),
                ("sibling_documents_mismatch", expected_sibling_document_ids is not None
                 and set(expected_sibling_document_ids) != set(siblings.document_ids)),
                ("reason_mismatch", expected_reason is not None and request is not None
                 and expected_reason.strip() != request.reason),
            ) if wrong]:
                raise BatchConflictError(*differs)
            granted = authorize_incineration(
                record, approval, owner_id=owner_id, now=now, policy=self._policy).tombstone
            if any(event.approval_id == granted.approval_id for event in events):
                raise MetabolismForbiddenTransition("approval_consumed")

            about = {event.document_id: event for event in events if event.content_fingerprint == fingerprint}
            burned = {}
            for sibling in unburned:  # first, because the database deletes a body only after its event
                source = about.get(sibling)
                if source is None:  # the ledger does not know that this document holds the content
                    source, doc = about[document_id], siblings.documents.get(sibling)
                    source = source.model_copy(update={
                        "document_id": sibling, "access": access_of(doc) if doc else source.access})
                burned[sibling] = _append(
                    rows, source, LedgerEventKind.INCINERATED, granted.incinerated_at, body_ref=None,
                    reason=granted.reason, approval_id=granted.approval_id)
            bodies = {sibling for sibling in siblings.document_ids if rows.ledger.remove_body(sibling, fingerprint)}
            if rows.ledger.body_owners({fingerprint}):
                raise RuntimeError("a body could not be deleted")  # never report a burn that did not happen
            chunks = {sibling: rows.remove_document(doc.id) for sibling, doc in siblings.documents.items()}
            removed = {sibling: count for sibling, count in chunks.items() if count is not None}
            own = burned.get(document_id) or next(  # burned before, and only its siblings were left
                event for event in reversed(events) if event.kind is LedgerEventKind.INCINERATED
                and (event.document_id, event.content_fingerprint) == (document_id, fingerprint))
            return IncinerationResult(
                tenant_id=tenant_id, document_id=document_id, content_fingerprint=fingerprint,
                ledger_event_id=own.event_id, tombstone=IncinerationTombstone(
                    document_id=document_id, content_fingerprint=fingerprint, reason=own.reason,
                    incinerated_at=own.occurred_at, approval_id=own.approval_id),
                body_deleted=document_id in bodies, room2_document_deleted=document_id in removed,
                room2_chunks_deleted=sum(removed.values()), incinerated_at=granted.incinerated_at,
                sibling_document_ids=siblings.document_ids, incinerated_document_ids=tuple(burned),
                ledger_event_ids=tuple(event.event_id for event in burned.values()),
                bodies_deleted_count=len(bodies), room2_documents_deleted_count=len(removed))

    def list_tombstones(self, tenant_id: str) -> tuple[IncinerationTombstone, ...]:
        if self._mode is MetabolismMode.OFF:
            return ()
        with self._transaction(tenant_id) as rows:
            return rebuild_room2_state(rows.ledger.events(None)).tombstones


class InMemoryMetabolismPurger(_Purger):
    """For tests and a single process."""

    def __init__(
        self, repo: InMemoryKnowledgeRepository, ledger: InMemoryMetabolismLedger, *,
        mode: MetabolismMode | str | None = None, policy: HalfLifePolicy | None = None,
    ) -> None:
        super().__init__(mode, policy, InMemoryMetabolismApplier(repo, ledger, mode=mode)._transaction)


class PostgresMetabolismPurger(_Purger):
    """`ledger` has to use the same database as `repo`."""

    def __init__(
        self, repo: PostgresKnowledgeRepository, ledger: PostgresMetabolismLedger | None = None, *,
        mode: MetabolismMode | str | None = None, policy: HalfLifePolicy | None = None,
    ) -> None:
        super().__init__(mode, policy, PostgresMetabolismApplier(repo, ledger, mode=mode)._transaction)
