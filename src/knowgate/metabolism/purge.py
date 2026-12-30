"""Room 3: burns the content of one demoted document, 30 days after the request and with an approval of its own.

The rules are in _Purger. One transaction adds the `incinerated` event, deletes the body and removes the document from
room 2, so a burn happens completely or not at all. The event stays as a tombstone: fingerprint, reason, time and
approval. An approval works once, because the ledger keeps its id.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from knowgate.domain.metabolism import (
    Count,
    Digest,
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
    authorize_incineration,
    fingerprint_content,
    rebuild_room2_state,
)
from knowgate.domain.models import DocumentStatus
from knowgate.metabolism.apply import (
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


class IncinerationResult(_Value):
    tenant_id: Name
    document_id: Name
    content_fingerprint: Digest
    ledger_event_id: Name
    tombstone: IncinerationTombstone
    body_deleted: bool  # False if the ledger never held the text, as for a synced file
    room2_document_deleted: bool
    room2_chunks_deleted: Count
    incinerated_at: Moment


@runtime_checkable
class MetabolismPurgerPort(Protocol):
    """While the mode is off, nothing is read or written. Only `propose` requests or burns; anything else is refused
    with MetabolismForbiddenTransition and changes nothing."""

    @property
    def mode(self) -> MetabolismMode: ...

    def request_incineration(
        self, document_id: str, *, tenant_id: str, reason: str, now: datetime | None = None,
    ) -> IncinerationGraceReceipt:
        """Start the grace period of a demoted document. A second request is refused, so it cannot move the date."""

    def execute_incineration(
        self, document_id: str, approval: IncinerationApproval | None, *, tenant_id: str, owner_id: str,
        now: datetime | None = None,
    ) -> IncinerationResult:
        """Burn it for good. tenant_id and owner_id come from the authenticated session."""

    def list_tombstones(self, tenant_id: str) -> tuple[IncinerationTombstone, ...]: ...


def _demoted_record(events: tuple[LedgerEvent, ...], document_id: str) -> Room2Record:
    state = rebuild_room2_state(events)
    record = next((record for record in state.records if record.document_id == document_id), None)
    if record is None:
        known = any(event.document_id == document_id for event in events)
        raise MetabolismForbiddenTransition("content_incinerated" if known else "document_not_in_ledger")
    if record.status is Room2Status.ACTIVE:
        raise MetabolismForbiddenTransition("document_still_active")
    return record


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

    def request_incineration(
        self, document_id: str, *, tenant_id: str, reason: str, now: datetime | None = None,
    ) -> IncinerationGraceReceipt:
        self._require_propose()
        now = now or datetime.now(UTC)
        with self._transaction(tenant_id, write=True) as rows:
            record = _demoted_record(rows.ledger.events(None), document_id)
            if record.room3_status is not None:
                raise MetabolismForbiddenTransition("grace_period_already_started")
            event = _append(rows, _content_event(rows, document_id), LedgerEventKind.INCINERATION_REQUESTED, now,
                            reason=reason)
            return IncinerationGraceReceipt(
                tenant_id=tenant_id, document_id=document_id, content_fingerprint=event.content_fingerprint,
                requested_at=event.occurred_at, eligible_at=event.occurred_at + self._policy.incineration_grace_period,
                ledger_event_id=event.event_id, reason=event.reason)

    def execute_incineration(
        self, document_id: str, approval: IncinerationApproval | None, *, tenant_id: str, owner_id: str,
        now: datetime | None = None,
    ) -> IncinerationResult:
        self._require_propose()
        now = now or datetime.now(UTC)
        with self._transaction(tenant_id, write=True) as rows:
            events = rows.ledger.events(None)
            record = _demoted_record(events, document_id)
            tombstone = authorize_incineration(
                record, approval, owner_id=owner_id, now=now, policy=self._policy).tombstone
            if any(event.approval_id == tombstone.approval_id for event in events):
                raise MetabolismForbiddenTransition("approval_consumed")
            try:
                found = rows.documents([UUID(document_id)])
            except ValueError:  # an id that room 2 cannot hold
                found = []
            for doc in found:
                if doc.status is DocumentStatus.ACTIVE:  # somebody brought it back since it was demoted
                    raise MetabolismForbiddenTransition("document_still_active")
                if doc.raw_content is not None and fingerprint_content(doc.raw_content) != record.content_fingerprint:
                    raise MetabolismForbiddenTransition("document_content_changed")

            event = _append(  # first, because the database deletes a body only after this event
                rows, _content_event(rows, document_id), LedgerEventKind.INCINERATED, tombstone.incinerated_at,
                body_ref=None, reason=tombstone.reason, approval_id=tombstone.approval_id)
            body_deleted = rows.ledger.remove_body(document_id, record.content_fingerprint)
            if rows.ledger.body(document_id, record.content_fingerprint) is not None:
                raise RuntimeError("the body could not be deleted")  # never report a burn that did not happen
            chunks = rows.remove_document(found[0].id) if found else None
            return IncinerationResult(
                tenant_id=tenant_id, document_id=document_id, content_fingerprint=record.content_fingerprint,
                ledger_event_id=event.event_id, tombstone=tombstone, body_deleted=body_deleted,
                room2_document_deleted=chunks is not None, room2_chunks_deleted=chunks or 0,
                incinerated_at=tombstone.incinerated_at)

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
