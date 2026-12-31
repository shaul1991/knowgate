"""Rebuilds room 2, the documents that search reads, from the ledger and the bodies of room 1.

`rebuild` only plans unless dry_run=False, which also takes the plan_hash of the plan the caller saw. The rules are in _Rebuilder._plan:
- A document the ledger knows gets its status and access back. One that is gone is made again from its body, but only
  if the caller names it: it may have been deleted on purpose before the ledger was in use. A retired one never is.
- Content that was burned is removed, whatever document holds it.
- A document the ledger does not know is left alone, because nothing says what it should be.

The ledger does not hear of everything that happens to a document. Where room 2 is stricter than the ledger, it stays
so and the item says why: a rebuild must not show a document to people who cannot find it today.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Collection, Sequence
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, NamedTuple, Protocol, runtime_checkable
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from knowgate.domain.metabolism import (
    AccessEnvelope,
    AclViolationError,
    Count,
    Digest,
    IncinerationTombstone,
    MetabolismForbiddenTransition,
    Moment,
    Name,
    RebuiltRoom2State,
    Room2Record,
    Room2Status,
    Text,
    fingerprint_content,
    rebuild_room2_state,
)
from knowgate.domain.models import (
    ChunkRecord,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.domain.ports import ConnectorPort, EmbeddingPort
from knowgate.metabolism.apply import (
    _CONTENT_EVENTS,
    BatchConflictError,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
    _access_of,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    KnowledgeBody,
    MetabolismMode,
    PostgresMetabolismLedger,
    resolve_metabolism_mode,
)

if TYPE_CHECKING:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

_MAX_TITLE_CHARS = 120


class RebuildActionKind(StrEnum):
    CREATE = "create"
    UPDATE = "update"
    REMOVE_INCINERATED = "remove_incinerated"
    SKIP_MISSING_BODY = "skip_missing_body"
    UNCHANGED = "unchanged"


class RebuildPlanConflictError(BatchConflictError):
    """The plan is no longer the one the caller saw. Nothing was changed."""


class _Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, revalidate_instances="always")


class RebuildItem(_Value):
    document_id: Name
    content_fingerprint: Digest
    action: RebuildActionKind
    target_status: Room2Status | None = None
    target_access: AccessEnvelope | None = None  # who may read the document afterwards; None for a removal
    reason: Text | None = None


class RebuildReport(_Value):
    """The counts are those of the items, so a dry run counts what it would do. writes_performed counts documents."""

    mode: MetabolismMode
    tenant_id: Name
    dry_run: bool
    db_touched: bool
    writes_performed: Count = 0
    rebuilt_at: Moment
    plan_hash: Digest
    projected_documents: Count = 0
    incinerated_fingerprints: tuple[Digest, ...] = ()
    tombstones: tuple[IncinerationTombstone, ...] = ()
    items: tuple[RebuildItem, ...] = ()
    created_count: Count = 0
    updated_count: Count = 0
    removed_incinerated_count: Count = 0
    skipped_missing_body_count: Count = 0
    unchanged_count: Count = 0


def compute_rebuild_plan_hash(
    *, tenant_id: str, items: Sequence[RebuildItem], incinerated_fingerprints: Collection[str] = (),
    allow_create_document_ids: Collection[str] = (),
) -> Digest:
    """The same for the same plan, whenever it is made and in whatever order its parts come."""
    return fingerprint_content(json.dumps([
        tenant_id, sorted(set(allow_create_document_ids)), sorted(set(incinerated_fingerprints)),
        sorted(item.model_dump_json() for item in items)]))


@runtime_checkable
class Room2RebuilderPort(Protocol):
    @property
    def mode(self) -> MetabolismMode: ...

    def rebuild(
        self, tenant_id: str, *, dry_run: bool = True, now: datetime | None = None,
        allow_create_document_ids: Collection[str] | None = None, expected_plan_hash: str | None = None,
    ) -> RebuildReport:
        """While the mode is off, nothing is read and the report is empty. Only `propose` writes, all or nothing, and
        only the plan whose hash is expected_plan_hash; otherwise RebuildPlanConflictError.
        A second run on the same ledger writes nothing. Without allow_create_document_ids no document is created."""


class _Step(NamedTuple):
    item: RebuildItem
    doc: DocumentRecord | None = None  # as it should be; for a removal, the one to remove


def _widens(current: AccessEnvelope, target: AccessEnvelope) -> bool:
    """Whether target could show the document to somebody who cannot read it with current."""
    if current.workspace_id != target.workspace_id or not set(current.scope_labels) <= set(target.scope_labels):
        return True
    if current.tier is KnowledgeTier.COMPANY:
        return False
    if current.tier is not target.tier:  # also from a group to its owner, who need not be in the group
        return True
    if current.tier is KnowledgeTier.PERSONAL:
        return current.owner_id != target.owner_id
    return not set(target.allowed_roles) <= set(current.allowed_roles)


def _guards(record: Room2Record) -> dict[str, Any]:
    access = record.access
    labels = dict(access.scope_labels)
    if len(labels) != len(access.scope_labels):  # a document keeps one value for a key, so it would lose a condition
        raise AclViolationError("target_repeats_scope_label")
    active = record.status is Room2Status.ACTIVE
    return {
        "status": DocumentStatus.ACTIVE if active else DocumentStatus.ARCHIVED,
        "metabolism_status": None if active or record.retired else record.status.value,
        "workspace_id": access.workspace_id, "tier": access.tier, "owner_id": access.owner_id, "allowed_roles": list(access.allowed_roles),
        "scope_labels": labels}


def _document_from(record: Room2Record, body: KnowledgeBody, now: datetime) -> DocumentRecord:
    """The ledger holds neither the title nor the file name, so both come from what it does hold."""
    first_line = next((text for line in body.raw_content.splitlines() if (text := line.strip("# \t"))), "")
    return DocumentRecord(
        id=UUID(record.document_id), tenant_id=body.tenant_id, title=first_line[:_MAX_TITLE_CHARS] or record.document_id,
        source_type=body.source_type, source_filename=f"metabolism/rebuilt/{record.document_id}.md",
        raw_content=body.raw_content, created_at=now, updated_at=now, **_guards(record))


def _repair(record: Room2Record, doc: DocumentRecord, misaligned: bool) -> _Step:
    def step(action: RebuildActionKind, *reasons: str, wanted: DocumentRecord | None = None) -> _Step:
        return _Step(RebuildItem(
            document_id=record.document_id, content_fingerprint=record.content_fingerprint, action=action,
            target_status=record.status, target_access=_access_of(wanted or doc),
            reason=", ".join(reasons) or None), wanted)

    if doc.raw_content is not None and fingerprint_content(doc.raw_content) != record.content_fingerprint:
        return step(RebuildActionKind.UNCHANGED, "content_differs_from_ledger")
    guards, access, reasons = _guards(record), _access_of(doc), []
    if record.status is Room2Status.ACTIVE and doc.status is not DocumentStatus.ACTIVE and doc.metabolism_status is None:
        guards["status"] = doc.status  # replaced by a newer version, or archived by hand
        reasons.append("not_active_outside_ledger")
    if record.retired and doc.status is not DocumentStatus.ACTIVE:
        guards["status"] = doc.status  # deprecated stays deprecated: purge-archived deletes what is archived
    if access == record.access or _widens(access, record.access):
        guards = {name: guards[name] for name in ("status", "metabolism_status")}
        if access != record.access:
            reasons.append("ledger_access_is_wider")
    wanted = doc.model_copy(update=guards)
    if wanted == doc and not misaligned:
        return step(RebuildActionKind.UNCHANGED, *reasons)
    return step(RebuildActionKind.UPDATE, *reasons, wanted=wanted)


class _Rebuilder:
    def __init__(
        self, mode: MetabolismMode | str | None, connector: ConnectorPort | None, embedder: EmbeddingPort | None,
        transaction: Callable[..., AbstractContextManager[Any]],
    ) -> None:
        self._mode, self._connector, self._embedder = resolve_metabolism_mode(mode), connector, embedder
        self._transaction = transaction  # the one of a batch: documents and ledger, all or nothing

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def rebuild(
        self, tenant_id: str, *, dry_run: bool = True, now: datetime | None = None,
        allow_create_document_ids: Collection[str] | None = None, expected_plan_hash: str | None = None,
    ) -> RebuildReport:
        may_create = frozenset(allow_create_document_ids or ())
        now = now or datetime.now(UTC)
        if self._mode is MetabolismMode.OFF:
            return RebuildReport(
                mode=self._mode, tenant_id=tenant_id, dry_run=dry_run, db_touched=False, rebuilt_at=now,
                plan_hash=compute_rebuild_plan_hash(
                    tenant_id=tenant_id, items=(), allow_create_document_ids=may_create))
        if not dry_run and self._mode is not MetabolismMode.PROPOSE:
            raise MetabolismForbiddenTransition("observe_only")
        if not dry_run and (expected_plan_hash is None or not str(expected_plan_hash).strip()):
            raise ValueError("expected_plan_hash is required to apply a rebuild")
        with self._transaction(tenant_id) as rows:
            state, steps = self._plan(rows, now, may_create, lock=False)
        report = self._report(tenant_id, state, steps, may_create, dry_run, now)
        if not dry_run:
            if report.plan_hash != expected_plan_hash:
                raise RebuildPlanConflictError("plan_hash_mismatch")
            # Embedding can take long and cost money: not while the tenant is locked.
            prepared = {step.doc.id: (step.doc, self._chunks(step.doc)) for step in steps
                        if step.item.action is RebuildActionKind.CREATE}
            with self._transaction(tenant_id, write=True) as rows:
                state, steps = self._plan(rows, now, may_create, lock=True)
                report = self._report(tenant_id, state, steps, may_create, dry_run, now)
                if report.plan_hash != expected_plan_hash:
                    raise RebuildPlanConflictError("plan_hash_mismatch", "ledger_changed_during_rebuild")
                for step in steps:
                    self._write(rows, step, prepared)
        return report

    def _plan(
        self, rows: Any, now: datetime, may_create: frozenset[str], *, lock: bool,
    ) -> tuple[RebuiltRoom2State, list[_Step]]:
        events = rows.ledger.events(None)
        state = rebuild_room2_state(events)
        recorded = {event.document_id: event.content_fingerprint for event in events if event.kind in _CONTENT_EVENTS}
        documents, misaligned, steps = {}, rows.misaligned(), []
        for doc in rows.all_documents(lock=lock):
            holds = recorded.get(str(doc.id)) if doc.raw_content is None else fingerprint_content(doc.raw_content)
            if holds in state.incinerated_fingerprints:
                steps.append(_Step(RebuildItem(
                    document_id=str(doc.id), content_fingerprint=holds, action=RebuildActionKind.REMOVE_INCINERATED,
                    reason="content_incinerated"), doc))
            else:
                documents[str(doc.id)] = doc
        for record in state.records:
            if doc := documents.get(record.document_id):
                steps.append(_repair(record, doc, doc.id in misaligned))
                continue
            body, action, reason = None, RebuildActionKind.UNCHANGED, "retired"
            if not record.retired:
                body = rows.ledger.body(record.document_id, record.content_fingerprint)
                if body is None:
                    action, reason = RebuildActionKind.SKIP_MISSING_BODY, "body_not_in_ledger"
                elif record.document_id in may_create:
                    action, reason = RebuildActionKind.CREATE, None
                else:
                    reason = "create_not_allowed"
            steps.append(_Step(RebuildItem(
                document_id=record.document_id, content_fingerprint=record.content_fingerprint, action=action,
                target_status=record.status, target_access=record.access, reason=reason,
            ), _document_from(record, body, now) if action is RebuildActionKind.CREATE else None))
        return state, steps

    def _chunks(self, doc: DocumentRecord) -> list[ChunkRecord]:
        if self._connector is None or self._embedder is None:
            raise ValueError("making a document again needs a connector and an embedder")
        return self._connector.parse_and_chunk(doc, doc.raw_content, self._embedder)

    @staticmethod
    def _write(rows: Any, step: _Step, prepared: dict[UUID, tuple[DocumentRecord, list[ChunkRecord]]]) -> None:
        action, doc = step.item.action, step.doc
        if action is RebuildActionKind.REMOVE_INCINERATED:
            rows.remove_document(doc.id)
        elif action is RebuildActionKind.UPDATE:
            rows.update_guards(doc)
        elif action is RebuildActionKind.CREATE:
            planned, chunks = prepared.get(doc.id, (None, []))
            if planned != doc:  # the plan hash does not cover everything, such as the source type of the body
                raise BatchConflictError("ledger_changed_during_rebuild")
            rows.add_document(doc, chunks)
            if doc.metabolism_status is not None:  # adding a document does not store this field
                rows.update_guards(doc)

    def _report(
        self, tenant_id: str, state: RebuiltRoom2State, steps: list[_Step], may_create: frozenset[str],
        dry_run: bool, now: datetime,
    ) -> RebuildReport:
        items = tuple(step.item for step in steps)
        counts = Counter(item.action for item in items)
        written = (RebuildActionKind.CREATE, RebuildActionKind.UPDATE, RebuildActionKind.REMOVE_INCINERATED)
        return RebuildReport(
            mode=self._mode, tenant_id=tenant_id, dry_run=dry_run, db_touched=True, rebuilt_at=now,
            writes_performed=0 if dry_run else sum(counts[action] for action in written),
            projected_documents=len(state.records), tombstones=state.tombstones, items=items,
            plan_hash=compute_rebuild_plan_hash(
                tenant_id=tenant_id, items=items, incinerated_fingerprints=state.incinerated_fingerprints,
                allow_create_document_ids=may_create),
            incinerated_fingerprints=tuple(sorted(state.incinerated_fingerprints)),
            created_count=counts[RebuildActionKind.CREATE], updated_count=counts[RebuildActionKind.UPDATE],
            removed_incinerated_count=counts[RebuildActionKind.REMOVE_INCINERATED],
            skipped_missing_body_count=counts[RebuildActionKind.SKIP_MISSING_BODY],
            unchanged_count=counts[RebuildActionKind.UNCHANGED])


class InMemoryRoom2Rebuilder(_Rebuilder):
    """For tests and a single process."""

    def __init__(
        self, repo: InMemoryKnowledgeRepository, ledger: InMemoryMetabolismLedger, *,
        mode: MetabolismMode | str | None = None, connector: ConnectorPort | None = None,
        embedder: EmbeddingPort | None = None,
    ) -> None:
        super().__init__(mode, connector, embedder, InMemoryMetabolismApplier(repo, ledger, mode=mode)._transaction)


class PostgresRoom2Rebuilder(_Rebuilder):
    """`ledger` has to use the same database as `repo`."""

    def __init__(
        self, repo: PostgresKnowledgeRepository, ledger: PostgresMetabolismLedger | None = None, *,
        mode: MetabolismMode | str | None = None, connector: ConnectorPort | None = None,
        embedder: EmbeddingPort | None = None,
    ) -> None:
        super().__init__(mode, connector, embedder, PostgresMetabolismApplier(repo, ledger, mode=mode)._transaction)
