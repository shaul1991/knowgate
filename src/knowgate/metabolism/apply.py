"""Applies the proposals an owner approved, as one batch, and undoes a batch with one call.

The rules are in _Applier. The two backends only read and write rows. One transaction covers the documents, the
ledger and the batch, and holds the ledger's lock on the tenant, so a batch happens completely or not at all.

A demoted document is `archived`, which hides it from search, and its metabolism_status says why. Nothing is ever
deleted here: burning needs its own approval and is not a batch action. A document that the ledger does not know is
refused, because nothing then proves that its content is the one that was approved.

An approval is about the status of a document, not about who can read it: an access that is wider than the recorded one
is not recorded here, and no summary may be shown to more people than the ledger lets read its sources.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from copy import copy
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, computed_field

from knowgate.domain.metabolism import (
    AccessEnvelope,
    AclViolationError,
    BatchApproval,
    BatchOutcome,
    CompostSummary,
    Count,
    KnowledgeKind,
    LedgerEvent,
    LedgerEventKind,
    MetabolismAction,
    MetabolismForbiddenTransition,
    MetabolismProposal,
    Moment,
    Name,
    RollbackRateReport,
    Room2Status,
    Text,
    access_is_wider,
    authorize_batch_apply,
    compute_rollback_rate,
    fingerprint_content,
    recordable_access,
    validate_compost_access,
)
from knowgate.domain.models import ChunkRecord, DocumentRecord, DocumentStatus
from knowgate.domain.ports import ConnectorPort, EmbeddingPort
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    KnowledgeBody,
    MetabolismMode,
    PostgresMetabolismLedger,
    resolve_metabolism_mode,
    warn_access_held_back,
)

if TYPE_CHECKING:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

ProposalStatus = Literal["pending", "applied", "rolled_back"]
BatchStatus = Literal["applied", "rolled_back"]
_SUMMARY_SOURCE = "upload"  # unlike a memory or a synced file, no later save looks it up by its name
_ACCESS_COLUMNS = ("workspace_id", "tier", "owner_id", "allowed_roles", "scope_labels")
_CONTENT_EVENTS = frozenset({LedgerEventKind.RECORDED, LedgerEventKind.COMPOST_PROMOTED})


class BatchConflictError(RuntimeError):
    """The documents or the batch are not in the state this call expects. Nothing was changed."""

    def __init__(self, *reasons: str) -> None:
        self.reasons = reasons
        super().__init__(", ".join(reasons))


class _Value(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)


class CompostPromotionSpec(_Value):
    """The document that takes the place of its sources. All of them have to be composted in the same batch."""

    proposal_id: Name  # of one of the sources
    title: Text
    summary: CompostSummary
    knowledge_kind: KnowledgeKind = KnowledgeKind.EVERGREEN
    source_filename: Name = "metabolism/compost.md"


class AppliedItemRecord(_Value):
    proposal_id: Name
    document_id: Name
    action: MetabolismAction
    prior_status: Room2Status
    target_status: Room2Status
    applied_doc_updated_at: Moment  # a document with another time was changed since, and is not rolled back
    promoted_document_id: Name | None = None
    ledger_event_id: Name
    rollback_event_id: Name | None = None


class BatchApplyResult(_Value):
    batch_id: Name
    tenant_id: Name
    approval_id: Name
    owner_id: Name
    policy_version: Name
    status: BatchStatus = "applied"
    batch_version: int = Field(default=1, ge=1)
    applied_count: Count
    rolled_back_count: Count = 0
    applied_at: Moment
    rolled_back_at: Moment | None = None
    items: tuple[AppliedItemRecord, ...]

    @computed_field
    @property
    def promoted_document_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.promoted_document_id for item in self.items if item.promoted_document_id))

    @computed_field
    @property
    def ledger_event_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.ledger_event_id for item in self.items))


class BatchRollbackResult(_Value):
    batch_id: Name
    tenant_id: Name
    owner_id: Name
    status: Literal["rolled_back"] = "rolled_back"
    batch_version: int
    rolled_back_count: Count
    restored_document_ids: tuple[Name, ...]
    deactivated_promoted_ids: tuple[Name, ...] = ()
    ledger_event_ids: tuple[Name, ...]
    rolled_back_at: Moment
    reason: Text


class StagedProposal(_Value):
    proposal: MetabolismProposal
    compost_promotion: CompostPromotionSpec | None = None
    status: ProposalStatus = "pending"


Promotions = Mapping[str, CompostPromotionSpec]


@runtime_checkable
class MetabolismApplierPort(Protocol):
    """While the mode is off, nothing is read or written: reads are empty, apply and rollback are refused."""

    @property
    def mode(self) -> MetabolismMode: ...

    def stage_proposals(
        self, tenant_id: str, proposals: Sequence[MetabolismProposal], *, compost_promotions: Promotions | None = None,
    ) -> tuple[MetabolismProposal, ...]:
        """Put proposals before the owner and return the new ones. One that was staged before stays as it was, also
        after it was applied or rolled back. Only `propose` stages."""

    def list_staged(self, tenant_id: str, *, status: ProposalStatus = "pending") -> tuple[StagedProposal, ...]: ...

    def list_proposals(
        self, tenant_id: str, *, status: ProposalStatus = "pending") -> tuple[MetabolismProposal, ...]: ...

    def apply_batch(
        self, proposals: Sequence[MetabolismProposal], approval: BatchApproval | None, *, tenant_id: str,
        owner_id: str, now: datetime | None = None, batch_id: str | None = None,
        compost_promotions: Promotions | None = None,
    ) -> BatchApplyResult:
        """All proposals or none. An approval works once. A staged summary is used unless another one is given."""

    def rollback_batch(
        self, batch_id: str, *, tenant_id: str, owner_id: str, expected_batch_version: int | None = None,
        reason: str = "owner_rollback", now: datetime | None = None,
    ) -> BatchRollbackResult:
        """Restore every document of the batch and withdraw its summaries. Refused if any of them changed since."""

    def list_batches(self, tenant_id: str) -> tuple[BatchApplyResult, ...]:
        """The newest first."""

    def get_rollback_rate(self, tenant_id: str) -> RollbackRateReport: ...


class _Rows(Protocol):
    """The rows of one tenant inside one transaction. `ledger` holds those of room 1."""

    ledger: Any
    stamp: datetime  # the updated_at of every document written in this transaction

    def documents(self, ids: Sequence[UUID]) -> list[DocumentRecord]: ...
    def documents_holding(
        self, content_fingerprints: Collection[str], ids: Sequence[UUID], *, lock: bool) -> list[DocumentRecord]:
        """The documents with one of these contents, and those with one of these ids."""
    def active_since(self, moment: datetime, filenames: list[str]) -> list[DocumentRecord]: ...
    def set_status(self, document_id: str, status: DocumentStatus, metabolism_status: Room2Status | None) -> None: ...
    def add_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> None: ...
    def all_documents(self, *, lock: bool) -> list[DocumentRecord]: ...
    def misaligned(self) -> set[UUID]:
        """Documents with a chunk that has another status or access than its document. Search looks at the chunk."""
    def update_guards(self, doc: DocumentRecord) -> None:
        """Write the status and the access of doc to the document and all its chunks."""
    def remove_document(self, document_id: UUID) -> int | None:
        """The number of chunks that went with it, or None if there was no such document."""
    def staged(self) -> list[StagedProposal]: ...
    def stage(self, item: StagedProposal) -> bool: ...
    def mark_proposals(self, proposal_ids: list[str], status: ProposalStatus) -> None: ...
    def batches(self) -> list[BatchApplyResult]: ...
    def add_batch(self, batch: BatchApplyResult) -> None: ...
    def close_batch(self, batch: BatchApplyResult) -> None: ...


def _access_of(doc: DocumentRecord) -> AccessEnvelope:
    return AccessEnvelope(
        tenant_id=doc.tenant_id, workspace_id=doc.workspace_id, tier=doc.tier, owner_id=doc.owner_id,
        allowed_roles=tuple(doc.allowed_roles), scope_labels=tuple(doc.scope_labels.items()))


def _load(rows: _Rows, document_ids: Sequence[str]) -> dict[str, DocumentRecord]:
    """The documents, locked until the transaction ends. Raises if one is not there."""
    try:
        found = {str(doc.id): doc for doc in rows.documents([UUID(document_id) for document_id in document_ids])}
    except ValueError:
        found = {}
    if not found.keys() >= set(document_ids):
        raise BatchConflictError("document_not_found")
    return found


def _content_event(rows: _Rows, document_id: str) -> LedgerEvent:
    """The event that says what the document holds now."""
    for event in reversed(rows.ledger.events(document_id)):
        if event.kind in _CONTENT_EVENTS:
            return event
    raise BatchConflictError("document_not_in_ledger")


def _append(rows: _Rows, about: LedgerEvent, kind: LedgerEventKind, now: datetime, **values: Any) -> LedgerEvent:
    event = LedgerEvent(**{
        "document_id": about.document_id, "content_fingerprint": about.content_fingerprint, "body_ref": about.body_ref,
        "knowledge_kind": about.knowledge_kind, "access": about.access, "event_id": uuid4().hex,
        "sequence": rows.ledger.last_sequence() + 1, "kind": kind, "occurred_at": now} | values)
    rows.ledger.add_event(event)
    return event


def _check_promotions(proposals: Sequence[MetabolismProposal], promotions: Promotions) -> None:
    """Every composted document is a source of exactly one summary, and a summary has no other sources."""
    composted = {proposal.proposal_id: proposal.document_id for proposal in proposals
                 if proposal.recommended_action is MetabolismAction.COMPOST}
    sources = [source for spec in promotions.values() for source in spec.summary.source_document_ids]
    if not set(composted.values()) <= set(sources):
        raise BatchConflictError("compost_summary_missing")
    if len(sources) != len(composted) or any(
            key != spec.proposal_id or composted.get(key) not in spec.summary.source_document_ids
            for key, spec in promotions.items()):
        raise BatchConflictError("compost_sources_differ")


class _Applier:
    def __init__(
        self, mode: MetabolismMode | str | None, connector: ConnectorPort | None, embedder: EmbeddingPort | None,
    ) -> None:
        self._mode, self._connector, self._embedder = resolve_metabolism_mode(mode), connector, embedder

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def _transaction(self, tenant_id: str, *, write: bool = False) -> AbstractContextManager[_Rows]:
        raise NotImplementedError

    def _read(self, tenant_id: str, query: Callable[[_Rows], list[Any]]) -> list[Any]:
        if self._mode is MetabolismMode.OFF:
            return []
        with self._transaction(tenant_id) as rows:
            return query(rows)

    def stage_proposals(
        self, tenant_id: str, proposals: Sequence[MetabolismProposal], *, compost_promotions: Promotions | None = None,
    ) -> tuple[MetabolismProposal, ...]:
        if self._mode is not MetabolismMode.PROPOSE:
            return ()
        promotions = dict(compost_promotions or {})
        items = [StagedProposal(proposal=proposal, compost_promotion=promotions.pop(proposal.proposal_id, None))
                 for proposal in proposals]
        if any(item.proposal.tenant_id != tenant_id for item in items):
            raise MetabolismForbiddenTransition("proposal_of_another_tenant")
        if any(item.proposal.target_status is None for item in items):
            raise MetabolismForbiddenTransition("proposal_not_applicable")
        if promotions or any(
                item.compost_promotion and (item.proposal.recommended_action is not MetabolismAction.COMPOST
                                            or item.compost_promotion.proposal_id != item.proposal.proposal_id)
                for item in items):
            raise ValueError("a summary belongs to no compost proposal of this call")
        with self._transaction(tenant_id, write=True) as rows:
            return tuple(item.proposal for item in items if rows.stage(item))

    def list_staged(self, tenant_id: str, *, status: ProposalStatus = "pending") -> tuple[StagedProposal, ...]:
        return tuple(item for item in self._read(tenant_id, lambda rows: rows.staged()) if item.status == status)

    def list_proposals(self, tenant_id: str, *, status: ProposalStatus = "pending") -> tuple[MetabolismProposal, ...]:
        return tuple(item.proposal for item in self.list_staged(tenant_id, status=status))

    def list_batches(self, tenant_id: str) -> tuple[BatchApplyResult, ...]:
        return tuple(self._read(tenant_id, lambda rows: rows.batches()))

    def get_rollback_rate(self, tenant_id: str) -> RollbackRateReport:
        return compute_rollback_rate([
            BatchOutcome(batch_id=batch.batch_id, applied_count=batch.applied_count,
                         rolled_back_count=batch.rolled_back_count) for batch in self.list_batches(tenant_id)])

    def apply_batch(
        self, proposals: Sequence[MetabolismProposal], approval: BatchApproval | None, *, tenant_id: str,
        owner_id: str, now: datetime | None = None, batch_id: str | None = None,
        compost_promotions: Promotions | None = None,
    ) -> BatchApplyResult:
        if self._mode is not MetabolismMode.PROPOSE:
            raise MetabolismForbiddenTransition("metabolism_off" if self._mode is MetabolismMode.OFF else "observe_only")
        decision = authorize_batch_apply(
            proposals, approval, tenant_id=tenant_id, owner_id=owner_id, now=now or datetime.now(UTC))
        proposals = [MetabolismProposal.model_validate(proposal) for proposal in proposals]
        promotions = {name: CompostPromotionSpec.model_validate(spec) for name, spec in (compost_promotions or {}).items()}
        batch_id, prepared = batch_id or uuid4().hex, {}
        if any(proposal.recommended_action is MetabolismAction.COMPOST for proposal in proposals):
            # Embedding can take long and cost money: only after all checks, and not while the tenant is locked.
            with self._transaction(tenant_id) as rows:
                promotions, _, _ = self._check(rows, proposals, promotions, decision.approval_id, batch_id)
            prepared = {name: self._summary_document(spec) for name, spec in promotions.items()}
        with self._transaction(tenant_id, write=True) as rows:
            promotions, documents, contents = self._check(
                rows, proposals, promotions, decision.approval_id, batch_id)
            result = self._apply(
                rows, proposals, promotions, documents, contents, prepared, BatchApplyResult(
                    batch_id=batch_id, tenant_id=tenant_id, approval_id=decision.approval_id, owner_id=owner_id,
                    policy_version=decision.policy_version, applied_count=len(proposals),
                    applied_at=decision.authorized_at, items=()))
        for document_id, doc in documents.items():
            if access_is_wider(contents[document_id].access, _access_of(doc)):
                warn_access_held_back(document_id)
        return result

    def _check(
        self, rows: _Rows, proposals: Sequence[MetabolismProposal], promotions: Promotions, approval_id: str,
        batch_id: str,
    ) -> tuple[Promotions, dict[str, DocumentRecord], dict[str, LedgerEvent]]:
        """Raise unless the whole batch can be applied now. Returns the summaries, documents and what they hold."""
        batches = rows.batches()
        if any(batch.approval_id == approval_id for batch in batches):
            raise MetabolismForbiddenTransition("approval_consumed")
        if any(batch.batch_id == batch_id for batch in batches):
            raise BatchConflictError("batch_exists")
        if len({proposal.document_id for proposal in proposals}) != len(proposals):
            raise BatchConflictError("document_listed_twice")
        staged = {item.proposal.proposal_id: item for item in rows.staged()}
        for proposal in proposals:
            item = staged.get(proposal.proposal_id)
            if item and (item.status != "pending" or item.proposal != proposal):
                raise BatchConflictError("proposal_not_pending")
            if item and item.compost_promotion:
                promotions = {proposal.proposal_id: item.compost_promotion, **promotions}
        _check_promotions(proposals, promotions)

        documents = _load(rows, [proposal.document_id for proposal in proposals])
        contents = {}
        for proposal in proposals:
            doc = documents[proposal.document_id]
            content = contents[proposal.document_id] = _content_event(rows, proposal.document_id)
            if doc.status is not DocumentStatus.ACTIVE or doc.metabolism_status is not None:
                raise BatchConflictError("document_not_active")
            if proposal.content_fingerprint != content.content_fingerprint or (
                    doc.raw_content is not None and proposal.content_fingerprint != fingerprint_content(doc.raw_content)):
                raise BatchConflictError("document_content_changed")
        for spec in promotions.values():
            labels = spec.summary.access.scope_labels
            if len(dict(labels)) != len(labels):  # a document keeps one value for a key, so it would lose a condition
                raise AclViolationError("target_repeats_scope_label")
            sources = spec.summary.source_document_ids
            validate_compost_access([_access_of(documents[source]) for source in sources], spec.summary.access)
            validate_compost_access(  # as the ledger will have them, which is what a rebuild compares the summary with
                [recordable_access(contents[source].access, _access_of(documents[source])) for source in sources],
                spec.summary.access)
        if any(rows.ledger.is_burned(fingerprint) for fingerprint in (
                *(proposal.content_fingerprint for proposal in proposals),
                *(fingerprint_content("\n".join(spec.summary.summary_lines)) for spec in promotions.values()))):
            raise MetabolismForbiddenTransition("content_incinerated")
        return promotions, documents, contents

    def _summary_document(self, spec: CompostPromotionSpec) -> tuple[DocumentRecord, list[ChunkRecord]]:
        if self._connector is None or self._embedder is None:
            raise ValueError("a summary needs a connector and an embedder")
        access, text = spec.summary.access, "\n".join(spec.summary.summary_lines)
        doc = DocumentRecord(
            tenant_id=access.tenant_id, workspace_id=access.workspace_id, title=spec.title, tier=access.tier,
            owner_id=access.owner_id, allowed_roles=list(access.allowed_roles), scope_labels=dict(access.scope_labels),
            source_type=_SUMMARY_SOURCE, source_filename=spec.source_filename, raw_content=text)
        return doc, self._connector.parse_and_chunk(doc, text, self._embedder)

    def _apply(
        self, rows: _Rows, proposals: Sequence[MetabolismProposal], promotions: Promotions,
        documents: Mapping[str, DocumentRecord], contents: Mapping[str, LedgerEvent],
        prepared: Mapping[str, tuple[DocumentRecord, list[ChunkRecord]]], batch: BatchApplyResult,
    ) -> BatchApplyResult:
        now, events, promoted = batch.applied_at, {}, {}
        for proposal in proposals:
            content = contents[proposal.document_id]
            access = recordable_access(content.access, _access_of(documents[proposal.document_id]))
            if content.access != access:  # changed since it was recorded; replaying the ledger needs the current one
                content = _append(rows, content, LedgerEventKind.RECORDED, now, access=access)
            rows.set_status(proposal.document_id, DocumentStatus.ARCHIVED, proposal.target_status)
            if proposal.recommended_action is not MetabolismAction.COMPOST:
                events[proposal.document_id] = _append(
                    rows, content, LedgerEventKind.STATUS_CHANGED, now, target_status=proposal.target_status,
                    approval_id=batch.approval_id, reason=", ".join(proposal.reasons) or None)
        for key, spec in promotions.items():
            doc, chunks = prepared[key]
            rows.add_document(doc, chunks)
            fingerprint = fingerprint_content(doc.raw_content)
            body_ref = f"body:{doc.id}/{fingerprint}"
            event = LedgerEvent(
                event_id=uuid4().hex, sequence=rows.ledger.last_sequence() + 1, kind=LedgerEventKind.COMPOST_PROMOTED,
                document_id=str(doc.id), content_fingerprint=fingerprint, body_ref=body_ref,
                knowledge_kind=spec.knowledge_kind, access=spec.summary.access, occurred_at=now,
                source_document_ids=spec.summary.source_document_ids, approval_id=batch.approval_id)
            rows.ledger.add_event(event)
            rows.ledger.add_body(KnowledgeBody(
                tenant_id=doc.tenant_id, document_id=str(doc.id), content_fingerprint=fingerprint, body_ref=body_ref,
                source_type=doc.source_type, raw_content=doc.raw_content, recorded_at=now))
            for source in spec.summary.source_document_ids:
                events[source], promoted[source] = event, str(doc.id)
        batch = batch.model_copy(update={"items": tuple(AppliedItemRecord(
            proposal_id=proposal.proposal_id, document_id=proposal.document_id, action=proposal.recommended_action,
            prior_status=Room2Status.ACTIVE, target_status=proposal.target_status, applied_doc_updated_at=rows.stamp,
            promoted_document_id=promoted.get(proposal.document_id),
            ledger_event_id=events[proposal.document_id].event_id) for proposal in proposals)})
        rows.add_batch(batch)
        rows.mark_proposals([proposal.proposal_id for proposal in proposals], "applied")
        return batch

    def rollback_batch(
        self, batch_id: str, *, tenant_id: str, owner_id: str, expected_batch_version: int | None = None,
        reason: str = "owner_rollback", now: datetime | None = None,
    ) -> BatchRollbackResult:
        if self._mode is MetabolismMode.OFF:
            raise MetabolismForbiddenTransition("metabolism_off")
        now = now or datetime.now(UTC)
        with self._transaction(tenant_id, write=True) as rows:
            batch = next((batch for batch in rows.batches() if batch.batch_id == batch_id), None)
            if batch is None:
                raise BatchConflictError("unknown_batch")
            if refused := [code for code, wrong in (
                ("batch_of_another_owner", batch.owner_id != owner_id),
                ("batch_already_rolled_back", batch.status != "applied"),
                ("batch_version_mismatch", expected_batch_version not in (None, batch.batch_version)),
            ) if wrong]:
                raise BatchConflictError(*refused)
            applied = {item.document_id: item.target_status for item in batch.items} | dict.fromkeys(
                batch.promoted_document_ids)
            documents = _load(rows, list(applied))
            stamp = batch.items[0].applied_doc_updated_at
            for document_id, metabolism_status in applied.items():
                doc = documents[document_id]
                expected = DocumentStatus.ACTIVE if metabolism_status is None else DocumentStatus.ARCHIVED
                if (doc.status, doc.metabolism_status, doc.updated_at) != (expected, metabolism_status, stamp):
                    raise BatchConflictError("document_changed_since_apply")
            self._refuse_replaced(rows, [documents[item.document_id] for item in batch.items], stamp)

            events = {}
            for document_id, metabolism_status in applied.items():
                content = _content_event(rows, document_id)
                if rows.ledger.is_burned(content.content_fingerprint):
                    raise BatchConflictError("content_incinerated")
                # A summary has no status from before the batch, so it goes to the archive.
                back = Room2Status.COLD_ARCHIVE if metabolism_status is None else Room2Status.ACTIVE
                active = back is Room2Status.ACTIVE
                rows.set_status(document_id, DocumentStatus.ACTIVE if active else DocumentStatus.ARCHIVED,
                                None if active else back)
                events[document_id] = _append(
                    rows, content, LedgerEventKind.STATUS_CHANGED, now, target_status=back,
                    approval_id=batch.approval_id, reason=reason).event_id
            closed = batch.model_copy(update={
                "status": "rolled_back", "batch_version": batch.batch_version + 1, "rolled_back_at": now,
                "rolled_back_count": batch.applied_count, "items": tuple(
                    item.model_copy(update={"rollback_event_id": events[item.document_id]}) for item in batch.items)})
            result = BatchRollbackResult(
                batch_id=batch_id, tenant_id=tenant_id, owner_id=owner_id, batch_version=closed.batch_version,
                rolled_back_count=closed.rolled_back_count,
                restored_document_ids=tuple(item.document_id for item in batch.items),
                deactivated_promoted_ids=batch.promoted_document_ids, ledger_event_ids=tuple(events.values()),
                rolled_back_at=now, reason=reason)
            rows.close_batch(closed)
            rows.mark_proposals([item.proposal_id for item in batch.items], "rolled_back")
        return result

    @staticmethod
    def _refuse_replaced(rows: _Rows, documents: Sequence[DocumentRecord], since: datetime) -> None:
        """A newer version of a synced file or a memory was saved meanwhile: the old one must not join it in search."""
        def place(doc: DocumentRecord) -> tuple[object, ...]:
            return doc.workspace_id, doc.source_type, doc.linked_repo, doc.source_filename, (
                doc.owner_id if doc.source_type == "mcp_memory" else None)

        old = {place(doc) for doc in documents if doc.source_type in ("local_sync", "mcp_memory")}
        if old and any(place(doc) in old for doc in rows.active_since(since, [doc.source_filename for doc in documents])):
            raise BatchConflictError("document_has_newer_version")


class InMemoryMetabolismApplier(_Applier):
    """For tests and a single process. The repository, the ledger and the batches go back together on an error."""

    def __init__(
        self, repo: InMemoryKnowledgeRepository, ledger: InMemoryMetabolismLedger, *,
        mode: MetabolismMode | str | None = None, connector: ConnectorPort | None = None,
        embedder: EmbeddingPort | None = None,
    ) -> None:
        super().__init__(mode, connector, embedder)
        self._repo, self._ledger = repo, ledger
        self._staged: dict[str, dict[str, StagedProposal]] = {}
        self._batches: dict[str, dict[str, BatchApplyResult]] = {}

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._repo._memory_lock, self._ledger._transaction(tenant_id, write=write) as ledger:
            rows = _MemoryRows(self._repo, ledger, tenant_id, self._staged.setdefault(tenant_id, {}),
                               self._batches.setdefault(tenant_id, {}))
            kept = [(values, copy(values)) for values in (
                self._repo._docs, self._repo._chunks, ledger._events, ledger._bodies, rows._staged, rows._batches)]
            try:
                yield rows
            except BaseException:
                for values, before in kept:
                    values.clear()
                    values.extend(before) if isinstance(values, list) else values.update(before)
                raise


class _MemoryRows:
    def __init__(
        self, repo: InMemoryKnowledgeRepository, ledger: Any, tenant_id: str, staged: dict[str, StagedProposal],
        batches: dict[str, BatchApplyResult],
    ) -> None:
        self._repo, self.ledger, self._tenant_id = repo, ledger, tenant_id
        self._staged, self._batches, self.stamp = staged, batches, datetime.now(UTC)

    def _all(self) -> list[DocumentRecord]:
        return [doc for doc in self._repo._docs.values() if doc.tenant_id == self._tenant_id]

    def documents(self, ids: Sequence[UUID]) -> list[DocumentRecord]:
        return [doc for doc in self._all() if doc.id in ids]

    def documents_holding(
        self, content_fingerprints: Collection[str], ids: Sequence[UUID], *, lock: bool,
    ) -> list[DocumentRecord]:
        return [doc for doc in self._all() if doc.id in ids or (
            doc.raw_content is not None and fingerprint_content(doc.raw_content) in content_fingerprints)]

    def active_since(self, moment: datetime, filenames: list[str]) -> list[DocumentRecord]:
        return [doc for doc in self._all() if doc.status is DocumentStatus.ACTIVE and doc.created_at > moment
                and doc.source_filename in filenames]

    def set_status(self, document_id: str, status: DocumentStatus, metabolism_status: Room2Status | None) -> None:
        doc = self._repo._docs[UUID(document_id)]
        self._repo._docs[doc.id] = doc.model_copy(update={
            "status": status, "metabolism_status": metabolism_status and metabolism_status.value,
            "updated_at": self.stamp})
        for chunk_id, chunk in self._repo._chunks.items():
            if chunk.document_id == doc.id:
                self._repo._chunks[chunk_id] = chunk.model_copy(update={"doc_status": status})

    def add_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> None:
        self._repo.save_document(doc.model_copy(update={"created_at": self.stamp, "updated_at": self.stamp}), chunks)

    def all_documents(self, *, lock: bool) -> list[DocumentRecord]:
        return self._all()

    def misaligned(self) -> set[UUID]:
        docs = {doc.id: doc for doc in self._all()}
        return {chunk.document_id for chunk in self._repo._chunks.values() if (doc := docs.get(chunk.document_id)) and (
            any(getattr(chunk, name) != getattr(doc, name) for name in _ACCESS_COLUMNS) or chunk.doc_status != doc.status)}

    def update_guards(self, doc: DocumentRecord) -> None:
        access = {name: getattr(doc, name) for name in _ACCESS_COLUMNS}
        self._repo._docs[doc.id] = self._repo._docs[doc.id].model_copy(update=access | {
            "status": doc.status, "metabolism_status": doc.metabolism_status, "updated_at": self.stamp})
        for chunk_id, chunk in self._repo._chunks.items():
            if chunk.document_id == doc.id:
                self._repo._chunks[chunk_id] = chunk.model_copy(update=access | {"doc_status": doc.status})

    def remove_document(self, document_id: UUID) -> int | None:
        if not self.documents([document_id]):
            return None
        chunk_ids = [chunk.id for chunk in self._repo._chunks.values() if chunk.document_id == document_id]
        for chunk_id in chunk_ids:
            del self._repo._chunks[chunk_id]
        del self._repo._docs[document_id]
        return len(chunk_ids)

    def staged(self) -> list[StagedProposal]:
        return list(self._staged.values())

    def stage(self, item: StagedProposal) -> bool:
        return self._staged.setdefault(item.proposal.proposal_id, item) is item

    def mark_proposals(self, proposal_ids: list[str], status: ProposalStatus) -> None:
        for key in self._staged.keys() & set(proposal_ids):
            self._staged[key] = self._staged[key].model_copy(update={"status": status})

    def batches(self) -> list[BatchApplyResult]:
        return list(reversed(self._batches.values()))

    def add_batch(self, batch: BatchApplyResult) -> None:
        self._batches[batch.batch_id] = batch

    close_batch = add_batch


_PROPOSAL_COLUMNS = tuple(name for name in MetabolismProposal.model_fields
                          if name not in ("requires_owner_approval", "applied"))
_STAGE = f"""INSERT INTO public.metabolism_proposals ({', '.join(_PROPOSAL_COLUMNS)}, compost_promotion)
             VALUES ({', '.join(f'%({name})s' for name in _PROPOSAL_COLUMNS)}, %(compost_promotion)s)
             ON CONFLICT (tenant_id, proposal_id) DO NOTHING"""
_BATCH_COLUMNS = tuple(name for name in BatchApplyResult.model_fields if name != "items")
_ADD_BATCH = f"""INSERT INTO public.metabolism_batches ({', '.join(_BATCH_COLUMNS)})
                 VALUES ({', '.join(f'%({name})s' for name in _BATCH_COLUMNS)})"""
_ITEM_COLUMNS = tuple(name for name in AppliedItemRecord.model_fields if name != "prior_status")
_ADD_ITEM = f"""INSERT INTO public.metabolism_batch_items (tenant_id, batch_id, prior_doc_status, {', '.join(_ITEM_COLUMNS)})
                VALUES (%(tenant_id)s, %(batch_id)s, 'active', {', '.join(f'%({name})s' for name in _ITEM_COLUMNS)})"""


class PostgresMetabolismApplier(_Applier):
    """Works in the transaction of the ledger, so `ledger` has to use the same database as `repo`."""

    def __init__(
        self, repo: PostgresKnowledgeRepository, ledger: PostgresMetabolismLedger | None = None, *,
        mode: MetabolismMode | str | None = None, connector: ConnectorPort | None = None,
        embedder: EmbeddingPort | None = None,
    ) -> None:
        super().__init__(mode, connector, embedder)
        self._repo, self._ledger = repo, ledger or PostgresMetabolismLedger(repo, self._mode)

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._ledger._transaction(tenant_id, write=write) as ledger:
            yield _PostgresRows(self._repo, ledger, tenant_id)


class _PostgresRows:
    def __init__(self, repo: PostgresKnowledgeRepository, ledger: Any, tenant_id: str) -> None:
        self._repo, self.ledger, self._cur, self._tenant_id = repo, ledger, ledger._cur, tenant_id
        # As in patch_document: the search policy would hide the chunks of an archived document from the UPDATE.
        self.stamp = self._cur.execute(
            "SELECT now() AS stamp, set_config('app.admin_sync', 'on', true)").fetchone()["stamp"]

    def documents(self, ids: Sequence[UUID]) -> list[DocumentRecord]:
        return [DocumentRecord(**row) for row in self._cur.execute(
            "SELECT * FROM documents WHERE tenant_id = %s AND id = ANY(%s) ORDER BY id FOR UPDATE",
            (self._tenant_id, list(ids))).fetchall()]

    def documents_holding(
        self, content_fingerprints: Collection[str], ids: Sequence[UUID], *, lock: bool,
    ) -> list[DocumentRecord]:
        # The hash is that of fingerprint_content, made by the database so that it need not send every document.
        return [DocumentRecord(**row) for row in self._cur.execute(
            f"""SELECT * FROM documents WHERE tenant_id = %s AND (id = ANY(%s)
                  OR 'sha256:' || encode(sha256(convert_to(raw_content, 'UTF8')), 'hex') = ANY(%s))
                ORDER BY id{' FOR UPDATE' if lock else ''}""",
            (self._tenant_id, list(ids), list(content_fingerprints))).fetchall()]

    def active_since(self, moment: datetime, filenames: list[str]) -> list[DocumentRecord]:
        return [DocumentRecord(**row) for row in self._cur.execute(
            """SELECT * FROM documents WHERE tenant_id = %s AND status = 'active' AND created_at > %s
               AND source_filename = ANY(%s)""", (self._tenant_id, moment, filenames)).fetchall()]

    def set_status(self, document_id: str, status: DocumentStatus, metabolism_status: Room2Status | None) -> None:
        self._cur.execute(
            f"""UPDATE documents SET {self._repo.restoration_sql(self._cur, status)}
               status = %s, metabolism_status = %s, updated_at = now()
               WHERE tenant_id = %s AND id = %s""", (status, metabolism_status, self._tenant_id, document_id))
        self._cur.execute("UPDATE document_chunks SET doc_status = %s WHERE tenant_id = %s AND document_id = %s",
                          (status, self._tenant_id, document_id))

    def add_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> None:
        self._repo.insert_document(self._cur, doc, chunks)

    def all_documents(self, *, lock: bool) -> list[DocumentRecord]:
        return [DocumentRecord(**row) for row in self._cur.execute(
            f"SELECT * FROM documents WHERE tenant_id = %s ORDER BY id{' FOR UPDATE' if lock else ''}",
            (self._tenant_id,)).fetchall()]

    def misaligned(self) -> set[UUID]:
        chunk, doc = (", ".join(f"{table}.{name}" for name in _ACCESS_COLUMNS) for table in "cd")
        return {row["id"] for row in self._cur.execute(
            f"""SELECT DISTINCT d.id FROM documents d JOIN document_chunks c ON c.document_id = d.id
                WHERE d.tenant_id = %s AND (c.doc_status, {chunk}) IS DISTINCT FROM (d.status, {doc})""",
            (self._tenant_id,)).fetchall()}

    def update_guards(self, doc: DocumentRecord) -> None:
        values = doc.model_dump(include={"id", "tenant_id", "status", "metabolism_status", *_ACCESS_COLUMNS}) | {
            "scope_labels": Jsonb(doc.scope_labels)}
        access = ", ".join(f"{name} = %({name})s" for name in _ACCESS_COLUMNS)
        self._cur.execute(
            f"""UPDATE documents SET {self._repo.restoration_sql(self._cur, doc.status)}
                {access}, status = %(status)s, metabolism_status = %(metabolism_status)s,
                updated_at = now() WHERE tenant_id = %(tenant_id)s AND id = %(id)s""", values)
        self._cur.execute(f"""UPDATE document_chunks SET {access}, doc_status = %(status)s
                              WHERE tenant_id = %(tenant_id)s AND document_id = %(id)s""", values)

    def remove_document(self, document_id: UUID) -> int | None:
        this = (self._tenant_id, document_id)
        chunks = self._cur.execute("DELETE FROM document_chunks WHERE tenant_id = %s AND document_id = %s", this).rowcount
        removed = self._cur.execute("DELETE FROM documents WHERE tenant_id = %s AND id = %s", this).rowcount
        return chunks if removed else None

    def staged(self) -> list[StagedProposal]:
        return [StagedProposal(
            proposal=MetabolismProposal.model_validate({name: row[name] for name in _PROPOSAL_COLUMNS}, strict=False),
            compost_promotion=row["compost_promotion"] and CompostPromotionSpec.model_validate(
                row["compost_promotion"], strict=False), status=row["status"],
        ) for row in self._cur.execute(
            "SELECT * FROM public.metabolism_proposals WHERE tenant_id = %s ORDER BY created_at, proposal_id",
            (self._tenant_id,)).fetchall()]

    def stage(self, item: StagedProposal) -> bool:
        spec = item.compost_promotion
        return self._cur.execute(_STAGE, item.proposal.model_dump(include=set(_PROPOSAL_COLUMNS)) | {
            "reasons": list(item.proposal.reasons),
            "compost_promotion": spec and Jsonb(spec.model_dump(mode="json"))}).rowcount == 1

    def mark_proposals(self, proposal_ids: list[str], status: ProposalStatus) -> None:
        self._cur.execute(
            "UPDATE public.metabolism_proposals SET status = %s WHERE tenant_id = %s AND proposal_id = ANY(%s)",
            (status, self._tenant_id, proposal_ids))

    def batches(self) -> list[BatchApplyResult]:
        items: dict[str, list[dict[str, Any]]] = {}
        for row in self._cur.execute(
                f"""SELECT batch_id, coalesce(prior_metabolism_status, 'active') AS prior_status, {', '.join(_ITEM_COLUMNS)}
                    FROM public.metabolism_batch_items WHERE tenant_id = %s ORDER BY proposal_id""",
                (self._tenant_id,)).fetchall():
            items.setdefault(row.pop("batch_id"), []).append(row)
        return [BatchApplyResult.model_validate({**row, "items": items.get(row["batch_id"], [])}, strict=False)
                for row in self._cur.execute(
                    f"""SELECT {', '.join(_BATCH_COLUMNS)} FROM public.metabolism_batches
                        WHERE tenant_id = %s ORDER BY applied_at DESC, batch_id""", (self._tenant_id,)).fetchall()]

    def add_batch(self, batch: BatchApplyResult) -> None:
        self._cur.execute(_ADD_BATCH, batch.model_dump(include=set(_BATCH_COLUMNS)))
        self._cur.executemany(_ADD_ITEM, [
            {**item.model_dump(), "tenant_id": batch.tenant_id, "batch_id": batch.batch_id} for item in batch.items])

    def close_batch(self, batch: BatchApplyResult) -> None:
        this_batch = (self._tenant_id, batch.batch_id)
        closed = self._cur.execute(
            """UPDATE public.metabolism_batches
               SET status = 'rolled_back', batch_version = %s, rolled_back_count = %s, rolled_back_at = %s
               WHERE tenant_id = %s AND batch_id = %s AND status = 'applied' AND batch_version = %s""",
            (batch.batch_version, batch.rolled_back_count, batch.rolled_back_at, *this_batch, batch.batch_version - 1))
        if closed.rowcount != 1:
            raise BatchConflictError("batch_version_mismatch")
        self._cur.executemany(
            """UPDATE public.metabolism_batch_items SET rollback_event_id = %s
               WHERE tenant_id = %s AND batch_id = %s AND proposal_id = %s""",
            [(item.rollback_event_id, *this_batch, item.proposal_id) for item in batch.items])
