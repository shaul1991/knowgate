"""Collects what the free first pass of the knowledge metabolism judges: active documents and the signals about them.

It writes nothing and calls no model. `documents` and `query_traces` have no row level security, so each statement
names the tenant and the workspace, and each row is checked again here. PostgreSQL itself keeps the transaction
read-only. A question, note, title or body is never selected.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, date, datetime, time, timedelta
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from knowgate.domain.metabolism import (
    AccessEnvelope,
    Digest,
    KnowledgeKind,
    MetabolismSignal,
    Moment,
    Name,
    Room2Record,
    Room2Status,
    SignalKind,
    fingerprint_content,
    rebuild_room2_state,
)
from knowgate.domain.models import DocumentStatus, DriftStatus, KnowledgeTier
from knowgate.metabolism.ledger import (
    MetabolismLedgerPort,
    MetabolismMode,
    resolve_metabolism_mode,
)

if TYPE_CHECKING:
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

ExplicitKind = Literal[
    SignalKind.EXPLICIT_CONTRADICTION, SignalKind.EXPLICIT_SUPERSESSION, SignalKind.EXPLICIT_DEPRECATION]
# The codes the feedback API documents. It accepts any text, so everything else reads as OTHER.
_REPORT_REASONS = ["HOTFIX_DRIFT", "WRONG_CITATION", "MISSING_DOC", "WRONG_REPOSITORY"]


class ScopeViolation(PermissionError):
    """A row of another tenant or workspace turned up. Nothing of the read is used."""


class _Value(BaseModel):
    # The input stays out of error messages: a value that was refused may be private.
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)


class DocumentCandidateInput(_Value):
    document_id: Name
    tenant_id: Name
    workspace_id: Name
    content_fingerprint: Digest
    knowledge_kind: KnowledgeKind = KnowledgeKind.EPHEMERAL
    status: Room2Status = Room2Status.ACTIVE
    access: AccessEnvelope
    last_verified_at: Moment
    updated_at: Moment | None = None  # also the time of the drift and of explicit_signals, which have none of their own
    valid_until: date | None = None  # the last day it is valid, in UTC
    drift_status: DriftStatus = DriftStatus.SYNCED
    completed_at: Moment | None = None
    explicit_signals: tuple[ExplicitKind, ...] = ()


class WrongAnswerRow(_Value):
    trace_id: Name
    tenant_id: Name
    workspace_id: Name
    document_id: Name
    observed_at: Moment
    reason: str = "OTHER"


class ExplicitSignalRow(_Value):
    signal_id: Name
    tenant_id: Name
    workspace_id: Name
    document_id: Name
    kind: ExplicitKind
    observed_at: Moment
    detail: str = ""


class CollectedSignals(_Value):
    tenant_id: Name
    workspace_id: Name | None = None  # None is every workspace of the tenant
    collected_at: Moment
    db_touched: bool
    records: tuple[Room2Record, ...]
    signals: tuple[MetabolismSignal, ...]


@runtime_checkable
class MetabolismSignalSource(Protocol):
    @property
    def mode(self) -> MetabolismMode: ...

    def collect(
        self, tenant_id: str, *, workspace_id: str | None = None, now: datetime | None = None,
    ) -> CollectedSignals:
        """While the mode is off, no records and no signals."""


def require_scope(scope: CollectedSignals, rows: Iterable[Any]) -> None:
    """Raises ScopeViolation unless every row, which has a tenant_id and a workspace_id, belongs to the scope."""
    if any(row.tenant_id != scope.tenant_id or scope.workspace_id not in (None, row.workspace_id) for row in rows):
        raise ScopeViolation("a row is outside the requested tenant or workspace")


def _nothing(tenant_id: str, workspace_id: str | None, now: datetime) -> CollectedSignals:
    """Also the check of the arguments: a blank tenant or workspace and a time without zone raise ValueError."""
    return CollectedSignals(
        tenant_id=tenant_id, workspace_id=workspace_id, collected_at=now, db_touched=False, records=(), signals=())


def collect_signals_from_snapshot(
    *, tenant_id: str, documents: Sequence[DocumentCandidateInput], wrong_answers: Sequence[WrongAnswerRow] = (),
    explicit_signals: Sequence[ExplicitSignalRow] = (), now: datetime, workspace_id: str | None = None,
    mode: MetabolismMode | str | None = None,
) -> CollectedSignals:
    """Turn rows into records and signals, in an order that does not depend on the order of the rows.

    A report or explicit signal about a document that is not among `documents` of its workspace is left out.
    """
    scope = _nothing(tenant_id, workspace_id, now)
    if resolve_metabolism_mode(mode) is MetabolismMode.OFF:
        return scope
    documents = [DocumentCandidateInput.model_validate(row) for row in documents]
    wrong_answers = [WrongAnswerRow.model_validate(row) for row in wrong_answers]
    explicit_signals = [ExplicitSignalRow.model_validate(row) for row in explicit_signals]
    require_scope(scope, (*documents, *wrong_answers, *explicit_signals))
    if any((doc.access.tenant_id, doc.access.workspace_id) != (doc.tenant_id, doc.workspace_id) for doc in documents):
        raise ScopeViolation("a document has the access of another tenant or workspace")
    by_id = {doc.document_id: doc for doc in documents}
    if len(by_id) != len(documents):
        raise ValueError("the same document is listed twice")

    known = {(doc.workspace_id, doc.document_id) for doc in documents}
    signals = {signal for doc in documents for signal in _document_signals(doc, scope.collected_at)}
    signals |= set(_duplicate_signals(documents))
    signals |= {MetabolismSignal(
        signal_id=f"trace:{row.trace_id}:{row.document_id}", document_id=row.document_id, query_id=row.trace_id,
        kind=SignalKind.WRONG_ANSWER_REPORT, observed_at=row.observed_at, detail=row.reason)
        for row in wrong_answers if (row.workspace_id, row.document_id) in known}
    signals |= {MetabolismSignal(
        signal_id=f"explicit:{row.signal_id}", document_id=row.document_id, kind=row.kind,
        observed_at=row.observed_at, detail=row.detail)
        for row in explicit_signals if (row.workspace_id, row.document_id) in known}
    by_text = {signal.model_dump_json(): signal for signal in signals}
    return CollectedSignals(
        tenant_id=tenant_id, workspace_id=workspace_id, collected_at=scope.collected_at, db_touched=False,
        records=tuple(Room2Record(**{field: getattr(by_id[document_id], field) for field in (
            "document_id", "content_fingerprint", "knowledge_kind", "status", "access", "last_verified_at",
            "completed_at")}) for document_id in sorted(by_id)),
        signals=tuple(by_text[text] for text in sorted(by_text)),
    )


def _document_signals(doc: DocumentCandidateInput, now: datetime) -> Iterator[MetabolismSignal]:
    changed_at = doc.updated_at or doc.last_verified_at
    if doc.valid_until is not None and doc.valid_until < now.date():
        yield MetabolismSignal(
            signal_id=f"expired:{doc.document_id}", document_id=doc.document_id, kind=SignalKind.STALE_UNVERIFIED,
            observed_at=datetime.combine(doc.valid_until + timedelta(days=1), time(), UTC))
    if doc.drift_status is not DriftStatus.SYNCED:
        yield MetabolismSignal(
            signal_id=f"drift:{doc.document_id}", document_id=doc.document_id, kind=SignalKind.CODE_DRIFT,
            observed_at=changed_at, detail=doc.drift_status.value)
    for kind in doc.explicit_signals:
        yield MetabolismSignal(
            signal_id=f"{kind}:{doc.document_id}", document_id=doc.document_id, kind=kind, observed_at=changed_at)


def _duplicate_signals(documents: Iterable[DocumentCandidateInput]) -> Iterator[MetabolismSignal]:
    """Of active documents with the same content and the same access, all but one are superseded."""
    copies: dict[tuple[str, AccessEnvelope], dict[tuple, DocumentCandidateInput]] = defaultdict(dict)
    for doc in documents:
        if doc.status is Room2Status.ACTIVE:
            # An evergreen copy ranks above a newer one that age would remove later.
            rank = (doc.knowledge_kind is KnowledgeKind.EVERGREEN, doc.last_verified_at,
                    doc.updated_at or doc.last_verified_at, doc.document_id)
            copies[doc.content_fingerprint, doc.access][rank] = doc
    for ranked in copies.values():
        *superseded, kept = (ranked[rank] for rank in sorted(ranked))
        for doc in superseded:
            yield MetabolismSignal(
                signal_id=f"duplicate:{doc.document_id}:{kept.document_id}", document_id=doc.document_id,
                kind=SignalKind.EXPLICIT_SUPERSESSION, detail=f"same content as {kept.document_id}",
                observed_at=max(doc.last_verified_at, kept.last_verified_at))


class InMemoryMetabolismSignalReader:
    def __init__(
        self, *, documents: Sequence[DocumentCandidateInput] = (), wrong_answers: Sequence[WrongAnswerRow] = (),
        explicit_signals: Sequence[ExplicitSignalRow] = (), mode: MetabolismMode | str | None = None,
    ) -> None:
        self._rows = {"documents": documents, "wrong_answers": wrong_answers, "explicit_signals": explicit_signals}
        self._mode = resolve_metabolism_mode(mode)

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def collect(
        self, tenant_id: str, *, workspace_id: str | None = None, now: datetime | None = None,
    ) -> CollectedSignals:
        return collect_signals_from_snapshot(
            tenant_id=tenant_id, workspace_id=workspace_id, now=now or datetime.now(UTC), mode=self._mode, **self._rows)


_BEGIN = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
_STATE = "SELECT current_setting('transaction_read_only') AS read_only"
_DOCUMENTS = """SELECT id, tenant_id, workspace_id, tier, owner_id, allowed_roles, scope_labels, status, doc_version,
           valid_until, drift_status, created_at, updated_at
    FROM public.documents
    WHERE tenant_id = %(tenant)s AND (%(workspace)s::text IS NULL OR workspace_id = %(workspace)s)
      AND status = 'active'
    ORDER BY id"""
# The evidence holds everything that was retrieved. If the answer cited some of it, only that is held against it.
# The time is that of the question: when the report came in is not recorded.
_REPORTS = """SELECT t.trace_id, t.tenant_id, t.workspace_id, evidence.document_id, t.created_at,
           CASE WHEN t.feedback_reason = ANY(%(reasons)s::text[]) THEN t.feedback_reason ELSE 'OTHER' END AS reason
    FROM public.query_traces t CROSS JOIN LATERAL unnest(t.mcp_evidence_document_ids) AS evidence(document_id)
    WHERE t.tenant_id = %(tenant)s AND (%(workspace)s::text IS NULL OR t.workspace_id = %(workspace)s)
      AND t.feedback = 'down'
      AND (COALESCE(t.mcp_citations, '[]') = '[]' OR t.mcp_citations @>
           jsonb_build_array(jsonb_build_object('document_id', evidence.document_id)))
    ORDER BY t.trace_id, evidence.document_id"""


class PostgresMetabolismSignalReader:
    """Reads both tables on one snapshot. Fingerprint, kind, status and verification come from the ledger."""

    def __init__(
        self, repo: PostgresKnowledgeRepository, *, ledger: MetabolismLedgerPort | None = None,
        mode: MetabolismMode | str | None = None,
    ) -> None:
        self._repo, self._ledger, self._mode = repo, ledger, resolve_metabolism_mode(mode)

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def collect(
        self, tenant_id: str, *, workspace_id: str | None = None, now: datetime | None = None,
    ) -> CollectedSignals:
        now = now or datetime.now(UTC)
        scope = _nothing(tenant_id, workspace_id, now)
        if self._mode is MetabolismMode.OFF:
            return scope
        # Before the connection below, as the ledger takes its own and the pool may have only one.
        recorded = self._recorded(tenant_id)
        params = {"tenant": tenant_id, "workspace": workspace_id}
        with self._repo._connect() as conn:
            conn.execute(_BEGIN)  # PostgreSQL refuses it once the transaction has read or written anything
            if conn.execute(_STATE).fetchone()["read_only"] != "on":  # with autocommit SET TRANSACTION only warns
                raise PermissionError("signals are read only in a read-only transaction")
            documents = conn.execute(_DOCUMENTS, params).fetchall()
            reports = conn.execute(_REPORTS, params | {"reasons": _REPORT_REASONS}).fetchall()
        return collect_signals_from_snapshot(
            tenant_id=tenant_id, workspace_id=workspace_id, now=now, mode=self._mode,
            documents=[_candidate(row, recorded.get(str(row["id"]))) for row in documents],
            wrong_answers=[WrongAnswerRow(
                trace_id=str(row["trace_id"]), tenant_id=row["tenant_id"], workspace_id=row["workspace_id"],
                document_id=str(row["document_id"]), observed_at=row["created_at"], reason=row["reason"],
            ) for row in reports],
        ).model_copy(update={"db_touched": True})

    def _recorded(self, tenant_id: str) -> dict[str, Room2Record]:
        events = self._ledger.list_events(tenant_id) if self._ledger else ()
        if any(event.access.tenant_id != tenant_id for event in events):
            raise ScopeViolation("the ledger returned an event of another tenant")
        return {record.document_id: record for record in rebuild_room2_state(events).records}


def _candidate(row: Mapping[str, Any], recorded: Room2Record | None) -> DocumentCandidateInput:
    if row["status"] != DocumentStatus.ACTIVE:
        raise ScopeViolation("the database returned a document that is not active")
    document_id, drift = str(row["id"]), DriftStatus(row["drift_status"])
    if recorded is not None:
        known = {field: getattr(recorded, field) for field in (
            "content_fingerprint", "knowledge_kind", "status", "last_verified_at", "completed_at")}
    else:
        # Saved without the ledger. Its kind is unknown, so it is taken for open work: age alone never counts against
        # it. The fingerprint stands for this document only and never makes it a duplicate. Updating a synced document
        # may have verified it, while the update of a drifting one may be the drift itself.
        known = {"content_fingerprint": fingerprint_content(f"not in the ledger:{document_id}:{row['doc_version']}"),
                 "knowledge_kind": KnowledgeKind.WORKING,
                 "last_verified_at": row["updated_at" if drift is DriftStatus.SYNCED else "created_at"]}
    return DocumentCandidateInput(
        document_id=document_id, tenant_id=row["tenant_id"], workspace_id=row["workspace_id"],
        access=AccessEnvelope(  # from the row, as a change of access is not in the ledger
            tenant_id=row["tenant_id"], workspace_id=row["workspace_id"], tier=KnowledgeTier(row["tier"]),
            owner_id=row["owner_id"], allowed_roles=tuple(row["allowed_roles"]),
            scope_labels=tuple(row["scope_labels"].items())),
        updated_at=row["updated_at"], valid_until=row["valid_until"], drift_status=drift, **known)
