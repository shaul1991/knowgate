"""Writes what happens to a document into room 1: the DocumentLedgerPort of the core, on top of a metabolism ledger.

Every event comes from plan_ledger_events, so a repeated call adds nothing and a document that an approved batch
demoted is left alone, whatever content comes with it. Only a verification adds an event of its own.

A document whose content is not known and that the ledger has never seen cannot be recorded, because there is no
fingerprint. It is skipped, also before a purge: a rebuild makes nothing that the ledger does not know.
"""

from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.metabolism import (
    LedgerEvent,
    LedgerEventKind,
    Room2Status,
    body_ref_of,
    plan_ledger_events,
    replay_document_events,
)
from knowgate.domain.models import DocumentRecord
from knowgate.domain.ports import DocumentLedgerPort
from knowgate.metabolism.ledger import (
    MetabolismLedgerPort,
    MetabolismMode,
    PostgresMetabolismLedger,
    resolve_metabolism_mode,
)


class MetabolismLedgerRecorder:
    def __init__(self, ledger: MetabolismLedgerPort) -> None:
        self._ledger = ledger

    @property
    def mode(self) -> MetabolismMode:
        return self._ledger.mode

    def record_saved(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._append(doc, raw_content)

    def sync_document(
        self, doc: DocumentRecord, *, raw_content: str | None = None,
        retire_reason: str = "archived", reinstate_reason: str = "unarchived",
    ) -> None:
        self._append(doc, raw_content, retire_reason=retire_reason, reinstate_reason=reinstate_reason)

    def record_verified(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._append(doc, raw_content, verified=True)

    def retire_for_purge(self, doc: DocumentRecord, *, reason: str = "purged") -> None:
        self._append(doc, None, retire_reason=reason)

    def _append(
        self, doc: DocumentRecord, raw_content: str | None, *, verified: bool = False, **reasons: str,
    ) -> None:
        if self.mode is MetabolismMode.OFF or doc.metabolism_status is not None:
            return

        def plan(existing: tuple[LedgerEvent, ...], next_sequence: int) -> Sequence[LedgerEvent]:
            if not existing and raw_content is None and doc.raw_content is None:
                return ()
            planned = plan_ledger_events(
                doc, existing, raw_content=raw_content, next_sequence=next_sequence, **reasons)
            if not verified:
                return planned
            record = replay_document_events((*existing, *planned))
            if record is None or (record.status is not Room2Status.ACTIVE and not record.retired):
                return planned  # burned, or demoted by a batch: nothing was planned either
            return (*planned, LedgerEvent(
                event_id=uuid4().hex, sequence=next_sequence + len(planned), kind=LedgerEventKind.REVERIFIED,
                document_id=record.document_id, content_fingerprint=record.content_fingerprint,
                body_ref=body_ref_of(doc, record.content_fingerprint), knowledge_kind=record.knowledge_kind,
                access=record.access, occurred_at=doc.updated_at))

        self._ledger.append_planned(doc, plan, raw_content=raw_content)


def build_document_ledger(repo: object, *, mode: str | MetabolismMode | None) -> DocumentLedgerPort | None:
    """None if there is nothing to record into. The mode is the caller's: the environment is not asked."""
    resolved = resolve_metabolism_mode(mode or MetabolismMode.OFF)
    if resolved is MetabolismMode.OFF or not isinstance(repo, PostgresKnowledgeRepository):
        return None
    return MetabolismLedgerRecorder(PostgresMetabolismLedger(repo, mode=resolved))
