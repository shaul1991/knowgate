"""Writes what happens to a document into room 1: the DocumentLedgerPort of the core, on top of a metabolism ledger.

Every event comes from plan_ledger_events, so a repeated call adds nothing and a document that an approved batch
demoted is left alone, whatever content comes with it. Only a verification adds an event of its own.

A document whose content is not known and that the ledger has never seen cannot be recorded, because there is no
fingerprint. It is skipped, also before a purge: a rebuild makes nothing that the ledger does not know.

An access that is wider than the recorded one is recorded only in the fields that somebody asked for. SQL or a restored
backup may have widened it, so the rest stays as it was recorded and the log gets a warning.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from uuid import uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.metabolism import (
    LedgerEvent,
    LedgerEventKind,
    Room2Status,
    access_is_wider,
    access_of,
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
    warn_access_held_back,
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
        retire_reason: str = "archived", reinstate_reason: str = "unarchived", requested: Collection[str] = (),
    ) -> None:
        self._append(
            doc, raw_content, requested=requested, retire_reason=retire_reason, reinstate_reason=reinstate_reason)

    def record_verified(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._append(doc, raw_content, verified=True)

    def retire_for_purge(self, doc: DocumentRecord, *, reason: str = "purged") -> None:
        self._append(doc, None, purging=True, retire_reason=reason)

    def _append(
        self, doc: DocumentRecord, raw_content: str | None, *, verified: bool = False, purging: bool = False,
        requested: Collection[str] = (), **reasons: str,
    ) -> None:
        if self.mode is MetabolismMode.OFF or doc.metabolism_status is not None:
            return

        content, held_back = doc.raw_content if raw_content is None else raw_content, False

        def plan(
            existing: tuple[LedgerEvent, ...], next_sequence: int, current: DocumentRecord | None,
        ) -> Sequence[LedgerEvent]:
            nonlocal held_back
            if current is None:
                if existing and not purging:  # deleted meanwhile: a late event could bring it back
                    return ()
                current = doc
            if purging:  # its retirement has to be there before it is deleted, whatever happens to it meanwhile
                current = current.model_copy(update={"status": doc.status})
            if current.metabolism_status is not None or (
                    not existing and content is None and current.raw_content is None):
                return ()
            access, asked = access_of(current), access_of(doc)
            if not existing and access_is_wider(asked, access):  # nothing to compare with but what the caller saved
                current = current.model_copy(update={name: getattr(doc, name) for name in (
                    "workspace_id", "tier", "owner_id", "allowed_roles", "scope_labels")})
            planned = plan_ledger_events(
                current, existing, raw_content=content, next_sequence=next_sequence,
                # Another value than the one that was asked for is a later change, which has to be asked for itself.
                requested=[name for name in requested if getattr(access, name) == getattr(asked, name)], **reasons)
            record = replay_document_events((*existing, *planned))
            if record is None or (record.status is not Room2Status.ACTIVE and not record.retired):
                return planned  # burned, or demoted by a batch: nothing was planned either
            held_back = access_is_wider(record.access, access)
            if not verified:
                return planned
            return (*planned, LedgerEvent(
                event_id=uuid4().hex, sequence=next_sequence + len(planned), kind=LedgerEventKind.REVERIFIED,
                document_id=record.document_id, content_fingerprint=record.content_fingerprint,
                body_ref=body_ref_of(doc, record.content_fingerprint), knowledge_kind=record.knowledge_kind,
                access=record.access, occurred_at=doc.updated_at))

        self._ledger.append_planned(doc, plan, raw_content=content, reread=True)
        if held_back:
            warn_access_held_back(str(doc.id))


def build_document_ledger(repo: object, *, mode: str | MetabolismMode | None) -> DocumentLedgerPort | None:
    """None if there is nothing to record into. The mode is the caller's: the environment is not asked."""
    resolved = resolve_metabolism_mode(mode or MetabolismMode.OFF)
    if resolved is MetabolismMode.OFF or not isinstance(repo, PostgresKnowledgeRepository):
        return None
    return MetabolismLedgerRecorder(PostgresMetabolismLedger(repo, mode=resolved))
