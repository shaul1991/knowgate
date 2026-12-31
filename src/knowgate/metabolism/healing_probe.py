"""What self-healing sees of the metabolism ledger, and the one thing it may do there.

The ledger can only be added to, and a rebuild shows documents to whom the ledger says. So a document is repaired without
a person only if its text is stored and was never recorded, or if the ledger is wider than the document. Everything else
that differs is for a person. `_judge` decides that, once for the probe and again in the transaction that writes.

Both replay the whole ledger of the tenant. The events of one document do not say that it was composted, nor that its
content was burned as another document.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    HealingActionKind,
    HealthProbeResult,
    ProbeStatus,
    TargetChangedError,
)
from knowgate.domain.metabolism import (
    AccessEnvelope,
    LedgerEvent,
    LedgerEventKind,
    Room2Record,
    Room2Status,
    access_of,
    access_widens,
    plan_ledger_events,
    rebuild_room2_state,
)
from knowgate.domain.models import DocumentRecord
from knowgate.metabolism.ledger import MetabolismMode, add_planned, open_rows

_MAX_ANOMALIES = 500
_UNRECORDED, _BEHIND, _UNSAFE = (
    AnomalyKind.LEDGER_DOCUMENT_UNRECORDED, AnomalyKind.LEDGER_STATE_BEHIND, AnomalyKind.LEDGER_DRIFT_UNSAFE)
_AUTOMATIC = (_UNRECORDED, _BEHIND)
# Nobody can repair these one by one, so all of them are one anomaly, which names the newest.
_NO_TEXT, _NO_SYNC = "text_not_stored", "folder_file_not_recorded"

# A save writes the document first and the ledger after it, so what changed a moment ago is no failure yet. The next sync
# records an unchanged file, so that gets a day.
_FACTS = """'sha256:' || encode(sha256(convert_to(raw_content, 'UTF8')), 'hex') AS fingerprint,
    greatest(created_at, updated_at) < statement_timestamp() - interval '10 minutes' AS settled,
    greatest(created_at, updated_at) < statement_timestamp() - interval '24 hours' AS missed_by_sync,
    statement_timestamp() AS read_at"""
_ACCESS = ("tenant_id", "workspace_id", "tier", "owner_id", "allowed_roles", "scope_labels")
# Neither the text nor the title is loaded. `documents` has no row level security, so the statements name the tenant.
_ALL_DOCUMENTS = f"""SELECT id, status, metabolism_status, source_type, {', '.join(_ACCESS)}, {_FACTS}
    FROM public.documents WHERE tenant_id = %s ORDER BY greatest(created_at, updated_at) DESC, id"""
_ONE_DOCUMENT = f"SELECT *, {_FACTS} FROM public.documents WHERE tenant_id = %s AND id = %s"


@dataclass(frozen=True)
class _Room1:
    """What the ledger of one tenant says. `records` has also the documents whose content was burned."""

    records: Mapping[str, Room2Record]
    burned: frozenset[str]  # fingerprints
    burned_documents: frozenset[str]
    purged: frozenset[str]  # their last record says that a purge is about to remove them


def _replay(events: Sequence[LedgerEvent]) -> _Room1:
    burns = [event for event in events if event.kind is LedgerEventKind.INCINERATED]
    last_reason = {event.document_id: event.reason for event in events if event.kind is LedgerEventKind.RECORDED}
    kept = rebuild_room2_state([event for event in events if event.kind is not LedgerEventKind.INCINERATED])
    return _Room1(
        records={record.document_id: record for record in kept.records},
        burned=frozenset(event.content_fingerprint for event in burns),
        burned_documents=frozenset(event.document_id for event in burns),
        purged=frozenset(document_id for document_id, reason in last_reason.items() if reason == "retired:purged"))


def _access(row: Mapping[str, Any]) -> AccessEnvelope | None:
    """None if no ledger event can hold it. The error is dropped, because it shows the values."""
    try:
        return access_of(DocumentRecord(title="", source_filename="", **{name: row[name] for name in _ACCESS}))
    except ValidationError:
        return None


def _judge(row: Mapping[str, Any], room1: _Room1) -> tuple[AnomalyKind, str] | None:
    """What is wrong with one document, with a detail code. The order matters: the first that fits is the answer."""
    document_id, fingerprint, active = str(row["id"]), row["fingerprint"], row["status"] == "active"
    record = room1.records.get(document_id)
    demoted = record is not None and record.status is not Room2Status.ACTIVE and not record.retired
    marked = row["metabolism_status"] is not None
    if demoted and marked and not active:
        return None
    if demoted or marked:
        return _UNSAFE, "demotion_differs"
    if fingerprint in room1.burned or (
            document_id in room1.burned_documents if record is None else record.content_fingerprint in room1.burned):
        return _UNSAFE, "content_was_burned"
    access = _access(row)
    if access is None:
        return _UNSAFE, "access_unreadable"
    if record is None:
        if fingerprint is not None:
            return _UNRECORDED, "never_recorded"
        if row["status"] == "archived":  # an old version: search does not find it, and nothing can repair it
            return None
        return _UNSAFE, _NO_SYNC if row["source_type"] == "local_sync" else _NO_TEXT
    if fingerprint not in (None, record.content_fingerprint):
        return _UNSAFE, "content_differs"
    if document_id in room1.purged:
        return (_UNSAFE, "changed_after_purge") if active or access != record.access else None
    if active and record.retired:
        return _UNSAFE, "active_again"
    # access_widens does not compare the tenants.
    if access.tenant_id != record.access.tenant_id or access_widens(record.access, access):
        return _UNSAFE, "access_is_wider"
    if access != record.access or (not active and not record.retired):
        return _BEHIND, "ledger_is_wider"
    return None


class _LedgerHealth:
    def __init__(self, repo: PostgresKnowledgeRepository, *, mode: MetabolismMode | str,
                 statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        """`mode` is that of the metabolism. The environment is not asked. A statement that takes longer than
        `statement_timeout` fails, and its transaction rolls back."""
        self._repo, self._mode = repo, MetabolismMode(mode)
        self._timeout_ms = statement_timeout // timedelta(milliseconds=1)

    @contextmanager
    def _rooms(self, tenant_id: str, *, write: bool = False) -> Iterator[tuple[Any, Any]]:
        """A cursor for room 2 and the rows of room 1, in one transaction."""
        if self._mode is MetabolismMode.OFF:
            raise ValueError("the metabolism is off")
        if not tenant_id.strip():  # row security would answer with no rows
            raise ValueError("tenant_id is required")
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = {self._timeout_ms:d}")
            # A write must see what others committed while it waited for the lock. A read must see both rooms at one time.
            cur.execute("SET TRANSACTION ISOLATION LEVEL " + ("READ COMMITTED" if write else "REPEATABLE READ, READ ONLY"))
            yield cur, open_rows(cur, tenant_id, write=write)


class LedgerHealthProbe(_LedgerHealth):
    """A HealthProbePort. It lists the documents that the ledger does not know or describes otherwise.

    A wider access stays an alarm only until the next folder sync or `ledger-sync --apply`: both record it as it is.
    """

    name = "ledger"

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            automatic, grouped, others = self._look(tenant_id)
        except Exception:  # noqa: BLE001 - it could not look, and the message may show a row
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        # What may be healed comes first. If the list is cut, `truncated` keeps all of it from being healed.
        anomalies = (*automatic, *grouped, *others)
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=anomalies[:_MAX_ANOMALIES], truncated=len(anomalies) > _MAX_ANOMALIES)

    def _look(self, tenant_id: str) -> tuple[list[Anomaly], list[Anomaly], list[Anomaly]]:
        automatic: list[Anomaly] = []
        grouped: dict[str, Anomaly] = {}
        others: list[Anomaly] = []
        with self._rooms(tenant_id) as (cur, ledger):
            room1 = _replay(ledger.events(None))
            for row in cur.execute(_ALL_DOCUMENTS, (tenant_id,)):  # the newest first
                found = _judge(row, room1) if row["settled"] else None
                if found is None or (found[1] == _NO_SYNC and not row["missed_by_sync"]):
                    continue
                kind, detail_code = found
                anomaly = Anomaly(kind=kind, target_key=str(row["id"]), detail_code=detail_code, observed_at=row["read_at"])
                if detail_code in (_NO_TEXT, _NO_SYNC):
                    grouped.setdefault(detail_code, anomaly)
                else:
                    (automatic if kind in _AUTOMATIC else others).append(anomaly)
        return automatic, list(grouped.values()), others


class LedgerBackfillExecutor(_LedgerHealth):
    """A HealingExecutorPort. The target is the id of a document."""

    action = HealingActionKind.BACKFILL_LEDGER_DOCUMENTS

    def execute(self, tenant_id: str, target_key: str) -> None:
        document_id = UUID(target_key)
        with self._rooms(tenant_id, write=True) as (cur, ledger):  # the lock of the ledger, then that of the document
            row = cur.execute(f"{_ONE_DOCUMENT} FOR UPDATE", (tenant_id, document_id)).fetchone()
            if row is None or not row["settled"]:
                raise TargetChangedError("the document is gone or was changed just now")
            events = ledger.events(None)
            found = _judge(row, _replay(events))
            if found is None or found[0] not in _AUTOMATIC:
                raise TargetChangedError("the ledger may not be repaired without a person, or needs no repair")
            doc = DocumentRecord(**row)
            planned = plan_ledger_events(
                doc, [event for event in events if event.document_id == str(doc.id)],
                next_sequence=events[-1].sequence + 1 if events else 1)
            if not add_planned(ledger, doc, planned, doc.raw_content, row["read_at"]):
                raise TargetChangedError("there is nothing to record")

    def verify(self, tenant_id: str, target_key: str) -> bool:
        document_id = UUID(target_key)
        with self._rooms(tenant_id) as (cur, ledger):
            row = cur.execute(_ONE_DOCUMENT, (tenant_id, document_id)).fetchone()
            room1 = _replay(ledger.events(None))
        return row is not None and str(document_id) in room1.records and _judge(row, room1) is None
