"""What self-healing sees of the metabolism ledger, and the one thing it may do there.

The ledger can only be added to, and a rebuild shows documents to whom the ledger says. So a document is repaired without
a person only if its text is stored and was never recorded, or if the ledger is wider than the document, and only if its
chunks say the same as it does: a rebuild would give them the recorded access. Everything else that differs is for a
person. `_judge` and `_differing_chunks` decide that, once for the probe and again in the transaction that writes.

Both replay the whole ledger of the tenant. The events of one document do not say that it was composted, nor that its
content was burned as another document.
"""

from __future__ import annotations

from collections import Counter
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
    ACCESS_IS_WIDER,
    AccessEnvelope,
    LedgerEvent,
    LedgerEventKind,
    Room2Record,
    Room2Status,
    access_is_wider,
    access_of,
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
_CHUNKS = "chunks_differ"

# A save writes the document first and the ledger after it, so what changed a moment ago is no failure yet. The next sync
# records an unchanged file, so that gets a day. A time that lies ahead by more than clocks differ is no reason to wait.
_CHANGED, _AHEAD = "greatest(created_at, updated_at)", "greatest(created_at, updated_at) >= statement_timestamp() + interval '10 minutes'"
_ACCESS = ("tenant_id", "workspace_id", "tier", "owner_id", "allowed_roles", "scope_labels")
# Neither the text nor the title is loaded. `documents` has no row level security, so the statements name the tenant.
_FACTS = f"""SELECT id, status, metabolism_status, source_type, {', '.join(_ACCESS)},
        'sha256:' || encode(sha256(convert_to(raw_content, 'UTF8')), 'hex') AS fingerprint,
        {_CHANGED} < statement_timestamp() - interval '10 minutes' OR {_AHEAD} AS settled,
        {_CHANGED} < statement_timestamp() - interval '24 hours' OR {_AHEAD} AS missed_by_sync,
        least(created_at, updated_at) > '0001-01-03' AND {_CHANGED} < '9999-12-30' AS has_a_time,
        statement_timestamp() AS read_at
    FROM public.documents WHERE tenant_id = %s"""
_ALL_DOCUMENTS = f"{_FACTS} ORDER BY {_CHANGED} DESC, id"
_ONE_DOCUMENT = f"{_FACTS} AND id = %s"
_GUARDS = _ACCESS[1:]
_DIFFERING_CHUNKS = f"""SELECT d.id FROM public.documents d WHERE d.tenant_id = %s AND d.id = ANY(%s) AND EXISTS (
    SELECT FROM public.document_chunks c WHERE c.document_id = d.id
        AND (c.tenant_id, c.doc_status, {', '.join(f'c.{name}' for name in _GUARDS)})
            IS DISTINCT FROM (d.tenant_id, d.status, {', '.join(f'd.{name}' for name in _GUARDS)}))"""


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
            # Its event would need the time of the document.
            return (_UNRECORDED, "never_recorded") if row["has_a_time"] else (_UNSAFE, "time_unreadable")
        if row["status"] == "archived":  # an old version: search does not find it, and nothing can repair it
            return None
        return _UNSAFE, _NO_SYNC if row["source_type"] == "local_sync" else _NO_TEXT
    if fingerprint not in (None, record.content_fingerprint):
        return _UNSAFE, "content_differs"
    if document_id in room1.purged:
        return (_UNSAFE, "changed_after_purge") if active or access != record.access else None
    if active and record.retired:
        return _UNSAFE, "active_again"
    if access_is_wider(record.access, access):
        return _UNSAFE, ACCESS_IS_WIDER
    if access != record.access or (not active and not record.retired):
        return (_BEHIND, "ledger_is_wider") if row["has_a_time"] else (_UNSAFE, "time_unreadable")
    return None


def _differing_chunks(cur: Any, tenant_id: str, document_ids: list[UUID]) -> set[UUID]:
    """The documents of which a chunk has another access or status. Search asks the chunks, not the document.

    Row security would hide exactly those chunks, so this turns it off until the transaction ends. Every path of the app
    that writes chunks takes the row of their document first, so a caller that holds it sees what stays.
    """
    if not document_ids:
        return set()
    cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
    return {row["id"] for row in cur.execute(_DIFFERING_CHUNKS, (tenant_id, document_ids)).fetchall()}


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

    A wider access stays an alarm until a person decides: `ledger-sync --apply` or the same change of access once more
    records it, and taking it back needs no record. Nothing else records it.
    """

    name = "ledger"

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            anomalies, examined = self._look(tenant_id)
        except Exception:  # noqa: BLE001 - it could not look, and the message may show a row
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=tuple(anomalies[:_MAX_ANOMALIES]), truncated=len(anomalies) > _MAX_ANOMALIES, examined=examined)

    def _look(self, tenant_id: str) -> tuple[list[Anomaly], int]:
        candidates: list[tuple[Any, AnomalyKind, str]] = []
        others: list[tuple[Any, AnomalyKind, str]] = []
        newest: dict[str, Any] = {}
        grouped: Counter[str] = Counter()
        examined = 0
        with self._rooms(tenant_id) as (cur, ledger):
            if cur.execute("SELECT relrowsecurity AS on FROM pg_class WHERE oid = 'public.documents'::regclass").fetchone()["on"]:
                raise RuntimeError("documents has row security, so some may be left out without a word")
            room1 = _replay(ledger.events(None))
            for row in cur.execute(_ALL_DOCUMENTS, (tenant_id,)):  # the newest first
                examined += 1
                found = _judge(row, room1) if row["settled"] else None
                if found is None or (found[1] == _NO_SYNC and not row["missed_by_sync"]):
                    continue
                if found[1] in (_NO_TEXT, _NO_SYNC):
                    newest.setdefault(found[1], row)
                    grouped[found[1]] += 1
                else:
                    (candidates if found[0] in _AUTOMATIC else others).append((row, *found))
            differing = _differing_chunks(cur, tenant_id, [row["id"] for row, *_ in candidates])

        def anomaly(row: Any, kind: AnomalyKind, detail_code: str, count: int = 1) -> Anomaly:
            return Anomaly(kind=kind, target_key=str(row["id"]), detail_code=detail_code, observed_at=row["read_at"], count=count)

        # What may be healed comes first. If the list is cut, `truncated` keeps all of it from being healed.
        return [*(anomaly(*found) for found in candidates if found[0]["id"] not in differing),
                *(anomaly(row, _UNSAFE, code, grouped[code]) for code, row in newest.items()),
                *(anomaly(row, _UNSAFE, _CHUNKS) for row, *_ in candidates if row["id"] in differing),
                *(anomaly(*found) for found in others)], examined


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
            if _differing_chunks(cur, tenant_id, [document_id]):
                raise TargetChangedError("a chunk differs from its document")
            doc = DocumentRecord(**cur.execute(
                "SELECT * FROM public.documents WHERE tenant_id = %s AND id = %s", (tenant_id, document_id)).fetchone())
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
