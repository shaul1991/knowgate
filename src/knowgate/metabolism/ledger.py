"""Room 1 of the knowledge metabolism: the append-only ledger, and next to it the bodies that may be burned.

The rules are in _Ledger. The two backends only keep rows and run one write at a time for a tenant, so the sequence
numbers have no race. db/migrations/047_metabolism_ledger.sql creates the tables and enforces the same rules again.

When KNOWGATE_METABOLISM_MODE is off, which is the default, nothing is read or written. An event is never changed or
removed. A body is deleted only after an approved `incinerated` event for exactly that content, and burned content is
not stored again in the tenant. An approval_id is only checked for presence: the caller has to verify the approval.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol, Self, runtime_checkable
from uuid import uuid4

from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from knowgate.domain.metabolism import (
    ACCESS_IS_WIDER,
    SOURCES_WITH_BODY,
    AccessEnvelope,
    Digest,
    KnowledgeKind,
    LedgerEvent,
    LedgerEventKind,
    MetabolismForbiddenTransition,
    Moment,
    Name,
    access_of,
    body_ref_of,
    default_knowledge_kind,
    fingerprint_content,
)
from knowgate.domain.models import DocumentRecord

if TYPE_CHECKING:
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

METABOLISM_MODE_ENV = "KNOWGATE_METABOLISM_MODE"
logger = logging.getLogger(__name__)


class MetabolismMode(StrEnum):
    OFF = "off"
    OBSERVE = "observe"
    PROPOSE = "propose"


def resolve_metabolism_mode(
    raw: str | MetabolismMode | None = None, *, env: Mapping[str, str] | None = None,
) -> MetabolismMode:
    """The given mode, or else the one of the environment. Blank is off; an unknown value raises ValueError."""
    if raw is None:
        raw = (os.environ if env is None else env).get(METABOLISM_MODE_ENV, "")
    return MetabolismMode(raw.strip().lower() or MetabolismMode.OFF)


def serialize_access_envelope(access: AccessEnvelope) -> dict[str, Any]:
    """scope_labels become [key, value] pairs: an object would drop one of two labels with the same key, and the
    document would then be visible to people who could not read it before."""
    return AccessEnvelope.model_validate(access).model_dump(mode="json")


def deserialize_access_envelope(payload: Mapping[str, Any]) -> AccessEnvelope:
    return AccessEnvelope.model_validate_json(json.dumps(dict(payload)))


def warn_access_held_back(document_id: str) -> None:
    logger.warning("The ledger keeps the access it had for document %s (%s)", document_id, ACCESS_IS_WIDER)


def should_persist_body(source_type: str) -> bool:
    return source_type in SOURCES_WITH_BODY


class KnowledgeBody(BaseModel):
    """The text of one version of a document, kept apart from the ledger so that it can be burned."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)

    tenant_id: Name
    document_id: Name
    content_fingerprint: Digest
    body_ref: Name
    source_type: str
    raw_content: str = Field(repr=False)
    recorded_at: Moment

    @model_validator(mode="after")
    def _storable(self) -> Self:
        if not should_persist_body(self.source_type):
            raise ValueError(f"the body of a {self.source_type!r} document is not stored")
        if self.content_fingerprint != fingerprint_content(self.raw_content):
            raise ValueError("content_fingerprint does not belong to raw_content")
        return self


@runtime_checkable
class MetabolismLedgerPort(Protocol):
    """While the mode is off, every method returns None, an empty tuple or False."""

    @property
    def mode(self) -> MetabolismMode: ...

    def append_event(self, event: LedgerEvent) -> LedgerEvent | None:
        """Raises ValueError unless the event_id is new and the sequence is higher than all before it."""

    def list_events(self, tenant_id: str, *, document_id: str | None = None) -> tuple[LedgerEvent, ...]:
        """In the order of their sequence."""

    def store_body(self, body: KnowledgeBody) -> KnowledgeBody | None:
        """Returns the stored body, which is the earlier one if this content of the document was stored before."""

    def get_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> KnowledgeBody | None: ...

    def delete_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> bool:
        """False if there was no such body. Raises MetabolismForbiddenTransition without its `incinerated` event."""

    def record_document_saved(
        self, doc: DocumentRecord, *, raw_content: str | None = None,
        knowledge_kind: KnowledgeKind | None = None,
        occurred_at: datetime | None = None, completed_at: datetime | None = None,
    ) -> LedgerEvent | None:
        """Append a `recorded` event and store the body, both or neither. raw_content defaults to that of doc and
        knowledge_kind to default_knowledge_kind(doc)."""

    def append_planned(
        self, doc: DocumentRecord, plan: Callable[..., Sequence[LedgerEvent]], *, raw_content: str | None = None,
        reread: bool = False,
    ) -> tuple[LedgerEvent, ...]:
        """Append what plan(events of doc, next sequence of the tenant) returns, and store the body of a `recorded`
        event, all or nothing. No other write of the tenant comes between the reading and the appending.

        With reread, plan also gets the document as it is now, or None if it is gone. doc was read before the wait for
        the other writes, and one of them may have recorded a later change of the document."""


class _Rows(Protocol):
    """The rows of one tenant inside one transaction."""

    def last_sequence(self) -> int: ...
    def current(self, doc: DocumentRecord) -> DocumentRecord | None:
        """The document as it is stored now. A ledger without documents gives back doc."""
    def add_event(self, event: LedgerEvent) -> None: ...
    def events(self, document_id: str | None) -> tuple[LedgerEvent, ...]: ...
    def is_burned(self, content_fingerprint: str, document_id: str | None = None) -> bool: ...
    def add_body(self, body: KnowledgeBody) -> None: ...
    def body(self, document_id: str, content_fingerprint: str) -> KnowledgeBody | None: ...
    def body_owners(self, content_fingerprints: Collection[str]) -> set[tuple[str, str]]:
        """(document_id, content_fingerprint) of every stored body with one of these fingerprints."""
    def remove_body(self, document_id: str, content_fingerprint: str) -> bool: ...


class _Ledger:
    def __init__(self, mode: MetabolismMode | str | None) -> None:
        self._mode = resolve_metabolism_mode(mode)

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    @property
    def _off(self) -> bool:
        return self._mode is MetabolismMode.OFF

    def _transaction(self, tenant_id: str, *, write: bool = False) -> AbstractContextManager[_Rows]:
        raise NotImplementedError

    def append_event(self, event: LedgerEvent) -> LedgerEvent | None:
        if self._off:
            return None
        event = LedgerEvent.model_validate(event)
        with self._transaction(event.access.tenant_id, write=True) as rows:
            if event.sequence <= rows.last_sequence():  # filling a gap would change what was already replayed
                raise ValueError(f"sequence {event.sequence} is not after the last event")
            rows.add_event(event)
        return event

    def list_events(self, tenant_id: str, *, document_id: str | None = None) -> tuple[LedgerEvent, ...]:
        if self._off:
            return ()
        with self._transaction(tenant_id) as rows:
            return rows.events(document_id)

    def store_body(self, body: KnowledgeBody) -> KnowledgeBody | None:
        if self._off:
            return None
        body = KnowledgeBody.model_validate(body)
        with self._transaction(body.tenant_id, write=True) as rows:
            if rows.is_burned(body.content_fingerprint):
                raise MetabolismForbiddenTransition("content_incinerated")
            rows.add_body(body)
            return rows.body(body.document_id, body.content_fingerprint)

    def get_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> KnowledgeBody | None:
        if self._off:
            return None
        with self._transaction(tenant_id) as rows:
            return rows.body(document_id, content_fingerprint)

    def delete_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> bool:
        if self._off:
            return False
        with self._transaction(tenant_id, write=True) as rows:
            if not rows.is_burned(content_fingerprint, document_id):
                raise MetabolismForbiddenTransition("incineration_not_recorded")
            return rows.remove_body(document_id, content_fingerprint)

    def record_document_saved(
        self, doc: DocumentRecord, *, raw_content: str | None = None,
        knowledge_kind: KnowledgeKind | None = None,
        occurred_at: datetime | None = None, completed_at: datetime | None = None,
    ) -> LedgerEvent | None:
        if self._off:
            return None
        content = doc.raw_content if raw_content is None else raw_content
        if content is None:
            raise ValueError("the content is needed for its fingerprint")
        document_id, fingerprint, now = str(doc.id), fingerprint_content(content), datetime.now(UTC)
        body, body_ref = None, body_ref_of(doc, fingerprint)
        if should_persist_body(doc.source_type):
            body = KnowledgeBody(
                tenant_id=doc.tenant_id, document_id=document_id, content_fingerprint=fingerprint, body_ref=body_ref,
                source_type=doc.source_type, raw_content=content, recorded_at=now)
        with self._transaction(doc.tenant_id, write=True) as rows:
            if body is not None and rows.is_burned(fingerprint):  # the save goes on, but the text does not come back
                body = body_ref = None
            event = LedgerEvent(
                event_id=uuid4().hex, sequence=rows.last_sequence() + 1, kind=LedgerEventKind.RECORDED,
                document_id=document_id, content_fingerprint=fingerprint, body_ref=body_ref,
                knowledge_kind=knowledge_kind or default_knowledge_kind(doc), access=access_of(doc),
                occurred_at=occurred_at or now, completed_at=completed_at)
            rows.add_event(event)
            if body is not None:
                rows.add_body(body)
        return event

    def append_planned(
        self, doc: DocumentRecord, plan: Callable[..., Sequence[LedgerEvent]], *, raw_content: str | None = None,
        reread: bool = False,
    ) -> tuple[LedgerEvent, ...]:
        if self._off:
            return ()
        now = datetime.now(UTC)
        with self._transaction(doc.tenant_id, write=True) as rows:
            known = rows.events(str(doc.id)), rows.last_sequence() + 1
            if reread:
                current = rows.current(doc)
                planned, doc = plan(*known, current), current or doc
            else:
                planned = plan(*known)
            return add_planned(rows, doc, planned, doc.raw_content if raw_content is None else raw_content, now)


def add_planned(
    rows: _Rows, doc: DocumentRecord, planned: Sequence[LedgerEvent], content: str | None, recorded_at: datetime,
) -> tuple[LedgerEvent, ...]:
    """The writing half of append_planned, for a caller that planned in the same transaction, with the tenant locked."""
    entries: list[tuple[LedgerEvent, KnowledgeBody | None]] = []
    for event in planned:
        body = None
        if should_persist_body(doc.source_type):
            if rows.is_burned(event.content_fingerprint):  # the save goes on, but the text does not come back
                event = event.model_copy(update={"body_ref": None})
            elif event.kind is LedgerEventKind.RECORDED and content is not None:
                body = KnowledgeBody(
                    tenant_id=doc.tenant_id, document_id=event.document_id, body_ref=event.body_ref,
                    content_fingerprint=event.content_fingerprint, source_type=doc.source_type,
                    raw_content=content, recorded_at=recorded_at)
        entries.append((event, body))
    for event, body in entries:
        rows.add_event(event)
        if body is not None:
            rows.add_body(body)
    return tuple(event for event, _ in entries)


class InMemoryMetabolismLedger(_Ledger):
    """For tests and a single process. Another process does not see its rows, and a restart loses them."""

    def __init__(self, mode: MetabolismMode | str | None = None) -> None:
        super().__init__(mode)
        self._lock = threading.Lock()
        self._tenants: dict[str, _MemoryRows] = {}

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._lock:
            yield self._tenants.setdefault(tenant_id, _MemoryRows()) if write else self._tenants.get(
                tenant_id, _MemoryRows())


class _MemoryRows:
    def __init__(self) -> None:
        self._events: list[LedgerEvent] = []
        self._bodies: dict[tuple[str, str], KnowledgeBody] = {}

    def last_sequence(self) -> int:
        return self._events[-1].sequence if self._events else 0

    def current(self, doc: DocumentRecord) -> DocumentRecord | None:
        return doc

    def add_event(self, event: LedgerEvent) -> None:
        if any(earlier.event_id == event.event_id for earlier in self._events):
            raise ValueError("the event_id was used before")
        self._events.append(event)

    def events(self, document_id: str | None) -> tuple[LedgerEvent, ...]:
        return tuple(event for event in self._events if document_id in (None, event.document_id))

    def is_burned(self, content_fingerprint: str, document_id: str | None = None) -> bool:
        return any(event.kind is LedgerEventKind.INCINERATED and event.content_fingerprint == content_fingerprint
                   for event in self.events(document_id))

    def add_body(self, body: KnowledgeBody) -> None:
        self._bodies.setdefault((body.document_id, body.content_fingerprint), body)

    def body(self, document_id: str, content_fingerprint: str) -> KnowledgeBody | None:
        return self._bodies.get((document_id, content_fingerprint))

    def body_owners(self, content_fingerprints: Collection[str]) -> set[tuple[str, str]]:
        return {key for key in self._bodies if key[1] in content_fingerprints}

    def remove_body(self, document_id: str, content_fingerprint: str) -> bool:
        return self._bodies.pop((document_id, content_fingerprint), None) is not None


# Field of LedgerEvent -> column, where the names differ. tenant_id is a column of its own, taken from the access.
_RENAMED = {"kind": "event_kind", "access": "access_envelope"}
_EVENT_COLUMNS = {field: _RENAMED.get(field, field) for field in LedgerEvent.model_fields}
_SELECT_EVENTS = f"""SELECT {', '.join(f'{column} AS {field}' for field, column in _EVENT_COLUMNS.items())}
                     FROM public.knowledge_events
                     WHERE tenant_id = %(tenant_id)s AND (%(document_id)s::text IS NULL OR document_id = %(document_id)s)
                     ORDER BY sequence"""
_ADD_EVENT = f"""INSERT INTO public.knowledge_events (tenant_id, {', '.join(_EVENT_COLUMNS.values())})
                 VALUES (%(tenant_id)s, {', '.join(f'%({field})s' for field in _EVENT_COLUMNS)})"""
_IS_BURNED = """SELECT EXISTS (SELECT FROM public.knowledge_events
                               WHERE tenant_id = %(tenant_id)s AND event_kind = 'incinerated'
                                 AND content_fingerprint = %(content_fingerprint)s
                                 AND (%(document_id)s::text IS NULL OR document_id = %(document_id)s)) AS burned"""
_BODY_COLUMNS = tuple(KnowledgeBody.model_fields)
_ADD_BODY = f"""INSERT INTO public.knowledge_bodies ({', '.join(_BODY_COLUMNS)})
                VALUES ({', '.join(f'%({name})s' for name in _BODY_COLUMNS)})
                ON CONFLICT (tenant_id, document_id, content_fingerprint) DO NOTHING"""
_THIS_BODY = "WHERE tenant_id = %s AND document_id = %s AND content_fingerprint = %s"


class PostgresMetabolismLedger(_Ledger):
    """Shared by all processes. It opens its own transaction, so it does not touch how documents are saved."""

    def __init__(self, repo: PostgresKnowledgeRepository, mode: MetabolismMode | str | None = None) -> None:
        super().__init__(mode)
        self._repo = repo

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            yield open_rows(cur, tenant_id, write=write)


def open_rows(cur: Any, tenant_id: str, *, write: bool) -> _PostgresRows:
    """The rows of the tenant in the transaction of cur. With write, it first waits for all other writes of the tenant."""
    # Local to this transaction: the pool lends the connection to saves that set no tenant.
    cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
    if write:  # a lock on the tenant, as its first event has no row that could be locked
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.metabolism.ledger:{tenant_id}",))
    return _PostgresRows(cur, tenant_id)


class _PostgresRows:
    def __init__(self, cur: Any, tenant_id: str) -> None:
        self._cur, self._tenant_id = cur, tenant_id

    def last_sequence(self) -> int:
        return self._cur.execute(
            "SELECT coalesce(max(sequence), 0) AS last FROM public.knowledge_events WHERE tenant_id = %s",
            (self._tenant_id,)).fetchone()["last"]

    def current(self, doc: DocumentRecord) -> DocumentRecord | None:
        # Not locked: who changes it next records it next, and has to wait for this transaction.
        row = self._cur.execute("SELECT * FROM public.documents WHERE tenant_id = %s AND id = %s",
                                (self._tenant_id, doc.id)).fetchone()
        return DocumentRecord(**row) if row else None

    def add_event(self, event: LedgerEvent) -> None:
        values = {field: getattr(event, field) for field in _EVENT_COLUMNS} | {
            "tenant_id": self._tenant_id, "access": Jsonb(serialize_access_envelope(event.access)),
            "source_document_ids": list(event.source_document_ids)}
        try:
            self._cur.execute(_ADD_EVENT, values)
        except UniqueViolation as exc:
            raise ValueError("the event_id or the sequence was used before") from exc

    def events(self, document_id: str | None) -> tuple[LedgerEvent, ...]:
        rows = self._cur.execute(_SELECT_EVENTS, {"tenant_id": self._tenant_id, "document_id": document_id})
        return tuple(LedgerEvent.model_validate(  # not strict: the enums come back as text and the ids as a list
            {**row, "access": deserialize_access_envelope(row["access"])}, strict=False) for row in rows)

    def is_burned(self, content_fingerprint: str, document_id: str | None = None) -> bool:
        return self._cur.execute(_IS_BURNED, {
            "tenant_id": self._tenant_id, "content_fingerprint": content_fingerprint, "document_id": document_id,
        }).fetchone()["burned"]

    def add_body(self, body: KnowledgeBody) -> None:
        self._cur.execute(_ADD_BODY, body.model_dump())

    def body(self, document_id: str, content_fingerprint: str) -> KnowledgeBody | None:
        row = self._cur.execute(f"SELECT {', '.join(_BODY_COLUMNS)} FROM public.knowledge_bodies {_THIS_BODY}",
                                (self._tenant_id, document_id, content_fingerprint)).fetchone()
        return row and KnowledgeBody(**row)

    def body_owners(self, content_fingerprints: Collection[str]) -> set[tuple[str, str]]:
        return {(row["document_id"], row["content_fingerprint"]) for row in self._cur.execute(
            """SELECT document_id, content_fingerprint FROM public.knowledge_bodies
               WHERE tenant_id = %s AND content_fingerprint = ANY(%s)""",
            (self._tenant_id, list(content_fingerprints))).fetchall()}

    def remove_body(self, document_id: str, content_fingerprint: str) -> bool:
        return self._cur.execute(f"DELETE FROM public.knowledge_bodies {_THIS_BODY}",
                                 (self._tenant_id, document_id, content_fingerprint)).rowcount == 1
