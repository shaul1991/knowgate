"""One tenant in a disposable PostgreSQL database with every migration, for the HUB-778 PR 4 contract tests.

`Box` puts documents into room 2 with the age and the drift that a test needs, and reads both rooms back as a superuser.
Documents are changed with plain SQL that leaves `updated_at` alone, so that only the change itself can be noticed.
"""

from __future__ import annotations

import importlib
import logging
import os
import traceback
from collections.abc import Iterator
from datetime import datetime, timedelta
from itertools import product
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.metabolism import (
    AccessEnvelope,
    LedgerEvent,
    LedgerEventKind,
    access_of,
    fingerprint_content,
)
from knowgate.domain.models import DocumentRecord, KnowledgeTier, Principal
from knowgate.metabolism.ledger import (
    PostgresMetabolismLedger,
    serialize_access_envelope,
)
from knowgate.metabolism.recorder import MetabolismLedgerRecorder

MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
UNRECORDED = h.AnomalyKind.LEDGER_DOCUMENT_UNRECORDED
BEHIND = h.AnomalyKind.LEDGER_STATE_BEHIND
UNSAFE = h.AnomalyKind.LEDGER_DRIFT_UNSAFE
CANARY = "canary-of-a-document"  # in every title, path and text: it must not come out anywhere

# What changed out of band in a document of the group dev and ops with the condition env=prod.
CHANGES: dict[str, tuple[dict[str, Any], h.AnomalyKind]] = {
    "archived": ({"status": "archived"}, BEHIND),
    "deprecated": ({"status": "deprecated"}, BEHIND),
    "fewer roles": ({"allowed_roles": ["dev"]}, BEHIND),
    "to its owner": ({"tier": "personal"}, UNSAFE),  # the owner need not be in the group
    "one more condition": ({"scope_labels": {"env": "prod", "team": "a"}}, BEHIND),
    "archived and fewer roles": ({"status": "archived", "allowed_roles": ["ops"]}, BEHIND),
    "to everybody": ({"tier": "company"}, UNSAFE),
    "one more role": ({"allowed_roles": ["dev", "ops", "hr"]}, UNSAFE),
    "another role": ({"allowed_roles": ["hr"]}, UNSAFE),
    "a condition less": ({"scope_labels": {}}, UNSAFE),
    "another condition": ({"scope_labels": {"env": "dev"}}, UNSAFE),
    "another workspace": ({"workspace_id": "another"}, UNSAFE),
    "another text": ({"raw_content": f"{CANARY} other"}, UNSAFE),
    # narrower in one way and wider in another: a person looks at all of it
    "archived, one more role": ({"status": "archived", "allowed_roles": ["dev", "ops", "hr"]}, UNSAFE),
    "archived, to everybody": ({"status": "archived", "tier": "company"}, UNSAFE),
    "archived, another text": ({"status": "archived", "raw_content": f"{CANARY} other"}, UNSAFE),
    "fewer roles, a condition less": ({"allowed_roles": ["dev"], "scope_labels": {}}, UNSAFE),
}

ACCESS = [dict(zip(("tier", "owner_id", "allowed_roles", "scope_labels"), values, strict=True)) for values in (
    *product(("company",), ("ann", "bob"), ([],), ({}, {"env": "prod"})),
    *product(("group",), ("ann",), ([], ["a"], ["a", "b"]), ({}, {"env": "prod"}, {"env": "prod", "team": "x"})),
    *product(("personal",), ("ann", "bob"), ([],), ({}, {"env": "prod"})),
)]
READERS = [Principal(user_id=user, roles=roles, tenant_id="t", workspace_id="w", context=context) for user, roles, context in product(
    ("ann", "bob", "eve"), ([], ["a"], ["b"]), ({}, {"env": "prod"}, {"env": "dev"}, {"env": "prod", "team": "x"}))]


def _envelope(tenant: str, access: dict[str, Any]) -> AccessEnvelope:
    return AccessEnvelope(tenant_id=tenant, workspace_id="w", tier=KnowledgeTier(access["tier"]), owner_id=access["owner_id"],
                          allowed_roles=tuple(access["allowed_roles"]), scope_labels=tuple(access["scope_labels"].items()))


def lets_in(old: AccessEnvelope, new: AccessEnvelope) -> bool:
    """Whether anybody can read with `new` who cannot with `old`. It asks the readers, not access_widens."""
    readers = [reader.model_copy(update={"tenant_id": old.tenant_id}) for reader in READERS]
    return any(new.allows(reader) and not old.allows(reader) for reader in readers)


def new_module() -> Any:
    """Imported inside the tests, so that a missing module fails them and not the collection."""
    return importlib.import_module("knowgate.metabolism.healing_probe")


@pytest.fixture(scope="module")
def ledger_pg() -> Iterator[SimpleNamespace]:
    """`repo` is of the unprivileged app role, `admin` a superuser in the same database."""
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as made:
        apply_migrations(admin_url, made, *(path.name for path in sorted(hub_pg.MIGRATIONS.glob("*.sql"))))
        dsn = make_conninfo(made, options="-c lock_timeout=10000")  # a lock that is never released fails the test
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(made)["dbname"], options="-c lock_timeout=5000")
        with psycopg.connect(admin_dsn, autocommit=True, row_factory=psycopg.rows.dict_row) as admin, \
                PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, plain_dsn=made, admin_dsn=admin_dsn, admin=admin, repo=repo,
                                  role=conninfo_to_dict(made)["user"])


class Box:
    def __init__(self, pg: SimpleNamespace) -> None:
        self.pg, self.admin, self.repo = pg, pg.admin, pg.repo
        self.tenant = f"hub778-pr4-{uuid4().hex[:12]}"
        self.ledger = PostgresMetabolismLedger(pg.repo, "observe")
        self.recorder = MetabolismLedgerRecorder(self.ledger)

    # room 2

    def put(self, *, age: timedelta = 11 * MINUTE, tenant: str | None = None, recorded: bool = False,
            text: str | None = None, **fields: Any) -> str:
        """A document that was saved `age` ago. A memory, whose text is stored, unless told otherwise."""
        text = text or f"{CANARY} text {uuid4().hex}"
        fields = {"tier": "group", "owner_id": "owner", "allowed_roles": ["dev"], "source_type": "mcp_memory"} | fields
        doc = DocumentRecord(**{
            "tenant_id": tenant or self.tenant, "title": f"{CANARY} title", "source_filename": f"{CANARY}/{uuid4().hex}.md",
            "raw_content": text} | fields)
        with self.repo._connect() as conn, conn.cursor() as cur:
            self.repo.insert_document(cur, doc, [])
        self.change(str(doc.id), age=age)
        if recorded:
            self.record(str(doc.id), text)
        return str(doc.id)

    def put_folder_file(self, **fields: Any) -> str:
        return self.put(**{"source_type": "local_sync", "raw_content": None, "linked_repo": f"/{CANARY}"} | fields)

    def change(self, document_id: str, *, age: timedelta | None = None, created: timedelta | None = None, **columns: Any) -> None:
        """Out of band: neither updated_at nor the ledger notices, unless `age` is given."""
        for column, value in columns.items():
            value = Jsonb(value) if isinstance(value, dict) else value
            self.admin.execute(f"UPDATE public.documents SET {column} = %s WHERE id = %s", (value, document_id))
        if age is not None:
            self.admin.execute("UPDATE public.documents SET created_at = now() - %s::interval, updated_at = now() - %s::interval WHERE id = %s",
                               (created or age, age, document_id))

    def doc(self, document_id: str) -> DocumentRecord:
        return self.repo.get_document(UUID(document_id))

    # room 1

    def record(self, document_id: str, text: str | None = None) -> None:
        """What a save or a sync writes when nothing goes wrong."""
        self.recorder.sync_document(self.doc(document_id), raw_content=text)

    def add_event(self, about: str, kind: LedgerEventKind, *, rows: Any = None, **fields: Any) -> None:
        """An event as an approved batch or a burn writes it. `rows` is an open transaction of the ledger."""
        def write(room: Any) -> None:
            own, doc = room.events(about), self.doc(about)
            room.add_event(LedgerEvent.model_validate({
                "event_id": uuid4().hex, "sequence": room.last_sequence() + 1, "kind": kind, "document_id": about,
                "content_fingerprint": own[-1].content_fingerprint if own else fingerprint_content(doc.raw_content),
                "knowledge_kind": "working", "access": own[-1].access if own else access_of(doc),
                "occurred_at": datetime.fromisoformat("2026-01-01T00:00:00+00:00"), "approval_id": "approved",
                "reason": "approved"} | fields, strict=False))
        if rows is not None:
            write(rows)
        else:
            with self.ledger._transaction(self.tenant, write=True) as room:
                write(room)

    def demote(self, document_id: str, how: str) -> None:
        if how == "composted":  # only the event of the summary says so; the ledger of the document itself looks active
            self.add_event(document_id, LedgerEventKind.COMPOST_PROMOTED, document_id=str(uuid4()),
                           content_fingerprint=f"sha256:{uuid4().hex * 2}", source_document_ids=(document_id,))
        else:
            self.add_event(document_id, LedgerEventKind.STATUS_CHANGED, target_status=how)

    def put_access_pairs(self) -> dict[str, tuple[AccessEnvelope, AccessEnvelope]]:
        """A document for every pair of ACCESS: what the ledger says, and what the document says now."""
        pairs = {}
        for number, (old, new) in enumerate(product(ACCESS, ACCESS)):
            doc_id = str(uuid4())
            text = f"{CANARY} {doc_id}"
            pairs[doc_id] = before, _ = _envelope(self.tenant, old), _envelope(self.tenant, new)
            self.admin.execute(
                """INSERT INTO public.documents (id, tenant_id, workspace_id, title, tier, owner_id, allowed_roles, scope_labels,
                       source_type, source_filename, raw_content, created_at, updated_at)
                   VALUES (%s, %s, 'w', 'title', %s, %s, %s, %s, 'mcp_memory', 'a.md', %s, now() - interval '1 hour', now() - interval '1 hour')""",
                (doc_id, self.tenant, new["tier"], new["owner_id"], new["allowed_roles"], Jsonb(new["scope_labels"]), text))
            self.admin.execute(
                """INSERT INTO public.knowledge_events (tenant_id, event_id, sequence, event_kind, document_id, content_fingerprint,
                       knowledge_kind, access_envelope, occurred_at)
                   VALUES (%s, %s, %s, 'recorded', %s, %s, 'working', %s, now() - interval '1 hour')""",
                (self.tenant, doc_id, number + 1, doc_id, fingerprint_content(text), Jsonb(serialize_access_envelope(before))))
        return pairs

    def events(self, document_id: str | None = None) -> list[dict[str, Any]]:
        return self.admin.execute(
            """SELECT * FROM public.knowledge_events WHERE (tenant_id = %s OR %s::text IS NOT NULL)
               AND (%s::text IS NULL OR document_id = %s) ORDER BY sequence""",
            (self.tenant, document_id, document_id, document_id)).fetchall()

    def bodies(self, document_id: str) -> list[str]:
        return [row["raw_content"] for row in self.admin.execute(
            "SELECT raw_content FROM public.knowledge_bodies WHERE document_id = %s", (document_id,)).fetchall()]

    def everything(self) -> dict[str, list[dict[str, Any]]]:
        """All rows of all tenants that the two classes could have changed."""
        return {table: self.admin.execute(f"SELECT * FROM public.{table} ORDER BY 1, 2, 3").fetchall()
                for table in ("knowledge_events", "knowledge_bodies", "documents", "document_chunks", "healing_events")}

    # the classes under test

    def probe(self, repo: Any = None, mode: str = "observe") -> h.HealthProbeResult:
        found = new_module().LedgerHealthProbe(repo or self.repo, mode=mode).probe(self.tenant)
        assert isinstance(found, h.HealthProbeResult) and found.probe == "ledger"
        assert CANARY not in found.model_dump_json() + repr(found)
        assert len({anomaly.target_key for anomaly in found.anomalies}) == len(found.anomalies), "one finding for a document"
        return found

    def found(self) -> dict[str, h.AnomalyKind]:
        """What the probe says about each document. It has to have looked."""
        result = self.probe()
        assert result.status is not h.ProbeStatus.UNAVAILABLE
        return {anomaly.target_key: anomaly.kind for anomaly in result.anomalies}

    def executor(self, repo: Any = None, mode: str = "observe") -> h.HealingExecutorPort:
        return new_module().LedgerBackfillExecutor(repo or self.repo, mode=mode)

    def heal(self, document_id: str) -> None:
        self.executor().execute(self.tenant, document_id)

    def refuses(self, document_id: str, tenant: str | None = None) -> None:
        """The document is not a target of the action (any more), and nothing at all is written."""
        executor, before = self.executor(), self.everything()
        with pytest.raises(h.TargetChangedError) as refused:
            executor.execute(tenant or self.tenant, document_id)
        assert CANARY not in shown(refused.value)
        assert self.everything() == before


def shown(error: BaseException) -> str:
    """The error as a log would print it, with all it was raised from."""
    return repr(error) + "".join(traceback.format_exception(error))


@pytest.fixture
def box(ledger_pg: SimpleNamespace, caplog: pytest.LogCaptureFixture) -> Iterator[Box]:
    caplog.set_level(logging.DEBUG, logger="knowgate")
    yield Box(ledger_pg)
    logged = [logging.Formatter().format(record) for record in caplog.get_records("call")]  # caplog.text is empty again by now
    assert not [text for text in logged if CANARY in text]
