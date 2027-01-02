"""Documents, runs and improvement states as the product leaves them, for the tests of the detect-only probes (HUB-778 PR 5)."""

from __future__ import annotations

import importlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from itertools import pairwise
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.models import ChunkRecord, DocumentRecord
from knowgate.metabolism.ledger import PostgresMetabolismLedger
from knowgate.metabolism.recorder import MetabolismLedgerRecorder
from knowgate.services.memory_writer import _pending_marker

HOUR, DAY = timedelta(hours=1), timedelta(days=1)
CANARY = "canary-of-a-row"
DIGEST = "sha256:" + "0" * 64
PLAN = "@plan"

# probe name -> module, class. The memory probe also takes the workspaces that have a repository.
PROBES = {
    "room2_guards": ("knowgate.metabolism.guard_probe", "GuardHealthProbe"),
    "embeddings": ("knowgate.status.healing_probe", "EmbeddingHealthProbe"),
    "memory_publish": ("knowgate.status.healing_probe", "MemoryPublishHealthProbe"),
    "execution": ("knowgate.status.healing_probe", "ExecutionHealthProbe"),
    "improvement": ("knowgate.improve.stall_probe", "ImprovementHealthProbe"),
}
KINDS = {"room2_guards": "room2_guard_misaligned", "embeddings": "embedding_gap", "memory_publish": "memory_publish_deferred",
         "execution": "execution_stuck", "improvement": "improve_stalled"}
# A table that each probe cannot do without.
TABLES = {"room2_guards": "document_chunks", "embeddings": "document_chunks", "memory_publish": "documents",
          "execution": "task_execution_nodes", "improvement": "improvement_control_state"}


def build(name: str, repo: Any, **options: Any) -> h.HealthProbePort:
    """Imported inside the tests, so that a missing class fails them and not the collection."""
    module, attribute = PROBES[name]
    if name == "memory_publish":
        options = {"workspaces": ("w",)} | options
    return getattr(importlib.import_module(module), attribute)(repo, **options)


class Spy:
    """A repository that asks each connection, before it goes back, what kind of transaction the probe has used."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self.repo, self.seen = repo, []

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        with self.repo._connect() as conn:
            yield conn
            self.seen.append(conn.execute(
                """SELECT current_setting('transaction_read_only') AS read_only, current_setting('statement_timeout') AS timeout,
                          pg_current_xact_id_if_assigned() IS NULL AS wrote_nothing""").fetchone())


class Box:
    def __init__(self, pg: SimpleNamespace, tenant: str | None = None, *, recorded: bool = False) -> None:
        """`recorded`: every document is in the ledger of the metabolism too, so that a probe of that ledger finds nothing."""
        self.pg, self.admin, self.repo = pg, pg.admin, pg.repo
        self.recorder = MetabolismLedgerRecorder(PostgresMetabolismLedger(pg.repo, "observe")) if recorded else None
        self.tenant = tenant or f"hub778-pr5-{uuid4().hex[:12]}"

    def sql(self, statement: str, *values: Any) -> list[dict[str, Any]]:
        cur = self.admin.execute(statement, values)
        return cur.fetchall() if cur.description else []

    def insert(self, table: str, **row: Any) -> None:
        self.sql(f"INSERT INTO public.{table} ({', '.join(row)}) VALUES ({', '.join(['%s'] * len(row))})", *row.values())

    # documents

    def doc(self, *, chunks: int = 2, model: str = "model-a", age: timedelta = 2 * DAY, **fields: Any) -> str:
        """Saved by the repository itself, `age` ago."""
        doc = DocumentRecord(**{
            "tenant_id": self.tenant, "workspace_id": "w", "title": f"{CANARY} title", "tier": "group", "owner_id": "ann",
            "allowed_roles": ["dev"], "scope_labels": {"env": "prod"}, "source_type": "mcp_memory",
            "source_filename": f"{CANARY}/{uuid4().hex}.md", "raw_content": f"{CANARY} text", "linked_repo": f"{CANARY}/repo",
        } | fields)
        self.repo.save_document(doc, [self.chunk(doc, number, model) for number in range(chunks)])
        if self.recorder is not None:
            self.recorder.sync_document(doc, raw_content=doc.raw_content)
        self.sql("UPDATE public.documents SET created_at = now() - %s, updated_at = now() - %s WHERE id = %s", age, age, doc.id)
        return str(doc.id)

    @staticmethod
    def chunk(doc: DocumentRecord, number: int = 0, model: str = "model-a") -> ChunkRecord:
        return ChunkRecord(
            document_id=doc.id, tenant_id=doc.tenant_id, workspace_id=doc.workspace_id, chunk_index=number, section_path=CANARY,
            raw_text=CANARY, contextual_text=CANARY, embedding=[1.0] + [0.0] * 767, embedding_model=model, tier=doc.tier,
            owner_id=doc.owner_id, allowed_roles=doc.allowed_roles, scope_labels=doc.scope_labels, doc_status=doc.status)

    def set_chunks(self, document_id: str, **columns: Any) -> None:
        for column, value in columns.items():
            self.sql(f"UPDATE public.document_chunks SET {column} = %s WHERE document_id = %s AND chunk_index = 0",
                     Jsonb(value) if isinstance(value, dict) else value, document_id)

    def memo(self, name: str = "memo", *, waits: bool = True, classifier: bool = False, **fields: Any) -> str:
        """One saved version of a memo. `waits`: GitHub does not have it yet."""
        marker = _pending_marker({"0123456789abcdef"}, held_by_classifier=classifier) if waits else "mcp-sha256:0123456789abcdef"
        return self.doc(chunks=1, source_filename=f"{CANARY}/{name}.md", latest_code_sha=marker, **fields)

    def replaced(self, *versions: str) -> None:
        """A legacy save archived its predecessor in the same transaction that created the next version."""
        for old, new in pairwise(versions):
            self.sql("UPDATE documents SET updated_at = (SELECT created_at FROM documents WHERE id = %s) WHERE id = %s", new, old)

    # the execution ledger

    def node(self, status: str = "running", *, node: str | None = None, attempt: int = 2, expired: timedelta | None = 2 * HOUR,
             **fields: Any) -> dict[str, Any]:
        """`expired`: how long ago the lease ran out, or None for a node without a time."""
        row = {"tenant_id": self.tenant, "task_key": f"{CANARY}-{uuid4().hex[:8]}", "node_id": node or f"{CANARY}-node",
               "repo": f"{CANARY}/repo", "status": status, "attempt": attempt, "lease_id": uuid4(), "holder": CANARY,
               "blocked_reason": CANARY if status == "blocked" else None} | fields
        self.insert("task_execution_nodes", **row)
        if expired is not None:
            self.sql("UPDATE public.task_execution_nodes SET lease_expires_at = now() - %s WHERE lease_id = %s", expired, row["lease_id"])
        return row

    def running(self, **fields: Any) -> dict[str, Any]:
        """The CHECK of 038 wants the time of the lease in the same statement."""
        row = self.node("pending", **fields)
        self.sql("UPDATE public.task_execution_nodes SET status = 'running' WHERE lease_id = %s", row["lease_id"])
        return row

    def fault(self, node: dict[str, Any], severity: str = "P1", seq: int = 1, attempt: int | None = None) -> str:
        lease = uuid4()
        self.insert("task_execution_faults", tenant_id=node["tenant_id"], task_key=node["task_key"], node_id=node["node_id"], seq=seq,
                    attempt=attempt or seq, lease_id=lease, user_id="ann", plan_digest="0" * 64, severity=severity,
                    code="unsafe" if severity == "P0" else "timeout")
        return str(lease)

    def effect(self, node: dict[str, Any], *, age: timedelta = 2 * HOUR, confirmed: bool = False) -> str:
        lease, key = uuid4(), uuid4().hex
        self.insert("task_execution_effects", tenant_id=node["tenant_id"], effect_key=key, task_key=node["task_key"],
                    node_id=node["node_id"], action="push", target=f"https://{CANARY}.example", target_version="1",
                    intent_digest="0" * 64, lease_id=lease)
        self.sql("UPDATE public.task_execution_effects SET intended_at = now() - %s WHERE effect_key = %s", age, key)
        if confirmed:
            self.sql("UPDATE public.task_execution_effects SET status = 'confirmed', receipt_digest = %s, confirmed_at = now() "
                     "WHERE effect_key = %s", "0" * 64, key)
        return str(lease)

    # the improvement loop

    def switch(self, mode: str = "off", reason: str | None = None, *, age: timedelta = 2 * HOUR) -> None:
        self.sql("""INSERT INTO public.improvement_control_state (tenant_id, mode, halted_reason, halted_at)
                    VALUES (%s, %s, %s, CASE WHEN %s::text IS NOT NULL THEN now() - %s::interval END)
                    ON CONFLICT (tenant_id) DO UPDATE SET mode = EXCLUDED.mode, halted_reason = EXCLUDED.halted_reason,
                        halted_at = EXCLUDED.halted_at""", self.tenant, mode, reason, reason, age)

    def candidate(self, status: str = "applied", *, over: timedelta | None = 2 * DAY, candidate_id: str | None = None) -> str:
        """`over`: how long ago the observation should have ended."""
        candidate_id, applied = candidate_id or f"improve:{uuid4().hex}", over is not None
        self.sql("""INSERT INTO public.improvement_candidates (tenant_id, candidate_id, workspace_id, kind, status, target_key,
                        target_version, proposal_digest, content_digest, evidence_digest, acl_signature, trust_level, payload_json,
                        applied_version, applied_at, observed_until, created_at, updated_at)
                    VALUES (%s, %s, 'w', 'learned_rule', %s, %s, '1', %s, %s, %s, 'a', 'trusted', %s, %s,
                        now() - %s::interval - interval '14 days', now() - %s::interval, now() - interval '60 days', now())""",
                 self.tenant, candidate_id, status, CANARY, DIGEST, DIGEST, DIGEST, Jsonb({"text": CANARY}), "2" if applied else None, over, over)
        return candidate_id

    # one finding of each kind

    def break_one(self, name: str) -> str:
        """Something that this probe has to find, and its target."""
        if name == "room2_guards":
            document_id = self.doc()
            self.set_chunks(document_id, tier="company")
            return document_id
        if name == "embeddings":
            return self.doc(chunks=0)
        if name == "memory_publish":
            return self.memo(uuid4().hex)
        if name == "execution":
            return str(self.running(expired=-2 * HOUR)["lease_id"])  # with and without the execution cycle
        self.switch(reason="loop_off:1")
        return "improve-loop"

    # the probes

    def probe(self, name: str, repo: Any = None, **options: Any) -> h.HealthProbeResult:
        found = build(name, repo or self.repo, **options).probe(self.tenant)
        assert isinstance(found, h.HealthProbeResult) and found.probe == name
        assert CANARY not in found.model_dump_json() + repr(found)
        assert {anomaly.kind.value for anomaly in found.anomalies} <= {KINDS[name]}
        assert len({anomaly.target_key for anomaly in found.anomalies}) == len(found.anomalies), "each target is reported once"
        return found

    def found(self, name: str, **options: Any) -> dict[str, str]:
        """target -> detail code. The probe has to have looked."""
        result = self.probe(name, **options)
        assert result.status is not h.ProbeStatus.UNAVAILABLE
        return {anomaly.target_key: anomaly.detail_code for anomaly in result.anomalies}

    def everything(self) -> str:
        """All rows of all tenants in every table that a probe or a run could reach."""
        tables = ("documents", "document_chunks", "knowledge_events", "knowledge_bodies", "healing_events", "paid_call_reservations",
                  "task_execution_nodes", "task_execution_effects", "task_execution_faults", "improvement_control_state",
                  "improvement_candidates", "improvement_events", "task_hub_state")
        return json.dumps({table: self.sql(f"SELECT t::text AS row FROM public.{table} t ORDER BY 1") for table in tables})


def is_uuid(text: str) -> bool:
    return str(UUID(text)) == text
