"""What self-healing sees of saved documents, of memos on their way to GitHub, and of the execution ledger.

These probes only report. Each is one statement in a read-only transaction, so it never sees a save half done. Every
table is limited to the tenant by the statement too: `documents` has no row security, and `app.admin_sync` shows the
chunks of all tenants. Targets are UUIDs: the key of a task or a node is free text.

A time that is further in the future than the grace of a rule is reported like one that is too long ago: the row would
otherwise stay hidden until then. A statement always returns a row, with no target if it found nothing.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import timedelta
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    HealthProbeResult,
    ProbeStatus,
)
from knowgate.domain.models import GITHUB_PENDING_PREFIX
from knowgate.status.execution import MAX_FAULTS, PLAN_NODE

_MAX_ANOMALIES = 100
# What str.strip() removes. A text of nothing else gets no chunk, and `\s` of PostgreSQL knows fewer of them.
_BLANKS = "".join(char for char in map(chr, range(0x10000)) if char.isspace())

# no_chunks: only if there surely was a text. Folder sync skips empty files and does not store the text of the others;
# an upload without a stored text may have been empty. The text is read only for documents without a chunk.
# model_mismatch: the current model is that of the newest document, in use since the first document after the last one of
# another model. Every save is a new document, so created_at is when a model was used. One reindexing ends all of them,
# so they are one finding, which names the newest.
_EMBEDDINGS = """
WITH saved AS MATERIALIZED (
    SELECT d.id, d.created_at, min(c.embedding_model COLLATE "C") AS first_model, max(c.embedding_model COLLATE "C") AS last_model
    FROM public.documents d LEFT JOIN public.document_chunks c ON c.document_id = d.id AND c.tenant_id = %(tenant)s
    WHERE d.tenant_id = %(tenant)s AND d.status = 'active' GROUP BY d.id),
newest AS (SELECT last_model AS model FROM saved WHERE last_model IS NOT NULL ORDER BY created_at DESC, id DESC LIMIT 1),
other AS (
    SELECT id, created_at FROM saved, newest WHERE first_model <> model OR last_model <> model
    ORDER BY created_at DESC, id DESC LIMIT 1)
SELECT looked.*, found.target_key, found.detail_code, found.count FROM (
    SELECT count(*) AS examined, statement_timestamp() AS read_at FROM saved) looked
LEFT JOIN (
    SELECT 0 AS rank, other.id AS target_key, 'model_mismatch' AS detail_code,
           (SELECT count(*) FROM saved, newest WHERE first_model <> model OR last_model <> model) AS count FROM other
    WHERE (SELECT min(s.created_at) FROM saved s WHERE s.last_model IS NOT NULL AND (s.created_at, s.id) > (other.created_at, other.id))
          NOT BETWEEN statement_timestamp() - interval '24 hours' AND statement_timestamp() + interval '24 hours'
    UNION ALL
    SELECT 1, d.id, 'no_chunks', 1 FROM saved s JOIN public.documents d ON d.id = s.id AND d.tenant_id = %(tenant)s
    WHERE s.last_model IS NULL
      AND s.created_at NOT BETWEEN statement_timestamp() - interval '1 hour' AND statement_timestamp() + interval '1 hour'
      AND CASE WHEN d.raw_content IS NULL THEN d.source_type = 'local_sync' ELSE btrim(d.raw_content, %(blanks)s) <> '' END
    ORDER BY rank, target_key LIMIT %(limit)s) found ON true
ORDER BY found.rank, found.target_key"""

# Every save of a memo is a new version, so its wait began with the first version after the last one that was published.
# An archived version keeps its mark when a later one is published.
_MEMOS = """
WITH versions AS MATERIALIZED (
    SELECT id, workspace_id, owner_id, source_filename, status, created_at, latest_code_sha,
           starts_with(COALESCE(latest_code_sha, ''), %(pending)s) AS waits
    FROM public.documents WHERE tenant_id = %(tenant)s AND source_type = 'mcp_memory' AND workspace_id = ANY(%(workspaces)s::text[])),
published AS (
    SELECT workspace_id, owner_id, source_filename, max(created_at) AS at FROM versions
    WHERE NOT waits AND created_at <= statement_timestamp() + interval '24 hours' GROUP BY 1, 2, 3),
waiting AS (
    SELECT workspace_id, owner_id, source_filename, min(v.created_at) AS since
    FROM versions v LEFT JOIN published p USING (workspace_id, owner_id, source_filename)
    WHERE v.waits AND (p.at IS NULL OR v.created_at >= p.at) GROUP BY 1, 2, 3)
SELECT looked.*, found.target_key, found.detail_code, 1 AS count FROM (
    SELECT count(*) AS examined, statement_timestamp() AS read_at FROM versions WHERE status = 'active') looked
LEFT JOIN (
    SELECT v.id AS target_key, w.since,
           CASE WHEN starts_with(v.latest_code_sha, %(pending)s || 'classifier:') THEN 'review_deferred' ELSE 'publish_deferred' END
           AS detail_code
    FROM versions v JOIN waiting w USING (workspace_id, owner_id, source_filename)
    WHERE v.waits AND v.status = 'active'
      AND w.since NOT BETWEEN statement_timestamp() - interval '24 hours' AND statement_timestamp() + interval '24 hours'
    ORDER BY w.since, v.id LIMIT %(limit)s) found ON true
ORDER BY found.since, found.target_key"""

# A node is reported once, for the first of these that fits. Nothing lifts a stop, so all of them are one finding, which
# names the newest. runner._may_go_out refuses a node with an unconfirmed effect, and one whose lease ran out after the
# first attempt or after a fault. An effect of a run that is alive may still be confirmed by it. No lease is longer than
# 15 minutes, so one that ends in more than an hour keeps nobody alive and only blocks its node.
_EXECUTION = """
WITH stopped AS MATERIALIZED (
    SELECT task_key, node_id FROM public.task_execution_faults WHERE tenant_id = %(tenant)s
    GROUP BY task_key, node_id HAVING bool_or(severity = 'P0' OR seq >= %(max_faults)s)),
nodes AS MATERIALIZED (
    SELECT n.task_key, n.node_id, n.lease_id, n.attempt, n.lease_expires_at, n.status = 'running' AS running,
           n.lease_expires_at > statement_timestamp() + interval '1 hour' AS endless
    FROM public.task_execution_nodes n
    WHERE n.tenant_id = %(tenant)s AND n.node_id <> %(plan)s
      AND NOT EXISTS (SELECT FROM stopped s WHERE (s.task_key, s.node_id) = (n.task_key, n.node_id))),
effects AS MATERIALIZED (
    SELECT DISTINCT ON (e.task_key, e.node_id) e.task_key, e.node_id, e.lease_id
    FROM public.task_execution_effects e JOIN nodes n USING (task_key, node_id)
    WHERE e.tenant_id = %(tenant)s AND e.status = 'intended'
      AND e.intended_at NOT BETWEEN statement_timestamp() - interval '1 hour' AND statement_timestamp() + interval '1 hour'
      AND NOT (n.running AND n.lease_expires_at > statement_timestamp() AND NOT n.endless)
    ORDER BY e.task_key, e.node_id, e.intended_at, e.effect_key)
SELECT looked.*, found.target_key, found.detail_code, found.count FROM (
    SELECT (SELECT count(*) FROM nodes) + (SELECT count(*) FROM stopped) AS examined, statement_timestamp() AS read_at) looked
LEFT JOIN (
    (SELECT 0 AS rank, f.lease_id AS target_key, 'task_stopped' AS detail_code, (SELECT count(*) FROM stopped) AS count
     FROM public.task_execution_faults f JOIN stopped s USING (task_key, node_id) WHERE f.tenant_id = %(tenant)s
     ORDER BY f.recorded_at DESC, f.task_key, f.node_id, f.seq DESC LIMIT 1)
    UNION ALL
    SELECT 1, lease_id, 'effect_unconfirmed', 1 FROM effects
    UNION ALL
    SELECT 2, n.lease_id, 'retry_lease_expired', 1 FROM nodes n
    WHERE n.running AND (n.endless OR n.lease_expires_at < statement_timestamp() - interval '1 hour'
          AND (n.attempt > 1 OR EXISTS (SELECT FROM public.task_execution_faults f WHERE f.tenant_id = %(tenant)s
               AND (f.task_key, f.node_id) = (n.task_key, n.node_id))))
      AND NOT EXISTS (SELECT FROM effects e WHERE (e.task_key, e.node_id) = (n.task_key, n.node_id))
    ORDER BY rank, target_key LIMIT %(limit)s) found ON true
ORDER BY found.rank, found.target_key"""


class _DetectOnlyProbe:
    name: str
    _kind: AnomalyKind
    _statement: str
    _reads_documents = True
    _reads_chunks = False

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        self._repo, self._timeout_ms = repo, statement_timeout // timedelta(milliseconds=1)

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            rows = self._rows(tenant_id)
            anomalies = tuple(
                Anomaly(kind=self._kind, target_key=str(row["target_key"]), detail_code=row["detail_code"], observed_at=row["read_at"],
                        count=row["count"])
                for row in rows if row["target_key"] is not None)
        except Exception:  # noqa: BLE001 - it could not look, and the message may show a row
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=anomalies[:_MAX_ANOMALIES], truncated=len(anomalies) > _MAX_ANOMALIES, examined=rows[0]["examined"])

    def _values(self) -> dict[str, Any]:
        """What the statement needs besides the tenant and the limit."""
        return {}

    def _rows(self, tenant_id: str) -> list[dict[str, Any]]:
        if not tenant_id.strip():  # row security would answer with no rows
            raise ValueError("tenant_id is required")
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SELECT set_config('app.tenant_id', %s, true), set_config('statement_timeout', %s, true)",
                        (tenant_id, f"{self._timeout_ms}ms"))
            if self._reads_chunks:
                # Without it, row security hides the chunks of other workspaces and of personal documents. It has to end
                # with this transaction: on a pooled connection it would show the chunks of all tenants to the next user.
                cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
            if self._reads_documents and cur.execute(
                    "SELECT relrowsecurity AS on FROM pg_class WHERE oid = 'public.documents'::regclass").fetchone()["on"]:
                raise RuntimeError("documents has row security, so some may be left out without a word")
            return cur.execute(self._statement, {"tenant": tenant_id, "limit": _MAX_ANOMALIES + 1, **self._values()}).fetchall()


class EmbeddingHealthProbe(_DetectOnlyProbe):
    """A HealthProbePort. It lists the active documents that search cannot find (S4). It asks no embedding model."""

    name = "embeddings"
    _kind, _statement, _reads_chunks = AnomalyKind.EMBEDDING_GAP, _EMBEDDINGS, True

    def _values(self) -> dict[str, Any]:
        return {"blanks": _BLANKS}


class MemoryPublishHealthProbe(_DetectOnlyProbe):
    """A HealthProbePort. It lists the memos that GitHub has been missing for more than a day (S3). It does not ask GitHub."""

    name = "memory_publish"
    _kind, _statement = AnomalyKind.MEMORY_PUBLISH_DEFERRED, _MEMOS

    def __init__(self, repo: PostgresKnowledgeRepository, *, workspaces: Collection[str] | None,
                 statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        """`workspaces` have a repository. None: the setting that names them cannot be read, so nothing can be said."""
        super().__init__(repo, statement_timeout=statement_timeout)
        self._workspaces = workspaces

    def _values(self) -> dict[str, Any]:
        if self._workspaces is None:
            raise ValueError("the workspaces with a repository are unknown")
        return {"pending": GITHUB_PENDING_PREFIX, "workspaces": list(self._workspaces)}


class ExecutionHealthProbe(_DetectOnlyProbe):
    """A HealthProbePort. It lists the runs that go on only with a person (E2, E3)."""

    name = "execution"
    _kind, _statement, _reads_documents = AnomalyKind.EXECUTION_STUCK, _EXECUTION, False

    def _values(self) -> dict[str, Any]:
        return {"max_faults": MAX_FAULTS, "plan": PLAN_NODE}
