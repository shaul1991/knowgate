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
# model_mismatch: the current model is that of the newest document. Every save is a new document, so created_at is when a
# model was used. The day begins with the first document of the current model after the first one of another model. It does
# not begin again when another model comes back: two processes with different models would take turns for good. One
# reindexing ends all of them, so they are one finding, which names the newest.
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
    WHERE (SELECT min(s.created_at) FROM saved s, newest WHERE s.first_model = model AND s.last_model = model AND s.created_at >= (
              SELECT min(created_at) FROM saved, newest WHERE first_model <> model OR last_model <> model))
          NOT BETWEEN statement_timestamp() - interval '24 hours' AND statement_timestamp() + interval '24 hours'
    UNION ALL
    SELECT 1, d.id, 'no_chunks', 1 FROM saved s JOIN public.documents d ON d.id = s.id AND d.tenant_id = %(tenant)s
    WHERE s.last_model IS NULL
      AND s.created_at NOT BETWEEN statement_timestamp() - interval '1 hour' AND statement_timestamp() + interval '1 hour'
      AND CASE WHEN d.raw_content IS NULL THEN d.source_type = 'local_sync' ELSE btrim(d.raw_content, %(blanks)s) <> '' END
    ORDER BY rank, target_key LIMIT %(limit)s) found ON true
ORDER BY found.rank, found.target_key"""

# New saves name their immediate predecessor. For old data accept a timestamp link
# only when one archive points at one save. The archive's own start can be tied.
# Walk backwards from each end to a publication or an interrupted history.
# Only the last step can be shared. ID maps avoid repeated table scans.
_MEMOS = """
WITH saves AS MATERIALIZED (
    SELECT id, status, created_at, updated_at, {predecessor} AS prior,
           starts_with(COALESCE(latest_code_sha, ''), %(pending)s) AS waits,
           latest_code_sha IN (%(pending)s || '-:', %(pending)s || 'classifier:') AS empty_history,
           -- Replacing a nonempty memo adds its digest to the pending set. The
           -- converse is unsafe: recovery can add a digest without a replacement.
           bool_and(coalesce(verified_commit_sha ~ '^mcp-sha256:[0-9a-f]{{16}}$'
               AND verified_commit_sha <> 'mcp-sha256:' || left(encode(sha256(''::bytea), 'hex'), 16), false))
               OVER (PARTITION BY workspace_id, owner_id, source_filename) AS nonempty_versions,
           -- Every save of the writer stores a digest. Only rows without one cannot tell.
           verified_commit_sha IS NOT NULL AS digested,
           -- One save adds two digests at most: the body it found and one accepted
           -- remote body. A third one came from a memo that still waited. With no
           -- earlier waiting save left, that memo is gone, or it was confirmed after
           -- this save replaced it, or it did not start before this save. An old wait
           -- can leave the same rows in each case, so the save needs review.
           {predecessor} IS NULL AND split_part(latest_code_sha, ',', 3) <> ''
               AND created_at = min(created_at) FILTER (WHERE starts_with(latest_code_sha, %(pending)s))
                   OVER (PARTITION BY workspace_id, owner_id, source_filename) AS lost,
           CASE WHEN workspace_id <> ALL(%(workspaces)s::text[]) THEN 'no_repository'
                WHEN starts_with(latest_code_sha, %(pending)s || 'classifier:') THEN 'review_deferred'
                ELSE 'publish_deferred' END AS detail,
           dense_rank() OVER (ORDER BY workspace_id, owner_id, source_filename) AS memo,
           count(*) OVER (PARTITION BY workspace_id, owner_id, source_filename) AS versions_count,
           count(*) OVER (PARTITION BY workspace_id, owner_id, source_filename, created_at) AS starts,
           count(*) FILTER (WHERE status = 'archived')
               OVER (PARTITION BY workspace_id, owner_id, source_filename, updated_at) AS ends
    FROM public.documents
    WHERE tenant_id = %(tenant)s AND source_type = 'mcp_memory' AND cardinality(%(workspaces)s::text[]) > 0),
memos AS (
    SELECT memo, count(*) FILTER (WHERE status = 'active') = 1 AS single_active,
           CASE WHEN count(*) FILTER (WHERE status = 'active') = 1 THEN
               max(prior[1]::text) FILTER (WHERE status = 'active') END AS active_parent,
           jsonb_object_agg(id, jsonb_build_object(
               'since', CASE WHEN waits THEN created_at END,
               'published', NOT waits AND created_at <= statement_timestamp() + interval '24 hours',
               'inactive', status IN ('archived', 'deprecated'),
               'signal', CASE WHEN status = 'active' AND waits THEN detail END,
               'independent', empty_history AND nonempty_versions,
               'lost', waits AND lost,
               -- Hashes alone do not say which memo a save replaced, or that it
               -- replaced one. This counts only where no parent was found.
               'may_start', waits AND digested,
               'restorable', waits AND digested AND (status <> 'active' OR updated_at <> created_at),
               'parent', CASE WHEN prior IS NULL THEN NULL WHEN cardinality(prior) = 0 THEN 'first'
                              ELSE coalesce(prior[1]::text, 'gap') END,
               'stamp', CASE WHEN starts = 1 THEN extract(epoch FROM created_at)::text END)) AS versions,
           jsonb_object_agg(extract(epoch FROM updated_at), id) FILTER (
               WHERE status = 'archived' AND ends = 1 AND updated_at <> created_at) AS hints
    FROM saves WHERE versions_count > 1 GROUP BY memo HAVING bool_or(status = 'active' AND waits)),
bounds AS (
    SELECT history.* FROM memos CROSS JOIN LATERAL (
        WITH RECURSIVE candidates AS (
            -- An archived timestamp cannot move the recorded last replacement to a different save.
            SELECT key, hints->>(value->>'stamp') AS stamped,
                   coalesce(value->>'parent', nullif(hints->>(value->>'stamp'), active_parent),
                            CASE WHEN (value->>'independent')::boolean THEN 'first'
                                 WHEN (value->>'lost')::boolean THEN 'missing' END) AS parent
            FROM jsonb_each(versions)),
        links AS (
            SELECT key, CASE WHEN parent IS NULL OR parent IN ('first', 'gap') THEN parent
                             WHEN NOT (versions ? parent) THEN 'missing'
                             WHEN NOT coalesce((versions->parent->>'inactive')::boolean, false) THEN 'gap'
                             WHEN count(*) OVER claims = 1 THEN parent
                             -- A unique archive time may be the last replacement of an already used parent.
                             -- A restored version cannot have replaced itself or its own successors.
                             WHEN single_active AND bool_or(key IN (parent, versions->parent->>'parent'))
                                  OVER claims IS NOT TRUE THEN parent
                             ELSE 'gap' END AS parent,
                   stamped, count(*) OVER claims > 1 AS shared,
                   bool_or(stamped = parent) OVER claims AS last_use_known
            FROM candidates WINDOW claims AS (PARTITION BY parent)),
        -- A legacy restore can leave an obsolete link on a version replaced more
        -- than once. Cut it before finding the ends so the older run still gets
        -- a walk of its own when the active save has no known predecessor.
        -- A cut by itself is not evidence of a missing row or an interrupted pointer.
        segments AS (
            SELECT key, last_use_known, CASE WHEN stamped = parent THEN parent END AS pinned,
                   -- Restoration cannot attach another history before a recorded
                   -- first save or turn a published predecessor into a wait.
                   CASE WHEN parent IN ('first', 'gap', 'missing')
                          OR (versions->parent->>'published')::boolean THEN parent
                        WHEN restored ? key THEN 'cut'
                        ELSE parent END AS parent
            FROM links CROSS JOIN (
                SELECT jsonb_object_agg(parent, true) FILTER (WHERE shared AND parent IS NOT NULL) AS restored
                FROM links) forks),
        graph AS (
            SELECT jsonb_object_agg(key, parent) AS parents,
                   jsonb_object_agg(parent, true) FILTER (WHERE parent IS NOT NULL) AS children,
                   jsonb_object_agg(key, pinned) FILTER (WHERE pinned IS NOT NULL) AS last_uses,
                   jsonb_object_agg(pinned, true) FILTER (WHERE pinned IS NOT NULL) AS used_up,
                   -- The last use rules out a later replacement, not an earlier
                   -- one. A restored run can have started at an earlier use of
                   -- any root or publication, even one with a pinned last use.
                   min((versions->key->>'since')::timestamptz) AS oldest_version,
                   max(CASE WHEN (versions->key->>'published')::boolean THEN 'infinity'::timestamptz
                            WHEN parent = 'first' THEN (versions->key->>'since')::timestamptz END) AS newest_start,
                   bool_or((versions->parent->>'since') IS NOT NULL AND last_use_known IS NOT TRUE) AS possible_reuse
            FROM segments),
        -- A publication rules out later reuse of a pinned run as a separate
        -- origin. It cannot cancel a parent's wait on a sibling's own path.
        settled(id) AS (
            SELECT pinned FROM segments WHERE pinned IS NOT NULL AND (versions->key->>'published')::boolean
            UNION
            SELECT last_uses->>id FROM settled, graph WHERE last_uses ? id),
        walk(tail, id, parent, depth) AS (
            SELECT key, key, parent, 0 FROM segments, graph
            WHERE NOT coalesce(children ? key, false) AND key NOT IN (SELECT id FROM settled)
            UNION ALL
            SELECT tail, parent, parents->>parent, depth + 1 FROM walk, graph
            WHERE versions ? parent AND NOT (versions->id->>'published')::boolean),
        -- At each version the inherited wait includes every earlier pending save
        -- on that path. Restoring an interior version excludes its later children.
        waits AS (
            SELECT tail, id, parent, coalesce(min((versions->id->>'since')::timestamptz)
                OVER (PARTITION BY tail ORDER BY depth DESC), 'infinity') AS since
            FROM walk),
        runs AS (
            SELECT tail, versions->tail->>'signal' AS signal,
                   min(since) AS since,
                   max(since) FILTER (WHERE NOT coalesce(used_up ? id, false)) AS available_since,
                   bool_or((versions->id->>'published')::boolean OR parent = 'first') AS closed,
                   bool_or(parent IN ('gap', 'missing') AND NOT (versions->id->>'published')::boolean) AS broken,
                   bool_or(parent = 'missing' AND NOT (versions->id->>'published')::boolean) AS missing,
                   bool_or(parent IS NULL AND (versions->id->>'may_start')::boolean) AS may_start,
                   bool_or(parent IS NULL AND (versions->id->>'restorable')::boolean) AS earlier_use,
                   bool_or(parent = 'cut') AS cut
            FROM waits CROSS JOIN graph GROUP BY tail),
        -- A final legacy save may itself replace a restored run. Bound both
        -- ends by the starts that run could inherit before its last use.
        possibilities AS (
            -- While the start or the last use of any save is open, an earlier app can have
            -- put that save back. This save may have replaced it and inherited the oldest wait.
            SELECT runs.*, least(min(since) OVER (), CASE WHEN possible_reuse OR bool_or(earlier_use OR cut OR broken)
                                                          OVER () THEN oldest_version END) AS earliest,
                   -- A dangling ID or an unexplained third digest counts even in another waiting run.
                   bool_or(missing) OVER () AS possible_loss,
                   -- An independent start is an alternative to inheritance,
                   -- not evidence against earlier use of the same version.
                   max(greatest(CASE WHEN may_start THEN since END,
                                CASE WHEN earlier_use THEN least(available_since, newest_start)
                                     WHEN signal IS NULL THEN available_since
                                     WHEN cut THEN since END)) OVER () AS latest,
                   bool_or(since BETWEEN statement_timestamp() - interval '24 hours'
                                     AND statement_timestamp() + interval '24 hours') OVER () AS any_recent
            FROM runs CROSS JOIN graph)
        SELECT tail::uuid AS target_key, signal, since, closed, broken, possible_loss, earliest, any_recent,
               least(since, coalesce(latest, earliest)) AS latest
        FROM possibilities WHERE signal IS NOT NULL) history
    UNION ALL
    -- A single save needs no traversal. A nonempty parent here means an interrupted history.
    SELECT id, detail, created_at, coalesce(cardinality(prior), 0) = 0 AND NOT lost, cardinality(prior) = 1 OR lost,
           false, created_at, true, created_at
    FROM saves WHERE versions_count = 1 AND status = 'active' AND waits),
findings AS (
    SELECT target_key, CASE WHEN closed OR broken THEN since ELSE latest END AS since,
           CASE WHEN since < statement_timestamp() - interval '24 hours' THEN signal
                WHEN closed THEN CASE WHEN since > statement_timestamp() + interval '24 hours' THEN signal END
                WHEN broken THEN 'order_unknown'
                WHEN latest < statement_timestamp() - interval '24 hours' OR NOT any_recent THEN signal
                WHEN possible_loss OR earliest < statement_timestamp() - interval '24 hours'
                  OR latest > statement_timestamp() + interval '24 hours' THEN 'order_unknown' END AS detail_code
    FROM bounds)
SELECT looked.*, found.target_key, found.detail_code, 1 AS count FROM (
    SELECT count(*) AS examined, statement_timestamp() AS read_at FROM saves WHERE status = 'active') looked
LEFT JOIN (
    SELECT * FROM findings WHERE detail_code IS NOT NULL
    ORDER BY detail_code = 'order_unknown', since, target_key LIMIT %(limit)s) found ON true
ORDER BY found.detail_code = 'order_unknown', found.since, found.target_key"""

# A node is reported once, for the first of these that fits, but a stop does not hide an unconfirmed effect: whether
# something happened outside is still to be found out. Nothing lifts a stop, so all of them are one finding, which names
# the newest. runner._may_go_out refuses a node with an unconfirmed effect, and one whose lease ran out after the first
# attempt or after a fault. Only the execution cycle asks it, so without the cycle a lease that ran out is taken over. An
# effect of a run that is alive may still be confirmed by it. No lease is longer than 15 minutes, so one that ends in
# more than an hour keeps nobody alive and only blocks its node.
_EXECUTION = """
WITH stopped AS MATERIALIZED (
    SELECT task_key, node_id FROM public.task_execution_faults WHERE tenant_id = %(tenant)s
    GROUP BY task_key, node_id HAVING bool_or(severity = 'P0' OR seq >= %(max_faults)s)),
nodes AS MATERIALIZED (
    SELECT n.task_key, n.node_id, n.lease_id, n.attempt, n.lease_expires_at, n.status = 'running' AS running,
           n.lease_expires_at > statement_timestamp() + interval '1 hour' AS endless,
           s.node_id IS NOT NULL AS stopped
    FROM public.task_execution_nodes n LEFT JOIN stopped s USING (task_key, node_id)
    WHERE n.tenant_id = %(tenant)s AND n.node_id <> %(plan)s),
effects AS MATERIALIZED (
    SELECT DISTINCT ON (e.task_key, e.node_id) e.task_key, e.node_id, e.lease_id
    FROM public.task_execution_effects e JOIN nodes n USING (task_key, node_id)
    WHERE e.tenant_id = %(tenant)s AND e.status = 'intended'
      AND e.intended_at NOT BETWEEN statement_timestamp() - interval '1 hour' AND statement_timestamp() + interval '1 hour'
      AND NOT (n.running AND n.lease_expires_at > statement_timestamp() AND NOT n.endless)
    ORDER BY e.task_key, e.node_id, e.intended_at, e.effect_key)
SELECT looked.*, found.target_key, found.detail_code, found.count FROM (
    SELECT (SELECT count(*) FROM nodes) AS examined, statement_timestamp() AS read_at) looked
LEFT JOIN (
    (SELECT 0 AS rank, f.lease_id AS target_key, 'task_stopped' AS detail_code, (SELECT count(*) FROM stopped) AS count
     FROM public.task_execution_faults f JOIN stopped s USING (task_key, node_id) WHERE f.tenant_id = %(tenant)s
     ORDER BY f.recorded_at DESC, f.task_key, f.node_id, f.seq DESC LIMIT 1)
    UNION ALL
    SELECT 1, lease_id, 'effect_unconfirmed', 1 FROM effects
    UNION ALL
    SELECT 2, n.lease_id, 'retry_lease_expired', 1 FROM nodes n
    WHERE n.running AND NOT n.stopped AND (n.endless OR %(cycle)s AND n.lease_expires_at < statement_timestamp() - interval '1 hour'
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

    def _query(self, cur: Any) -> str:
        return self._statement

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
            return cur.execute(self._query(cur), {"tenant": tenant_id, "limit": _MAX_ANOMALIES + 1, **self._values()}).fetchall()


class EmbeddingHealthProbe(_DetectOnlyProbe):
    """A HealthProbePort. It lists the active documents that search cannot find (S4). It asks no embedding model."""

    name = "embeddings"
    _kind, _statement, _reads_chunks = AnomalyKind.EMBEDDING_GAP, _EMBEDDINGS, True

    def _values(self) -> dict[str, Any]:
        return {"blanks": _BLANKS}


class MemoryPublishHealthProbe(_DetectOnlyProbe):
    """A HealthProbePort. It lists the memos that GitHub has been missing for more than a day (S3). It does not ask GitHub."""

    name = "memory_publish"
    _kind = AnomalyKind.MEMORY_PUBLISH_DEFERRED
    _statement = _MEMOS.format(predecessor="memory_predecessor")

    def _query(self, cur: Any) -> str:
        if PostgresKnowledgeRepository.has_memory_order(cur):
            return self._statement
        return _MEMOS.format(predecessor="NULL::uuid[]")

    def __init__(self, repo: PostgresKnowledgeRepository, *, workspaces: Collection[str] | None,
                 statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        """`workspaces` have a repository. None: the setting that names them cannot be read, so nothing can be said. If
        there are none at all, nobody publishes and nothing waits."""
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

    def __init__(self, repo: PostgresKnowledgeRepository, *, cycle: bool = True,
                 statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        """`cycle`: the execution cycle is on, and with it the check that asks for a person after a retry."""
        super().__init__(repo, statement_timeout=statement_timeout)
        self._cycle = cycle

    def _values(self) -> dict[str, Any]:
        return {"max_faults": MAX_FAULTS, "plan": PLAN_NODE, "cycle": self._cycle}
