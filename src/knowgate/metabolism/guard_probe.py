"""What self-healing sees of the access guards that every chunk copies from its document (L5).

It only reports. Which side is right is for a person to say, so this has no executor.
"""

from __future__ import annotations

from datetime import timedelta

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    HealthProbeResult,
    ProbeStatus,
)

_MAX_ANOMALIES = 100

# The chunks are not limited to the tenant: one that carries the name of another tenant is the worst case. They are
# reached only through a document of the tenant. MATERIALIZED keeps ORDER BY and LIMIT away from the join: the planner
# would otherwise fetch the chunks one by one in the order of an index, which takes minutes instead of seconds.
_MISALIGNED = """
WITH misaligned AS MATERIALIZED (
    SELECT DISTINCT d.id FROM public.documents d JOIN public.document_chunks c ON c.document_id = d.id
    WHERE d.tenant_id = %(tenant)s
      AND (c.tenant_id, c.doc_status, c.workspace_id, c.tier, c.owner_id, c.allowed_roles, c.scope_labels)
          IS DISTINCT FROM (d.tenant_id, d.status, d.workspace_id, d.tier, d.owner_id, d.allowed_roles, d.scope_labels))
SELECT looked.*, found.id FROM (
    SELECT count(*) AS examined, statement_timestamp() AS read_at FROM public.documents WHERE tenant_id = %(tenant)s) looked
LEFT JOIN (SELECT id FROM misaligned ORDER BY id LIMIT %(limit)s) found ON true ORDER BY found.id"""


class GuardHealthProbe:
    """A HealthProbePort. It lists the documents that have a chunk with another guard, whatever their status is."""

    name = "room2_guards"

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        self._repo, self._timeout_ms = repo, statement_timeout // timedelta(milliseconds=1)

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            if not tenant_id.strip():
                raise ValueError("tenant_id is required")
            with self._repo._connect() as conn, conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                # Without admin_sync, row security hides most chunks. With it, it shows those of every tenant, so it has
                # to end with this transaction: the connection goes back to the pool.
                cur.execute(
                    """SELECT set_config('app.tenant_id', %s, true), set_config('app.admin_sync', 'on', true),
                              set_config('statement_timeout', %s, true)""", (tenant_id, f"{self._timeout_ms}ms"))
                if cur.execute("SELECT relrowsecurity AS on FROM pg_class WHERE oid = 'public.documents'::regclass").fetchone()["on"]:
                    raise RuntimeError("documents has row security, so some may be left out without a word")
                rows = cur.execute(_MISALIGNED, {"tenant": tenant_id, "limit": _MAX_ANOMALIES + 1}).fetchall()
            anomalies = tuple(
                Anomaly(kind=AnomalyKind.ROOM2_GUARD_MISALIGNED, target_key=str(row["id"]), detail_code="guard_mismatch",
                        observed_at=row["read_at"])
                for row in rows if row["id"] is not None)  # one row without a target if nothing was found
        except Exception:  # noqa: BLE001 - it could not look, and the message may show a row
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=anomalies[:_MAX_ANOMALIES], truncated=len(anomalies) > _MAX_ANOMALIES, examined=rows[0]["examined"])
