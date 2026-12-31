"""What self-healing sees of an improvement loop that goes on only with a person (E4, E5). It only reports.

The reason of a halt can hold free text, so it is compared in the database and never read.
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
_LOOP = "improve-loop"

# The store gives every `off` a reason, also that of the owner (PostgresImprovementStore.set_mode). A loop that the owner
# switched off is in order, and so is an observation that nobody ends meanwhile. A rollback halts the loop while it runs.
# A time that is too far in the future is reported as well: the row would otherwise stay hidden until then.
_STALLED = """
WITH halt AS (
    SELECT halted_at, starts_with(halted_reason, 'owner_off:') AS by_owner,
           starts_with(halted_reason, 'rollback_in_progress:') AS rolls_back
    FROM public.improvement_control_state WHERE tenant_id = %(tenant)s AND halted_reason IS NOT NULL)
SELECT looked.*, found.target_key, found.detail_code FROM (
    SELECT (SELECT count(*) FROM public.improvement_control_state WHERE tenant_id = %(tenant)s)
           + (SELECT count(*) FROM public.improvement_candidates WHERE tenant_id = %(tenant)s AND status = 'applied') AS examined,
           statement_timestamp() AS read_at) looked
LEFT JOIN (
    SELECT 0 AS rank, %(loop)s::text AS target_key,
           CASE WHEN rolls_back THEN 'rollback_unfinished' ELSE 'loop_halted' END AS detail_code
    FROM halt WHERE NOT by_owner AND (NOT rolls_back OR halted_at NOT BETWEEN statement_timestamp() - interval '1 hour'
                                             AND statement_timestamp() + interval '1 hour')
    UNION ALL
    SELECT 1, candidate_id, 'observation_overdue' FROM public.improvement_candidates
    WHERE tenant_id = %(tenant)s AND status = 'applied'
      AND (observed_until < statement_timestamp() - interval '24 hours' OR applied_at > statement_timestamp() + interval '24 hours')
      AND NOT EXISTS (SELECT FROM halt WHERE by_owner)
    ORDER BY rank, target_key LIMIT %(limit)s) found ON true
ORDER BY found.rank, found.target_key"""


class ImprovementHealthProbe:
    """A HealthProbePort. A candidate whose id may not be shown makes it unavailable: leaving it out would hide it."""

    name = "improvement"

    def __init__(self, repo: PostgresKnowledgeRepository, *, statement_timeout: timedelta = timedelta(seconds=10)) -> None:
        self._repo, self._timeout_ms = repo, statement_timeout // timedelta(milliseconds=1)

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            if not tenant_id.strip():  # row security would answer with no rows
                raise ValueError("tenant_id is required")
            with self._repo._connect() as conn, conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute("SELECT set_config('app.tenant_id', %s, true), set_config('statement_timeout', %s, true)",
                            (tenant_id, f"{self._timeout_ms}ms"))
                rows = cur.execute(_STALLED, {"tenant": tenant_id, "loop": _LOOP, "limit": _MAX_ANOMALIES + 1}).fetchall()
            anomalies = tuple(
                Anomaly(kind=AnomalyKind.IMPROVE_STALLED, target_key=row["target_key"], detail_code=row["detail_code"],
                        observed_at=row["read_at"])
                for row in rows if row["target_key"] is not None)  # one row without a target if nothing was found
        except Exception:  # noqa: BLE001 - it could not look, and the message may show a row
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=anomalies[:_MAX_ANOMALIES], truncated=len(anomalies) > _MAX_ANOMALIES, examined=rows[0]["examined"])
