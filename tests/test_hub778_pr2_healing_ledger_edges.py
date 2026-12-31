"""HUB-778 PR 2: plan_healing reads its probes once, as compute_circuit_breaker_states does its events."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

import pytest

from knowgate.domain import healing as h
from knowgate.domain.healing_policy import DEFAULT_BLAST_RADIUS_LIMITS, plan_healing

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
LIMIT = DEFAULT_BLAST_RADIUS_LIMITS[h.HealingActionKind.QUARANTINE_STALE_RESERVATION]


def _probe(name: str, count: int) -> h.HealthProbeResult:
    return h.HealthProbeResult(probe=name, status=h.ProbeStatus.ANOMALOUS, anomalies=tuple(
        h.Anomaly(kind=h.AnomalyKind.BUDGET_PENDING_STALE, target_key=f"{name}-{n}", detail_code="stale", observed_at=NOW)
        for n in range(count)))


@pytest.mark.parametrize(("second", "verdict"), [
    (LIMIT - 1, h.HealingVerdict.HEAL), (LIMIT, h.HealingVerdict.ESCALATE)], ids=["within the limit", "over the limit"])
def test_plan_of_an_iterator_is_that_of_the_list(second: int, verdict: h.HealingVerdict) -> None:
    """Read twice, an iterator gave a plan without decisions, which looks as if all were well."""
    probes = [_probe("a", 1), _probe("b", second)]

    def plan(given: object) -> h.HealingPlan:
        return plan_healing(run_id=UUID(int=1), tenant_id="tenant", mode=h.HealingMode.HEAL, probes=given, breakers={}, now=NOW)

    expected = plan(probes)
    assert [decision.verdict for decision in expected.decisions] == [verdict] * (second + 1)
    assert plan(probe for probe in probes) == plan(iter(probes)) == expected
