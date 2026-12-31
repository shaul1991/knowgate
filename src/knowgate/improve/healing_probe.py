"""What self-healing sees of the paid call budget, and the one thing it may do there.

A quarantine ends no alarm: the probe goes on to report the call as one of unknown cost until the owner settles it.
"""

from __future__ import annotations

from knowgate.domain.budget import ReservationStateError, ReservationStatus
from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    HealingActionKind,
    HealthProbeResult,
    ProbeStatus,
    TargetChangedError,
)
from knowgate.improve.budget import BudgetStore, MonthlyBudgetGuard

_MAX_ANOMALIES = 100


class BudgetHealthProbe:
    """A HealthProbePort. It lists the reservations for which every paid call is refused."""

    name = "budget"

    def __init__(self, store: BudgetStore) -> None:
        self._store = store

    def probe(self, tenant_id: str) -> HealthProbeResult:
        try:
            if not tenant_id.strip():  # row security would answer with no rows
                raise ValueError("tenant_id is required")
            found, now = MonthlyBudgetGuard(self._store, tenant_id).list_blocking(limit=_MAX_ANOMALIES + 1)
            anomalies = tuple(
                Anomaly(kind=AnomalyKind.BUDGET_PENDING_STALE, target_key=row.reservation_id,
                        detail_code="pending_too_long", observed_at=now)
                if row.status is ReservationStatus.PENDING else
                Anomaly(kind=AnomalyKind.BUDGET_UNSETTLED, target_key=row.reservation_id,
                        detail_code="cost_unknown", observed_at=now)
                for row in found)
        except Exception:  # noqa: BLE001 - also one id that may not be shown: leaving it out would hide it
            return HealthProbeResult(probe=self.name, status=ProbeStatus.UNAVAILABLE, anomalies=())
        return HealthProbeResult(
            probe=self.name, status=ProbeStatus.ANOMALOUS if anomalies else ProbeStatus.OK,
            anomalies=anomalies[:_MAX_ANOMALIES], truncated=len(anomalies) > _MAX_ANOMALIES)


class StaleReservationQuarantine:
    """A HealingExecutorPort. The guard checks the reservation again under the budget lock, so this is safe without the
    run lock too."""

    action = HealingActionKind.QUARANTINE_STALE_RESERVATION

    def __init__(self, store: BudgetStore) -> None:
        self._store = store

    def execute(self, tenant_id: str, target_key: str) -> None:
        try:
            MonthlyBudgetGuard(self._store, tenant_id).quarantine_stale_pending(target_key)
        except ReservationStateError:
            raise TargetChangedError("the reservation is no longer pending for too long") from None

    def verify(self, tenant_id: str, target_key: str) -> bool:
        with self._store.reading(tenant_id) as ledger:
            row = ledger.get(target_key)
        return row is not None and row.status is ReservationStatus.UNSETTLED_UNKNOWN
