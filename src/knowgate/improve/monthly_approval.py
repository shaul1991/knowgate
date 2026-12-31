"""The owner's monthly approvals of automatic cleanup calls. An approval is issued once and can be revoked once.

The rules are in _MonthlyApprovals; the two stores only keep the rows. Whoever makes a paid call has to read the active
approval right before each reservation: MonthlyBudgetGuard does not notice that one was revoked.
db/migrations/049_metabolism_monthly_approvals.sql creates the table of PostgresMonthlyApprovalStore.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Protocol
from uuid import uuid4

from pydantic import ConfigDict, TypeAdapter

from knowgate.domain.budget import (
    BudgetScope,
    MonthKst,
    MonthlyApprovalConflictError,
    MonthlyApprovalNotFoundError,
    MonthlyApprovalRecord,
    MonthlyApprovalStatus,
    MonthlyPreApproval,
    _Frozen,
)
from knowgate.improve.types import Moment, Name, Reason

if TYPE_CHECKING:
    from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

_MONTH = TypeAdapter(MonthKst)


class _Revocation(_Frozen):
    model_config = ConfigDict(hide_input_in_errors=True)

    revoked_at: Moment
    revoked_by: Name
    revoked_reason: Reason


class _Rows(Protocol):
    """The approvals of one tenant inside one transaction."""

    def records(self, month_kst: str | None = None) -> list[MonthlyApprovalRecord]:
        """In the order of issue."""

    def append(self, record: MonthlyApprovalRecord) -> None:
        """Add the event that gave the record its status."""


class _MonthlyApprovals:
    def _transaction(self, tenant_id: str, *, write: bool = False) -> AbstractContextManager[_Rows]:
        """With write, wait for all other writers of the tenant first."""
        raise NotImplementedError

    def get_active_approval(self, tenant_id: str, month_kst: str, *,
                            scope: BudgetScope = BudgetScope.METABOLISM) -> MonthlyPreApproval | None:
        if scope is not BudgetScope.METABOLISM:
            return None
        with self._transaction(tenant_id) as rows:
            active = _active(rows, month_kst)
        return active and MonthlyPreApproval(
            **{name: getattr(active, name) for name in MonthlyPreApproval.model_fields})

    def list_approvals(self, tenant_id: str, *, month_kst: str | None = None) -> tuple[MonthlyApprovalRecord, ...]:
        if month_kst is not None:
            _MONTH.validate_python(month_kst, strict=True)
        with self._transaction(tenant_id) as rows:
            return tuple(rows.records(month_kst))

    def issue_approval(self, tenant_id: str, *, month_kst: str, cap_krw: Decimal, actor: str, reason: str,
                       now: datetime | None = None) -> MonthlyApprovalRecord:
        issued = MonthlyApprovalRecord(
            approval_id=uuid4().hex, tenant_id=tenant_id, month_kst=month_kst, cap_krw=cap_krw, actor=actor,
            reason=reason, issued_at=datetime.now(UTC) if now is None else now, status=MonthlyApprovalStatus.ACTIVE)
        with self._transaction(tenant_id, write=True) as rows:
            if _active(rows, month_kst):
                raise MonthlyApprovalConflictError("monthly_approval_already_active")
            rows.append(issued)
        return issued

    def revoke_approval(self, tenant_id: str, approval_id: str, *, actor: str, reason: str,
                        now: datetime | None = None) -> MonthlyApprovalRecord:
        revocation = _Revocation(
            revoked_at=datetime.now(UTC) if now is None else now, revoked_by=actor, revoked_reason=reason)
        with self._transaction(tenant_id, write=True) as rows:
            record = next((item for item in rows.records() if item.approval_id == approval_id), None)
            if record is None:
                raise MonthlyApprovalNotFoundError("unknown_monthly_approval")
            if record.status is MonthlyApprovalStatus.REVOKED:
                raise MonthlyApprovalConflictError("monthly_approval_already_revoked")
            revoked = record.model_copy(update={**dict(revocation), "status": MonthlyApprovalStatus.REVOKED})
            rows.append(revoked)
        return revoked


def _active(rows: _Rows, month_kst: str) -> MonthlyApprovalRecord | None:
    return next((item for item in rows.records(month_kst) if item.status is MonthlyApprovalStatus.ACTIVE), None)


class InMemoryMonthlyApprovalStore(_MonthlyApprovals):
    """For tests and a single process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], MonthlyApprovalRecord] = {}

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._lock:
            yield _MemoryRows(self._records, tenant_id)


class _MemoryRows:
    def __init__(self, records: dict[tuple[str, str], MonthlyApprovalRecord], tenant_id: str) -> None:
        self._records, self._tenant_id = records, tenant_id

    def records(self, month_kst: str | None = None) -> list[MonthlyApprovalRecord]:
        return [item for item in self._records.values()
                if item.tenant_id == self._tenant_id and month_kst in (None, item.month_kst)]

    def append(self, record: MonthlyApprovalRecord) -> None:
        self._records[self._tenant_id, record.approval_id] = record


class PostgresMonthlyApprovalStore(_MonthlyApprovals):
    """Shared by all processes. Connects with the first call, not before."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    @contextmanager
    def _transaction(self, tenant_id: str, *, write: bool = False) -> Iterator[_Rows]:
        with self._repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            if write:
                isolation = cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"]
                if isolation != "read committed":  # an older snapshot would hide what was issued during the wait
                    raise RuntimeError(f"monthly approvals need read committed isolation, not {isolation}")
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                            (f"knowgate.monthly_approval:{tenant_id}",))
            yield _PostgresRows(cur, tenant_id)


class _PostgresRows:
    def __init__(self, cur: Any, tenant_id: str) -> None:
        self._cur, self._tenant_id = cur, tenant_id

    def records(self, month_kst: str | None = None) -> list[MonthlyApprovalRecord]:
        rows = self._cur.execute(
            """SELECT i.approval_id, i.tenant_id, i.month_kst, i.cap_krw, i.actor, i.reason, i.occurred_at AS issued_at,
                      r.occurred_at AS revoked_at, r.actor AS revoked_by, r.reason AS revoked_reason
               FROM public.metabolism_monthly_approvals i
               LEFT JOIN public.metabolism_monthly_approvals r
                   ON r.tenant_id = i.tenant_id AND r.approval_id = i.approval_id AND r.event_kind = 'revoked'
               WHERE i.tenant_id = %s AND i.event_kind = 'issued' AND i.budget_scope = 'metabolism'
                   AND (%s::text IS NULL OR i.month_kst = %s)
               ORDER BY i.occurred_at, i.approval_id""", (self._tenant_id, month_kst, month_kst)).fetchall()
        return [MonthlyApprovalRecord(**row, status=MonthlyApprovalStatus.ACTIVE if row["revoked_at"] is None
                                      else MonthlyApprovalStatus.REVOKED) for row in rows]

    def append(self, record: MonthlyApprovalRecord) -> None:
        event = ("issued", record.actor, record.reason, record.issued_at)
        if record.status is MonthlyApprovalStatus.REVOKED:
            event = ("revoked", record.revoked_by, record.revoked_reason, record.revoked_at)
        self._cur.execute(
            """INSERT INTO public.metabolism_monthly_approvals (tenant_id, approval_id, budget_scope, month_kst, cap_krw,
                   event_kind, actor, reason, occurred_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (record.tenant_id, record.approval_id, record.scope, record.month_kst, record.cap_krw, *event))
