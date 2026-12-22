"""Approval Relay storage layer (InMemory + PostgreSQL with Forced RLS)."""

from __future__ import annotations

import hmac
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID, uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.approvals.models import (
    GRANT_10M_SECONDS,
    ApprovalDecision,
    ApprovalDeviceRecord,
    ApprovalMode,
    ApprovalRecord,
    ApprovalStatus,
    DevicePlatform,
    decision_to_scope,
)


class ApprovalNotFoundError(LookupError):
    """Approval request does not exist or caller does not own it."""


class ApprovalInvalidTokenError(PermissionError):
    """One-time action token is missing or invalid."""


class ApprovalConflictError(ValueError):
    """Approval request was already decided (replay rejected)."""

    def __init__(self, record: ApprovalRecord, message: str = "Approval request already decided") -> None:
        super().__init__(message)
        self.record = record


class ApprovalExpiredError(ValueError):
    """Approval request has expired."""

    def __init__(self, record: ApprovalRecord, message: str = "Approval request expired") -> None:
        super().__init__(message)
        self.record = record


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


class ApprovalStore(Protocol):
    def create_request(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        ttl_seconds: int,
        action_token_hash: str,
        now: datetime | None = None,
    ) -> ApprovalRecord: ...

    def create_notice(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        now: datetime | None = None,
    ) -> ApprovalRecord: ...

    def get_for_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
    ) -> ApprovalRecord | None: ...

    def get_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
    ) -> ApprovalRecord | None: ...

    def decide_by_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        decision: ApprovalDecision,
        channel: str,
        now: datetime | None = None,
    ) -> ApprovalRecord: ...

    def decide_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
        decision: ApprovalDecision,
        channel: str = "email_link",
        now: datetime | None = None,
    ) -> ApprovalRecord: ...

    def mark_expired_if_due(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        now: datetime | None = None,
    ) -> ApprovalRecord | None: ...

    def list_requests(
        self,
        *,
        tenant_id: str,
        user_id: str,
        status: ApprovalStatus | None = None,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[ApprovalRecord]: ...

    def register_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        platform: DevicePlatform,
        expo_push_token: str,
        device_name: str,
        enabled: bool,
        now: datetime | None = None,
    ) -> ApprovalDeviceRecord: ...

    def list_devices(
        self,
        *,
        tenant_id: str,
        user_id: str,
        enabled_only: bool = False,
    ) -> list[ApprovalDeviceRecord]: ...

    def delete_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        device_id: UUID,
    ) -> bool: ...


class InMemoryApprovalStore:
    """Thread-safe in-memory store for memory backend and unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[UUID, ApprovalRecord] = {}
        self._devices: dict[UUID, ApprovalDeviceRecord] = {}

    def create_request(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        ttl_seconds: int,
        action_token_hash: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        rec = ApprovalRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
            item_name=item_name,
            requester=requester,
            target=target,
            mode=mode,
            reason=reason,
            ttl_seconds=ttl_seconds,
            status="pending",
            created_at=ts,
            expires_at=ts + timedelta(seconds=ttl_seconds),
            action_token_hash=action_token_hash,
        )
        with self._lock:
            self._requests[rec.id] = rec
        return rec

    def create_notice(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        rec = ApprovalRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
            item_name=item_name,
            requester=requester,
            target=target,
            mode=mode,
            reason=reason,
            ttl_seconds=0,
            status="auto_notified",
            created_at=ts,
            expires_at=ts,
            decided_at=ts,
            decided_by_channel="policy_auto",
            decision_scope="auto",
            grant_expires_at=None,
            action_token_hash=None,
        )
        with self._lock:
            self._requests[rec.id] = rec
        return rec

    def get_for_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
    ) -> ApprovalRecord | None:
        with self._lock:
            rec = self._requests.get(approval_id)
            if rec is None or rec.tenant_id != tenant_id or rec.user_id != user_id:
                return None
            return rec

    def get_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
    ) -> ApprovalRecord | None:
        if not action_token_hash:
            return None
        with self._lock:
            rec = self._requests.get(approval_id)
            if rec is None or not rec.action_token_hash:
                return None
            if not hmac.compare_digest(rec.action_token_hash, action_token_hash):
                return None
            return rec

    def _apply_decision_locked(
        self,
        rec: ApprovalRecord,
        *,
        decision: ApprovalDecision,
        channel: str,
        ts: datetime,
    ) -> ApprovalRecord:
        if rec.status == "expired" or (rec.status == "pending" and ts >= rec.expires_at):
            if rec.status == "pending":
                rec = replace(rec, status="expired")
                self._requests[rec.id] = rec
            raise ApprovalExpiredError(rec)
        if rec.status != "pending":
            raise ApprovalConflictError(rec)
        scope = decision_to_scope(decision)
        grant_expires_at = ts + timedelta(seconds=GRANT_10M_SECONDS) if decision == "approved_10m" else None
        updated = replace(
            rec,
            status=decision,
            decided_at=ts,
            decided_by_channel=channel,
            decision_scope=scope,
            grant_expires_at=grant_expires_at,
        )
        self._requests[rec.id] = updated
        return updated

    def decide_by_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        decision: ApprovalDecision,
        channel: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        with self._lock:
            rec = self._requests.get(approval_id)
            if rec is None or rec.tenant_id != tenant_id or rec.user_id != user_id:
                raise ApprovalNotFoundError("Approval request not found")
            return self._apply_decision_locked(rec, decision=decision, channel=channel, ts=ts)

    def decide_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
        decision: ApprovalDecision,
        channel: str = "email_link",
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        with self._lock:
            rec = self._requests.get(approval_id)
            if (
                rec is None
                or not action_token_hash
                or not rec.action_token_hash
                or not hmac.compare_digest(rec.action_token_hash, action_token_hash)
            ):
                raise ApprovalInvalidTokenError("Invalid approval action token")
            return self._apply_decision_locked(rec, decision=decision, channel=channel, ts=ts)

    def mark_expired_if_due(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        now: datetime | None = None,
    ) -> ApprovalRecord | None:
        ts = _utc_now(now)
        with self._lock:
            rec = self._requests.get(approval_id)
            if rec is None or rec.tenant_id != tenant_id or rec.user_id != user_id:
                return None
            if rec.status == "pending" and ts >= rec.expires_at:
                rec = replace(rec, status="expired")
                self._requests[rec.id] = rec
            return rec

    def list_requests(
        self,
        *,
        tenant_id: str,
        user_id: str,
        status: ApprovalStatus | None = None,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[ApprovalRecord]:
        ts = _utc_now(now)
        with self._lock:
            items: list[ApprovalRecord] = []
            for rec in self._requests.values():
                if rec.tenant_id != tenant_id or rec.user_id != user_id:
                    continue
                eff = rec.effective_status(ts)
                if eff != rec.status:
                    rec = replace(rec, status=eff)
                    self._requests[rec.id] = rec
                if status is not None and rec.status != status:
                    continue
                items.append(rec)
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items[:limit]

    def register_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        platform: DevicePlatform,
        expo_push_token: str,
        device_name: str,
        enabled: bool,
        now: datetime | None = None,
    ) -> ApprovalDeviceRecord:
        ts = _utc_now(now)
        with self._lock:
            for existing_id, existing in self._devices.items():
                if (
                    existing.tenant_id == tenant_id
                    and existing.user_id == user_id
                    and existing.expo_push_token == expo_push_token
                ):
                    updated = replace(
                        existing,
                        platform=platform,
                        device_name=device_name,
                        enabled=enabled,
                        updated_at=ts,
                    )
                    self._devices[existing_id] = updated
                    return updated
            rec = ApprovalDeviceRecord(
                id=uuid4(),
                tenant_id=tenant_id,
                user_id=user_id,
                platform=platform,
                expo_push_token=expo_push_token,
                device_name=device_name,
                enabled=enabled,
                created_at=ts,
                updated_at=ts,
            )
            self._devices[rec.id] = rec
            return rec

    def list_devices(
        self,
        *,
        tenant_id: str,
        user_id: str,
        enabled_only: bool = False,
    ) -> list[ApprovalDeviceRecord]:
        with self._lock:
            rows = [
                d
                for d in self._devices.values()
                if d.tenant_id == tenant_id
                and d.user_id == user_id
                and (not enabled_only or d.enabled)
            ]
        rows.sort(key=lambda d: d.updated_at, reverse=True)
        return rows

    def delete_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        device_id: UUID,
    ) -> bool:
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None or rec.tenant_id != tenant_id or rec.user_id != user_id:
                return False
            del self._devices[device_id]
            return True


_REQUEST_COLUMNS = (
    "id, tenant_id, user_id, item_name, requester, target, mode, reason, ttl_seconds, "
    "status, action_token_hash, created_at, expires_at, decided_at, decided_by_channel, "
    "decision_scope, grant_expires_at"
)
_DEVICE_COLUMNS = (
    "id, tenant_id, user_id, platform, expo_push_token, device_name, enabled, created_at, updated_at"
)


class PostgresApprovalStore:
    """Tenant-isolated PostgreSQL store with Forced RLS (migration 025)."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    @contextmanager
    def _tenant_cursor(self, tenant_id: str) -> Iterator[Any]:
        with self._repo._connect() as conn, conn.cursor() as cur:  # noqa: SLF001
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute("SELECT set_config('app.approval_token_hash', '', true)")
            yield cur

    @contextmanager
    def _token_cursor(self, action_token_hash: str) -> Iterator[Any]:
        with self._repo._connect() as conn, conn.cursor() as cur:  # noqa: SLF001
            cur.execute("SELECT set_config('app.tenant_id', '', true)")
            cur.execute("SELECT set_config('app.approval_token_hash', %s, true)", (action_token_hash,))
            yield cur

    @staticmethod
    def _row_to_request(row: dict[str, Any]) -> ApprovalRecord:
        return ApprovalRecord(
            id=row["id"] if isinstance(row["id"], UUID) else UUID(str(row["id"])),
            tenant_id=str(row["tenant_id"]),
            user_id=str(row["user_id"]),
            item_name=str(row["item_name"]),
            requester=str(row["requester"]),
            target=str(row["target"]),
            mode=row["mode"],
            reason=str(row.get("reason") or ""),
            ttl_seconds=int(row["ttl_seconds"]),
            status=row["status"],
            action_token_hash=row.get("action_token_hash"),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decided_at=row.get("decided_at"),
            decided_by_channel=row.get("decided_by_channel"),
            decision_scope=row.get("decision_scope"),
            grant_expires_at=row.get("grant_expires_at"),
        )

    @staticmethod
    def _row_to_device(row: dict[str, Any]) -> ApprovalDeviceRecord:
        return ApprovalDeviceRecord(
            id=row["id"] if isinstance(row["id"], UUID) else UUID(str(row["id"])),
            tenant_id=str(row["tenant_id"]),
            user_id=str(row["user_id"]),
            platform=row["platform"],
            expo_push_token=str(row["expo_push_token"]),
            device_name=str(row.get("device_name") or ""),
            enabled=bool(row["enabled"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create_request(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        ttl_seconds: int,
        action_token_hash: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        expires_at = ts + timedelta(seconds=ttl_seconds)
        approval_id = uuid4()
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                f"""
                INSERT INTO public.approval_requests (
                    id, tenant_id, user_id, item_name, requester, target, mode, reason,
                    ttl_seconds, status, action_token_hash, created_at, expires_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s, %s)
                RETURNING {_REQUEST_COLUMNS}
                """,
                (
                    approval_id,
                    tenant_id,
                    user_id,
                    item_name,
                    requester,
                    target,
                    mode,
                    reason,
                    ttl_seconds,
                    action_token_hash,
                    ts,
                    expires_at,
                ),
            )
            return self._row_to_request(cur.fetchone())

    def create_notice(
        self,
        *,
        tenant_id: str,
        user_id: str,
        item_name: str,
        requester: str,
        target: str,
        mode: ApprovalMode,
        reason: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        approval_id = uuid4()
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                f"""
                INSERT INTO public.approval_requests (
                    id, tenant_id, user_id, item_name, requester, target, mode, reason,
                    ttl_seconds, status, action_token_hash, created_at, expires_at,
                    decided_at, decided_by_channel, decision_scope, grant_expires_at
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    0, 'auto_notified', NULL, %s, %s,
                    %s, 'policy_auto', 'auto', NULL
                )
                RETURNING {_REQUEST_COLUMNS}
                """,
                (
                    approval_id,
                    tenant_id,
                    user_id,
                    item_name,
                    requester,
                    target,
                    mode,
                    reason,
                    ts,
                    ts,
                    ts,
                ),
            )
            return self._row_to_request(cur.fetchone())

    def get_for_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
    ) -> ApprovalRecord | None:
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                f"""
                SELECT {_REQUEST_COLUMNS}
                FROM public.approval_requests
                WHERE id = %s AND tenant_id = %s AND user_id = %s
                """,
                (approval_id, tenant_id, user_id),
            )
            row = cur.fetchone()
            return self._row_to_request(row) if row else None

    def get_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
    ) -> ApprovalRecord | None:
        if not action_token_hash:
            return None
        with self._token_cursor(action_token_hash) as cur:
            cur.execute(
                f"""
                SELECT {_REQUEST_COLUMNS}
                FROM public.approval_requests
                WHERE id = %s AND action_token_hash = %s
                """,
                (approval_id, action_token_hash),
            )
            row = cur.fetchone()
            if not row:
                return None
            rec = self._row_to_request(row)
            if not rec.action_token_hash or not hmac.compare_digest(rec.action_token_hash, action_token_hash):
                return None
            return rec

    def _decide_atomic(
        self,
        cur: Any,
        *,
        where_sql: str,
        where_params: tuple[Any, ...],
        decision: ApprovalDecision,
        channel: str,
        ts: datetime,
    ) -> ApprovalRecord | None:
        scope = decision_to_scope(decision)
        grant_expires_at = ts + timedelta(seconds=GRANT_10M_SECONDS) if decision == "approved_10m" else None
        cur.execute(
            f"""
            UPDATE public.approval_requests
            SET status = %s,
                decided_at = %s,
                decided_by_channel = %s,
                decision_scope = %s,
                grant_expires_at = %s
            WHERE {where_sql}
              AND status = 'pending'
              AND expires_at > %s
            RETURNING {_REQUEST_COLUMNS}
            """,
            (decision, ts, channel, scope, grant_expires_at, *where_params, ts),
        )
        row = cur.fetchone()
        return self._row_to_request(row) if row else None

    def decide_by_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        decision: ApprovalDecision,
        channel: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        ts = _utc_now(now)
        expired_record: ApprovalRecord | None = None
        conflict_record: ApprovalRecord | None = None
        not_found = False
        with self._tenant_cursor(tenant_id) as cur:
            updated = self._decide_atomic(
                cur,
                where_sql="id = %s AND tenant_id = %s AND user_id = %s",
                where_params=(approval_id, tenant_id, user_id),
                decision=decision,
                channel=channel,
                ts=ts,
            )
            if updated is not None:
                return updated
            cur.execute(
                f"""
                SELECT {_REQUEST_COLUMNS}
                FROM public.approval_requests
                WHERE id = %s AND tenant_id = %s AND user_id = %s
                """,
                (approval_id, tenant_id, user_id),
            )
            row = cur.fetchone()
            if not row:
                not_found = True
            else:
                existing = self._row_to_request(row)
                if existing.status == "expired" or (existing.status == "pending" and ts >= existing.expires_at):
                    if existing.status == "pending":
                        cur.execute(
                            "UPDATE public.approval_requests SET status = 'expired' "
                            "WHERE id = %s AND tenant_id = %s AND user_id = %s AND status = 'pending'",
                            (approval_id, tenant_id, user_id),
                        )
                        existing = replace(existing, status="expired")
                    expired_record = existing
                else:
                    conflict_record = existing
        # Transaction has committed cleanly above before raising.
        if not_found:
            raise ApprovalNotFoundError("Approval request not found")
        if expired_record is not None:
            raise ApprovalExpiredError(expired_record)
        assert conflict_record is not None
        raise ApprovalConflictError(conflict_record)

    def decide_by_action_token(
        self,
        *,
        approval_id: UUID,
        action_token_hash: str,
        decision: ApprovalDecision,
        channel: str = "email_link",
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if not action_token_hash:
            raise ApprovalInvalidTokenError("Invalid approval action token")
        ts = _utc_now(now)
        invalid_token = False
        expired_record: ApprovalRecord | None = None
        conflict_record: ApprovalRecord | None = None
        with self._token_cursor(action_token_hash) as cur:
            updated = self._decide_atomic(
                cur,
                where_sql="id = %s AND action_token_hash = %s",
                where_params=(approval_id, action_token_hash),
                decision=decision,
                channel=channel,
                ts=ts,
            )
            if updated is not None:
                return updated
            cur.execute(
                f"""
                SELECT {_REQUEST_COLUMNS}
                FROM public.approval_requests
                WHERE id = %s AND action_token_hash = %s
                """,
                (approval_id, action_token_hash),
            )
            row = cur.fetchone()
            if not row:
                invalid_token = True
            else:
                existing = self._row_to_request(row)
                if not existing.action_token_hash or not hmac.compare_digest(
                    existing.action_token_hash, action_token_hash
                ):
                    invalid_token = True
                elif existing.status == "expired" or (existing.status == "pending" and ts >= existing.expires_at):
                    if existing.status == "pending":
                        cur.execute(
                            "UPDATE public.approval_requests SET status = 'expired' "
                            "WHERE id = %s AND action_token_hash = %s AND status = 'pending'",
                            (approval_id, action_token_hash),
                        )
                        existing = replace(existing, status="expired")
                    expired_record = existing
                else:
                    conflict_record = existing
        # Transaction has committed cleanly above before raising.
        if invalid_token:
            raise ApprovalInvalidTokenError("Invalid approval action token")
        if expired_record is not None:
            raise ApprovalExpiredError(expired_record)
        assert conflict_record is not None
        raise ApprovalConflictError(conflict_record)

    def mark_expired_if_due(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        now: datetime | None = None,
    ) -> ApprovalRecord | None:
        ts = _utc_now(now)
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                f"""
                UPDATE public.approval_requests
                SET status = 'expired'
                WHERE id = %s AND tenant_id = %s AND user_id = %s
                  AND status = 'pending' AND expires_at <= %s
                RETURNING {_REQUEST_COLUMNS}
                """,
                (approval_id, tenant_id, user_id, ts),
            )
            row = cur.fetchone()
            if row:
                return self._row_to_request(row)
            cur.execute(
                f"""
                SELECT {_REQUEST_COLUMNS}
                FROM public.approval_requests
                WHERE id = %s AND tenant_id = %s AND user_id = %s
                """,
                (approval_id, tenant_id, user_id),
            )
            row = cur.fetchone()
            return self._row_to_request(row) if row else None

    def list_requests(
        self,
        *,
        tenant_id: str,
        user_id: str,
        status: ApprovalStatus | None = None,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[ApprovalRecord]:
        ts = _utc_now(now)
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                """
                UPDATE public.approval_requests
                SET status = 'expired'
                WHERE tenant_id = %s AND user_id = %s
                  AND status = 'pending' AND expires_at <= %s
                """,
                (tenant_id, user_id, ts),
            )
            if status is None:
                cur.execute(
                    f"""
                    SELECT {_REQUEST_COLUMNS}
                    FROM public.approval_requests
                    WHERE tenant_id = %s AND user_id = %s
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, user_id, limit),
                )
            else:
                cur.execute(
                    f"""
                    SELECT {_REQUEST_COLUMNS}
                    FROM public.approval_requests
                    WHERE tenant_id = %s AND user_id = %s AND status = %s
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, user_id, status, limit),
                )
            return [self._row_to_request(r) for r in cur.fetchall()]

    def register_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        platform: DevicePlatform,
        expo_push_token: str,
        device_name: str,
        enabled: bool,
        now: datetime | None = None,
    ) -> ApprovalDeviceRecord:
        ts = _utc_now(now)
        device_id = uuid4()
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                f"""
                INSERT INTO public.approval_devices (
                    id, tenant_id, user_id, platform, expo_push_token,
                    device_name, enabled, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, user_id, expo_push_token) DO UPDATE SET
                    platform = EXCLUDED.platform,
                    device_name = EXCLUDED.device_name,
                    enabled = EXCLUDED.enabled,
                    updated_at = EXCLUDED.updated_at
                RETURNING {_DEVICE_COLUMNS}
                """,
                (
                    device_id,
                    tenant_id,
                    user_id,
                    platform,
                    expo_push_token,
                    device_name,
                    enabled,
                    ts,
                    ts,
                ),
            )
            return self._row_to_device(cur.fetchone())

    def list_devices(
        self,
        *,
        tenant_id: str,
        user_id: str,
        enabled_only: bool = False,
    ) -> list[ApprovalDeviceRecord]:
        with self._tenant_cursor(tenant_id) as cur:
            if enabled_only:
                cur.execute(
                    f"""
                    SELECT {_DEVICE_COLUMNS}
                    FROM public.approval_devices
                    WHERE tenant_id = %s AND user_id = %s AND enabled = true
                    ORDER BY updated_at DESC
                    """,
                    (tenant_id, user_id),
                )
            else:
                cur.execute(
                    f"""
                    SELECT {_DEVICE_COLUMNS}
                    FROM public.approval_devices
                    WHERE tenant_id = %s AND user_id = %s
                    ORDER BY updated_at DESC
                    """,
                    (tenant_id, user_id),
                )
            return [self._row_to_device(r) for r in cur.fetchall()]

    def delete_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        device_id: UUID,
    ) -> bool:
        with self._tenant_cursor(tenant_id) as cur:
            cur.execute(
                """
                DELETE FROM public.approval_devices
                WHERE id = %s AND tenant_id = %s AND user_id = %s
                """,
                (device_id, tenant_id, user_id),
            )
            return (cur.rowcount or 0) > 0
