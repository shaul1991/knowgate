"""Core Approval Relay service: token hashing, notifier dispatch, atomic decisions, and wakeup hub."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import threading
from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID

from knowgate.approvals.models import (
    ApprovalCreateRequest,
    ApprovalDecision,
    ApprovalDeviceRecord,
    ApprovalDeviceRegisterRequest,
    ApprovalNoticeRequest,
    ApprovalRecord,
    ApprovalStatus,
    NotificationResult,
)
from knowgate.approvals.notifiers import ApprovalNotifier, build_approval_action_url
from knowgate.approvals.store import (
    ApprovalNotFoundError,
    ApprovalStore,
)

Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def hash_action_token(raw_token: str, *, pepper: str = "") -> str:
    """Hash a high-entropy one-time email action token (HMAC-SHA256 if peppered, else SHA-256)."""
    token_bytes = raw_token.encode("utf-8")
    if pepper:
        return hmac.new(pepper.encode("utf-8"), token_bytes, hashlib.sha256).hexdigest()
    return hashlib.sha256(token_bytes).hexdigest()


class _ApprovalWaitHub:
    """Thread-safe wakeup hub for async long-poll waiters without holding worker threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._waiters: dict[UUID, list[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}

    def register(self, approval_id: UUID, loop: asyncio.AbstractEventLoop, event: asyncio.Event) -> None:
        with self._lock:
            self._waiters.setdefault(approval_id, []).append((loop, event))

    def unregister(self, approval_id: UUID, loop: asyncio.AbstractEventLoop, event: asyncio.Event) -> None:
        with self._lock:
            entries = self._waiters.get(approval_id)
            if not entries:
                return
            remaining = [(lp, ev) for lp, ev in entries if ev is not event]
            if remaining:
                self._waiters[approval_id] = remaining
            else:
                self._waiters.pop(approval_id, None)

    def notify(self, approval_id: UUID) -> None:
        with self._lock:
            entries = self._waiters.pop(approval_id, [])
        for loop, event in entries:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(event.set)
                except RuntimeError:
                    pass


class DecisionForbidden(PermissionError):
    """Decision unavailable under the active relay policy."""


class ApprovalRelayService:
    """Orchestrates zero-secret approval requests, notices, decisions, devices, and notifiers."""

    def __init__(
        self,
        *,
        store: ApprovalStore,
        notifiers: list[ApprovalNotifier],
        public_base_url: str,
        token_pepper: str = "",
        clock: Clock | None = None,
    ) -> None:
        self.inbox_url = ""
        self.browser_push = None
        self.store = store
        self.notifiers = list(notifiers)
        self.public_base_url = public_base_url.strip().rstrip("/")
        self._pepper = token_pepper.strip()
        self._clock = clock or _utc_now
        self._wait_hub = _ApprovalWaitHub()

    def now(self) -> datetime:
        ts = self._clock()
        return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)

    def hash_token(self, raw_token: str) -> str:
        return hash_action_token(raw_token, pepper=self._pepper)

    def create_approval(
        self,
        *,
        tenant_id: str,
        user_id: str,
        req: ApprovalCreateRequest,
    ) -> tuple[ApprovalRecord, list[NotificationResult]]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = self.hash_token(raw_token)
        record = self.store.create_request(
            tenant_id=tenant_id,
            user_id=user_id,
            item_name=req.item_name,
            requester=req.requester,
            target=req.target,
            mode=req.mode,
            reason=req.reason,
            ttl_seconds=req.ttl_seconds,
            action_token_hash=token_hash,
            now=self.now(),
        )
        if self.inbox_url:
            from .browser_push import notify

            try:
                devices = self.store.list_devices(tenant_id=tenant_id, user_id=user_id, enabled_only=True)
            except Exception:
                devices = []
            return record, notify(record, self.browser_push, self.notifiers, devices, self.inbox_url)
        action_url = (
            build_approval_action_url(self.public_base_url, str(record.id), raw_token)
            if self.public_base_url
            else ""
        )
        devices = self.store.list_devices(tenant_id=tenant_id, user_id=user_id, enabled_only=True)
        results = [
            notifier.send_approval_request(record, action_url=action_url, devices=devices)
            for notifier in self.notifiers
        ]
        return record, results

    def create_notice(
        self,
        *,
        tenant_id: str,
        user_id: str,
        req: ApprovalNoticeRequest,
    ) -> tuple[ApprovalRecord, list[NotificationResult]]:
        record = self.store.create_notice(
            tenant_id=tenant_id,
            user_id=user_id,
            item_name=req.item_name,
            requester=req.requester,
            target=req.target,
            mode=req.mode,
            reason=req.reason,
            now=self.now(),
        )
        devices = self.store.list_devices(tenant_id=tenant_id, user_id=user_id, enabled_only=True)
        results = [
            notifier.send_auto_use_notice(record, devices=devices)
            for notifier in self.notifiers
        ]
        return record, results

    def inspect_for_token(self, *, approval_id: UUID, raw_token: str) -> ApprovalRecord | None:
        """Read-only lookup for GET /approvals/{id}?token=... (never mutates state)."""
        if not raw_token.strip():
            return None
        return self.store.get_by_action_token(
            approval_id=approval_id,
            action_token_hash=self.hash_token(raw_token.strip()),
        )

    def decide_by_token(
        self,
        *,
        approval_id: UUID,
        raw_token: str,
        decision: ApprovalDecision,
    ) -> ApprovalRecord:
        if self.inbox_url:
            raise DecisionForbidden("Use the approval inbox")
        token_hash = self.hash_token(raw_token.strip()) if raw_token.strip() else ""
        updated = self.store.decide_by_action_token(
            approval_id=approval_id,
            action_token_hash=token_hash,
            decision=decision,
            channel="email_link",
            now=self.now(),
        )
        self._wait_hub.notify(approval_id)
        return updated

    def decide_by_owner(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        decision: ApprovalDecision,
        channel: str = "api",
    ) -> ApprovalRecord:
        if self.inbox_url and decision not in ("approved_once", "denied"):
            raise DecisionForbidden("Inbox allows only approved_once or denied")
        updated = self.store.decide_by_owner(
            tenant_id=tenant_id,
            user_id=user_id,
            approval_id=approval_id,
            decision=decision,
            channel=channel,
            now=self.now(),
        )
        self._wait_hub.notify(approval_id)
        return updated

    def read_wait_state(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
    ) -> ApprovalRecord:
        """Read-only lookup while pending; issues UPDATE only once past expires_at."""
        record = self.store.get_for_owner(
            tenant_id=tenant_id,
            user_id=user_id,
            approval_id=approval_id,
        )
        if record is None:
            raise ApprovalNotFoundError("Approval request not found")
        if record.status == "pending" and self.now() >= record.expires_at:
            expired = self.store.mark_expired_if_due(
                tenant_id=tenant_id,
                user_id=user_id,
                approval_id=approval_id,
                now=self.now(),
            )
            if expired is not None:
                return expired
        return record

    async def wait_for_decision(
        self,
        *,
        tenant_id: str,
        user_id: str,
        approval_id: UUID,
        timeout_seconds: float,
        poll_interval_seconds: float = 2.5,
    ) -> ApprovalRecord:
        """Async long-poll until decided, expired, or timeout slice ends (fail-closed)."""
        from starlette.concurrency import run_in_threadpool

        record = await run_in_threadpool(
            self.read_wait_state,
            tenant_id=tenant_id,
            user_id=user_id,
            approval_id=approval_id,
        )
        if record.status != "pending":
            return record

        loop = asyncio.get_running_loop()
        deadline_mono = loop.time() + max(0.0, float(timeout_seconds))

        while True:
            now = self.now()
            remaining_ttl = (record.expires_at - now).total_seconds()
            if remaining_ttl <= 0:
                return await run_in_threadpool(
                    self.read_wait_state,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    approval_id=approval_id,
                )
            remaining_wait = deadline_mono - loop.time()
            step = min(remaining_wait, remaining_ttl, poll_interval_seconds)
            if step <= 0:
                return record

            event = asyncio.Event()
            self._wait_hub.register(approval_id, loop, event)
            try:
                # Single read after registering prevents missed wakeups without duplicate queries.
                record = await run_in_threadpool(
                    self.read_wait_state,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    approval_id=approval_id,
                )
                if record.status != "pending":
                    return record
                try:
                    await asyncio.wait_for(event.wait(), timeout=step)
                except asyncio.TimeoutError:
                    pass
            finally:
                self._wait_hub.unregister(approval_id, loop, event)

            if event.is_set() or loop.time() >= deadline_mono or self.now() >= record.expires_at:
                record = await run_in_threadpool(
                    self.read_wait_state,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    approval_id=approval_id,
                )
                if record.status != "pending" or loop.time() >= deadline_mono:
                    return record

    def list_approvals(
        self,
        *,
        tenant_id: str,
        user_id: str,
        status: ApprovalStatus | None = None,
        limit: int = 50,
    ) -> list[ApprovalRecord]:
        return self.store.list_requests(
            tenant_id=tenant_id,
            user_id=user_id,
            status=status,
            limit=limit,
            now=self.now(),
        )

    def register_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        req: ApprovalDeviceRegisterRequest,
    ) -> ApprovalDeviceRecord:
        return self.store.register_device(
            tenant_id=tenant_id,
            user_id=user_id,
            platform=req.platform,
            expo_push_token=req.expo_push_token,
            device_name=req.device_name,
            enabled=req.enabled,
            now=self.now(),
        )

    def list_devices(
        self,
        *,
        tenant_id: str,
        user_id: str,
    ) -> list[ApprovalDeviceRecord]:
        return self.store.list_devices(tenant_id=tenant_id, user_id=user_id, enabled_only=False)

    def delete_device(
        self,
        *,
        tenant_id: str,
        user_id: str,
        device_id: UUID,
    ) -> bool:
        return self.store.delete_device(
            tenant_id=tenant_id,
            user_id=user_id,
            device_id=device_id,
        )
