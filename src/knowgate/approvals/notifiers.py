"""Outbound notification channels for the Approval Relay (Resend Email + Expo Push)."""

from __future__ import annotations

import html
import logging
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlencode, urlsplit

import httpx

from knowgate.approvals.models import ApprovalDeviceRecord, ApprovalRecord, NotificationResult

logger = logging.getLogger("knowgate.approvals.notifiers")

RESEND_EMAILS_URL = "https://api.resend.com/emails"
EXPO_PUSH_SEND_URL = "https://exp.host/--/api/v2/push/send"
DEFAULT_HTTP_TIMEOUT = 10.0


class ApprovalNotifier(Protocol):
    channel: str

    def send_approval_request(
        self,
        record: ApprovalRecord,
        *,
        action_url: str,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult: ...

    def send_auto_use_notice(
        self,
        record: ApprovalRecord,
        *,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult: ...


def build_approval_action_url(public_base_url: str, approval_id: str, action_token: str) -> str:
    base = public_base_url.strip().rstrip("/")
    parsed = urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    query = urlencode({"token": action_token})
    return f"{base}/approvals/{approval_id}?{query}"


class ResendEmailNotifier:
    """Sends HTML + plain-text approval and audit emails via Resend API.

    Security invariants:
    - Fixed HTTPS endpoint (`https://api.resend.com/emails`).
    - Never logs `api_key` or one-time action tokens.
    - All request metadata is strictly HTML-escaped.
    - Unconfigured state degrades cleanly without raising.
    """

    channel = "resend_email"

    def __init__(
        self,
        *,
        api_key: str,
        from_email: str,
        to_email: str,
        public_base_url: str,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip()
        self._from_email = from_email.strip()
        self._to_email = to_email.strip()
        self._public_base_url = public_base_url.strip().rstrip("/")
        self._timeout = timeout
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key and self._from_email and self._to_email)

    def matches_owner(self, email: str) -> bool:
        return self.is_configured and self._to_email == email

    def send_login_code(self, code: str) -> NotificationResult:
        text = f"승인함 로그인 코드 {code} (5분 유효). 직접 요청하지 않았다면 무시하세요. 코드를 공유하지 마세요."
        return self._post_email(subject="KnowGate 승인함 로그인", html_body=html.escape(text), text_body=text)

    def send_inbox(self, url: str) -> NotificationResult:
        return self._post_email(
            subject="KnowGate 승인 요청",
            html_body=f'<a href="{html.escape(url, quote=True)}">승인함에서 확인</a>',
            text_body=f"승인함에서 확인 {url}",
        )

    def _post_email(self, *, subject: str, html_body: str, text_body: str) -> NotificationResult:
        if not self.is_configured:
            return NotificationResult(channel=self.channel, sent=False, detail="unconfigured")
        payload = {
            "from": self._from_email,
            "to": [self._to_email],
            "subject": subject,
            "html": html_body,
            "text": text_body,
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(RESEND_EMAILS_URL, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning("Resend email dispatch network error: %s", type(exc).__name__)
            return NotificationResult(channel=self.channel, sent=False, detail="network_error")

        if 200 <= resp.status_code < 300:
            return NotificationResult(channel=self.channel, sent=True)

        logger.warning("Resend email dispatch failed with status %d", resp.status_code)
        return NotificationResult(channel=self.channel, sent=False, detail=f"http_{resp.status_code}")

    def send_approval_request(
        self,
        record: ApprovalRecord,
        *,
        action_url: str,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult:
        del devices
        if not self.is_configured or not self._public_base_url or not action_url:
            return NotificationResult(channel=self.channel, sent=False, detail="unconfigured")

        e_item = html.escape(record.item_name, quote=True)
        e_req = html.escape(record.requester, quote=True)
        e_target = html.escape(record.target, quote=True)
        e_mode = html.escape(record.mode, quote=True)
        e_reason = html.escape(record.reason or "(none)", quote=True)
        e_expires = html.escape(record.expires_at.isoformat(), quote=True)
        e_url = html.escape(action_url, quote=True)

        subject = f"[KnowGate Approval] {record.item_name} -> {record.target}"
        html_body = (
            "<!doctype html><html><body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
            "background:#f8fafc;color:#0f172a;padding:24px;\">"
            "<div style=\"max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;"
            "border-radius:12px;padding:24px;\">"
            "<h2 style=\"margin:0 0 12px;font-size:20px;\">Credential Approval Required</h2>"
            "<p style=\"margin:0 0 16px;color:#475569;font-size:14px;\">"
            "No password or secret is included in this message. Review the request metadata and approve or deny."
            "</p>"
            "<table style=\"width:100%;border-collapse:collapse;font-size:14px;margin-bottom:20px;\">"
            f"<tr><td style=\"padding:6px 0;color:#64748b;width:110px;\">Item</td><td style=\"padding:6px 0;font-weight:600;\">{e_item}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Target</td><td style=\"padding:6px 0;\">{e_target}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Requester</td><td style=\"padding:6px 0;\">{e_req}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Mode</td><td style=\"padding:6px 0;\">{e_mode}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Reason</td><td style=\"padding:6px 0;\">{e_reason}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Expires (UTC)</td><td style=\"padding:6px 0;\">{e_expires}</td></tr>"
            "</table>"
            f"<a href=\"{e_url}\" style=\"display:inline-block;background:#0f172a;color:#ffffff;"
            "text-decoration:none;padding:12px 20px;border-radius:8px;font-weight:600;font-size:15px;\">"
            "Review &amp; Decide</a>"
            "<p style=\"margin:16px 0 0;color:#64748b;font-size:12px;\">"
            "Opening the link does not approve automatically; you will confirm on the approval screen."
            "</p>"
            "</div></body></html>"
        )
        text_body = (
            "Credential Approval Required (Zero-Secret Metadata)\n\n"
            f"Item: {record.item_name}\n"
            f"Target: {record.target}\n"
            f"Requester: {record.requester}\n"
            f"Mode: {record.mode}\n"
            f"Reason: {record.reason or '(none)'}\n"
            f"Expires (UTC): {record.expires_at.isoformat()}\n\n"
            f"Review and decide: {action_url}\n"
            "(Opening the link never auto-approves; confirmation via POST is required.)\n"
        )
        return self._post_email(subject=subject, html_body=html_body, text_body=text_body)

    def send_auto_use_notice(
        self,
        record: ApprovalRecord,
        *,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult:
        del devices
        if not self.is_configured:
            return NotificationResult(channel=self.channel, sent=False, detail="unconfigured")

        e_item = html.escape(record.item_name, quote=True)
        e_req = html.escape(record.requester, quote=True)
        e_target = html.escape(record.target, quote=True)
        e_mode = html.escape(record.mode, quote=True)
        e_reason = html.escape(record.reason or "(none)", quote=True)
        e_time = html.escape(record.created_at.isoformat(), quote=True)

        subject = f"[KnowGate Auto-Use Notice] {record.item_name} -> {record.target}"
        html_body = (
            "<!doctype html><html><body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
            "background:#f8fafc;color:#0f172a;padding:24px;\">"
            "<div style=\"max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;"
            "border-radius:12px;padding:24px;\">"
            "<h2 style=\"margin:0 0 12px;font-size:20px;\">Auto-Policy Credential Used</h2>"
            "<p style=\"margin:0 0 16px;color:#475569;font-size:14px;\">"
            "Post-use audit notification for an auto-approved item (metadata only)."
            "</p>"
            "<table style=\"width:100%;border-collapse:collapse;font-size:14px;\">"
            f"<tr><td style=\"padding:6px 0;color:#64748b;width:110px;\">Item</td><td style=\"padding:6px 0;font-weight:600;\">{e_item}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Target</td><td style=\"padding:6px 0;\">{e_target}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Requester</td><td style=\"padding:6px 0;\">{e_req}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Mode</td><td style=\"padding:6px 0;\">{e_mode}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Reason</td><td style=\"padding:6px 0;\">{e_reason}</td></tr>"
            f"<tr><td style=\"padding:6px 0;color:#64748b;\">Time (UTC)</td><td style=\"padding:6px 0;\">{e_time}</td></tr>"
            "</table></div></body></html>"
        )
        text_body = (
            "Auto-Policy Credential Used (Audit Notice)\n\n"
            f"Item: {record.item_name}\n"
            f"Target: {record.target}\n"
            f"Requester: {record.requester}\n"
            f"Mode: {record.mode}\n"
            f"Reason: {record.reason or '(none)'}\n"
            f"Time (UTC): {record.created_at.isoformat()}\n"
        )
        return self._post_email(subject=subject, html_body=html_body, text_body=text_body)


class ExpoPushNotifier:
    """Sends push notifications to registered Expo devices when enabled.

    Security invariants:
    - Fixed HTTPS endpoint (`https://exp.host/--/api/v2/push/send`).
    - Never includes secrets or email one-time tokens in push payloads.
    - Never logs raw Expo push tokens.
    """

    channel = "expo_push"

    def __init__(
        self,
        *,
        enabled: bool,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._enabled = enabled
        self._timeout = timeout
        self._transport = transport
        self.retire_device: Callable[[ApprovalDeviceRecord], None] | None = None

    def _send_messages(self, messages: list[dict[str, Any]], devices: list[ApprovalDeviceRecord]) -> NotificationResult:
        if not self._enabled:
            return NotificationResult(channel=self.channel, sent=False, detail="disabled")
        if not messages:
            return NotificationResult(channel=self.channel, sent=False, detail="no_devices")
        headers = {
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(EXPO_PUSH_SEND_URL, json=messages, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning("Expo push dispatch network error: %s", type(exc).__name__)
            return NotificationResult(channel=self.channel, sent=False, detail="network_error")

        if 200 <= resp.status_code < 300:
            try:
                body = resp.json()
            except ValueError:
                return NotificationResult(channel=self.channel, sent=False, detail="invalid_response")
            tickets = body.get("data") if isinstance(body, dict) else None
            if self.retire_device and isinstance(tickets, list) and len(tickets) == len(devices):
                for ticket, device in zip(tickets, devices, strict=True):
                    if not isinstance(ticket, dict) or ticket.get("status") != "error":
                        continue
                    details = ticket.get("details")
                    if isinstance(details, dict) and details.get("error") == "DeviceNotRegistered":
                        self.retire_device(device)
            if not isinstance(tickets, list) or not any(
                isinstance(ticket, dict) and ticket.get("status") == "ok" for ticket in tickets
            ):
                return NotificationResult(channel=self.channel, sent=False, detail="expo_ticket_error")
            if any(not isinstance(t, dict) or t.get("status") != "ok" for t in tickets):
                return NotificationResult(channel=self.channel, sent=True, detail="partial_error")
            return NotificationResult(channel=self.channel, sent=True)

        logger.warning("Expo push dispatch failed with status %d", resp.status_code)
        return NotificationResult(channel=self.channel, sent=False, detail=f"http_{resp.status_code}")

    def send_approval_request(
        self,
        record: ApprovalRecord,
        *,
        action_url: str,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult:
        del action_url  # Expo mobile app authenticates with its own Bearer token.
        active = [d for d in devices if d.enabled]
        messages = [
            {
                "to": d.expo_push_token,
                "title": "KnowGate",
                "body": "앱에서 새 알림을 확인하세요.",
                "sound": "default",
                "priority": "high",
                "categoryId": "approval_request",
                "data": {
                    "type": "approval_request",
                    "approval_id": str(record.id),
                    "expires_at": record.expires_at.isoformat(),
                },
            }
            for d in active
        ]
        return self._send_messages(messages, active)

    def send_auto_use_notice(
        self,
        record: ApprovalRecord,
        *,
        devices: list[ApprovalDeviceRecord],
    ) -> NotificationResult:
        active = [d for d in devices if d.enabled]
        messages = [
            {
                "to": d.expo_push_token,
                "title": "KnowGate",
                "body": "앱에서 새 알림을 확인하세요.",
                "sound": "default",
                "priority": "default",
                "categoryId": "approval_notice",
                "data": {
                    "type": "approval_notice",
                    "approval_id": str(record.id),
                    "created_at": record.created_at.isoformat(),
                },
            }
            for d in active
        ]
        return self._send_messages(messages, active)
