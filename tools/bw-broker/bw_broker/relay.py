"""Stdlib HTTP client for the KnowGate Approval Relay (/approvals)."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from bw_broker.policy import PolicyError, check_file_mode_0600

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_WAIT_SLICE_SECONDS = 60
_USER_AGENT = "bw-broker/1.0"


class RelayError(RuntimeError):
    """Raised when the Approval Relay is unreachable, misconfigured, or rejects a request."""

    def __init__(self, message: str, *, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


def resolve_relay_token(token_file: str = "") -> str:
    for env_key in ("BW_BROKER_RELAY_TOKEN", "KNOWGATE_API_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    if token_file:
        path = Path(token_file).expanduser()
        if not path.is_file():
            raise RelayError(f"Relay token file not found: {path}")
        try:
            check_file_mode_0600(path)
        except PolicyError as exc:
            raise RelayError(str(exc)) from exc
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    raise RelayError(
        "Approval Relay Bearer token missing. Set BW_BROKER_RELAY_TOKEN (or configure relay_token_file with 0600)."
    )


def validate_relay_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    if not url:
        raise RelayError("Approval Relay URL is not configured (set relay_url in policy.yaml or --relay-url).")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        return url
    if parsed.scheme == "http" and host in _LOOPBACK_HOSTS:
        return url
    raise RelayError("Approval Relay URL must use https:// (http:// is allowed only for loopback).")


class ApprovalRelayClient:
    """Zero-dependency HTTP client for /approvals endpoints."""

    def __init__(self, *, base_url: str, bearer_token: str, http_timeout: float = 15.0) -> None:
        self.base_url = validate_relay_url(base_url)
        self._token = bearer_token.strip()
        if not self._token:
            raise RelayError("Approval Relay Bearer token must not be empty")
        self._http_timeout = http_timeout

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
        authenticated: bool = True,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        if authenticated:
            headers["Authorization"] = f"Bearer {self._token}"
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self._http_timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raise RelayError(
                f"Approval Relay HTTP {exc.code} on {method} {path}", http_status=exc.code
            ) from None
        except urllib.error.URLError as exc:
            raise RelayError(f"Approval Relay unreachable: {exc.reason}") from None
        except (TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise RelayError(f"Approval Relay request failed: {type(exc).__name__}") from None

    def check_health(self) -> dict[str, Any]:
        health = self._request_json("GET", "/health", authenticated=False)
        approvals = self._request_json("GET", "/approvals/requester", authenticated=True)
        return {
            "reachable": True,
            "health_status": health.get("status", "unknown"),
            "approvals_authenticated": approvals.get("authenticated") is True,
        }

    def create_approval(
        self,
        *,
        item_name: str,
        requester: str,
        target: str,
        mode: str,
        reason: str = "",
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/approvals",
            body={
                "item_name": item_name,
                "requester": requester,
                "target": target,
                "mode": mode,
                "reason": reason,
                "ttl_seconds": ttl_seconds,
            },
        )

    def wait_for_approval(
        self,
        approval_id: str,
        *,
        total_timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        """Long-poll /approvals/{id}/wait in bounded slices until terminal status or timeout."""
        deadline = time.monotonic() + max(1, int(total_timeout_seconds))
        last_payload: dict[str, Any] = {"id": approval_id, "status": "expired", "approved": False}
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"id": approval_id, "status": "expired", "approved": False}
            slice_sec = max(1, min(_MAX_WAIT_SLICE_SECONDS, int(remaining) + 1))
            resp = self._request_json(
                "GET",
                f"/approvals/{urllib.parse.quote(approval_id, safe='')}/wait?timeout={slice_sec}",
                timeout=slice_sec + 10.0,
            )
            last_payload = resp
            status = str(resp.get("status") or "")
            if status != "pending":
                return resp
            if time.monotonic() >= deadline:
                return {**last_payload, "status": "expired", "approved": False}

    def fetch_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Return the relay's current record of an approval, or None if it has no such record."""
        try:
            canonical_id = str(uuid.UUID(approval_id))
        except ValueError:
            return None
        try:
            return self._request_json("GET", f"/approvals/{canonical_id}/wait?timeout=1")
        except RelayError as exc:
            if exc.http_status == 404:
                return None
            raise

    def send_notice(
        self,
        *,
        item_name: str,
        requester: str,
        target: str,
        mode: str,
        reason: str = "",
    ) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/approvals/notice",
            body={
                "item_name": item_name,
                "requester": requester,
                "target": target,
                "mode": mode,
                "reason": reason,
            },
        )
