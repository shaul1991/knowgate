"""Domain models and zero-secret validation for the Approval Relay."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from knowgate.domain.secret_text import has_any_secret as _has_any_secret

ApprovalMode = Literal["browser", "cli"]
ApprovalStatus = Literal[
    "pending",
    "approved_once",
    "approved_10m",
    "denied",
    "expired",
    "auto_notified",
]
ApprovalDecision = Literal["approved_once", "approved_10m", "denied"]
DecisionScope = Literal["once", "10m", "deny", "auto"]
DevicePlatform = Literal["ios", "android"]

VALID_STATUSES = frozenset(
    {"pending", "approved_once", "approved_10m", "denied", "expired", "auto_notified"}
)
VALID_DECISIONS = frozenset({"approved_once", "approved_10m", "denied"})
VALID_API_CHANNELS = frozenset({"api", "expo_push", "mobile_app"})

DEFAULT_TTL_SECONDS = 120
MIN_TTL_SECONDS = 15
MAX_TTL_SECONDS = 600
MAX_WAIT_SECONDS = 90
GRANT_10M_SECONDS = 600

_EXPO_PUSH_TOKEN_RE = re.compile(r"^(?:ExponentPushToken|ExpoPushToken)\[[A-Za-z0-9_-]{8,128}\]$")
_EXTRA_SECRET_RE = re.compile(
    r"(?:BW_SESSION\s*=|re_[A-Za-z0-9_]{16,}|-----BEGIN\s+[A-Z0-9 ]+PRIVATE KEY-----|"
    r"\b(?:password|passwd|secret_key|master_password|totp_secret)\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def decision_to_scope(decision: ApprovalDecision) -> DecisionScope:
    if decision == "approved_once":
        return "once"
    if decision == "approved_10m":
        return "10m"
    return "deny"


def contains_secret_pattern(value: str) -> bool:
    """Detect credential/token patterns to enforce the zero-secret invariant."""
    if not value:
        return False
    return _has_any_secret(value) or bool(_EXTRA_SECRET_RE.search(value))


def sanitize_metadata_text(raw: str, *, field_name: str, max_len: int, required: bool = True) -> str:
    cleaned = " ".join(str(raw or "").split()).strip()
    if required and not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length ({max_len})")
    if contains_secret_pattern(cleaned):
        raise ValueError(f"{field_name} must not contain secrets, tokens, or passwords")
    return cleaned


def mask_expo_push_token(token: str) -> str:
    if len(token) <= 24:
        return "ExpoPushToken[***]"
    return f"{token[:18]}...{token[-5:]}"


class ApprovalCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_name: str
    requester: str
    target: str
    mode: ApprovalMode
    reason: str = ""
    ttl_seconds: int = Field(default=DEFAULT_TTL_SECONDS, ge=MIN_TTL_SECONDS, le=MAX_TTL_SECONDS)

    @field_validator("item_name")
    @classmethod
    def _v_item_name(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="item_name", max_len=160, required=True)

    @field_validator("requester")
    @classmethod
    def _v_requester(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="requester", max_len=120, required=True)

    @field_validator("target")
    @classmethod
    def _v_target(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="target", max_len=240, required=True)

    @field_validator("reason")
    @classmethod
    def _v_reason(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="reason", max_len=400, required=False)


class ApprovalNoticeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_name: str
    requester: str
    target: str
    mode: ApprovalMode
    reason: str = ""

    @field_validator("item_name")
    @classmethod
    def _v_item_name(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="item_name", max_len=160, required=True)

    @field_validator("requester")
    @classmethod
    def _v_requester(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="requester", max_len=120, required=True)

    @field_validator("target")
    @classmethod
    def _v_target(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="target", max_len=240, required=True)

    @field_validator("reason")
    @classmethod
    def _v_reason(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="reason", max_len=400, required=False)


class ApprovalDecideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecision
    channel: str | None = None

    @field_validator("channel")
    @classmethod
    def _v_channel(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if cleaned not in VALID_API_CHANNELS:
            raise ValueError(f"channel must be one of: {', '.join(sorted(VALID_API_CHANNELS))}")
        return cleaned


class ApprovalDeviceRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: DevicePlatform
    expo_push_token: str
    device_name: str = ""
    enabled: bool = True

    @field_validator("expo_push_token")
    @classmethod
    def _v_token(cls, v: str) -> str:
        cleaned = v.strip()
        if not _EXPO_PUSH_TOKEN_RE.fullmatch(cleaned):
            raise ValueError("Invalid Expo push token format")
        return cleaned

    @field_validator("device_name")
    @classmethod
    def _v_device_name(cls, v: str) -> str:
        return sanitize_metadata_text(v, field_name="device_name", max_len=120, required=False)


@dataclass(frozen=True)
class NotificationResult:
    channel: str
    sent: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"channel": self.channel, "sent": self.sent}
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass(frozen=True)
class ApprovalRecord:
    id: UUID
    tenant_id: str
    user_id: str
    item_name: str
    requester: str
    target: str
    mode: ApprovalMode
    reason: str
    ttl_seconds: int
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by_channel: str | None = None
    decision_scope: DecisionScope | None = None
    grant_expires_at: datetime | None = None
    # Internal-only hash of one-time email token; never serialized into API output.
    action_token_hash: str | None = None

    def effective_status(self, now: datetime) -> ApprovalStatus:
        if self.status == "pending" and now >= self.expires_at:
            return "expired"
        return self.status

    def to_public_dict(self, *, now: datetime | None = None) -> dict[str, Any]:
        status = self.effective_status(now) if now is not None else self.status
        return {
            "id": str(self.id),
            "item_name": self.item_name,
            "requester": self.requester,
            "target": self.target,
            "mode": self.mode,
            "reason": self.reason,
            "ttl_seconds": self.ttl_seconds,
            "status": status,
            "approved": status in ("approved_once", "approved_10m"),
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "decided_by_channel": self.decided_by_channel,
            "decision_scope": self.decision_scope,
            "grant_expires_at": self.grant_expires_at.isoformat() if self.grant_expires_at else None,
        }


@dataclass(frozen=True)
class ApprovalDeviceRecord:
    id: UUID
    tenant_id: str
    user_id: str
    platform: DevicePlatform
    expo_push_token: str
    device_name: str
    enabled: bool
    created_at: datetime
    updated_at: datetime

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "platform": self.platform,
            "device_name": self.device_name,
            "enabled": self.enabled,
            "token_preview": mask_expo_push_token(self.expo_push_token),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }
