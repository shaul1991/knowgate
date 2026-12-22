"""Opt-in, Fail-Closed Bitwarden Credential Approval Relay module."""

from knowgate.approvals.models import (
    ApprovalCreateRequest,
    ApprovalDecideRequest,
    ApprovalDecision,
    ApprovalDeviceRecord,
    ApprovalDeviceRegisterRequest,
    ApprovalMode,
    ApprovalNoticeRequest,
    ApprovalRecord,
    ApprovalStatus,
    NotificationResult,
)
from knowgate.approvals.notifiers import (
    ApprovalNotifier,
    ExpoPushNotifier,
    ResendEmailNotifier,
    build_approval_action_url,
)
from knowgate.approvals.service import ApprovalRelayService, hash_action_token
from knowgate.approvals.store import (
    ApprovalConflictError,
    ApprovalExpiredError,
    ApprovalInvalidTokenError,
    ApprovalNotFoundError,
    ApprovalStore,
    InMemoryApprovalStore,
    PostgresApprovalStore,
)
from knowgate.approvals.web import register_approval_routes

__all__ = [
    "ApprovalConflictError",
    "ApprovalCreateRequest",
    "ApprovalDecideRequest",
    "ApprovalDecision",
    "ApprovalDeviceRecord",
    "ApprovalDeviceRegisterRequest",
    "ApprovalExpiredError",
    "ApprovalInvalidTokenError",
    "ApprovalMode",
    "ApprovalNotFoundError",
    "ApprovalNoticeRequest",
    "ApprovalNotifier",
    "ApprovalRecord",
    "ApprovalRelayService",
    "ApprovalStatus",
    "ApprovalStore",
    "ExpoPushNotifier",
    "InMemoryApprovalStore",
    "NotificationResult",
    "PostgresApprovalStore",
    "ResendEmailNotifier",
    "build_approval_action_url",
    "hash_action_token",
    "register_approval_routes",
]
