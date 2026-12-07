from __future__ import annotations

from uuid import UUID

from knowgate.auth.membership import MembershipSnapshot, require_workspace
from knowgate.domain.models import AbstainReason, FeedbackRequest, Principal, QueryTrace
from knowgate.domain.ports import KnowledgeRepositoryPort


class TraceService:
    """Shared trace authorization and feedback updates for REST and MCP."""

    def __init__(self, repo: KnowledgeRepositoryPort) -> None:
        self.repo = repo

    def get_trace(
        self, trace_id: UUID, principal: Principal, *, membership: MembershipSnapshot | None = None,
    ) -> QueryTrace:
        trace = self.repo.get_trace(trace_id)
        if trace is None or trace.tenant_id != principal.tenant_id:
            raise ValueError("Trace not found")
        if "sec_admin" not in principal.roles and trace.user_id != principal.user_id:
            raise PermissionError("Forbidden")
        if membership is not None:
            require_workspace(membership, trace.workspace_id)
        return self._sanitize(trace, principal)

    def submit_feedback(
        self, trace_id: UUID, req: FeedbackRequest, principal: Principal, *, membership: MembershipSnapshot | None = None,
    ) -> QueryTrace:
        self.get_trace(trace_id, principal, membership=membership)
        # Existing repositories replace the feedback on one trace; retries create no new rows.
        updated = self.repo.update_feedback(trace_id, req.feedback, req.reason, req.note)
        if updated is None:
            raise ValueError("Trace not found")
        return self._sanitize(updated, principal)

    @staticmethod
    def _sanitize(trace: QueryTrace, principal: Principal) -> QueryTrace:
        if "sec_admin" not in principal.roles and trace.abstain_reason == AbstainReason.DENIED_ACL.value:
            return trace.model_copy(
                update={"abstain_reason": AbstainReason.LOW_RELEVANCE.value, "acl_blocked_count": 0}
            )
        return trace
