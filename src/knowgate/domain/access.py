"""Who may open a workspace: the membership a request carries and the check on it. No store, no login."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

# Same value as knowgate.auth.policy.ACCESS_ROLES; core cannot import auth. A test keeps the two equal.
ACCESS_ROLES = frozenset({"dev", "design"})


@dataclass(frozen=True, order=True)
class RoleGrant:
    role: str
    workspace_id: str = "*"


@dataclass(frozen=True)
class MembershipSnapshot:
    tenant_id: str
    email: str
    status: str
    grants: tuple[RoleGrant, ...] = ()
    revoked_before: datetime | None = None

    def allows(self, authenticated_at: datetime) -> bool:
        return self.status == "active" and (
            self.revoked_before is None or authenticated_at > self.revoked_before
        )


def access_roles_for(snap: MembershipSnapshot, workspace_id: str) -> list[str]:
    return sorted({
        grant.role
        for grant in snap.grants
        if snap.status == "active"
        and grant.role in ACCESS_ROLES
        and grant.workspace_id in ("*", workspace_id)
    })


def require_workspace(snap: MembershipSnapshot, workspace_id: str) -> list[str]:
    roles = access_roles_for(snap, workspace_id)
    if not roles:
        raise PermissionError("workspace access denied")
    return roles
