"""Current membership policy. No cache; capability roles never enter document ACLs."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from threading import RLock
from typing import Protocol
from uuid import UUID

from knowgate.auth.policy import ACCESS_ROLES, CAPABILITY_ROLES, is_allowed_email, normalize_email
from knowgate.auth.store import ApiTokenRecord, InMemoryAuthStore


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


def capabilities_for(snap: MembershipSnapshot, workspace_id: str) -> list[str]:
    return sorted({g.role for g in snap.grants if snap.status == "active" and g.role in CAPABILITY_ROLES
                   and g.workspace_id in ("*", workspace_id)})


def require_workspace(snap: MembershipSnapshot, workspace_id: str) -> list[str]:
    roles = access_roles_for(snap, workspace_id)
    if not roles:
        raise PermissionError("workspace access denied")
    return roles


@dataclass(frozen=True)
class MembershipChange:
    tenant_id: str
    email: str
    action: str
    actor: str
    reason: str
    roles: tuple[str, ...] = ()
    workspace_id: str = "*"
    break_glass: bool = False

    @property
    def actor_kind(self) -> str:
        return "break_glass" if self.break_glass else "bootstrap" if self.action == "bootstrap-admin" else "cli"


def transition(before: MembershipSnapshot | None, change: MembershipChange,
               admins: set[str]) -> MembershipSnapshot:
    """Called by stores while holding the tenant lock, before any writes."""
    c = change
    if c.action == "bootstrap-admin" and admins:
        raise ValueError("active admin already exists")
    if before is None and c.action not in ("add", "bootstrap-admin"):
        raise ValueError("membership not found")
    if before is not None and c.action in ("add", "bootstrap-admin") and before.status != "active":
        raise ValueError("reactivate suspended membership explicitly")
    snap = before or MembershipSnapshot(c.tenant_id, c.email, "active")
    grants = set(snap.grants)
    requested = {RoleGrant(r, c.workspace_id) for r in c.roles}
    if c.action in ("add", "grant", "bootstrap-admin"):
        grants |= requested
    elif c.action == "revoke":
        grants -= requested
    status = "suspended" if c.action == "suspend" else "active" if c.action == "reactivate" else snap.status
    after = replace(snap, status=status, grants=tuple(sorted(grants)))
    old_admin = RoleGrant("admin") in snap.grants
    new_admin = RoleGrant("admin") in after.grants
    modifies_admin = (old_admin != new_admin or
                      (old_admin and snap.status != after.status))
    if modifies_admin and c.action != "bootstrap-admin" and not c.break_glass:
        if c.actor == c.email:
            raise ValueError("self admin change requires --break-glass")
        if c.email in admins and (status != "active" or not new_admin) and len(admins) <= 1:
            raise ValueError("last admin change requires --break-glass")
    return after


def role_labels(snap: MembershipSnapshot | None) -> list[str]:
    return [f"{g.role}@{g.workspace_id}" for g in snap.grants] if snap else []


def event_for(c: MembershipChange, before: MembershipSnapshot | None,
              after: MembershipSnapshot | None, now: datetime) -> dict:
    action = {"add": "member_add", "suspend": "member_suspend", "reactivate": "member_reactivate",
              "bootstrap-admin": "grant"}.get(c.action, c.action)
    return dict(tenant_id=c.tenant_id, actor=c.actor, actor_kind=c.actor_kind, action=action,
                target_email=c.email, workspace_id=c.workspace_id, roles_before=role_labels(before),
                roles_after=role_labels(after), reason=c.reason, created_at=now)


class MembershipStore(Protocol):
    def insert_member_token(self, token: ApiTokenRecord) -> None: ...
    def redeem_member_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool: ...
    def get(self, tenant_id: str, email: str) -> MembershipSnapshot | None: ...
    def apply_change(self, change: MembershipChange) -> dict: ...
    def list_members(self, tenant_id: str, *, email: str | None = None, limit: int = 1000) -> list: ...
    def list_events(self, tenant_id: str, *, email: str | None = None,
                    since: datetime | None = None, limit: int = 1000) -> list: ...
    def active_token_emails(self, tenant_id: str) -> list: ...
    def revoke_tokens_of_non_members(self, tenant_id: str, *, actor: str, reason: str) -> int: ...


class MembershipService:
    def __init__(self, store: MembershipStore, allowed_domains: frozenset[str]):
        self.store = store
        self.allowed_domains = allowed_domains

    def change(self, *, tenant_id: str, email: str, action: str, actor: str, reason: str,
               roles: tuple[str, ...] = (), workspace_id: str = "*", break_glass: bool = False) -> dict:
        email, actor = normalize_email(email), normalize_email(actor)
        if email is None or actor is None or not reason.strip() or not tenant_id.strip() or not workspace_id.strip():
            raise ValueError("valid email, actor, reason, tenant and workspace required")
        if action not in ("add", "grant", "revoke", "suspend", "reactivate", "bootstrap-admin"):
            raise ValueError("unknown membership action")
        if action in ("add", "grant", "reactivate", "bootstrap-admin") and not is_allowed_email(email, self.allowed_domains):
            raise ValueError("email domain is not allowed")
        roles = ("admin",) if action == "bootstrap-admin" else tuple(sorted(set(roles)))
        if any(r not in ACCESS_ROLES | CAPABILITY_ROLES for r in roles):
            raise ValueError("invalid membership role")
        if action in ("grant", "revoke") and len(roles) != 1:
            raise ValueError("one role required")
        if "admin" in roles and workspace_id != "*":
            raise ValueError("admin requires tenant scope (*)")
        if break_glass and action not in ("grant", "revoke", "suspend", "reactivate"):
            raise ValueError("break-glass is only available for policy changes")
        return self.store.apply_change(MembershipChange(tenant_id, email, action, actor, reason.strip(),
                                                       roles, workspace_id, break_glass))

    def revoke_non_members(self, tenant_id: str, *, actor: str, reason: str) -> int:
        actor = normalize_email(actor)
        if actor is None or not reason.strip() or not tenant_id.strip():
            raise ValueError("actor, reason and tenant required")
        return self.store.revoke_tokens_of_non_members(tenant_id, actor=actor, reason=reason.strip())


class InMemoryMembershipStore:
    def __init__(self, auth_store: InMemoryAuthStore | None = None):
        self.auth_store = auth_store or InMemoryAuthStore()
        self._members: dict[tuple[str, str], MembershipSnapshot] = {}
        self._events: list[dict] = []
        self._lock = RLock()

    def get(self, tenant_id: str, email: str) -> MembershipSnapshot | None:
        with self._lock:
            return self._members.get((tenant_id, email))

    def apply_change(self, change: MembershipChange) -> dict:
        with self._lock, self.auth_store._lock:
            c = change
            before = self.get(c.tenant_id, c.email)
            admins = {s.email for s in self._members.values() if s.tenant_id == c.tenant_id
                      and s.status == "active" and RoleGrant("admin") in s.grants}
            after = transition(before, c, admins)
            now = datetime.now(timezone.utc)
            revoked = 0
            if c.action == "suspend":
                after = replace(after, revoked_before=now)
                revoked = self._revoke(c.tenant_id, c.email, now)
            self._members[c.tenant_id, c.email] = after
            self._events.append(event_for(c, before, after, now))
            return dict(membership=after, revoked=revoked)

    def _revoke(self, tenant_id: str, email: str, now: datetime) -> int:
        count = 0
        for key, t in list(self.auth_store._tokens.items()):
            if t.tenant_id == tenant_id and t.email == email and t.revoked_at is None:
                self.auth_store._tokens[key] = replace(t, revoked_at=now)
                count += 1
        return count

    def list_members(self, tenant_id: str, *, email: str | None = None, limit: int = 1000) -> list:
        with self._lock:
            return sorted([s for s in self._members.values() if s.tenant_id == tenant_id
                           and (email is None or s.email == email)], key=lambda s: s.email)[:limit]

    def list_events(self, tenant_id: str, *, email: str | None = None,
                    since: datetime | None = None, limit: int = 1000) -> list:
        with self._lock:
            return [e.copy() for e in reversed(self._events) if e['tenant_id'] == tenant_id
                    and (email is None or e['target_email'] == email)
                    and (since is None or e['created_at'] >= since)][:limit]

    def active_token_emails(self, tenant_id: str) -> list:
        now = datetime.now(timezone.utc)
        grouped: dict[str, dict] = {}
        for t in self.auth_store.list_tokens():
            if t.tenant_id == tenant_id and t.status(now) == "active":
                row = grouped.setdefault(t.email, dict(email=t.email, roles=set(), count=0))
                row['roles'].update(t.roles)
                row['count'] += 1
        return [dict(r, roles=sorted(r['roles'])) for r in grouped.values()]

    def revoke_tokens_of_non_members(self, tenant_id: str, *, actor: str, reason: str) -> int:
        with self._lock, self.auth_store._lock:
            now = datetime.now(timezone.utc)
            emails = {t.email for t in self.auth_store._tokens.values()
                      if t.tenant_id == tenant_id and t.status(now) == "active"
                      and ((s := self.get(tenant_id, t.email)) is None or s.status != "active")}
            count = 0
            for email in sorted(emails):
                count += self._revoke(tenant_id, email, now)
                snap = self.get(tenant_id, email)
                self._events.append(event_for(MembershipChange(tenant_id, email, "tokens_revoke", actor, reason),
                                              snap, snap, now))
            return count


    def insert_member_token(self, token: ApiTokenRecord) -> None:
        with self._lock:
            snap = self.get(token.tenant_id, token.email)
            if snap is None or not snap.allows(token.created_at):
                raise ValueError("active membership required")
            self.auth_store.insert_token(token)

    def redeem_member_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool:
        with self._lock:
            snap = self.get(token.tenant_id, token.email)
            with self.auth_store._lock:
                code = self.auth_store._codes.get(code_id)
            if snap is None or code is None or not snap.allows(code.created_at):
                return False
            return self.auth_store.redeem_code(code_id, now=now, token=token)
