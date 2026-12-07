"""Verified company membership and administrator grants."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth.policy import is_allowed_email
from knowgate.auth.postgres_store import PostgresAuthStore
from knowgate.auth.store import EmployeeAccess


class MemberConflict(ValueError):
    pass


class MemberForbidden(PermissionError):
    pass


class CompanyMemberStore:
    def __init__(self, repo: PostgresKnowledgeRepository, tenant: str, domains: frozenset[str]) -> None:
        self.repo = repo
        self.tenant = tenant
        self.domains = domains

    @contextmanager
    def _cursor(self, *, lock: bool = False) -> Iterator[Any]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (self.tenant,))
            if lock:
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                            ("knowgate-company-members:" + self.tenant,))
            yield cur

    def initialize(self, legacy_admins: frozenset[str]) -> None:
        """Import legacy signups and seed the existing admins only before the first grant."""
        with self._cursor(lock=True) as cur:
            cur.execute("INSERT INTO public.company_member_directory (tenant_id) VALUES (%s) ON CONFLICT DO NOTHING",
                        (self.tenant,))
            if cur.rowcount:
                cur.execute("""
                    SELECT email, min(created_at) AS joined_at FROM public.auth_api_tokens
                    WHERE tenant_id = %s GROUP BY email
                """, (self.tenant,))
                members = [(self.tenant, row["email"], row["joined_at"]) for row in cur.fetchall()
                           if is_allowed_email(row["email"], self.domains)]
                cur.executemany("""
                    INSERT INTO public.company_members (tenant_id, email, joined_at)
                    VALUES (%s, %s, %s) ON CONFLICT DO NOTHING
                """, members)
            cur.execute("SELECT 1 FROM public.company_members WHERE tenant_id = %s AND is_admin LIMIT 1",
                        (self.tenant,))
            if cur.fetchone() is None:
                cur.executemany("""
                    INSERT INTO public.company_members (tenant_id, email, is_admin)
                    SELECT %s, %s, true WHERE NOT EXISTS (
                        SELECT 1 FROM public.auth_employee_access WHERE tenant_id = %s AND email = %s AND disabled
                    )
                    ON CONFLICT (tenant_id, email) DO UPDATE SET is_admin = true
                """, [(self.tenant, email, self.tenant, email) for email in sorted(legacy_admins)])

    def register_verified(self, email: str, authenticated_at: datetime) -> bool:
        with self._cursor(lock=True) as cur:
            PostgresAuthStore._lock_employee(cur, self.tenant, email)
            access = PostgresAuthStore._employee_access(cur, self.tenant, email)
            if not access.allows(authenticated_at):
                return False
            cur.execute("""
                INSERT INTO public.company_members (tenant_id, email, is_admin)
                SELECT %s, %s, NOT EXISTS (SELECT 1 FROM public.company_members WHERE tenant_id = %s)
                ON CONFLICT DO NOTHING
            """, (self.tenant, email, self.tenant))
            return True

    def _is_admin(self, cur: Any, email: str) -> bool:
        cur.execute("""
            SELECT 1 FROM public.company_members AS m
            WHERE m.tenant_id = %s AND m.email = %s AND m.is_admin
            AND NOT EXISTS (
                SELECT 1 FROM public.auth_employee_access AS a
                WHERE a.tenant_id = m.tenant_id AND a.email = m.email AND a.disabled
            )
        """, (self.tenant, email))
        return cur.fetchone() is not None

    def is_admin(self, email: str) -> bool:
        with self._cursor() as cur:
            return self._is_admin(cur, email)

    def list_members(self, *, offset: int, limit: int) -> list[dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute("""
                SELECT m.email, m.is_admin, coalesce(a.disabled, false) AS disabled,
                    ARRAY(SELECT tag FROM public.user_tags AS t WHERE t.tenant_id = m.tenant_id
                          AND t.email = m.email AND t.tag <> 'admin' ORDER BY t.tag) AS tags
                FROM public.company_members AS m
                LEFT JOIN public.auth_employee_access AS a ON a.tenant_id = m.tenant_id AND a.email = m.email
                WHERE m.tenant_id = %s ORDER BY m.email LIMIT %s OFFSET %s
            """, (self.tenant, limit, offset))
            return cur.fetchall()

    def update_roles(self, actor: str, email: str, *, admin: bool, tags: tuple[str, ...]) -> bool:
        with self._cursor(lock=True) as cur:
            if not self._is_admin(cur, actor):
                raise MemberForbidden()
            cur.execute("SELECT is_admin FROM public.company_members WHERE tenant_id = %s AND email = %s",
                        (self.tenant, email))
            target = cur.fetchone()
            if target is None:
                return False
            if admin and PostgresAuthStore._employee_access(cur, self.tenant, email).disabled:
                raise MemberConflict("비활성화된 직원에게 관리자 역할을 부여할 수 없습니다.")
            if target["is_admin"] and not admin:
                cur.execute("""
                    SELECT 1 FROM public.company_members AS m
                    WHERE m.tenant_id = %s AND m.is_admin AND m.email <> %s
                      AND NOT EXISTS (SELECT 1 FROM public.auth_employee_access AS a
                                      WHERE a.tenant_id = m.tenant_id AND a.email = m.email AND a.disabled)
                    LIMIT 1
                """, (self.tenant, email))
                if cur.fetchone() is None:
                    raise MemberConflict("마지막 관리자입니다. 다른 관리자를 먼저 지정하세요.")
            cur.execute("UPDATE public.company_members SET is_admin = %s WHERE tenant_id = %s AND email = %s",
                        (admin, self.tenant, email))
            PostgresAuthStore._replace_user_tags(cur, self.tenant, email, tags)
            return True

    def set_employee_disabled(self, actor: str, email: str, *, disabled: bool, now: datetime) -> EmployeeAccess:
        with self._cursor(lock=True) as cur:
            if not self._is_admin(cur, actor):
                raise MemberForbidden()
            if disabled and self._is_admin(cur, email):
                raise MemberConflict("관리자 역할을 해제한 뒤 접근을 비활성화하세요.")
            return PostgresAuthStore._set_employee_disabled(
                cur, self.tenant, email, disabled=disabled, actor=actor, now=now,
            )
