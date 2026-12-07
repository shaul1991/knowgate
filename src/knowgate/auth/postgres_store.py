"""PostgreSQL 이메일 인증 저장소(db/migrations/003_auth.sql의 auth_login_codes·auth_api_tokens).

연결은 PostgresKnowledgeRepository의 연결 풀을 그대로 빌려 쓴다(지연 open, dict_row, prepare_threshold=None,
SUPERUSER/BYPASSRLS 접속 롤 거부 가드 포함). 앱 서버에서는 지식 저장소와 같은 풀을 공유해 DB 연결 수를 늘리지 않고,
CLI·stdio처럼 단독으로 쓸 때는 작은 풀을 따로 만든다.

세 테이블은 Forced RLS이고 정책은 knowgate_app에만 열려 있으므로 RLS 세션 컨텍스트(app.*)는 필요 없다.

횟수 제한(acquire_rate_slots)은 "기록을 먼저 커밋하고 그다음 집계"한다. 동시 요청끼리 서로의 기록을 보게 되므로
잠금 없이도 각 칸에서 허용되는 수가 한도를 넘지 않는다(집계 시점이 가장 늦은 허용 요청은 다른 허용 요청의 기록을 모두 본다).
한도를 넘은 요청은 자기 기록을 바로 지워 공격 중에도 기록이 쌓이지 않게 한다.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth.membership import MembershipSnapshot
from knowgate.auth.store import ApiTokenRecord, BrowserSessionRecord, EmployeeAccess, LoginCodeRecord, RateDecision, RateSlot, _require_one
from knowgate.user_tags import normalize_tag, normalize_tags, tag_target, validate_tag_tenant

_TOKEN_COLUMNS = "id, token_hash, email, roles, tenant_id, label, created_at, expires_at, last_used_at, revoked_at"
_CODE_COLUMNS = "id, email, code_hash, request_ip, created_at, expires_at, attempts, consumed_at"


def _code(row: dict[str, Any]) -> LoginCodeRecord:
    return LoginCodeRecord(
        id=row["id"],
        email=row["email"],
        code_hash=row["code_hash"],
        request_ip=row["request_ip"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        attempts=row["attempts"],
        consumed_at=row["consumed_at"],
    )


def _token(row: dict[str, Any]) -> ApiTokenRecord:
    return ApiTokenRecord(
        id=row["id"],
        token_hash=row["token_hash"],
        email=row["email"],
        roles=tuple(row["roles"] or ()),
        tenant_id=row["tenant_id"],
        label=row["label"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        last_used_at=row["last_used_at"],
        revoked_at=row["revoked_at"],
    )


class PostgresAuthStore:
    def __init__(
        self,
        database_url: str | None = None,
        *,
        repository: PostgresKnowledgeRepository | None = None,
        pool_max_size: int = 2,
        pool_timeout: float = 10.0,
    ) -> None:
        """repository를 주면 그 풀을 공유하고 닫지 않는다. 없으면 database_url로 단독 풀을 만든다(DB 접속은 open 때)."""
        if repository is None:
            if not database_url:
                raise ValueError("database_url or repository is required")
            repository = PostgresKnowledgeRepository(
                database_url, pool_max_size=pool_max_size, pool_timeout=pool_timeout
            )
            self._owns_repository = True
        else:
            self._owns_repository = False
        self._repo = repository

    def open(self) -> None:
        self._repo.open()

    def close(self) -> None:
        if self._owns_repository:
            self._repo.close()

    def _connect(self):  # type: ignore[no-untyped-def]
        # 같은 풀·권한 가드를 쓰기 위해 지식 저장소의 연결 대여 컨텍스트를 그대로 쓴다(블록 끝 커밋, 예외 시 롤백)
        return self._repo._connect()  # noqa: SLF001

    @staticmethod
    def _lock_employee(cur: Any, tenant_id: str, email: str) -> None:
        key = f"knowgate-employee:{len(tenant_id)}:{tenant_id}:{email}"
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (key,))

    @staticmethod
    def _employee_access(cur: Any, tenant_id: str, email: str) -> EmployeeAccess:
        cur.execute(
            "SELECT disabled, revoked_before FROM public.auth_employee_access WHERE tenant_id = %s AND email = %s",
            (tenant_id, email),
        )
        row = cur.fetchone()
        return EmployeeAccess(**row) if row else EmployeeAccess()

    def employee_access(self, tenant_id: str, email: str) -> EmployeeAccess:
        with self._connect() as conn, conn.cursor() as cur:
            return self._employee_access(cur, tenant_id, email)

    def set_employee_disabled(
        self, tenant_id: str, email: str, *, disabled: bool, actor: str, now: datetime,
    ) -> EmployeeAccess:
        with self._connect() as conn, conn.cursor() as cur:
            return self._set_employee_disabled(cur, tenant_id, email, disabled=disabled, actor=actor, now=now)

    @classmethod
    def _set_employee_disabled(
        cls, cur: Any, tenant_id: str, email: str, *, disabled: bool, actor: str, now: datetime,
    ) -> EmployeeAccess:
        cls._lock_employee(cur, tenant_id, email)
        if disabled:
            cur.execute(
                """INSERT INTO public.auth_employee_access (tenant_id, email, disabled, revoked_before, updated_by)
                VALUES (%s, %s, true, %s, %s) ON CONFLICT (tenant_id, email) DO UPDATE
                SET disabled = true, revoked_before = greatest(auth_employee_access.revoked_before, excluded.revoked_before),
                    updated_by = excluded.updated_by""",
                (tenant_id, email, now, actor),
            )
            cur.execute(
                "UPDATE auth_api_tokens SET revoked_at = %s WHERE tenant_id = %s AND email = %s AND revoked_at IS NULL",
                (now, tenant_id, email),
            )
            cur.execute(
                "UPDATE public.auth_browser_sessions SET revoked_at = %s "
                "WHERE tenant_id = %s AND email = %s AND revoked_at IS NULL",
                (now, tenant_id, email),
            )
        else:
            cur.execute(
                "UPDATE public.auth_employee_access SET disabled = false, updated_by = %s, "
                "revoked_before = greatest(revoked_before, %s) "
                "WHERE tenant_id = %s AND email = %s AND disabled",
                (actor, now, tenant_id, email),
            )
        return cls._employee_access(cur, tenant_id, email)

    def insert_browser_session(
        self, record: BrowserSessionRecord, *, replace_hash: str | None, now: datetime, keep_since: datetime,
    ) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_employee(cur, record.tenant_id, record.email)
            if not self._employee_access(cur, record.tenant_id, record.email).allows(record.authenticated_at):
                return False
            if replace_hash is not None:
                self._revoke_browser_session(cur, record.tenant_id, replace_hash, now)
            cur.execute("DELETE FROM public.auth_browser_sessions WHERE expires_at < %s", (keep_since,))
            cur.execute("""
                INSERT INTO public.auth_browser_sessions
                    (session_hash, tenant_id, email, authenticated_at, issued_at, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (record.session_hash, record.tenant_id, record.email, record.authenticated_at,
                  record.issued_at, record.expires_at))
            return True

    def find_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> BrowserSessionRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT s.session_hash, s.tenant_id, s.email, s.authenticated_at, s.issued_at, s.expires_at, s.revoked_at
                FROM public.auth_browser_sessions AS s
                WHERE s.tenant_id = %s AND s.session_hash = %s AND s.revoked_at IS NULL AND s.expires_at > %s
                  AND NOT EXISTS (SELECT 1 FROM public.auth_employee_access AS a
                      WHERE a.tenant_id = s.tenant_id AND a.email = s.email
                        AND (a.disabled OR s.authenticated_at <= a.revoked_before))
            """, (tenant_id, session_hash, now))
            row = cur.fetchone()
            return BrowserSessionRecord(**row) if row else None

    @staticmethod
    def _revoke_browser_session(cur: Any, tenant_id: str, session_hash: str, now: datetime) -> None:
        cur.execute(
            "UPDATE public.auth_browser_sessions SET revoked_at = %s "
            "WHERE tenant_id = %s AND session_hash = %s AND revoked_at IS NULL",
            (now, tenant_id, session_hash),
        )

    def revoke_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            self._revoke_browser_session(cur, tenant_id, session_hash, now)

    # --- 운영 CLI 전용 분류 태그 (인증 서비스에서는 읽지 않는다) ---

    def set_user_tags(self, tenant_id: str, email: str, tags: Sequence[str]) -> tuple[str, ...]:
        tenant_id, email = tag_target(tenant_id, email)
        tags = normalize_tags(tags)
        with self._connect() as conn, conn.cursor() as cur:
            self._replace_user_tags(cur, tenant_id, email, tags)
        return tags

    @staticmethod
    def _replace_user_tags(cur: Any, tenant_id: str, email: str, tags: Sequence[str]) -> None:
        # 빈 집합에도 잠금을 잡아 최초 set/clear의 경합까지 직렬화한다.
        lock_key = f"knowgate-user-tags:{len(tenant_id)}:{tenant_id}:{email}"
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (lock_key,))
        cur.execute(
            "DELETE FROM public.user_tags WHERE tenant_id = %s AND email = %s AND NOT (tag = ANY(%s::text[]))",
            (tenant_id, email, list(tags)),
        )
        if tags:
            cur.execute(
                "INSERT INTO public.user_tags (tenant_id, email, tag) "
                "SELECT %s, %s, unnest(%s::text[]) ON CONFLICT DO NOTHING",
                (tenant_id, email, list(tags)),
            )

    def list_user_tags(
        self, tenant_id: str, *, email: str | None = None, tag: str | None = None,
        limit: int = 100, after_email: str | None = None,
    ) -> list[dict[str, Any]]:
        _require_one(email, tag, "email, tag")
        if not 1 <= limit <= 1000:
            raise ValueError("limit은 1~1000이어야 합니다")
        # tenant 검증을 조회에도 동일하게 적용한다.
        validate_tag_tenant(tenant_id)
        if email is not None:
            _, email = tag_target(tenant_id, email)
        if tag is not None:
            tag = normalize_tag(tag)
        if after_email is not None:
            _, after_email = tag_target(tenant_id, after_email)
        column, value = ("email", email) if email is not None else ("tag", tag)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "WITH users AS (SELECT DISTINCT email FROM public.user_tags "
                f"WHERE tenant_id = %s AND {column} = %s AND email > %s ORDER BY email LIMIT %s) "
                "SELECT t.tenant_id, t.email, array_agg(t.tag ORDER BY t.tag) AS tags "
                "FROM public.user_tags t JOIN users u ON u.email = t.email "
                "WHERE t.tenant_id = %s GROUP BY t.tenant_id, t.email ORDER BY t.email",
                (tenant_id, value, after_email or "", limit, tenant_id),
            )
            return cur.fetchall()

    # --- 횟수 제한 ---

    def acquire_rate_slots(self, slots: Sequence[RateSlot], *, since: datetime, now: datetime) -> RateDecision:
        if not slots:
            return RateDecision(True)
        ids = [uuid4() for _ in slots]
        scopes = [s.scope for s in slots]
        buckets = [s.bucket for s in slots]
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO auth_rate_events (id, scope, bucket, created_at) "
                "SELECT u.id, u.scope, u.bucket, %s FROM unnest(%s::uuid[], %s::text[], %s::text[]) AS u(id, scope, bucket)",
                (now, ids, scopes, buckets),
            )
            # 집계 전에 커밋해 동시 요청이 이 기록을 보게 한다(다음 문장은 새 스냅샷에서 시작한다)
            conn.commit()
            cur.execute(
                "SELECT u.ord, count(e.id) AS n, min(e.created_at) AS oldest "
                "FROM unnest(%s::text[], %s::text[]) WITH ORDINALITY AS u(scope, bucket, ord) "
                "LEFT JOIN auth_rate_events e ON e.scope = u.scope AND e.bucket = u.bucket AND e.created_at > %s "
                "GROUP BY u.ord ORDER BY u.ord",
                (scopes, buckets, since),
            )
            counts = cur.fetchall()
            for slot, row in zip(slots, counts, strict=True):
                if int(row["n"]) > slot.limit:
                    cur.execute("DELETE FROM auth_rate_events WHERE id = ANY(%s)", (ids,))
                    return RateDecision(False, exceeded_scope=slot.scope, oldest=row["oldest"])
        return RateDecision(True, event_ids=tuple(ids))

    def release_rate_slots(self, event_ids: Sequence[UUID]) -> None:
        if not event_ids:
            return
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM auth_rate_events WHERE id = ANY(%s)", (list(event_ids),))

    # --- 로그인 코드 ---

    def insert_code(self, record: LoginCodeRecord, *, invalidate_previous: bool, now: datetime) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            if invalidate_previous:
                # 같은 이메일의 동시 요청을 직렬화해 유효한 코드가 둘 이상 남지 않게 한다(트랜잭션 끝에 풀림)
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("knowgate-auth:" + record.email,))
                cur.execute(
                    "UPDATE auth_login_codes SET consumed_at = %s WHERE email = %s AND consumed_at IS NULL",
                    (now, record.email),
                )
            cur.execute(
                f"INSERT INTO auth_login_codes ({_CODE_COLUMNS}) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    record.id,
                    record.email,
                    record.code_hash,
                    record.request_ip,
                    record.created_at,
                    record.expires_at,
                    record.attempts,
                    record.consumed_at,
                ),
            )

    def claim_attempt(self, email: str, *, max_attempts: int, now: datetime) -> LoginCodeRecord | None:
        # 문장 하나로 최신 코드를 고르고 시도 횟수를 올린다. 동시에 실행되면 뒤 문장은 앞 문장이 바꾼 행으로
        # 조건(attempts < 한도, 미사용·미만료)을 다시 확인하므로 한도를 넘지 못한다.
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE auth_login_codes SET attempts = attempts + 1 "
                "WHERE id = (SELECT id FROM auth_login_codes "
                "            WHERE email = %s AND consumed_at IS NULL AND expires_at > %s "
                "            ORDER BY created_at DESC LIMIT 1) "
                "  AND consumed_at IS NULL AND expires_at > %s AND attempts < %s "
                f"RETURNING {_CODE_COLUMNS}",
                (email, now, now, max_attempts),
            )
            row = cur.fetchone()
        return _code(row) if row else None

    @staticmethod
    def _consume(cur: Any, code_id: UUID, now: datetime) -> bool:
        cur.execute(
            "UPDATE auth_login_codes SET consumed_at = %s "
            "WHERE id = %s AND consumed_at IS NULL AND expires_at > %s RETURNING id",
            (now, code_id, now),
        )
        return cur.fetchone() is not None

    def consume_code(self, code_id: UUID, now: datetime) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            return self._consume(cur, code_id, now)

    def redeem_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool:
        # 코드 소모와 토큰 저장을 한 트랜잭션으로: 토큰 저장이 실패하면 코드도 소모되지 않는다(블록 끝 커밋, 예외 시 롤백)
        with self._connect() as conn, conn.cursor() as cur:
            return self._redeem_token_code(cur, code_id, now=now, token=token)

    def _redeem_token_code(self, cur: Any, code_id: UUID, *, now: datetime, token: ApiTokenRecord,
                           membership: MembershipSnapshot | None = None) -> bool:
        self._lock_employee(cur, token.tenant_id, token.email)
        access = self._employee_access(cur, token.tenant_id, token.email)
        cur.execute("SELECT created_at FROM auth_login_codes WHERE id = %s AND email = %s", (code_id, token.email))
        code = cur.fetchone()
        if code is None or not access.allows(code["created_at"]):
            return False
        if membership is not None and not membership.allows(code["created_at"]):
            return False
        if not self._consume(cur, code_id, now):
            return False
        self._insert_token(cur, token)
        return True

    def purge(self, *, codes_before: datetime, events_before: datetime) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM auth_login_codes WHERE created_at < %s", (codes_before,))
            deleted = cur.rowcount
            cur.execute("DELETE FROM auth_rate_events WHERE created_at < %s", (events_before,))
            return deleted + cur.rowcount

    # --- 발급 토큰 ---

    @staticmethod
    def _insert_token(cur: Any, record: ApiTokenRecord) -> None:
        cur.execute(
            f"INSERT INTO auth_api_tokens ({_TOKEN_COLUMNS}) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                record.id,
                record.token_hash,
                record.email,
                list(record.roles),
                record.tenant_id,
                record.label,
                record.created_at,
                record.expires_at,
                record.last_used_at,
                record.revoked_at,
            ),
        )

    def insert_token(self, record: ApiTokenRecord) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_employee(cur, record.tenant_id, record.email)
            if not self._employee_access(cur, record.tenant_id, record.email).allows(record.created_at):
                raise ValueError("employee access is unavailable")
            self._insert_token(cur, record)

    def get_token_by_hash(self, token_hash: str) -> ApiTokenRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT {_TOKEN_COLUMNS} FROM auth_api_tokens AS token WHERE token_hash = %s "
                "AND NOT EXISTS (SELECT FROM public.auth_employee_access AS access "
                "WHERE access.tenant_id = token.tenant_id AND access.email = token.email AND access.disabled)",
                (token_hash,))
            row = cur.fetchone()
        return _token(row) if row else None

    def touch_token(self, token_id: UUID, *, now: datetime, min_interval: timedelta) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE auth_api_tokens SET last_used_at = %s "
                "WHERE id = %s AND (last_used_at IS NULL OR last_used_at <= %s) RETURNING id",
                (now, token_id, now - min_interval),
            )
            return cur.fetchone() is not None

    def list_tokens(self, *, email: str | None = None, include_revoked: bool = False) -> list[ApiTokenRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if email is not None:
            clauses.append("email = %s")
            params.append(email)
        if not include_revoked:
            clauses.append("revoked_at IS NULL")
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT {_TOKEN_COLUMNS} FROM auth_api_tokens {where}ORDER BY created_at DESC", params)
            return [_token(r) for r in cur.fetchall()]

    def revoke_tokens(self, *, now: datetime, email: str | None = None, token_id: UUID | None = None) -> int:
        _require_one(email, token_id, "email, token_id")
        column, value = ("email", email) if email is not None else ("id", token_id)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"UPDATE auth_api_tokens SET revoked_at = %s WHERE revoked_at IS NULL AND {column} = %s",
                (now, value),
            )
            return cur.rowcount

    # --- MembershipStore (same pool, no cached authorization state) ---

    @staticmethod
    def _membership(cur: Any, tenant_id: str, email: str):
        from knowgate.auth.membership import RoleGrant

        cur.execute(
            "SELECT m.tenant_id, m.email, m.status, m.revoked_before, g.role, g.workspace_id "
            "FROM auth_memberships m LEFT JOIN auth_role_grants g "
            "ON (g.tenant_id, g.email) = (m.tenant_id, m.email) AND g.revoked_at IS NULL "
            "WHERE m.tenant_id = %s AND m.email = %s ORDER BY g.role, g.workspace_id", (tenant_id, email))
        rows = cur.fetchall()
        if not rows:
            return None
        return MembershipSnapshot(tenant_id, email, rows[0]['status'],
                                  tuple(RoleGrant(r['role'], r['workspace_id']) for r in rows if r['role']),
                                  revoked_before=rows[0]['revoked_before'])

    def get(self, tenant_id: str, email: str):
        with self._connect() as conn, conn.cursor() as cur:
            return self._membership(cur, tenant_id, email)

    @staticmethod
    def _lock_tenant(cur: Any, tenant_id: str) -> None:
        # Covers absent bootstrap rows and prevents cross-member last-admin write skew/deadlocks.
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("membership:" + tenant_id,))

    @staticmethod
    def _policy_event(cur: Any, event: dict) -> None:
        cur.execute(
            "INSERT INTO auth_policy_events (tenant_id, actor, actor_kind, action, target_email, workspace_id, "
            "roles_before, roles_after, reason, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            tuple(event[k] for k in ('tenant_id', 'actor', 'actor_kind', 'action', 'target_email', 'workspace_id',
                                    'roles_before', 'roles_after', 'reason', 'created_at')))

    def apply_change(self, change):
        from knowgate.auth.membership import event_for, transition
        from knowgate.auth.service import utc_now

        c = change
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_tenant(cur, c.tenant_id)
            cur.execute("SELECT id FROM auth_memberships WHERE tenant_id=%s AND email=%s FOR UPDATE",
                        (c.tenant_id, c.email))
            before = self._membership(cur, c.tenant_id, c.email)
            cur.execute("SELECT g.email FROM auth_role_grants g JOIN auth_memberships m "
                        "ON (m.tenant_id,m.email)=(g.tenant_id,g.email) "
                        "WHERE g.tenant_id=%s AND g.role='admin' AND g.revoked_at IS NULL "
                        "AND m.status='active' ORDER BY g.email FOR UPDATE OF g, m", (c.tenant_id,))
            admins = {r['email'] for r in cur.fetchall()}
            after = transition(before, c, admins)
            now = utc_now()
            if before is None:
                cur.execute("INSERT INTO auth_memberships (tenant_id,email,status) VALUES (%s,%s,%s)",
                            (c.tenant_id, c.email, after.status))
            elif before.status != after.status or c.action == "suspend":
                if c.action == "suspend":
                    after = replace(after, revoked_before=now)
                cur.execute(
                    "UPDATE auth_memberships SET status=%s, updated_at=%s, revoked_before=%s "
                    "WHERE tenant_id=%s AND email=%s",
                    (after.status, now, after.revoked_before, c.tenant_id, c.email),
                )
            old_grants = set(before.grants) if before else set()
            for g in set(after.grants) - old_grants:
                cur.execute("INSERT INTO auth_role_grants (tenant_id,email,role,workspace_id,granted_by,granted_at) "
                            "VALUES (%s,%s,%s,%s,%s,%s)", (c.tenant_id, c.email, g.role, g.workspace_id, c.actor, now))
            for g in old_grants - set(after.grants):
                cur.execute("UPDATE auth_role_grants SET revoked_by=%s, revoked_at=%s WHERE tenant_id=%s "
                            "AND email=%s AND role=%s AND workspace_id=%s AND revoked_at IS NULL",
                            (c.actor, now, c.tenant_id, c.email, g.role, g.workspace_id))
            revoked = 0
            if c.action == 'suspend':
                cur.execute("UPDATE auth_api_tokens SET revoked_at=%s WHERE tenant_id=%s AND email=%s "
                            "AND revoked_at IS NULL", (now, c.tenant_id, c.email))
                revoked = cur.rowcount
                cur.execute(
                    "UPDATE public.auth_browser_sessions SET revoked_at=%s WHERE tenant_id=%s AND email=%s "
                    "AND revoked_at IS NULL", (now, c.tenant_id, c.email),
                )
            self._policy_event(cur, event_for(c, before, after, now))
        return dict(membership=after, revoked=revoked)

    def list_members(self, tenant_id: str, *, email: str | None = None, limit: int = 1000) -> list:
        from knowgate.auth.membership import RoleGrant
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT m.email,m.status,m.revoked_before,g.role,g.workspace_id FROM "
                        "(SELECT email,status,revoked_before,tenant_id FROM auth_memberships WHERE tenant_id=%s "
                        "AND (%s::text IS NULL OR email=%s) ORDER BY email LIMIT %s) m "
                        "LEFT JOIN auth_role_grants g ON (g.tenant_id,g.email)=(m.tenant_id,m.email) "
                        "AND g.revoked_at IS NULL ORDER BY m.email,g.role,g.workspace_id",
                        (tenant_id, email, email, min(max(limit, 1), 1000)))
            members = {}
            for r in cur.fetchall():
                entry = members.setdefault(r['email'], [r['status'], r['revoked_before'], []])
                if r['role']:
                    entry[2].append(RoleGrant(r['role'], r['workspace_id']))
        return [MembershipSnapshot(tenant_id, email, status, tuple(grants), revoked_before)
                for email, (status, revoked_before, grants) in members.items()]

    def list_events(self, tenant_id: str, *, email: str | None = None,
                    since: datetime | None = None, limit: int = 1000) -> list:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id,tenant_id,actor,actor_kind,action,target_email,workspace_id,roles_before,roles_after,"
                        "reason,created_at FROM auth_policy_events WHERE tenant_id=%s "
                        "AND (%s::text IS NULL OR target_email=%s) AND (%s::timestamptz IS NULL OR created_at >= %s) "
                        "ORDER BY created_at DESC,id DESC LIMIT %s",
                        (tenant_id, email, email, since, since, min(max(limit, 1), 1000)))
            return cur.fetchall()

    def active_token_emails(self, tenant_id: str) -> list:
        with self._connect() as conn, conn.cursor() as cur:
            # Aggregate tokens and stored roles independently (empty role arrays must retain their token count).
            cur.execute("SELECT email, count(*) AS count, ARRAY(SELECT DISTINCT unnest(t2.roles) "
                        "FROM auth_api_tokens t2 WHERE t2.tenant_id=%s AND t2.email=t.email "
                        "AND t2.revoked_at IS NULL AND t2.expires_at>now() ORDER BY 1) AS roles "
                        "FROM auth_api_tokens t WHERE tenant_id=%s AND revoked_at IS NULL AND expires_at>now() "
                        "GROUP BY email ORDER BY email LIMIT 1001", (tenant_id, tenant_id))
            rows = cur.fetchall()
            if len(rows) > 1000:
                raise ValueError("preview exceeds 1000 emails; narrow the tenant before migration")
            return rows

    def revoke_tokens_of_non_members(self, tenant_id: str, *, actor: str, reason: str) -> int:
        from knowgate.auth.membership import MembershipChange, event_for
        from knowgate.auth.service import utc_now
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_tenant(cur, tenant_id)
            now = utc_now()
            cur.execute("UPDATE auth_api_tokens t SET revoked_at=%s WHERE tenant_id=%s AND revoked_at IS NULL "
                        "AND expires_at>%s AND NOT EXISTS (SELECT 1 FROM auth_memberships m "
                        "WHERE (m.tenant_id,m.email)=(t.tenant_id,t.email) AND m.status='active') RETURNING email",
                        (now, tenant_id, now))
            rows = cur.fetchall()
            for email in sorted({r['email'] for r in rows}):
                snap = self._membership(cur, tenant_id, email)
                self._policy_event(cur, event_for(MembershipChange(tenant_id, email, 'tokens_revoke', actor, reason),
                                                 snap, snap, now))
        return len(rows)


    def insert_member_token(self, token: ApiTokenRecord) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_tenant(cur, token.tenant_id)
            snap = self._membership(cur, token.tenant_id, token.email)
            if snap is None or not snap.allows(token.created_at):
                raise ValueError("active membership required")
            self._lock_employee(cur, token.tenant_id, token.email)
            if not self._employee_access(cur, token.tenant_id, token.email).allows(token.created_at):
                raise ValueError("employee access is unavailable")
            self._insert_token(cur, token)

    def redeem_member_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            self._lock_tenant(cur, token.tenant_id)
            snap = self._membership(cur, token.tenant_id, token.email)
            if snap is None:
                return False
            return self._redeem_token_code(cur, code_id, now=now, token=token, membership=snap)
