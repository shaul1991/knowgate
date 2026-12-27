"""RustSSO 콘솔 로그인의 PostgreSQL 저장소(db/migrations/040_rustsso_console_sessions.sql).

`auth/rustsso_oidc.py`가 호출하는 쪽에 맡긴 상태를 지킨다: 로그인 흐름의 1회 소비, 콘솔 세션, 백채널 로그아웃.

불변식
- 호출 하나가 트랜잭션 하나이고 `app.tenant_id`는 그 안에서만 산다. 만료 비교는 모두 DB 시계로 한다.
- 브라우저나 토큰이 내미는 값(흐름·브라우저 결속·state·세션·jti)은 SHA-256으로만 저장한다. 원문은 만들 때 한 번만 돌려준다.
- 흐름과 세션의 거부는 이유를 가리지 않고 None(또는 False)이다.
- 한 (테넌트, issuer, subject)의 살아 있는 세션은 하나뿐이다.

호출하는 쪽의 책임
- `consume_flow_atomically`가 돌려준 흐름만 `complete_login`에 넘긴다. 소비는 그 전에 이미 커밋되어 있다.
- `RustSsoLogin.refresh_outstanding`은 세션 생성을 막지 않으며 여기에 저장하지 않는다. 어댑터가 토큰을 돌려주지 않으므로
  다시 폐기할 수도 없다. 호출자가 `login`에서 읽어 알린다.
- 세션이 만들어지기 전에 도착한 로그아웃은 뒤이어 만들어지는 세션을 막지 못한다. 그 세션은 절대 만료가 끝낸다.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth.rustsso_oidc import (
    FLOW_TTL_SECONDS,
    RustSsoLogin,
    RustSsoLoginFlow,
    RustSsoLogout,
    RustSsoSubjectBinding,
    _is_text,
    _same,
)

SESSION_IDLE_SECONDS = 15 * 60
SESSION_ABSOLUTE_SECONDS = 60 * 60

ConsumeJti = Callable[[str, str, int], bool]


@dataclass(frozen=True, kw_only=True)
class RustSsoFlowHandle:
    """브라우저 쿠키로만 보낼 두 비밀값. DB에는 해시만 있다."""

    flow_id: str = field(repr=False)
    browser_binding: str = field(repr=False)


@dataclass(frozen=True, kw_only=True)
class RustSsoConsoleSession:
    tenant_id: str
    issuer: str
    subject: str
    user_id: str
    binding_version: int
    sid: str | None
    auth_time: datetime | None
    last_seen_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class PostgresRustSsoStore:
    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self._repo = repo

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[Any]:
        if not _is_text(tenant_id):
            raise ValueError("tenant_id is required")
        with self._repo._connect() as conn, conn.cursor() as cur:  # noqa: SLF001 - 풀과 권한 가드를 함께 쓴다
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield cur

    # 로그인 흐름

    def create_flow(self, tenant_id: str, flow: RustSsoLoginFlow) -> RustSsoFlowHandle:
        """흐름을 저장하고 브라우저에 묶을 값을 만든다. 만료된 흐름은 이때 지운다."""
        handle = RustSsoFlowHandle(flow_id=secrets.token_urlsafe(32), browser_binding=secrets.token_urlsafe(32))
        with self._tx(tenant_id) as cur:
            # 로그인 시작은 인증 없이 부를 수 있어 행이 계속 쌓인다. 지우는 쪽이 겹치면 한쪽만 지운다.
            cur.execute(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS locked",
                (f"knowgate.rustsso_flow_prune:{tenant_id}",),
            )
            if cur.fetchone()["locked"]:
                cur.execute(
                    "DELETE FROM public.rustsso_oidc_flows WHERE tenant_id = %s AND expires_at <= clock_timestamp()",
                    (tenant_id,),
                )
            cur.execute(
                """INSERT INTO public.rustsso_oidc_flows (tenant_id, flow_id_hash, browser_binding_hash, issuer,
                    client_id, redirect_uri, state_hash, nonce, pkce_verifier, next_path, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    least(to_timestamp(%s), clock_timestamp() + make_interval(secs => %s)))""",
                (
                    tenant_id, _hash(handle.flow_id), _hash(handle.browser_binding), flow.issuer,
                    flow.client_id, flow.redirect_uri, _hash(flow.state), flow.nonce, flow.code_verifier,
                    flow.next_path, flow.expires_at, FLOW_TTL_SECONDS,
                ),
            )
        return handle

    def consume_flow_atomically(
        self, tenant_id: str, *, flow_id: object, browser_binding: object, state: object
    ) -> RustSsoLoginFlow | None:
        """흐름을 한 번만 소비한다. 모르는 값, 재사용, 만료, 다른 브라우저는 None이다.

        `state`는 콜백이 내민 값이다. DB에는 해시만 있어, 맞으면 이 값으로 흐름을 되살린다. 브라우저 결속이 다르면
        흐름은 그대로 남지만, 결속이 맞고 `state`만 다르면 이 시도로 흐름이 소비된다.
        """
        if not _is_text(flow_id) or not _is_text(browser_binding):
            return None
        with self._tx(tenant_id) as cur:
            cur.execute(
                """UPDATE public.rustsso_oidc_flows SET consumed_at = clock_timestamp()
                WHERE tenant_id = %s AND flow_id_hash = %s AND browser_binding_hash = %s
                    AND consumed_at IS NULL AND expires_at > clock_timestamp()
                RETURNING issuer, client_id, redirect_uri, state_hash, nonce, pkce_verifier, next_path,
                    floor(extract(epoch FROM expires_at))::bigint AS expires_at""",
                (tenant_id, _hash(flow_id), _hash(browser_binding)),  # type: ignore[arg-type]
            )
            row = cur.fetchone()
        if row is None or not _is_text(state) or not _same(_hash(state), row["state_hash"]):  # type: ignore[arg-type]
            return None
        return RustSsoLoginFlow(
            issuer=row["issuer"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            state=state,  # type: ignore[arg-type]
            nonce=row["nonce"],
            code_verifier=row["pkce_verifier"],
            next_path=row["next_path"],
            expires_at=row["expires_at"],
        )

    # 콘솔 세션

    def create_session_and_rotate(self, login: RustSsoLogin) -> str:
        """새 세션을 만들고 같은 신원의 이전 세션을 함께 폐기한다. 돌려주는 세션 ID 원문은 쿠키로만 보낸다."""
        identity, binding = login.identity, login.binding
        if (identity.issuer, identity.subject) != (binding.iss, binding.sub):
            raise ValueError("login identity and binding must name the same subject")
        session_id = secrets.token_urlsafe(32)
        with self._tx(binding.tenant_id) as cur:
            # 같은 신원의 동시 로그인을 줄 세운다. 잠금이 없으면 뒤의 로그인이 고유 색인에 걸려 실패한다.
            cur.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (f"knowgate.rustsso_session:{binding.tenant_id}:{identity.issuer}:{identity.subject}",),
            )
            self._revoke(cur, binding.tenant_id, "rotated", issuer=identity.issuer, subject=identity.subject)
            cur.execute(
                """INSERT INTO public.rustsso_console_sessions (tenant_id, session_id_hash, issuer, subject, user_id,
                    binding_version, sid, auth_time, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
                SELECT %s, %s, %s, %s, %s, %s, %s, to_timestamp(%s), t.at, t.at,
                    t.at + make_interval(secs => %s), t.at + make_interval(secs => %s)
                FROM (SELECT clock_timestamp() AS at) AS t""",
                (
                    binding.tenant_id, _hash(session_id), identity.issuer, identity.subject, binding.user_id,
                    binding.version, identity.sid, identity.auth_time, SESSION_IDLE_SECONDS, SESSION_ABSOLUTE_SECONDS,
                ),
            )
        return session_id

    def validate_and_touch_session(
        self, tenant_id: str, session_id: object, *, binding_for: Callable[[str, str], RustSsoSubjectBinding | None]
    ) -> RustSsoConsoleSession | None:
        """살아 있는 세션이면 유휴 만료를 미루고 돌려준다. 절대 만료는 넘기지 않는다.

        `binding_for`는 현재 설정의 `RustSsoConsoleConfig.binding_for`다. 연결이 사라졌거나 테넌트·사용자·버전이
        하나라도 세션과 다르면 None이고, 이때 세션은 연장되지 않는다. 권한은 호출자가 같은 연결에서 확인한다.
        """
        if not _is_text(session_id):
            return None
        session_hash = _hash(session_id)  # type: ignore[arg-type]
        with self._tx(tenant_id) as cur:
            cur.execute(
                "SELECT issuer, subject FROM public.rustsso_console_sessions WHERE tenant_id = %s AND session_id_hash = %s",
                (tenant_id, session_hash),
            )
            row = cur.fetchone()
            binding = binding_for(row["issuer"], row["subject"]) if row else None
            if binding is None or binding.tenant_id != tenant_id:
                return None
            cur.execute(
                """UPDATE public.rustsso_console_sessions SET last_seen_at = clock_timestamp(),
                    idle_expires_at = least(clock_timestamp() + make_interval(secs => %s), absolute_expires_at)
                WHERE tenant_id = %s AND session_id_hash = %s AND user_id = %s AND binding_version = %s
                    AND revoked_at IS NULL AND idle_expires_at > clock_timestamp()
                    AND absolute_expires_at > clock_timestamp()
                RETURNING tenant_id, issuer, subject, user_id, binding_version, sid, auth_time, last_seen_at,
                    idle_expires_at, absolute_expires_at""",
                (SESSION_IDLE_SECONDS, tenant_id, session_hash, binding.user_id, binding.version),
            )
            row = cur.fetchone()
        return RustSsoConsoleSession(**row) if row else None

    def revoke_session(self, tenant_id: str, session_id: object) -> bool:
        """로컬 로그아웃. 이번 호출이 폐기했을 때만 True다."""
        if not _is_text(session_id):
            return False
        with self._tx(tenant_id) as cur:
            cur.execute(
                """UPDATE public.rustsso_console_sessions
                SET revoked_at = clock_timestamp(), revoke_reason = 'local_logout'
                WHERE tenant_id = %s AND session_id_hash = %s AND revoked_at IS NULL""",
                (tenant_id, _hash(session_id)),  # type: ignore[arg-type]
            )
            return cur.rowcount == 1

    def apply_backchannel_logout(self, tenant_id: str, validate: Callable[[ConsumeJti], RustSsoLogout]) -> int:
        """로그아웃 토큰을 검증하고, jti 기록과 세션 폐기를 한 트랜잭션으로 커밋한다. 폐기한 세션 수를 돌려준다.

            store.apply_backchannel_logout(
                tenant_id, lambda consume_jti: client.validate_logout_token(token, consume_jti=consume_jti))

        재사용된 jti는 검증기가 `RustSsoAuthError("replayed_token")`로 거부한다. 폐기가 실패하면 jti 기록도 되돌아가
        issuer가 다시 보낸 토큰이 통한다. 트랜잭션은 검증기가 jti를 물을 때 연다: 검증 중의 JWKS 조회나
        위조된 토큰이 DB 연결을 붙잡지 않는다.
        """
        with ExitStack() as stack:
            cur: Any = None

            def consume_jti(issuer: str, jti: str, expires_at: int) -> bool:
                nonlocal cur
                cur = stack.enter_context(self._tx(tenant_id))
                cur.execute(
                    """INSERT INTO public.rustsso_backchannel_jtis (tenant_id, issuer, jti_hash, expires_at)
                    VALUES (%s, %s, %s, to_timestamp(%s)) ON CONFLICT DO NOTHING""",
                    (tenant_id, issuer, _hash(jti), expires_at),
                )
                return cur.rowcount == 1

            logout = validate(consume_jti)
            if cur is None:
                raise RuntimeError("the logout token was accepted without consuming its jti")
            return self._revoke(
                cur, tenant_id, "backchannel_logout", issuer=logout.issuer, subject=logout.subject, sid=logout.sid
            )

    @staticmethod
    def _revoke(
        cur: Any, tenant_id: str, reason: str, *, issuer: str, subject: str | None = None, sid: str | None = None
    ) -> int:
        """issuer의 살아 있는 세션 중 주어진 값이 모두 맞는 것을 폐기한다."""
        if subject is None and sid is None:
            raise ValueError("subject or sid is required")
        cur.execute(
            """UPDATE public.rustsso_console_sessions SET revoked_at = clock_timestamp(), revoke_reason = %s
            WHERE tenant_id = %s AND issuer = %s AND revoked_at IS NULL
                AND (%s::text IS NULL OR subject = %s) AND (%s::text IS NULL OR sid = %s)""",
            (reason, tenant_id, issuer, subject, subject, sid, sid),
        )
        return cur.rowcount
