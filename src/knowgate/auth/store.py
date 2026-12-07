"""이메일 인증 로그인 저장소 계층: 레코드, AuthStore 프로토콜, 메모리 구현(테스트·memory 백엔드).

저장소는 코드·토큰 원문을 받지 않는다. 서비스가 HMAC 해시만 넘긴다.
시각(now)은 모두 호출자가 넘긴다(서비스의 주입 가능한 시계를 DB 구현과 메모리 구현이 똑같이 따르게 하기 위해).

횟수 제한은 auth_rate_events 기록으로 센다. acquire_rate_slots는 "기록 먼저, 집계 나중" 방식이라
동시 요청이 한꺼번에 들어와도 시간당 한도를 넘지 못한다(PostgreSQL 구현은 잠금 없이, 메모리 구현은 잠금 하나로).
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Protocol, runtime_checkable
from uuid import UUID, uuid4


@dataclass(frozen=True)
class LoginCodeRecord:
    """메일로 보낸 로그인 코드 한 건(원문 없이 HMAC만)."""

    id: UUID
    email: str
    code_hash: str = field(repr=False)
    request_ip: str | None
    created_at: datetime
    expires_at: datetime
    attempts: int = 0
    consumed_at: datetime | None = None


@dataclass(frozen=True)
class ApiTokenRecord:
    """발급한 개인 API 토큰 한 건(원문 없이 해시만)."""

    id: UUID
    token_hash: str = field(repr=False)
    email: str
    roles: tuple[str, ...]
    tenant_id: str
    label: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None

    def status(self, now: datetime) -> str:
        if self.revoked_at is not None:
            return "revoked"
        if self.expires_at <= now:
            return "expired"
        return "active"


@dataclass(frozen=True)
class BrowserSessionRecord:
    session_hash: str = field(repr=False)
    tenant_id: str
    email: str
    authenticated_at: datetime
    issued_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class EmployeeAccess:
    disabled: bool = False
    revoked_before: datetime | None = None

    def allows(self, authenticated_at: datetime) -> bool:
        return not self.disabled and (self.revoked_before is None or authenticated_at > self.revoked_before)


@dataclass(frozen=True)
class RateSlot:
    """횟수 제한 한 칸: (scope, bucket)마다 창 안에서 limit건까지 허용한다."""

    scope: str
    bucket: str
    limit: int


@dataclass(frozen=True)
class RateDecision:
    """acquire_rate_slots 결과. 허용이면 event_ids에 이번에 남긴 기록 id가 있다(release_rate_slots로 되돌릴 수 있음)."""

    allowed: bool
    event_ids: tuple[UUID, ...] = ()
    # 거부일 때 넘은 칸의 scope와 그 칸에서 창 안의 가장 오래된 기록 시각(재시도 시각 계산용)
    exceeded_scope: str | None = None
    oldest: datetime | None = None


@runtime_checkable
class AuthStore(Protocol):
    """로그인 코드·발급 토큰 저장소."""

    def open(self) -> None: ...

    def close(self) -> None: ...

    def employee_access(self, tenant_id: str, email: str) -> EmployeeAccess: ...

    def set_employee_disabled(
        self, tenant_id: str, email: str, *, disabled: bool, actor: str, now: datetime,
    ) -> EmployeeAccess: ...

    def insert_browser_session(
        self, record: BrowserSessionRecord, *, replace_hash: str | None, now: datetime, keep_since: datetime,
    ) -> bool: ...

    def find_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> BrowserSessionRecord | None: ...

    def revoke_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> None: ...

    # --- 횟수 제한 ---
    def acquire_rate_slots(self, slots: Sequence[RateSlot], *, since: datetime, now: datetime) -> RateDecision:
        """모든 칸에 now 시각 기록을 하나씩 남긴다. since 이후(초과) 기록이 한도를 넘는 칸이 있으면 남기지 않고 거부한다.

        동시에 호출돼도 각 칸에서 허용되는 수는 limit을 넘지 않아야 한다.
        """
        ...

    def release_rate_slots(self, event_ids: Sequence[UUID]) -> None:
        """acquire_rate_slots가 남긴 기록을 지운다(예: 검증 성공은 실패로 세지 않는다)."""
        ...

    # --- 로그인 코드 ---
    def insert_code(self, record: LoginCodeRecord, *, invalidate_previous: bool, now: datetime) -> None:
        """코드를 저장한다. invalidate_previous면 같은 이메일의 이전 미사용 코드를 같은 트랜잭션에서 무효화한다."""
        ...

    def claim_attempt(self, email: str, *, max_attempts: int, now: datetime) -> LoginCodeRecord | None:
        """이메일의 최신 미사용·미만료 코드의 시도 횟수를 비교 전에 원자적으로 1 올리고 그 코드를 돌려준다.

        코드가 없거나 시도 한도에 이르렀으면 None(올리지 않음). 코드 유무와 상관없이 같은 작업 한 번으로 끝난다.
        """
        ...

    def consume_code(self, code_id: UUID, now: datetime) -> bool:
        """코드를 사용 처리(무효화)한다. 이미 사용됐거나 만료됐으면 False."""
        ...

    def redeem_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool:
        """코드 소모와 토큰 저장을 한 트랜잭션으로 한다. 코드가 이미 사용됐거나 만료됐으면 저장하지 않고 False."""
        ...

    def purge(self, *, codes_before: datetime, events_before: datetime) -> int:
        """codes_before 이전에 만든 코드와 events_before 이전의 횟수 제한 기록을 지우고 지운 건수를 돌려준다."""
        ...

    # --- 발급 토큰 ---
    def insert_token(self, record: ApiTokenRecord) -> None: ...

    def get_token_by_hash(self, token_hash: str) -> ApiTokenRecord | None: ...

    def touch_token(self, token_id: UUID, *, now: datetime, min_interval: timedelta) -> bool:
        """last_used_at이 없거나 min_interval보다 오래됐을 때만 now로 갱신한다."""
        ...

    def list_tokens(self, *, email: str | None = None, include_revoked: bool = False) -> list[ApiTokenRecord]:
        """발급 토큰 목록(최근 발급순). 기본은 회수된 토큰을 뺀다."""
        ...

    def revoke_tokens(self, *, now: datetime, email: str | None = None, token_id: UUID | None = None) -> int:
        """아직 회수되지 않은 토큰을 회수하고 건수를 돌려준다. email·token_id 중 하나가 필요하다."""
        ...


def _require_one(email: object, other: object, names: str) -> None:
    if (email is None) == (other is None):
        raise ValueError(f"exactly one of {names} is required")


@dataclass(frozen=True)
class RateEvent:
    id: UUID
    scope: str
    bucket: str
    created_at: datetime


class InMemoryAuthStore:
    """프로세스 메모리 저장소. 재시작하면 코드·토큰이 사라진다(테스트·memory 백엔드 전용)."""

    def __init__(self) -> None:
        self._codes: dict[UUID, LoginCodeRecord] = {}
        self._tokens: dict[UUID, ApiTokenRecord] = {}
        self._events: dict[UUID, RateEvent] = {}
        self._employee_access: dict[tuple[str, str], EmployeeAccess] = {}
        self._browser_sessions: dict[str, BrowserSessionRecord] = {}
        self._lock = threading.Lock()

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def employee_access(self, tenant_id: str, email: str) -> EmployeeAccess:
        with self._lock:
            return self._employee_access.get((tenant_id, email), EmployeeAccess())

    def set_employee_disabled(
        self, tenant_id: str, email: str, *, disabled: bool, actor: str, now: datetime,
    ) -> EmployeeAccess:
        with self._lock:
            key = (tenant_id, email)
            previous = self._employee_access.get(key, EmployeeAccess())
            if disabled:
                state = EmployeeAccess(True, max(now, previous.revoked_before or now))
                for tid, token in self._tokens.items():
                    if token.tenant_id == tenant_id and token.email == email and token.revoked_at is None:
                        self._tokens[tid] = replace(token, revoked_at=now)
                for digest, session in self._browser_sessions.items():
                    if session.tenant_id == tenant_id and session.email == email and session.revoked_at is None:
                        self._browser_sessions[digest] = replace(session, revoked_at=now)
            else:
                state = EmployeeAccess(False, max(now, previous.revoked_before or now)) if previous.disabled else previous
            self._employee_access[key] = state
            return state

    def insert_browser_session(
        self, record: BrowserSessionRecord, *, replace_hash: str | None, now: datetime, keep_since: datetime,
    ) -> bool:
        with self._lock:
            access = self._employee_access.get((record.tenant_id, record.email), EmployeeAccess())
            if not access.allows(record.authenticated_at):
                return False
            old = self._browser_sessions.get(replace_hash) if replace_hash is not None else None
            if old and old.tenant_id == record.tenant_id and old.revoked_at is None:
                self._browser_sessions[old.session_hash] = replace(old, revoked_at=now)
            self._browser_sessions = {
                digest: session for digest, session in self._browser_sessions.items() if session.expires_at >= keep_since
            }
            self._browser_sessions[record.session_hash] = record
            return True

    def find_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> BrowserSessionRecord | None:
        with self._lock:
            record = self._browser_sessions.get(session_hash)
            if not record or record.tenant_id != tenant_id or record.revoked_at is not None or record.expires_at <= now:
                return None
            access = self._employee_access.get((tenant_id, record.email), EmployeeAccess())
            return record if access.allows(record.authenticated_at) else None

    def revoke_browser_session(self, tenant_id: str, session_hash: str, *, now: datetime) -> None:
        with self._lock:
            record = self._browser_sessions.get(session_hash)
            if record and record.tenant_id == tenant_id and record.revoked_at is None:
                self._browser_sessions[session_hash] = replace(record, revoked_at=now)

    def acquire_rate_slots(self, slots: Sequence[RateSlot], *, since: datetime, now: datetime) -> RateDecision:
        with self._lock:
            # 집계와 기록을 같은 잠금 안에서 한다(동시 요청이 한도를 넘지 못하게)
            for slot in slots:
                times = [
                    e.created_at
                    for e in self._events.values()
                    if e.scope == slot.scope and e.bucket == slot.bucket and e.created_at > since
                ]
                if len(times) >= slot.limit:
                    return RateDecision(False, exceeded_scope=slot.scope, oldest=min(times, default=None))
            ids: list[UUID] = []
            for slot in slots:
                event = RateEvent(id=uuid4(), scope=slot.scope, bucket=slot.bucket, created_at=now)
                self._events[event.id] = event
                ids.append(event.id)
        return RateDecision(True, event_ids=tuple(ids))

    def release_rate_slots(self, event_ids: Sequence[UUID]) -> None:
        with self._lock:
            for eid in event_ids:
                self._events.pop(eid, None)

    def insert_code(self, record: LoginCodeRecord, *, invalidate_previous: bool, now: datetime) -> None:
        with self._lock:
            if invalidate_previous:
                for cid, c in list(self._codes.items()):
                    if c.email == record.email and c.consumed_at is None:
                        self._codes[cid] = replace(c, consumed_at=now)
            self._codes[record.id] = record

    def claim_attempt(self, email: str, *, max_attempts: int, now: datetime) -> LoginCodeRecord | None:
        with self._lock:
            active = [c for c in self._codes.values() if c.email == email and c.consumed_at is None and c.expires_at > now]
            latest = max(active, key=lambda c: c.created_at, default=None)
            if latest is None or latest.attempts >= max_attempts:
                return None
            updated = replace(latest, attempts=latest.attempts + 1)
            self._codes[latest.id] = updated
            return updated

    def _consume_locked(self, code_id: UUID, now: datetime) -> bool:
        c = self._codes.get(code_id)
        if c is None or c.consumed_at is not None or c.expires_at <= now:
            return False
        self._codes[code_id] = replace(c, consumed_at=now)
        return True

    def consume_code(self, code_id: UUID, now: datetime) -> bool:
        with self._lock:
            return self._consume_locked(code_id, now)

    def redeem_code(self, code_id: UUID, *, now: datetime, token: ApiTokenRecord) -> bool:
        with self._lock:
            if any(t.token_hash == token.token_hash for t in self._tokens.values()):
                raise ValueError("duplicate token hash")
            code = self._codes.get(code_id)
            access = self._employee_access.get((token.tenant_id, token.email), EmployeeAccess())
            if code is None or code.email != token.email or not access.allows(code.created_at):
                return False
            if not self._consume_locked(code_id, now):
                return False
            self._tokens[token.id] = token
            return True

    def purge(self, *, codes_before: datetime, events_before: datetime) -> int:
        with self._lock:
            old_codes = [cid for cid, c in self._codes.items() if c.created_at < codes_before]
            for cid in old_codes:
                del self._codes[cid]
            old_events = [eid for eid, e in self._events.items() if e.created_at < events_before]
            for eid in old_events:
                del self._events[eid]
        return len(old_codes) + len(old_events)

    def insert_token(self, record: ApiTokenRecord) -> None:
        with self._lock:
            access = self._employee_access.get((record.tenant_id, record.email), EmployeeAccess())
            if not access.allows(record.created_at):
                raise ValueError("employee access is unavailable")
            if any(t.token_hash == record.token_hash for t in self._tokens.values()):
                raise ValueError("duplicate token hash")
            self._tokens[record.id] = record

    def get_token_by_hash(self, token_hash: str) -> ApiTokenRecord | None:
        with self._lock:
            return next((t for t in self._tokens.values() if t.token_hash == token_hash), None)

    def touch_token(self, token_id: UUID, *, now: datetime, min_interval: timedelta) -> bool:
        with self._lock:
            t = self._tokens.get(token_id)
            if t is None or (t.last_used_at is not None and t.last_used_at > now - min_interval):
                return False
            self._tokens[token_id] = replace(t, last_used_at=now)
            return True

    def list_tokens(self, *, email: str | None = None, include_revoked: bool = False) -> list[ApiTokenRecord]:
        with self._lock:
            rows = [
                t
                for t in self._tokens.values()
                if (email is None or t.email == email) and (include_revoked or t.revoked_at is None)
            ]
        return sorted(rows, key=lambda t: t.created_at, reverse=True)

    def revoke_tokens(self, *, now: datetime, email: str | None = None, token_id: UUID | None = None) -> int:
        _require_one(email, token_id, "email, token_id")
        count = 0
        with self._lock:
            for tid, t in list(self._tokens.items()):
                if t.revoked_at is not None:
                    continue
                if (email is not None and t.email == email) or (token_id is not None and tid == token_id):
                    self._tokens[tid] = replace(t, revoked_at=now)
                    count += 1
        return count
