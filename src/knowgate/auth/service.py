"""이메일 인증 로그인 서비스: 6자리 코드 발송·검증 → 개인 API 토큰 발급·확인.

보안 규칙
- 허용 도메인이 아니거나 횟수 제한에 걸린 이메일에도 같은 결과를 돌려준다(계정 존재·허용 여부를 드러내지 않음).
  IP별 한도 초과만 RateLimited로 구분한다.
- 응답 전에 하는 DB 작업은 이메일과 상관없이 같다. 코드 요청은 IP 한도 기록 하나만 하고 이메일 판단·코드 저장·발송은
  응답 뒤(defer)로 미룬다. 검증은 형식이 맞으면 허용 여부와 상관없이 같은 작업(실패 한도 기록 → 시도 차지)을 한다.
- 코드 대입 방어: 코드당 시도 수, IP(IPv6는 /64)별·인스턴스 전체 시간당 검증 실패 상한(넘으면 429),
  인스턴스 전체 시간당 코드 발급 상한, 발송 실패한 코드는 바로 무효화.
- 횟수 제한은 저장소의 acquire_rate_slots로 집계와 기록을 한 번에 해 동시 요청으로도 넘지 못한다.
- 코드·토큰은 HMAC-SHA256(pepper)으로만 저장한다. 원문은 메일 본문과 발급 응답에만 있고 로그·예외 메시지에 남기지 않는다.
- 검증은 비교 전에 시도 횟수를 원자적으로 올리고(동시 대입 방지), 성공 시 코드 소모와 토큰 저장을 한 트랜잭션으로 한다(재사용 방지).
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import json
import logging
import math
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from knowgate.auth.mailer import LOGIN_CODE_SUBJECT, EmailSender, login_code_body
from knowgate.auth.membership import InMemoryMembershipStore, MembershipSnapshot, MembershipStore
from knowgate.auth.policy import (
    ADMIN_ROLE,
    CODE_DIGITS,
    TOKEN_BYTES,
    TOKEN_PREFIX,
    AuthPolicy,
    client_rate_bucket,
    is_allowed_email,
    looks_like_issued_token,
    normalize_code,
    normalize_email,
)
from knowgate.auth.store import ApiTokenRecord, AuthStore, BrowserSessionRecord, InMemoryAuthStore, LoginCodeRecord, RateDecision, RateSlot

logger = logging.getLogger("knowgate.auth")

Clock = Callable[[], datetime]
# 메일 발송을 응답 뒤로 미루는 함수(예: FastAPI BackgroundTasks.add_task). 없으면 바로 보낸다.
Deferrer = Callable[[Callable[[], None]], None]

INVALID_CODE_MESSAGE = "invalid or expired code"

# 횟수 제한 칸(auth_rate_events.scope)
SCOPE_REQUEST_IP = "request_ip"  # 코드 요청: IP별(허용 여부와 상관없이 모든 요청)
SCOPE_CODE_EMAIL = "code_email"  # 코드 발급: 이메일별
SCOPE_CODE_GLOBAL = "code_global"  # 코드 발급: 인스턴스 전체
SCOPE_VERIFY_FAIL_IP = "verify_fail_ip"  # 검증 실패: IP별
SCOPE_VERIFY_FAIL_GLOBAL = "verify_fail_global"  # 검증 실패: 인스턴스 전체
GLOBAL_BUCKET = "*"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EmailAuthError(Exception):
    """이메일 인증 오류(메시지에 이메일·코드·토큰을 넣지 않는다)."""


class InvalidLoginCode(EmailAuthError):
    def __init__(self) -> None:
        super().__init__(INVALID_CODE_MESSAGE)


class RateLimited(EmailAuthError):
    def __init__(self, retry_after_seconds: int) -> None:
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        super().__init__("too many requests")


@dataclass(frozen=True)
class AuthIdentity:
    """발급 토큰에 묶인 신원. user_id는 이메일이다."""

    user_id: str
    roles: tuple[str, ...]
    tenant_id: str
    token_id: UUID
    expires_at: datetime
    membership: MembershipSnapshot | None = None


@dataclass(frozen=True)
class ManageSession:
    """본인 토큰 관리 세션(이메일 인증 직후 짧게 유효). MCP·API 인증에는 쓸 수 없다."""

    session: str = field(repr=False)
    email: str
    tenant_id: str
    expires_at: datetime
    authenticated_at: datetime
    membership: MembershipSnapshot | None = None


@dataclass(frozen=True)
class IssuedToken:
    token: str = field(repr=False)
    record: ApiTokenRecord

    @property
    def email(self) -> str:
        return self.record.email

    @property
    def expires_at(self) -> datetime:
        return self.record.expires_at


class EmailAuthService:
    RATE_WINDOW = timedelta(hours=1)
    # 코드 기록 보관 기간(감사·문제 확인용). 횟수 제한 기록은 창(1시간)이 지나면 지운다.
    CODE_RETENTION = timedelta(hours=24)
    CLEANUP_INTERVAL = timedelta(minutes=10)
    # last_used_at 갱신 최소 간격(요청마다 쓰지 않는다)
    TOUCH_INTERVAL = timedelta(minutes=5)
    # 본인 토큰 관리 세션 유효 시간. 서버에 저장하지 않는 서명 값이라 짧게 둔다.
    MANAGE_SESSION_TTL = timedelta(minutes=15)
    MANAGE_SESSION_PREFIX = "kgs_"
    BROWSER_SESSION_TTL = timedelta(hours=18)
    BROWSER_RECORD_RETENTION = timedelta(days=30)
    BROWSER_SESSION_PREFIX = "kgb_"
    _MANAGE_SESSION_MAX_LEN = 1024
    # 관리 화면에 보여 줄 본인 토큰 수(최근 순)
    MANAGE_LIST_LIMIT = 50

    def __init__(
        self,
        *,
        store: AuthStore,
        sender: EmailSender,
        policy: AuthPolicy,
        pepper: str,
        clock: Clock | None = None,
        membership_store: MembershipStore | None = None,
    ) -> None:
        if not pepper:
            raise ValueError("KNOWGATE_AUTH_PEPPER is required for email auth")
        self.store = store
        self.membership_store: MembershipStore | None = None
        if policy.authz_mode == "membership":
            if membership_store is not None:
                self.membership_store = membership_store
            elif isinstance(store, InMemoryAuthStore):
                self.membership_store = InMemoryMembershipStore(store)
            else:
                from knowgate.auth.postgres_store import PostgresAuthStore

                if not isinstance(store, PostgresAuthStore):
                    raise ValueError("membership mode requires a membership store")
                self.membership_store = store
        self.sender = sender
        self.policy = policy
        self._pepper = pepper.encode("utf-8")
        self._clock = clock or utc_now
        self._last_cleanup: datetime | None = None
        self._cleanup_lock = threading.Lock()

    def __repr__(self) -> str:
        return f"EmailAuthService(domains={sorted(self.policy.allowed_domains)!r})"

    # ------------------------------------------------------------------
    # 해시
    # ------------------------------------------------------------------

    def _hmac(self, purpose: str, *parts: str) -> str:
        message = "\x00".join((purpose, *parts)).encode("utf-8")
        return hmac.new(self._pepper, message, hashlib.sha256).hexdigest()

    def code_hash(self, code_id: UUID, email: str, code: str) -> str:
        # 코드 id·이메일을 함께 묶어 다른 기록의 해시와 바꿔 쓸 수 없게 한다
        return self._hmac("knowgate-login-code", str(code_id), email, code)

    def token_hash(self, raw_token: str) -> str:
        return self._hmac("knowgate-api-token", raw_token)

    def now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise ValueError("clock must return timezone-aware datetimes")
        return now

    # ------------------------------------------------------------------
    # 코드 요청
    # ------------------------------------------------------------------

    def request_code(self, email: object, ip: str | None, *, defer: Deferrer | None = None) -> None:
        """허용 도메인이면 코드를 만들어 메일로 보낸다. 그 밖의 경우도 같은 결과(None)를 돌려준다.

        IP별 시간당 한도를 넘으면 RateLimited. 이메일별·인스턴스 전체 한도 초과, 형식 오류, 비허용 도메인은 조용히 보내지 않는다.
        응답 전에는 IP 한도 기록만 하고(모든 요청이 같은 작업), 허용된 이메일의 코드 저장·발송은 defer로 응답 뒤에 한다.
        """
        now = self.now()
        self._maybe_cleanup(now)
        decision = self.store.acquire_rate_slots(
            [RateSlot(SCOPE_REQUEST_IP, client_rate_bucket(ip), self.policy.rate_per_ip_hour)],
            since=now - self.RATE_WINDOW,
            now=now,
        )
        if not decision.allowed:
            raise RateLimited(self._retry_after(decision, now))

        normalized = normalize_email(email)
        if normalized is None or not is_allowed_email(normalized, self.policy.allowed_domains):
            return
        task = functools.partial(self._issue_and_send, normalized, client_rate_bucket(ip))
        if defer is None:
            task()
        else:
            defer(task)

    def _issue_and_send(self, email: str, ip_bucket: str) -> None:
        """이메일별·인스턴스 전체 발급 한도 안에서 코드를 저장하고 보낸다. 발송에 실패하면 그 코드를 바로 무효화한다."""
        now = self.now()
        if not self.store.employee_access(self.policy.tenant_id, email).allows(now):
            return
        if not self._membership_allows(self.policy.tenant_id, email, now):
            return
        decision = self.store.acquire_rate_slots(
            [
                RateSlot(SCOPE_CODE_EMAIL, email, self.policy.rate_per_email_hour),
                RateSlot(SCOPE_CODE_GLOBAL, GLOBAL_BUCKET, self.policy.global_codes_per_hour),
            ],
            since=now - self.RATE_WINDOW,
            now=now,
        )
        if not decision.allowed:
            if decision.exceeded_scope == SCOPE_CODE_GLOBAL:
                logger.warning(
                    "인스턴스 전체 시간당 로그인 코드 발급 상한(%d)에 도달해 발송하지 않음(대량 요청 의심)",
                    self.policy.global_codes_per_hour,
                )
            return

        code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
        code_id = uuid4()
        self.store.insert_code(
            LoginCodeRecord(
                id=code_id,
                email=email,
                code_hash=self.code_hash(code_id, email, code),
                request_ip=ip_bucket,
                created_at=now,
                expires_at=now + self.policy.code_ttl,
            ),
            invalidate_previous=True,
            now=now,
        )
        if not self._deliver(email, code):
            # 받지 못한 코드가 대입 대상으로 남지 않게 한다
            try:
                self.store.consume_code(code_id, self.now())
            except Exception as exc:  # noqa: BLE001 - 무효화 실패도 응답에는 드러내지 않는다
                logger.warning("발송 실패한 로그인 코드 무효화 실패: %s", type(exc).__name__)

    def _deliver(self, email: str, code: str) -> bool:
        ttl_minutes = max(1, int(self.policy.code_ttl.total_seconds() // 60))
        try:
            self.sender.send(email, LOGIN_CODE_SUBJECT, login_code_body(code, ttl_minutes))
        except Exception as exc:  # noqa: BLE001 - 발송 실패는 응답에 드러내지 않고 기록만 한다
            # 예외 문구에 수신자·서버 응답이 들어갈 수 있어 종류만 남긴다(코드는 절대 남기지 않음)
            logger.warning("로그인 코드 메일 발송 실패: %s", type(exc).__name__)
            return False
        return True

    def _retry_after(self, decision: RateDecision, now: datetime) -> int:
        reset_at = (decision.oldest or now) + self.RATE_WINDOW
        return math.ceil((reset_at - now).total_seconds())

    def _maybe_cleanup(self, now: datetime) -> None:
        with self._cleanup_lock:
            if self._last_cleanup is not None and now - self._last_cleanup < self.CLEANUP_INTERVAL:
                return
            self._last_cleanup = now
        self.store.purge(codes_before=now - self.CODE_RETENTION, events_before=now - self.RATE_WINDOW)

    # ------------------------------------------------------------------
    # 코드 검증 → 토큰 발급
    # ------------------------------------------------------------------

    def verify(self, email: object, code: object, ip: str | None = None) -> IssuedToken:
        """코드를 확인하고 개인 토큰을 발급한다. 실패 사유와 무관하게 InvalidLoginCode 하나로 거부한다.

        IP별·인스턴스 전체 시간당 검증 실패 상한을 넘으면 RateLimited(이메일과 무관한 판단이라 허용 여부가 드러나지 않음).
        """
        normalized, record, gate, now = self._claim_valid_code(email, code, ip)
        raw, token_record = self._new_token(normalized, roles=None, ttl=None, label="email-login", now=now)
        # 코드 소모와 토큰 저장을 한 트랜잭션으로(저장 실패 시 코드도 그대로, 동시 사용은 한쪽만 성공)
        redeem = (
            self.membership_store.redeem_member_code if self.membership_store is not None
            else self.store.redeem_code
        )
        if not redeem(record.id, now=now, token=token_record):
            raise InvalidLoginCode()
        self._release_after_success(gate)
        logger.info("이메일 로그인 토큰 발급 token_id=%s", token_record.id)
        return IssuedToken(token=raw, record=token_record)

    def verify_for_management(self, email: object, code: object, ip: str | None = None) -> ManageSession:
        """코드를 확인하고 토큰은 발급하지 않은 채 본인 토큰 관리 세션만 연다(검증 규칙·한도는 verify와 같다)."""
        normalized, record, gate, now = self._claim_valid_code(email, code, ip)
        if not self.store.consume_code(record.id, now):
            raise InvalidLoginCode()
        self._release_after_success(gate)
        logger.info("본인 토큰 관리 세션 시작(토큰 발급 없음)")
        return self.open_manage_session(normalized, now=now, authenticated_at=record.created_at)

    def _release_after_success(self, gate: RateDecision) -> None:
        try:
            self.store.release_rate_slots(gate.event_ids)  # 성공은 실패 횟수로 세지 않는다
        except Exception as exc:  # noqa: BLE001 - 되돌리기 실패로 발급을 막지 않는다(실패 1건으로 남을 뿐)
            logger.warning("검증 실패 기록 되돌리기 실패: %s", type(exc).__name__)

    def _claim_valid_code(
        self, email: object, code: object, ip: str | None
    ) -> tuple[str, LoginCodeRecord, RateDecision, datetime]:
        """코드 검증 공통 단계. 맞으면 (이메일, 코드 기록, 실패 한도 기록, 시각), 아니면 InvalidLoginCode·RateLimited."""
        now = self.now()
        normalized = normalize_email(email)
        clean_code = normalize_code(code)
        if normalized is None or clean_code is None:
            # 형식이 틀린 입력은 비교하지 않는다(DB 작업 없음, 실패 한도도 쓰지 않음)
            raise InvalidLoginCode()
        # 실패로 먼저 기록하고(동시 대입도 한도를 넘지 못함) 성공하면 되돌린다
        gate = self.store.acquire_rate_slots(
            [
                RateSlot(SCOPE_VERIFY_FAIL_IP, client_rate_bucket(ip), self.policy.verify_failures_per_ip_hour),
                RateSlot(SCOPE_VERIFY_FAIL_GLOBAL, GLOBAL_BUCKET, self.policy.global_verify_failures_per_hour),
            ],
            since=now - self.RATE_WINDOW,
            now=now,
        )
        if not gate.allowed:
            if gate.exceeded_scope == SCOPE_VERIFY_FAIL_GLOBAL:
                logger.warning(
                    "인스턴스 전체 시간당 로그인 코드 검증 실패 상한(%d)에 도달해 검증을 잠시 거부함(코드 대입 의심)",
                    self.policy.global_verify_failures_per_hour,
                )
            raise RateLimited(self._retry_after(gate, now))
        # 허용 여부와 상관없이 같은 작업 한 번: 최신 유효 코드의 시도 횟수를 비교 전에 원자적으로 올린다
        record = self.store.claim_attempt(normalized, max_attempts=self.policy.code_max_attempts, now=now)
        access = self.store.employee_access(self.policy.tenant_id, normalized)
        if (
            record is None
            or not is_allowed_email(normalized, self.policy.allowed_domains)
            or not access.allows(record.created_at)
            or not self._membership_allows(self.policy.tenant_id, normalized, record.created_at)
        ):
            raise InvalidLoginCode()
        expected = record.code_hash
        actual = self.code_hash(record.id, normalized, clean_code)
        if not hmac.compare_digest(expected.encode("ascii"), actual.encode("ascii")):
            raise InvalidLoginCode()
        return normalized, record, gate, now

    def _new_token(
        self,
        email: str,
        *,
        roles: tuple[str, ...] | list[str] | None,
        ttl: timedelta | None,
        label: str,
        now: datetime,
    ) -> tuple[str, ApiTokenRecord]:
        lifetime = ttl if ttl is not None else self.policy.token_ttl
        if lifetime <= timedelta(0):
            raise ValueError("token ttl must be positive")
        token_roles = tuple(roles) if roles is not None else tuple(self.policy.token_roles)
        if ADMIN_ROLE in token_roles:
            # 관리자 권한은 이메일로 발급하는 토큰에 주지 않는다(관리 API는 정적 KNOWGATE_API_TOKENS만)
            raise ValueError(f"issued tokens cannot carry the {ADMIN_ROLE} role")
        if self.membership_store is not None and token_roles:
            raise ValueError("membership token roles are assigned with members grant")
        raw = TOKEN_PREFIX + secrets.token_urlsafe(TOKEN_BYTES)
        record = ApiTokenRecord(
            id=uuid4(),
            token_hash=self.token_hash(raw),
            email=email,
            roles=token_roles,
            tenant_id=self.policy.tenant_id,
            label=label,
            created_at=now,
            expires_at=now + lifetime,
        )
        return raw, record

    def issue_token(
        self,
        email: str,
        *,
        roles: tuple[str, ...] | list[str] | None = None,
        ttl: timedelta | None = None,
        label: str = "",
    ) -> IssuedToken:
        """개인 토큰을 직접 발급한다(관리자 CLI). 원문은 반환값에만 있다."""
        normalized = normalize_email(email)
        if normalized is None:
            raise ValueError("invalid email address")
        raw, record = self._new_token(normalized, roles=roles, ttl=ttl, label=label, now=self.now())
        if self.membership_store is not None:
            self.membership_store.insert_member_token(record)
        else:
            self.store.insert_token(record)
        return IssuedToken(token=raw, record=record)

    # ------------------------------------------------------------------
    # 토큰 확인·회수
    # ------------------------------------------------------------------

    def _membership_allows(self, tenant_id: str, email: str, authenticated_at: datetime) -> bool:
        if self.membership_store is None:
            return True
        snapshot = self.membership_store.get(tenant_id, email)
        return snapshot is not None and snapshot.allows(authenticated_at)

    def resolve_token(self, raw: str | None) -> AuthIdentity | None:
        """발급 토큰을 확인한다. 모르는 값·회수·만료·허용 목록에서 빠진 도메인이면 None."""
        if not raw:
            return None
        raw = raw.strip()
        if not looks_like_issued_token(raw):
            return None
        record = self.store.get_token_by_hash(self.token_hash(raw))
        if record is None:
            return None
        now = self.now()
        if record.status(now) != "active":
            return None
        if not is_allowed_email(record.email, self.policy.allowed_domains):
            return None
        membership = None
        if self.membership_store is not None:
            membership = self.membership_store.get(record.tenant_id, record.email)
            if membership is None or not membership.allows(record.created_at):
                return None
        if record.last_used_at is None or now - record.last_used_at >= self.TOUCH_INTERVAL:
            try:
                self.store.touch_token(record.id, now=now, min_interval=self.TOUCH_INTERVAL)
            except Exception as exc:  # noqa: BLE001 - 사용 시각 기록 실패로 인증을 막지 않는다
                logger.warning("토큰 사용 시각 갱신 실패: %s", type(exc).__name__)
        return AuthIdentity(
            user_id=record.email,
            # 저장된 값에 관리자 역할이 있어도(이전 버전 발급·직접 수정) 발급 토큰으로는 관리자 권한을 주지 않는다
            roles=() if membership is not None else tuple(r for r in record.roles if r != ADMIN_ROLE),
            membership=membership,
            tenant_id=record.tenant_id,
            token_id=record.id,
            expires_at=record.expires_at,
        )

    def revoke(self, *, email: str | None = None, token_id: UUID | None = None) -> int:
        normalized = None
        if email is not None:
            normalized = normalize_email(email)
            if normalized is None:
                raise ValueError("invalid email address")
        return self.store.revoke_tokens(now=self.now(), email=normalized, token_id=token_id)

    # ------------------------------------------------------------------
    # 본인 토큰 관리(이메일 인증 뒤 /login 화면)
    # ------------------------------------------------------------------

    def open_manage_session(
        self, email: str, *, now: datetime | None = None, authenticated_at: datetime | None = None,
    ) -> ManageSession:
        """관리 세션 서명에 인증 시각을 포함해 비활성화 전에 발급한 세션을 회수할 수 있게 한다."""
        now = now or self.now()
        expires_at = now + self.MANAGE_SESSION_TTL
        authenticated_at = authenticated_at or now
        payload = json.dumps(
            {
                "e": email, "t": self.policy.tenant_id, "x": int(expires_at.timestamp()),
                "a": authenticated_at.isoformat(), "n": secrets.token_urlsafe(8),
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        body = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
        session = f"{self.MANAGE_SESSION_PREFIX}{body}.{self._hmac('knowgate-manage-session', body)}"
        return ManageSession(session=session, email=email, tenant_id=self.policy.tenant_id, expires_at=expires_at, authenticated_at=authenticated_at)

    def resolve_manage_session(self, raw: str | None) -> ManageSession | None:
        """관리 세션을 확인한다. 서명이 틀리거나 만료됐거나 다른 tenant·허용 목록 밖 이메일이면 None."""
        if not raw:
            return None
        raw = raw.strip()
        if len(raw) > self._MANAGE_SESSION_MAX_LEN or not raw.startswith(self.MANAGE_SESSION_PREFIX):
            return None
        body, sep, signature = raw[len(self.MANAGE_SESSION_PREFIX):].partition(".")
        if not sep or not body or not signature:
            return None
        expected = self._hmac("knowgate-manage-session", body)
        if not hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii", errors="replace")):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            email, tenant = str(data["e"]), str(data["t"])
            expires_at = datetime.fromtimestamp(int(data["x"]), tz=timezone.utc)
            authenticated_at = (
                datetime.fromisoformat(data["a"]) if "a" in data else expires_at - self.MANAGE_SESSION_TTL
            )
        except (ValueError, KeyError, TypeError, OSError, OverflowError):
            return None
        if expires_at <= self.now() or tenant != self.policy.tenant_id:
            return None
        if not is_allowed_email(email, self.policy.allowed_domains):
            return None
        if authenticated_at.tzinfo is None or not self.store.employee_access(tenant, email).allows(authenticated_at):
            return None
        membership = None
        if self.membership_store is not None:
            membership = self.membership_store.get(tenant, email)
            if membership is None or not membership.allows(authenticated_at):
                return None
        return ManageSession(raw, email, tenant, expires_at, authenticated_at, membership)

    def _browser_session_hash(self, raw: str | None) -> str | None:
        if raw is None or len(raw) != 47 or not raw.startswith(self.BROWSER_SESSION_PREFIX):
            return None
        return self._hmac("knowgate-browser-session", raw)

    def open_browser_session(self, verified: ManageSession, previous: str | None) -> ManageSession | None:
        issued_at = verified.expires_at - self.MANAGE_SESSION_TTL
        now = self.now()
        expires_at = issued_at + self.BROWSER_SESSION_TTL
        if now >= expires_at or not self._membership_allows(
            verified.tenant_id, verified.email, verified.authenticated_at,
        ):
            return None
        raw = self.BROWSER_SESSION_PREFIX + secrets.token_urlsafe(32)
        record = BrowserSessionRecord(
            session_hash=self._hmac("knowgate-browser-session", raw), tenant_id=verified.tenant_id,
            email=verified.email, authenticated_at=verified.authenticated_at, issued_at=issued_at,
            expires_at=expires_at,
        )
        if not self.store.insert_browser_session(
            record, replace_hash=self._browser_session_hash(previous), now=now,
            keep_since=now - self.BROWSER_RECORD_RETENTION,
        ):
            return None
        return ManageSession(raw, record.email, record.tenant_id, expires_at, record.authenticated_at)

    def resolve_browser_session(self, raw: str | None) -> ManageSession | None:
        session_hash = self._browser_session_hash(raw)
        if raw is None or session_hash is None:
            return None
        record = self.store.find_browser_session(self.policy.tenant_id, session_hash, now=self.now())
        if record is None or not is_allowed_email(record.email, self.policy.allowed_domains):
            return None
        membership = None
        if self.membership_store is not None:
            membership = self.membership_store.get(record.tenant_id, record.email)
            if membership is None or not membership.allows(record.authenticated_at):
                return None
        return ManageSession(raw, record.email, record.tenant_id, record.expires_at, record.authenticated_at, membership)

    def revoke_browser_session(self, raw: str | None) -> None:
        session_hash = self._browser_session_hash(raw)
        if session_hash is not None:
            self.store.revoke_browser_session(self.policy.tenant_id, session_hash, now=self.now())

    def list_own_tokens(self, session: ManageSession) -> list[ApiTokenRecord]:
        """세션 이메일의 토큰(회수·만료 포함, 최근 순, 상한 MANAGE_LIST_LIMIT)."""
        rows = self.store.list_tokens(email=session.email, include_revoked=True)
        return [t for t in rows if t.tenant_id == session.tenant_id][: self.MANAGE_LIST_LIMIT]

    def revoke_own_token(self, session: ManageSession, token_id: UUID) -> int:
        """세션 이메일의 토큰 하나를 회수한다. 다른 사람 토큰이거나 없으면 0."""
        owned = any(
            t.id == token_id and t.tenant_id == session.tenant_id
            for t in self.store.list_tokens(email=session.email, include_revoked=False)
        )
        if not owned:
            return 0
        count = self.store.revoke_tokens(now=self.now(), token_id=token_id)
        logger.info("본인 토큰 회수 token_id=%s", token_id)
        return count

    def revoke_all_own_tokens(self, session: ManageSession) -> int:
        """세션 이메일의 회수되지 않은 토큰을 모두 회수한다."""
        now = self.now()
        count = 0
        # 같은 이메일이라도 이 인스턴스 tenant의 토큰만 회수한다
        for token in self.store.list_tokens(email=session.email, include_revoked=False):
            if token.tenant_id == session.tenant_id:
                count += self.store.revoke_tokens(now=now, token_id=token.id)
        logger.info("본인 토큰 전체 회수 count=%d", count)
        return count
