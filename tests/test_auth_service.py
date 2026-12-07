"""EmailAuthService 단위 검증(메모리 저장소·메모리 발송기·가짜 시계, 외부 접속 없음).

도메인 허용 규칙, 비허용 시 동일 결과, 횟수 제한(동시 요청 포함), 코드 대입 방어(검증 실패 IP별·전체 상한, 전체 발급 상한,
발송 실패 코드 무효화, IPv6 /64 집계), 시도 초과, 만료, 재사용, 이전 코드 무효화, 토큰 TTL·회수·확인,
응답 전 저장소 작업이 이메일과 무관하게 같은지.
"""

from __future__ import annotations

import dataclasses
import logging
import re
import smtplib
import threading
from datetime import timedelta
from typing import Any

import pytest
from auth_helpers import PEPPER, FakeClock, last_code, make_service

from knowgate.auth.mailer import LOGIN_CODE_SUBJECT, MemoryEmailSender
from knowgate.auth.policy import client_rate_bucket, looks_like_issued_token, normalize_code, normalize_email, parse_domains
from knowgate.auth.service import (
    INVALID_CODE_MESSAGE,
    SCOPE_REQUEST_IP,
    EmailAuthService,
    InvalidLoginCode,
    RateLimited,
)
from knowgate.auth.store import InMemoryAuthStore

IP = "198.51.100.7"  # 문서용 예시 주소 대역(RFC 5737)


def _issue_via_login(svc: EmailAuthService, sender: MemoryEmailSender, email: str = "alice@example.com") -> Any:
    svc.request_code(email, IP)
    return svc.verify(email, last_code(sender), IP)


# ---------------------------------------------------------------------------
# 입력 정규화·허용 도메인
# ---------------------------------------------------------------------------


def test_allowed_domain_sends_code_and_normalizes_case() -> None:
    svc, store, sender, _ = make_service()
    assert svc.request_code("  Alice@Example.COM ", IP) is None
    assert len(sender.sent) == 1
    mail = sender.sent[0]
    assert mail.to == "alice@example.com"
    assert mail.subject == LOGIN_CODE_SUBJECT
    code = last_code(sender)
    assert len(code) == 6 and code.isdigit()
    assert code not in mail.subject  # 알림 미리보기에 코드가 보이지 않게 제목에는 넣지 않는다
    assert "10분" in mail.body and "무시" in mail.body and "KnowGate" in mail.body


@pytest.mark.parametrize(
    "email",
    [
        "bob@team.example.com",  # 하위 도메인은 자동 허용하지 않는다
        "bob@notexample.com",
        "bob@example.com.attacker.test",
        "bob@example.co",
        "bob@other.test",
    ],
)
def test_non_allowed_domains_get_no_mail(email: str) -> None:
    svc, store, sender, _ = make_service()
    assert svc.request_code(email, IP) is None
    assert sender.sent == []
    # 코드는 만들지 않고 IP 한도 기록만 남는다(이메일은 저장하지 않는다)
    assert store._codes == {}  # noqa: SLF001
    assert [(e.scope, e.bucket) for e in store._events.values()] == [(SCOPE_REQUEST_IP, IP)]  # noqa: SLF001


def test_subdomain_is_allowed_only_when_listed_explicitly() -> None:
    svc, _, sender, _ = make_service(allowed_domains=parse_domains("Example.com, @Team.Example.com"))
    svc.request_code("bob@team.example.com", IP)
    svc.request_code("carol@x.team.example.com", IP)
    assert [m.to for m in sender.sent] == ["bob@team.example.com"]


@pytest.mark.parametrize(
    "email",
    [
        "",
        None,
        123,
        "not-an-email",
        "a@b",
        "a@@example.com",
        "a b@example.com",
        "alice@example.com\r\nBcc: victim@example.com",
        ".alice@example.com",
        "alice@-example.com",
        "x" * 65 + "@example.com",
    ],
)
def test_invalid_email_format_gets_same_result_without_mail(email: Any) -> None:
    svc, _, sender, _ = make_service()
    assert svc.request_code(email, IP) is None
    assert sender.sent == []


def test_normalize_email_rules() -> None:
    assert normalize_email(" Alice.B+tag@Example.COM ") == "alice.b+tag@example.com"
    assert normalize_email("alice@example") is None
    assert normalize_email("alice@exa_mple.com") is None


def test_allowed_and_disallowed_requests_return_identical_results() -> None:
    svc, _, sender, _ = make_service()
    results = [svc.request_code(e, IP) for e in ("alice@example.com", "mallory@other.test", "bad")]
    assert results == [None, None, None]
    assert [m.to for m in sender.sent] == ["alice@example.com"]


# ---------------------------------------------------------------------------
# 횟수 제한
# ---------------------------------------------------------------------------


def test_email_rate_limit_is_silent_and_resets_after_an_hour() -> None:
    svc, _, sender, clock = make_service(rate_per_email_hour=2)
    for _ in range(3):
        assert svc.request_code("alice@example.com", IP) is None  # 한도 초과도 같은 결과
        clock.advance(minutes=1)
    assert len(sender.sent) == 2
    clock.advance(minutes=60)
    svc.request_code("alice@example.com", IP)
    assert len(sender.sent) == 3


def test_ip_rate_limit_counts_every_request_and_reports_retry_after() -> None:
    svc, _, sender, clock = make_service(rate_per_ip_hour=3)
    svc.request_code("alice@example.com", IP)
    clock.advance(minutes=10)
    svc.request_code("mallory@other.test", IP)  # 비허용 도메인도 IP 한도에 포함(허용 여부 추측 방지)
    svc.request_code("garbage", IP)
    with pytest.raises(RateLimited) as excinfo:
        svc.request_code("bob@example.com", IP)
    # 가장 오래된 요청(10분 전)이 창을 벗어나는 50분 뒤
    assert excinfo.value.retry_after_seconds == 50 * 60
    assert len(sender.sent) == 1
    # 다른 IP는 영향 없음
    svc.request_code("bob@example.com", "203.0.113.9")
    assert [m.to for m in sender.sent] == ["alice@example.com", "bob@example.com"]
    # 한 시간 뒤 다시 허용
    clock.advance(minutes=51)
    svc.request_code("carol@example.com", IP)
    assert sender.sent[-1].to == "carol@example.com"


def test_ip_limit_blocked_requests_are_not_recorded() -> None:
    svc, store, _, _ = make_service(rate_per_ip_hour=1)
    svc.request_code("alice@example.com", IP)
    events_before = len(store._events)  # noqa: SLF001
    for _ in range(5):
        with pytest.raises(RateLimited):
            svc.request_code("alice@example.com", IP)
    # 공격 중에도 기록이 늘지 않는다
    assert len(store._codes) == 1  # noqa: SLF001
    assert len(store._events) == events_before  # noqa: SLF001


def test_ip_rate_limit_holds_under_concurrent_requests() -> None:
    svc, _, sender, _ = make_service(rate_per_ip_hour=20, rate_per_email_hour=1000)
    limited: list[RateLimited] = []
    lock = threading.Lock()

    def request(i: int) -> None:
        try:
            svc.request_code(f"user{i}@example.com", IP)
        except RateLimited as exc:
            with lock:
                limited.append(exc)

    threads = [threading.Thread(target=request, args=(i,)) for i in range(60)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(limited) == 40
    assert len(sender.sent) == 20


def test_email_rate_limit_holds_under_concurrent_requests() -> None:
    svc, store, sender, _ = make_service(rate_per_email_hour=5)
    threads = [
        threading.Thread(target=svc.request_code, args=("alice@example.com", f"198.51.100.{i}")) for i in range(1, 31)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(sender.sent) == 5
    assert len(store._codes) == 5  # noqa: SLF001
    # 새 코드가 이전 코드를 무효화하므로 유효한 코드는 하나뿐이다
    assert sum(c.consumed_at is None for c in store._codes.values()) == 1  # noqa: SLF001


def test_global_code_cap_stops_mail_silently(caplog: pytest.LogCaptureFixture) -> None:
    svc, _, sender, _ = make_service(global_codes_per_hour=3)
    with caplog.at_level(logging.WARNING, logger="knowgate.auth"):
        for i in range(5):
            assert svc.request_code(f"user{i}@example.com", f"203.0.113.{i + 1}") is None  # 응답은 같다
    assert len(sender.sent) == 3
    assert "코드 발급 상한" in caplog.text
    assert "user3@example.com" not in caplog.text and "user4@example.com" not in caplog.text


def test_ipv6_addresses_share_a_64_bucket() -> None:
    assert client_rate_bucket("2001:db8:1:2::1") == client_rate_bucket("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert client_rate_bucket("2001:db8:1:2::1") == "2001:db8:1:2::/64"
    assert client_rate_bucket("2001:db8:1:3::1") != client_rate_bucket("2001:db8:1:2::1")
    assert client_rate_bucket("::ffff:198.51.100.7") == "198.51.100.7"
    assert client_rate_bucket("fe80::1%eth0") == "fe80::/64"
    assert client_rate_bucket(None) == client_rate_bucket("  ") == "unknown"
    assert client_rate_bucket("not-an-ip") == "not-an-ip"

    svc, _, sender, _ = make_service(rate_per_ip_hour=3)
    for i in range(3):
        svc.request_code(f"user{i}@example.com", f"2001:db8:1:2::{i + 1:x}")
    with pytest.raises(RateLimited):
        svc.request_code("other@example.com", "2001:db8:1:2:abcd::99")  # 같은 /64의 다른 주소
    svc.request_code("other@example.com", "2001:db8:1:3::1")  # 다른 /64는 영향 없음
    assert len(sender.sent) == 4


def test_missing_ip_uses_shared_unknown_bucket() -> None:
    svc, _, _, _ = make_service(rate_per_ip_hour=1)
    svc.request_code("alice@example.com", None)
    with pytest.raises(RateLimited):
        svc.request_code("bob@example.com", "")


# ---------------------------------------------------------------------------
# 코드 검증
# ---------------------------------------------------------------------------


def test_verify_issues_token_with_ttl_roles_and_tenant() -> None:
    svc, store, sender, clock = make_service()
    svc.request_code("Alice@Example.com", IP)
    issued = svc.verify("ALICE@example.com", f" {last_code(sender)[:3]} {last_code(sender)[3:]} ", IP)
    assert issued.token.startswith("kg_") and len(issued.token) >= 40
    assert issued.email == "alice@example.com"
    assert issued.expires_at == clock.now + timedelta(days=90)
    assert issued.record.roles == ("dev_general",)
    assert issued.record.tenant_id == "acme"
    assert issued.record.label == "email-login"
    # 저장소에는 원문이 아닌 HMAC만 있다
    [stored] = store._tokens.values()  # noqa: SLF001
    assert stored.token_hash == svc.token_hash(issued.token) != issued.token
    assert len(stored.token_hash) == 64
    assert issued.token not in repr(stored) and issued.token not in repr(issued)


def test_code_is_stored_only_as_hmac() -> None:
    svc, store, sender, _ = make_service()
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    [record] = store._codes.values()  # noqa: SLF001
    assert record.code_hash == svc.code_hash(record.id, "alice@example.com", code)
    assert code not in record.code_hash and code not in repr(record)
    assert record.expires_at - record.created_at == timedelta(minutes=10)


def test_code_cannot_be_reused() -> None:
    svc, _, sender, _ = make_service()
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    svc.verify("alice@example.com", code, IP)
    with pytest.raises(InvalidLoginCode):
        svc.verify("alice@example.com", code, IP)


def test_wrong_codes_exhaust_attempts() -> None:
    svc, store, sender, _ = make_service(code_max_attempts=3)
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    for _ in range(3):
        with pytest.raises(InvalidLoginCode):
            svc.verify("alice@example.com", wrong, IP)
    with pytest.raises(InvalidLoginCode):  # 맞는 코드라도 시도 초과 뒤에는 거부
        svc.verify("alice@example.com", code, IP)
    [record] = store._codes.values()  # noqa: SLF001
    assert record.attempts == 3


def test_parallel_guessing_cannot_exceed_max_attempts() -> None:
    # 검증 실패 상한은 따로 시험한다(여기서는 코드당 시도 수만 본다)
    svc, store, sender, _ = make_service(
        code_max_attempts=5, verify_failures_per_ip_hour=1000, global_verify_failures_per_hour=1000
    )
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    wrong = [f"{(int(code) + i) % 1_000_000:06d}" for i in range(1, 41)]
    errors: list[Exception] = []

    def guess(value: str) -> None:
        try:
            svc.verify("alice@example.com", value, IP)
        except InvalidLoginCode as exc:
            errors.append(exc)

    threads = [threading.Thread(target=guess, args=(w,)) for w in wrong]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(errors) == 40
    [record] = store._codes.values()  # noqa: SLF001
    assert record.attempts == 5


def test_code_expires_after_ttl() -> None:
    svc, _, sender, clock = make_service()
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    clock.advance(minutes=10)
    with pytest.raises(InvalidLoginCode):
        svc.verify("alice@example.com", code, IP)


def test_code_is_valid_just_before_expiry() -> None:
    svc, _, sender, clock = make_service()
    svc.request_code("alice@example.com", IP)
    clock.advance(minutes=9, seconds=59)
    assert svc.verify("alice@example.com", last_code(sender), IP).token


def test_new_code_invalidates_previous_unused_code(monkeypatch: pytest.MonkeyPatch) -> None:
    values = iter([111111, 222222])
    monkeypatch.setattr("knowgate.auth.service.secrets.randbelow", lambda _n: next(values))
    svc, _, sender, _ = make_service()
    svc.request_code("alice@example.com", IP)
    svc.request_code("alice@example.com", IP)
    assert ["111111" in m.body for m in sender.sent] == [True, False]
    with pytest.raises(InvalidLoginCode):
        svc.verify("alice@example.com", "111111", IP)
    assert svc.verify("alice@example.com", "222222", IP).token


def test_code_is_bound_to_its_email() -> None:
    svc, _, sender, _ = make_service()
    svc.request_code("alice@example.com", IP)
    alice_code = last_code(sender)
    svc.request_code("bob@example.com", IP)
    with pytest.raises(InvalidLoginCode):
        svc.verify("bob@example.com", alice_code if alice_code != last_code(sender) else "000000", IP)


@pytest.mark.parametrize("code", ["", None, "12345", "1234567", "abcdef", "12345a"])
def test_malformed_code_is_rejected(code: Any) -> None:
    svc, store, _, _ = make_service()
    svc.request_code("alice@example.com", IP)
    with pytest.raises(InvalidLoginCode):
        svc.verify("alice@example.com", code, IP)
    [record] = store._codes.values()  # noqa: SLF001
    assert record.attempts == 0  # 형식이 틀린 입력은 비교하지 않는다


def test_verify_rejects_domain_removed_from_allowlist() -> None:
    store = InMemoryAuthStore()
    svc, _, sender, clock = make_service(store=store)
    svc.request_code("alice@example.com", IP)
    narrowed, _, _, _ = make_service(store=store, clock=clock, allowed_domains=frozenset({"other.test"}))
    with pytest.raises(InvalidLoginCode):
        narrowed.verify("alice@example.com", last_code(sender), IP)


def test_verify_errors_are_generic_and_do_not_leak_input() -> None:
    svc, _, sender, _ = make_service()
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    wrong = f"{(int(code) + 7) % 1_000_000:06d}"
    for email, value in (("alice@example.com", wrong), ("nobody@example.com", code), ("x@other.test", code)):
        with pytest.raises(InvalidLoginCode) as excinfo:
            svc.verify(email, value, IP)
        assert str(excinfo.value) == INVALID_CODE_MESSAGE
        assert value not in str(excinfo.value) and email not in str(excinfo.value)


def test_verify_failures_per_ip_are_limited() -> None:
    svc, _, sender, clock = make_service(verify_failures_per_ip_hour=3, code_max_attempts=20)
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    for _ in range(3):
        with pytest.raises(InvalidLoginCode):
            svc.verify("alice@example.com", wrong, IP)
    # 한도에 이르면 맞는 코드도 이 IP에서는 잠시 거부한다(이메일과 무관한 판단)
    with pytest.raises(RateLimited) as excinfo:
        svc.verify("alice@example.com", code, IP)
    assert 0 < excinfo.value.retry_after_seconds <= 3600
    with pytest.raises(RateLimited):
        svc.verify("nobody@other.test", "123456", IP)
    # 다른 IP는 영향 없음
    assert svc.verify("alice@example.com", code, "203.0.113.9").token
    # 한 시간이 지나면 다시 허용
    svc.request_code("bob@example.com", "203.0.113.10")
    clock.advance(minutes=61)
    svc.request_code("bob@example.com", "203.0.113.10")
    assert svc.verify("bob@example.com", last_code(sender), IP).token


def test_successful_verifications_do_not_count_as_failures() -> None:
    svc, _, sender, _ = make_service(verify_failures_per_ip_hour=2, global_verify_failures_per_hour=2)
    for i in range(5):
        svc.request_code(f"user{i}@example.com", IP)
        assert svc.verify(f"user{i}@example.com", last_code(sender), IP).token


def test_malformed_verify_input_does_not_use_failure_budget() -> None:
    svc, store, _, _ = make_service(verify_failures_per_ip_hour=1)
    for value in ("abc", "12345", ""):
        with pytest.raises(InvalidLoginCode):
            svc.verify("alice@example.com", value, IP)
    with pytest.raises(InvalidLoginCode):
        svc.verify("not-an-email", "123456", IP)
    assert store._events == {}  # noqa: SLF001


def test_global_verify_failure_cap_blocks_distributed_guessing(caplog: pytest.LogCaptureFixture) -> None:
    svc, _, sender, _ = make_service(global_verify_failures_per_hour=4, verify_failures_per_ip_hour=100)
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    with caplog.at_level(logging.WARNING, logger="knowgate.auth"):
        for i in range(4):
            with pytest.raises(InvalidLoginCode):
                # 허용 도메인의 아무 주소나 써서 코드를 대입해도 인스턴스 전체 실패 수로 묶인다
                svc.verify(f"user{i}@example.com", wrong, f"203.0.113.{i + 1}")
        with pytest.raises(RateLimited):
            svc.verify("alice@example.com", code, "203.0.113.50")
    assert "검증 실패 상한" in caplog.text
    assert code not in caplog.text and wrong not in caplog.text


def test_verify_failure_limit_holds_under_concurrency() -> None:
    svc, store, sender, _ = make_service(verify_failures_per_ip_hour=7, code_max_attempts=100)
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    outcomes: list[str] = []
    lock = threading.Lock()

    def guess(i: int) -> None:
        try:
            svc.verify("alice@example.com", f"{(int(code) + i) % 1_000_000:06d}", IP)
            result = "ok"
        except InvalidLoginCode:
            result = "invalid"
        except RateLimited:
            result = "limited"
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=guess, args=(i,)) for i in range(1, 41)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("invalid") == 7 and outcomes.count("limited") == 33
    [record] = store._codes.values()  # noqa: SLF001
    assert record.attempts == 7


def test_store_calls_before_response_do_not_depend_on_email() -> None:
    """응답 전에 하는 저장소 작업이 허용·비허용·형식 오류·코드 유무와 상관없이 같다(타이밍으로 허용 여부 추측 방지)."""

    class _Recording(InMemoryAuthStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls: list[str] = []

        def __getattribute__(self, name: str) -> Any:
            attr = super().__getattribute__(name)
            if callable(attr) and not name.startswith("_") and name != "calls":
                calls = super().__getattribute__("calls")

                def wrapper(*args: Any, **kwargs: Any) -> Any:
                    calls.append(name)
                    return attr(*args, **kwargs)

                return wrapper
            return attr

    store = _Recording()
    svc, _, sender, _ = make_service(store=store)
    svc.request_code("warmup@example.com", "203.0.113.200")  # 첫 정리 작업을 미리 끝낸다

    def request_calls(email: str) -> list[str]:
        store.calls.clear()
        svc.request_code(email, IP, defer=lambda _task: None)  # 응답 뒤 작업은 실행하지 않는다
        return list(store.calls)

    assert request_calls("alice@example.com") == request_calls("mallory@other.test") == request_calls("bad")
    assert request_calls("bob@example.com") == ["acquire_rate_slots"]

    svc.request_code("carol@example.com", "203.0.113.201")
    code = last_code(sender)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"

    def verify_calls(email: str, value: str) -> list[str]:
        store.calls.clear()
        with pytest.raises(InvalidLoginCode):
            svc.verify(email, value, IP)
        return list(store.calls)

    with_code = verify_calls("carol@example.com", wrong)
    assert with_code == verify_calls("nobody@example.com", wrong) == verify_calls("x@other.test", wrong)
    assert with_code == ["acquire_rate_slots", "claim_attempt", "employee_access"]


def test_failed_token_storage_keeps_code_usable() -> None:
    class _FailOnce(InMemoryAuthStore):
        failed = False

        def redeem_code(self, code_id: Any, *, now: Any, token: Any) -> bool:
            if not self.failed:
                self.failed = True
                raise RuntimeError("db unavailable")
            return super().redeem_code(code_id, now=now, token=token)

    store = _FailOnce()
    svc, _, sender, _ = make_service(store=store)
    svc.request_code("alice@example.com", IP)
    code = last_code(sender)
    with pytest.raises(RuntimeError):
        svc.verify("alice@example.com", code, IP)
    assert store._tokens == {}  # noqa: SLF001
    assert svc.verify("alice@example.com", code, IP).token  # 코드가 소모되지 않아 다시 쓸 수 있다


def test_code_format_accepts_ascii_digits_only() -> None:
    assert normalize_code(" 12 34 56 ") == "123456"
    assert normalize_code("١٢٣٤٥٦") is None  # 아랍 숫자
    assert normalize_code("１２３４５６") is None  # 전각 숫자


# ---------------------------------------------------------------------------
# 토큰 확인·만료·회수
# ---------------------------------------------------------------------------


def test_resolve_token_returns_bound_identity() -> None:
    svc, _, sender, _ = make_service()
    issued = _issue_via_login(svc, sender)
    identity = svc.resolve_token(issued.token)
    assert identity is not None
    assert (identity.user_id, identity.roles, identity.tenant_id) == ("alice@example.com", ("dev_general",), "acme")
    assert identity.token_id == issued.record.id


def test_token_expires_after_ttl() -> None:
    svc, _, sender, clock = make_service(token_ttl=timedelta(days=30))
    issued = _issue_via_login(svc, sender)
    assert issued.expires_at == clock.now + timedelta(days=30)
    clock.advance(days=29, hours=23)
    assert svc.resolve_token(issued.token) is not None
    clock.advance(hours=1)
    assert svc.resolve_token(issued.token) is None


def test_revoked_token_is_rejected() -> None:
    svc, _, sender, _ = make_service()
    first = _issue_via_login(svc, sender)
    second = _issue_via_login(svc, sender)
    other = _issue_via_login(svc, sender, "bob@example.com")
    assert svc.revoke(token_id=first.record.id) == 1
    assert svc.resolve_token(first.token) is None
    assert svc.resolve_token(second.token) is not None
    assert svc.revoke(email="ALICE@example.com") == 1  # 이미 회수한 토큰은 다시 세지 않는다
    assert svc.resolve_token(second.token) is None
    assert svc.resolve_token(other.token) is not None


@pytest.mark.parametrize(
    "raw", [None, "", "   ", "static-token", "kg_unknown", "kg_" + "x" * 300, "kg_" + "A" * 43, "kg_" + "A" * 42 + "!"]
)
def test_unknown_or_malformed_tokens_resolve_to_none(raw: Any) -> None:
    svc, _, sender, _ = make_service()
    _issue_via_login(svc, sender)
    assert svc.resolve_token(raw) is None


def test_only_exact_token_format_reaches_the_store() -> None:
    class _Counting(InMemoryAuthStore):
        lookups = 0

        def get_token_by_hash(self, token_hash: str) -> Any:
            self.lookups += 1
            return super().get_token_by_hash(token_hash)

    store = _Counting()
    svc, _, sender, _ = make_service(store=store)
    issued = _issue_via_login(svc, sender)
    assert looks_like_issued_token(issued.token)
    for raw in ("kg_short", "kg_" + "x" * 44, "kg_" + "x" * 42 + "=", "kg_" + "x" * 120):
        assert svc.resolve_token(raw) is None
    assert store.lookups == 0  # 형식이 다른 값은 DB를 조회하지 않는다
    assert svc.resolve_token(issued.token) is not None and store.lookups == 1


def test_last_used_is_updated_at_most_every_five_minutes() -> None:
    svc, store, sender, clock = make_service()
    issued = _issue_via_login(svc, sender)
    start = clock.now
    svc.resolve_token(issued.token)
    assert store._tokens[issued.record.id].last_used_at == start  # noqa: SLF001
    clock.advance(minutes=4)
    svc.resolve_token(issued.token)
    assert store._tokens[issued.record.id].last_used_at == start  # noqa: SLF001
    clock.advance(minutes=1)
    svc.resolve_token(issued.token)
    assert store._tokens[issued.record.id].last_used_at == clock.now  # noqa: SLF001


def test_token_of_removed_domain_is_rejected() -> None:
    store = InMemoryAuthStore()
    svc, _, sender, clock = make_service(store=store)
    issued = _issue_via_login(svc, sender)
    narrowed, _, _, _ = make_service(store=store, clock=clock, allowed_domains=frozenset({"other.test"}))
    assert narrowed.resolve_token(issued.token) is None


def test_changing_pepper_invalidates_tokens() -> None:
    store = InMemoryAuthStore()
    svc, _, sender, clock = make_service(store=store)
    issued = _issue_via_login(svc, sender)
    rotated, _, _, _ = make_service(store=store, clock=clock, pepper=PEPPER + "-rotated")
    assert rotated.resolve_token(issued.token) is None


def test_issue_token_validates_email_and_ttl() -> None:
    svc, _, _, _ = make_service()
    with pytest.raises(ValueError):
        svc.issue_token("not-an-email")
    with pytest.raises(ValueError):
        svc.issue_token("alice@example.com", ttl=timedelta(0))
    issued = svc.issue_token("alice@example.com", roles=["ops_oncall"], ttl=timedelta(days=1), label="manual")
    assert issued.record.roles == ("ops_oncall",) and issued.record.label == "manual"


def test_issued_tokens_never_carry_admin_role() -> None:
    store = InMemoryAuthStore()
    svc, _, _, _ = make_service(store=store)
    # 직접 발급(관리자 CLI 경로)도 sec_admin은 거부하고 아무것도 저장하지 않는다
    with pytest.raises(ValueError, match="sec_admin"):
        svc.issue_token("alice@example.com", roles=["dev_general", "sec_admin"])
    assert store.list_tokens() == []

    # 저장된 값에 sec_admin이 있어도(이전 버전 발급·직접 수정) 확인 결과에는 관리자 역할이 없다
    issued = svc.issue_token("alice@example.com", roles=["dev_general"])
    [record] = store.list_tokens()
    store._tokens[record.id] = dataclasses.replace(record, roles=("dev_general", "sec_admin"))  # noqa: SLF001
    identity = svc.resolve_token(issued.token)
    assert identity is not None and identity.roles == ("dev_general",)


# ---------------------------------------------------------------------------
# 정리·발송·시계
# ---------------------------------------------------------------------------


def test_old_codes_and_rate_events_are_cleaned_up() -> None:
    svc, store, _, clock = make_service()
    svc.request_code("alice@example.com", IP)
    svc.request_code("nobody@other.test", IP)
    assert len(store._codes) == 1  # noqa: SLF001 - 비허용 도메인은 코드를 만들지 않는다
    assert len(store._events) == 4  # noqa: SLF001 - IP 2건 + 이메일·전체 발급 각 1건
    clock.advance(hours=2)
    svc.request_code("carol@other.test", IP)
    assert len(store._codes) == 1  # noqa: SLF001 - 코드는 24시간 보관
    assert len(store._events) == 1  # noqa: SLF001 - 횟수 제한 기록은 창(1시간)이 지나면 지운다
    clock.advance(hours=25)
    svc.request_code("bob@example.com", IP)
    assert {c.email for c in store._codes.values()} == {"bob@example.com"}  # noqa: SLF001


def test_send_failure_is_logged_without_code(caplog: pytest.LogCaptureFixture) -> None:
    class _Failing:
        def __init__(self) -> None:
            self.bodies: list[str] = []

        def send(self, to: str, subject: str, body: str) -> None:
            self.bodies.append(body)
            raise smtplib.SMTPRecipientsRefused({to: (550, b"rejected " + body.encode())})

    sender = _Failing()
    svc, store, _, _ = make_service(sender=sender)
    with caplog.at_level(logging.DEBUG, logger="knowgate.auth"):
        assert svc.request_code("alice@example.com", IP) is None  # 발송 실패도 같은 결과
    match = re.search(r"\b(\d{6})\b", sender.bodies[0])
    assert match
    code = match.group(1)
    assert "SMTPRecipientsRefused" in caplog.text
    assert code not in caplog.text and "alice@example.com" not in caplog.text
    # 받지 못한 코드는 바로 무효화돼 대입 대상으로 남지 않는다
    [record] = store._codes.values()  # noqa: SLF001
    assert record.consumed_at is not None
    with pytest.raises(InvalidLoginCode):
        svc.verify("alice@example.com", code, IP)


def test_deferred_delivery_runs_only_when_called() -> None:
    svc, _, sender, _ = make_service()
    deferred: list[Any] = []
    svc.request_code("alice@example.com", IP, defer=deferred.append)
    assert sender.sent == [] and len(deferred) == 1
    deferred[0]()
    assert [m.to for m in sender.sent] == ["alice@example.com"]


def test_service_requires_pepper_and_aware_clock() -> None:
    with pytest.raises(ValueError):
        make_service(pepper="")
    from datetime import datetime

    svc, _, _, _ = make_service(clock=FakeClock(datetime(2026, 1, 1)))  # tz 없는 시각
    with pytest.raises(ValueError):
        svc.request_code("alice@example.com", IP)


def test_service_repr_hides_pepper() -> None:
    svc, _, _, _ = make_service()
    assert PEPPER not in repr(svc)
