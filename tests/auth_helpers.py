"""이메일 인증 테스트 공용 도우미(가짜 시계·서비스 조립·메일에서 코드 꺼내기)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from knowgate.auth.mailer import MemoryEmailSender
from knowgate.auth.policy import AuthPolicy
from knowgate.auth.service import EmailAuthService
from knowgate.auth.store import InMemoryAuthStore

# 합성 비밀값(테스트 전용)
PEPPER = "test-pepper-synthetic-value-0123456789abcdef"
SMTP_PASSWORD = "smtp-password-synthetic-value-xyz"


class FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 1, 5, 9, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now = self.now + timedelta(**kwargs)


def make_policy(**overrides: Any) -> AuthPolicy:
    base: dict[str, Any] = {
        "allowed_domains": frozenset({"example.com"}),
        "token_roles": ("dev_general",),
        "tenant_id": "acme",
    }
    base.update(overrides)
    return AuthPolicy(**base)


def make_service(
    *,
    store: InMemoryAuthStore | None = None,
    sender: Any = None,
    clock: FakeClock | None = None,
    pepper: str = PEPPER,
    **policy_overrides: Any,
) -> tuple[EmailAuthService, InMemoryAuthStore, Any, FakeClock]:
    store = store if store is not None else InMemoryAuthStore()
    sender = sender if sender is not None else MemoryEmailSender()
    clock = clock or FakeClock()
    svc = EmailAuthService(store=store, sender=sender, policy=make_policy(**policy_overrides), pepper=pepper, clock=clock)
    return svc, store, sender, clock


def last_code(sender: MemoryEmailSender) -> str:
    assert sender.sent, "no mail sent"
    match = re.search(r"\b(\d{6})\b", sender.sent[-1].body)
    assert match, "code not found in mail body"
    return match.group(1)
