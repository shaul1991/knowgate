"""이메일 인증 로그인: 허용 도메인 이메일로 6자리 코드를 받아 개인 API 토큰을 발급한다.

KNOWGATE_AUTH_EMAIL_ENABLED=true일 때만 HTTP 경로(/login, /auth/login/*)와 발급 토큰 확인이 켜진다.
"""

from knowgate.auth.mailer import EmailSender, MemoryEmailSender, SmtpEmailSender
from knowgate.auth.policy import AuthPolicy
from knowgate.auth.service import (
    AuthIdentity,
    EmailAuthService,
    InvalidLoginCode,
    IssuedToken,
    RateLimited,
)
from knowgate.auth.store import ApiTokenRecord, AuthStore, InMemoryAuthStore, LoginCodeRecord

__all__ = [
    "ApiTokenRecord",
    "AuthIdentity",
    "AuthPolicy",
    "AuthStore",
    "EmailAuthService",
    "EmailSender",
    "InMemoryAuthStore",
    "InvalidLoginCode",
    "IssuedToken",
    "LoginCodeRecord",
    "MemoryEmailSender",
    "RateLimited",
    "SmtpEmailSender",
]
