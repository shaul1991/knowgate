"""설정에서 이메일 인증 구성 요소(저장소·발송기·서비스)를 만든다."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from knowgate.auth.mailer import EmailSender, SmtpEmailSender
from knowgate.auth.policy import AuthPolicy
from knowgate.auth.service import AuthIdentity, Clock, EmailAuthService
from knowgate.auth.store import AuthStore, InMemoryAuthStore

if TYPE_CHECKING:
    from knowgate.config import Settings


def build_auth_store(cfg: Settings, *, repository: Any = None) -> AuthStore:
    """postgres 백엔드면 PostgresAuthStore(repository를 주면 그 연결 풀 공유), 아니면 메모리 저장소."""
    if str(cfg.knowgate_storage_backend).strip().lower() == "postgres":
        from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
        from knowgate.auth.postgres_store import PostgresAuthStore

        if isinstance(repository, PostgresKnowledgeRepository):
            return PostgresAuthStore(repository=repository)
        return PostgresAuthStore(cfg.knowgate_database_url, pool_max_size=1)
    return InMemoryAuthStore()


def build_email_sender(cfg: Settings) -> EmailSender:
    return SmtpEmailSender.from_settings(cfg)


def build_email_auth_service(
    cfg: Settings,
    *,
    store: AuthStore | None = None,
    sender: EmailSender | None = None,
    clock: Clock | None = None,
    repository: Any = None,
) -> EmailAuthService:
    pepper = cfg.knowgate_auth_pepper.get_secret_value()
    if not pepper:
        raise RuntimeError("KNOWGATE_AUTH_PEPPER가 비어 있다. 이메일 인증에는 코드·토큰 HMAC용 서버 비밀값이 필요하다.")
    return EmailAuthService(
        store=store if store is not None else build_auth_store(cfg, repository=repository),
        sender=sender if sender is not None else build_email_sender(cfg),
        policy=AuthPolicy.from_settings(cfg),
        pepper=pepper,
        clock=clock,
    )


class _NoMail:
    def send(self, to: str, subject: str, body: str) -> None:  # pragma: no cover - 호출되지 않음
        raise RuntimeError("mail sending is not available here")


def build_token_resolver(cfg: Settings, *, repository: Any = None) -> EmailAuthService:
    """발급 토큰 확인 전용 서비스(stdio 요청별 재확인). 메일은 보내지 않는다. repository를 주면 그 연결 풀을 공유한다."""
    return build_email_auth_service(cfg, store=build_auth_store(cfg, repository=repository), sender=_NoMail())


def resolve_token_once(cfg: Settings, raw_token: str) -> AuthIdentity | None:
    """단발성 토큰 확인(stdio 기동 시). 별도 저장소를 열고 확인 뒤 닫는다. 메일은 보내지 않는다."""
    store = build_auth_store(cfg)
    try:
        service = build_email_auth_service(cfg, store=store, sender=_NoMail())
        return service.resolve_token(raw_token)
    finally:
        store.close()
