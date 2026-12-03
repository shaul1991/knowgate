"""로그인 코드 메일 발송: SMTP 발송기(STARTTLS/SSL, 인증서 검증)와 테스트용 메모리 발송기.

메일 본문에는 코드가 들어가므로 발송기는 본문·코드를 로그에 남기지 않는다.
"""

from __future__ import annotations

import smtplib
import ssl
import threading
from dataclasses import dataclass, field
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import TYPE_CHECKING, Literal, Protocol, runtime_checkable

if TYPE_CHECKING:
    from knowgate.config import Settings

LOGIN_CODE_SUBJECT = "[KnowGate] 로그인 인증 코드"


def login_code_body(code: str, ttl_minutes: int) -> str:
    return (
        "KnowGate 로그인 인증 코드입니다.\n"
        "\n"
        f"    {code}\n"
        "\n"
        f"이 코드는 {ttl_minutes}분 동안 한 번만 사용할 수 있습니다.\n"
        "로그인 화면에 코드를 입력하세요. 코드를 다른 사람에게 알려 주지 마세요.\n"
        "\n"
        "본인이 요청하지 않았다면 이 메일을 무시하세요.\n"
        "\n"
        "- KnowGate\n"
    )


@runtime_checkable
class EmailSender(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


@dataclass(frozen=True)
class SentEmail:
    to: str
    subject: str
    body: str = field(repr=False)


class MemoryEmailSender:
    """보낸 메일을 메모리에 쌓는 테스트용 발송기."""

    def __init__(self) -> None:
        self.sent: list[SentEmail] = []
        self._lock = threading.Lock()

    def send(self, to: str, subject: str, body: str) -> None:
        with self._lock:
            self.sent.append(SentEmail(to=to, subject=subject, body=body))


class SmtpEmailSender:
    """smtplib 발송기. starttls(기본 587)나 ssl(보통 465)로만 보내고 서버 인증서와 호스트 이름을 검증한다."""

    def __init__(
        self,
        *,
        host: str,
        port: int = 587,
        security: Literal["starttls", "ssl"] = "starttls",
        username: str = "",
        password: str = "",
        from_addr: str,
        from_name: str = "KnowGate",
        timeout: float = 20.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if security not in ("starttls", "ssl"):
            raise ValueError("security must be 'starttls' or 'ssl'")
        if not host or not from_addr:
            raise ValueError("SMTP host and from address are required")
        self.host = host
        self.port = port
        self.security = security
        self.username = username
        self._password = password
        self.from_addr = from_addr
        self.from_name = from_name
        self.timeout = timeout
        self._ssl_context = ssl_context

    def __repr__(self) -> str:  # 비밀번호를 노출하지 않는다
        return f"SmtpEmailSender(host={self.host!r}, port={self.port}, security={self.security!r})"

    @classmethod
    def from_settings(cls, cfg: Settings) -> SmtpEmailSender:
        return cls(
            host=cfg.knowgate_smtp_host.strip(),
            port=cfg.knowgate_smtp_port,
            security=cfg.knowgate_smtp_security,
            username=cfg.knowgate_smtp_username.strip(),
            password=cfg.knowgate_smtp_password.get_secret_value(),
            from_addr=cfg.knowgate_smtp_from.strip(),
            from_name=cfg.knowgate_smtp_from_name.strip() or "KnowGate",
            timeout=cfg.knowgate_smtp_timeout,
        )

    def _context(self) -> ssl.SSLContext:
        # create_default_context: CERT_REQUIRED + check_hostname(시스템 신뢰 저장소)
        return self._ssl_context or ssl.create_default_context()

    def build_message(self, to: str, subject: str, body: str) -> EmailMessage:
        msg = EmailMessage()
        msg["From"] = Address(display_name=self.from_name, addr_spec=self.from_addr)
        msg["To"] = to
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=False, usegmt=True)
        domain = self.from_addr.rsplit("@", 1)[-1] if "@" in self.from_addr else None
        msg["Message-ID"] = make_msgid(domain=domain)
        msg.set_content(body, charset="utf-8")
        return msg

    def send(self, to: str, subject: str, body: str) -> None:
        msg = self.build_message(to, subject, body)
        context = self._context()
        if self.security == "ssl":
            with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=context) as smtp:
                self._login_and_send(smtp, msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as smtp:
                smtp.ehlo()
                # 서버가 STARTTLS를 지원하지 않으면 SMTPNotSupportedError로 실패한다(평문으로 내려가지 않음)
                smtp.starttls(context=context)
                smtp.ehlo()
                self._login_and_send(smtp, msg)

    def _login_and_send(self, smtp: smtplib.SMTP, msg: EmailMessage) -> None:
        if self.username:
            smtp.login(self.username, self._password)
        smtp.send_message(msg)
