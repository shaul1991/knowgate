"""SmtpEmailSender 검증: smtplib.SMTP/SMTP_SSL을 가짜로 바꿔 STARTTLS·SSL·로그인·발송 호출만 확인한다(실제 접속 없음)."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import pytest
from auth_helpers import SMTP_PASSWORD

from knowgate.auth.mailer import LOGIN_CODE_SUBJECT, SmtpEmailSender, login_code_body
from knowgate.config import Settings


class _FakeSMTP:
    instances: list[_FakeSMTP] = []

    def __init__(self, host: str, port: int, timeout: float | None = None, context: Any = None, **_: Any) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.calls: list[tuple[str, Any]] = []
        self.sent: list[EmailMessage] = []
        type(self).instances.append(self)

    def __enter__(self) -> _FakeSMTP:
        return self

    def __exit__(self, *exc: object) -> None:
        self.calls.append(("quit", None))

    def ehlo(self, *_: Any) -> None:
        self.calls.append(("ehlo", None))

    def starttls(self, context: Any = None, **_: Any) -> None:
        self.calls.append(("starttls", context))

    def login(self, user: str, password: str) -> None:
        self.calls.append(("login", (user, password)))

    def send_message(self, msg: EmailMessage, *_: Any, **__: Any) -> None:
        self.calls.append(("send_message", msg["To"]))
        self.sent.append(msg)


class _FakeSMTPSSL(_FakeSMTP):
    instances: list[_FakeSMTP] = []


class _NoStartTLS(_FakeSMTP):
    instances: list[_FakeSMTP] = []

    def starttls(self, context: Any = None, **_: Any) -> None:
        raise smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")


@pytest.fixture(autouse=True)
def _fake_smtplib(monkeypatch: pytest.MonkeyPatch) -> None:
    for cls in (_FakeSMTP, _FakeSMTPSSL, _NoStartTLS):
        cls.instances = []
    monkeypatch.setattr("knowgate.auth.mailer.smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("knowgate.auth.mailer.smtplib.SMTP_SSL", _FakeSMTPSSL)


def _sender(**overrides: Any) -> SmtpEmailSender:
    base: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "security": "starttls",
        "username": "mailer@example.com",
        "password": SMTP_PASSWORD,
        "from_addr": "no-reply@example.com",
        "from_name": "KnowGate",
        "timeout": 7.5,
    }
    base.update(overrides)
    return SmtpEmailSender(**base)


def _assert_verifying_context(ctx: Any) -> None:
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_starttls_flow_logs_in_and_sends() -> None:
    _sender().send("alice@example.com", LOGIN_CODE_SUBJECT, login_code_body("123456", 10))
    assert _FakeSMTPSSL.instances == []
    [smtp] = _FakeSMTP.instances
    assert (smtp.host, smtp.port, smtp.timeout) == ("smtp.example.com", 587, 7.5)
    names = [name for name, _ in smtp.calls]
    assert names == ["ehlo", "starttls", "ehlo", "login", "send_message", "quit"]
    _assert_verifying_context(dict(smtp.calls)["starttls"])
    assert dict(smtp.calls)["login"] == ("mailer@example.com", SMTP_PASSWORD)

    [msg] = smtp.sent
    assert msg["To"] == "alice@example.com"
    assert msg["Subject"] == LOGIN_CODE_SUBJECT
    assert "KnowGate" in msg["From"] and "no-reply@example.com" in msg["From"]
    assert msg["Message-ID"] and msg["Date"]
    body = msg.get_content()
    assert "123456" in body and "10분" in body and "무시" in body
    msg.as_bytes()  # 한국어 제목·본문이 직렬화된다


def test_ssl_flow_uses_smtp_ssl_with_verifying_context() -> None:
    _sender(security="ssl", port=465).send("alice@example.com", "s", "b")
    assert _FakeSMTP.instances == []
    [smtp] = _FakeSMTPSSL.instances
    assert (smtp.host, smtp.port, smtp.timeout) == ("smtp.example.com", 465, 7.5)
    _assert_verifying_context(smtp.context)
    names = [name for name, _ in smtp.calls]
    assert names == ["login", "send_message", "quit"]
    assert "starttls" not in names


def test_without_username_no_login_is_attempted() -> None:
    _sender(username="", password="").send("alice@example.com", "s", "b")
    [smtp] = _FakeSMTP.instances
    assert "login" not in [name for name, _ in smtp.calls]


def test_starttls_unsupported_fails_instead_of_sending_plaintext(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("knowgate.auth.mailer.smtplib.SMTP", _NoStartTLS)
    with pytest.raises(smtplib.SMTPNotSupportedError):
        _sender().send("alice@example.com", "s", "b")
    [smtp] = _NoStartTLS.instances
    assert smtp.sent == []
    assert "login" not in [name for name, _ in smtp.calls]


def test_constructor_validation_and_repr_hides_password() -> None:
    with pytest.raises(ValueError):
        _sender(security="plain")
    with pytest.raises(ValueError):
        _sender(host="")
    with pytest.raises(ValueError):
        _sender(from_addr="")
    assert SMTP_PASSWORD not in repr(_sender())


def test_from_settings_maps_fields() -> None:
    cfg = Settings(
        _env_file=None,
        knowgate_smtp_host=" smtp.example.com ",
        knowgate_smtp_port=465,
        knowgate_smtp_security="SSL",
        knowgate_smtp_username="mailer@example.com",
        knowgate_smtp_password=SMTP_PASSWORD,
        knowgate_smtp_from="no-reply@example.com",
        knowgate_smtp_from_name="",
        knowgate_smtp_timeout=3,
    )
    sender = SmtpEmailSender.from_settings(cfg)
    assert (sender.host, sender.port, sender.security, sender.timeout) == ("smtp.example.com", 465, "ssl", 3)
    assert sender.from_name == "KnowGate"  # 비우면 기본 이름
    assert SMTP_PASSWORD not in repr(cfg) and SMTP_PASSWORD not in repr(sender)
    sender.send("alice@example.com", "s", "b")
    [smtp] = _FakeSMTPSSL.instances
    assert dict(smtp.calls)["login"] == ("mailer@example.com", SMTP_PASSWORD)


def test_login_code_body_is_short_korean_notice() -> None:
    body = login_code_body("654321", 10)
    assert "654321" in body
    assert "10분" in body and "한 번만" in body and "무시" in body
    assert "KnowGate" in body
    assert len(body) < 400
