"""이메일 인증 로그인의 순수 규칙(입력 정규화·허용 도메인·설정 해석). DB·네트워크에 접근하지 않는다."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from knowgate.domain.access import ACCESS_ROLES  # noqa: F401 - re-exported

if TYPE_CHECKING:
    from knowgate.config import Settings

# 주소 전체 길이(RFC 5321 경로 한도)와 로컬 파트 길이 상한
MAX_EMAIL_LENGTH = 254
MAX_LOCAL_PART_LENGTH = 64
# 따옴표·주석·IP 리터럴이 없는 일반 주소만 받는다(팀 회사 메일 주소 용도)
_LOCAL_PART_RE = re.compile(r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CODE_DIGITS = 6
# ASCII 숫자만 받는다(정규식 \d는 아랍·전각 숫자도 받는다)
_CODE_RE = re.compile(rf"[0-9]{{{CODE_DIGITS}}}")
# 발급 토큰 접두어. 정적 토큰과 구분한다.
TOKEN_PREFIX = "kg_"
# 발급 토큰 본문 바이트 수(secrets.token_urlsafe(32) → base64url 43자)
TOKEN_BYTES = 32
# 발급 형식과 정확히 같은 값만 DB를 조회한다(인증 없는 임의 값으로 DB에 부하를 주지 못하게)
_ISSUED_TOKEN_RE = re.compile(r"kg_[A-Za-z0-9_-]{43}")
# 관리자 역할(이메일 로그인 토큰에는 server 모드에서 줄 수 없다)
ADMIN_ROLE = "sec_admin"
CAPABILITY_ROLES = frozenset({"manager", "admin"})
AuthzMode = Literal["token_roles", "membership"]
# 횟수 제한 집계에서 IPv6 주소를 묶는 단위(보통 한 가입자에게 /64 이상이 할당된다)
IPV6_RATE_PREFIX = 64
UNKNOWN_CLIENT = "unknown"


def normalize_domain(raw: str) -> str:
    """허용 도메인 비교용 정규화: 공백 제거, 소문자, 앞의 '@' 하나 제거."""
    value = raw.strip().lower()
    if value.startswith("@"):
        value = value[1:]
    return value


def is_valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    return all(_DOMAIN_LABEL_RE.fullmatch(label) for label in domain.split("."))


def parse_domains(raw: str) -> frozenset[str]:
    """쉼표 구분 허용 도메인 목록. 빈 항목은 버린다(형식 검사는 invalid_domains로 따로 한다)."""
    return frozenset(d for d in (normalize_domain(x) for x in (raw or "").split(",")) if d)


def invalid_domains(domains: frozenset[str]) -> list[str]:
    return sorted(d for d in domains if not is_valid_domain(d))


def normalize_email(raw: object) -> str | None:
    """이메일 형식을 검사하고 소문자로 정규화한다. 형식이 아니면 None."""
    if not isinstance(raw, str):
        return None
    value = raw.strip().lower()
    if not value or len(value) > MAX_EMAIL_LENGTH or value.count("@") != 1:
        return None
    local, domain = value.split("@", 1)
    if not local or len(local) > MAX_LOCAL_PART_LENGTH or not _LOCAL_PART_RE.fullmatch(local):
        return None
    if not is_valid_domain(domain):
        return None
    return value


def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1]


def is_allowed_email(email: str, allowed_domains: frozenset[str]) -> bool:
    """도메인이 목록과 정확히 같을 때만 허용한다(하위 도메인 자동 허용 없음). email은 정규화된 값."""
    return email_domain(email) in allowed_domains


def normalize_code(raw: object) -> str | None:
    """사용자가 입력한 코드에서 앞뒤·중간 공백을 지우고 6자리 숫자인지 확인한다."""
    if not isinstance(raw, str):
        return None
    value = "".join(raw.split())
    return value if _CODE_RE.fullmatch(value) else None


def looks_like_issued_token(raw: str) -> bool:
    return _ISSUED_TOKEN_RE.fullmatch(raw) is not None


def client_rate_bucket(ip: str | None) -> str:
    """클라이언트 주소를 횟수 제한 집계 단위로 바꾼다.

    IPv4는 주소 하나, IPv6는 /64 대역 하나(주소를 바꿔 가며 한도를 피하지 못하게), IPv4-mapped IPv6는 IPv4로 본다.
    주소 형식이 아니면 앞 64자를 그대로 쓰고, 없으면 공용 'unknown' 단위다.
    """
    raw = (ip or "").strip()
    if not raw:
        return UNKNOWN_CLIENT
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return raw[:64]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, IPV6_RATE_PREFIX), strict=False))
    return str(addr)


def parse_roles(raw: str) -> tuple[str, ...]:
    return tuple(r.strip() for r in (raw or "").split(",") if r.strip())


def public_base_url_problem(raw: str, *, require_https: bool) -> str | None:
    """PUBLIC_BASE_URL 형식 문제를 설명한다(문제없으면 None)."""
    value = (raw or "").strip()
    if not value:
        return "비어 있다"
    try:
        parts = urlsplit(value)
    except ValueError:
        return "URL로 해석할 수 없다"
    if parts.scheme not in ("https", "http") or not parts.hostname:
        return "https://호스트 형식이어야 한다"
    if require_https and parts.scheme != "https":
        return "https 주소여야 한다"
    if parts.username or parts.password or parts.query or parts.fragment:
        return "사용자 정보·쿼리·프래그먼트 없이 써야 한다"
    return None


@dataclass(frozen=True)
class AuthPolicy:
    """EmailAuthService가 쓰는 정책 값(설정에서 한 번 해석)."""

    allowed_domains: frozenset[str]
    token_roles: tuple[str, ...]
    tenant_id: str
    token_ttl: timedelta = timedelta(days=90)
    code_ttl: timedelta = timedelta(minutes=10)
    code_max_attempts: int = 5
    rate_per_email_hour: int = 5
    rate_per_ip_hour: int = 20
    # 코드 대입 방어: IP별·인스턴스 전체 시간당 검증 실패 상한, 인스턴스 전체 시간당 코드 발급 상한
    verify_failures_per_ip_hour: int = 20
    global_verify_failures_per_hour: int = 50
    global_codes_per_hour: int = 100
    authz_mode: AuthzMode = "token_roles"

    @classmethod
    def from_settings(cls, cfg: Settings) -> AuthPolicy:
        return cls(
            allowed_domains=parse_domains(cfg.knowgate_auth_email_domains),
            token_roles=() if cfg.knowgate_authz_mode == "membership" else tuple(cfg.auth_token_roles_list()),
            authz_mode=cfg.knowgate_authz_mode,
            tenant_id=cfg.knowgate_default_tenant,
            token_ttl=timedelta(days=cfg.knowgate_auth_token_ttl_days),
            code_ttl=timedelta(minutes=cfg.knowgate_auth_code_ttl_minutes),
            code_max_attempts=cfg.knowgate_auth_code_max_attempts,
            rate_per_email_hour=cfg.knowgate_auth_rate_per_email_hour,
            rate_per_ip_hour=cfg.knowgate_auth_rate_per_ip_hour,
            verify_failures_per_ip_hour=cfg.knowgate_auth_verify_failures_per_ip_hour,
            global_verify_failures_per_hour=cfg.knowgate_auth_global_verify_failures_per_hour,
            global_codes_per_hour=cfg.knowgate_auth_global_codes_per_hour,
        )
