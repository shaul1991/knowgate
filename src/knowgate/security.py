"""기동 시 보안 설정 검사(Fail-Closed).

create_app(HTTP API·/mcp)과 stdio MCP 서버가 요청을 받기 전에 호출한다.
위반이 하나라도 있으면 위반 목록 전체를 담은 RuntimeSecurityError(RuntimeError)로 기동을 거부한다.

- server 모드: token 인증만 허용하고, 다음 중 하나 이상이 있어야 한다.
  1) 정적 토큰: KNOWGATE_API_TOKENS에 유효한 토큰 바인딩(토큰은 32자 이상)
  2) 이메일 인증: KNOWGATE_AUTH_EMAIL_ENABLED=true와 허용 도메인·SMTP(host/from/username/password)·
     pepper(32자 이상)·https KNOWGATE_PUBLIC_BASE_URL
  정적 토큰을 설정했다면(빈 값·{} 제외) 이메일 인증을 켰더라도 정적 토큰 검사를 그대로 한다.
  이메일 인증 토큰의 역할(KNOWGATE_AUTH_TOKEN_ROLES, 비면 KNOWGATE_DEFAULT_ROLES)에 sec_admin을 넣을 수 없다(local 모드 포함,
  허용 도메인 메일함만 있으면 누구나 관리자가 된다). 관리자 권한은 KNOWGATE_API_TOKENS 고정 토큰으로만 준다.
  HTTP 서버(create_app)는 FORWARDED_ALLOW_IPS(uvicorn이 믿을 리버스 프록시 주소)도 지정해야 한다. 없으면 모든 요청이
  프록시 주소 하나로 보여 IP별 로그인 한도가 팀 전체에 하나로 걸린다.
- 이메일 인증을 켰다면(local 모드 포함) token 인증 모드와 허용 도메인·pepper가 필요하고, HTTP 서버는 SMTP host/from도 필요하다
  (stdio는 메일을 보내지 않으므로 SMTP 설정 없이 발급 토큰을 확인할 수 있다).
- postgres 백엔드 + 원격 DB: TLS 서버 인증서 검증(sslmode=verify-full|verify-ca), 관리자 계정(postgres, postgres.<ref>,
  supabase_*) 금지, 알려진 기본 비밀번호 금지(대소문자 무시).
- server 모드 + 로컬 DB: 기본 비밀번호와 관리자 계정을 금지한다(같은 호스트의 컨테이너 DB도 팀 데이터를 담는다).
- server 모드: pg_service.conf(service·PGSERVICE)로 접속 대상을 숨기면 검사할 수 없으므로 거부한다.
- local 모드 + 로컬 DB(개발 compose, 테스트)와 메모리 모드는 기존과 같이 통과한다.

롤 이름 검사는 설정 단계의 보조 수단이다. 실제 SUPERUSER/BYPASSRLS 여부는 저장소가 접속 시점에 확인한다.

위반 메시지에는 비밀번호·토큰·전체 접속 문자열을 넣지 않는다.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Mapping
from typing import TYPE_CHECKING

from knowgate.auth.policy import (
    ADMIN_ROLE,
    invalid_domains,
    normalize_email,
    parse_domains,
    public_base_url_problem,
)

if TYPE_CHECKING:
    from knowgate.config import Settings

# compose 서비스명 postgres는 같은 compose 네트워크 안의 로컬 DB로 본다.
LOCAL_DB_HOSTNAMES = frozenset({"localhost", "postgres"})
# 서버 인증서를 검증하는 sslmode만 원격 DB에 허용한다(require는 암호화만 하고 상대를 검증하지 않는다).
SECURE_SSLMODES = frozenset({"verify-full", "verify-ca"})
# 저장소·문서·compose에 노출된 기본 비밀번호(소문자로 비교)
KNOWN_DEFAULT_DB_PASSWORDS = frozenset({"knowgate_app", "knowgate", "postgres"})
# server 모드 API 토큰 최소 길이(무작위 추측 방지). 예: python -c "import secrets; print(secrets.token_urlsafe(32))"
MIN_SERVER_TOKEN_LENGTH = 32
# server 모드 이메일 인증 pepper 최소 길이. 예: python -c "import secrets; print(secrets.token_urlsafe(48))"
MIN_SERVER_PEPPER_LENGTH = 32
# uvicorn이 X-Forwarded-For를 믿을 프록시 주소 목록(환경변수). 없으면 127.0.0.1·::1만 믿는다.
FORWARDED_ALLOW_IPS_ENV = "FORWARDED_ALLOW_IPS"
# libpq 16부터 sslrootcert=system이고 sslmode가 없으면 sslmode 기본값이 verify-full이다
_LIBPQ_SSLROOTCERT_SYSTEM_VERSION = 160000


class RuntimeSecurityError(RuntimeError):
    """기동 보안 검사 위반. violations에 사람이 읽을 수 있는 위반 목록을 담는다."""

    def __init__(self, violations: list[str]) -> None:
        self.violations = list(violations)
        lines = "\n".join(f"  - {v}" for v in self.violations)
        super().__init__(f"KnowGate 기동 거부: 보안 설정 위반 {len(self.violations)}건\n{lines}")


def validate_runtime_settings(cfg: Settings, env: Mapping[str, str] | None = None, *, http: bool = True) -> None:
    """위반이 있으면 RuntimeSecurityError로 기동을 거부한다."""
    violations = collect_runtime_violations(cfg, env, http=http)
    if violations:
        raise RuntimeSecurityError(violations)


def collect_runtime_violations(cfg: Settings, env: Mapping[str, str] | None = None, *, http: bool = True) -> list[str]:
    """보안 위반 목록을 반환한다(빈 목록이면 통과).

    env는 libpq PG* 환경변수·FORWARDED_ALLOW_IPS 조회용(기본: os.environ).
    http=False는 HTTP 요청을 받지 않는 진입점(stdio)이다. 기본값(True)이 더 엄격하다.
    """
    environ = os.environ if env is None else env
    deployment = str(getattr(cfg, "knowgate_deployment", "local")).strip().lower()
    is_server = deployment == "server"
    violations: list[str] = []

    if cfg.knowgate_authz_mode == "membership":
        if cfg.knowgate_auth_mode != "token":
            violations.append("membership requires KNOWGATE_AUTH_MODE=token")
        if cfg.knowgate_auth_token_roles.strip():
            violations.append("membership requires empty KNOWGATE_AUTH_TOKEN_ROLES")
        if not cfg.knowgate_auth_email_enabled:
            violations.append("membership requires email auth")
        if is_server and cfg.knowgate_storage_backend != "postgres":
            violations.append("server membership requires postgres")
        try:
            tokens = json.loads(cfg.knowgate_api_tokens.strip() or "{}")
            if not isinstance(tokens, dict) or any(not isinstance(b, dict) or
                    not isinstance(b.get('roles'), list) or ADMIN_ROLE not in b['roles'] for b in tokens.values()):
                violations.append("membership static tokens require sec_admin")
        except (ValueError, TypeError):
            violations.append("membership static tokens must be valid JSON")

    if is_server:
        violations.extend(_check_server_auth(cfg, environ=environ, http=http))
    elif _email_auth_enabled(cfg):
        violations.extend(_check_email_auth(cfg, is_server=False, http=http))

    if str(cfg.knowgate_storage_backend).strip().lower() == "postgres":
        violations.extend(_check_database(cfg.knowgate_database_url, is_server=is_server, environ=environ))

    return violations


# ---------------------------------------------------------------------------
# server 모드 인증
# ---------------------------------------------------------------------------


def _email_auth_enabled(cfg: Settings) -> bool:
    return bool(getattr(cfg, "knowgate_auth_email_enabled", False))


def _static_tokens_configured(cfg: Settings) -> bool:
    """정적 토큰을 설정했는지(빈 값·공백·빈 객체 {}는 미설정). 해석할 수 없는 값은 설정한 것으로 보고 검사한다."""
    raw = str(cfg.knowgate_api_tokens or "").strip()
    if not raw:
        return False
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return True
    return not (isinstance(parsed, dict) and not parsed)


def _check_server_auth(cfg: Settings, *, environ: Mapping[str, str], http: bool) -> list[str]:
    violations: list[str] = []
    auth_mode = str(cfg.knowgate_auth_mode).strip().lower()
    if auth_mode != "token":
        violations.append(
            f"KNOWGATE_DEPLOYMENT=server에서는 KNOWGATE_AUTH_MODE=token만 허용한다(현재 {auth_mode}). "
            "demo 모드는 X-Demo-* 헤더로 신원을 위조할 수 있다."
        )

    static_configured = _static_tokens_configured(cfg)
    email_enabled = _email_auth_enabled(cfg)
    if static_configured:
        violations.extend(_check_static_tokens(cfg))
    if email_enabled:
        violations.extend(_check_email_auth(cfg, is_server=True, http=http))
        if http and not str(environ.get(FORWARDED_ALLOW_IPS_ENV, "")).strip():
            violations.append(
                f"server 모드 이메일 인증에는 {FORWARDED_ALLOW_IPS_ENV}(uvicorn이 믿을 리버스 프록시 주소, 예: 프록시 컨테이너 "
                "네트워크 대역 CIDR)가 필요하다. 없으면 모든 요청이 프록시 주소 하나로 보여 IP별 로그인 한도가 팀 전체에 "
                "하나로 걸린다. 프록시 없이 직접 받는다면 127.0.0.1을 명시한다."
            )
    if not static_configured and not email_enabled:
        violations.append(
            "server 모드에는 token 인증 수단이 하나 이상 필요하다. "
            'KNOWGATE_API_TOKENS는 비어 있지 않은 JSON 객체여야 하거나(정적 토큰, 예: {"<token>": {"user_id": "..."}}) '
            "KNOWGATE_AUTH_EMAIL_ENABLED=true와 허용 도메인·SMTP·pepper·https KNOWGATE_PUBLIC_BASE_URL을 설정한다(이메일 인증)."
        )
    return violations


def _check_static_tokens(cfg: Settings) -> list[str]:
    violations: list[str] = []
    raw_tokens = str(cfg.knowgate_api_tokens or "").strip()
    tokens: object = None
    if raw_tokens:
        try:
            tokens = json.loads(raw_tokens)
        except json.JSONDecodeError:
            violations.append("KNOWGATE_API_TOKENS가 올바른 JSON이 아니다(server 모드).")
            return violations

    if not isinstance(tokens, dict) or not tokens:
        violations.append(
            'KNOWGATE_API_TOKENS는 비어 있지 않은 JSON 객체여야 한다(server 모드). 예: {"<token>": {"user_id": "..."}}'
        )
        return violations

    for index, (raw_token, bound) in enumerate(tokens.items(), start=1):
        # 토큰 값은 비밀이므로 메시지에는 순번만 쓴다
        label = f"KNOWGATE_API_TOKENS {index}번째 항목"
        if not isinstance(raw_token, str) or not raw_token.strip():
            violations.append(f"{label}: 토큰 값이 비어 있다.")
        elif len(raw_token.strip()) < MIN_SERVER_TOKEN_LENGTH:
            violations.append(
                f"{label}: 토큰이 {MIN_SERVER_TOKEN_LENGTH}자보다 짧다(server 모드). "
                "추측할 수 없는 무작위 값을 쓴다(예: secrets.token_urlsafe(32))."
            )
        if not isinstance(bound, dict):
            violations.append(f"{label}: 값이 JSON 객체가 아니다.")
            continue
        user_id = bound.get("user_id")
        if not isinstance(user_id, str) or not user_id.strip():
            violations.append(f"{label}: user_id가 없다.")
        roles = bound.get("roles", [])
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            violations.append(f"{label}: roles는 문자열 목록이어야 한다.")
        if "tenant_id" in bound:
            tenant_id = bound.get("tenant_id")
            if not isinstance(tenant_id, str) or not tenant_id.strip():
                violations.append(f"{label}: tenant_id는 비어 있지 않은 문자열이어야 한다.")
    return violations


def _check_email_auth(cfg: Settings, *, is_server: bool, http: bool = True) -> list[str]:
    """이메일 인증 필수 설정 검사. 비밀값(pepper·SMTP 비밀번호)은 길이·유무만 보고 값은 메시지에 넣지 않는다.

    local 모드 stdio(http=False)는 메일을 보내지 않으므로 SMTP 설정을 요구하지 않는다.
    """
    violations: list[str] = []
    prefix = "KNOWGATE_AUTH_EMAIL_ENABLED=true"
    auth_mode = str(cfg.knowgate_auth_mode).strip().lower()
    if not is_server and auth_mode != "token":
        # server 모드는 _check_server_auth가 이미 같은 위반을 알린다
        violations.append(f"{prefix}는 KNOWGATE_AUTH_MODE=token에서만 쓸 수 있다(현재 {auth_mode}).")

    domains = parse_domains(cfg.knowgate_auth_email_domains)
    if not domains:
        violations.append(f"{prefix}에는 KNOWGATE_AUTH_EMAIL_DOMAINS(허용 도메인, 쉼표 구분)가 필요하다.")
    bad = invalid_domains(domains)
    if bad:
        violations.append(f"KNOWGATE_AUTH_EMAIL_DOMAINS에 도메인 형식이 아닌 값이 있다: {', '.join(bad)}")

    pepper = cfg.knowgate_auth_pepper.get_secret_value()
    if not pepper.strip():
        violations.append(f"{prefix}에는 KNOWGATE_AUTH_PEPPER(코드·토큰 HMAC 서버 비밀값)가 필요하다.")
    elif is_server and len(pepper) < MIN_SERVER_PEPPER_LENGTH:
        violations.append(
            f"KNOWGATE_AUTH_PEPPER가 {MIN_SERVER_PEPPER_LENGTH}자보다 짧다(server 모드). "
            "추측할 수 없는 무작위 값을 쓴다(예: secrets.token_urlsafe(48))."
        )

    roles = cfg.auth_token_roles_list() if cfg.knowgate_authz_mode == "token_roles" else []
    if ADMIN_ROLE in roles:
        source = "KNOWGATE_AUTH_TOKEN_ROLES" if cfg.knowgate_auth_token_roles.strip() else "KNOWGATE_DEFAULT_ROLES"
        violations.append(
            f"이메일 로그인 토큰 역할({source})에 관리자 역할 {ADMIN_ROLE}을 넣을 수 없다. "
            "허용 도메인 메일함만 있으면 누구나 관리자가 된다. 관리자 권한은 KNOWGATE_API_TOKENS 고정 토큰으로만 준다."
        )

    needs_smtp = is_server or http
    sender = cfg.knowgate_smtp_from.strip()
    if needs_smtp and not cfg.knowgate_smtp_host.strip():
        violations.append(f"{prefix}에는 KNOWGATE_SMTP_HOST가 필요하다.")
    if needs_smtp and not sender:
        violations.append(f"{prefix}에는 KNOWGATE_SMTP_FROM(보내는 주소)이 필요하다.")
    elif sender and normalize_email(sender) is None:
        violations.append("KNOWGATE_SMTP_FROM이 이메일 주소 형식이 아니다.")
    if is_server:
        if not cfg.knowgate_smtp_username.strip():
            violations.append(f"{prefix}에는 KNOWGATE_SMTP_USERNAME이 필요하다(server 모드).")
        if not cfg.knowgate_smtp_password.get_secret_value():
            violations.append(f"{prefix}에는 KNOWGATE_SMTP_PASSWORD가 필요하다(server 모드).")

    base_url = cfg.knowgate_public_base_url.strip()
    if is_server or base_url:
        problem = public_base_url_problem(base_url, require_https=is_server)
        if problem:
            scope = "(server 모드는 https 필수)" if is_server else ""
            violations.append(f"KNOWGATE_PUBLIC_BASE_URL이 올바르지 않다{scope}: {problem}.")
    return violations


# ---------------------------------------------------------------------------
# PostgreSQL 접속 설정
# ---------------------------------------------------------------------------


def _check_database(database_url: str, *, is_server: bool, environ: Mapping[str, str]) -> list[str]:
    from psycopg.conninfo import conninfo_to_dict

    try:
        params = conninfo_to_dict(database_url or "")
    except Exception:
        # libpq 파싱 오류 메시지에 비밀번호 조각이 들어갈 수 있어 원문을 싣지 않는다
        return ["KNOWGATE_DATABASE_URL을 해석할 수 없다(접속 문자열 형식 확인 필요)."]

    # libpq는 접속 문자열에 없는 값을 PG* 환경변수에서 채운다
    def effective(key: str, env_key: str) -> str:
        value = params.get(key)
        if value is None or str(value) == "":
            value = environ.get(env_key, "")
        return str(value or "").strip()

    hosts = _split_hosts(effective("host", "PGHOST"))
    hostaddrs = _split_hosts(effective("hostaddr", "PGHOSTADDR"))
    user = effective("user", "PGUSER")
    password = str(params.get("password") or environ.get("PGPASSWORD", "") or "")
    sslmode = effective("sslmode", "PGSSLMODE").lower() or _default_sslmode(effective("sslrootcert", "PGSSLROOTCERT"))
    service = effective("service", "PGSERVICE")

    remote = [h for h in hosts + hostaddrs if not _is_local_host(h)]
    is_local = not remote

    violations: list[str] = []
    if service and is_server:
        violations.append(
            "server 모드에서는 pg_service.conf(service 파라미터·PGSERVICE)를 쓸 수 없다. 접속 대상·TLS·계정을 검사할 수 없으므로 "
            "KNOWGATE_DATABASE_URL에 host·user·sslmode를 직접 쓴다."
        )
    if not is_local:
        where = ", ".join(sorted(set(remote)))
        if sslmode not in SECURE_SSLMODES:
            violations.append(
                f"원격 DB({where})는 sslmode=verify-full 또는 verify-ca가 필요하다(현재 {sslmode}). "
                "서버 인증서를 검증하지 않으면 중간자 공격에 노출된다."
            )

    if (not is_local or is_server) and _is_admin_user(user):
        violations.append(
            f"DB 사용자 {user}는 관리자 계정이다(postgres·postgres.<ref>·supabase_* 포함, BYPASSRLS로 Forced RLS를 우회). "
            "RLS가 적용되는 전용 앱 롤을 사용한다."
        )

    if (not is_local or is_server) and password.strip().lower() in KNOWN_DEFAULT_DB_PASSWORDS:
        scope = "원격 DB" if not is_local else "server 모드의 DB"
        violations.append(
            f"{scope}에 알려진 기본 비밀번호를 사용한다(knowgate_app/knowgate/postgres 금지). "
            "추측할 수 없는 비밀번호로 바꾼다."
        )
    return violations


def _split_hosts(raw: str) -> list[str]:
    return [h.strip() for h in raw.split(",") if h.strip()]


def _is_local_host(host: str) -> bool:
    h = host.strip()
    if not h or h.startswith("/") or h.startswith("@"):
        # 빈 값=libpq 기본 유닉스 소켓, /경로=유닉스 소켓 디렉터리, @이름=추상 유닉스 소켓
        return True
    h = h.strip("[]").lower()
    if h in LOCAL_DB_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_admin_user(user: str) -> bool:
    """관리자·플랫폼 내부 롤인지(설정 단계 보조 검사).

    Supabase 풀러는 사용자명을 <롤>.<프로젝트 ref> 형태로 받으므로 첫 '.' 앞의 롤 이름으로 판단한다.
    """
    role = user.strip().lower().split(".", 1)[0]
    return role == "postgres" or role.startswith("supabase_")


def _default_sslmode(sslrootcert: str) -> str:
    """sslmode를 지정하지 않았을 때 libpq가 쓰는 값(libpq는 sslrootcert 값 system을 대소문자 구분해 비교한다)."""
    if sslrootcert.strip() == "system" and _libpq_version() >= _LIBPQ_SSLROOTCERT_SYSTEM_VERSION:
        return "verify-full"
    return "prefer"


def _libpq_version() -> int:
    try:
        from psycopg import pq

        return int(pq.version())
    except Exception:
        return 0
