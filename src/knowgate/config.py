import base64
import ipaddress
import json
import logging
import os
import re
from collections.abc import Callable, Iterable, Mapping
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import (
    AliasChoices,
    Field,
    SecretStr,
    TypeAdapter,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

UsageRate = Annotated[float, Field(ge=0, le=1_000_000, allow_inf_nan=False, strict=True)]

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_PROJECT_ENV_FILE = _PROJECT_ROOT / ".env"

# 인스턴스 프로필(.env.personal, .env.company 등)을 지정하는 환경변수.
# 프로젝트 .env(공용 비밀값) 뒤에 로드되어 같은 키를 덮어쓴다. 실제 환경변수가 항상 최우선이다.
ENV_FILE_VAR = "KNOWGATE_ENV_FILE"

# 실행 러너 결정 증표 서명 키의 최소 길이(tasks/decision.py의 MIN_KEY_BYTES와 같다)와 킬 스위치 이름 형식(tasks/policy.py의 IDENTIFIER).
EXECUTION_SIGNING_KEY_MIN_BYTES = 32
_KILL_SWITCH_NAME = re.compile(r"[a-z0-9][a-z0-9_.:-]*")


class ExecutionConfigError(RuntimeError):
    """실행 러너 설정이 잘못됐다. pydantic 검증 오류는 입력값을 그대로 보여 주므로 서명 키 문제는 이 예외로 알린다."""


class AgentNhiConfigError(RuntimeError):
    """rustsso NHI 읽기 실험 설정이 잘못됐다. 문구는 고정이며 설정값(특히 리소스 서버 비밀값)을 싣지 않는다."""


# rustsso 신원 표(agent_nhi_subject_map_json)의 한 줄이 가져야 하는 필드. 다른 필드는 받지 않는다.
_AGENT_NHI_SUBJECT_KEYS = frozenset({"iss", "client_id", "sub", "tenant_id", "workspace_id", "principal_id"})
_AGENT_NHI_REQUIRED = (
    "agent_nhi_introspection_url", "agent_nhi_resource_secret", "agent_nhi_expected_issuer",
    "agent_nhi_expected_audience", "agent_nhi_allowed_tenants", "agent_nhi_bound_workspace", "agent_nhi_subject_map_json",
)


# auth-rls 블럭의 규칙과 같은 값이다. 이 모듈은 그 블럭을 읽지 않으므로 따로 적고, tests/test_wave51f_config_cycle.py가 대조한다.
_AGENT_NHI_ADMIN_REALM = "admin"
_AGENT_NHI_KINDS = frozenset({"m2m_client", "workload_oidc", "ai_agent"})
_AGENT_NHI_MCP_SCOPES = frozenset({"kg:tasks:read"})
_AGENT_NHI_GRANT_KEYS = frozenset({"principal_id", "nhi_kind", "project", "scopes"})
_AGENT_NHI_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{1,15}")

# 검증한 값을 auth-rls의 타입으로 바꾸는 함수 둘. NHI 경로를 거는 api/agent_read.py가 등록한다.
_agent_nhi_builders: tuple[Callable[..., Any], Callable[[object, Iterable[Any]], Mapping[str, Any]]] | None = None


def register_agent_nhi_builders(
    auth_config: Callable[..., Any], mcp_grants: Callable[[object, Iterable[Any]], Mapping[str, Any]]
) -> None:
    """`Settings.agent_nhi_*_config()`가 쓸 조립 함수를 등록한다. 기동 검사는 등록과 무관하게 `Settings`를 만들 때 끝난다."""
    global _agent_nhi_builders
    _agent_nhi_builders = (auth_config, mcp_grants)


def _nhi_alias(name: str) -> AliasChoices:
    return AliasChoices(name, f"knowgate_{name}")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(_PROJECT_ENV_FILE, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # 배포 모드: local(개발 PC·단일 사용자, 기존 동작) | server(팀 공유 서버).
    # server 모드는 기동 시 knowgate.security.validate_runtime_settings가 token 인증·DB 보안 설정을 강제한다.
    knowgate_deployment: Literal["local", "server"] = "local"

    # 저장소: 대소문자·공백은 정규화하고 그 밖의 값은 거부한다(오타가 조용히 메모리 저장소로 바뀌지 않게)
    knowgate_storage_backend: Literal["memory", "postgres"] = "memory"
    knowgate_database_url: str = "postgresql://knowgate_app:knowgate_app@localhost:5439/knowgate"
    # PostgreSQL 연결 풀 최대 크기 (Supabase 무료 플랜 등 연결 수 제한 대비)
    knowgate_db_pool_max: int = Field(default=5, ge=1)

    # 3개 AI 포트 독립 선택 (모델 교체 시 코드 변경 0)
    knowgate_embed_provider: str = "deterministic"   # deterministic | gemini
    knowgate_rerank_provider: str = "deterministic"  # deterministic
    knowgate_chat_provider: str = "deterministic"    # deterministic | gemini | openai_compat | claude_cli | agy_cli

    # Gemini API
    gemini_api_key: str = ""
    gemini_chat_model: str = "gemini-3.8-flash"
    gemini_embed_model: str = "gemini-embedding-001"
    gemini_embed_dim: int = 768
    # 검색 최적화 taskType(질의 RETRIEVAL_QUERY / 문서 RETRIEVAL_DOCUMENT). 바꾸면 임베딩 공간이 달라져 재색인 필요
    gemini_embed_task_types: bool = True

    # OpenAI-Compatible (OpenAI / OpenRouter / vLLM / Ollama)
    openai_api_key: str = ""
    openai_chat_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"

    # Local CLI Adapters (Claude Code CLI / Antigravity CLI)
    claude_cli_bin: str = "claude"
    claude_cli_model: str = ""
    agy_cli_bin: str = "agy"
    agy_cli_model: str = ""

    # Pure TypeSafe Jev System One API (OMP·커스텀 분류 프리셋 비의존)
    jev_api_key: str = ""
    typesafe_api_key: str = ""  # JEV_API_KEY 미설정 시 TYPESAFE_API_KEY 폴백 지원
    jev_api_url: str = "https://api.typesafe.ai/v1/systemone"
    jev_model: str = "jev-latest"
    jev_timeout: float = 5.0
    # Jev 분류 프로필: company(사내 엔지니어링 기본) | personal(개인 세컨드브레인 워크스페이스·유형 라우팅)
    knowgate_jev_profile: Literal["company", "personal"] = "company"
    # 개인 세컨드브레인 다중 워크스페이스 통합 검색/자동 라우팅 허용 목록(쉼표 구분)
    knowgate_personal_workspaces: str = "main,family,personal,ops"

    knowgate_rerank_threshold: float = 0.28
    knowgate_top_k: int = 5
    knowgate_auto_seed: bool = True

    # 인증 경계 (Fail-Closed 기본값: token)
    # - token: 프로덕션 기본값. Authorization Bearer 토큰에 바인딩된 user/roles/tenant만 신뢰(X-Demo-* 무시)
    # - demo: 로컬 개발/테스트 전용. 명시적으로 설정했을 때만 X-Demo-* 헤더 허용
    knowgate_authz_mode: Literal["token_roles", "membership"] = "token_roles"
    knowgate_auth_mode: Literal["token", "demo"] = "token"
    knowgate_api_tokens: str = "{}"  # JSON: {"<token>": {"user_id":"...","roles":[...],"tenant_id":"default"}}

    # HTTP /mcp가 허용하는 브라우저 Origin 목록(쉼표 구분, 정확히 일치).
    # Origin 헤더가 있는 요청은 이 목록에 있어야 하며(DNS rebinding 방어), 빈 값이면 Origin을 보낸 요청을 모두 거부한다.
    # Origin을 보내지 않는 CLI·IDE MCP 클라이언트에는 영향이 없다.
    knowgate_mcp_allowed_origins: str = ""

    # 인스턴스 신원 기본값 (CLI sync/status, stdio MCP에 적용)
    # - 개인 값은 코드에 두지 않고 인스턴스 프로필(KNOWGATE_ENV_FILE)이나 MCP env로 주입한다.
    # - 기본값은 데모 시드(eng_ops) 시나리오와 같다. 설정하지 않으면 기존 동작과 동일하다.
    # - token 모드에서는 토큰에 묶인 user/roles/tenant가 이 값보다 항상 우선한다.
    knowgate_default_tenant: str = "default"
    knowgate_default_workspace: str = "eng-ops"
    knowgate_default_user: str = "dev_minsu"  # sync 문서 소유자 = MCP 질의자
    knowgate_default_roles: str = "dev_general"  # MCP 질의자 역할 (쉼표 구분, 빈 값 허용)

    # 이메일 인증 로그인 (기본 꺼짐: 기존 정적 토큰 동작 그대로)
    # 켜면 GET /login에서 허용 도메인 이메일로 6자리 코드를 받아 개인 API 토큰(kg_...)을 발급한다.
    # 발급 토큰은 정적 토큰(KNOWGATE_API_TOKENS)과 같은 Authorization: Bearer 헤더로 쓴다.
    knowgate_auth_email_enabled: bool = False
    # Web 평가는 로그인 계정을 사용한다. 이 이메일만 회사 전체 기록을 검토할 수 있다.
    knowgate_evaluation_enabled: bool = False
    knowgate_evaluation_admin_emails: str = ""
    # 허용 도메인(쉼표 구분). 정확히 일치·대소문자 무시, 하위 도메인은 따로 적어야 허용된다.
    knowgate_auth_email_domains: str = ""
    knowgate_auth_token_ttl_days: int = Field(default=90, ge=1, le=365)
    knowgate_auth_code_ttl_minutes: int = Field(default=10, ge=1, le=60)
    knowgate_auth_code_max_attempts: int = Field(default=5, ge=1, le=20)
    knowgate_auth_rate_per_email_hour: int = Field(default=5, ge=1, le=1000)
    knowgate_auth_rate_per_ip_hour: int = Field(default=20, ge=1, le=100000)
    # 코드 대입 방어. 검증 실패가 IP별·인스턴스 전체 시간당 상한을 넘으면 검증을 잠시 429로 거부한다.
    # 인스턴스 전체 시간당 코드 발급(메일 발송) 상한을 넘으면 조용히 보내지 않는다(응답은 같은 202).
    knowgate_auth_verify_failures_per_ip_hour: int = Field(default=20, ge=1, le=100000)
    knowgate_auth_global_verify_failures_per_hour: int = Field(default=50, ge=1, le=100000)
    knowgate_auth_global_codes_per_hour: int = Field(default=100, ge=1, le=100000)
    # 발급 토큰 역할(쉼표 구분). 비우면 KNOWGATE_DEFAULT_ROLES. 토큰 tenant는 KNOWGATE_DEFAULT_TENANT.
    knowgate_auth_token_roles: str = ""
    # 코드·토큰 HMAC 서버 비밀값(server 모드 32자 이상). 바꾸면 이미 발급한 토큰과 진행 중 코드가 모두 무효가 된다.
    knowgate_auth_pepper: SecretStr = SecretStr("")
    # 로그인 화면의 MCP 연결 명령에 쓰는 외부 주소(예: https://knowgate.example.com). server 모드는 https 필수.
    knowgate_public_base_url: str = ""
    # 로그인 화면이 생성하는 MCP 클라이언트 등록 이름.
    knowgate_mcp_server_name: str = Field(default="knowgate", pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

    # 인증 코드 메일 발송 SMTP (TLS 필수: starttls 또는 ssl, 서버 인증서 검증)
    knowgate_smtp_host: str = ""
    knowgate_smtp_port: int = Field(default=587, ge=1, le=65535)
    knowgate_smtp_security: Literal["starttls", "ssl"] = "starttls"
    knowgate_smtp_username: str = ""
    knowgate_smtp_password: SecretStr = SecretStr("")
    knowgate_smtp_from: str = ""
    knowgate_smtp_from_name: str = "KnowGate"
    knowgate_smtp_timeout: float = Field(default=20.0, gt=0, le=120)

    # Personal Task Hub (Jira Cloud REST v3 백엔드, 기본 꺼짐: 회사 인스턴스에 노출되지 않음)
    knowgate_task_hub_enabled: bool = False
    knowgate_jira_base_url: str = ""
    knowgate_jira_email: str = ""
    knowgate_jira_api_token: SecretStr = SecretStr("")
    knowgate_jira_default_project: str = "HUB"
    # complete_task가 만든 후속 이슈를 원래 이슈와 잇는 Jira 링크 유형 이름. 비우면 연결하지 않는다.
    knowgate_jira_followup_link_type: str = "Relates"
    # 선택적 영역(area) → Jira 단일 선택 커스텀 필드 매핑(예: customfield_10050 + '{"work-meta":"Work","oss":"Personal"}')
    knowgate_jira_area_field_id: str = ""
    knowgate_jira_area_field_map: str = ""
    knowgate_jira_timeout: float = Field(default=15.0, gt=0, le=60)
    knowgate_task_hub_record_to_knowledge: bool = True

    # Personal Second Brain MCP 쓰기 도구(save_memory, 기본 꺼짐: 회사 인스턴스에 노출되지 않음)
    knowgate_memory_write_enabled: bool = False
    # 선택적 GitHub Contents API write-through (read-only 컨테이너에서도 SSoT GitHub 저장소에 동시 기록)
    knowgate_memory_github_token: SecretStr = SecretStr("")
    knowgate_memory_github_repos: str = "{}"  # JSON: {"main": "owner/repo", "family": "owner/repo"}
    knowgate_memory_github_branch: str = "main"
    knowgate_memory_github_timeout: float = Field(default=15.0, gt=0, le=60)

    # Personal Status Dashboard (/status, /status/api — 기본 꺼짐: 회사 인스턴스 미노출)
    knowgate_status_page_enabled: bool = False
    knowgate_incidents_enabled: bool = False
    knowgate_sentry_dsn: SecretStr = SecretStr("")
    knowgate_discord_webhook: SecretStr = SecretStr("")
    # 공급자/모델 → 입력·출력 100만 토큰당 USD. 미설정 시 비용은 미상이다.
    knowgate_usage_rates: dict[str, tuple[UsageRate, UsageRate]] = Field(default_factory=dict)
    # 월 한도(원)를 지키는 유료 호출의 환율. 기본값이 없으며, 미설정이면 그 호출을 거부한다.
    knowgate_krw_per_usd: Decimal | None = Field(default=None, gt=0, allow_inf_nan=False)
    knowgate_weekly_owner: str = ""
    knowgate_weekly_tenant: str = ""
    knowgate_weekly_writers: dict[str, str] = Field(default_factory=dict)
    knowgate_weekly_aliases: dict[str, str] = Field(default_factory=dict)

    # 기기별 전용 수집 키의 SHA-256. 평문 키와 테넌트는 요청 본문에서 받지 않는다.
    knowgate_orchestration_devices: dict[str, str] = Field(default_factory=dict)
    # 일반 입력, 캐시 읽기, 캐시 쓰기, 출력 순 (USD/1M)
    knowgate_orchestration_rates: dict[str, tuple[UsageRate, UsageRate, UsageRate, UsageRate]] = Field(default_factory=dict)
    knowgate_status_cf_access_team_domain: str = ""  # 예: example.cloudflareaccess.com
    knowgate_status_cf_access_aud: str = ""          # Cloudflare Access Application AUD 태그
    knowgate_status_allowed_emails: str = ""         # 쉼표 구분 허용 Google 이메일 목록
    # 선택적 전역 지침 현황. 설정이 잘못된 경우에도 다른 상태 기능은 유지한다.
    knowgate_ai_rules_enabled: bool = False
    knowgate_ai_rules_devices: str = ""  # 기기명 → 별도 보고 키의 SHA-256 (JSON)
    knowgate_ai_rules_publishers: str = ""  # 여러 기기를 대조할 수 있는 보고자 이름 (쉼표 구분)
    # 선택적 요구와 결정 기록. 둘 다 문자열로 받아 잘못된 값이 서버 기동을 막지 않게 한다.
    knowgate_project_log_owner: str = ""  # 볼 수 있는 이메일 하나
    knowgate_project_log_projects: str = ""  # 프로젝트 이름 → 화면에 보일 이름 (JSON)
    knowgate_deployed_commit: str = ""
    knowgate_deployed_commit_file: str = "/app/DEPLOYED_COMMIT"

    # Opt-in Slack / Microsoft Teams 챗봇 어댑터 (기본 꺼짐: 미설정 시 404 fail-closed)
    knowgate_slack_bot_enabled: bool = False
    knowgate_slack_signing_secret: SecretStr = SecretStr("")
    knowgate_slack_bot_token: SecretStr = SecretStr("")
    knowgate_slack_api_base_url: str = "https://slack.com/api"
    knowgate_slack_user_roles_json: str = "{}"  # JSON: {"U123" or "user@co.com": ["ops_oncall"] or {"user_id": "...", "roles": [...]}}
    knowgate_slack_default_roles: str = "dev_general"
    knowgate_slack_workspace_id: str = ""

    knowgate_teams_bot_enabled: bool = False
    knowgate_teams_app_id: str = ""
    knowgate_teams_jwks_url: str = "https://login.botframework.com/v1/.well-known/keys"
    knowgate_teams_issuer: str = "https://api.botframework.com"
    knowgate_teams_user_roles_json: str = "{}"
    knowgate_teams_default_roles: str = "dev_general"
    knowgate_teams_workspace_id: str = ""

    # Opt-in MIT 무료 OIDC / SSO (Google Workspace · Okta · Microsoft Entra ID · 표준 OIDC, 기본 꺼짐: 404 fail-closed)
    knowgate_auth_oidc_enabled: bool = False
    knowgate_auth_oidc_provider_name: str = "SSO"
    knowgate_auth_oidc_issuer: str = ""  # 예: https://accounts.google.com 또는 https://your-org.okta.com/oauth2/default
    knowgate_auth_oidc_client_id: str = ""
    knowgate_auth_oidc_client_secret: SecretStr = SecretStr("")
    knowgate_auth_oidc_redirect_uri: str = ""  # 비우면 KNOWGATE_PUBLIC_BASE_URL + /auth/oidc/callback
    knowgate_auth_oidc_scopes: str = "openid email profile"
    knowgate_auth_oidc_groups_claim: str = "groups"
    knowgate_auth_oidc_group_roles_json: str = "{}"  # JSON: {"eng-oncall": ["ops_oncall"], "engineering": ["dev_general"]}
    knowgate_auth_oidc_authorize_url: str = ""  # 선택: 비우면 OIDC Discovery로 자동 조회
    knowgate_auth_oidc_token_url: str = ""
    knowgate_auth_oidc_jwks_url: str = ""

    # Opt-in RustSSO 읽기 전용 콘솔(api/rustsso_console.py, 기본 꺼짐). 값이 틀려도 기동은 막지 않고 이 라우트만 꺼진다.
    # 상태 페이지(KNOWGATE_STATUS_PAGE_ENABLED와 Cloudflare Access 설정)와 PostgreSQL이 함께 있어야 열린다.
    # 콜백은 KNOWGATE_PUBLIC_BASE_URL + /auth/oidc/callback이다.
    knowgate_rustsso_console_enabled: bool = False
    knowgate_rustsso_issuer: str = ""
    knowgate_rustsso_client_id: str = ""
    # JSON 배열이고 한 줄은 {"iss","sub","tenant_id","user_id","local_email","permissions","version"}이다.
    knowgate_rustsso_subject_map_json: str = "[]"

    # Opt-in Fail-Closed MCP OAuth 2.1 Authorization (RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707)
    # 기본 꺼짐: 미설정·설정 미비 시 모든 /.well-known/oauth-* 및 /oauth/* 경로는 HTTP 404 Fail-Closed 유지
    knowgate_mcp_oauth_enabled: bool = False
    knowgate_mcp_oauth_issuer: str = ""  # 비우면 KNOWGATE_PUBLIC_BASE_URL 사용 (server 모드 https 필수)
    knowgate_mcp_oauth_signing_secret: SecretStr = SecretStr("")  # access/refresh JWT 및 CSRF 쿠키 서명 비밀값(server 모드 32자 이상)
    knowgate_mcp_oauth_client_id: str = ""  # 단일 사전 등록 클라이언트 ID (선택: clients_json과 병행 가능)
    knowgate_mcp_oauth_client_secret: SecretStr = SecretStr("")
    knowgate_mcp_oauth_allowed_redirect_uris: str = ""  # 쉼표 구분 정확 일치 redirect_uri 허용 목록
    knowgate_mcp_oauth_clients_json: str = ""  # 다중 클라이언트 JSON(객체 또는 배열)
    knowgate_mcp_oauth_scopes: str = "mcp:read mcp:write"  # 공백/쉼표 구분 지원 스코프 목록
    knowgate_mcp_oauth_code_ttl_seconds: int = Field(default=120, ge=30, le=600)
    knowgate_mcp_oauth_access_token_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    knowgate_mcp_oauth_refresh_token_ttl_seconds: int = Field(default=2592000, ge=300, le=31536000)

    # Opt-in Fail-Closed Bitwarden Credential Approval Relay (/approvals — 기본 꺼짐: 404 fail-closed)
    # Zero-secret invariant: 서버는 비밀번호·토큰·Bitwarden 세션을 저장·로그하지 않고 승인 메타데이터만 중계한다.
    approval_inbox_enabled: bool = False
    approval_owner_email: str = ""
    approval_owner_user: str = ""
    approval_owner_tenant: str = ""
    approval_enrollment: bool = False
    approval_passkey_pin: str = ""
    approval_mobile_sha256: SecretStr = SecretStr("")
    approval_vapid_private: SecretStr = SecretStr("")
    approval_vapid_subject: str = ""

    knowgate_approval_relay_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("knowgate_approval_relay_enabled", "approval_relay_enabled"),
    )
    resend_api_key: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices("resend_api_key", "knowgate_resend_api_key"),
    )
    approval_from_email: str = Field(
        default="",
        validation_alias=AliasChoices("approval_from_email", "knowgate_approval_from_email"),
    )
    approval_to_email: str = Field(
        default="",
        validation_alias=AliasChoices("approval_to_email", "knowgate_approval_to_email"),
    )
    approval_public_base_url: str = Field(
        default="",
        validation_alias=AliasChoices("approval_public_base_url", "knowgate_approval_public_base_url"),
    )
    approval_enable_expo_push: bool = Field(
        default=False,
        validation_alias=AliasChoices("approval_enable_expo_push", "knowgate_approval_enable_expo_push"),
    )
    approval_token_pepper: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices("approval_token_pepper", "knowgate_approval_token_pepper"),
    )
    approval_allowed_users: str = Field(
        default="",
        validation_alias=AliasChoices("approval_allowed_users", "knowgate_approval_allowed_users"),
    )

    # Opt-in 격리 실행 러너(tasks/runner.py — 기본 off: 설정하지 않으면 기존 동작 그대로)
    # - off: 러너 없음 | observe: 계획·정책·증거를 평가해 관찰만 하고 아무것도 쓰지 않음 | enforce: 전체 게이트 적용(PostgreSQL 필요)
    execution_mode: Literal["off", "observe", "enforce"] = Field(
        default="off", validation_alias=AliasChoices("execution_mode", "knowgate_execution_mode"),
    )
    # 결정 증표(HITL 승인) HMAC 서명 키. 32바이트 이상이며 enforce에서는 필수다. 기본값은 없고 환경에서만 읽는다.
    # 'hex:<16진수>' 또는 'base64:<값>'이면 디코드하고, 접두사가 없으면 UTF-8 바이트 그대로 쓴다.
    execution_signing_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("execution_signing_key", "knowgate_execution_signing_key"),
    )
    # 즉시 거부할 정책 액션 이름(쉼표 구분 또는 JSON 배열, 예: deploy,payment). 러너를 통째로 멈추려면 execution_mode=off.
    # 값은 항상 tuple[str, ...]이다. 타입을 Any로 둔 것은 환경변수를 설정 소스가 미리 JSON으로 풀지 않게 하려는 것이다:
    # 풀린 null은 "설정하지 않음"으로 버려져, 명시한 null이 스위치 없는 기동이 된다.
    execution_policy_kill_switches: Any = Field(
        default=(), validation_alias=AliasChoices("execution_policy_kill_switches", "knowgate_execution_policy_kill_switches"),
    )
    # Opt-in 실행 사이클(tasks/cycle.py — 기본 꺼짐: 러너, 상태 화면, 승인함, MCP가 기존 동작 그대로).
    # 켜려면 execution_mode=enforce, Task Hub, 041까지 적용한 PostgreSQL이 모두 필요하고 하나라도 없으면 기동을 거부한다.
    execution_cycle_enabled: bool = Field(
        default=False, validation_alias=AliasChoices("execution_cycle_enabled", "knowgate_execution_cycle_enabled"),
    )

    # Opt-in 자가개선 루프(improve/loop.py, `knowgate improve --once` — 기본 off: DB를 읽지도 쓰지도 않음)
    # - observe: 신호와 오프라인 게이트를 읽기 전용으로 평가 | propose: 후보를 저장·검증해 소유자 승인 대기까지만 진행
    # propose는 소유자가 DB의 테넌트 스위치(improvement_control_state)도 켜야 동작한다. 자동 적용은 어떤 값에서도 없다.
    improvement_mode: Literal["off", "observe", "propose"] = Field(
        default="off", validation_alias=AliasChoices("improvement_mode", "knowgate_improvement_mode"),
    )

    # Opt-in 지식 대사(기본 off: DB를 읽지도 쓰지도 않고 승인함 /api/v1/metabolism/*은 404)
    # - observe와 propose 모두 문서를 저장·보관·재검증할 때 원장(knowledge_events, knowledge_bodies)에 기록한다(postgres 전용).
    #   메모와 업로드는 원문도 남긴다. purge-archived는 원장에 은퇴를 기록한 문서만 지운다.
    # - 1차 가지치기(metabolism/pruner.py, `knowgate metabolism`)는 어떤 값에서도 읽기 전용이고 유료 호출이 없다.
    # - 승인함(metabolism/web.py): observe는 조회와 되돌리기만, propose는 소유자가 승인한 묶음 적용까지. 자동 적용은 없다.
    metabolism_mode: Literal["off", "observe", "propose"] = Field(
        default="off", validation_alias=AliasChoices("metabolism_mode", "knowgate_metabolism_mode"),
    )

    # Opt-in 자가회복(`knowgate heal`, 기본 off: DB에 접속하지 않는다). observe는 읽기만 하고,
    # heal은 --apply를 준 실행에서만 고친다. 예약 격리는 metabolism_mode=propose일 때만 한다.
    healing_mode: Literal["off", "observe", "heal"] = Field(
        default="off", validation_alias=AliasChoices("healing_mode", "knowgate_healing_mode"),
    )

    # Opt-in 격리 rustsso NHI 읽기 실험(api/agent_read.py — 기본 꺼짐: 켜지 않으면 경로가 없고 기존 동작 그대로)
    # 켜면 POST /api/v1/agent-read/list_tasks 하나가 열리고, 아래 값이 하나라도 빠지거나 틀리면 기동을 거부한다.
    agent_nhi_read_enabled: bool = Field(default=False, validation_alias=_nhi_alias("agent_nhi_read_enabled"))
    # rustsso `/oauth2/introspect` 주소. https만 받는다(루프백은 http 허용).
    agent_nhi_introspection_url: str | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_introspection_url"))
    # introspection에 쓰는 리소스 서버 Bearer 비밀값. 기본값은 없고 환경에서만 읽는다. 공백이 있으면 거부한다.
    agent_nhi_resource_secret: SecretStr | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_resource_secret"))
    # 토큰의 iss(`.../realms/<realm>` 꼴)와 aud가 정확히 이 값이어야 한다.
    agent_nhi_expected_issuer: str | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_expected_issuer"))
    agent_nhi_expected_audience: str | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_expected_audience"))
    # 이 경로가 읽을 수 있는 격리 테넌트(쉼표 구분 또는 JSON 배열). 켰는데 비어 있으면 기동을 거부한다.
    # 값은 항상 tuple[str, ...]이다. 타입이 Any인 까닭은 execution_policy_kill_switches와 같다.
    agent_nhi_allowed_tenants: Any = Field(default=(), validation_alias=_nhi_alias("agent_nhi_allowed_tenants"))
    # 이 경로가 여는 단 하나의 워크스페이스. Task Hub는 워크스페이스를 나누지 않으므로, 표의 모든 줄이 이 값이어야 한다.
    agent_nhi_bound_workspace: str | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_bound_workspace"))
    # rustsso 신원 -> KnowGate 신원 표. JSON 배열이고 한 줄은
    # {"iss","client_id","sub","tenant_id","workspace_id","principal_id"}이다. tenant_id는 위 허용 목록에,
    # workspace_id는 위 워크스페이스와 같아야 한다.
    agent_nhi_subject_map_json: str | None = Field(default=None, validation_alias=_nhi_alias("agent_nhi_subject_map_json"))
    # 0보다 크고 10 이하인 초. 범위 검사는 아래 검증기가 한다(pydantic 오류 대신 AgentNhiConfigError로 알린다).
    agent_nhi_introspect_timeout_seconds: float = Field(
        default=3.0, validation_alias=_nhi_alias("agent_nhi_introspect_timeout_seconds"),
    )
    # Opt-in 읽기 전용 MCP 경로 POST /mcp/nhi(api/agent_mcp_read.py — 기본 꺼짐). 위 공통 값을 함께 쓰지만
    # agent_nhi_read_enabled와는 따로 켠다.
    agent_nhi_mcp_read_enabled: bool = Field(default=False, validation_alias=_nhi_alias("agent_nhi_mcp_read_enabled"))
    # 로컬 권한 표. JSON 배열이고 한 줄은 {"principal_id","nhi_kind","project","scopes"}이다. 켰는데 비어 있으면 기동을 거부한다.
    agent_nhi_mcp_grants_json: str = Field(default="[]", validation_alias=_nhi_alias("agent_nhi_mcp_grants_json"))
    # 위 표의 이전 이름. 둘 다 설정했는데 값이 다르면 기동을 거부한다.
    agent_nhi_grants_json: str = Field(default="[]", validation_alias=_nhi_alias("agent_nhi_grants_json"))
    # 쓰기 경로는 아직 없다. 켜면 기동을 거부한다.
    agent_nhi_mcp_write_enabled: bool = Field(default=False, validation_alias=_nhi_alias("agent_nhi_mcp_write_enabled"))

    @field_validator("knowgate_rustsso_console_enabled", mode="before")
    @classmethod
    def _parse_rustsso_enabled(cls, v: object) -> bool:
        # 이 스위치의 오타가 기존 로그인까지 멈추지 않게, 읽을 수 없는 값은 꺼짐으로 본다.
        try:
            return TypeAdapter(bool).validate_python(v)
        except ValueError:
            logger.warning("KNOWGATE_RUSTSSO_CONSOLE_ENABLED is not a boolean; the RustSSO console stays disabled")
            return False

    @field_validator("knowgate_krw_per_usd", mode="before")
    @classmethod
    def _refuse_bool_krw_per_usd(cls, v: object) -> object:
        if isinstance(v, bool):  # True는 1원으로 읽힌다
            raise ValueError("KNOWGATE_KRW_PER_USD must be a number")  # noqa: TRY004 - pydantic은 ValueError만 검증 오류로 바꾼다
        return v

    @field_validator("metabolism_mode", "healing_mode", mode="before")
    @classmethod
    def _normalize_mode(cls, v: object) -> object:
        # metabolism/ledger.py의 resolve_metabolism_mode와 같은 규칙: 빈 값은 off, 모르는 값은 거부
        return (v.strip().lower() or "off") if isinstance(v, str) else v

    @field_validator("agent_nhi_mcp_write_enabled")
    @classmethod
    def _refuse_agent_nhi_writes(cls, v: bool) -> bool:
        if v:
            raise ValueError("AGENT_NHI_MCP_WRITE_ENABLED is not supported: the NHI MCP route is read-only")
        return v

    @field_validator("agent_nhi_introspect_timeout_seconds", mode="before")
    @classmethod
    def _check_agent_nhi_timeout(cls, v: object) -> object:
        number: object = v
        if type(v) is str:
            try:
                number = float(v.strip())
            except ValueError:
                number = None
        # bool·NaN·무한대·0 이하·상한 초과는 모두 여기서 걸린다(NaN은 어떤 비교도 참이 아니다).
        if type(number) not in (int, float) or not 0 < number <= 10:  # type: ignore[operator]
            raise AgentNhiConfigError("AGENT_NHI_INTROSPECT_TIMEOUT_SECONDS must be a number above 0 and at most 10")
        return float(number)  # type: ignore[arg-type]

    @field_validator("agent_nhi_bound_workspace", mode="before")
    @classmethod
    def _check_agent_nhi_workspace(cls, v: object) -> object:
        if v is None or v == "":
            return None  # 설정하지 않은 것이다: 켜져 있으면 아래에서 기동을 거부한다
        if not _is_agent_nhi_name(v):
            raise AgentNhiConfigError("AGENT_NHI_BOUND_WORKSPACE must be one workspace id without whitespace")
        return v

    @field_validator("agent_nhi_resource_secret", mode="before")
    @classmethod
    def _check_agent_nhi_secret(cls, v: object) -> object:
        # 문자열이 아니거나 공백·제어 문자가 섞인 값은 pydantic이 입력값을 보여 주기 전에 여기서 거부한다.
        if v is None or isinstance(v, SecretStr):
            return v
        if type(v) is not str or not all(ch.isprintable() and not ch.isspace() for ch in v):
            raise AgentNhiConfigError("invalid agent_nhi_resource_secret: it must be text without whitespace")
        return v or None  # 빈 값은 설정하지 않은 것이다: 켜져 있으면 아래에서 기동을 거부한다

    @field_validator("agent_nhi_allowed_tenants", mode="before")
    @classmethod
    def _parse_agent_nhi_tenants(cls, v: object) -> object:
        names = v
        if isinstance(v, str) and v.strip().startswith("["):
            try:
                names = json.loads(v)
            except ValueError:
                names = None
        elif isinstance(v, str):
            names = [] if v.strip() == "" else [name.strip() for name in v.split(",")]
        if not isinstance(names, (list, tuple)) or not all(_is_agent_nhi_name(n) for n in names):
            raise AgentNhiConfigError("AGENT_NHI_ALLOWED_TENANTS must list tenant ids with no empty or null item")
        return tuple(dict.fromkeys(names))

    @model_validator(mode="after")
    def _require_agent_nhi_settings(self) -> "Settings":
        # 켜져 있을 때만 검사한다. 꺼져 있으면 나머지 값은 읽지 않는다
        if self.agent_nhi_read_enabled:
            self._agent_nhi_values("AGENT_NHI_READ_ENABLED")
        if self.agent_nhi_mcp_read_enabled:
            values = self._agent_nhi_values("AGENT_NHI_MCP_READ_ENABLED")
            source = self._agent_nhi_grants_source()
            problem = _agent_nhi_grants_problem(getattr(self, source), [row[2] for row in values["identities"].values()])
            if problem:
                raise AgentNhiConfigError(f"invalid {source.upper()}: {problem}")
        return self

    def agent_nhi_auth_config(self) -> Any:
        """rustsso NHI 검증 설정(`AgentAuthConfig`). 꺼져 있으면 None, 켰는데 빠지거나 틀린 값이 있으면 `AgentNhiConfigError`."""
        return self._build_agent_nhi("AGENT_NHI_READ_ENABLED")[0] if self.agent_nhi_read_enabled else None

    def agent_nhi_mcp_read_config(self) -> Any:
        """읽기 전용 MCP 경로의 `(AgentAuthConfig, 권한 표)`. 꺼져 있으면 None, 틀린 값이 있으면 `AgentNhiConfigError`."""
        if not self.agent_nhi_mcp_read_enabled:
            return None
        config, build_grants = self._build_agent_nhi("AGENT_NHI_MCP_READ_ENABLED")
        source = self._agent_nhi_grants_source()
        try:
            return config, build_grants(getattr(self, source), config.principals.values())
        except ValueError as exc:  # 문구는 고정이며 설정값을 싣지 않는다
            reason = str(exc)
        raise AgentNhiConfigError(f"invalid {source.upper()}: {reason}")

    def _build_agent_nhi(self, switch: str) -> tuple[Any, Callable[..., Any]]:
        """검증 설정과 권한 표 조립 함수. auth-rls의 타입이 같은 값을 만들면서 한 번 더 검사한다."""
        values = self._agent_nhi_values(switch)
        if _agent_nhi_builders is None:
            raise AgentNhiConfigError(f"{switch} is set but no NHI builder is registered (knowgate.api.agent_read)")
        build_config, build_grants = _agent_nhi_builders
        try:
            return build_config(**values), build_grants
        except ValueError as exc:  # AgentAuthConfig의 문구는 고정이며 설정값을 싣지 않는다
            reason = str(exc)
        raise AgentNhiConfigError(f"invalid agent NHI settings: {reason}")

    def _agent_nhi_grants_source(self) -> str:
        """권한 표를 읽을 설정 이름. 두 이름의 값이 다르면 거부한다."""
        names = [
            name for name in ("agent_nhi_mcp_grants_json", "agent_nhi_grants_json")
            if name in self.model_fields_set and getattr(self, name).strip()
        ]
        if len({getattr(self, name) for name in names}) > 1:
            raise AgentNhiConfigError("AGENT_NHI_MCP_GRANTS_JSON and AGENT_NHI_GRANTS_JSON are both set and differ; keep the first")
        return names[0] if names else "agent_nhi_mcp_grants_json"

    def _agent_nhi_values(self, switch: str) -> dict[str, Any]:
        """두 NHI 경로가 함께 쓰는, 검증을 마친 값. `switch`는 오류 문구에 쓸 스위치 이름이다."""
        missing = [name.upper() for name in _AGENT_NHI_REQUIRED if not getattr(self, name)]
        if missing:
            raise AgentNhiConfigError(f"{switch} requires " + ", ".join(missing))
        issuer, url = str(self.agent_nhi_expected_issuer), str(self.agent_nhi_introspection_url)
        if not _is_agent_nhi_url(issuer) or not _is_agent_nhi_url(url):
            raise AgentNhiConfigError(
                "AGENT_NHI_EXPECTED_ISSUER and AGENT_NHI_INTROSPECTION_URL must be https URLs (http only on loopback)"
                " with a valid host and no credentials, query or fragment"
            )
        identities = _agent_nhi_identities(
            self.agent_nhi_subject_map_json, issuer, self.agent_nhi_allowed_tenants, str(self.agent_nhi_bound_workspace)
        )
        realm, audience = issuer.rpartition("/realms/")[2], str(self.agent_nhi_expected_audience)
        secret = self.agent_nhi_resource_secret.get_secret_value() if self.agent_nhi_resource_secret else ""
        problem = ""
        if not all(_is_clean_text(name) for name in (realm, audience)) or realm == _AGENT_NHI_ADMIN_REALM:
            problem = "issuer, realm, audience and admin_realm must be non-empty text, with distinct realms"
        elif not issuer.endswith(f"/realms/{realm}"):
            problem = "issuer must be the issuer of the configured realm"
        elif not _is_clean_text(secret):
            problem = "resource_secret must be non-empty text without whitespace"
        elif not all(_is_clean_text(client_id) for _, client_id, _ in identities):
            problem = "principals must map (iss, client_id, sub) to an AgentPrincipal"
        elif len(set(identities.values())) != len(identities):
            problem = "two rustsso identities must not map to the same KnowGate principal"
        if problem:
            raise AgentNhiConfigError(f"invalid agent NHI settings: {problem}")
        return {
            "introspection_url": url, "issuer": issuer, "realm": realm, "audience": audience, "resource_secret": secret,
            "identities": identities, "timeout_seconds": self.agent_nhi_introspect_timeout_seconds,
        }

    @field_validator("execution_policy_kill_switches", mode="before")
    @classmethod
    def _parse_kill_switches(cls, v: object) -> object:
        # 빈 문자열과 빈 목록만 "스위치 없음"이다. null·none, 빈 조각("a,", ","), 문자열이 아닌 항목은 버리지 않고 거부한다.
        names = v
        if isinstance(v, str) and v.strip().startswith("["):
            try:
                names = json.loads(v)
            except ValueError:
                names = None
        elif isinstance(v, str):
            names = [] if v == "" else [name.strip() for name in v.split(",")]
        if not isinstance(names, (list, tuple)) or not all(
            isinstance(n, str) and _KILL_SWITCH_NAME.fullmatch(n) and n not in ("null", "none") for n in names
        ):
            raise ExecutionConfigError("EXECUTION_POLICY_KILL_SWITCHES must list policy action names (a-z, 0-9, _ . : -) with no empty item")
        return tuple(dict.fromkeys(names))

    @field_validator("execution_signing_key", mode="before")
    @classmethod
    def _check_signing_key(cls, v: object) -> object:
        if v is not None and not isinstance(v, SecretStr):
            _signing_key_bytes(v)  # 문자열이 아니거나 짧은 값은 pydantic이 입력값을 보여 주기 전에 여기서 거부한다
        return v

    @model_validator(mode="after")
    def _require_execution_signing_key(self) -> "Settings":
        if self.execution_signing_key is None and self.execution_mode == "enforce":
            raise ExecutionConfigError("EXECUTION_MODE=enforce requires EXECUTION_SIGNING_KEY")
        if self.execution_cycle_enabled and self.execution_mode != "enforce":
            raise ExecutionConfigError("EXECUTION_CYCLE_ENABLED=true requires EXECUTION_MODE=enforce")
        return self

    def execution_signing_key_bytes(self) -> bytes | None:
        """서명 키의 바이트. 설정하지 않았으면 None."""
        key = self.execution_signing_key
        return None if key is None else _signing_key_bytes(key.get_secret_value())

    @field_validator(
        "knowgate_authz_mode",
        "knowgate_auth_mode",
        "knowgate_deployment",
        "knowgate_smtp_security",
        "knowgate_storage_backend",
        "knowgate_jev_profile",
        "execution_mode",
        "improvement_mode",
        mode="before",
    )
    @classmethod
    def _normalize_modes(cls, v: object) -> object:
        if isinstance(v, str):
            return v.strip().lower()
        return v

    @field_validator(
        "knowgate_default_tenant",
        "knowgate_default_workspace",
        "knowgate_default_user",
        mode="before",
    )
    @classmethod
    def _require_identity_value(cls, v: object) -> object:
        if isinstance(v, str):
            v = v.strip()
            if not v:
                raise ValueError("identity default must be a non-empty string")
        return v

    @field_validator("knowgate_default_roles", mode="before")
    @classmethod
    def _normalize_roles(cls, v: object) -> object:
        if isinstance(v, str):
            return ",".join(r.strip() for r in v.split(",") if r.strip())
        return v

    @field_validator("knowgate_auth_token_roles", mode="before")
    @classmethod
    def _normalize_token_roles(cls, v: object) -> object:
        if isinstance(v, str):
            return ",".join(r.strip() for r in v.split(",") if r.strip())
        return v

    def default_roles_list(self) -> list[str]:
        return [r for r in self.knowgate_default_roles.split(",") if r]

    def personal_workspaces_list(self) -> list[str]:
        seen: list[str] = []
        for raw in self.knowgate_personal_workspaces.split(","):
            ws = raw.strip()
            if ws and ws not in seen:
                seen.append(ws)
        return seen or [self.knowgate_default_workspace]

    def auth_token_roles_list(self) -> list[str]:
        """이메일 인증으로 발급하는 토큰의 역할(비어 있으면 KNOWGATE_DEFAULT_ROLES)."""
        roles = [r for r in self.knowgate_auth_token_roles.split(",") if r]
        return roles or self.default_roles_list()

    def mcp_allowed_origins_list(self) -> list[str]:
        return [o for o in (normalize_origin(x) for x in self.knowgate_mcp_allowed_origins.split(",")) if o]


def _signing_key_bytes(raw: object) -> bytes:
    """서명 키 설정값의 바이트. 어떤 오류에도 값 자체는 문구·인자·원인 예외에 넣지 않는다."""
    key = b""
    if type(raw) is str:
        text = raw.strip()
        try:
            key = bytes.fromhex(text[4:]) if text.startswith("hex:") else (
                base64.b64decode(text[7:], validate=True) if text.startswith("base64:") else text.encode("utf-8")
            )
        except ValueError:  # binascii.Error도 ValueError다
            key = b""
    if len(key) < EXECUTION_SIGNING_KEY_MIN_BYTES:
        raise ExecutionConfigError(
            f"invalid execution_signing_key: it must be text of at least {EXECUTION_SIGNING_KEY_MIN_BYTES} bytes (hex: and base64: are decoded)"
        ) from None
    return key


def _is_clean_text(value: object) -> bool:
    """정확히 `str`이고, 비어 있지 않으며, 공백·제어 문자·출력 불가 문자가 없다."""
    return type(value) is str and value != "" and all(ch.isprintable() and not ch.isspace() for ch in value)


def _is_agent_nhi_name(value: object) -> bool:
    """테넌트·워크스페이스 이름: 공백·제어 문자가 없는 글자이고, 비었거나 null·none(대소문자 무관)이 아니다."""
    return _is_clean_text(value) and str(value).lower() not in ("null", "none")


_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")


def _is_agent_nhi_url(value: str) -> bool:
    """자격 증명(빈 것 포함)·쿼리·프래그먼트·공백이 없는 https URL(루프백만 http). 호스트는 IP이거나 RFC 1123 이름이다."""
    try:
        url = urlsplit(value)
        host, extras = url.hostname or "", "@" in url.netloc or url.port == 0
        if len(host) > 253 or not _HOSTNAME.fullmatch(host):  # DNS 이름은 전체 253바이트까지다
            ipaddress.ip_address(host)  # 이름도 IP도 아니면 ValueError다. 파서 오류(원문 포함)와 함께 삼킨다
    except ValueError:
        return False
    clean = value.isascii() and all(ch.isprintable() and not ch.isspace() for ch in value) and "?" not in value and "#" not in value
    return bool(clean and host and not extras) and (url.scheme == "https" or (url.scheme == "http" and host in ("localhost", "127.0.0.1", "::1")))


def _agent_nhi_identities(
    raw: object, issuer: str, tenants: tuple[str, ...], workspace: str
) -> dict[tuple[str, str, str], tuple[str, str, str]]:
    """신원 표 JSON을 `(iss, client_id, sub) -> (tenant, workspace, principal)`로 읽는다. 어긋난 줄이 하나라도 있으면 전체를 거부한다."""
    try:
        entries = json.loads(raw) if type(raw) is str else None
    except (ValueError, RecursionError):
        entries = None
    if type(entries) is not list or not entries:
        raise AgentNhiConfigError("AGENT_NHI_SUBJECT_MAP_JSON must be a non-empty JSON array of subject entries") from None
    identities: dict[tuple[str, str, str], tuple[str, str, str]] = {}
    for entry in entries:
        if type(entry) is not dict or set(entry) != _AGENT_NHI_SUBJECT_KEYS or not all(type(v) is str for v in entry.values()):
            raise AgentNhiConfigError(
                "each AGENT_NHI_SUBJECT_MAP_JSON entry must have exactly the text fields " + ", ".join(sorted(_AGENT_NHI_SUBJECT_KEYS))
            )
        key = (entry["iss"], entry["client_id"], entry["sub"])
        # rustsso NHI 토큰은 client_id가 곧 sub다. 다른 발급자·허용 목록 밖 테넌트·겹치는 신원은 닿을 수 없거나 범위를 넓힌다.
        # Task Hub 하나는 워크스페이스를 나누지 않는다: 두 번째 워크스페이스는 첫 번째의 과제와 선점을 그대로 보게 된다.
        scoped = entry["tenant_id"] in tenants and entry["workspace_id"] == workspace
        if entry["iss"] != issuer or entry["client_id"] != entry["sub"] or not scoped or key in identities:
            raise AgentNhiConfigError(
                "each AGENT_NHI_SUBJECT_MAP_JSON entry must be a distinct NHI (client_id equal to sub) of the expected issuer"
                " mapped to a tenant in AGENT_NHI_ALLOWED_TENANTS and to AGENT_NHI_BOUND_WORKSPACE"
            )
        identity = (entry["tenant_id"], entry["workspace_id"], entry["principal_id"])
        if not all(_is_clean_text(value) for value in identity):
            raise AgentNhiConfigError("invalid agent NHI settings: tenant, workspace and principal ids must be non-empty text")
        identities[key] = identity
    return identities


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _agent_nhi_grants_problem(raw: object, principal_ids: list[str]) -> str | None:
    """권한 표 JSON이 거부되는 까닭. 문제가 없으면 None. 판정과 문구는 `parse_agent_mcp_grants`와 같고 설정값을 싣지 않는다."""
    try:
        entries = json.loads(raw, object_pairs_hook=_unique_object) if type(raw) is str else None
    except (ValueError, RecursionError):
        entries = None
    if type(entries) is not list or not entries:
        return "it must be a non-empty JSON array of grants without duplicate fields"
    granted: set[str] = set()
    for entry in entries:
        if type(entry) is not dict or set(entry) != _AGENT_NHI_GRANT_KEYS:
            return "each grant must have exactly the fields " + ", ".join(sorted(_AGENT_NHI_GRANT_KEYS))
        principal, kind, project, scopes = (entry[key] for key in ("principal_id", "nhi_kind", "project", "scopes"))
        if type(scopes) is not list or not all(type(scope) is str for scope in scopes) or len(set(scopes)) != len(scopes):
            return "scopes must be a JSON array of distinct scope names"
        if not _is_clean_text(principal):
            return "principal_id must be non-empty text without whitespace"
        if type(kind) is not str or kind not in _AGENT_NHI_KINDS:
            return "nhi_kind must be one of " + ", ".join(sorted(_AGENT_NHI_KINDS))
        if type(project) is not str or not _AGENT_NHI_PROJECT.fullmatch(project):
            return "project must be one uppercase Jira project key"
        if not scopes or not _AGENT_NHI_MCP_SCOPES.issuperset(scopes):
            return "scopes must be a non-empty subset of " + ", ".join(sorted(_AGENT_NHI_MCP_SCOPES))
        if principal_ids.count(principal) != 1 or principal in granted:
            return "each grant must name exactly one mapped principal_id, once"
        granted.add(principal)
    return None


def normalize_origin(raw: str) -> str:
    """Origin 비교용 정규화: 앞뒤 공백·끝 슬래시 제거, 소문자화(브라우저는 scheme·host를 소문자로 직렬화한다)."""
    return raw.strip().rstrip("/").lower()


def resolve_profile_env_file(raw: str) -> Path:
    """KNOWGATE_ENV_FILE 경로를 해석한다. 상대 경로는 현재 디렉터리, 없으면 프로젝트 루트 기준.

    지정했는데 파일이 없으면 조용히 기본(.env의 개발용 DB)으로 대체하지 않고 실패한다(Fail-Closed).
    """
    path = Path(raw).expanduser()
    if not path.is_absolute():
        cwd_candidate = Path.cwd() / path
        path = cwd_candidate if cwd_candidate.is_file() else _PROJECT_ROOT / path
    if not path.is_file():
        raise FileNotFoundError(f"{ENV_FILE_VAR} profile not found: {raw}")
    return path


def get_settings() -> Settings:
    raw_profile = os.getenv(ENV_FILE_VAR, "").strip()
    if not raw_profile:
        return Settings()
    profile = resolve_profile_env_file(raw_profile)
    # 뒤에 오는 파일이 앞 파일의 같은 키를 덮어쓴다: 프로젝트 .env → 현재 디렉터리 .env → 인스턴스 프로필
    return Settings(_env_file=(_PROJECT_ENV_FILE, ".env", profile))
