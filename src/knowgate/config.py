import os
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_PROJECT_ENV_FILE = _PROJECT_ROOT / ".env"

# 인스턴스 프로필(.env.personal, .env.company 등)을 지정하는 환경변수.
# 프로젝트 .env(공용 비밀값) 뒤에 로드되어 같은 키를 덮어쓴다. 실제 환경변수가 항상 최우선이다.
ENV_FILE_VAR = "KNOWGATE_ENV_FILE"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(_PROJECT_ENV_FILE, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    knowgate_storage_backend: str = "memory"  # memory | postgres
    knowgate_database_url: str = "postgresql://knowgate_app:knowgate_app@localhost:5439/knowgate"

    # 3개 AI 포트 독립 선택 (모델 교체 시 코드 변경 0)
    knowgate_embed_provider: str = "deterministic"   # deterministic | gemini
    knowgate_rerank_provider: str = "deterministic"  # deterministic
    knowgate_chat_provider: str = "deterministic"    # deterministic | gemini | openai_compat | claude_cli | agy_cli

    # Gemini API
    gemini_api_key: str = ""
    gemini_chat_model: str = "gemini-2.5-flash"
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

    knowgate_rerank_threshold: float = 0.28
    knowgate_top_k: int = 5
    knowgate_auto_seed: bool = True

    # 인증 경계 (Fail-Closed 기본값: token)
    # - token: 프로덕션 기본값. Authorization Bearer 토큰에 바인딩된 user/roles/tenant만 신뢰(X-Demo-* 무시)
    # - demo: 로컬 개발/테스트 전용. 명시적으로 설정했을 때만 X-Demo-* 헤더 허용
    knowgate_auth_mode: Literal["token", "demo"] = "token"
    knowgate_api_tokens: str = "{}"  # JSON: {"<token>": {"user_id":"...","roles":[...],"tenant_id":"default"}}

    # 인스턴스 신원 기본값 (CLI sync/status, stdio MCP에 적용)
    # - 개인 값은 코드에 두지 않고 인스턴스 프로필(KNOWGATE_ENV_FILE)이나 MCP env로 주입한다.
    # - 기본값은 데모 시드(eng_ops) 시나리오와 같다. 설정하지 않으면 기존 동작과 동일하다.
    # - token 모드에서는 토큰에 묶인 user/roles/tenant가 이 값보다 항상 우선한다.
    knowgate_default_tenant: str = "default"
    knowgate_default_workspace: str = "eng-ops"
    knowgate_default_user: str = "dev_minsu"  # sync 문서 소유자 = MCP 질의자
    knowgate_default_roles: str = "dev_general"  # MCP 질의자 역할 (쉼표 구분, 빈 값 허용)

    @field_validator("knowgate_auth_mode", mode="before")
    @classmethod
    def _normalize_auth_mode(cls, v: object) -> object:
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

    def default_roles_list(self) -> list[str]:
        return [r for r in self.knowgate_default_roles.split(",") if r]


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
