from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PROJECT_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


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

    @field_validator("knowgate_auth_mode", mode="before")
    @classmethod
    def _normalize_auth_mode(cls, v: object) -> object:
        if isinstance(v, str):
            return v.strip().lower()
        return v


def get_settings() -> Settings:
    return Settings()
