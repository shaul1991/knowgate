from __future__ import annotations

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.ai.gemini import GeminiChatAdapter, GeminiEmbeddingAdapter
from knowgate.adapters.ai.jev_client import JevSystemOneClient
from knowgate.adapters.ai.local_cli import AntigravityCLIChatAdapter, ClaudeCLIChatAdapter
from knowgate.adapters.ai.openai_compat import OpenAICompatibleChatAdapter
from knowgate.adapters.ai.reranker import GeminiRerankerAdapter
from knowgate.adapters.ai.usage import Recorder
from knowgate.config import Settings
from knowgate.domain.ports import ChatModelPort, EmbeddingPort, RerankerPort


def build_jev_client(cfg: Settings, recorder: Recorder | None = None) -> JevSystemOneClient:
    """순수 TypeSafe Jev System One API 클라이언트 조립."""
    return JevSystemOneClient(
        recorder=recorder,
        api_key=cfg.jev_api_key or cfg.typesafe_api_key,
        api_url=cfg.jev_api_url,
        model=cfg.jev_model,
        timeout=cfg.jev_timeout,
    )


def build_ai_ports(cfg: Settings, recorder: Recorder | None = None) -> tuple[EmbeddingPort, RerankerPort, ChatModelPort]:
    """환경변수만으로 Embedding / Reranker / Chat LLM을 각각 독립 조립."""
    # 1. Embedding Port
    if cfg.knowgate_embed_provider == "gemini":
        embedder: EmbeddingPort = GeminiEmbeddingAdapter(
            recorder=recorder,
            api_key=cfg.gemini_api_key,
            embed_model=cfg.gemini_embed_model,
            embed_dim=cfg.gemini_embed_dim,
            task_types=cfg.gemini_embed_task_types,
        )
    else:
        embedder = DeterministicEmbeddingAdapter(dim=cfg.gemini_embed_dim)

    # 2. Reranker Port
    if cfg.knowgate_rerank_provider == "gemini" and cfg.gemini_api_key.strip():
        reranker: RerankerPort = GeminiRerankerAdapter(
            recorder=recorder,
            api_key=cfg.gemini_api_key,
            model=cfg.gemini_chat_model,
        )
    else:
        reranker = DeterministicRerankerAdapter()

    # 3. Chat LLM Port
    if cfg.knowgate_chat_provider == "gemini":
        chat_model: ChatModelPort = GeminiChatAdapter(
            # 대시보드가 꺼진 설치의 기존 질의 비용 동작을 보존한다.
            rates=cfg.knowgate_usage_rates.get(
                f"gemini/{cfg.gemini_chat_model}", None if cfg.knowgate_status_page_enabled else (0.15, 0.60)
            ),
            recorder=recorder,
            api_key=cfg.gemini_api_key,
            chat_model=cfg.gemini_chat_model,
        )
    elif cfg.knowgate_chat_provider == "openai_compat":
        chat_model = OpenAICompatibleChatAdapter(
            rates=cfg.knowgate_usage_rates.get(f"openai_compat/{cfg.openai_chat_model}"),
            recorder=recorder,
            api_key=cfg.openai_api_key,
            model=cfg.openai_chat_model,
            base_url=cfg.openai_base_url,
        )
    elif cfg.knowgate_chat_provider == "claude_cli":
        chat_model = ClaudeCLIChatAdapter(
            recorder=recorder,
            binary=cfg.claude_cli_bin,
            model=cfg.claude_cli_model,
        )
    elif cfg.knowgate_chat_provider == "agy_cli":
        chat_model = AntigravityCLIChatAdapter(
            recorder=recorder,
            binary=cfg.agy_cli_bin,
            model=cfg.agy_cli_model,
        )
    else:
        chat_model = DeterministicChatAdapter()

    return embedder, reranker, chat_model
