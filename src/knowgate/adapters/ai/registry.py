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
from knowgate.config import Settings
from knowgate.domain.ports import ChatModelPort, EmbeddingPort, RerankerPort


def build_jev_client(cfg: Settings) -> JevSystemOneClient:
    """순수 TypeSafe Jev System One API 클라이언트 조립."""
    return JevSystemOneClient(
        api_key=cfg.jev_api_key or cfg.typesafe_api_key,
        api_url=cfg.jev_api_url,
        model=cfg.jev_model,
        timeout=cfg.jev_timeout,
    )


def build_ai_ports(cfg: Settings) -> tuple[EmbeddingPort, RerankerPort, ChatModelPort]:
    """환경변수만으로 Embedding / Reranker / Chat LLM을 각각 독립 조립."""
    # 1. Embedding Port
    if cfg.knowgate_embed_provider == "gemini":
        embedder: EmbeddingPort = GeminiEmbeddingAdapter(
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
            api_key=cfg.gemini_api_key,
            model=cfg.gemini_chat_model,
        )
    else:
        reranker = DeterministicRerankerAdapter()

    # 3. Chat LLM Port
    if cfg.knowgate_chat_provider == "gemini":
        chat_model: ChatModelPort = GeminiChatAdapter(
            api_key=cfg.gemini_api_key,
            chat_model=cfg.gemini_chat_model,
        )
    elif cfg.knowgate_chat_provider == "openai_compat":
        chat_model = OpenAICompatibleChatAdapter(
            api_key=cfg.openai_api_key,
            model=cfg.openai_chat_model,
            base_url=cfg.openai_base_url,
        )
    elif cfg.knowgate_chat_provider == "claude_cli":
        chat_model = ClaudeCLIChatAdapter(
            binary=cfg.claude_cli_bin,
            model=cfg.claude_cli_model,
        )
    elif cfg.knowgate_chat_provider == "agy_cli":
        chat_model = AntigravityCLIChatAdapter(
            binary=cfg.agy_cli_bin,
            model=cfg.agy_cli_model,
        )
    else:
        chat_model = DeterministicChatAdapter()

    return embedder, reranker, chat_model
