from __future__ import annotations

import pytest

from knowgate.adapters.ai.deterministic import (
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.domain.models import ChatRequest, ChatResponse, DocumentCreateRequest, KnowledgeTier, Principal
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService


class _FakeSwappedChatAdapter:
    """임베딩은 그대로 두고 생성 LLM만 다른 벤더로 교체한 시뮬레이션."""

    @property
    def provider(self) -> str:
        return "custom_swapped_vendor"

    @property
    def model_id(self) -> str:
        return "swapped-llm-v2"

    def complete(self, request: ChatRequest) -> ChatResponse:
        # 중앙 프롬프트 계약에 <retrieved_context>가 전달됐는지 검증
        assert "<retrieved_context>" in request.user_prompt
        cid = request.contexts[0].chunk.id
        return ChatResponse(
            text=f"교체된 LLM이 근거 기반으로 답변했습니다. [{cid}]",
            provider=self.provider,
            model_id=self.model_id,
            input_tokens=100.0,
            output_tokens=20.0,
            cost_usd=0.0005,
        )


def test_chat_model_hot_swap_preserves_contract_and_trace() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter(model_name="embed-v1")
    ks = KnowledgeService(repo, MarkdownFileConnector(), embedder, GitHashFreshnessAdapter())
    ks.ingest_document(
        DocumentCreateRequest(
            title="테스트 쿠폰 정책",
            content="# 반올림\n정률 쿠폰은 FLOOR 버림 처리합니다.",
            tier=KnowledgeTier.COMPANY,
        )
    )

    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=_FakeSwappedChatAdapter(),
        tools=EmptyToolRegistry(),
    )
    res = ask_svc.ask(Principal(user_id="u1", roles=["dev_general"]), "정률 쿠폰 반올림 버림")
    assert res.abstained is False
    assert "교체된 LLM" in res.answer
    assert len(res.citations) == 1

    trace = repo.get_trace(res.trace_id)
    assert trace is not None
    assert trace.token_usage["provider"] == "custom_swapped_vendor"
    assert trace.token_usage["model_id"] == "swapped-llm-v2"


def test_embedding_space_mismatch_raises_guard_error() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder_v1 = DeterministicEmbeddingAdapter(model_name="gemini-embedding-001")
    ks = KnowledgeService(repo, MarkdownFileConnector(), embedder_v1, GitHashFreshnessAdapter())
    ks.ingest_document(
        DocumentCreateRequest(
            title="테스트 문서",
            content="# 내용\n임베딩 공간 가드 테스트입니다.",
            tier=KnowledgeTier.COMPANY,
        )
    )

    # 임베딩 모델만 다른 모델로 바꿨을 때 조용히 망가지지 않고 명시적 오류 발생
    embedder_v2 = DeterministicEmbeddingAdapter(model_name="text-embedding-3-small")
    ask_svc = AskService(
        repo=repo,
        embedder=embedder_v2,
        reranker=DeterministicRerankerAdapter(),
        chat_model=_FakeSwappedChatAdapter(),
        tools=EmptyToolRegistry(),
    )
    with pytest.raises(ValueError, match="Embedding space mismatch"):
        ask_svc.ask(Principal(user_id="u1", roles=["dev_general"]), "임베딩 공간 가드")
