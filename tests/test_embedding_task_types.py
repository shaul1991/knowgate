"""Gemini 임베딩 taskType(질의/문서 비대칭)과 임베딩 공간 변경 시 재임베딩 검증."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.ai.gemini import RETRIEVAL_TASK_SUFFIX, GeminiEmbeddingAdapter
from knowgate.adapters.ai.registry import build_ai_ports
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier, Principal
from knowgate.domain.ports import embed_for_document, embed_for_query
from knowgate.services.ask_service import AskService
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService

# ---------------------------------------------------------------------------
# Gemini 어댑터 요청 형식
# ---------------------------------------------------------------------------


def _capture_gemini(adapter: GeminiEmbeddingAdapter, call: str, text: str) -> dict[str, Any]:
    sent: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(json.loads(req.content))
        return httpx.Response(200, json={"embedding": {"values": [0.1, 0.2, 0.3]}}, request=req)

    real_cls = httpx.Client
    with patch(
        "knowgate.adapters.ai.gemini.httpx.Client",
        side_effect=lambda **kw: real_cls(transport=httpx.MockTransport(handler), **kw),
    ):
        vec = getattr(adapter, call)(text)
    assert vec == [0.1, 0.2, 0.3]
    assert len(sent) == 1
    return sent[0]


@pytest.mark.parametrize(
    ("call", "expected_task"),
    [("embed_query", "RETRIEVAL_QUERY"), ("embed_document", "RETRIEVAL_DOCUMENT"), ("embed", "RETRIEVAL_DOCUMENT")],
)
def test_gemini_sends_task_type_by_direction(call: str, expected_task: str) -> None:
    adapter = GeminiEmbeddingAdapter(api_key="k", embed_dim=768)
    payload = _capture_gemini(adapter, call, "정산 재처리 절차")
    assert payload["taskType"] == expected_task
    assert payload["outputDimensionality"] == 768
    assert payload["content"]["parts"][0]["text"] == "정산 재처리 절차"
    assert adapter.model_id == "gemini-embedding-001" + RETRIEVAL_TASK_SUFFIX


@pytest.mark.parametrize("call", ["embed_query", "embed_document", "embed"])
def test_gemini_task_types_disabled_keeps_legacy_request(call: str) -> None:
    adapter = GeminiEmbeddingAdapter(api_key="k", embed_dim=768, task_types=False)
    payload = _capture_gemini(adapter, call, "q")
    assert "taskType" not in payload
    assert payload == {
        "model": "models/gemini-embedding-001",
        "content": {"parts": [{"text": "q"}]},
        "outputDimensionality": 768,
    }
    assert adapter.model_id == "gemini-embedding-001"


def test_registry_wires_task_type_setting() -> None:
    base = {"_env_file": None, "knowgate_embed_provider": "gemini", "gemini_api_key": "k"}
    on, _, _ = build_ai_ports(Settings(**base))
    off, _, _ = build_ai_ports(Settings(**base, gemini_embed_task_types=False))
    assert on.model_id == "gemini-embedding-001+retrieval-task"
    assert off.model_id == "gemini-embedding-001"
    assert Settings(_env_file=None).gemini_embed_task_types is True


# ---------------------------------------------------------------------------
# 포트 헬퍼와 호출 경로
# ---------------------------------------------------------------------------


class _SymmetricOnly:
    model_id = "sym-only"
    dimension = 4

    def __init__(self) -> None:
        self.calls: list[str] = []

    def embed(self, text: str) -> list[float]:
        self.calls.append("embed")
        return [1.0, 0.0, 0.0, 0.0]


class _Recording(DeterministicEmbeddingAdapter):
    """결정론 벡터를 그대로 쓰면서 어떤 방향으로 호출됐는지 기록한다."""

    def __init__(self, model_name: str = "rec-model") -> None:
        super().__init__(dim=64, model_name=model_name)
        self.calls: list[str] = []

    def embed_query(self, text: str) -> list[float]:
        self.calls.append("query")
        return self.embed(text)

    def embed_document(self, text: str) -> list[float]:
        self.calls.append("document")
        return self.embed(text)


def test_helpers_fall_back_to_embed_for_symmetric_adapters() -> None:
    e = _SymmetricOnly()
    assert embed_for_query(e, "a") == embed_for_document(e, "b") == [1.0, 0.0, 0.0, 0.0]  # type: ignore[arg-type]
    assert e.calls == ["embed", "embed"]


def test_deterministic_embedder_unchanged_through_helpers() -> None:
    e = DeterministicEmbeddingAdapter()
    assert embed_for_query(e, "쿠폰 정책") == e.embed("쿠폰 정책") == embed_for_document(e, "쿠폰 정책")
    assert e.model_id == "deterministic-hash-768"


def test_ingest_uses_document_and_ask_uses_query_embedding() -> None:
    repo = InMemoryKnowledgeRepository()
    rec = _Recording()
    ks = KnowledgeService(repo=repo, connector=MarkdownFileConnector(), embedder=rec, freshness=GitHashFreshnessAdapter())
    ks.ingest_document(
        DocumentCreateRequest(
            title="쿠폰 정책",
            content="# 쿠폰\n쿠폰 중복 적용 시 소수점은 내림 처리한다.",
            tier=KnowledgeTier.COMPANY,
            source_filename="coupon.md",
        )
    )
    assert rec.calls and set(rec.calls) == {"document"}
    rec.calls.clear()

    ask = AskService(
        repo=repo,
        embedder=rec,
        reranker=DeterministicRerankerAdapter(),
        chat_model=DeterministicChatAdapter(),
        tools=EmptyToolRegistry(),
    )
    ask.ask(Principal(user_id="u", roles=["dev_general"]), "쿠폰 중복 적용 소수점 처리")
    assert rec.calls == ["query"]


# ---------------------------------------------------------------------------
# 폴더 동기화: 임베딩 공간이 바뀌면 재임베딩
# ---------------------------------------------------------------------------


def _svc(repo: InMemoryKnowledgeRepository, embedder: Any) -> KnowledgeService:
    return KnowledgeService(repo=repo, connector=MarkdownFileConnector(), embedder=embedder, freshness=GitHashFreshnessAdapter())


def test_sync_reembeds_when_embedding_space_changes(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# 회고\nRLS 설계 메모와 결정 이유", encoding="utf-8")
    repo = InMemoryKnowledgeRepository()

    old = _Recording(model_name="space-old")
    r1 = sync_markdown_folder(_svc(repo, old), vault, owner_id="alice")
    assert r1.created == 1

    # 같은 공간이면 재임베딩하지 않는다
    old.calls.clear()
    r2 = sync_markdown_folder(_svc(repo, old), vault, owner_id="alice")
    assert (r2.created, r2.updated, r2.unchanged) == (0, 0, 1)
    assert old.calls == []

    # 공간이 바뀌면 같은 내용도 다시 임베딩하고, 새 청크는 새 공간 식별자를 가진다
    new = _Recording(model_name="space-new")
    r3 = sync_markdown_folder(_svc(repo, new), vault, owner_id="alice")
    assert (r3.created, r3.updated, r3.unchanged) == (0, 1, 0)
    assert new.calls and set(new.calls) == {"document"}

    docs = [d for d in repo.list_documents() if d.status.value == "active"]
    assert len(docs) == 1
    principal = Principal(user_id="alice", roles=[])
    hits = repo.hybrid_search(principal, "RLS 설계", new.embed("RLS 설계"), embedding_model="space-new", top_k=5)
    assert hits and {h.chunk.embedding_model for h in hits} == {"space-new"}

    # 다시 같은 공간으로 동기화하면 unchanged
    r4 = sync_markdown_folder(_svc(repo, new), vault, owner_id="alice")
    assert (r4.updated, r4.unchanged) == (0, 1)


def test_guard_blocks_query_against_old_embedding_space(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# 메모\n임베딩 공간 가드 확인용", encoding="utf-8")
    repo = InMemoryKnowledgeRepository()
    sync_markdown_folder(_svc(repo, _Recording(model_name="gemini-embedding-001")), vault, owner_id="alice")

    principal = Principal(user_id="alice", roles=[])
    with pytest.raises(ValueError, match="Embedding space mismatch"):
        repo.hybrid_search(
            principal,
            "가드",
            DeterministicEmbeddingAdapter(dim=64).embed("가드"),
            embedding_model="gemini-embedding-001" + RETRIEVAL_TASK_SUFFIX,
            top_k=5,
        )
