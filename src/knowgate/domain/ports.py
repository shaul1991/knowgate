from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Protocol, runtime_checkable
from uuid import UUID

from knowgate.domain.budget import BudgetPort  # noqa: F401  (a port like the ones below)
from knowgate.domain.knowledge_engine import LiveReading, LiveToolSpec
from knowgate.domain.models import (
    ChatRequest,
    ChatResponse,
    ChunkRecord,
    DocumentPatchRequest,
    DocumentRecord,
    GitSyncSignal,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)


class EmbeddingPort(Protocol):
    """Port 5A: 벤더 독립 임베딩 포트 (Gemini / OpenAI / Local BGE / Deterministic).

    검색용 비대칭 임베딩(질의·문서를 다르게 인코딩)을 지원하는 어댑터는 선택적으로
    `embed_query(text)`·`embed_document(text)`를 구현한다. 이때 `model_id`는 대칭 임베딩과
    다른 값이어야 임베딩 공간 가드가 서로 섞인 인덱스를 차단한다.
    호출 측은 `embed_for_query`/`embed_for_document`를 사용한다(미구현 어댑터는 `embed`로 대체).
    """

    @property
    def model_id(self) -> str: ...

    @property
    def dimension(self) -> int: ...

    def embed(self, text: str) -> list[float]: ...


def embed_for_query(embedder: EmbeddingPort, text: str) -> list[float]:
    """검색 질의 임베딩. 어댑터가 질의 전용 메서드를 제공하면 사용하고, 없으면 embed()."""
    fn = getattr(embedder, "embed_query", None)
    return fn(text) if callable(fn) else embedder.embed(text)


def embed_for_document(embedder: EmbeddingPort, text: str) -> list[float]:
    """색인할 문서 청크 임베딩. 어댑터가 문서 전용 메서드를 제공하면 사용하고, 없으면 embed()."""
    fn = getattr(embedder, "embed_document", None)
    return fn(text) if callable(fn) else embedder.embed(text)


class RerankerPort(Protocol):
    """Port 5B: 벤더 독립 리랭커 포트 (Local Hybrid / Cross-Encoder / Cohere / Jina)."""

    def rerank(self, query: str, candidates: list[RetrievedChunk]) -> list[RetrievedChunk]: ...


class ChatModelPort(Protocol):
    """Port 5C: 벤더 독립 생성 LLM 포트 (Gemini / OpenAI-Compatible / Anthropic / Deterministic)."""

    @property
    def provider(self) -> str: ...

    @property
    def model_id(self) -> str: ...

    def complete(self, request: ChatRequest) -> ChatResponse: ...


class ConnectorPort(Protocol):
    """Port 2: 문서 수집·파싱·Contextual 청킹 커넥터 (Upload / Notion / Confluence / Slack)."""

    def parse_and_chunk(
        self,
        doc: DocumentRecord,
        raw_content: str,
        embedder: EmbeddingPort,
    ) -> list[ChunkRecord]: ...


class FreshnessSignalPort(Protocol):
    """Port 3: 문서 신선도 / Code-Doc Drift 감지 포트 (Git CI / Notion / 만료일)."""

    def match_affected_documents(
        self,
        signal: GitSyncSignal,
        documents: list[DocumentRecord],
    ) -> list[DocumentRecord]: ...


class ToolRegistryPort(Protocol):
    """Port 4: L4_LIVE 실시간 도구 / MCP 레지스트리 (기본 구성은 0개 등록)."""

    def is_live_query(self, query: str) -> bool: ...

    def available_tools(self) -> list[str]: ...

    def find_live_tool(self, principal: Principal, query: str) -> LiveToolSpec | None:
        """이 사용자가 읽을 수 있고 질문에 맞는 도구 하나. 없거나 하나로 정해지지 않으면 None."""
        ...

    def read_live(self, principal: Principal, name: str, args: Mapping[str, str]) -> LiveReading:
        """권한·타임아웃·신선도를 통과한 값만 돌려주고, 아니면 LiveToolError를 낸다."""
        ...


@runtime_checkable
class DocumentLedgerPort(Protocol):
    """문서의 저장·보관·복귀·재검증을 남기는 추가 전용 원장. 연결하지 않으면 아무것도 남기지 않는다.

    문서를 저장한 뒤에 부른다. 실패는 예외로 알리고, 저장을 살릴지 삭제를 막을지는 호출한 쪽이 정한다.
    승인된 묶음이 강등한 문서에는 어떤 메서드도 기록을 더하지 않는다.
    """

    def record_saved(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        """raw_content는 doc에 본문이 남지 않는 출처(업로드, 외부 원본)의 저장한 원문이다."""
        ...

    def sync_document(
        self,
        doc: DocumentRecord,
        *,
        raw_content: str | None = None,
        retire_reason: str = "archived",
        reinstate_reason: str = "unarchived",
        requested: Collection[str] = (),
    ) -> None:
        """원장을 문서의 현재 상태와 권한에 맞춘다. 이미 같으면 기록하지 않는다.

        권한이 원장보다 넓으면 requested에 든 항목만 기록하고 나머지는 원장에 있던 대로 둔다. requested는 이번
        요청이 바꾼 권한 항목(tier, allowed_roles, scope_labels)이고, doc은 그 요청을 저장한 결과다.
        """
        ...

    def record_verified(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        """사람이 내용을 다시 확인했다."""
        ...

    def retire_for_purge(self, doc: DocumentRecord, *, reason: str = "purged") -> None:
        """보관 문서를 영구 삭제하기 전에 부른다. 예외가 나면 삭제하지 않는다."""
        ...


class KnowledgeRepositoryPort(Protocol):
    """Port 1(AuthorizationPort 포함): RLS Pre-filtering 기반 지식 저장소."""

    def save_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> DocumentRecord: ...

    def get_document(self, doc_id: UUID) -> DocumentRecord | None: ...

    def list_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]: ...

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None: ...

    def document_embedding_models(self, doc_ids: list[UUID]) -> dict[UUID, set[str]]: ...

    def restore_archived_documents(self, tenant_id: str, workspace_id: str, doc_ids: list[UUID]) -> list[UUID]: ...

    def mark_drift(
        self,
        doc_id: UUID,
        latest_sha: str,
        pr_url: str | None,
        summary: str | None,
    ) -> DocumentRecord | None: ...

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None: ...

    def hybrid_search(
        self,
        principal: Principal,
        query_text: str,
        query_embedding: list[float],
        embedding_model: str | None = None,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]: ...

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int: ...

    def save_trace(self, trace: QueryTrace) -> QueryTrace: ...

    def get_trace(self, trace_id: UUID) -> QueryTrace | None: ...

    def list_traces(self, limit: int = 50) -> list[QueryTrace]: ...

    def update_feedback(
        self,
        trace_id: UUID,
        feedback: str,
        reason: str | None = None,
        note: str | None = None,
    ) -> QueryTrace | None: ...
