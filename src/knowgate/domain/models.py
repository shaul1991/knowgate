from __future__ import annotations

from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator

# save_memory 문서의 latest_code_sha가 이 접두사로 시작하면 GitHub 커밋을 미룬 상태다.
GITHUB_PENDING_PREFIX = "github-pending:"


def _normalize_tags_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        tag = raw.strip().lstrip("#").lower()
        if tag and tag not in seen:
            seen.add(tag)
            cleaned.append(tag)
    return cleaned


class KnowledgeTier(StrEnum):
    PERSONAL = "personal"  # L1_PERSONAL
    GROUP = "group"  # L2_GROUP
    COMPANY = "company"  # L3_COMPANY


class DocumentStatus(StrEnum):
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"


class DriftStatus(StrEnum):
    SYNCED = "synced"
    STALE_SUSPECTED = "stale_suspected"
    NEEDS_REVIEW = "needs_review"


class AbstainReason(StrEnum):
    LOW_RELEVANCE = "LOW_RELEVANCE"
    DENIED_ACL = "DENIED_ACL"
    OUT_OF_SCOPE_LIVE = "OUT_OF_SCOPE_LIVE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNSUPPORTED_CLAIM = "UNSUPPORTED_CLAIM"
    PROMPT_INJECTION_BLOCKED = "PROMPT_INJECTION_BLOCKED"


class Principal(BaseModel):
    user_id: str
    roles: list[str] = Field(default_factory=list)
    tenant_id: str = "default"
    workspace_id: str = "eng-ops"
    context: dict[str, str] = Field(default_factory=dict)  # AND Scope 매칭용 (env, project, domain, experiment 등)


class DocumentRecord(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    tenant_id: str = "default"
    workspace_id: str = "eng-ops"
    title: str
    tier: KnowledgeTier
    owner_id: str
    allowed_roles: list[str] = Field(default_factory=list)
    scope_labels: dict[str, str] = Field(default_factory=dict)  # AND 교집합 조건 (비어있으면 전사 기본)
    tags: list[str] = Field(default_factory=list)  # 검색·분류용 정규화 태그 (tags/stack/domain/topics/aliases)
    status: DocumentStatus = DocumentStatus.ACTIVE
    doc_version: str = "v1"
    effective_date: date | None = None
    valid_until: date | None = None
    source_type: str = "upload"
    source_filename: str
    raw_content: str | None = Field(default=None, exclude=True)
    linked_repo: str | None = None
    linked_paths: list[str] = Field(default_factory=list)
    verified_commit_sha: str | None = None
    latest_code_sha: str | None = None
    drift_status: DriftStatus = DriftStatus.SYNCED
    drift_pr_url: str | None = None
    drift_summary: str | None = None
    # 대사로 강등된 문서만 값이 있다(status는 archived). 일반 보관본과 구분하며 metabolism/apply.py만 바꾼다.
    metabolism_status: Literal["quarantine", "cold_archive", "composted"] | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("tags")
    @classmethod
    def _norm_doc_tags(cls, v: list[str]) -> list[str]:
        return _normalize_tags_list(v) or []


class ChunkRecord(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    document_id: UUID
    tenant_id: str = "default"
    workspace_id: str = "eng-ops"
    chunk_index: int
    section_path: str
    page_number: int | None = None
    raw_text: str
    contextual_text: str
    embedding: list[float]
    embedding_model: str = "deterministic-hash-768"
    tier: KnowledgeTier
    owner_id: str
    allowed_roles: list[str] = Field(default_factory=list)
    scope_labels: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    doc_status: DocumentStatus = DocumentStatus.ACTIVE

    @field_validator("tags")
    @classmethod
    def _norm_chunk_tags(cls, v: list[str]) -> list[str]:
        return _normalize_tags_list(v) or []


class SearchFilters(BaseModel):
    """선택적 검색 필터(태그·기간·다중 워크스페이스). 비어 있으면 기존 동작과 동일."""

    tags: list[str] = Field(default_factory=list)
    tag_match: Literal["any", "all"] = "any"
    date_from: date | None = None
    date_to: date | None = None
    workspaces: list[str] = Field(default_factory=list)


class RetrievedChunk(BaseModel):
    chunk: ChunkRecord
    document: DocumentRecord
    dense_score: float = 0.0
    lexical_score: float = 0.0
    trigram_score: float = 0.0
    rrf_score: float = 0.0
    rerank_score: float = 0.0


class ChatRequest(BaseModel):
    system_prompt: str
    user_prompt: str
    temperature: float = 0.1
    contexts: list[RetrievedChunk] = Field(default_factory=list)
    raw_query: str = ""


class ChatResponse(BaseModel):
    text: str
    provider: str
    model_id: str
    input_tokens: float = 0.0
    output_tokens: float = 0.0
    cost_usd: float = 0.0


class Citation(BaseModel):
    chunk_id: UUID
    document_id: UUID
    document_title: str
    tier: KnowledgeTier
    section_path: str
    page_number: int | None = None
    snippet: str
    drift_status: DriftStatus = DriftStatus.SYNCED
    drift_summary: str | None = None
    drift_pr_url: str | None = None


class AskResponse(BaseModel):
    trace_id: UUID
    answer: str
    abstained: bool
    abstain_reason: str | None = None
    query_intent: str | None = None
    query_intent_confidence: float | None = None
    query_intent_source: str | None = None
    routed_workspaces: list[str] = Field(default_factory=list)
    applied_filters: dict[str, Any] = Field(default_factory=dict)
    knowledge_layers_used: list[str] = Field(default_factory=list)
    context_layers_seen: list[str] = Field(default_factory=list)  # LLM 프롬프트 컨텍스트에 실제 투입된 모든 계층(미인용 포함)
    citations: list[Citation] = Field(default_factory=list)
    drift_warnings: list[str] = Field(default_factory=list)
    ai_failures: list[dict[str, Any]] = Field(default_factory=list)  # 대체 처리로 응답은 했지만 실패한 AI 호출
    latency_ms: dict[str, float] = Field(default_factory=dict)
    cost_usd: float = 0.0


class QueryTrace(BaseModel):
    trace_id: UUID = Field(default_factory=uuid4)
    tenant_id: str = "default"
    workspace_id: str = "eng-ops"
    user_id: str
    user_roles: list[str] = Field(default_factory=list)
    query_text: str
    abstained: bool
    abstain_reason: str | None = None
    retrieved_chunk_ids: list[UUID] = Field(default_factory=list)
    cited_chunk_ids: list[UUID] = Field(default_factory=list)
    acl_blocked_count: int = 0
    rerank_top_score: float | None = None
    latency_breakdown: dict[str, float] = Field(default_factory=dict)
    token_usage: dict[str, Any] = Field(default_factory=dict)
    feedback: str | None = None
    feedback_reason: str | None = None
    feedback_note: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class GitSyncSignal(BaseModel):
    repo: str
    commit_sha: str
    branch: str = "main"
    is_hotfix: bool = False
    pr_url: str | None = None
    pr_title: str | None = None
    changed_paths: list[str] = Field(default_factory=list)


class DocumentCreateRequest(BaseModel):
    title: str
    content: str
    tier: KnowledgeTier = KnowledgeTier.GROUP
    owner_id: str = "system"
    allowed_roles: list[str] = Field(default_factory=list)
    scope_labels: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    status: DocumentStatus = DocumentStatus.ACTIVE
    doc_version: str = "v1"
    effective_date: date | None = None
    valid_until: date | None = None
    source_type: str = "upload"
    source_filename: str = "document.md"
    workspace_id: str = "eng-ops"
    tenant_id: str = "default"
    linked_repo: str | None = None
    linked_paths: list[str] = Field(default_factory=list)
    verified_commit_sha: str | None = None

    @field_validator("tags")
    @classmethod
    def _norm_create_tags(cls, v: list[str]) -> list[str]:
        return _normalize_tags_list(v) or []


class DocumentPatchRequest(BaseModel):
    title: str | None = None
    tier: KnowledgeTier | None = None
    allowed_roles: list[str] | None = None
    scope_labels: dict[str, str] | None = None
    tags: list[str] | None = None
    status: DocumentStatus | None = None
    doc_version: str | None = None
    valid_until: date | None = None
    linked_repo: str | None = None
    linked_paths: list[str] | None = None
    drift_status: DriftStatus | None = None

    @field_validator("tags")
    @classmethod
    def _norm_patch_tags(cls, v: list[str] | None) -> list[str] | None:
        return _normalize_tags_list(v)


class FeedbackRequest(BaseModel):
    feedback: str = Field(pattern="^(up|down)$")
    reason: str | None = None  # e.g., HOTFIX_DRIFT, WRONG_CITATION, MISSING_DOC
    note: str | None = None
