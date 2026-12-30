from __future__ import annotations

import math
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from knowgate.adapters.ai.deterministic import char_ngrams, tokenize
from knowgate.domain.models import (
    ChunkRecord,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def _scope_matches(doc_labels: dict[str, str], req_context: dict[str, str]) -> bool:
    """PostgreSQL JSONB `request_context @> doc.scope_labels`와 동일한 AND 교집합 검사."""
    return all(req_context.get(k) == v for k, v in doc_labels.items())


def _rls_allows(chunk: ChunkRecord, principal: Principal, workspaces: list[str] | None = None) -> bool:
    """PostgreSQL Forced RLS 정책과 100% 동일한 2축(AuthZ × Scope AND 교집합) Pre-filtering."""
    if chunk.tenant_id != principal.tenant_id:
        return False
    if workspaces:
        if chunk.workspace_id not in workspaces:
            return False
    elif chunk.workspace_id != principal.workspace_id:
        return False
    if chunk.doc_status != DocumentStatus.ACTIVE:
        return False
    if not _scope_matches(chunk.scope_labels, principal.context):
        return False
    if chunk.tier == KnowledgeTier.COMPANY:
        return True
    if chunk.tier == KnowledgeTier.PERSONAL:
        return chunk.owner_id == principal.user_id
    if chunk.tier == KnowledgeTier.GROUP:
        return bool(set(chunk.allowed_roles) & set(principal.roles))
    return False


def _matches_filters(chunk: ChunkRecord, doc: DocumentRecord | None, filters: SearchFilters | None) -> bool:
    if filters is None:
        return True
    if filters.tags:
        wanted = {t.strip().lower() for t in filters.tags if t.strip()}
        have = {t.strip().lower() for t in chunk.tags if t.strip()}
        if wanted:
            if filters.tag_match == "all":
                if not wanted.issubset(have):
                    return False
            elif not (wanted & have):
                return False
    if (filters.date_from is not None or filters.date_to is not None) and doc is not None:
        doc_date = doc.effective_date or doc.updated_at.date()
        if filters.date_from is not None and doc_date < filters.date_from:
            return False
        if filters.date_to is not None and doc_date > filters.date_to:
            return False
    return True


# 보관 문서 정리 기간 상한(일). PostgreSQL 저장소의 MAX_PURGE_OLDER_THAN_DAYS와 같은 값을 유지한다.
MAX_PURGE_OLDER_THAN_DAYS = 36500


class InMemoryKnowledgeRepository:
    """로컬 개발 및 CI 테스트용 RLS Pre-filter 시뮬레이션 저장소."""

    def __init__(self) -> None:
        self._docs: dict[UUID, DocumentRecord] = {}
        self._chunks: dict[UUID, ChunkRecord] = {}
        self._traces: dict[UUID, QueryTrace] = {}
        self._memory_lock = threading.RLock()

    def save_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> DocumentRecord:
        self._docs[doc.id] = doc
        for ch in chunks:
            self._chunks[ch.id] = ch
        return doc

    def atomic_upsert_memory(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        owner_id: str,
        source_filename: str,
        archive_previous: bool,
        builder: Callable[[str | None, list[str], str | None], tuple[DocumentRecord, list[ChunkRecord]]],
        archived_doc_ids: list[UUID] | None = None,
    ) -> tuple[DocumentRecord, int, int]:
        """동일 (tenant, workspace, owner, source_filename)에 대해 읽기·적재·아카이브를 원자적으로 직렬화한다.

        archived_doc_ids를 주면 보관한 이전본의 ID를 그 목록에 더한다.
        """
        with self._memory_lock:
            existing_docs = sorted(
                (
                    d
                    for d in self._docs.values()
                    if d.tenant_id == tenant_id
                    and d.workspace_id == workspace_id
                    and d.owner_id == owner_id
                    and d.source_type == "mcp_memory"
                    and d.source_filename == source_filename
                    and d.status == DocumentStatus.ACTIVE
                ),
                key=lambda d: d.created_at,
                reverse=True,
            )
            prev_raw = existing_docs[0].raw_content if existing_docs else None
            prev_tags = list(existing_docs[0].tags) if existing_docs else []
            prev_sync = existing_docs[0].latest_code_sha if existing_docs else None
            new_doc, new_chunks = builder(prev_raw, prev_tags, prev_sync)
            self.save_document(new_doc, new_chunks)
            archived = 0
            if archive_previous:
                for old_doc in existing_docs:
                    self.patch_document(old_doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
                    archived += 1
                if archived_doc_ids is not None:
                    archived_doc_ids.extend(old_doc.id for old_doc in existing_docs)
            return new_doc, len(new_chunks), archived

    def get_document(self, doc_id: UUID) -> DocumentRecord | None:
        return self._docs.get(doc_id)

    def list_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]:
        return [
            d for d in self._docs.values()
            if d.tenant_id == tenant_id and d.workspace_id == workspace_id
        ]

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        doc = self._docs.get(doc_id)
        if not doc:
            return None
        updates = patch.model_dump(exclude_none=True)
        updated = doc.model_copy(update={**updates, "updated_at": datetime.now(UTC)})
        self._docs[doc_id] = updated

        # 청크 비정규화 RLS 가드 컬럼 즉시 동기화
        for ch_id, ch in list(self._chunks.items()):
            if ch.document_id == doc_id:
                self._chunks[ch_id] = ch.model_copy(
                    update={
                        "tier": updated.tier,
                        "allowed_roles": list(updated.allowed_roles),
                        "scope_labels": dict(updated.scope_labels),
                        "tags": list(updated.tags),
                        "doc_status": updated.status,
                    }
                )
        return updated

    def document_embedding_models(self, doc_ids: list[UUID]) -> dict[UUID, set[str]]:
        wanted = set(doc_ids)
        out: dict[UUID, set[str]] = {}
        for ch in self._chunks.values():
            if ch.document_id in wanted:
                out.setdefault(ch.document_id, set()).add(ch.embedding_model)
        return out

    def restore_archived_documents(self, tenant_id: str, workspace_id: str, doc_ids: list[UUID]) -> list[UUID]:
        """PostgreSQL 저장소와 같은 규칙으로 보관본을 활성으로 되돌리고 실제로 되돌린 ID를 돌려준다."""

        def _key(d: DocumentRecord) -> tuple[str, str | None, str]:
            return d.source_type, d.linked_repo, d.source_filename

        docs = [d for d in self._docs.values() if d.tenant_id == tenant_id and d.workspace_id == workspace_id]
        active = {_key(d) for d in docs if d.status == DocumentStatus.ACTIVE}
        wanted = set(doc_ids)
        restored = [
            d.id for d in docs if d.id in wanted and d.status == DocumentStatus.ARCHIVED and _key(d) not in active
        ]
        for doc_id in restored:
            self.patch_document(doc_id, DocumentPatchRequest(status=DocumentStatus.ACTIVE))
        return restored

    def mark_drift(
        self,
        doc_id: UUID,
        latest_sha: str,
        pr_url: str | None,
        summary: str | None,
    ) -> DocumentRecord | None:
        doc = self._docs.get(doc_id)
        if not doc:
            return None
        updated = doc.model_copy(
            update={
                "latest_code_sha": latest_sha,
                "drift_status": DriftStatus.STALE_SUSPECTED,
                "drift_pr_url": pr_url,
                "drift_summary": summary,
                "updated_at": datetime.now(UTC),
            }
        )
        self._docs[doc_id] = updated
        return updated

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None:
        doc = self._docs.get(doc_id)
        if not doc:
            return None
        target_sha = commit_sha or doc.latest_code_sha or doc.verified_commit_sha
        updated = doc.model_copy(
            update={
                "verified_commit_sha": target_sha,
                "latest_code_sha": target_sha,
                "drift_status": DriftStatus.SYNCED,
                "drift_pr_url": None,
                "drift_summary": None,
                "updated_at": datetime.now(UTC),
            }
        )
        self._docs[doc_id] = updated
        return updated

    def hybrid_search(
        self,
        principal: Principal,
        query_text: str,
        query_embedding: list[float],
        embedding_model: str | None = None,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        # 1. Pre-filtering (RLS + optional tags/date/multi-workspace): 허용되지 않은 청크는 후보 풀에 진입 불가
        workspaces = filters.workspaces if filters and filters.workspaces else None
        allowed = [
            ch
            for ch in self._chunks.values()
            if _rls_allows(ch, principal, workspaces=workspaces)
            and _matches_filters(ch, self._docs.get(ch.document_id), filters)
        ]
        if not allowed:
            return []

        # 2. Embedding Space Guard: 다른 임베딩 모델로 생성된 청크와 조용히 섞여 비교되는 것을 차단
        if embedding_model:
            mismatched = {ch.embedding_model for ch in allowed if ch.embedding_model != embedding_model}
            if mismatched:
                raise ValueError(
                    f"Embedding space mismatch: query uses '{embedding_model}', "
                    f"but indexed chunks use {sorted(mismatched)}. Re-indexing required."
                )

        q_tokens = set(tokenize(query_text))
        q_ngrams = char_ngrams(query_text)
        dense_scored: list[tuple[ChunkRecord, float]] = []
        lex_scored: list[tuple[ChunkRecord, float]] = []
        trgm_scored: list[tuple[ChunkRecord, float]] = []

        for ch in allowed:
            d_score = _cosine(query_embedding, ch.embedding)
            dense_scored.append((ch, d_score))

            c_tokens = set(tokenize(ch.contextual_text))
            l_score = len(q_tokens & c_tokens) / max(len(q_tokens), 1)
            lex_scored.append((ch, l_score))

            if q_ngrams:
                c_ngrams = char_ngrams(ch.contextual_text)
                t_score = len(q_ngrams & c_ngrams) / max(len(q_ngrams), 1)
                if t_score >= 0.15:
                    trgm_scored.append((ch, t_score))

        dense_scored.sort(key=lambda x: x[1], reverse=True)
        lex_scored.sort(key=lambda x: x[1], reverse=True)
        trgm_scored.sort(key=lambda x: x[1], reverse=True)

        dense_rank = {ch.id: (rank, score) for rank, (ch, score) in enumerate(dense_scored[:30], start=1)}
        lex_rank = {ch.id: (rank, score) for rank, (ch, score) in enumerate(lex_scored[:30], start=1)}
        trgm_rank = {ch.id: (rank, score) for rank, (ch, score) in enumerate(trgm_scored[:30], start=1)}

        candidate_ids = set(dense_rank.keys()) | set(lex_rank.keys()) | set(trgm_rank.keys())
        results: list[RetrievedChunk] = []
        rrf_k = 60
        for cid in candidate_ids:
            ch = self._chunks[cid]
            doc = self._docs[ch.document_id]
            dr, ds = dense_rank.get(cid, (999, 0.0))
            lr, ls = lex_rank.get(cid, (999, 0.0))
            tr, ts = trgm_rank.get(cid, (999, 0.0))
            rrf = (
                (1.0 / (rrf_k + dr) if dr < 999 else 0.0)
                + (1.0 / (rrf_k + lr) if lr < 999 else 0.0)
                + (0.85 / (rrf_k + tr) if tr < 999 else 0.0)
            )
            results.append(
                RetrievedChunk(
                    chunk=ch,
                    document=doc,
                    dense_score=round(ds, 4),
                    lexical_score=round(ls, 4),
                    trigram_score=round(ts, 4),
                    rrf_score=round(rrf, 6),
                )
            )
        results.sort(key=lambda x: x.rrf_score, reverse=True)
        return results[:top_k]

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int:
        q_tokens = set(tokenize(query_text))
        if not q_tokens:
            return 0
        blocked_docs: set[UUID] = set()
        for ch in self._chunks.values():
            if ch.tenant_id != principal.tenant_id or ch.workspace_id != principal.workspace_id:
                continue
            if ch.doc_status != DocumentStatus.ACTIVE:
                continue
            if _rls_allows(ch, principal):
                continue
            c_tokens = set(tokenize(ch.contextual_text))
            if (len(q_tokens & c_tokens) / max(len(q_tokens), 1)) >= 0.30:
                blocked_docs.add(ch.document_id)
        return len(blocked_docs)

    def purge_archived_documents(
        self,
        tenant_id: str,
        workspace_id: str,
        older_than_days: int | None = None,
        dry_run: bool = False,
        doc_ids: list[UUID] | None = None,
    ) -> dict[str, int]:
        """PostgreSQL 저장소와 같은 규칙으로 보관(archived) 문서와 청크를 영구 삭제한다. 대사로 강등된 문서는 남긴다.

        doc_ids를 주면 그중에서만 지운다.
        """
        if older_than_days is not None and not 0 <= older_than_days <= MAX_PURGE_OLDER_THAN_DAYS:
            raise ValueError(
                f"older_than_days must be between 0 and {MAX_PURGE_OLDER_THAN_DAYS} (got {older_than_days})"
            )
        cutoff = (
            datetime.now(UTC) - timedelta(days=older_than_days)
            if older_than_days is not None
            else None
        )
        target_ids = {
            d.id
            for d in self._docs.values()
            if d.tenant_id == tenant_id
            and d.workspace_id == workspace_id
            and d.status == DocumentStatus.ARCHIVED
            and d.metabolism_status is None
            and (cutoff is None or d.updated_at < cutoff)
            and (doc_ids is None or d.id in doc_ids)
        }
        chunk_ids = [cid for cid, ch in self._chunks.items() if ch.document_id in target_ids]
        if not dry_run:
            # 청크를 먼저 지운 뒤 문서를 지운다(PostgreSQL 저장소와 같은 순서)
            for cid in chunk_ids:
                del self._chunks[cid]
            for did in target_ids:
                del self._docs[did]
        return {"documents": len(target_ids), "chunks": len(chunk_ids)}

    def save_trace(self, trace: QueryTrace) -> QueryTrace:
        self._traces[trace.trace_id] = trace
        return trace

    def get_trace(self, trace_id: UUID) -> QueryTrace | None:
        return self._traces.get(trace_id)

    def list_traces(self, limit: int = 50) -> list[QueryTrace]:
        items = sorted(self._traces.values(), key=lambda t: t.created_at, reverse=True)
        return items[:limit]

    def update_feedback(
        self,
        trace_id: UUID,
        feedback: str,
        reason: str | None = None,
        note: str | None = None,
    ) -> QueryTrace | None:
        trace = self._traces.get(trace_id)
        if not trace:
            return None
        updated = trace.model_copy(
            update={"feedback": feedback, "feedback_reason": reason, "feedback_note": note}
        )
        self._traces[trace_id] = updated
        return updated
