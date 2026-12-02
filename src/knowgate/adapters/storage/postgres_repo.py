from __future__ import annotations

import json
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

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
)


def _vec_literal(embedding: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in embedding) + "]"


class PostgresKnowledgeRepository:
    """PostgreSQL 16 + pgvector + FTS + Forced RLS 기반 프로덕션 저장소."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url

    def _connect(self):
        return psycopg.connect(self.database_url, row_factory=dict_row)

    def save_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> DocumentRecord:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO documents (
                        id, tenant_id, workspace_id, title, tier, owner_id, allowed_roles, scope_labels,
                        status, doc_version, effective_date, valid_until, source_type, source_filename,
                        linked_repo, linked_paths, verified_commit_sha, latest_code_sha,
                        drift_status, drift_pr_url, drift_summary
                    ) VALUES (
                        %s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                    )
                    """,
                    (
                        doc.id, doc.tenant_id, doc.workspace_id, doc.title, doc.tier.value,
                        doc.owner_id, doc.allowed_roles, json.dumps(doc.scope_labels), doc.status.value, doc.doc_version,
                        doc.effective_date, doc.valid_until, doc.source_type, doc.source_filename,
                        doc.linked_repo, doc.linked_paths, doc.verified_commit_sha, doc.latest_code_sha,
                        doc.drift_status.value, doc.drift_pr_url, doc.drift_summary,
                    ),
                )
                for ch in chunks:
                    cur.execute(
                        """
                        INSERT INTO document_chunks (
                            id, document_id, tenant_id, workspace_id, chunk_index, section_path,
                            page_number, raw_text, contextual_text, embedding, embedding_model,
                            tier, owner_id, allowed_roles, scope_labels, doc_status
                        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::vector,%s,%s,%s,%s,%s::jsonb,%s)
                        """,
                        (
                            ch.id, ch.document_id, ch.tenant_id, ch.workspace_id, ch.chunk_index,
                            ch.section_path, ch.page_number, ch.raw_text, ch.contextual_text,
                            _vec_literal(ch.embedding), ch.embedding_model, ch.tier.value, ch.owner_id,
                            ch.allowed_roles, json.dumps(ch.scope_labels), ch.doc_status.value,
                        ),
                    )
            conn.commit()
        return doc

    def get_document(self, doc_id: UUID) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM documents WHERE id = %s", (doc_id,))
            row = cur.fetchone()
            return DocumentRecord(**row) if row else None

    def list_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM documents WHERE tenant_id = %s AND workspace_id = %s ORDER BY created_at DESC",
                (tenant_id, workspace_id),
            )
            return [DocumentRecord(**r) for r in cur.fetchall()]

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        existing = self.get_document(doc_id)
        if not existing:
            return None
        updates = patch.model_dump(exclude_none=True)
        merged = existing.model_copy(update=updates)
        with self._connect() as conn:
            with conn.cursor() as cur:
                # 트랜잭션 로컬(is_local=true) 관리자 동기화 플래그: deprecated/group 청크의 UPDATE WHERE 절이 SELECT RLS에 막히지 않도록 허용
                cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                cur.execute(
                    """
                    UPDATE documents
                    SET title=%s, tier=%s, allowed_roles=%s, scope_labels=%s::jsonb, status=%s, doc_version=%s,
                        valid_until=%s, linked_repo=%s, linked_paths=%s, drift_status=%s,
                        updated_at=now()
                    WHERE id=%s
                    RETURNING *
                    """,
                    (
                        merged.title, merged.tier.value, merged.allowed_roles, json.dumps(merged.scope_labels),
                        merged.status.value, merged.doc_version, merged.valid_until, merged.linked_repo,
                        merged.linked_paths, merged.drift_status.value, doc_id,
                    ),
                )
                row = cur.fetchone()
                # RLS 가드 컬럼 원자적 동기화
                cur.execute(
                    """
                    UPDATE document_chunks
                    SET tier=%s, allowed_roles=%s, scope_labels=%s::jsonb, doc_status=%s
                    WHERE document_id=%s
                    """,
                    (merged.tier.value, merged.allowed_roles, json.dumps(merged.scope_labels), merged.status.value, doc_id),
                )
            conn.commit()
        return DocumentRecord(**row) if row else None

    def mark_drift(
        self,
        doc_id: UUID,
        latest_sha: str,
        pr_url: str | None,
        summary: str | None,
    ) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE documents
                SET latest_code_sha=%s, drift_status=%s, drift_pr_url=%s, drift_summary=%s, updated_at=now()
                WHERE id=%s RETURNING *
                """,
                (latest_sha, DriftStatus.STALE_SUSPECTED.value, pr_url, summary, doc_id),
            )
            row = cur.fetchone()
            conn.commit()
            return DocumentRecord(**row) if row else None

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE documents
                SET verified_commit_sha = COALESCE(%s, latest_code_sha, verified_commit_sha),
                    latest_code_sha = COALESCE(%s, latest_code_sha, verified_commit_sha),
                    drift_status = %s,
                    drift_pr_url = NULL,
                    drift_summary = NULL,
                    updated_at = now()
                WHERE id=%s RETURNING *
                """,
                (commit_sha, commit_sha, DriftStatus.SYNCED.value, doc_id),
            )
            row = cur.fetchone()
            conn.commit()
            return DocumentRecord(**row) if row else None

    def hybrid_search(
        self,
        principal: Principal,
        query_text: str,
        query_embedding: list[float],
        embedding_model: str | None = None,
        top_k: int = 20,
    ) -> list[RetrievedChunk]:
        vec = _vec_literal(query_embedding)
        roles_csv = ",".join(principal.roles)
        with self._connect() as conn, conn.cursor() as cur:
            # Forced RLS 세션 컨텍스트 설정 (Pre-filtering)
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (principal.tenant_id,))
            cur.execute("SELECT set_config('app.workspace_id', %s, true)", (principal.workspace_id,))
            cur.execute("SELECT set_config('app.user_id', %s, true)", (principal.user_id,))
            cur.execute("SELECT set_config('app.user_roles', %s, true)", (roles_csv,))
            cur.execute("SELECT set_config('app.request_context', %s, true)", (json.dumps(principal.context),))

            cur.execute(
                """
                WITH dense AS (
                    SELECT id, 1 - (embedding <=> %s::vector) AS dense_score,
                           ROW_NUMBER() OVER (ORDER BY embedding <=> %s::vector) AS dr
                    FROM document_chunks
                    LIMIT 30
                ),
                lexical AS (
                    SELECT id, ts_rank(fts_vector, plainto_tsquery('simple', %s)) AS lex_score,
                           ROW_NUMBER() OVER (ORDER BY ts_rank(fts_vector, plainto_tsquery('simple', %s)) DESC) AS lr
                    FROM document_chunks
                    WHERE fts_vector @@ plainto_tsquery('simple', %s)
                    LIMIT 30
                ),
                fused AS (
                    SELECT COALESCE(d.id, l.id) AS chunk_id,
                           COALESCE(d.dense_score, 0.0) AS dense_score,
                           COALESCE(l.lex_score, 0.0) AS lex_score,
                           (CASE WHEN d.dr IS NOT NULL THEN 1.0 / (60 + d.dr) ELSE 0.0 END) +
                           (CASE WHEN l.lr IS NOT NULL THEN 1.0 / (60 + l.lr) ELSE 0.0 END) AS rrf_score
                    FROM dense d
                    FULL OUTER JOIN lexical l ON d.id = l.id
                    ORDER BY rrf_score DESC
                    LIMIT %s
                )
                SELECT c.id, c.document_id, c.tenant_id, c.workspace_id, c.chunk_index,
                       c.section_path, c.page_number, c.raw_text, c.contextual_text,
                       c.embedding_model, c.tier, c.owner_id, c.allowed_roles, c.scope_labels, c.doc_status,
                       f.dense_score, f.lex_score, f.rrf_score
                FROM fused f
                JOIN document_chunks c ON c.id = f.chunk_id
                ORDER BY f.rrf_score DESC
                """,
                (vec, vec, query_text, query_text, query_text, top_k),
            )
            rows = cur.fetchall()

        if embedding_model:
            mismatched = {r["embedding_model"] for r in rows if r["embedding_model"] != embedding_model}
            if mismatched:
                raise ValueError(
                    f"Embedding space mismatch: query uses '{embedding_model}', "
                    f"but indexed chunks use {sorted(mismatched)}. Re-indexing required."
                )

        results: list[RetrievedChunk] = []
        for r in rows:
            doc = self.get_document(r["document_id"])
            if not doc:
                continue
            ch = ChunkRecord(
                id=r["id"],
                document_id=r["document_id"],
                tenant_id=r["tenant_id"],
                workspace_id=r["workspace_id"],
                chunk_index=r["chunk_index"],
                section_path=r["section_path"],
                page_number=r["page_number"],
                raw_text=r["raw_text"],
                contextual_text=r["contextual_text"],
                embedding=[],
                embedding_model=r["embedding_model"],
                tier=KnowledgeTier(r["tier"]),
                owner_id=r["owner_id"],
                allowed_roles=r["allowed_roles"],
                scope_labels=r["scope_labels"] or {},
                doc_status=DocumentStatus(r["doc_status"]),
            )
            results.append(
                RetrievedChunk(
                    chunk=ch,
                    document=doc,
                    dense_score=float(r["dense_score"]),
                    lexical_score=float(r["lex_score"]),
                    rrf_score=float(r["rrf_score"]),
                )
            )
        return results

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int:
        # Forced RLS 환경에서는 관리자 감사 전용 뷰/롤을 통해서만 집계 (MVP 기본 0 반환)
        return 0

    def save_trace(self, trace: QueryTrace) -> QueryTrace:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO query_traces (
                    trace_id, tenant_id, workspace_id, user_id, user_roles, query_text,
                    abstained, abstain_reason, retrieved_chunk_ids, cited_chunk_ids,
                    acl_blocked_count, rerank_top_score, latency_breakdown, token_usage
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)
                """,
                (
                    trace.trace_id, trace.tenant_id, trace.workspace_id, trace.user_id,
                    trace.user_roles, trace.query_text, trace.abstained, trace.abstain_reason,
                    trace.retrieved_chunk_ids, trace.cited_chunk_ids, trace.acl_blocked_count,
                    trace.rerank_top_score, json.dumps(trace.latency_breakdown),
                    json.dumps(trace.token_usage),
                ),
            )
            conn.commit()
        return trace

    def get_trace(self, trace_id: UUID) -> QueryTrace | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM query_traces WHERE trace_id = %s", (trace_id,))
            row = cur.fetchone()
            return QueryTrace(**row) if row else None

    def list_traces(self, limit: int = 50) -> list[QueryTrace]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM query_traces ORDER BY created_at DESC LIMIT %s", (limit,))
            return [QueryTrace(**r) for r in cur.fetchall()]

    def update_feedback(
        self,
        trace_id: UUID,
        feedback: str,
        reason: str | None = None,
        note: str | None = None,
    ) -> QueryTrace | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE query_traces
                SET feedback=%s, feedback_reason=%s, feedback_note=%s
                WHERE trace_id=%s RETURNING *
                """,
                (feedback, reason, note, trace_id),
            )
            row = cur.fetchone()
            conn.commit()
            return QueryTrace(**row) if row else None
