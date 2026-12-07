from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any
from uuid import UUID

from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository, _SET_RLS_CONTEXT_SQL
from knowgate.domain.models import AskResponse, Principal


@dataclass(frozen=True)
class Reviewer:
    tenant: str
    email: str
    admin: bool
    document_roles: tuple[str, ...]


class CompanyEvaluationStore:
    def __init__(self, repository: PostgresKnowledgeRepository) -> None:
        self.repo = repository

    def capture(self, principal: Principal, response: AskResponse) -> None:
        citations = [{"title": c.document_title, "document_id": str(c.document_id)} for c in response.citations]
        with self.repo._connect() as conn, conn.cursor() as cur:
            # Associate all retrieved evidence, including sources the model did not cite.
            cur.execute(_SET_RLS_CONTEXT_SQL, (
                principal.tenant_id, principal.workspace_id, principal.user_id,
                ",".join(principal.roles), json.dumps(principal.context),
            ))
            cur.execute("""
                UPDATE public.query_traces t SET mcp_answer = %s, mcp_citations = %s,
                    mcp_evidence_document_ids = (
                        SELECT CASE WHEN count(*) = count(c.id)
                            THEN COALESCE(array_agg(DISTINCT c.document_id), '{}'::uuid[]) END
                        FROM (
                            SELECT DISTINCT unnest(t.retrieved_chunk_ids || t.cited_chunk_ids) AS id
                        ) evidence
                        LEFT JOIN public.document_chunks c ON c.id = evidence.id
                    )
                WHERE trace_id = %s AND tenant_id = %s AND user_id = %s
            """, (response.answer, Jsonb(citations), response.trace_id, principal.tenant_id, principal.user_id))
            conn.commit()

    def list(self, reviewer: Reviewer, *, offset: int, limit: int) -> list[dict[str, Any]]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("""
                WITH page AS (
                    SELECT * FROM public.query_traces
                    WHERE tenant_id = %s AND (%s OR user_id = %s)
                    ORDER BY created_at DESC, trace_id DESC LIMIT %s OFFSET %s
                )
                SELECT t.trace_id, t.workspace_id, t.user_id, t.query_text,
                       CASE WHEN visibility.allowed THEN t.mcp_answer END AS mcp_answer,
                       CASE WHEN visibility.allowed THEN t.mcp_citations END AS mcp_citations,
                       t.abstained,
                       CASE WHEN t.abstain_reason = 'DENIED_ACL' THEN 'LOW_RELEVANCE'
                            ELSE t.abstain_reason END AS abstain_reason,
                       t.feedback, t.feedback_reason, t.created_at,
                       r.verdict, r.issue, r.note, r.updated_at
                FROM page t
                CROSS JOIN LATERAL (
                    SELECT t.user_id = %s OR (
                        t.mcp_evidence_document_ids IS NOT NULL AND NOT EXISTS (
                            SELECT 1 FROM unnest(t.mcp_evidence_document_ids) evidence(id)
                            WHERE NOT EXISTS (
                                SELECT 1 FROM public.documents d
                                WHERE d.id = evidence.id AND d.tenant_id = t.tenant_id
                                  AND d.workspace_id = t.workspace_id AND d.status = 'active'
                                  AND d.scope_labels = '{}'::jsonb
                                  AND (d.tier = 'company' OR (d.tier = 'group' AND d.allowed_roles && %s::text[]))
                            )
                        )
                    ) AS allowed
                ) visibility
                LEFT JOIN public.mcp_trace_reviews r
                  ON r.tenant_id = t.tenant_id AND r.trace_id = t.trace_id AND r.reviewer_id = %s
                ORDER BY t.created_at DESC, t.trace_id DESC
            """, (reviewer.tenant, reviewer.admin, reviewer.email, limit, offset,
                  reviewer.email, list(reviewer.document_roles), reviewer.email))
            return cur.fetchall()

    def review(
        self, reviewer: Reviewer, trace_id: UUID, *, verdict: str, issue: str, note: str,
    ) -> bool:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("""
                INSERT INTO public.mcp_trace_reviews (tenant_id, trace_id, reviewer_id, verdict, issue, note)
                SELECT tenant_id, trace_id, %s, %s, %s, %s
                FROM public.query_traces WHERE tenant_id = %s AND trace_id = %s AND (%s OR user_id = %s)
                ON CONFLICT (tenant_id, trace_id, reviewer_id) DO UPDATE SET
                  verdict = excluded.verdict, issue = excluded.issue, note = excluded.note, updated_at = now()
                RETURNING trace_id
            """, (reviewer.email, verdict, issue, note, reviewer.tenant, trace_id, reviewer.admin, reviewer.email))
            saved = cur.fetchone() is not None
            conn.commit()
            return saved
