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

    def list(
        self, reviewer: Reviewer, *, offset: int, limit: int, review_filter: str = "all",
    ) -> list[dict[str, Any]]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("""
                WITH page AS (
                    SELECT t.*, r.verdict, r.issue, r.note, r.updated_at AS review_updated_at
                    FROM public.query_traces t
                    LEFT JOIN public.mcp_trace_reviews r
                      ON r.tenant_id = t.tenant_id AND r.trace_id = t.trace_id AND r.reviewer_id = %s
                    WHERE t.tenant_id = %s AND (%s OR t.user_id = %s)
                      AND (%s = 'all' OR (%s = 'reported' AND t.feedback = 'down') OR
                           (%s = 'pending' AND r.verdict IS NULL))
                    ORDER BY t.created_at DESC, t.trace_id DESC LIMIT %s OFFSET %s
                )
                SELECT t.trace_id, t.workspace_id, t.user_id, t.query_text,
                       CASE WHEN visibility.allowed THEN t.mcp_answer END AS mcp_answer,
                       CASE WHEN visibility.allowed THEN t.mcp_citations END AS mcp_citations,
                       t.abstained,
                       CASE WHEN t.abstain_reason = 'DENIED_ACL' THEN 'LOW_RELEVANCE'
                            ELSE t.abstain_reason END AS abstain_reason,
                       t.feedback, t.feedback_reason, t.created_at,
                       t.verdict, t.issue, t.note, t.review_updated_at AS updated_at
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
                ORDER BY t.created_at DESC, t.trace_id DESC
            """, (reviewer.email, reviewer.tenant, reviewer.admin, reviewer.email,
                  review_filter, review_filter, review_filter, limit, offset,
                  reviewer.email, list(reviewer.document_roles)))
            return cur.fetchall()

    def admin_overview(self, reviewer: Reviewer) -> dict[str, Any]:
        if not reviewer.admin:
            raise PermissionError("Evaluation administrator required")
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            cur.execute("""
                SELECT count(*) FILTER (WHERE t.created_at >= now() - interval '7 days') AS recent_queries,
                       count(*) FILTER (WHERE t.feedback = 'down') AS reported_queries,
                       count(r.verdict) AS reviewed_by_you
                FROM public.query_traces t
                LEFT JOIN public.mcp_trace_reviews r
                  ON r.tenant_id = t.tenant_id AND r.trace_id = t.trace_id AND r.reviewer_id = %s
                WHERE t.tenant_id = %s
            """, (reviewer.email, reviewer.tenant))
            stats = cur.fetchone()
            cur.execute("""
                WITH visible AS (
                    SELECT workspace_id, count(*) AS active_documents,
                           count(*) FILTER (WHERE drift_status <> 'synced') AS flagged_documents,
                           max(updated_at) AS last_document_update
                    FROM public.documents
                    WHERE tenant_id = %s AND status = 'active' AND scope_labels = '{}'::jsonb
                      AND (tier = 'company' OR (tier = 'group' AND allowed_roles && %s::text[]))
                    GROUP BY workspace_id
                )
                SELECT *, (sum(active_documents) OVER ())::bigint AS visible_documents,
                       count(*) OVER () AS visible_workspaces
                FROM visible ORDER BY workspace_id LIMIT 100
            """, (reviewer.tenant, list(reviewer.document_roles)))
            rows = cur.fetchall()
            metadata = rows[0] if rows else {}
            return {
                **stats,
                "active_documents": metadata.get("visible_documents", 0),
                "workspace_count": metadata.get("visible_workspaces", 0),
                "workspaces": [
                    {key: value for key, value in row.items() if key not in {"visible_documents", "visible_workspaces"}}
                    for row in rows
                ],
            }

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
