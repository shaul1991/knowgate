-- Existing traces remain readable. Only future configured MCP calls have an answer snapshot.
ALTER TABLE public.query_traces ADD COLUMN IF NOT EXISTS mcp_answer TEXT;
ALTER TABLE public.query_traces ADD COLUMN IF NOT EXISTS mcp_citations JSONB;
ALTER TABLE public.query_traces ADD COLUMN IF NOT EXISTS mcp_evidence_document_ids UUID[];
CREATE INDEX IF NOT EXISTS idx_query_traces_tenant_order
    ON public.query_traces (tenant_id, created_at DESC, trace_id DESC);
CREATE INDEX IF NOT EXISTS idx_query_traces_owner_order
    ON public.query_traces (tenant_id, user_id, created_at DESC, trace_id DESC);

CREATE TABLE IF NOT EXISTS public.mcp_trace_reviews (
    tenant_id TEXT NOT NULL,
    trace_id UUID NOT NULL,
    reviewer_id TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail', 'needs_review')),
    issue TEXT NOT NULL DEFAULT '' CHECK (length(issue) <= 40),
    note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 2000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, trace_id, reviewer_id)
);

REVOKE ALL ON TABLE public.mcp_trace_reviews FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.mcp_trace_reviews TO knowgate_app;
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.mcp_trace_reviews FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.mcp_trace_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mcp_trace_reviews FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mcp_trace_reviews_app_policy ON public.mcp_trace_reviews;
CREATE POLICY mcp_trace_reviews_app_policy ON public.mcp_trace_reviews
    FOR ALL TO knowgate_app USING (true) WITH CHECK (true);
