CREATE TABLE IF NOT EXISTS public.mcp_activity_log (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    user_id TEXT NOT NULL DEFAULT '',
    client_label TEXT NOT NULL DEFAULT '',
    client_name TEXT NOT NULL DEFAULT '',
    client_version TEXT NOT NULL DEFAULT '',
    mcp_method TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    workspace_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    latency_ms DOUBLE PRECISION,
    client_ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mcp_activity_tenant_created
    ON public.mcp_activity_log (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_mcp_activity_tenant_client
    ON public.mcp_activity_log (tenant_id, client_label, created_at DESC);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.mcp_activity_log FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, DELETE ON TABLE public.mcp_activity_log TO knowgate_app;
    REVOKE ALL ON SEQUENCE public.mcp_activity_log_id_seq FROM PUBLIC, knowgate_app;
    GRANT USAGE, SELECT ON SEQUENCE public.mcp_activity_log_id_seq TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.mcp_activity_log FROM %I', api_role);
            EXECUTE format('REVOKE ALL ON SEQUENCE public.mcp_activity_log_id_seq FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.mcp_activity_log ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.mcp_activity_log FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS mcp_activity_log_tenant ON public.mcp_activity_log;
    CREATE POLICY mcp_activity_log_tenant ON public.mcp_activity_log FOR ALL TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
