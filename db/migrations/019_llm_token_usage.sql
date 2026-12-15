-- 공급자 호출별 수치만 보관한다. 요청/응답, 헤더, 사용자 식별자는 저장하지 않는다.
CREATE TABLE IF NOT EXISTS public.llm_token_usage (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    operation TEXT NOT NULL,
    failed BOOLEAN NOT NULL,
    input_tokens BIGINT CHECK (input_tokens >= 0),
    output_tokens BIGINT CHECK (output_tokens >= 0),
    total_tokens BIGINT CHECK (total_tokens >= 0),
    cost_usd NUMERIC CHECK (cost_usd >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_llm_usage_tenant_created
    ON public.llm_token_usage (tenant_id, created_at DESC);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.llm_token_usage FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, DELETE ON TABLE public.llm_token_usage TO knowgate_app;
    REVOKE ALL ON SEQUENCE public.llm_token_usage_id_seq FROM PUBLIC, knowgate_app;
    GRANT USAGE, SELECT ON SEQUENCE public.llm_token_usage_id_seq TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.llm_token_usage FROM %I', api_role);
            EXECUTE format('REVOKE ALL ON SEQUENCE public.llm_token_usage_id_seq FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.llm_token_usage ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.llm_token_usage FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS llm_token_usage_tenant ON public.llm_token_usage;
    CREATE POLICY llm_token_usage_tenant ON public.llm_token_usage FOR ALL TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
