-- 기기별 마지막 관측과 실제로 바뀐 파일 수만 보관한다. 명령이나 지침 본문은 저장하지 않는다.
CREATE TABLE IF NOT EXISTS public.ai_rule_observations (
    tenant_id TEXT NOT NULL,
    device TEXT NOT NULL CHECK (device ~ '^[a-z][a-z0-9-]{0,31}$'),
    reporter TEXT NOT NULL,
    observed_ms BIGINT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    source TEXT CHECK (source ~ '^[0-9a-f]{12}$'),
    state TEXT NOT NULL CHECK (state IN ('current', 'pending', 'held', 'offline', 'error')),
    pending SMALLINT NOT NULL CHECK (pending BETWEEN 0 AND 32),
    last_applied SMALLINT NOT NULL CHECK (last_applied BETWEEN 0 AND 32),
    applied_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, device),
    CHECK ((state = 'pending') = (pending > 0)),
    CHECK (source IS NOT NULL OR state IN ('held', 'offline', 'error')),
    CHECK ((applied_at IS NULL) = (last_applied = 0))
);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.ai_rule_observations FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.ai_rule_observations TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.ai_rule_observations FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.ai_rule_observations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.ai_rule_observations FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS ai_rule_observations_tenant ON public.ai_rule_observations;
    CREATE POLICY ai_rule_observations_tenant ON public.ai_rule_observations TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
