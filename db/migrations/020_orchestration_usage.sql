-- 서버의 모델 요청(019)과 기기에서 가져온 실행은 별도 원장이다.
CREATE TABLE IF NOT EXISTS public.orchestration_usage (
    tenant_id text NOT NULL,
    event_id text NOT NULL CHECK (event_id ~ '^[a-f0-9]{64}$'),
    task_key text NOT NULL CHECK (task_key ~ '^HUB-[1-9][0-9]{0,11}$'),
    device text NOT NULL,
    ended_at timestamptz NOT NULL,
    metrics jsonb NOT NULL CHECK (jsonb_typeof(metrics) = 'object'),
    cost_usd numeric CHECK (cost_usd >= 0),
    PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_orchestration_tenant_time
    ON public.orchestration_usage (tenant_id, ended_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orchestration_step_attempt
    ON public.orchestration_usage (tenant_id, task_key, (metrics->>'step_id'), (metrics->>'attempt'));
CREATE INDEX IF NOT EXISTS idx_orchestration_task_time
    ON public.orchestration_usage (tenant_id, task_key, ended_at DESC);

REVOKE ALL ON public.orchestration_usage FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, DELETE ON public.orchestration_usage TO knowgate_app;
DO $$
DECLARE
    api_role text;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON public.orchestration_usage FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.orchestration_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orchestration_usage FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS orchestration_tenant ON public.orchestration_usage;
CREATE POLICY orchestration_tenant ON public.orchestration_usage FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
