-- 기능별 마지막 장애 한 건. 요청·응답 본문, 키, 사용자 정보는 저장하지 않는다.
CREATE TABLE IF NOT EXISTS public.provider_incidents (
    tenant_id text NOT NULL,
    operation text NOT NULL CHECK (operation IN ('embed','chat','rerank')),
    reason text NOT NULL CHECK (reason IN ('monthly_cap','rate_limit','auth','upstream','timeout','network','request','unknown')),
    http_status integer CHECK (http_status BETWEEN 100 AND 599),
    failures bigint NOT NULL CHECK (failures > 0),
    started_at timestamptz NOT NULL,
    last_failed_at timestamptz NOT NULL,
    recovered_at timestamptz,
    PRIMARY KEY (tenant_id, operation)
);
REVOKE ALL ON public.provider_incidents FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, UPDATE ON public.provider_incidents TO knowgate_app;
DO $$
DECLARE
    api_role text;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON public.provider_incidents FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.provider_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provider_incidents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS provider_incidents_tenant ON public.provider_incidents;
CREATE POLICY provider_incidents_tenant ON public.provider_incidents FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
