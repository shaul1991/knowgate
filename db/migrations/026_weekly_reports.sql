CREATE TABLE IF NOT EXISTS public.weekly_reports (
    tenant_id text NOT NULL,
    monday date NOT NULL CHECK (extract(isodow from monday) = 1),
    source text NOT NULL CHECK (source IN ('personal','family','work')),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    execution text CHECK (execution IN ('completed','skipped','failed')),
    evaluation text CHECK (evaluation IN ('improved','stable','regressed','unmeasured')),
    improvement text CHECK (improvement IN ('verified','restored','unchanged','unmeasured')),
    monthly text CHECK (monthly IN ('verified','unchanged','unmeasured','not_due')),
    PRIMARY KEY (tenant_id, monday, source),
    CHECK (CASE WHEN source = 'personal'
        THEN execution IS NULL AND evaluation IS NOT NULL AND improvement IS NOT NULL AND monthly IS NOT NULL
        ELSE execution IS NOT NULL AND evaluation IS NULL AND improvement IS NULL AND monthly IS NULL END)
);
REVOKE ALL ON public.weekly_reports FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT ON public.weekly_reports TO knowgate_app;
DO $$
DECLARE
    api_role text;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON public.weekly_reports FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.weekly_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.weekly_reports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS weekly_tenant ON public.weekly_reports;
CREATE POLICY weekly_tenant ON public.weekly_reports FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
