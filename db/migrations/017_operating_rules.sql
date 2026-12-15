CREATE TABLE IF NOT EXISTS public.operating_rules (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_key TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'workflow',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT 'all',
    enabled BOOLEAN NOT NULL DEFAULT true,
    priority INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, rule_key)
);

CREATE INDEX IF NOT EXISTS idx_operating_rules_tenant_order
    ON public.operating_rules (tenant_id, enabled DESC, priority ASC, created_at ASC);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.operating_rules FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.operating_rules TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.operating_rules FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.operating_rules ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.operating_rules FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS operating_rules_tenant ON public.operating_rules;
    CREATE POLICY operating_rules_tenant ON public.operating_rules FOR ALL TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
