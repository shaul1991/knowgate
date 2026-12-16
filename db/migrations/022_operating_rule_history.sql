-- No FK to the live row: deleting a rule must keep its audit trail.
CREATE TABLE IF NOT EXISTS public.operating_rule_history (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rule_id UUID NOT NULL,
    rule_key TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('created', 'updated', 'deleted')),
    occurred_at TIMESTAMPTZ NOT NULL,
    actor JSONB NOT NULL DEFAULT '{"source":"manual"}',
    before_rule JSONB,
    after_rule JSONB,
    CHECK ((operation = 'created') = (before_rule IS NULL)),
    CHECK ((operation = 'deleted') = (after_rule IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_rule_history_tenant
    ON public.operating_rule_history (tenant_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_rule_history_rule
    ON public.operating_rule_history (tenant_id, rule_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_rule_history_key
    ON public.operating_rule_history (tenant_id, rule_key, id DESC);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.operating_rule_history FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT ON TABLE public.operating_rule_history TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.operating_rule_history FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.operating_rule_history ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.operating_rule_history FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS operating_rule_history_tenant ON public.operating_rule_history;
    CREATE POLICY operating_rule_history_tenant ON public.operating_rule_history TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;

-- The application sets audit metadata locally within a verified agent transaction.
-- Direct edits, including toggling a rule back on, end automatic management.
CREATE OR REPLACE FUNCTION public.record_operating_rule_change()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO public.operating_rule_history
        (tenant_id, rule_id, rule_key, operation, occurred_at, actor, before_rule, after_rule)
    VALUES (
        COALESCE(NEW.tenant_id, OLD.tenant_id),
        COALESCE(NEW.id, OLD.id),
        COALESCE(NEW.rule_key, OLD.rule_key),
        CASE TG_OP WHEN 'INSERT' THEN 'created' WHEN 'UPDATE' THEN 'updated' ELSE 'deleted' END,
        COALESCE(NEW.updated_at, clock_timestamp()),
        COALESCE(NULLIF(current_setting('app.rule_actor', true), '')::jsonb, '{"source":"manual"}'::jsonb),
        CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) - 'tenant_id' END,
        CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) - 'tenant_id' END
    );
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS operating_rule_audit ON public.operating_rules;
CREATE TRIGGER operating_rule_audit AFTER INSERT OR UPDATE OR DELETE ON public.operating_rules
    FOR EACH ROW EXECUTE FUNCTION public.record_operating_rule_change();
