CREATE TABLE IF NOT EXISTS public.task_hub_state (
    tenant_id TEXT NOT NULL,
    task_key TEXT NOT NULL CHECK (task_key ~ '^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,8}$'),
    claimed_by_device TEXT,
    claimed_by_agent TEXT,
    claimed_by_user TEXT,
    lease_until TIMESTAMPTZ,
    handoff_summary TEXT,
    next_step TEXT,
    git_ref TEXT,
    artifacts JSONB NOT NULL DEFAULT '[]'::jsonb,
    blocked_reason TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, task_key)
);

CREATE INDEX IF NOT EXISTS idx_task_hub_state_lease
    ON public.task_hub_state (tenant_id, lease_until)
    WHERE lease_until IS NOT NULL;

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.task_hub_state FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.task_hub_state TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.task_hub_state FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.task_hub_state ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.task_hub_state FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS task_hub_state_tenant ON public.task_hub_state;
    CREATE POLICY task_hub_state_tenant ON public.task_hub_state FOR ALL TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
