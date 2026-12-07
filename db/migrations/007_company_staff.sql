CREATE TABLE IF NOT EXISTS public.auth_employee_access (
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL CHECK (email = lower(email)),
    disabled BOOLEAN NOT NULL,
    revoked_before TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, email)
);

CREATE TABLE IF NOT EXISTS public.company_project_managers (
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    email TEXT NOT NULL CHECK (email = lower(email)),
    assigned_by TEXT NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, project_id, email)
);

DO $$
DECLARE
    tbl TEXT;
    api_role TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['auth_employee_access', 'company_project_managers'] LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, knowgate_app', tbl);
        FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
                EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', tbl, api_role);
            END IF;
        END LOOP;
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
    END LOOP;
END
$$;

GRANT SELECT, INSERT, UPDATE ON public.auth_employee_access TO knowgate_app;
GRANT SELECT, INSERT, DELETE ON public.company_project_managers TO knowgate_app;

DROP POLICY IF EXISTS auth_employee_access_app ON public.auth_employee_access;
CREATE POLICY auth_employee_access_app ON public.auth_employee_access FOR ALL TO knowgate_app
    USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS project_manager_tenant ON public.company_project_managers;
CREATE POLICY project_manager_tenant ON public.company_project_managers FOR ALL TO knowgate_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
