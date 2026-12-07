CREATE TABLE IF NOT EXISTS public.company_projects (
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL CHECK (project_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(project_id) <= 50),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, project_id)
);

CREATE TABLE IF NOT EXISTS public.company_project_repositories (
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    repository_id UUID NOT NULL DEFAULT gen_random_uuid(),
    github_path TEXT NOT NULL CHECK (github_path ~ '^[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}$'),
    role TEXT NOT NULL CHECK (length(btrim(role)) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, project_id, repository_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_company_project_repositories_unique
    ON public.company_project_repositories (tenant_id, project_id, lower(github_path));

DO $$
DECLARE
    tbl TEXT;
    api_role TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['company_projects', 'company_project_repositories'] LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, knowgate_app', tbl);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE public.%I TO knowgate_app', tbl);
        FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
                EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', tbl, api_role);
            END IF;
        END LOOP;
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS project_tenant_scope ON public.%I', tbl);
        EXECUTE format('CREATE POLICY project_tenant_scope ON public.%I FOR ALL TO knowgate_app '
                       'USING (tenant_id = current_setting(''app.tenant_id'', true)) '
                       'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', tbl);
    END LOOP;
END
$$;
