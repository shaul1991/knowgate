CREATE TABLE IF NOT EXISTS public.company_skill_roles (
    tenant_id TEXT NOT NULL,
    role_id TEXT NOT NULL CHECK (role_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(role_id) <= 50),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    editor_emails TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, role_id)
);

ALTER TABLE public.company_project_repositories
    ADD COLUMN IF NOT EXISTS skill_role_ids TEXT[] NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS public.company_skills (
    tenant_id TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('company', 'role', 'project', 'repo')),
    scope_id TEXT NOT NULL CHECK (length(scope_id) <= 50),
    skill_key TEXT NOT NULL CHECK (skill_key ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(skill_key) <= 50),
    title TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 120),
    markdown TEXT NOT NULL CHECK (length(btrim(markdown)) BETWEEN 1 AND 8000),
    revision INTEGER NOT NULL CHECK (revision > 0),
    published_title TEXT,
    published_markdown TEXT,
    published_revision INTEGER CHECK (published_revision > 0 AND published_revision <= revision),
    published_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL,
    CHECK ((scope = 'company') = (scope_id = '')),
    CHECK (
        (published_revision IS NULL AND published_title IS NULL AND published_markdown IS NULL AND published_at IS NULL)
        OR
        (published_revision IS NOT NULL AND published_title IS NOT NULL AND published_markdown IS NOT NULL AND published_at IS NOT NULL)
    ),
    PRIMARY KEY (tenant_id, scope, scope_id, skill_key)
);

DO $$
DECLARE
    tbl TEXT;
    api_role TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['company_skill_roles', 'company_skills'] LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, knowgate_app', tbl);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE public.%I TO knowgate_app', tbl);
        FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
                EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', tbl, api_role);
            END IF;
        END LOOP;
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS skills_tenant ON public.%I', tbl);
        EXECUTE format('CREATE POLICY skills_tenant ON public.%I FOR ALL TO knowgate_app '
                      'USING (tenant_id = current_setting(''app.tenant_id'', true)) '
                      'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', tbl);
    END LOOP;
END
$$;
