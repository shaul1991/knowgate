CREATE TABLE IF NOT EXISTS public.company_members (
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL CHECK (email = lower(email)),
    is_admin BOOLEAN NOT NULL DEFAULT false,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, email)
);
CREATE INDEX IF NOT EXISTS idx_company_members_admin
    ON public.company_members (tenant_id, email) WHERE is_admin;

CREATE TABLE IF NOT EXISTS public.company_member_directory (
    tenant_id TEXT PRIMARY KEY
);

REVOKE ALL ON public.company_member_directory FROM PUBLIC, knowgate_app;
GRANT INSERT ON public.company_member_directory TO knowgate_app;
ALTER TABLE public.company_member_directory ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_member_directory FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_member_directory_tenant ON public.company_member_directory;
CREATE POLICY company_member_directory_tenant ON public.company_member_directory
    FOR INSERT TO knowgate_app WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

REVOKE ALL ON public.company_members FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT ON public.company_members TO knowgate_app;
GRANT UPDATE (is_admin) ON public.company_members TO knowgate_app;
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.company_members, public.company_member_directory FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.company_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_members FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_members_tenant ON public.company_members;
CREATE POLICY company_members_tenant ON public.company_members FOR ALL TO knowgate_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
