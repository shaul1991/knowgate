CREATE TABLE IF NOT EXISTS public.auth_browser_sessions (
    session_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '18 hours')
);

CREATE INDEX IF NOT EXISTS idx_auth_browser_sessions_expiry ON public.auth_browser_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_browser_sessions_employee
    ON public.auth_browser_sessions (tenant_id, email) WHERE revoked_at IS NULL;
REVOKE ALL ON TABLE public.auth_browser_sessions FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.auth_browser_sessions TO knowgate_app;
GRANT UPDATE (revoked_at) ON TABLE public.auth_browser_sessions TO knowgate_app;
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.auth_browser_sessions FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;
ALTER TABLE public.auth_browser_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_browser_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS auth_browser_sessions_app ON public.auth_browser_sessions;
CREATE POLICY auth_browser_sessions_app ON public.auth_browser_sessions FOR ALL TO knowgate_app
    USING (true) WITH CHECK (true);
