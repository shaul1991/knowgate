-- RustSSO console login storage: single-use login flows, console sessions and the replay ledger for
-- back-channel logout tokens. Additive only; safe to apply repeatedly.
-- Identifiers a browser or token presents (flow, browser binding, state, session, jti) are stored as
-- SHA-256 only. The nonce and PKCE verifier have to be read back once, so they are stored as they are;
-- they are useless without the authorization code, and expired flows are deleted.

CREATE TABLE IF NOT EXISTS public.rustsso_oidc_flows (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    flow_id_hash TEXT NOT NULL CHECK (flow_id_hash ~ '^[0-9a-f]{64}$'),
    browser_binding_hash TEXT NOT NULL CHECK (browser_binding_hash ~ '^[0-9a-f]{64}$'),
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    state_hash TEXT NOT NULL CHECK (state_hash ~ '^[0-9a-f]{64}$'),
    nonce TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    next_path TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, flow_id_hash)
);
CREATE INDEX IF NOT EXISTS rustsso_oidc_flows_expiry ON public.rustsso_oidc_flows (tenant_id, expires_at);

CREATE TABLE IF NOT EXISTS public.rustsso_console_sessions (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    session_id_hash TEXT NOT NULL CHECK (session_id_hash ~ '^[0-9a-f]{64}$'),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    binding_version BIGINT NOT NULL CHECK (binding_version >= 1),
    sid TEXT,
    auth_time TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT CHECK (revoke_reason IN ('rotated', 'local_logout', 'backchannel_logout')),
    PRIMARY KEY (tenant_id, session_id_hash),
    CHECK (idle_expires_at <= absolute_expires_at),
    CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
-- At most one unrevoked session per subject. Back-channel logout also finds its sessions here.
CREATE UNIQUE INDEX IF NOT EXISTS rustsso_console_sessions_live
    ON public.rustsso_console_sessions (tenant_id, issuer, subject) WHERE revoked_at IS NULL;

-- Append-only: the app role can insert and read, never change or delete.
CREATE TABLE IF NOT EXISTS public.rustsso_backchannel_jtis (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    issuer TEXT NOT NULL,
    jti_hash TEXT NOT NULL CHECK (jti_hash ~ '^[0-9a-f]{64}$'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, issuer, jti_hash)
);

REVOKE ALL ON TABLE public.rustsso_oidc_flows, public.rustsso_console_sessions, public.rustsso_backchannel_jtis
    FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.rustsso_oidc_flows, public.rustsso_console_sessions,
            public.rustsso_backchannel_jtis FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.rustsso_oidc_flows, public.rustsso_console_sessions,
            public.rustsso_backchannel_jtis FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.rustsso_oidc_flows, public.rustsso_console_sessions,
            public.rustsso_backchannel_jtis FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT, DELETE ON TABLE public.rustsso_oidc_flows TO knowgate_app;
GRANT UPDATE (consumed_at) ON TABLE public.rustsso_oidc_flows TO knowgate_app;
GRANT SELECT, INSERT ON TABLE public.rustsso_console_sessions TO knowgate_app;
GRANT UPDATE (last_seen_at, idle_expires_at, revoked_at, revoke_reason)
    ON TABLE public.rustsso_console_sessions TO knowgate_app;
GRANT SELECT, INSERT ON TABLE public.rustsso_backchannel_jtis TO knowgate_app;

-- An empty app.tenant_id names no tenant: every policy refuses it.
-- A flow can be updated only while it is unconsumed, and the update must consume it. So the database
-- itself refuses a second use. Only expired flows can be deleted.
ALTER TABLE public.rustsso_oidc_flows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rustsso_oidc_flows FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rustsso_oidc_flows_read ON public.rustsso_oidc_flows;
CREATE POLICY rustsso_oidc_flows_read ON public.rustsso_oidc_flows FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS rustsso_oidc_flows_begin ON public.rustsso_oidc_flows;
CREATE POLICY rustsso_oidc_flows_begin ON public.rustsso_oidc_flows FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NULL);
DROP POLICY IF EXISTS rustsso_oidc_flows_consume ON public.rustsso_oidc_flows;
CREATE POLICY rustsso_oidc_flows_consume ON public.rustsso_oidc_flows FOR UPDATE TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NULL)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NOT NULL);
DROP POLICY IF EXISTS rustsso_oidc_flows_prune ON public.rustsso_oidc_flows;
CREATE POLICY rustsso_oidc_flows_prune ON public.rustsso_oidc_flows FOR DELETE TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND expires_at <= clock_timestamp());

-- A revoked session is final: no update can reach it again.
ALTER TABLE public.rustsso_console_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rustsso_console_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rustsso_console_sessions_read ON public.rustsso_console_sessions;
CREATE POLICY rustsso_console_sessions_read ON public.rustsso_console_sessions FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS rustsso_console_sessions_open ON public.rustsso_console_sessions;
CREATE POLICY rustsso_console_sessions_open ON public.rustsso_console_sessions FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND revoked_at IS NULL);
DROP POLICY IF EXISTS rustsso_console_sessions_change ON public.rustsso_console_sessions;
CREATE POLICY rustsso_console_sessions_change ON public.rustsso_console_sessions FOR UPDATE TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND revoked_at IS NULL)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.rustsso_backchannel_jtis ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rustsso_backchannel_jtis FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rustsso_backchannel_jtis_tenant ON public.rustsso_backchannel_jtis;
CREATE POLICY rustsso_backchannel_jtis_tenant ON public.rustsso_backchannel_jtis FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
