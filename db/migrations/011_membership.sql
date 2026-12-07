-- Current memberships and immutable policy audit. No FK; application transactions own references.
CREATE TABLE IF NOT EXISTS auth_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    revoked_before TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, email)
);
CREATE TABLE IF NOT EXISTS auth_role_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('dev', 'design', 'manager', 'admin')),
    workspace_id TEXT NOT NULL DEFAULT '*',
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_by TEXT,
    revoked_at TIMESTAMPTZ,
    CHECK (role <> 'admin' OR workspace_id = '*')
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_role_grants_active
    ON auth_role_grants (tenant_id, email, role, workspace_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_role_grants_member
    ON auth_role_grants (tenant_id, email) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS auth_policy_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('cli', 'bootstrap', 'break_glass', 'admin_api')),
    action TEXT NOT NULL CHECK (action IN ('member_add', 'member_suspend', 'member_reactivate', 'grant', 'revoke', 'tokens_revoke')),
    target_email TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    roles_before TEXT[] NOT NULL,
    roles_after TEXT[] NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_auth_policy_events_tenant_created
    ON auth_policy_events (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_policy_events_target_created
    ON auth_policy_events (tenant_id, target_email, created_at DESC);

REVOKE ALL ON TABLE auth_memberships, auth_role_grants, auth_policy_events FROM PUBLIC, knowgate_app;
-- Table REVOKE does not remove pre-existing column ACLs. Clear them explicitly on reapplication.
REVOKE ALL (id, tenant_id, email, status, revoked_before, created_at, updated_at) ON auth_memberships FROM knowgate_app;
REVOKE ALL (id, tenant_id, email, role, workspace_id, granted_by, granted_at, revoked_by, revoked_at)
    ON auth_role_grants FROM knowgate_app;
REVOKE ALL (id, tenant_id, actor, actor_kind, action, target_email, workspace_id, roles_before, roles_after, reason, created_at)
    ON auth_policy_events FROM knowgate_app;
GRANT SELECT, INSERT ON auth_memberships, auth_role_grants, auth_policy_events TO knowgate_app;
GRANT UPDATE (status, updated_at, revoked_before) ON auth_memberships TO knowgate_app;
GRANT UPDATE (revoked_by, revoked_at) ON auth_role_grants TO knowgate_app;
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            CONTINUE;
        END IF;
        EXECUTE format('REVOKE ALL ON TABLE public.auth_memberships, public.auth_role_grants, public.auth_policy_events FROM %I', api_role);
        EXECUTE format('REVOKE ALL (id, tenant_id, email, status, revoked_before, created_at, updated_at) ON public.auth_memberships FROM %I', api_role);
        EXECUTE format('REVOKE ALL (id, tenant_id, email, role, workspace_id, granted_by, granted_at, revoked_by, revoked_at) ON public.auth_role_grants FROM %I', api_role);
        EXECUTE format('REVOKE ALL (id, tenant_id, actor, actor_kind, action, target_email, workspace_id, roles_before, roles_after, reason, created_at) ON public.auth_policy_events FROM %I', api_role);
    END LOOP;
END
$$;
REVOKE ALL (id, tenant_id, email, status, revoked_before, created_at, updated_at) ON auth_memberships FROM PUBLIC;
REVOKE ALL (id, tenant_id, email, role, workspace_id, granted_by, granted_at, revoked_by, revoked_at) ON auth_role_grants FROM PUBLIC;
REVOKE ALL (id, tenant_id, actor, actor_kind, action, target_email, workspace_id, roles_before, roles_after, reason, created_at) ON auth_policy_events FROM PUBLIC;
ALTER TABLE auth_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE auth_role_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_role_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE auth_policy_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_policy_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS auth_memberships_app_policy ON auth_memberships;
DROP POLICY IF EXISTS auth_role_grants_app_policy ON auth_role_grants;
DROP POLICY IF EXISTS auth_policy_events_app_policy ON auth_policy_events;
CREATE POLICY auth_memberships_app_policy ON auth_memberships FOR ALL TO knowgate_app USING (true) WITH CHECK (true);
CREATE POLICY auth_role_grants_app_policy ON auth_role_grants FOR ALL TO knowgate_app USING (true) WITH CHECK (true);
CREATE POLICY auth_policy_events_app_policy ON auth_policy_events FOR ALL TO knowgate_app USING (true) WITH CHECK (true);
