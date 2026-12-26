-- Task execution ledger: plan nodes with leases, write-path reservations, verification evidence,
-- one-time decision tokens and external-effect intents. Additive only; safe to apply repeatedly.

-- Lets a later release time out an abandoned worklog attempt. Nullable, so older releases ignore it.
ALTER TABLE public.task_hub_state ADD COLUMN IF NOT EXISTS worklog_attempt_expires_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS public.task_execution_nodes (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    task_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'blocked', 'done', 'failed')),
    depends_on TEXT[] NOT NULL DEFAULT '{}',
    write_paths TEXT[] NOT NULL DEFAULT '{}',
    -- The latest lease. It is held only while status is 'running' and lease_expires_at is in the future.
    lease_id UUID,
    holder TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    last_step TEXT,
    next_action TEXT,
    head_sha TEXT,
    blocked_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, task_key, node_id),
    CHECK (status <> 'running' OR (lease_id IS NOT NULL AND holder IS NOT NULL AND lease_expires_at IS NOT NULL)),
    CHECK (status <> 'blocked' OR blocked_reason IS NOT NULL)
);

-- One row per write path a running node has reserved. The primary key is what stops two nodes
-- from reserving the same path at the same time.
CREATE TABLE IF NOT EXISTS public.task_execution_path_locks (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    repo TEXT NOT NULL,
    normalized_path TEXT NOT NULL CHECK (normalized_path <> ''),
    task_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    lease_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, repo, normalized_path),
    FOREIGN KEY (tenant_id, task_key, node_id) REFERENCES public.task_execution_nodes ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS task_execution_path_locks_node
    ON public.task_execution_path_locks (tenant_id, task_key, node_id);

-- Append-only: the app role can insert and read, never change or delete.
CREATE TABLE IF NOT EXISTS public.task_execution_evidence (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    task_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    lease_id UUID NOT NULL,
    repo TEXT NOT NULL,
    base_sha TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    contract_digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    verifier TEXT NOT NULL,
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('pass', 'fail', 'error')),
    artifact_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, evidence_digest),
    FOREIGN KEY (tenant_id, task_key, node_id) REFERENCES public.task_execution_nodes
);
CREATE INDEX IF NOT EXISTS task_execution_evidence_node
    ON public.task_execution_evidence (tenant_id, task_key, node_id, recorded_at);

CREATE TABLE IF NOT EXISTS public.task_execution_decisions (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    decision_id UUID NOT NULL,
    task_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    consumed_at TIMESTAMPTZ,
    consumed_by_effect_key TEXT,
    PRIMARY KEY (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, task_key, node_id) REFERENCES public.task_execution_nodes,
    CHECK ((consumed_at IS NULL) = (consumed_by_effect_key IS NULL))
);

-- effect_key is derived from tenant, node, action, target and target_version only. A retry keeps
-- the key and raises retry_count, so one effect can never be recorded as two.
CREATE TABLE IF NOT EXISTS public.task_execution_effects (
    tenant_id TEXT NOT NULL CHECK (btrim(tenant_id) <> ''),
    effect_key TEXT NOT NULL,
    task_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    target_version TEXT NOT NULL,
    intent_digest TEXT NOT NULL,
    lease_id UUID NOT NULL,
    decision_id UUID,
    status TEXT NOT NULL DEFAULT 'intended' CHECK (status IN ('intended', 'confirmed')),
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    receipt JSONB,
    receipt_digest TEXT,
    intended_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    confirmed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, effect_key),
    FOREIGN KEY (tenant_id, task_key, node_id) REFERENCES public.task_execution_nodes,
    FOREIGN KEY (tenant_id, decision_id) REFERENCES public.task_execution_decisions,
    CHECK ((status = 'confirmed') = (receipt_digest IS NOT NULL)),
    CHECK ((status = 'confirmed') = (confirmed_at IS NOT NULL))
);

REVOKE ALL ON TABLE public.task_execution_nodes, public.task_execution_path_locks, public.task_execution_evidence,
    public.task_execution_decisions, public.task_execution_effects FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.task_execution_nodes, public.task_execution_path_locks,
            public.task_execution_evidence, public.task_execution_decisions, public.task_execution_effects FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.task_execution_nodes, public.task_execution_path_locks,
            public.task_execution_evidence, public.task_execution_decisions, public.task_execution_effects
            FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.task_execution_nodes, public.task_execution_path_locks,
            public.task_execution_evidence, public.task_execution_decisions, public.task_execution_effects
            FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON TABLE public.task_execution_nodes TO knowgate_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.task_execution_path_locks TO knowgate_app;
GRANT SELECT, INSERT ON TABLE public.task_execution_evidence TO knowgate_app;
GRANT SELECT, INSERT ON TABLE public.task_execution_decisions TO knowgate_app;
GRANT UPDATE (consumed_at, consumed_by_effect_key) ON TABLE public.task_execution_decisions TO knowgate_app;
GRANT SELECT, INSERT ON TABLE public.task_execution_effects TO knowgate_app;
GRANT UPDATE (status, retry_count, receipt, receipt_digest, confirmed_at)
    ON TABLE public.task_execution_effects TO knowgate_app;

-- An empty app.tenant_id names no tenant: every policy refuses it, and no row may carry a blank tenant_id.
ALTER TABLE public.task_execution_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_nodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_nodes_tenant ON public.task_execution_nodes;
CREATE POLICY task_execution_nodes_tenant ON public.task_execution_nodes FOR ALL TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.task_execution_path_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_path_locks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_path_locks_tenant ON public.task_execution_path_locks;
CREATE POLICY task_execution_path_locks_tenant ON public.task_execution_path_locks FOR ALL TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.task_execution_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_evidence_tenant ON public.task_execution_evidence;
CREATE POLICY task_execution_evidence_tenant ON public.task_execution_evidence FOR ALL TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- A decision can be updated only while it is unconsumed, and the update must consume it. So the
-- database itself refuses a second use and refuses to put a used decision back.
ALTER TABLE public.task_execution_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_decisions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_decisions_read ON public.task_execution_decisions;
CREATE POLICY task_execution_decisions_read ON public.task_execution_decisions FOR SELECT TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS task_execution_decisions_issue ON public.task_execution_decisions;
CREATE POLICY task_execution_decisions_issue ON public.task_execution_decisions FOR INSERT TO knowgate_app
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NULL);
DROP POLICY IF EXISTS task_execution_decisions_consume ON public.task_execution_decisions;
CREATE POLICY task_execution_decisions_consume ON public.task_execution_decisions FOR UPDATE TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NULL)
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND consumed_at IS NOT NULL);

-- A confirmed effect is final: its receipt cannot be replaced.
ALTER TABLE public.task_execution_effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_effects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_effects_read ON public.task_execution_effects;
CREATE POLICY task_execution_effects_read ON public.task_execution_effects FOR SELECT TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS task_execution_effects_intend ON public.task_execution_effects;
CREATE POLICY task_execution_effects_intend ON public.task_execution_effects FOR INSERT TO knowgate_app
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND status = 'intended');
DROP POLICY IF EXISTS task_execution_effects_settle ON public.task_execution_effects;
CREATE POLICY task_execution_effects_settle ON public.task_execution_effects FOR UPDATE TO knowgate_app
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND status = 'intended')
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
