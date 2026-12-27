-- Execution control ledger: what was about to be sent to the tracker, and which node attempts failed.
-- Both tables are append-only for the app role. A row can hold work back or match a receipt; it never
-- authorizes a write, proves consent or counts as evidence. Additive only; safe to apply repeatedly.

-- One row per outbound phase, committed before the call. Only the transaction that inserted the row may send.
CREATE TABLE IF NOT EXISTS public.task_execution_jira_intents (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    task_key text NOT NULL,
    node_id text NOT NULL DEFAULT '@plan' CHECK (node_id = '@plan'),
    hub_lease_id uuid NOT NULL,
    user_id text NOT NULL CHECK (btrim(user_id) <> ''),
    request_id uuid NOT NULL,
    phase text NOT NULL CHECK (phase IN ('move','comment')),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    plan_digest text NOT NULL CHECK (plan_digest ~ '^[0-9a-f]{64}$'),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^[0-9a-f]{64}$'),
    expected_status text NOT NULL CHECK (btrim(expected_status) <> ''),
    comment_digest text,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,task_key,hub_lease_id,phase),
    UNIQUE (tenant_id,user_id,request_id,phase),
    FOREIGN KEY (tenant_id,task_key,node_id)
        REFERENCES public.task_execution_nodes(tenant_id,task_key,node_id),
    CHECK ((phase = 'move' AND comment_digest IS NULL) OR
           (phase = 'comment' AND comment_digest IS NOT NULL AND comment_digest ~ '^[0-9a-f]{64}$'))
);

-- One row per failed attempt. Any P0, or a fourth P1, stops the task.
CREATE TABLE IF NOT EXISTS public.task_execution_faults (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    task_key text NOT NULL,
    node_id text NOT NULL CHECK (node_id <> '@plan'),
    seq smallint NOT NULL CHECK (seq BETWEEN 1 AND 4),
    attempt integer NOT NULL CHECK (attempt > 0),
    lease_id uuid NOT NULL,
    user_id text NOT NULL CHECK (btrim(user_id) <> ''),
    plan_digest text NOT NULL CHECK (plan_digest ~ '^[0-9a-f]{64}$'),
    severity text NOT NULL CHECK (severity IN ('P0','P1')),
    code text NOT NULL CHECK (code IN ('integrity','scope','unsafe','timeout','unavailable')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,task_key,node_id,seq),
    UNIQUE (tenant_id,task_key,node_id,attempt),
    FOREIGN KEY (tenant_id,task_key,node_id)
        REFERENCES public.task_execution_nodes(tenant_id,task_key,node_id),
    CHECK ((severity = 'P0' AND code IN ('integrity','scope','unsafe')) OR
           (severity = 'P1' AND code IN ('timeout','unavailable')))
);

REVOKE ALL ON TABLE public.task_execution_jira_intents, public.task_execution_faults FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.task_execution_jira_intents, public.task_execution_faults FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.task_execution_jira_intents, public.task_execution_faults FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.task_execution_jira_intents, public.task_execution_faults FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.task_execution_jira_intents, public.task_execution_faults TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.task_execution_jira_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_jira_intents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_jira_intents_tenant ON public.task_execution_jira_intents;
CREATE POLICY task_execution_jira_intents_tenant ON public.task_execution_jira_intents FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

ALTER TABLE public.task_execution_faults ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_faults FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_faults_tenant ON public.task_execution_faults;
CREATE POLICY task_execution_faults_tenant ON public.task_execution_faults FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));
