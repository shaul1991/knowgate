-- What the improvement loop needs to read finished runs, and room for a mode change in its history.
-- Additive only; safe to apply repeatedly.

-- The ledger (038) keeps a plan only as a digest, without its labels, its user or the task it goes back to, so a plan
-- cannot be read back from it. One row per enrolled personal task, written once. The plan is still worth nothing
-- unless its digest equals the one in the '@plan' row.
CREATE TABLE IF NOT EXISTS public.task_execution_plans (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    task_key text NOT NULL,
    node_id text NOT NULL DEFAULT '@plan' CHECK (node_id = '@plan'),
    user_id text NOT NULL CHECK (btrim(user_id) <> ''),
    labels text[] NOT NULL,              -- of the ticket when the plan was enrolled
    binding jsonb NOT NULL,              -- plan, labels, delegation and effects of the PlanBinding
    relation text NOT NULL CHECK (relation IN ('origin','rerun','followup','unknown')),
    origin_task_key text NOT NULL,
    origin_candidate_id text,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,task_key),
    FOREIGN KEY (tenant_id,task_key,node_id)
        REFERENCES public.task_execution_nodes(tenant_id,task_key,node_id),
    CHECK (relation <> 'origin' OR origin_task_key = task_key)
);

REVOKE ALL ON TABLE public.task_execution_plans FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach this one.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.task_execution_plans FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.task_execution_plans FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.task_execution_plans FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.task_execution_plans TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.task_execution_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_execution_plans FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_execution_plans_tenant ON public.task_execution_plans;
CREATE POLICY task_execution_plans_tenant ON public.task_execution_plans FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

-- A mode change belongs to no candidate. Its row has 'mode:<from>' and 'mode:<to>' as statuses, so the daily limits,
-- which count new candidates and their statuses, do not see it.
ALTER TABLE public.improvement_events ALTER COLUMN candidate_id DROP NOT NULL;
ALTER TABLE public.improvement_events ALTER COLUMN content_digest DROP NOT NULL;
ALTER TABLE public.improvement_events ALTER COLUMN evidence_digest DROP NOT NULL;
ALTER TABLE public.improvement_events ALTER COLUMN trust_level DROP NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'improvement_events_subject'
                   AND conrelid = 'public.improvement_events'::regclass) THEN
        -- breaks-previous-version: it does not; the previous version always fills these columns and writes no 'mode:' status
        ALTER TABLE public.improvement_events ADD CONSTRAINT improvement_events_subject CHECK (
            CASE WHEN to_status LIKE 'mode:%'
                 THEN candidate_id IS NULL AND from_status LIKE 'mode:%' AND actor = 'owner' AND cardinality(reasons) > 0
                 ELSE num_nulls(candidate_id,content_digest,evidence_digest,trust_level) = 0 END);
    END IF;
END
$$;
