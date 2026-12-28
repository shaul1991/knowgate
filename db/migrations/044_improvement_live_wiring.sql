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

-- One number for each state of the switch, and one id for each halt. They are not columns of
-- improvement_control_state: 042 lists what the app role may update there and takes back the rest when applied again.
-- The trigger counts every write, also one of the previous version. No row means version 0: nothing was written since 044.
CREATE TABLE IF NOT EXISTS public.improvement_mode_versions (
    tenant_id text PRIMARY KEY CHECK (btrim(tenant_id) <> ''),
    state_version bigint NOT NULL CHECK (state_version > 0),
    halt_id uuid
);

REVOKE ALL ON TABLE public.improvement_mode_versions FROM PUBLIC, knowgate_app;
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.improvement_mode_versions FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.improvement_mode_versions FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.improvement_mode_versions FROM service_role;
    END IF;
END
$$;
GRANT SELECT, INSERT, UPDATE (state_version,halt_id) ON TABLE public.improvement_mode_versions TO knowgate_app;

ALTER TABLE public.improvement_mode_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_mode_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_mode_versions_tenant ON public.improvement_mode_versions;
CREATE POLICY improvement_mode_versions_tenant ON public.improvement_mode_versions FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

CREATE OR REPLACE FUNCTION public.count_improvement_mode_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO public.improvement_mode_versions AS v (tenant_id, state_version, halt_id)
    VALUES (NEW.tenant_id, 1, CASE WHEN NEW.halted_at IS NOT NULL THEN gen_random_uuid() END)
    ON CONFLICT (tenant_id) DO UPDATE SET state_version = v.state_version + 1, halt_id = EXCLUDED.halt_id;
    RETURN NULL;
END
$$;
DROP TRIGGER IF EXISTS improvement_mode_write ON public.improvement_control_state;
CREATE TRIGGER improvement_mode_write AFTER INSERT OR UPDATE ON public.improvement_control_state
    FOR EACH ROW EXECUTE FUNCTION public.count_improvement_mode_write();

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
            -- A CHECK lets NULL pass, so a missing from_status must not get as far as a comparison.
            CASE WHEN candidate_id IS NULL OR to_status LIKE 'mode:%' OR COALESCE(from_status,'') LIKE 'mode:%'
                 THEN num_nonnulls(candidate_id,content_digest,evidence_digest,trust_level) = 0
                     AND COALESCE(from_status,'') IN ('mode:off','mode:observe','mode:propose')
                     AND to_status IN ('mode:off','mode:observe','mode:propose')
                     AND actor = 'owner' AND cardinality(reasons) > 0
                 ELSE num_nulls(content_digest,evidence_digest,trust_level) = 0 END);
    END IF;
END
$$;
