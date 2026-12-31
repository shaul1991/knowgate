-- What self-healing did (knowgate/healing/ledger.py), as events: one row when an attempt starts, one more when it ends,
-- and one when the owner resets a breaker. The state of a breaker is computed from them, so no other table keeps it.
-- Additive only; safe to apply repeatedly.
-- The loop and the owner share the role knowgate_app: only the code keeps the loop from resetting a breaker, and anyone
-- who runs SQL as that role can write a reset, or an occurred_at of their own.

CREATE TABLE IF NOT EXISTS public.healing_events (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    event_id uuid NOT NULL,
    run_id uuid NOT NULL,
    attempt_id uuid NOT NULL,  -- shared by `started` and the event that ends the attempt
    event_kind text NOT NULL
        CHECK (event_kind IN ('started', 'healed', 'contained', 'failed', 'skipped', 'breaker_reset')),
    action_kind text NOT NULL CHECK (action_kind IN ('quarantine_stale_reservation', 'backfill_ledger_documents')),
    target_key text NOT NULL CHECK (target_key ~ '\S' AND length(target_key) <= 200),
    reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    actor text NOT NULL CHECK (actor IN ('loop', 'owner')),
    note text CHECK (note ~ '\S' AND length(note) <= 500),  -- why the owner reset the breaker
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    CHECK ((event_kind = 'breaker_reset') = (actor = 'owner')),
    CHECK ((event_kind = 'breaker_reset') = (note IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS healing_events_target
    ON public.healing_events (tenant_id, action_kind, target_key, occurred_at DESC);

REVOKE ALL ON TABLE public.healing_events FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach this one.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.healing_events FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.healing_events FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.healing_events FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.healing_events TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
-- Reading and adding are the only policies: a later grant of UPDATE or DELETE alone would not change or delete an event.
-- Row security does not cover TRUNCATE: only the REVOKE above stops it, and a later grant of it would let the role
-- remove the events of every tenant.
ALTER TABLE public.healing_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.healing_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS healing_events_read ON public.healing_events;
CREATE POLICY healing_events_read ON public.healing_events FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS healing_events_append ON public.healing_events;
CREATE POLICY healing_events_append ON public.healing_events FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
