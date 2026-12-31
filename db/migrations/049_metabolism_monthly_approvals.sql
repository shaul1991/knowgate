-- The owner's monthly approvals of automatic cleanup calls (knowgate/improve/monthly_approval.py), as events: one row
-- when an approval is issued and one more when it is revoked. Additive only; safe to apply repeatedly.
-- That a month has one active approval at most is up to the store, which takes a lock for each tenant.

CREATE TABLE IF NOT EXISTS public.metabolism_monthly_approvals (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    approval_id text NOT NULL CHECK (approval_id ~ '\S'),
    event_kind text NOT NULL CHECK (event_kind IN ('issued', 'revoked')),
    budget_scope text NOT NULL DEFAULT 'metabolism' CHECK (budget_scope IN ('metabolism')),
    month_kst text NOT NULL CHECK (month_kst ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    cap_krw numeric(18, 6) NOT NULL CHECK (cap_krw > 0 AND cap_krw <= 50000),
    actor text NOT NULL CHECK (actor ~ '\S'),
    reason text NOT NULL CHECK (reason ~ '\S'),
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, approval_id, event_kind)  -- issued once, revoked once
);
CREATE INDEX IF NOT EXISTS metabolism_monthly_approvals_month
    ON public.metabolism_monthly_approvals (tenant_id, month_kst, occurred_at);

REVOKE ALL ON TABLE public.metabolism_monthly_approvals FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach this one.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.metabolism_monthly_approvals FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.metabolism_monthly_approvals FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.metabolism_monthly_approvals FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.metabolism_monthly_approvals TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
-- Reading and adding are the only policies: a later grant alone would not make the events changeable.
ALTER TABLE public.metabolism_monthly_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.metabolism_monthly_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS metabolism_monthly_approvals_read ON public.metabolism_monthly_approvals;
CREATE POLICY metabolism_monthly_approvals_read ON public.metabolism_monthly_approvals FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS metabolism_monthly_approvals_append ON public.metabolism_monthly_approvals;
CREATE POLICY metabolism_monthly_approvals_append ON public.metabolism_monthly_approvals FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
