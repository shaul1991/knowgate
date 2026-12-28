-- Reservations of paid model calls, for the monthly limit in knowgate/improve/budget.py (PostgresBudgetStore).
-- Every query names the tenant, so the two keys are the only indexes needed. Additive only; safe to apply repeatedly.

CREATE TABLE IF NOT EXISTS public.paid_call_reservations (
    tenant_id text NOT NULL,
    reservation_id text NOT NULL,
    request_id text NOT NULL,  -- one for each paid call, so that a retry does not reserve twice
    month_key text NOT NULL CHECK (month_key ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),  -- the month in Korea
    caller_path text NOT NULL,
    model_id text NOT NULL,
    approval_id text NOT NULL,
    max_estimated_krw numeric(18, 6) NOT NULL CHECK (max_estimated_krw > 0 AND max_estimated_krw < 'Infinity'),
    actual_krw numeric(18, 6) CHECK (actual_krw >= 0 AND actual_krw < 'Infinity'),
    status text NOT NULL CHECK (status IN ('pending', 'settled', 'released', 'unsettled_unknown')),
    reserved_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, reservation_id),
    UNIQUE (tenant_id, request_id),
    CHECK ((status = 'settled') = (actual_krw IS NOT NULL))
);

REVOKE ALL ON TABLE public.paid_call_reservations FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach this one.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.paid_call_reservations FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.paid_call_reservations FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.paid_call_reservations FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON TABLE public.paid_call_reservations TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.paid_call_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.paid_call_reservations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS paid_call_reservations_tenant ON public.paid_call_reservations;
CREATE POLICY paid_call_reservations_tenant ON public.paid_call_reservations FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
