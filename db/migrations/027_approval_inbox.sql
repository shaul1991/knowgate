-- Short-lived challenges, verified public credentials and encrypted browser subscriptions.
CREATE TABLE IF NOT EXISTS public.approval_inbox (
    tenant_id text NOT NULL,
    user_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('challenge','credential','push','view')),
    digest text NOT NULL,
    payload text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,user_id,kind,digest)
);
ALTER TABLE public.approval_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_inbox FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.approval_inbox FROM PUBLIC;
DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['anon','authenticated','service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname=r) THEN
            EXECUTE format('REVOKE ALL ON public.approval_inbox FROM %I',r);
        END IF;
    END LOOP;
END $$;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.approval_inbox TO knowgate_app;
DROP POLICY IF EXISTS inbox_owner ON public.approval_inbox;
CREATE POLICY inbox_owner ON public.approval_inbox TO knowgate_app
 USING (tenant_id=NULLIF(current_setting('app.tenant_id',true),'')
    AND user_id=NULLIF(current_setting('app.inbox_owner',true),''));
