CREATE TABLE IF NOT EXISTS public.task_hub_create_requests (
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    request_id UUID NOT NULL,
    fingerprint TEXT NOT NULL,
    issue_key TEXT,
    PRIMARY KEY (tenant_id, user_id, request_id)
);

REVOKE ALL ON TABLE public.task_hub_create_requests FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.task_hub_create_requests TO knowgate_app;
ALTER TABLE public.task_hub_create_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.task_hub_create_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS task_hub_create_requests_tenant ON public.task_hub_create_requests;
CREATE POLICY task_hub_create_requests_tenant ON public.task_hub_create_requests FOR ALL TO knowgate_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
