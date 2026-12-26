DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.task_hub_create_requests FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;

GRANT DELETE ON TABLE public.task_hub_create_requests TO knowgate_app;

UPDATE public.task_hub_state
SET lease_ids = array_append(lease_ids, lease_id)
WHERE lease_id IS NOT NULL AND NOT (lease_id = ANY(lease_ids));
