-- Refuse a partial backfill under FORCE RLS, even for a table owner.
DO $$
DECLARE
    previous_setting TEXT := current_setting('row_security');
BEGIN
    PERFORM set_config('row_security', 'off', true);
    UPDATE public.task_hub_state
    SET lease_ids = array_append(lease_ids, lease_id)
    WHERE lease_id IS NOT NULL AND NOT (lease_id = ANY(lease_ids));
    PERFORM set_config('row_security', previous_setting, true);
EXCEPTION WHEN insufficient_privilege THEN
    RAISE EXCEPTION 'Task Hub lease backfill requires unfiltered access to task_hub_state'
        USING ERRCODE = '42501';
END
$$;

ALTER TABLE public.task_hub_state ADD COLUMN IF NOT EXISTS worklog_attempt TIMESTAMPTZ;
