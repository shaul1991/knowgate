ALTER TABLE public.task_hub_create_requests ADD COLUMN IF NOT EXISTS jira_context JSONB;
