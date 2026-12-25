-- Store task oversight level (HITL / HOTL / HOOTL) cached from Jira oversight:* labels.
ALTER TABLE public.task_hub_state
    ADD COLUMN IF NOT EXISTS oversight TEXT
    CHECK (oversight IS NULL OR oversight IN ('hitl', 'hotl', 'hootl'));
