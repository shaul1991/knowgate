ALTER TABLE public.task_hub_state ADD COLUMN IF NOT EXISTS lease_ids UUID[] NOT NULL DEFAULT '{}';
