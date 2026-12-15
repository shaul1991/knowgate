ALTER TABLE public.operating_rules
    ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE public.operating_rules
    ADD COLUMN IF NOT EXISTS match_mode TEXT NOT NULL DEFAULT 'any';

CREATE INDEX IF NOT EXISTS idx_operating_rules_tags
    ON public.operating_rules USING GIN (tags);
