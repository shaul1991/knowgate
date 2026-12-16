ALTER TABLE public.company_skills
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
