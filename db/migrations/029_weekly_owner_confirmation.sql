-- Preserve writer provenance and visibility after a writer is removed.
ALTER TABLE public.weekly_reports
    ADD COLUMN IF NOT EXISTS owner_confirmed boolean NOT NULL DEFAULT false
    CHECK (NOT owner_confirmed OR source IN ('personal', 'family'));
