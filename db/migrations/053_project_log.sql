-- What the owner asked for and what an AI decided, per project (knowgate/status/project_log.py). Rows are only added.
-- A row with `about` and `sets` changes the state of an earlier row. The one with the latest said_at decides, then the
-- highest id: a report that arrives late must not undo what was said after it.
-- Nothing here is an approval: an AI copied every text, and `agent` and `device` are what the caller said about itself.
-- Additive only; safe to apply repeatedly.

CREATE TABLE IF NOT EXISTS public.project_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    project text NOT NULL CHECK (project ~ '^[a-z][a-z0-9-]{0,39}$'),
    kind text NOT NULL CHECK (kind IN ('owner_request', 'ai_decision', 'update')),
    source text NOT NULL CHECK (source ~ '^\S+$' AND length(source) <= 300),
    item smallint NOT NULL CHECK (item BETWEEN 1 AND 50),
    said_at timestamptz NOT NULL,
    text text CHECK (text ~ '\S' AND length(text) <= 2000),
    origin text CHECK (origin IN ('said', 'chose', 'summary')),
    title text CHECK (title ~ '\S' AND length(title) <= 80),
    reason text CHECK (reason ~ '\S' AND length(reason) <= 1000),
    rejected text CHECK (rejected ~ '\S' AND length(rejected) <= 1000),
    revert text CHECK (revert ~ '\S' AND length(revert) <= 1000),
    about bigint CHECK (about < id),
    sets text CHECK (sets IN ('active', 'done', 'deferred', 'reverted', 'replaced')),
    agent text NOT NULL CHECK (agent ~ '\S' AND length(agent) <= 64),
    device text NOT NULL CHECK (device ~ '\S' AND length(device) <= 64),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, project, kind, source, item),
    UNIQUE (tenant_id, project, id),
    FOREIGN KEY (tenant_id, project, about) REFERENCES public.project_log (tenant_id, project, id),
    CHECK (kind = 'update' OR (kind = 'owner_request') = (origin IS NOT NULL)),
    CHECK (kind = 'ai_decision' OR (title IS NULL AND reason IS NULL AND rejected IS NULL AND revert IS NULL)),
    CHECK (text IS NOT NULL OR (kind = 'update' AND origin IS NULL AND sets <> 'replaced')),
    CHECK ((about IS NULL) = (sets IS NULL)),
    CHECK (kind <> 'update' OR about IS NOT NULL),
    CHECK (kind = 'update' OR sets = 'replaced'),
    CHECK (sets <> 'deferred' OR origin IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS project_log_list
    ON public.project_log (tenant_id, project, kind, said_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS project_log_changes
    ON public.project_log (tenant_id, about, said_at DESC, id DESC) WHERE about IS NOT NULL;

REVOKE ALL ON TABLE public.project_log FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables and sequences to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.project_log FROM anon;
        REVOKE ALL ON SEQUENCE public.project_log_id_seq FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.project_log FROM authenticated;
        REVOKE ALL ON SEQUENCE public.project_log_id_seq FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.project_log FROM service_role;
        REVOKE ALL ON SEQUENCE public.project_log_id_seq FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.project_log TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.project_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.project_log FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS project_log_read ON public.project_log;
CREATE POLICY project_log_read ON public.project_log FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS project_log_append ON public.project_log;
CREATE POLICY project_log_append ON public.project_log FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
