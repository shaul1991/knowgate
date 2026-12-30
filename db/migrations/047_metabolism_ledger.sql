-- Room 1 of the knowledge metabolism (knowgate/metabolism/ledger.py): the append-only ledger, and the bodies apart
-- from it, so that a body can be burned while its history stays. Additive only; safe to apply repeatedly.
-- Nothing is attached to documents: those are saved without app.tenant_id, so a trigger could not write here.

CREATE TABLE IF NOT EXISTS public.knowledge_events (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    event_id text NOT NULL CHECK (event_id ~ '\S'),
    sequence bigint NOT NULL CHECK (sequence >= 1),
    event_kind text NOT NULL CHECK (event_kind IN (
        'recorded', 'reverified', 'status_changed', 'compost_promoted', 'incineration_requested', 'incinerated')),
    document_id text NOT NULL CHECK (document_id ~ '\S'),
    content_fingerprint text NOT NULL CHECK (content_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    body_ref text CHECK (body_ref ~ '\S'),
    knowledge_kind text NOT NULL CHECK (knowledge_kind IN ('evergreen', 'ephemeral', 'working')),
    access_envelope jsonb NOT NULL,
    occurred_at timestamptz NOT NULL,
    completed_at timestamptz,
    target_status text CHECK (target_status IN ('active', 'quarantine', 'cold_archive', 'composted')),
    source_document_ids text[] NOT NULL DEFAULT '{}',
    approval_id text CHECK (approval_id ~ '\S'),
    reason text CHECK (reason ~ '\S'),
    PRIMARY KEY (tenant_id, sequence),
    UNIQUE (tenant_id, event_id),
    CHECK (event_kind NOT IN ('status_changed', 'compost_promoted', 'incinerated') OR approval_id IS NOT NULL),
    CHECK (event_kind <> 'incinerated' OR reason IS NOT NULL),
    CHECK (event_kind <> 'status_changed' OR target_status IS NOT NULL),
    CHECK (event_kind <> 'compost_promoted' OR cardinality(source_document_ids) > 0),
    -- scope_labels are [key, value] pairs, because an object would lose one of two labels with the same key.
    -- IS TRUE, because a CHECK lets NULL pass and a missing key gives NULL.
    CHECK ((access_envelope ->> 'tenant_id' = tenant_id
            AND jsonb_typeof(access_envelope -> 'scope_labels') = 'array') IS TRUE)
);
CREATE INDEX IF NOT EXISTS knowledge_events_document ON public.knowledge_events (tenant_id, document_id, sequence);
CREATE INDEX IF NOT EXISTS knowledge_events_incinerated
    ON public.knowledge_events (tenant_id, content_fingerprint, document_id) WHERE event_kind = 'incinerated';

-- Only sources that keep their text nowhere else. A Git folder has its own copy, and the database is small.
CREATE TABLE IF NOT EXISTS public.knowledge_bodies (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    document_id text NOT NULL CHECK (document_id ~ '\S'),
    content_fingerprint text NOT NULL CHECK (content_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    body_ref text NOT NULL CHECK (body_ref ~ '\S'),
    source_type text NOT NULL CHECK (source_type IN ('mcp_memory', 'upload')),
    raw_content text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, document_id, content_fingerprint)
);

REVOKE ALL ON TABLE public.knowledge_events, public.knowledge_bodies FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.knowledge_events, public.knowledge_bodies FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.knowledge_events, public.knowledge_bodies FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.knowledge_events, public.knowledge_bodies FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT ON TABLE public.knowledge_events TO knowgate_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.knowledge_bodies TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
-- No policy for UPDATE or DELETE: a later grant alone would not make the ledger changeable.
ALTER TABLE public.knowledge_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.knowledge_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS knowledge_events_read ON public.knowledge_events;
CREATE POLICY knowledge_events_read ON public.knowledge_events FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
DROP POLICY IF EXISTS knowledge_events_append ON public.knowledge_events;
CREATE POLICY knowledge_events_append ON public.knowledge_events FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.knowledge_bodies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.knowledge_bodies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS knowledge_bodies_read ON public.knowledge_bodies;
CREATE POLICY knowledge_bodies_read ON public.knowledge_bodies FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
-- Burned content does not come back, also not as another document.
DROP POLICY IF EXISTS knowledge_bodies_store ON public.knowledge_bodies;
CREATE POLICY knowledge_bodies_store ON public.knowledge_bodies FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND NOT EXISTS (SELECT FROM public.knowledge_events e
                        WHERE e.tenant_id = knowledge_bodies.tenant_id
                          AND e.content_fingerprint = knowledge_bodies.content_fingerprint
                          AND e.event_kind = 'incinerated'));
-- The table's own CHECKs make sure that an 'incinerated' event has an approval and a reason.
DROP POLICY IF EXISTS knowledge_bodies_burn ON public.knowledge_bodies;
CREATE POLICY knowledge_bodies_burn ON public.knowledge_bodies FOR DELETE TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
        AND EXISTS (SELECT FROM public.knowledge_events e
                    WHERE e.tenant_id = knowledge_bodies.tenant_id
                      AND e.document_id = knowledge_bodies.document_id
                      AND e.content_fingerprint = knowledge_bodies.content_fingerprint
                      AND e.event_kind = 'incinerated'));
