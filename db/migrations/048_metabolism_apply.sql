-- Batches of the knowledge metabolism (knowgate/metabolism/apply.py): what the owner can approve, what one approval
-- changed, and what is needed to undo it. Additive only; safe to apply repeatedly.
-- A demoted document is also 'archived', so the CHECK of 001 and the search policy of 014 stay as they are.

ALTER TABLE public.documents ADD COLUMN IF NOT EXISTS metabolism_status text
    CHECK (metabolism_status IN ('quarantine', 'cold_archive', 'composted'));

CREATE TABLE IF NOT EXISTS public.metabolism_proposals (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    proposal_id text NOT NULL CHECK (proposal_id ~ '\S'),
    document_id text NOT NULL CHECK (document_id ~ '\S'),
    content_fingerprint text NOT NULL CHECK (content_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    current_status text NOT NULL DEFAULT 'active'
        CHECK (current_status IN ('active', 'quarantine', 'cold_archive', 'composted')),
    recommended_action text NOT NULL,
    target_status text,
    reasons text[] NOT NULL,
    policy_version text NOT NULL CHECK (policy_version ~ '\S'),
    compost_promotion jsonb,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'rolled_back')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, proposal_id),
    -- Any other action has no target here. IS TRUE, because a CHECK lets NULL pass.
    CHECK ((target_status = CASE recommended_action WHEN 'demote_quarantine' THEN 'quarantine'
        WHEN 'demote_cold_archive' THEN 'cold_archive' WHEN 'compost' THEN 'composted' END) IS TRUE),
    CHECK (compost_promotion IS NULL OR recommended_action = 'compost')
);

CREATE TABLE IF NOT EXISTS public.metabolism_batches (
    tenant_id text NOT NULL CHECK (tenant_id ~ '\S'),
    batch_id text NOT NULL CHECK (batch_id ~ '\S'),
    approval_id text NOT NULL CHECK (approval_id ~ '\S'),
    owner_id text NOT NULL CHECK (owner_id ~ '\S'),
    policy_version text NOT NULL CHECK (policy_version ~ '\S'),
    status text NOT NULL CHECK (status IN ('applied', 'rolled_back')),
    batch_version integer NOT NULL CHECK (batch_version >= 1),
    applied_count integer NOT NULL CHECK (applied_count >= 1),
    rolled_back_count integer NOT NULL CHECK (rolled_back_count BETWEEN 0 AND applied_count),
    applied_at timestamptz NOT NULL,
    rolled_back_at timestamptz,
    PRIMARY KEY (tenant_id, batch_id),
    UNIQUE (tenant_id, approval_id),  -- an approval applies once
    CHECK ((status = 'rolled_back') = (rolled_back_at IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS public.metabolism_batch_items (
    tenant_id text NOT NULL,
    batch_id text NOT NULL,
    proposal_id text NOT NULL CHECK (proposal_id ~ '\S'),
    document_id text NOT NULL CHECK (document_id ~ '\S'),
    action text NOT NULL CHECK (action IN ('demote_quarantine', 'demote_cold_archive', 'compost')),
    prior_doc_status text NOT NULL CHECK (prior_doc_status IN ('active', 'deprecated', 'archived')),
    prior_metabolism_status text CHECK (prior_metabolism_status IN ('quarantine', 'cold_archive', 'composted')),
    target_status text NOT NULL CHECK (target_status IN ('quarantine', 'cold_archive', 'composted')),
    applied_doc_updated_at timestamptz NOT NULL,  -- a rollback is refused once the document has another updated_at
    promoted_document_id text,
    ledger_event_id text NOT NULL,
    rollback_event_id text,
    PRIMARY KEY (tenant_id, batch_id, proposal_id),
    UNIQUE (tenant_id, batch_id, document_id),
    FOREIGN KEY (tenant_id, batch_id) REFERENCES public.metabolism_batches (tenant_id, batch_id),
    CHECK ((action = 'compost') = (promoted_document_id IS NOT NULL))
);

REVOKE ALL ON TABLE public.metabolism_proposals, public.metabolism_batches, public.metabolism_batch_items
    FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.metabolism_proposals, public.metabolism_batches, public.metabolism_batch_items
            FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.metabolism_proposals, public.metabolism_batches, public.metabolism_batch_items
            FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.metabolism_proposals, public.metabolism_batches, public.metabolism_batch_items
            FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT, UPDATE ON TABLE public.metabolism_proposals, public.metabolism_batches,
    public.metabolism_batch_items TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.metabolism_proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.metabolism_proposals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS metabolism_proposals_tenant ON public.metabolism_proposals;
CREATE POLICY metabolism_proposals_tenant ON public.metabolism_proposals FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.metabolism_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.metabolism_batches FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS metabolism_batches_tenant ON public.metabolism_batches;
CREATE POLICY metabolism_batches_tenant ON public.metabolism_batches FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

ALTER TABLE public.metabolism_batch_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.metabolism_batch_items FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS metabolism_batch_items_tenant ON public.metabolism_batch_items;
CREATE POLICY metabolism_batch_items_tenant ON public.metabolism_batch_items FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
