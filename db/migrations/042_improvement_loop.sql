-- Closed improvement loop: its switch, the candidates, the owner's one-time approvals, the history and the refused ideas.
-- The rules are in knowgate/improve/policy.py; the constraints here are a second barrier, not a replacement.
-- These approvals have nothing to do with approval_inbox, which holds credentials. Additive only; safe to apply repeatedly.

-- A tenant without a row is off. A failed or unclear rollback sets 'off' with a reason, which survives a restart.
CREATE TABLE IF NOT EXISTS public.improvement_control_state (
    tenant_id text PRIMARY KEY CHECK (btrim(tenant_id) <> ''),
    mode text NOT NULL DEFAULT 'off' CHECK (mode IN ('off','observe','propose')),
    halted_reason text,
    halted_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((halted_reason IS NULL) = (halted_at IS NULL)),
    CHECK (halted_at IS NULL OR mode = 'off')
);

-- payload_json is the ImprovementCandidate without its status. The columns next to it are copies for queries.
CREATE TABLE IF NOT EXISTS public.improvement_candidates (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    candidate_id text NOT NULL,
    workspace_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('learned_rule','skill','knowledge','eval_case')),
    status text NOT NULL CHECK (status IN (
        'proposed','verification_failed','verified','awaiting_owner','applied','kept','rolled_back',
        'owner_modified','rollback_failed_halt','rejected','expired')),
    target_key text NOT NULL,
    target_version text NOT NULL,
    proposal_digest text NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
    content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_digest text NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    acl_signature text NOT NULL,
    trust_level text NOT NULL CHECK (trust_level IN ('trusted','untrusted')),
    origin_candidate_id text,  -- the first one named by the evidence; all of them are in payload_json
    payload_json jsonb NOT NULL,
    report_json jsonb,         -- the last VerificationReport
    verification_attempts integer NOT NULL DEFAULT 0 CHECK (verification_attempts >= 0),
    applied_version text,
    applied_at timestamptz,
    observed_until timestamptz,
    owner_modified_after_apply boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,candidate_id),
    CHECK ((status IN ('applied','kept','rolled_back','owner_modified','rollback_failed_halt'))
        = (applied_version IS NOT NULL AND applied_at IS NOT NULL AND observed_until IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS improvement_candidates_cooldown ON public.improvement_candidates (tenant_id,target_key,applied_at);
-- LoopLimits allows one observation at a time at most, so the index that finds it also enforces that.
CREATE UNIQUE INDEX IF NOT EXISTS improvement_candidates_observed
    ON public.improvement_candidates (tenant_id,status) WHERE status = 'applied';

CREATE TABLE IF NOT EXISTS public.improvement_approvals (
    approval_id text PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose = 'improvement_approval'),
    owner_id text NOT NULL CHECK (btrim(owner_id) <> ''),
    tenant_id text NOT NULL,
    candidate_id text NOT NULL,
    target_key text NOT NULL,
    target_version text NOT NULL,
    content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_digest text NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    policy_version text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL,
    UNIQUE (tenant_id,candidate_id,approval_id),
    FOREIGN KEY (tenant_id,candidate_id) REFERENCES public.improvement_candidates(tenant_id,candidate_id),
    CHECK (expires_at > created_at)
);

-- One row per status change. The daily limits are counted here, because these rows cannot be changed.
CREATE TABLE IF NOT EXISTS public.improvement_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    candidate_id text NOT NULL,
    from_status text,
    to_status text NOT NULL,
    actor text NOT NULL CHECK (actor IN ('loop','owner')),
    occurred_at timestamptz NOT NULL,
    content_digest text NOT NULL,
    evidence_digest text NOT NULL,
    trust_level text NOT NULL,
    policy_version text NOT NULL,
    approval_id text,
    reasons text[] NOT NULL DEFAULT '{}',
    force_mode text,
    UNIQUE (tenant_id,approval_id),  -- an approval applies once
    FOREIGN KEY (tenant_id,candidate_id) REFERENCES public.improvement_candidates(tenant_id,candidate_id),
    FOREIGN KEY (tenant_id,candidate_id,approval_id)
        REFERENCES public.improvement_approvals(tenant_id,candidate_id,approval_id),
    CHECK ((to_status = 'applied') = (approval_id IS NOT NULL)),
    CHECK (to_status <> 'applied' OR actor = 'owner')
);
CREATE INDEX IF NOT EXISTS improvement_events_daily ON public.improvement_events (tenant_id,occurred_at);

-- Ideas that were refused or rolled back. They are never proposed again, so nothing removes a row.
CREATE TABLE IF NOT EXISTS public.improvement_blocked_digests (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    proposal_digest text NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
    candidate_id text NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,proposal_digest)
);

REVOKE ALL ON TABLE public.improvement_control_state, public.improvement_candidates, public.improvement_approvals,
    public.improvement_events, public.improvement_blocked_digests FROM PUBLIC, knowgate_app;

-- Supabase grants new public tables to its API roles by default. They must not reach these.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.improvement_control_state, public.improvement_candidates, public.improvement_approvals,
            public.improvement_events, public.improvement_blocked_digests FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.improvement_control_state, public.improvement_candidates, public.improvement_approvals,
            public.improvement_events, public.improvement_blocked_digests FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.improvement_control_state, public.improvement_candidates, public.improvement_approvals,
            public.improvement_events, public.improvement_blocked_digests FROM service_role;
    END IF;
END
$$;

-- What was proposed and what was approved cannot be rewritten; only the progress columns can.
GRANT SELECT, INSERT ON TABLE public.improvement_control_state, public.improvement_candidates,
    public.improvement_approvals, public.improvement_events, public.improvement_blocked_digests TO knowgate_app;
GRANT UPDATE (mode,halted_reason,halted_at,updated_at) ON TABLE public.improvement_control_state TO knowgate_app;
GRANT UPDATE (status,report_json,verification_attempts,applied_version,applied_at,observed_until,
    owner_modified_after_apply,updated_at) ON TABLE public.improvement_candidates TO knowgate_app;
GRANT UPDATE (consumed_at) ON TABLE public.improvement_approvals TO knowgate_app;

-- An unset or empty app.tenant_id compares as NULL, so it reads and writes nothing.
ALTER TABLE public.improvement_control_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_control_state FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_control_state_tenant ON public.improvement_control_state;
CREATE POLICY improvement_control_state_tenant ON public.improvement_control_state FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

ALTER TABLE public.improvement_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_candidates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_candidates_tenant ON public.improvement_candidates;
CREATE POLICY improvement_candidates_tenant ON public.improvement_candidates FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

-- Three policies, so that a used approval is out of reach of UPDATE and cannot be made unused again.
ALTER TABLE public.improvement_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_approvals_read ON public.improvement_approvals;
CREATE POLICY improvement_approvals_read ON public.improvement_approvals FOR SELECT TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));
DROP POLICY IF EXISTS improvement_approvals_issue ON public.improvement_approvals;
CREATE POLICY improvement_approvals_issue ON public.improvement_approvals FOR INSERT TO knowgate_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),'') AND consumed_at IS NULL);
DROP POLICY IF EXISTS improvement_approvals_consume ON public.improvement_approvals;
CREATE POLICY improvement_approvals_consume ON public.improvement_approvals FOR UPDATE TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),'') AND consumed_at IS NULL)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

ALTER TABLE public.improvement_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_events_tenant ON public.improvement_events;
CREATE POLICY improvement_events_tenant ON public.improvement_events FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));

ALTER TABLE public.improvement_blocked_digests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.improvement_blocked_digests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS improvement_blocked_digests_tenant ON public.improvement_blocked_digests;
CREATE POLICY improvement_blocked_digests_tenant ON public.improvement_blocked_digests FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),''));
