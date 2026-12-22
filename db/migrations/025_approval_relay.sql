-- KnowGate 025: Bitwarden Credential Approval Relay (메타데이터·디바이스 푸시 토큰 전용, 멱등)
-- Zero-secret invariant: 비밀번호·토큰·Bitwarden 세션 원문은 절대 저장하지 않는다.
-- action_token_hash에는 일회용 이메일 액션 토큰의 해시(HMAC-SHA256 또는 SHA-256)만 저장한다.

CREATE TABLE IF NOT EXISTS public.approval_requests (
    id                 UUID PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    user_id            TEXT NOT NULL,
    item_name          TEXT NOT NULL,
    requester          TEXT NOT NULL,
    target             TEXT NOT NULL,
    mode               TEXT NOT NULL CHECK (mode IN ('browser', 'cli')),
    reason             TEXT NOT NULL DEFAULT '',
    ttl_seconds        INT NOT NULL CHECK (ttl_seconds >= 0 AND ttl_seconds <= 600),
    status             TEXT NOT NULL CHECK (
        status IN ('pending', 'approved_once', 'approved_10m', 'denied', 'expired', 'auto_notified')
    ),
    action_token_hash  TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    decided_at         TIMESTAMPTZ,
    decided_by_channel TEXT,
    decision_scope     TEXT CHECK (
        decision_scope IS NULL OR decision_scope IN ('once', '10m', 'deny', 'auto')
    ),
    grant_expires_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_tenant_user_created
    ON public.approval_requests (tenant_id, user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_approval_requests_tenant_status_expires
    ON public.approval_requests (tenant_id, status, expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_requests_action_token_hash
    ON public.approval_requests (action_token_hash)
    WHERE action_token_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.approval_devices (
    id               UUID PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    platform         TEXT NOT NULL CHECK (platform IN ('ios', 'android')),
    expo_push_token  TEXT NOT NULL,
    device_name      TEXT NOT NULL DEFAULT '',
    enabled          BOOLEAN NOT NULL DEFAULT true,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id, expo_push_token)
);

CREATE INDEX IF NOT EXISTS idx_approval_devices_tenant_user_enabled
    ON public.approval_devices (tenant_id, user_id, enabled);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.approval_requests, public.approval_devices FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.approval_requests TO knowgate_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.approval_devices TO knowgate_app;

    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format(
                'REVOKE ALL ON TABLE public.approval_requests, public.approval_devices FROM %I',
                api_role
            );
        END IF;
    END LOOP;

    ALTER TABLE public.approval_requests ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.approval_requests FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS approval_requests_access ON public.approval_requests;
    CREATE POLICY approval_requests_access ON public.approval_requests FOR ALL TO knowgate_app
        USING (
            tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
            OR (
                NULLIF(current_setting('app.approval_token_hash', true), '') IS NOT NULL
                AND action_token_hash = current_setting('app.approval_token_hash', true)
            )
        )
        WITH CHECK (
            tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
            OR (
                NULLIF(current_setting('app.approval_token_hash', true), '') IS NOT NULL
                AND action_token_hash = current_setting('app.approval_token_hash', true)
            )
        );

    ALTER TABLE public.approval_devices ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.approval_devices FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS approval_devices_tenant ON public.approval_devices;
    CREATE POLICY approval_devices_tenant ON public.approval_devices FOR ALL TO knowgate_app
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
END
$$;
