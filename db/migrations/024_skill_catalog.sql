-- 동기화된 Git 기반 AI 스킬 카탈로그(Layer 1 메타데이터)를 보관한다. 본문·시크릿·절대 경로는 저장하지 않는다.
CREATE TABLE IF NOT EXISTS public.skill_catalog (
    tenant_id TEXT NOT NULL,
    skill_name TEXT NOT NULL CHECK (skill_name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    kind TEXT NOT NULL CHECK (kind IN ('role', 'tool', 'workflow', 'meta')),
    refresh_cadence TEXT NOT NULL DEFAULT 'manual',
    description TEXT NOT NULL DEFAULT '',
    source_repo TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL DEFAULT '',
    source_commit TEXT NOT NULL DEFAULT '',
    external BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, skill_name)
);

CREATE INDEX IF NOT EXISTS idx_skill_catalog_tenant_kind
    ON public.skill_catalog (tenant_id, kind, skill_name);

DO $$
DECLARE
    api_role TEXT;
BEGIN
    REVOKE ALL ON TABLE public.skill_catalog FROM PUBLIC, knowgate_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.skill_catalog TO knowgate_app;
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.skill_catalog FROM %I', api_role);
        END IF;
    END LOOP;
    ALTER TABLE public.skill_catalog ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.skill_catalog FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS skill_catalog_tenant ON public.skill_catalog;
    CREATE POLICY skill_catalog_tenant ON public.skill_catalog FOR ALL TO knowgate_app
        USING (tenant_id = current_setting('app.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
END
$$;
