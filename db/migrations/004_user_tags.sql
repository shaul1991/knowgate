-- 사용자별 복수 분류 태그. 인증·토큰 roles·문서 ACL에서 사용하지 않는다.
-- 001~003 다음에 적용한다. 기존 테이블·정책·데이터는 변경하지 않는다.
CREATE TABLE IF NOT EXISTS public.user_tags (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '' AND tenant_id = btrim(tenant_id)),
    email TEXT NOT NULL CHECK (
        email = lower(btrim(email)) AND length(email) <= 254
        AND email ~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'
    ),
    tag TEXT NOT NULL CHECK (
        length(tag) BETWEEN 1 AND 63 AND tag ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
    ),
    PRIMARY KEY (tenant_id, email, tag)
);

CREATE INDEX IF NOT EXISTS idx_user_tags_tenant_tag_email
    ON public.user_tags (tenant_id, tag, email);

-- 003 auth store와 같은 권한 경계. tenant는 신뢰 가능한 CLI 프로필에서 가져와 모든 쿼리에 명시한다.
REVOKE ALL ON TABLE public.user_tags FROM PUBLIC, knowgate_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.user_tags TO knowgate_app;

DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.user_tags FROM %I', api_role);
        END IF;
    END LOOP;
END
$$;

ALTER TABLE public.user_tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_tags FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS user_tags_app_policy ON public.user_tags;
CREATE POLICY user_tags_app_policy ON public.user_tags
    FOR ALL TO knowgate_app USING (true) WITH CHECK (true);
