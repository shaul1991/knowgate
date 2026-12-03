-- KnowGate 003: 이메일 인증 로그인 (멱등)
-- 001_init.sql·002_supabase_hardening.sql 다음에 실행한다. 순정 PostgreSQL과 Supabase 양쪽에서 오류 없이 지나간다.
--
-- 무엇을 저장하나
-- - auth_login_codes: 이메일로 보낸 6자리 로그인 코드. 코드 원문은 저장하지 않고 HMAC-SHA256(서버 pepper) 값만 둔다.
--   앱이 24시간 지난 행을 지운다.
-- - auth_api_tokens: 코드 확인 뒤 발급한 개인 API 토큰. 토큰 원문은 저장하지 않고 HMAC 값만 둔다.
-- - auth_rate_events: 횟수 제한 집계 기록(코드 요청 IP별, 코드 발급 이메일별·전체, 검증 실패 IP별·전체).
--   (scope, bucket, 시각)만 둔다. bucket은 IP별 집계면 클라이언트 주소(IPv6는 /64), 이메일별 발급 집계면 정규화한 이메일 주소,
--   전체 집계면 고정값이다. 코드·토큰은 넣지 않는다. 앱이 창(1시간)이 지난 행을 지운다.
--
-- 권한
-- - 앱 롤(knowgate_app)에는 필요한 최소 권한만 준다. 토큰 행은 지우지 않고(revoked_at으로 회수) 수정도 사용 시각·회수 시각만 허용한다.
-- - PUBLIC과 Supabase Data API 롤(anon·authenticated·service_role)의 권한은 회수한다(002와 같은 가드).
-- - 세 테이블 모두 ENABLE + FORCE RLS이고 정책은 knowgate_app에만 있다. 다른 롤은 권한이 있어도 행이 보이지 않는다(기본 거부).

CREATE TABLE IF NOT EXISTS auth_login_codes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email       TEXT NOT NULL,
    code_hash   TEXT NOT NULL,
    request_ip  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    attempts    INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    consumed_at TIMESTAMPTZ
);

-- 최신 유효 코드 조회
CREATE INDEX IF NOT EXISTS idx_auth_login_codes_email_created
    ON auth_login_codes (email, created_at DESC);
-- 오래된 코드 정리
CREATE INDEX IF NOT EXISTS idx_auth_login_codes_created
    ON auth_login_codes (created_at);

CREATE TABLE IF NOT EXISTS auth_api_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash   TEXT NOT NULL UNIQUE,
    email        TEXT NOT NULL,
    roles        TEXT[] NOT NULL DEFAULT '{}',
    tenant_id    TEXT NOT NULL DEFAULT 'default',
    label        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

-- 관리자 CLI 조회·회수(token_hash 조회는 UNIQUE 인덱스를 쓴다)
CREATE INDEX IF NOT EXISTS idx_auth_api_tokens_email_created
    ON auth_api_tokens (email, created_at DESC);

CREATE TABLE IF NOT EXISTS auth_rate_events (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scope      TEXT NOT NULL,
    bucket     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 칸별 시간 창 집계
CREATE INDEX IF NOT EXISTS idx_auth_rate_events_scope_bucket_created
    ON auth_rate_events (scope, bucket, created_at);
-- 오래된 기록 정리
CREATE INDEX IF NOT EXISTS idx_auth_rate_events_created
    ON auth_rate_events (created_at);

-- 권한: 다시 실행해도 같은 결과가 되도록 앱 롤 권한을 비우고 다시 준다.
-- (테이블 단위 REVOKE ALL은 열 단위 권한도 함께 회수한다)
REVOKE ALL ON TABLE auth_login_codes, auth_api_tokens, auth_rate_events FROM PUBLIC;
REVOKE ALL ON TABLE auth_login_codes, auth_api_tokens, auth_rate_events FROM knowgate_app;
GRANT SELECT, INSERT, DELETE ON auth_login_codes TO knowgate_app;
GRANT UPDATE (attempts, consumed_at) ON auth_login_codes TO knowgate_app;
GRANT SELECT, INSERT ON auth_api_tokens TO knowgate_app;
GRANT UPDATE (last_used_at, revoked_at) ON auth_api_tokens TO knowgate_app;
-- 횟수 제한 기록은 추가·집계·삭제만 한다(수정 없음)
GRANT SELECT, INSERT, DELETE ON auth_rate_events TO knowgate_app;

-- Supabase Data API 롤 회수(없는 롤은 건너뛴다). 002 이후에 만든 테이블이라도 플랫폼 기본 권한이 붙어 있을 수 있다.
DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            CONTINUE;
        END IF;
        EXECUTE format(
            'REVOKE ALL ON TABLE public.auth_login_codes, public.auth_api_tokens, public.auth_rate_events FROM %I',
            api_role
        );
    END LOOP;
END
$$;

-- Forced RLS: 테이블 소유자도 정책을 따른다. 정책은 앱 롤에만 있으므로 그 밖의 롤은 기본 거부된다.
ALTER TABLE auth_login_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_login_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE auth_api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_api_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE auth_rate_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_rate_events FORCE ROW LEVEL SECURITY;

-- 정책 재생성 전 삭제(멱등)
DROP POLICY IF EXISTS auth_login_codes_app_policy ON auth_login_codes;
DROP POLICY IF EXISTS auth_api_tokens_app_policy ON auth_api_tokens;
DROP POLICY IF EXISTS auth_rate_events_app_policy ON auth_rate_events;

CREATE POLICY auth_login_codes_app_policy ON auth_login_codes
    FOR ALL
    TO knowgate_app
    USING (true)
    WITH CHECK (true);

CREATE POLICY auth_api_tokens_app_policy ON auth_api_tokens
    FOR ALL
    TO knowgate_app
    USING (true)
    WITH CHECK (true);

CREATE POLICY auth_rate_events_app_policy ON auth_rate_events
    FOR ALL
    TO knowgate_app
    USING (true)
    WITH CHECK (true);
