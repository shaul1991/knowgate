-- KnowGate 002: Supabase 하드닝 (멱등)
-- 001_init.sql 다음에 실행한다. 순정 PostgreSQL(anon 등 롤 없음, extensions 스키마 없음)에서도 오류 없이 지나간다.
--
-- 왜 필요한가
-- - Supabase는 public 스키마의 테이블·시퀀스·함수를 Data API(PostgREST) 롤 anon·authenticated·service_role에
--   기본 권한(default privileges)으로 열어 둔다. KnowGate 테이블은 앱 롤(knowgate_app)만 쓰므로 이 롤들의 권한을 회수한다.
-- - service_role은 BYPASSRLS라서 권한이 남아 있으면 Forced RLS와 무관하게 모든 청크를 읽을 수 있다.
-- - documents·query_traces·eval_runs에는 RLS가 없으므로 anon·authenticated에 권한이 남으면 공개 anon 키만으로 읽힌다.

DO $$
DECLARE
    api_role TEXT;
BEGIN
    FOREACH api_role IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = api_role) THEN
            CONTINUE;
        END IF;

        -- 이미 만든 KnowGate 테이블과 public 스키마 시퀀스
        EXECUTE format(
            'REVOKE ALL ON TABLE public.documents, public.document_chunks, public.query_traces, public.eval_runs FROM %I',
            api_role
        );
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', api_role);

        -- 이 마이그레이션을 실행하는 롤이 앞으로 만들 객체의 기본 권한.
        -- 스키마 지정분(IN SCHEMA public)과 전역분은 따로 저장되므로 둘 다 회수한다.
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %I', api_role);
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I', api_role);
        EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM %I', api_role);
        EXECUTE format('ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM %I', api_role);
        EXECUTE format('ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM %I', api_role);
        EXECUTE format('ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM %I', api_role);
    END LOOP;
END
$$;

-- vector 타입·연산자는 Supabase에서 extensions 스키마에 설치될 수 있다.
-- 앱 쿼리의 스키마 미지정 ::vector, <=> 가 해석되도록 앱 롤의 search_path에 넣는다(없는 스키마는 무시된다).
ALTER ROLE knowgate_app SET search_path = public, extensions;

-- search_path에 있어도 USAGE가 없으면 그 스키마의 객체를 찾지 못한다.
-- extensions 스키마가 있으면 앱 롤에 USAGE를 주고, 줄 권한이 없으면 경고만 남긴다.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_namespace WHERE nspname = 'extensions') THEN
        BEGIN
            GRANT USAGE ON SCHEMA extensions TO knowgate_app;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE WARNING 'knowgate: extensions 스키마 USAGE를 knowgate_app에 부여하지 못했습니다. vector 타입을 찾지 못하면 스키마 소유자가 GRANT USAGE ON SCHEMA extensions TO knowgate_app 를 실행해야 합니다.';
        END;
    END IF;
END
$$;
