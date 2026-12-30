-- 기기에 남은 Claude 기록의 일별 합계. 작업별 실행(020)과 같은 응답을 다시 센 값이라 서로 더하지 않는다.
-- 기기가 하루치를 통째로 바꾸므로 앱 롤에는 UPDATE를 주지 않는다. 표를 더하기만 하며 여러 번 적용해도 된다.

CREATE TABLE IF NOT EXISTS public.claude_daily_usage (
    tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
    device text NOT NULL,
    usage_date date NOT NULL,              -- 한국 날짜
    account text NOT NULL CHECK (account ~ '^[가-힣A-Za-z0-9]([가-힣A-Za-z0-9 _-]{0,18}[가-힣A-Za-z0-9])?$'),
    model text NOT NULL CHECK (model ~ '^(unknown|claude-[a-z0-9.-]{1,60})$'),
    agent text NOT NULL CHECK (agent IN ('main', 'subagent')),
    responses bigint NOT NULL CHECK (responses > 0),
    input_tokens bigint NOT NULL,          -- 캐시 읽기·쓰기 포함
    cached_tokens bigint NOT NULL CHECK (cached_tokens >= 0),
    cache_write_tokens bigint NOT NULL CHECK (cache_write_tokens >= 0),
    output_tokens bigint NOT NULL CHECK (output_tokens >= 0),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, device, usage_date, account, model, agent),
    CHECK (cached_tokens + cache_write_tokens <= input_tokens)
);

REVOKE ALL ON TABLE public.claude_daily_usage FROM PUBLIC, knowgate_app;

-- Supabase는 새 public 표를 API 롤에 기본으로 연다. 이 표는 열지 않는다.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.claude_daily_usage FROM anon;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.claude_daily_usage FROM authenticated;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'service_role') THEN
        REVOKE ALL ON TABLE public.claude_daily_usage FROM service_role;
    END IF;
END
$$;

GRANT SELECT, INSERT, DELETE ON TABLE public.claude_daily_usage TO knowgate_app;

-- app.tenant_id가 없거나 비어 있으면 NULL과 비교하므로 아무것도 읽거나 쓰지 못한다.
ALTER TABLE public.claude_daily_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.claude_daily_usage FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS claude_daily_usage_tenant ON public.claude_daily_usage;
CREATE POLICY claude_daily_usage_tenant ON public.claude_daily_usage FOR ALL TO knowgate_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
