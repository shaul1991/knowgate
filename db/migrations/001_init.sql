-- KnowGate Initial Schema: PostgreSQL 16 + pgvector + FTS + Forced RLS
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 비-superuser 애플리케이션 전용 롤 (BYPASSRLS 없음 → Forced RLS 100% 강제)
-- 비밀번호는 이 파일에 두지 않는다. 환경별 비밀값으로 따로 설정한다:
--   ALTER ROLE knowgate_app PASSWORD '<비밀값>';
-- (로컬 docker-compose 개발 환경은 KNOWGATE_APP_DB_PASSWORD로 초기화 스크립트가 설정한다)
-- 이미 있으면 건너뛰므로 기존 롤의 비밀번호·속성은 바꾸지 않는다.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'knowgate_app') THEN
        CREATE ROLE knowgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- 1. 지식 문서 메타데이터 (멀티 테넌트 · 워크스페이스 · 동적 Scope · Code-Doc Drift)
CREATE TABLE IF NOT EXISTS documents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    workspace_id        TEXT NOT NULL DEFAULT 'eng-ops',
    title               TEXT NOT NULL,
    tier                TEXT NOT NULL CHECK (tier IN ('personal', 'group', 'company')),
    owner_id            TEXT NOT NULL,
    allowed_roles       TEXT[] NOT NULL DEFAULT '{}',
    scope_labels        JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deprecated', 'archived')),
    doc_version         TEXT NOT NULL DEFAULT 'v1',
    effective_date      DATE,
    valid_until         DATE,
    source_type         TEXT NOT NULL DEFAULT 'upload',
    source_filename     TEXT NOT NULL,
    linked_repo         TEXT,
    linked_paths        TEXT[] NOT NULL DEFAULT '{}',
    verified_commit_sha TEXT,
    latest_code_sha     TEXT,
    drift_status        TEXT NOT NULL DEFAULT 'synced' CHECK (drift_status IN ('synced', 'stale_suspected', 'needs_review')),
    drift_pr_url        TEXT,
    drift_summary       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_documents_scope
    ON documents (tenant_id, workspace_id, status, tier);

-- 2. 청크 & 하이브리드 검색 인덱스 (Forced RLS 보호 대상)
CREATE TABLE IF NOT EXISTS document_chunks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id     UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    tenant_id       TEXT NOT NULL DEFAULT 'default',
    workspace_id    TEXT NOT NULL DEFAULT 'eng-ops',
    chunk_index     INT NOT NULL,
    section_path    TEXT NOT NULL,
    page_number     INT,
    raw_text        TEXT NOT NULL,
    contextual_text TEXT NOT NULL,
    embedding       VECTOR(768) NOT NULL,
    embedding_model TEXT NOT NULL DEFAULT 'gemini-embedding-001',
    fts_vector      TSVECTOR GENERATED ALWAYS AS (to_tsvector('simple', contextual_text)) STORED,
    -- 비정규화 RLS 가드 컬럼 (documents PATCH 시 트랜잭션 내 동기 갱신)
    tier            TEXT NOT NULL,
    owner_id        TEXT NOT NULL,
    allowed_roles   TEXT[] NOT NULL DEFAULT '{}',
    scope_labels    JSONB NOT NULL DEFAULT '{}'::jsonb,
    doc_status      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chunks_fts ON document_chunks USING GIN (fts_vector);
CREATE INDEX IF NOT EXISTS idx_chunks_scope_labels ON document_chunks USING GIN (scope_labels);
CREATE INDEX IF NOT EXISTS idx_chunks_hnsw ON document_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_chunks_doc_id ON document_chunks (document_id);

-- Row-Level Security 강제: SELECT는 2축(AuthZ × Scope JSONB 교집합) 엄격 차단, INSERT/UPDATE/DELETE는 관리 계층 허용
ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;

-- 정책 재생성 전 삭제: 이 파일 전체를 다시 실행해도 오류가 나지 않게 한다(멱등)
DROP POLICY IF EXISTS chunk_access_policy ON document_chunks;
DROP POLICY IF EXISTS chunk_select_policy ON document_chunks;
DROP POLICY IF EXISTS chunk_write_policy ON document_chunks;
DROP POLICY IF EXISTS chunk_update_policy ON document_chunks;
DROP POLICY IF EXISTS chunk_delete_policy ON document_chunks;

CREATE POLICY chunk_select_policy ON document_chunks
    FOR SELECT
    TO knowgate_app
    USING (
        current_setting('app.admin_sync', true) = 'on'
        OR (
            tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), ''), 'default')
            AND workspace_id = COALESCE(NULLIF(current_setting('app.workspace_id', true), ''), 'eng-ops')
            AND doc_status = 'active'
            AND COALESCE(NULLIF(current_setting('app.request_context', true), ''), '{}')::jsonb @> scope_labels
            AND (
                tier = 'company'
                OR (tier = 'personal' AND owner_id = current_setting('app.user_id', true))
                OR (tier = 'group' AND allowed_roles && string_to_array(COALESCE(current_setting('app.user_roles', true), ''), ','))
            )
        )
    );

CREATE POLICY chunk_write_policy ON document_chunks
    FOR INSERT
    TO knowgate_app
    WITH CHECK (true);

CREATE POLICY chunk_update_policy ON document_chunks
    FOR UPDATE
    TO knowgate_app
    USING (true)
    WITH CHECK (true);

CREATE POLICY chunk_delete_policy ON document_chunks
    FOR DELETE
    TO knowgate_app
    USING (true);

-- 3. 질의 트레이스 & 감사 로그
CREATE TABLE IF NOT EXISTS query_traces (
    trace_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    workspace_id        TEXT NOT NULL DEFAULT 'eng-ops',
    user_id             TEXT NOT NULL,
    user_roles          TEXT[] NOT NULL DEFAULT '{}',
    query_text          TEXT NOT NULL,
    abstained           BOOLEAN NOT NULL,
    abstain_reason      TEXT,
    retrieved_chunk_ids UUID[] NOT NULL DEFAULT '{}',
    cited_chunk_ids     UUID[] NOT NULL DEFAULT '{}',
    acl_blocked_count   INT NOT NULL DEFAULT 0,
    rerank_top_score    DOUBLE PRECISION,
    latency_breakdown   JSONB NOT NULL DEFAULT '{}'::jsonb,
    token_usage         JSONB NOT NULL DEFAULT '{}'::jsonb,
    feedback            TEXT CHECK (feedback IN ('up', 'down')),
    feedback_reason     TEXT,
    feedback_note       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. 평가 실행 스냅샷
CREATE TABLE IF NOT EXISTS eval_runs (
    run_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id        TEXT NOT NULL DEFAULT 'eng-ops',
    git_sha             TEXT,
    mode                TEXT NOT NULL, -- naive | mvp
    total_cases         INT NOT NULL,
    metrics             JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT USAGE ON SCHEMA public TO knowgate_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON documents, document_chunks, query_traces, eval_runs TO knowgate_app;
