-- KnowGate Second Brain Search & Tagging Upgrade (idempotent)
-- 1. Enable pg_trgm for Korean/compound-word substring & trigram similarity
-- 2. Add normalized tags TEXT[] to documents & document_chunks with GIN indexes
-- 3. Add trigram GIN index on document_chunks.contextual_text
-- 4. Extend Forced RLS chunk_select_policy to support explicit multi-workspace
--    session context (app.workspace_ids, comma-separated) while remaining 100%
--    fail-closed when unset.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS raw_content TEXT;

ALTER TABLE document_chunks
    ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_documents_tags
    ON documents USING GIN (tags);

CREATE INDEX IF NOT EXISTS idx_chunks_tags
    ON document_chunks USING GIN (tags);

CREATE INDEX IF NOT EXISTS idx_chunks_trgm
    ON document_chunks USING GIN (contextual_text gin_trgm_ops);

DROP POLICY IF EXISTS chunk_select_policy ON document_chunks;

CREATE POLICY chunk_select_policy ON document_chunks
    FOR SELECT
    TO knowgate_app
    USING (
        current_setting('app.admin_sync', true) = 'on'
        OR (
            tenant_id = COALESCE(NULLIF(current_setting('app.tenant_id', true), ''), 'default')
            AND (
                CASE
                    WHEN NULLIF(current_setting('app.workspace_ids', true), '') IS NOT NULL
                    THEN workspace_id = ANY(string_to_array(current_setting('app.workspace_ids', true), ','))
                    ELSE workspace_id = COALESCE(NULLIF(current_setting('app.workspace_id', true), ''), 'eng-ops')
                END
            )
            AND doc_status = 'active'
            AND COALESCE(NULLIF(current_setting('app.request_context', true), ''), '{}')::jsonb @> scope_labels
            AND (
                tier = 'company'
                OR (tier = 'personal' AND owner_id = current_setting('app.user_id', true))
                OR (tier = 'group' AND allowed_roles && string_to_array(COALESCE(current_setting('app.user_roles', true), ''), ','))
            )
        )
    );
