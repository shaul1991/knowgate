ALTER TABLE public.mcp_activity_log
    ADD COLUMN IF NOT EXISTS protocol_version TEXT NOT NULL DEFAULT '';

ALTER TABLE public.mcp_activity_log
    ADD COLUMN IF NOT EXISTS server_commit TEXT NOT NULL DEFAULT '';

ALTER TABLE public.mcp_activity_log
    ADD COLUMN IF NOT EXISTS tools_hash TEXT NOT NULL DEFAULT '';
