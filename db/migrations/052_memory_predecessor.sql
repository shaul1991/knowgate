-- For an mcp_memory replacement, keep only the ID of the save it archived.
-- NULL: legacy, {}: first save, {NULL}: interrupted history (e.g. restore).
-- No foreign key: deleting an archive must neither pin it nor erase evidence of a gap.
ALTER TABLE public.documents
    ADD COLUMN IF NOT EXISTS memory_predecessor uuid[]
    CHECK (cardinality(memory_predecessor) = 0 OR (array_ndims(memory_predecessor) = 1
           AND array_lower(memory_predecessor, 1) = 1 AND cardinality(memory_predecessor) = 1));
