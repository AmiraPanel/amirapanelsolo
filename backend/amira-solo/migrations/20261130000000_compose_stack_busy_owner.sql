-- Whose operation a stack's busy mark is. A random
-- token of the panel process that set it; a mark of another process (or of
-- a build before this column: NULL) is stale — that process and its helpers
-- ended with its cgroup. Replaces the wall-clock comparison.
ALTER TABLE compose_stacks ADD COLUMN IF NOT EXISTS busy_owner TEXT;
