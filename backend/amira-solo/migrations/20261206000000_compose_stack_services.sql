-- A Compose stack's services count against the plan's
-- container limit together with the account's single containers; the
-- count a deploy reserves is kept in the stack's row (0: recorded before
-- 1.30, not known until its next deploy).
ALTER TABLE compose_stacks ADD COLUMN IF NOT EXISTS services INTEGER NOT NULL DEFAULT 0;
