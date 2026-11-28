-- Apps (PM2, Python and binary units) stopped because their account was
-- suspended, so unsuspend starts exactly those again (like containers and
-- compose stacks). Additive and idempotent.
ALTER TABLE apps ADD COLUMN IF NOT EXISTS stopped_by_suspension BOOLEAN NOT NULL DEFAULT FALSE;
