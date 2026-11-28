-- A Compose stack's deploy in progress (services::compose_stacks): set with
-- the port claim, cleared when the deploy ends (success or roll back). A new
-- deploy or a removal refuses while it is fresh, also after a panel restart
-- (the in-process lock is gone then). Additive; NULL = not busy.
ALTER TABLE compose_stacks ADD COLUMN IF NOT EXISTS busy_since TIMESTAMPTZ;
