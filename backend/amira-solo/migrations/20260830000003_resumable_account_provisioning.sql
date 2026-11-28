-- Keep partially-created hosting accounts retryable after a process or host
-- interruption. `status = 'provisioning'` prevents login until all required
-- operating-system resources have been verified.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS provisioning_error TEXT;
