-- Every change of a local proxy (also the first
-- enable) is recorded as pending BEFORE any file is touched, and cleared
-- only once the web server serves it. A recovery that has to roll a change
-- back notes why, for the site's status.
ALTER TABLE domain_local_proxies ADD COLUMN IF NOT EXISTS activating BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE domain_local_proxies ADD COLUMN IF NOT EXISTS recovery_note TEXT;
