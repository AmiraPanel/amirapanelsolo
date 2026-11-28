-- Turning a local proxy off is not one
-- step. The row stays, marked clearing, until the website's files site is
-- written and active; a crash in between leaves the mark (the port stays
-- claimed and the site still counts as sent to a local app), and turning
-- it off again finishes the job. Nothing clears it by itself.
ALTER TABLE domain_local_proxies ADD COLUMN IF NOT EXISTS clearing BOOLEAN NOT NULL DEFAULT FALSE;
