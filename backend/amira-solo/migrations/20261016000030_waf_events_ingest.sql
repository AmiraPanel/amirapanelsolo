-- WAF events are now read from the ModSecurity audit log by the panel
-- (services/waf_audit_log.rs). Each transaction carries ModSecurity's unique
-- id, so a transaction is never recorded twice; the request method and every
-- attack rule that matched are kept as well.
ALTER TABLE waf_events ADD COLUMN IF NOT EXISTS http_method VARCHAR(16);
ALTER TABLE waf_events ADD COLUMN IF NOT EXISTS unique_id   VARCHAR(64);
ALTER TABLE waf_events ADD COLUMN IF NOT EXISTS rules       JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE UNIQUE INDEX IF NOT EXISTS idx_waf_events_unique_id
    ON waf_events(unique_id) WHERE unique_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_waf_events_domain ON waf_events(domain);
