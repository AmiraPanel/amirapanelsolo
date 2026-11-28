-- A port CHANGE of a local proxy committed the new
-- port before the web server was switched to it; a restart in between left
-- the site proxying to the old port that no row claimed any more. The old
-- port is kept here, still claimed, until the new one is active; the
-- panel's start and a retry finish it.
ALTER TABLE domain_local_proxies ADD COLUMN IF NOT EXISTS previous_port INTEGER;
