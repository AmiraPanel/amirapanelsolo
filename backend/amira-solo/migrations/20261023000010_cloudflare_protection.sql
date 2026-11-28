-- Cloudflare protection per site (Solo 1.12): proxy on by default for new
-- Cloudflare setups, and "origin lockdown" (the site only answers requests
-- that come through Cloudflare; services/cloudflare_protection.rs).
--
-- Only the column DEFAULTs change: existing global and per-domain settings
-- keep the value the owner chose.

ALTER TABLE global_cf_config ALTER COLUMN proxy_default SET DEFAULT TRUE;
ALTER TABLE domain_cf_configs ALTER COLUMN proxy_default SET DEFAULT TRUE;

-- The site's nginx snippet amira.d/<domain>/cf-only.conf answers 403 to
-- requests that do not come from Cloudflare (or from cloudflared on
-- loopback). Turned off automatically when the site stops being proxied.
ALTER TABLE domain_cf_configs
    ADD COLUMN IF NOT EXISTS origin_lockdown BOOLEAN NOT NULL DEFAULT FALSE;
