-- Solo 1.29 (MiraServe 0.1.3, `http "serve"`): whether a site with a valid
-- certificate redirects plain HTTP to HTTPS. Separate from `ssl_enabled`,
-- which says the site HAS a certificate (the renewer and the expiry alerts
-- select on it): allowing plain HTTP must never stop a renewal.
-- Nginx always redirects a site with a certificate
-- and ignores this column. On by default: the behaviour before it existed.
ALTER TABLE domains ADD COLUMN IF NOT EXISTS force_https BOOLEAN NOT NULL DEFAULT true;
