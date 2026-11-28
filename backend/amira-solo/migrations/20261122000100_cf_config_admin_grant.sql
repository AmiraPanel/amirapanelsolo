-- A domain of a non-admin account may use the server's (admin's) Cloudflare
-- token only when the admin linked it to a zone (Cloudflare -> Zones). Links
-- made automatically at domain creation are no longer grants. Additive and
-- idempotent; existing rows start as "not granted".
ALTER TABLE domain_cf_configs ADD COLUMN IF NOT EXISTS granted_by_admin BOOLEAN NOT NULL DEFAULT FALSE;
