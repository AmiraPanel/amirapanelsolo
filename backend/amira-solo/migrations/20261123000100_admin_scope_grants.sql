-- Grants recorded when an action ran with the administrator's privilege (a
-- session, or an admin-scoped API key of the admin account), so background
-- work and later actions decide by what was granted, never by "the account
-- is the admin" (an admin account's key without the admin scope acts as an
-- ordinary account).
--
-- domains.parent_zone_grant: the panel wrote the domain's records into an
--   enclosing PowerDNS zone that is not one of the account's own domains
--   (the server's zone) because an admin caller created it. DDNS updates and
--   the record removal on delete may touch that zone only with this grant.
-- email_marketing_campaigns.from_admin_grant: an admin caller started the
--   campaign with a From domain that is not the account's own.
--
-- Additive and idempotent. Rows that predate the grants were written under
-- the old rule (admin account = allowed): they are granted once, on the run
-- that adds the column, and never again.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'domains' AND column_name = 'parent_zone_grant') THEN
        ALTER TABLE domains ADD COLUMN parent_zone_grant BOOLEAN NOT NULL DEFAULT FALSE;
        UPDATE domains d SET parent_zone_grant = TRUE
          FROM accounts a WHERE a.id = d.account_id AND a.role = 'admin';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'email_marketing_campaigns' AND column_name = 'from_admin_grant') THEN
        ALTER TABLE email_marketing_campaigns ADD COLUMN from_admin_grant BOOLEAN NOT NULL DEFAULT FALSE;
        UPDATE email_marketing_campaigns c SET from_admin_grant = TRUE
          FROM accounts a WHERE a.id = c.account_id AND a.role = 'admin';
    END IF;
END $$;
