-- What a .htaccess import made besides rewrite
-- rules — the site's response header changes and visitor lists — kept for a
-- later switch between the web servers, as the rules are.
--   extras  {"headers": [...], "access": {"": [...], "members": [...]}}
ALTER TABLE web_rewrite_rules ADD COLUMN IF NOT EXISTS extras JSONB NOT NULL DEFAULT '{}'::jsonb;
