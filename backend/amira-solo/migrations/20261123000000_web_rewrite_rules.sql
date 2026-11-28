-- MiraServe variant: the rewrite rules a site got from its .htaccess files
-- ("Convert .htaccess", cPanel import). One row per domain, the rules in
-- order as a JSON array (pattern, action, conditions) — the form the panel
-- writes into MiraServe's `rewrite { }` block.
--
-- On Nginx the same import writes a snippet file (htaccess.conf) and this
-- table stays empty. It exists so a switch between the two web servers can
-- write the rules again from the database, like every other site setting.
CREATE TABLE IF NOT EXISTS web_rewrite_rules (
    domain      TEXT PRIMARY KEY,
    rules       JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
