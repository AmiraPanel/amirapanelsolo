-- WordPress Toolkit + WordPress Security (ported from Amira Pro 0134/0135).
--
-- wordpress_installs: clones (source + staging flag) and the background job
-- of a site (clone / copy data / backup / restore / plugin update).
ALTER TABLE wordpress_installs
    ADD COLUMN IF NOT EXISTS source_install_id UUID REFERENCES wordpress_installs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS is_staging BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS job_kind VARCHAR(20),
    ADD COLUMN IF NOT EXISTS job_status VARCHAR(20),
    ADD COLUMN IF NOT EXISTS job_message TEXT,
    ADD COLUMN IF NOT EXISTS job_started_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS job_finished_at TIMESTAMPTZ;

-- The last security check of each site (the site's Security tab in every
-- edition; the daily scan of every site in Solo Full), so the WordPress list
-- and WordPress Security open instantly and new problems can be spotted.
CREATE TABLE IF NOT EXISTS wp_security_scans (
    install_id     UUID PRIMARY KEY REFERENCES wordpress_installs(id) ON DELETE CASCADE,
    scanned_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    checks         JSONB NOT NULL DEFAULT '[]',
    danger         INT NOT NULL DEFAULT 0,
    warning        INT NOT NULL DEFAULT 0,
    version        VARCHAR(30),
    plugin_updates INT NOT NULL DEFAULT 0,
    theme_updates  INT NOT NULL DEFAULT 0,
    error          TEXT
);
