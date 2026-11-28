-- Solo Full: virtual patches and the file-change watch for WordPress sites
-- (ported from Amira Pro 0165_vpatch_file_watch.sql).

-- Virtual patches applied to WordPress sites (services::wp_vpatch): one row
-- per site and rule while the installed version is affected.
CREATE TABLE IF NOT EXISTS wp_virtual_patches (
    install_id  UUID NOT NULL REFERENCES wordpress_installs(id) ON DELETE CASCADE,
    rule_id     VARCHAR(16) NOT NULL,
    title       TEXT NOT NULL,
    kind        VARCHAR(10) NOT NULL,
    slug        VARCHAR(100) NOT NULL,
    version     VARCHAR(40) NOT NULL,
    fixed_in    VARCHAR(40),
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (install_id, rule_id)
);

-- PHP files of a WordPress site that changed outside an update
-- (services::wp_file_watch). `status`: new | reviewed | quarantined.
CREATE TABLE IF NOT EXISTS wp_file_changes (
    id           BIGSERIAL PRIMARY KEY,
    install_id   UUID NOT NULL REFERENCES wordpress_installs(id) ON DELETE CASCADE,
    path         TEXT NOT NULL,
    component    VARCHAR(140) NOT NULL,
    change       VARCHAR(10) NOT NULL,
    old_sha256   CHAR(64),
    new_sha256   CHAR(64),
    size_bytes   BIGINT NOT NULL DEFAULT 0,
    detected_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status       VARCHAR(12) NOT NULL DEFAULT 'new',
    reviewed_by  UUID,
    reviewed_at  TIMESTAMPTZ,
    CONSTRAINT chk_wp_file_change CHECK (change IN ('modified', 'added')),
    CONSTRAINT chk_wp_file_change_status CHECK (status IN ('new', 'reviewed', 'quarantined'))
);
CREATE INDEX IF NOT EXISTS idx_wp_file_changes_install ON wp_file_changes (install_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_wp_file_changes_new ON wp_file_changes (status, detected_at DESC) WHERE status = 'new';
