-- Solo Full: export sites as a cPanel backup (cpmove-<user>.tar.gz) — the way
-- to move them to an Amira Pro server (Pro imports cPanel backups) or to any
-- cPanel/WHM server.
--
-- One row per export. The archive lives in
-- /opt/amira-solo/backups/cpanel-exports/<id>/. A private download link is
-- optional: only the SHA-256 of its secret is stored, it expires, and it can
-- be removed.

CREATE TABLE IF NOT EXISTS cpanel_exports (
    id                 UUID PRIMARY KEY,
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status             TEXT NOT NULL DEFAULT 'running',
    cpanel_user        TEXT NOT NULL,
    main_domain        TEXT NOT NULL,
    selection          JSONB NOT NULL DEFAULT '{}'::jsonb,
    file               TEXT,
    size_bytes         BIGINT,
    sha256             TEXT,
    summary            JSONB,
    error              TEXT,
    link_hash          TEXT UNIQUE,
    link_expires_at    TIMESTAMPTZ,
    link_downloads     INTEGER NOT NULL DEFAULT 0,
    link_last_ip       TEXT,
    link_last_at       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at        TIMESTAMPTZ,
    CONSTRAINT chk_cpanel_exports_status CHECK (status IN ('running', 'ready', 'failed'))
);
