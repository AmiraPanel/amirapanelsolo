-- Solo Full: import one cPanel account (docs/solo/CPANEL_IMPORT.md).
-- The table exists in every edition (migrations are shared); only Solo Full
-- writes to it.
CREATE TABLE IF NOT EXISTS cpanel_imports (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID         NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source_type     VARCHAR(10)  NOT NULL CHECK (source_type IN ('upload', 'url')),
    source_url      TEXT,
    source_filename TEXT         NOT NULL DEFAULT '',
    work_dir        TEXT         NOT NULL,
    archive_size    BIGINT       NOT NULL DEFAULT 0,
    -- uploading → downloading → extracting → preview_ready → importing →
    -- completed | failed
    status          VARCHAR(20)  NOT NULL,
    preview         JSONB,
    selection       JSONB,
    steps           JSONB        NOT NULL DEFAULT '[]',
    report          JSONB,
    error           TEXT,
    initiated_by    UUID,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cpanel_imports_created ON cpanel_imports(created_at DESC);
