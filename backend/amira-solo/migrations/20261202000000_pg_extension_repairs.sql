-- The panel repairs every hosting PostgreSQL database an
-- older release set up for PostGIS (installer/solo/lib/sudoers.sh, helper
-- `repair`), at start and then hourly. One row per database: done at which
-- helper repair version, or why not (yet).
CREATE TABLE IF NOT EXISTS pg_extension_repairs (
    database_name   TEXT        PRIMARY KEY,
    repair_version  INTEGER     NOT NULL DEFAULT 0,
    status          TEXT        NOT NULL,
    suspects_total  INTEGER     NOT NULL DEFAULT 0,
    suspects        JSONB       NOT NULL DEFAULT '[]',
    last_error      TEXT,
    attempts        INTEGER     NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
