-- Large file uploads for AI agents (services::agent_upload): the MCP tool
-- upload_open creates a session bound to the API key that asked for it; the
-- agent then PUTs the file in pieces to /api/v1/agent-uploads/{id} with that
-- same key. When the last byte arrives the session is 'processing' (checksum,
-- scan, placing, extract/import run in the background) until it is 'complete'
-- or 'failed'. It also closes when the agent cancels, after 10 idle minutes or
-- at expires_at.
CREATE TABLE IF NOT EXISTS agent_uploads (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    api_key_id      UUID NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
    domain_id       UUID NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    dest_path       TEXT NOT NULL,
    size_bytes      BIGINT NOT NULL CHECK (size_bytes > 0),
    sha256          TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    token_hash      TEXT NOT NULL,
    overwrite       BOOLEAN NOT NULL DEFAULT FALSE,
    -- After the upload: unpack the archive next to it, or import the SQL dump
    -- into this database (then the uploaded file is removed).
    extract         BOOLEAN NOT NULL DEFAULT FALSE,
    import_db_id    UUID REFERENCES databases(id) ON DELETE SET NULL,
    result          JSONB,
    received_bytes  BIGINT NOT NULL DEFAULT 0,
    client_ip       TEXT,
    status          TEXT NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'processing', 'complete', 'failed', 'cancelled', 'expired')),
    error           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    closed_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_uploads_open ON agent_uploads(status) WHERE status IN ('open', 'processing');
