-- Migration: 20260301000006_integrations
-- Description: Integration tables — MCP deploy log, OAuth clients/codes, API keys,
--              Cloudflare DDNS config (separate from DNS sync), panel backups, panel updates,
--              panel releases, setup wizard settings (via panel_settings), branding
--              (via panel_settings), git credentials
-- Product: Amira Solo (consolidated from Pro migrations 0049, 0052-part, 0053-part, 0056-part,
--          0062-0065, 0067-0068, 0070, 0074-0079)
-- Note: license_products, license_keys, license_validations, license_ip_changes, panel_releases
--       from 0074-0078 are included as they drive version notification; seed data from 0077
--       is excluded (Pro-specific tiers).
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- API keys (from 0049)
-- ============================================================
CREATE TABLE IF NOT EXISTS api_keys (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name         VARCHAR(100) NOT NULL,
    key_hash     VARCHAR(128) NOT NULL UNIQUE,
    key_prefix   VARCHAR(20)  NOT NULL,
    permissions  JSONB        NOT NULL DEFAULT '["*"]',
    last_used_at TIMESTAMPTZ,
    last_used_ip VARCHAR(45),
    expires_at   TIMESTAMPTZ,
    is_revoked   BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_account_id ON api_keys(account_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash
    ON api_keys(key_hash) WHERE NOT is_revoked;

-- ============================================================
-- MCP deploy log (from 0062)
-- ============================================================
CREATE TABLE IF NOT EXISTS mcp_deploy_log (
    id            BIGSERIAL    PRIMARY KEY,
    account_id    UUID         NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    api_key_id    UUID         REFERENCES api_keys(id) ON DELETE SET NULL,
    tool_name     TEXT         NOT NULL,
    domain        TEXT,
    arguments     JSONB,
    result        JSONB,
    success       BOOLEAN      NOT NULL DEFAULT FALSE,
    duration_ms   INTEGER,
    error_message TEXT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mcp_deploy_log_account
    ON mcp_deploy_log(account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_deploy_log_tool
    ON mcp_deploy_log(tool_name, created_at DESC);

-- ============================================================
-- OAuth 2.1 clients + authorization codes (from 0070)
-- Used for Claude.ai Connectors (MCP remote auth via PKCE).
-- ============================================================
CREATE TABLE IF NOT EXISTS oauth_clients (
    id                         UUID   PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id                  TEXT   UNIQUE NOT NULL,
    client_secret              TEXT,       -- NULL for public clients
    client_name                TEXT   NOT NULL,
    redirect_uris              TEXT[] NOT NULL,
    grant_types                TEXT[] NOT NULL DEFAULT '{authorization_code}',
    token_endpoint_auth_method TEXT   NOT NULL DEFAULT 'none',
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash             TEXT        UNIQUE NOT NULL,  -- SHA-256 of raw code
    client_id             TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    account_id            UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    redirect_uri          TEXT        NOT NULL,
    code_challenge        TEXT        NOT NULL,         -- PKCE S256
    code_challenge_method TEXT        NOT NULL DEFAULT 'S256',
    scope                 TEXT        NOT NULL DEFAULT 'mcp',
    state                 TEXT,
    expires_at            TIMESTAMPTZ NOT NULL,         -- 5-min TTL
    used                  BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oauth_codes_expires
    ON oauth_authorization_codes(expires_at) WHERE NOT used;

-- ============================================================
-- Panel self-backup log (from 0063)
-- ============================================================
CREATE TABLE IF NOT EXISTS panel_backups (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    file_path     TEXT        NOT NULL,
    size_bytes    BIGINT      NOT NULL DEFAULT 0,
    status        TEXT        NOT NULL DEFAULT 'in_progress',
    error_message TEXT,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_panel_backups_created ON panel_backups(created_at DESC);

-- ============================================================
-- Auto-update tracking (from 0064)
-- ============================================================
CREATE TABLE IF NOT EXISTS panel_updates (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    version         TEXT        NOT NULL,
    release_notes   TEXT,
    download_url    TEXT,
    checksum_sha256 TEXT,
    released_at     TIMESTAMPTZ,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status          TEXT        NOT NULL DEFAULT 'available',
    -- status values: available, downloading, installing, installed, failed, skipped
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_panel_updates_version ON panel_updates(version);
CREATE INDEX IF NOT EXISTS idx_panel_updates_status  ON panel_updates(status);

-- ============================================================
-- Panel releases table (from 0078) — for version notification
-- ============================================================
CREATE TABLE IF NOT EXISTS panel_releases (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    version       VARCHAR(20)  NOT NULL UNIQUE,
    release_notes TEXT         NOT NULL DEFAULT '',
    download_url  TEXT         NOT NULL DEFAULT '',
    is_current    BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- Git credentials for Docker builds / app deploys (from 0053)
-- ============================================================
CREATE TABLE IF NOT EXISTS git_credentials (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name             VARCHAR(100) NOT NULL,
    provider         VARCHAR(20)  NOT NULL CHECK (provider IN ('github', 'gitlab', 'other')),
    username         VARCHAR(100),
    token_encrypted  TEXT         NOT NULL,
    is_verified      BOOLEAN      NOT NULL DEFAULT FALSE,
    last_test_at     TIMESTAMPTZ,
    last_test_error  TEXT,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_git_credentials_account ON git_credentials(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_git_credentials_name   ON git_credentials(account_id, name);

-- ============================================================
-- Now that git_credentials exists, add FK from docker_containers
-- ============================================================
ALTER TABLE docker_containers
    ADD CONSTRAINT fk_docker_containers_credential
        FOREIGN KEY (credential_id) REFERENCES git_credentials(id) ON DELETE SET NULL;

-- ============================================================
-- License products (from 0074 + 0079)
-- Included for Solo's own self-reporting / update notification.
-- ============================================================
CREATE TABLE IF NOT EXISTS license_products (
    id                     UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   VARCHAR(100) NOT NULL UNIQUE,
    slug                   VARCHAR(50)  NOT NULL UNIQUE,
    description            TEXT         NOT NULL DEFAULT '',
    max_accounts           INTEGER      NOT NULL DEFAULT 0,
    max_domains            INTEGER      NOT NULL DEFAULT 0,
    allow_email_marketing  BOOLEAN      NOT NULL DEFAULT FALSE,
    allow_docker           BOOLEAN      NOT NULL DEFAULT FALSE,
    allow_git_deploy       BOOLEAN      NOT NULL DEFAULT FALSE,
    allow_whitelabel       BOOLEAN      NOT NULL DEFAULT FALSE,
    allow_clustering       BOOLEAN      NOT NULL DEFAULT FALSE,
    support_level          VARCHAR(50)  NOT NULL DEFAULT 'community',
    backup_retention_days  INTEGER      NOT NULL DEFAULT 7,
    price_monthly_cents    INTEGER      NOT NULL DEFAULT 0,
    price_yearly_cents     INTEGER      NOT NULL DEFAULT 0,
    price_onetime_cents    INTEGER      NOT NULL DEFAULT 0,  -- from 0079
    is_active              BOOLEAN      NOT NULL DEFAULT TRUE,
    sort_order             INTEGER      NOT NULL DEFAULT 0,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- License keys (from 0075)
-- ============================================================
CREATE TABLE IF NOT EXISTS license_keys (
    id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    license_key       VARCHAR(64)  NOT NULL UNIQUE,
    product_id        UUID         NOT NULL REFERENCES license_products(id),
    customer_email    VARCHAR(255) NOT NULL,
    customer_name     VARCHAR(255) NOT NULL DEFAULT '',
    assigned_ip       INET,
    status            VARCHAR(20)  NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'suspended', 'expired', 'terminated')),
    max_accounts      INTEGER,
    expires_at        TIMESTAMPTZ,
    whmcs_service_id  INTEGER,
    whmcs_order_id    INTEGER,
    notes             TEXT         NOT NULL DEFAULT '',
    last_validated_at TIMESTAMPTZ,
    last_validated_ip INET,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_keys_product_id       ON license_keys(product_id);
CREATE INDEX IF NOT EXISTS idx_license_keys_status           ON license_keys(status);
CREATE INDEX IF NOT EXISTS idx_license_keys_assigned_ip      ON license_keys(assigned_ip);
CREATE INDEX IF NOT EXISTS idx_license_keys_customer_email   ON license_keys(customer_email);
CREATE INDEX IF NOT EXISTS idx_license_keys_whmcs_service_id ON license_keys(whmcs_service_id);

-- ============================================================
-- License validation audit log (from 0076)
-- ============================================================
CREATE TABLE IF NOT EXISTS license_validations (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    license_key_id UUID        NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
    request_ip     INET        NOT NULL,
    result         VARCHAR(20)  NOT NULL
                   CHECK (result IN ('valid', 'invalid', 'expired', 'suspended', 'ip_mismatch')),
    details        JSONB        NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_validations_key_id ON license_validations(license_key_id);
CREATE INDEX IF NOT EXISTS idx_license_validations_created ON license_validations(created_at);

CREATE TABLE IF NOT EXISTS license_ip_changes (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    license_key_id UUID        NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
    old_ip         INET,
    new_ip         INET        NOT NULL,
    changed_by     VARCHAR(100) NOT NULL,
    reason         TEXT         NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_license_ip_changes_key_id ON license_ip_changes(license_key_id);

-- ============================================================
-- Seed a Solo license product tier
-- ============================================================
INSERT INTO license_products (
    name, slug, description,
    max_accounts, max_domains,
    allow_email_marketing, allow_docker, allow_git_deploy,
    allow_whitelabel, allow_clustering,
    support_level, backup_retention_days,
    price_monthly_cents, price_yearly_cents, price_onetime_cents,
    sort_order
) VALUES (
    'Solo', 'solo',
    'Amira Solo — lightweight single-user VPS panel.',
    1, 0,
    TRUE, TRUE, TRUE,
    FALSE, FALSE,
    'community', 30,
    0, 0, 0,
    1
) ON CONFLICT (slug) DO NOTHING;

COMMIT;
