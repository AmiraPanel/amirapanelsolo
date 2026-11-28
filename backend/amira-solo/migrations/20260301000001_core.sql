-- Migration: 20260301000001_core
-- Description: Core tables — plans, accounts, domains, refresh_tokens, panel_settings + seed data
-- Product: Amira Solo (consolidated from Pro migrations 0001-0013, 0022-0023, 0026, 0048, 0051-part,
--          0059-part, 0065, 0066, 0067, 0068)
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- Extensions
-- ============================================================
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ============================================================
-- Plans table
-- Final schema: all columns from 0001 + 0048 (reseller fields) +
--               0051 (docker) + 0059 (email marketing)
-- ============================================================
CREATE TABLE IF NOT EXISTS plans (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                        VARCHAR(100) UNIQUE NOT NULL,
    -- Hosting limits
    disk_mb                     INTEGER     NOT NULL DEFAULT 1024,
    bandwidth_mb                INTEGER     NOT NULL DEFAULT 10240,
    max_domains                 INTEGER     NOT NULL DEFAULT 1,
    max_email_accounts          INTEGER     NOT NULL DEFAULT 5,
    max_databases               INTEGER     NOT NULL DEFAULT 2,
    max_mysql_connections       INTEGER     NOT NULL DEFAULT 15,
    cpu_limit_pct               INTEGER     NOT NULL DEFAULT 25,
    memory_limit_mb             INTEGER     NOT NULL DEFAULT 512,
    max_ftp_accounts            INTEGER     NOT NULL DEFAULT 2,
    -- Feature flags
    allow_codeserver            BOOLEAN     DEFAULT FALSE,
    allow_terminal              BOOLEAN     DEFAULT TRUE,
    allow_nodejs                BOOLEAN     DEFAULT FALSE,
    allow_python                BOOLEAN     DEFAULT FALSE,
    -- Docker (from 0051)
    allow_docker                BOOLEAN     DEFAULT FALSE,
    max_docker_containers       INTEGER     NOT NULL DEFAULT 0,
    docker_memory_limit_mb      INTEGER     NOT NULL DEFAULT 512,
    docker_cpu_limit_pct        INTEGER     NOT NULL DEFAULT 50,
    -- Email marketing (from 0059)
    allow_email_marketing       BOOLEAN     NOT NULL DEFAULT FALSE,
    max_marketing_lists         INTEGER     NOT NULL DEFAULT 3,
    max_marketing_subscribers   INTEGER     NOT NULL DEFAULT 1000,
    max_campaigns_per_month     INTEGER     NOT NULL DEFAULT 10,
    -- Reseller fields (from 0048) — kept for model compatibility, unused in Solo
    plan_type                   VARCHAR(20) NOT NULL DEFAULT 'hosting'
                                CHECK (plan_type IN ('hosting', 'reseller')),
    max_accounts                INTEGER,
    max_total_disk_mb           INTEGER,
    max_total_bandwidth_mb      INTEGER,
    can_create_plans            BOOLEAN     DEFAULT FALSE,
    max_custom_plans            INTEGER,
    owner_id                    UUID,       -- FK added after accounts table
    -- Metadata
    is_active                   BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_plans_owner_id ON plans(owner_id);

-- ============================================================
-- Accounts table
-- Final schema: all columns from 0001 + 0013 (system fields) +
--               0022 (login tracking) + 0048 (parent_id, role reseller)
-- Note: parent_id kept for model compatibility; will always be NULL in Solo.
-- ============================================================
CREATE TABLE IF NOT EXISTS accounts (
    id                      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    email                   VARCHAR(255) UNIQUE NOT NULL,
    password_hash           VARCHAR(255) NOT NULL,
    role                    VARCHAR(20)  NOT NULL DEFAULT 'user',
    username                VARCHAR(63)  UNIQUE NOT NULL,
    plan_id                 UUID,
    status                  VARCHAR(20)  NOT NULL DEFAULT 'active',
    totp_secret             VARCHAR(255),
    totp_enabled            BOOLEAN      NOT NULL DEFAULT FALSE,
    -- System provisioning fields (from 0013)
    system_username         VARCHAR(32)  UNIQUE,
    home_directory          VARCHAR(255),
    disk_usage_mb           BIGINT       NOT NULL DEFAULT 0,
    bandwidth_usage_mb      BIGINT       NOT NULL DEFAULT 0,
    -- Login / brute-force tracking (from 0022)
    failed_login_attempts   INTEGER      DEFAULT 0,
    locked_until            TIMESTAMPTZ,
    last_login_at           TIMESTAMPTZ,
    last_login_ip           TEXT,        -- was INET then changed to TEXT in 0023
    -- Reseller hierarchy (from 0048) — always NULL in Solo
    parent_id               UUID,
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_accounts_plan
        FOREIGN KEY (plan_id) REFERENCES plans(id) ON DELETE SET NULL,

    CONSTRAINT fk_accounts_parent
        FOREIGN KEY (parent_id) REFERENCES accounts(id) ON DELETE SET NULL,

    CONSTRAINT chk_account_role
        CHECK (role IN ('admin', 'reseller', 'user'))
);

CREATE INDEX IF NOT EXISTS idx_accounts_email    ON accounts(email);
CREATE INDEX IF NOT EXISTS idx_accounts_username ON accounts(username);
CREATE INDEX IF NOT EXISTS idx_accounts_plan_id  ON accounts(plan_id);
CREATE INDEX IF NOT EXISTS idx_accounts_parent_id ON accounts(parent_id);

-- Now that accounts exists, add the FK for plans.owner_id
ALTER TABLE plans
    ADD CONSTRAINT fk_plans_owner
        FOREIGN KEY (owner_id) REFERENCES accounts(id) ON DELETE CASCADE;

-- ============================================================
-- Domains table
-- Final schema: 0001 + 0014 (ssl_auto_renew, ssl_issuer) + 0056 (cf_record_id, cf_proxied) +
--               0069 (domain_id nullable, server_zone)
-- ============================================================
CREATE TABLE IF NOT EXISTS domains (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL,
    domain              VARCHAR(255) UNIQUE NOT NULL,
    domain_type         VARCHAR(20)  NOT NULL DEFAULT 'main',
    parent_domain_id    UUID,
    document_root       TEXT,
    php_version         VARCHAR(10)  DEFAULT '8.3',
    ssl_enabled         BOOLEAN      DEFAULT FALSE,
    ssl_cert_path       TEXT,
    ssl_key_path        TEXT,
    ssl_expiry          TIMESTAMPTZ,
    ssl_auto_renew      BOOLEAN      DEFAULT TRUE,
    ssl_issuer          VARCHAR(64),
    status              VARCHAR(20)  DEFAULT 'active',
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_domains_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,

    CONSTRAINT fk_domains_parent
        FOREIGN KEY (parent_domain_id) REFERENCES domains(id) ON DELETE SET NULL,

    CONSTRAINT chk_domain_type
        CHECK (domain_type IN ('main', 'addon', 'subdomain', 'alias'))
);

CREATE INDEX IF NOT EXISTS idx_domains_account_id ON domains(account_id);
CREATE INDEX IF NOT EXISTS idx_domains_domain     ON domains(domain);

-- ============================================================
-- Refresh tokens table
-- Final schema: 0001 + 0011 (unique token_hash) + 0066 (session fields)
-- ============================================================
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL,
    token_hash      VARCHAR(255) NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    -- Session management fields (from 0066)
    user_agent      TEXT,
    ip_address      TEXT,
    last_active_at  TIMESTAMPTZ  DEFAULT NOW(),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_refresh_tokens_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_tokens_token_hash       ON refresh_tokens(token_hash);
CREATE INDEX        IF NOT EXISTS idx_refresh_tokens_account_id       ON refresh_tokens(account_id);
CREATE INDEX        IF NOT EXISTS idx_refresh_tokens_expires_at       ON refresh_tokens(expires_at);
CREATE INDEX        IF NOT EXISTS idx_refresh_tokens_account_active   ON refresh_tokens(account_id, last_active_at DESC);

-- ============================================================
-- Panel settings table
-- Final schema: 0026 + seed rows from 0064, 0065, 0067, 0068
-- ============================================================
CREATE TABLE IF NOT EXISTS panel_settings (
    key         VARCHAR(100) PRIMARY KEY,
    value       TEXT         NOT NULL,
    category    VARCHAR(50)  NOT NULL DEFAULT 'general',
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO panel_settings (key, value, category) VALUES
    -- General
    ('hostname',                    'localhost',                                 'general'),
    ('panel_port',                  '3080',                                      'general'),
    ('webmail_url',                 '',                                          'general'),
    -- Email
    ('default_mail_quota_mb',       '500',                                       'email'),
    ('rspamd_enabled',              'true',                                      'email'),
    -- PHP
    ('default_php_version',         '8.3',                                       'php'),
    ('available_php_versions',      '8.1,8.2,8.3,8.4',                          'php'),
    -- Security
    ('session_timeout_minutes',     '60',                                        'security'),
    ('min_password_length',         '8',                                         'security'),
    ('enforce_2fa',                 'false',                                     'security'),
    ('admin_allowed_ips',           '[]',                                        'security'),
    -- Backups
    ('default_retention_days',      '7',                                         'backups'),
    ('backup_schedule_default',     'daily',                                     'backups'),
    -- Updates
    ('update_check_enabled',        'true',                                      'updates'),
    ('update_check_url',            'https://releases.amirapanel.com/api/v1/latest', 'updates'),
    ('last_update_check',           '',                                          'updates'),
    -- Setup wizard
    ('setup_completed',             'false',                                     'setup'),
    ('setup_step',                  '0',                                         'setup'),
    -- Branding
    ('panel_name',                  'Amira Solo',                                'branding'),
    ('panel_description',           'Lightweight Developer VPS Panel',           'branding'),
    ('logo_url',                    '',                                          'branding'),
    ('favicon_url',                 '',                                          'branding'),
    ('primary_color',               '#6366f1',                                   'branding'),
    ('footer_text',                 '',                                          'branding'),
    ('custom_css',                  '',                                          'branding'),
    ('login_background_url',        '',                                          'branding')
ON CONFLICT (key) DO NOTHING;

-- ============================================================
-- Default "Solo" plan (generous / unlimited limits for single-user)
-- ============================================================
INSERT INTO plans (
    id, name,
    disk_mb, bandwidth_mb,
    max_domains, max_email_accounts, max_databases, max_mysql_connections,
    cpu_limit_pct, memory_limit_mb, max_ftp_accounts,
    allow_codeserver, allow_terminal, allow_nodejs, allow_python,
    allow_docker, max_docker_containers, docker_memory_limit_mb, docker_cpu_limit_pct,
    allow_email_marketing, max_marketing_lists, max_marketing_subscribers, max_campaigns_per_month,
    plan_type, is_active,
    created_at, updated_at
) VALUES (
    gen_random_uuid(), 'Solo',
    -- Unlimited disk / bandwidth represented as -1 convention; stored as large integer
    2097152,            -- 2 TB disk
    10485760,           -- 10 TB bandwidth
    100,                -- max_domains
    500,                -- max_email_accounts
    100,                -- max_databases
    500,                -- max_mysql_connections
    100,                -- cpu_limit_pct (no limit for solo user)
    8192,               -- memory_limit_mb
    50,                 -- max_ftp_accounts
    TRUE,               -- allow_codeserver
    TRUE,               -- allow_terminal
    TRUE,               -- allow_nodejs
    TRUE,               -- allow_python
    TRUE,               -- allow_docker
    50,                 -- max_docker_containers
    16384,              -- docker_memory_limit_mb
    100,                -- docker_cpu_limit_pct
    TRUE,               -- allow_email_marketing
    100,                -- max_marketing_lists
    1000000,            -- max_marketing_subscribers
    1000,               -- max_campaigns_per_month
    'hosting',          -- plan_type
    TRUE,
    NOW(), NOW()
) ON CONFLICT (name) DO NOTHING;

COMMIT;
