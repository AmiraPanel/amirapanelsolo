-- Migration: 20260301000002_hosting
-- Description: Hosting tables — email, databases, DNS, CMS installs, apps, FTP, SSH keys,
--              cron jobs, backups, backup schedules, backup destinations, deploy events
-- Product: Amira Solo (consolidated from Pro migrations 0002-0008, 0016, 0018-0021, 0024-0025,
--          0027, 0032, 0035-0040, 0046, 0050, 0052-0054, 0071-0073)
-- Created: 2026-03-01

BEGIN;

-- ============================================================
-- Email accounts
-- Final schema: 0002 + 0016 (catchall, autoresponder)
-- ============================================================
CREATE TABLE IF NOT EXISTS email_accounts (
    id                          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id                  UUID        NOT NULL,
    domain_id                   UUID        NOT NULL,
    email                       VARCHAR(255) UNIQUE NOT NULL,
    password_hash               VARCHAR(255) NOT NULL,
    quota_mb                    INTEGER      DEFAULT 250,
    used_mb                     INTEGER      DEFAULT 0,
    is_active                   BOOLEAN      DEFAULT TRUE,
    -- Extended fields (from 0016)
    catchall                    BOOLEAN      DEFAULT FALSE,
    autoresponder_enabled       BOOLEAN      DEFAULT FALSE,
    autoresponder_subject       TEXT,
    autoresponder_body          TEXT,
    created_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_email_accounts_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT fk_email_accounts_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_email_accounts_account_id ON email_accounts(account_id);
CREATE INDEX IF NOT EXISTS idx_email_accounts_domain_id  ON email_accounts(domain_id);

-- ============================================================
-- Email forwarders
-- Final schema: 0002 + 0021 (unique index)
-- ============================================================
CREATE TABLE IF NOT EXISTS email_forwarders (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL,
    domain_id           UUID        NOT NULL,
    source_email        VARCHAR(255) NOT NULL,
    destination_email   VARCHAR(255) NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_email_forwarders_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT fk_email_forwarders_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE INDEX        IF NOT EXISTS idx_email_forwarders_account_id ON email_forwarders(account_id);
CREATE INDEX        IF NOT EXISTS idx_email_forwarders_domain_id  ON email_forwarders(domain_id);
CREATE INDEX        IF NOT EXISTS idx_email_forwarders_source     ON email_forwarders(source_email);
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_forwarders_unique     ON email_forwarders(source_email, destination_email);

-- ============================================================
-- Email domain / country filters and greylisting (from 0046)
-- ============================================================
CREATE TABLE IF NOT EXISTS email_domain_filters (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain      VARCHAR(255) NOT NULL,
    filter_type VARCHAR(10)  NOT NULL CHECK (filter_type IN ('block', 'allow')),
    notes       TEXT,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(domain, filter_type)
);

CREATE TABLE IF NOT EXISTS email_country_filters (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    country_code CHAR(2)      NOT NULL,
    country_name VARCHAR(100) NOT NULL,
    filter_type  VARCHAR(10)  NOT NULL DEFAULT 'block',
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(country_code, filter_type)
);

CREATE TABLE IF NOT EXISTS email_greylist_config (
    id              SERIAL      PRIMARY KEY,
    enabled         BOOLEAN     NOT NULL DEFAULT TRUE,
    expire_hours    INTEGER     NOT NULL DEFAULT 24,
    timeout_minutes INTEGER     NOT NULL DEFAULT 5,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO email_greylist_config (enabled) VALUES (TRUE) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS email_greylist_whitelist (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain     VARCHAR(255) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- Databases
-- Final schema: 0003 + 0036 (encrypted_password) + 0039 (db_type composite unique) +
--               0040 (name+type unique replaces name-only unique)
-- Note: original UNIQUE(name) removed; replaced with UNIQUE(name, db_type).
-- ============================================================
CREATE TABLE IF NOT EXISTS databases (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL,
    name                VARCHAR(64)  NOT NULL,
    db_type             VARCHAR(10)  NOT NULL DEFAULT 'mysql',
    db_user             VARCHAR(64)  NOT NULL,
    db_password_hash    VARCHAR(255) NOT NULL,
    encrypted_password  TEXT,           -- AES-256-GCM (from 0036)
    size_mb             INTEGER      DEFAULT 0,
    remote_access       BOOLEAN      DEFAULT FALSE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_databases_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT chk_db_type
        CHECK (db_type IN ('mysql', 'postgresql')),
    CONSTRAINT uq_databases_name_type
        UNIQUE (name, db_type)
);

CREATE INDEX IF NOT EXISTS idx_databases_account_id ON databases(account_id);
CREATE INDEX IF NOT EXISTS idx_databases_db_type    ON databases(db_type);

-- ============================================================
-- Database users
-- Final schema: 0035 + 0036 (encrypted_password) + 0039 (db_type, composite unique)
-- ============================================================
CREATE TABLE IF NOT EXISTS database_users (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    username            VARCHAR(32)  NOT NULL,
    password_hash       VARCHAR(255) NOT NULL,
    encrypted_password  TEXT,           -- AES-256-GCM (from 0036)
    max_connections     INTEGER      DEFAULT 15,
    db_type             VARCHAR(10)  NOT NULL DEFAULT 'mysql',
    created_at          TIMESTAMPTZ  DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  DEFAULT NOW(),

    CONSTRAINT chk_dbuser_type
        CHECK (db_type IN ('mysql', 'postgresql')),
    CONSTRAINT uq_dbuser_username_type
        UNIQUE (username, db_type)
);

CREATE INDEX IF NOT EXISTS idx_dbusers_account_id ON database_users(account_id);

-- ============================================================
-- Database user grants
-- ============================================================
CREATE TABLE IF NOT EXISTS database_user_grants (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    database_id UUID        NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
    db_user_id  UUID        NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    host        VARCHAR(64)  NOT NULL DEFAULT 'localhost',
    privileges  TEXT         NOT NULL DEFAULT 'ALL PRIVILEGES',
    granted_at  TIMESTAMPTZ  DEFAULT NOW(),

    CONSTRAINT uq_grant_db_user_host UNIQUE (database_id, db_user_id, host)
);

CREATE INDEX IF NOT EXISTS idx_grants_database_id ON database_user_grants(database_id);
CREATE INDEX IF NOT EXISTS idx_grants_dbuser_id   ON database_user_grants(db_user_id);

-- ============================================================
-- DNS records
-- Final schema: 0004 + 0056 (cf_record_id, cf_proxied) + 0069 (domain_id nullable, server_zone)
-- ============================================================
CREATE TABLE IF NOT EXISTS dns_records (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_id       UUID,           -- nullable since 0069 (infra records have NULL domain_id)
    record_type     VARCHAR(10)  NOT NULL,
    name            VARCHAR(255) NOT NULL,
    content         TEXT         NOT NULL,
    ttl             INTEGER      DEFAULT 3600,
    priority        INTEGER,
    -- Cloudflare sync fields (from 0056)
    cf_record_id    VARCHAR(64),
    cf_proxied      BOOLEAN      NOT NULL DEFAULT FALSE,
    -- Infrastructure records (from 0069)
    server_zone     VARCHAR(255),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_dns_records_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE INDEX        IF NOT EXISTS idx_dns_records_domain_id ON dns_records(domain_id);
CREATE INDEX        IF NOT EXISTS idx_dns_records_type      ON dns_records(record_type);
CREATE INDEX        IF NOT EXISTS idx_dns_records_name      ON dns_records(name);
-- Infrastructure record index (partial, from 0069)
CREATE INDEX        IF NOT EXISTS idx_dns_records_server    ON dns_records((1)) WHERE domain_id IS NULL;

-- ============================================================
-- WordPress installs
-- Final schema: 0005 + 0018 (db_name, db_user) + 0019 (unique active path index)
-- ============================================================
CREATE TABLE IF NOT EXISTS wordpress_installs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL,
    domain_id       UUID        NOT NULL,
    path            VARCHAR(255) DEFAULT '/',
    version         VARCHAR(20),
    admin_user      VARCHAR(100),
    admin_email     VARCHAR(255),
    table_prefix    VARCHAR(20)  DEFAULT 'wp_',
    auto_update     BOOLEAN      DEFAULT TRUE,
    lscache_enabled BOOLEAN      DEFAULT TRUE,
    db_name         VARCHAR(64),
    db_user         VARCHAR(64),
    status          VARCHAR(20)  DEFAULT 'active',
    installed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_wordpress_installs_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT fk_wordpress_installs_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE INDEX        IF NOT EXISTS idx_wordpress_installs_account_id    ON wordpress_installs(account_id);
CREATE INDEX        IF NOT EXISTS idx_wordpress_installs_domain_id     ON wordpress_installs(domain_id);
CREATE INDEX        IF NOT EXISTS idx_wordpress_installs_status        ON wordpress_installs(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_wordpress_installs_active_domain_path
    ON wordpress_installs(domain_id, path) WHERE status = 'active';

-- ============================================================
-- Laravel installs (from 0038)
-- ============================================================
CREATE TABLE IF NOT EXISTS laravel_installs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    path            VARCHAR(255) DEFAULT '/',
    version         VARCHAR(20),
    status          VARCHAR(20)  DEFAULT 'active',
    db_name         VARCHAR(100),
    db_user         VARCHAR(100),
    installed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_laravel_installs_account ON laravel_installs(account_id);
CREATE INDEX        IF NOT EXISTS idx_laravel_installs_domain  ON laravel_installs(domain_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_laravel_active_path
    ON laravel_installs(domain_id, path) WHERE status = 'active';

-- ============================================================
-- Drupal installs (from 0071)
-- ============================================================
CREATE TABLE IF NOT EXISTS drupal_installs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    path            VARCHAR(255) DEFAULT '/',
    version         VARCHAR(20),
    status          VARCHAR(20)  DEFAULT 'active',
    db_name         VARCHAR(100),
    db_user         VARCHAR(100),
    installed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_drupal_installs_account ON drupal_installs(account_id);
CREATE INDEX        IF NOT EXISTS idx_drupal_installs_domain  ON drupal_installs(domain_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_drupal_active_path
    ON drupal_installs(domain_id, path) WHERE status = 'active';

-- ============================================================
-- E-commerce installs: PrestaShop + Bagisto (from 0072)
-- ============================================================
CREATE TABLE IF NOT EXISTS prestashop_installs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    path            VARCHAR(255) DEFAULT '/',
    version         VARCHAR(20),
    admin_email     VARCHAR(255),
    admin_user      VARCHAR(100),
    store_name      VARCHAR(255),
    currency        VARCHAR(10)  DEFAULT 'USD',
    language        VARCHAR(10)  DEFAULT 'en',
    country         VARCHAR(10)  DEFAULT 'US',
    status          VARCHAR(20)  DEFAULT 'active',
    db_name         VARCHAR(100),
    db_user         VARCHAR(100),
    installed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_prestashop_installs_account ON prestashop_installs(account_id);
CREATE INDEX        IF NOT EXISTS idx_prestashop_installs_domain  ON prestashop_installs(domain_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prestashop_active_path
    ON prestashop_installs(domain_id, path) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS bagisto_installs (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id       UUID        NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    path            VARCHAR(255) DEFAULT '/',
    version         VARCHAR(20),
    admin_email     VARCHAR(255),
    admin_user      VARCHAR(100),
    store_name      VARCHAR(255),
    currency        VARCHAR(10)  DEFAULT 'USD',
    language        VARCHAR(10)  DEFAULT 'en',
    country         VARCHAR(10)  DEFAULT 'US',
    status          VARCHAR(20)  DEFAULT 'active',
    db_name         VARCHAR(100),
    db_user         VARCHAR(100),
    installed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_bagisto_installs_account ON bagisto_installs(account_id);
CREATE INDEX        IF NOT EXISTS idx_bagisto_installs_domain  ON bagisto_installs(domain_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_bagisto_active_path
    ON bagisto_installs(domain_id, path) WHERE status = 'active';

-- ============================================================
-- Apps (Node.js / Python)
-- Final schema: 0006 + 0020 (unique port/name indexes) + 0052 (git deploy columns)
-- ============================================================
CREATE TABLE IF NOT EXISTS apps (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL,
    domain_id       UUID        NOT NULL,
    name            VARCHAR(100) NOT NULL,
    app_type        VARCHAR(20)  NOT NULL,
    runtime_version VARCHAR(20),
    entry_point     VARCHAR(255),
    port            INTEGER,
    env_vars        JSONB        DEFAULT '{}',
    status          VARCHAR(20)  DEFAULT 'stopped',
    startup_mode    VARCHAR(20)  DEFAULT 'manual',
    -- Git deploy fields (from 0052)
    git_repo_url    VARCHAR(500),
    git_branch      VARCHAR(100) DEFAULT 'main',
    deploy_on_push  BOOLEAN      DEFAULT FALSE,
    webhook_secret  VARCHAR(100),
    build_command   VARCHAR(500),
    deploy_command  VARCHAR(500),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_apps_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT fk_apps_domain
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    CONSTRAINT chk_app_type
        CHECK (app_type IN ('nodejs', 'python'))
);

CREATE INDEX        IF NOT EXISTS idx_apps_account_id      ON apps(account_id);
CREATE INDEX        IF NOT EXISTS idx_apps_domain_id       ON apps(domain_id);
CREATE INDEX        IF NOT EXISTS idx_apps_status          ON apps(status);
CREATE INDEX        IF NOT EXISTS idx_apps_webhook_secret  ON apps(webhook_secret) WHERE webhook_secret IS NOT NULL;
-- Unique port across non-deleted apps (from 0020)
CREATE UNIQUE INDEX IF NOT EXISTS idx_apps_port_unique
    ON apps(port) WHERE status != 'deleted' AND port IS NOT NULL;
-- Unique app name per domain (from 0020)
CREATE UNIQUE INDEX IF NOT EXISTS idx_apps_domain_name_unique
    ON apps(domain_id, name) WHERE status != 'deleted';

-- ============================================================
-- Deploy events for app git deploys (from 0052)
-- ============================================================
CREATE TABLE IF NOT EXISTS deploy_events (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    app_id          UUID        NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    trigger         VARCHAR(20)  NOT NULL CHECK (trigger IN ('webhook', 'manual', 'initial')),
    commit_hash     VARCHAR(40),
    commit_message  VARCHAR(500),
    status          VARCHAR(20)  NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'success', 'failed')),
    log             TEXT,
    started_at      TIMESTAMPTZ  DEFAULT NOW(),
    completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_deploy_events_app_id ON deploy_events(app_id);

-- ============================================================
-- FTP accounts (from 0027)
-- ============================================================
CREATE TABLE IF NOT EXISTS ftp_accounts (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    username        VARCHAR(100) UNIQUE NOT NULL,
    home_directory  TEXT         NOT NULL,
    quota_mb        INTEGER      NOT NULL DEFAULT 0,
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ftp_accounts_account ON ftp_accounts(account_id);

-- ============================================================
-- SSH keys (from 0032)
-- ============================================================
CREATE TABLE IF NOT EXISTS ssh_keys (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name        VARCHAR(100) NOT NULL,
    public_key  TEXT         NOT NULL,
    fingerprint VARCHAR(100) NOT NULL,
    key_type    VARCHAR(20)  NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX        IF NOT EXISTS idx_ssh_keys_account     ON ssh_keys(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ssh_keys_fingerprint ON ssh_keys(account_id, fingerprint);

-- ============================================================
-- Cron jobs
-- Final schema: 0008 + 0025 (renamed is_active->is_enabled, last_status) + 0073 (source)
-- ============================================================
CREATE TABLE IF NOT EXISTS cron_jobs (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID        NOT NULL,
    command     TEXT         NOT NULL,
    schedule    VARCHAR(100) NOT NULL,
    is_enabled  BOOLEAN      NOT NULL DEFAULT TRUE,
    last_status VARCHAR(50),
    last_run    TIMESTAMPTZ,
    next_run    TIMESTAMPTZ,
    -- Source distinguishes auto-created vs manual cron jobs (from 0073)
    source      VARCHAR(32),   -- 'wordpress','laravel','drupal','prestashop','bagisto','manual' or NULL
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_cron_jobs_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_account    ON cron_jobs(account_id);
CREATE INDEX IF NOT EXISTS idx_cron_jobs_is_enabled ON cron_jobs(is_enabled);

-- ============================================================
-- Backup destinations (from 0050 + 0054)
-- Final schema includes: gdrive dest type (from 0054)
-- ============================================================
CREATE TABLE IF NOT EXISTS backup_destinations (
    id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID        REFERENCES accounts(id) ON DELETE CASCADE,
    name             VARCHAR(100) NOT NULL,
    dest_type        VARCHAR(20)  NOT NULL
                     CHECK (dest_type IN ('s3', 'sftp', 'gcs', 'b2', 'gdrive')),
    config_encrypted TEXT         NOT NULL,
    is_default       BOOLEAN      NOT NULL DEFAULT FALSE,
    is_verified      BOOLEAN      NOT NULL DEFAULT FALSE,
    last_test_at     TIMESTAMPTZ,
    last_test_status VARCHAR(20),
    last_test_error  TEXT,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backup_destinations_account_id ON backup_destinations(account_id);

-- ============================================================
-- Backup schedules (from 0024 + 0050 + 0054)
-- ============================================================
CREATE TABLE IF NOT EXISTS backup_schedules (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    backup_type         VARCHAR(20)  NOT NULL
                        CHECK (backup_type IN ('full', 'files', 'database', 'email')),
    schedule            VARCHAR(50)  NOT NULL,
    retention_count     INTEGER      NOT NULL DEFAULT 5,
    -- Incremental support (from 0054)
    incremental_enabled BOOLEAN      NOT NULL DEFAULT FALSE,
    full_frequency      VARCHAR(50)  NOT NULL DEFAULT 'weekly',
    last_full_at        TIMESTAMPTZ,
    -- Remote destination (from 0050)
    destination_id      UUID         REFERENCES backup_destinations(id) ON DELETE SET NULL,
    is_active           BOOLEAN      DEFAULT TRUE,
    last_run            TIMESTAMPTZ,
    next_run            TIMESTAMPTZ,
    created_at          TIMESTAMPTZ  DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  DEFAULT NOW()
);

-- ============================================================
-- Backups
-- Final schema: 0008 + 0024 (error_message, schedule_id) + 0050 (destination, remote fields)
--               + 0054 (backup_mode, parent_backup_id, snapshot_path)
-- ============================================================
CREATE TABLE IF NOT EXISTS backups (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID        NOT NULL,
    backup_type         VARCHAR(20)  NOT NULL,
    backup_mode         VARCHAR(20)  NOT NULL DEFAULT 'full',
    file_path           TEXT,
    size_bytes          BIGINT       DEFAULT 0,
    status              VARCHAR(20)  DEFAULT 'pending',
    remote_destination  VARCHAR(100),
    error_message       TEXT,
    -- Schedule link (from 0024)
    schedule_id         UUID         REFERENCES backup_schedules(id) ON DELETE SET NULL,
    -- Remote destination (from 0050)
    destination_id      UUID         REFERENCES backup_destinations(id) ON DELETE SET NULL,
    remote_status       VARCHAR(20),
    remote_path         TEXT,
    remote_error        TEXT,
    -- Incremental support (from 0054)
    parent_backup_id    UUID         REFERENCES backups(id) ON DELETE SET NULL,
    snapshot_path       TEXT,
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_backups_account
        FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE,
    CONSTRAINT chk_backup_type
        CHECK (backup_type IN ('full', 'files', 'database', 'email')),
    CONSTRAINT chk_backup_mode
        CHECK (backup_mode IN ('full', 'incremental'))
);

CREATE INDEX IF NOT EXISTS idx_backups_account_id    ON backups(account_id);
CREATE INDEX IF NOT EXISTS idx_backups_status        ON backups(status);
CREATE INDEX IF NOT EXISTS idx_backups_backup_type   ON backups(backup_type);
CREATE INDEX IF NOT EXISTS idx_backups_parent
    ON backups(parent_backup_id) WHERE parent_backup_id IS NOT NULL;

COMMIT;
