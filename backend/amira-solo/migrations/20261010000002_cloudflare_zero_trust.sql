-- Cloudflare Zero Trust: Tunnel (cloudflared) and Access
-- (services::cloudflare_tunnel, services::cloudflare_access). Same tables as
-- Amira Pro's 0117_cloudflare_zero_trust.sql.
--
-- One tunnel per server (remotely managed: its ingress rules live in
-- Cloudflare; the token sits root-only in /etc/amira-cloudflared/token.env,
-- never here). Routes are the hostnames the panel put into that tunnel, with
-- the DNS record it created or adopted, so removing a route removes exactly
-- what the panel added and restores what it replaced.

CREATE TABLE IF NOT EXISTS cf_tunnels (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- At most one row.
    singleton         BOOLEAN NOT NULL DEFAULT TRUE UNIQUE CHECK (singleton),
    cf_account_id     TEXT NOT NULL,
    tunnel_id         TEXT NOT NULL,
    tunnel_name       TEXT NOT NULL,
    -- Created by this panel (may be deleted in Cloudflare on removal) or an
    -- existing tunnel the admin connected.
    created_by_panel  BOOLEAN NOT NULL DEFAULT TRUE,
    -- Public 80/443 (and optionally 3080 + 11000-11999) closed in ufw.
    tunnel_only       BOOLEAN NOT NULL DEFAULT FALSE,
    tunnel_only_panel BOOLEAN NOT NULL DEFAULT FALSE,
    created_by        UUID REFERENCES accounts(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cf_tunnel_routes (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname           TEXT NOT NULL UNIQUE,
    kind               TEXT NOT NULL CHECK (kind IN ('site', 'panel', 'webmail', 'code_editor', 'custom')),
    -- A deleted site leaves its route behind with domain_id NULL; the
    -- panel's hourly upkeep (tasks::cloudflare_task) removes it.
    domain_id          UUID REFERENCES domains(id) ON DELETE SET NULL,
    service            TEXT NOT NULL,
    origin_server_name TEXT,
    no_tls_verify      BOOLEAN NOT NULL DEFAULT TRUE,
    zone_id            TEXT,
    zone_name          TEXT,
    dns_record_id      TEXT,
    dns_created        BOOLEAN NOT NULL DEFAULT FALSE,
    -- A/AAAA records pointing at this server that the admin agreed to
    -- replace: [{type, content, proxied, ttl}], put back on removal.
    replaced_records   JSONB NOT NULL DEFAULT '[]'::jsonb,
    status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending', 'error')),
    last_error         TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cf_tunnel_routes_domain ON cf_tunnel_routes(domain_id);

-- Access applications this panel created (it only ever removes these).
CREATE TABLE IF NOT EXISTS cf_access_apps (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cf_account_id    TEXT NOT NULL,
    cf_app_id        TEXT NOT NULL UNIQUE,
    hostname         TEXT NOT NULL,
    path             TEXT NOT NULL DEFAULT '',
    aud              TEXT NOT NULL,
    cf_policy_id     TEXT,
    -- 'protect' (the allow policy) or 'bypass' (machine paths under a
    -- protected hostname).
    role             TEXT NOT NULL DEFAULT 'protect' CHECK (role IN ('protect', 'bypass')),
    -- The protect app this bypass app belongs to.
    parent_id        UUID REFERENCES cf_access_apps(id) ON DELETE CASCADE,
    created_by       UUID REFERENCES accounts(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (hostname, path)
);
