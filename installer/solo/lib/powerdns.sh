#!/usr/bin/env bash
# Amira Solo — PowerDNS Authoritative Server Installer
# Uses MySQL backend for zone storage.

install_powerdns() {
    print_header "Installing PowerDNS"

    if command_exists pdns_server; then
        log_info "PowerDNS already installed: $(pdns_server --version 2>&1 | head -1)"
    else
        log_step "Installing PowerDNS authoritative server..."
        apt_install pdns-server pdns-backend-mysql
    fi

    # Stop systemd-resolved to free port 53 (if active)
    if service_is_active systemd-resolved; then
        log_step "Disabling systemd-resolved (conflicts with PowerDNS on port 53)..."
        systemctl disable --now systemd-resolved
        # Point resolv.conf to a real upstream resolver
        rm -f /etc/resolv.conf
        cat > /etc/resolv.conf <<'EOF'
nameserver 8.8.8.8
nameserver 1.1.1.1
EOF
    fi

    # Create PowerDNS database in MySQL
    local MYSQL_ROOT_PASSWORD
    MYSQL_ROOT_PASSWORD=$(read_credential "MYSQL_ROOT_PASSWORD")
    if [[ -z "$MYSQL_ROOT_PASSWORD" ]]; then
        log_error "MySQL root password not found in credentials. Install MySQL first."
        return 1
    fi

    # Reuse the stored password on a re-run. Generating a fresh one each time
    # silently broke pdns: `CREATE USER IF NOT EXISTS` does NOT change an
    # existing user's password, so the new password went into pdns.conf while
    # MySQL kept the old one and pdns crash-looped with "Access denied".
    local PDNS_DB_PASSWORD
    PDNS_DB_PASSWORD="$(read_credential "PDNS_DB_PASSWORD")"
    if [[ -z "$PDNS_DB_PASSWORD" ]]; then
        PDNS_DB_PASSWORD=$(generate_password 32)
    else
        log_info "Reusing the stored PowerDNS database password"
    fi

    log_step "Creating PowerDNS MySQL database and user..."
    mysql -u root -p"${MYSQL_ROOT_PASSWORD}" <<-EOSQL || log_warn "PowerDNS DB may already exist"
CREATE DATABASE IF NOT EXISTS pdns CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
-- Grant BOTH hosts: MySQL resolves a 127.0.0.1 connection back to
-- 'localhost' when name resolution is on, so a '127.0.0.1'-only grant is
-- rejected as 'pdns'@'localhost'. ALTER USER (not just CREATE … IF NOT
-- EXISTS) keeps the password in step with pdns.conf on every re-run.
CREATE USER IF NOT EXISTS 'pdns'@'127.0.0.1' IDENTIFIED BY '${PDNS_DB_PASSWORD}';
ALTER USER 'pdns'@'127.0.0.1' IDENTIFIED BY '${PDNS_DB_PASSWORD}';
CREATE USER IF NOT EXISTS 'pdns'@'localhost' IDENTIFIED BY '${PDNS_DB_PASSWORD}';
ALTER USER 'pdns'@'localhost' IDENTIFIED BY '${PDNS_DB_PASSWORD}';
GRANT ALL PRIVILEGES ON pdns.* TO 'pdns'@'127.0.0.1';
GRANT ALL PRIVILEGES ON pdns.* TO 'pdns'@'localhost';
FLUSH PRIVILEGES;
EOSQL

    # Import PowerDNS schema.
    #
    # Prefer the schema shipped by the pdns-backend-mysql package: it matches
    # the installed PowerDNS version exactly. The inline DDL below is the
    # fallback, and it must stay MySQL-compatible — `CREATE INDEX IF NOT
    # EXISTS` is MariaDB-only syntax, and MySQL 8 aborts the whole import with
    # error 1064 on it, which is how a fresh box ended up with only the
    # `domains` table and pdns crash-looping ("Could not prepare statement").
    log_step "Importing PowerDNS MySQL schema..."
    # Ubuntu's pdns-backend-mysql ships a schema that ALSO uses
    # `CREATE INDEX IF NOT EXISTS` (MariaDB-only), so it dies on MySQL 8 at the
    # first index too. Sanitise it if present — stripping `IF NOT EXISTS` and
    # tolerating "duplicate key name" (1061) — then top up with the inline DDL
    # below, which carries its indexes inside the CREATE TABLE statements.
    local pdns_schema=""
    for candidate in /usr/share/pdns-backend-mysql/schema/schema.mysql.sql \
                     /usr/share/doc/pdns-backend-mysql/schema.mysql.sql; do
        [[ -f "$candidate" ]] && { pdns_schema="$candidate"; break; }
    done
    if [[ -n "$pdns_schema" ]]; then
        log_info "Using packaged schema ${pdns_schema} (sanitised for MySQL)"
        sed -E 's/CREATE INDEX IF NOT EXISTS/CREATE INDEX/; s/CREATE UNIQUE INDEX IF NOT EXISTS/CREATE UNIQUE INDEX/' "$pdns_schema" \
            | mysql -u root -p"${MYSQL_ROOT_PASSWORD}" --force pdns 2>/dev/null || true
    fi
    mysql -u root -p"${MYSQL_ROOT_PASSWORD}" pdns <<'EOSQL' 2>/dev/null || log_info "Inline PowerDNS DDL skipped tables the packaged schema already created (expected)"
CREATE TABLE IF NOT EXISTS domains (
  id                    INT AUTO_INCREMENT,
  name                  VARCHAR(255) NOT NULL,
  master                VARCHAR(128) DEFAULT NULL,
  last_check            INT DEFAULT NULL,
  type                  VARCHAR(8) NOT NULL DEFAULT 'NATIVE',
  notified_serial       INT UNSIGNED DEFAULT NULL,
  account               VARCHAR(40) CHARACTER SET 'utf8' DEFAULT NULL,
  options               VARCHAR(65535) DEFAULT NULL,
  catalog               VARCHAR(255) DEFAULT NULL,
  PRIMARY KEY (id)
) Engine=InnoDB CHARACTER SET 'latin1';

CREATE UNIQUE INDEX IF NOT EXISTS name_index ON domains(name);

CREATE TABLE IF NOT EXISTS records (
  id                    BIGINT AUTO_INCREMENT,
  domain_id             INT DEFAULT NULL,
  name                  VARCHAR(255) DEFAULT NULL,
  type                  VARCHAR(10) DEFAULT NULL,
  content               VARCHAR(65535) DEFAULT NULL,
  ttl                   INT DEFAULT NULL,
  prio                  INT DEFAULT NULL,
  disabled              TINYINT(1) DEFAULT 0,
  ordername             VARCHAR(255) BINARY DEFAULT NULL,
  auth                  TINYINT(1) DEFAULT 1,
  PRIMARY KEY (id),
  KEY nametype_index (name,type),
  KEY domain_id_index (domain_id),
  KEY ordername_index (ordername)
) Engine=InnoDB CHARACTER SET 'latin1';


CREATE TABLE IF NOT EXISTS supermasters (
  ip                    VARCHAR(64) NOT NULL,
  nameserver            VARCHAR(255) NOT NULL,
  account               VARCHAR(40) CHARACTER SET 'utf8' NOT NULL,
  PRIMARY KEY (ip, nameserver)
) Engine=InnoDB CHARACTER SET 'latin1';

CREATE TABLE IF NOT EXISTS comments (
  id                    INT AUTO_INCREMENT,
  domain_id             INT NOT NULL,
  name                  VARCHAR(255) NOT NULL,
  type                  VARCHAR(10) NOT NULL,
  modified_at           INT NOT NULL,
  account               VARCHAR(40) CHARACTER SET 'utf8' DEFAULT NULL,
  comment               TEXT CHARACTER SET 'utf8' NOT NULL,
  PRIMARY KEY (id),
  KEY comments_name_type_idx (name,type),
  KEY comments_order_idx (domain_id,modified_at)
) Engine=InnoDB CHARACTER SET 'latin1';


CREATE TABLE IF NOT EXISTS domainmetadata (
  id                    INT AUTO_INCREMENT,
  domain_id             INT NOT NULL,
  kind                  VARCHAR(32),
  content               TEXT,
  PRIMARY KEY (id),
  KEY domainmetadata_idx (domain_id,kind)
) Engine=InnoDB CHARACTER SET 'latin1';


CREATE TABLE IF NOT EXISTS cryptokeys (
  id                    INT AUTO_INCREMENT,
  domain_id             INT NOT NULL,
  flags                 INT NOT NULL DEFAULT 0,
  active                BOOL,
  published             BOOL DEFAULT 1,
  content               TEXT,
  PRIMARY KEY(id)
) Engine=InnoDB CHARACTER SET 'latin1';


CREATE TABLE IF NOT EXISTS tsigkeys (
  id                    INT AUTO_INCREMENT,
  name                  VARCHAR(255),
  algorithm             VARCHAR(50),
  secret                VARCHAR(255),
  PRIMARY KEY (id),
  KEY domainidindex (domain_id)
) Engine=InnoDB CHARACTER SET 'latin1';

CREATE UNIQUE INDEX IF NOT EXISTS namealgoindex ON tsigkeys(name, algorithm);
EOSQL

    # Verify the schema really imported — a partial import leaves pdns
    # crash-looping with "Could not prepare statement", which is easy to miss
    # because the service keeps auto-restarting.
    local pdns_tables
    pdns_tables=$(mysql -u root -p"${MYSQL_ROOT_PASSWORD}" -N -e \
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='pdns'" 2>/dev/null || echo 0)
    # PowerDNS 4.x needs 7 tables: domains, records, supermasters, comments,
    # domainmetadata, cryptokeys, tsigkeys.
    if [[ "${pdns_tables:-0}" -lt 7 ]]; then
        log_error "PowerDNS schema import incomplete: only ${pdns_tables} tables in the pdns database (expected 7)"
        return 1
    fi
    log_success "PowerDNS schema present (${pdns_tables} tables)"

    # Generate API key
    # Reuse the stored API key: regenerating it on a re-run leaves the panel's
    # amira.toml holding the old key, and every DNS write then fails with
    # "PowerDNS upsert records failed (401 Unauthorized)".
    local PDNS_API_KEY
    PDNS_API_KEY="$(read_credential "PDNS_API_KEY")"
    if [[ -z "$PDNS_API_KEY" ]]; then
        PDNS_API_KEY=$(openssl rand -hex 32)
    else
        log_info "Reusing the stored PowerDNS API key"
    fi

    # Write PowerDNS configuration
    log_step "Writing PowerDNS configuration..."
    # Public addresses pdns binds to (IPv4 first, then global IPv6 if any).
    local PDNS_LOCAL_ADDRESS
    PDNS_LOCAL_ADDRESS="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | head -1)"
    local pdns_v6
    pdns_v6="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {print $2}' | cut -d/ -f1 | head -1)"
    if [[ -n "$pdns_v6" ]]; then PDNS_LOCAL_ADDRESS="${PDNS_LOCAL_ADDRESS},${pdns_v6}"; fi
    if [[ -z "$PDNS_LOCAL_ADDRESS" ]]; then PDNS_LOCAL_ADDRESS="0.0.0.0"; fi
        cat > /etc/powerdns/pdns.conf <<EOF
# PowerDNS configuration — managed by Amira Solo

launch=gmysql
gmysql-host=127.0.0.1
gmysql-port=3306
gmysql-dbname=pdns
gmysql-user=pdns
gmysql-password=${PDNS_DB_PASSWORD}
gmysql-dnssec=yes

# API
api=yes
api-key=${PDNS_API_KEY}
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1

# Networking — bind to the server's real addresses, never 0.0.0.0: on
# Ubuntu 24.04 systemd-resolved owns 127.0.0.53:53 and a wildcard bind then
# fails with EADDRINUSE (pdns crash-looped 500k times on one box).
local-address=${PDNS_LOCAL_ADDRESS}
local-port=53

# Logging
log-dns-details=no
log-dns-queries=no
loglevel=4

# SOA defaults
default-soa-content=ns1.@ hostmaster.@ 0 10800 3600 604800 3600
EOF

    chmod 640 /etc/powerdns/pdns.conf
    chown pdns:pdns /etc/powerdns/pdns.conf

    # Remove default SQLite backend config if present
    rm -f /etc/powerdns/pdns.d/bind.conf
    rm -f /etc/powerdns/pdns.d/gsqlite3.conf

    # Save credentials
    save_credential "PDNS_API_KEY" "$PDNS_API_KEY"
    save_credential "PDNS_API_URL" "http://127.0.0.1:8081"
    save_credential "PDNS_DB_PASSWORD" "$PDNS_DB_PASSWORD"

    # Enable and start
    # Never enable a PowerDNS that cannot start: if the schema import above
    # failed (wrong MySQL password, MySQL not ready...) the `|| log_warn`
    # swallowed it and pdns then crash-looped forever (observed: 10k+
    # restarts/day on a Cloudflare-managed box). Verify the schema first.
    if mysql -u root -p"${MYSQL_ROOT_PASSWORD}" -N -e "SHOW TABLES LIKE 'domains'" pdns 2>/dev/null | grep -q domains; then
        pdns_enable_and_restart
    else
        log_error "PowerDNS schema is missing (pdns.domains) — leaving pdns DISABLED. Re-run the powerdns component after fixing MySQL access, or ignore if this server uses Cloudflare DNS."
        systemctl disable --now pdns >/dev/null 2>&1 || true
    fi

    # Open DNS port
    ufw allow 53/tcp comment "DNS TCP" 2>/dev/null || true
    ufw allow 53/udp comment "DNS UDP" 2>/dev/null || true

    # Verify API. pdns has only just started, and its webserver can take a
    # few seconds to listen (a fresh install on 2026-10-11 warned after a
    # single 2 s wait although the API came up fine) — retry for up to 30 s.
    local pdns_api_ok=0
    for _ in $(seq 1 15); do
        if curl -s -m 3 -H "X-API-Key: ${PDNS_API_KEY}" http://127.0.0.1:8081/api/v1/servers/localhost | grep -q "localhost"; then
            pdns_api_ok=1
            break
        fi
        sleep 2
    done
    if [[ "$pdns_api_ok" != "1" ]] && systemctl is-enabled pdns >/dev/null 2>&1; then
        # Once more, from a clean state (see pdns_enable_and_restart).
        log_warn "PowerDNS API not answering yet — restarting pdns once more"
        pdns_enable_and_restart
        for _ in $(seq 1 10); do
            if curl -s -m 3 -H "X-API-Key: ${PDNS_API_KEY}" http://127.0.0.1:8081/api/v1/servers/localhost | grep -q "localhost"; then
                pdns_api_ok=1
                break
            fi
            sleep 2
        done
    fi
    if [[ "$pdns_api_ok" == "1" ]]; then
        log_success "PowerDNS installed and API responding"
    else
        log_warn "PowerDNS installed but API check failed after 30 s — verify configuration (journalctl -u pdns)"
    fi
}

# Start PowerDNS with the configuration written above — a RESTART, from a
# clean unit state.
#
# The package starts pdns the moment it is installed, with its own default
# configuration: no API, and a bind to 0.0.0.0:53 that fails on Ubuntu 24.04
# (systemd-resolved has 127.0.0.53:53) — "Unable to bind to UDP socket",
# again and again until systemd gives up. `systemctl start` then either did
# nothing (a default-config pdns was still running: no API on 8081) or was
# refused ("start request repeated too quickly"). Either way the API came
# up only after a reboot, and every new domain failed with "Failed to
# create DNS zone" until then.
pdns_enable_and_restart() {
    systemctl reset-failed pdns >/dev/null 2>&1 || true
    systemctl enable pdns >/dev/null 2>&1 || true
    if systemctl restart pdns; then
        log_success "Service pdns enabled and restarted"
    else
        log_warn "pdns did not start: journalctl -u pdns -n 30"
    fi
}
