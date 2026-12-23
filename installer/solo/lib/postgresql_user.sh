#!/usr/bin/env bash
# Amira Solo — PostgreSQL 16 User Instance Installer
# Second PostgreSQL cluster on port 5433 for hosting client databases.
# Uses pg_createcluster (Ubuntu/Debian native multi-cluster support) —
# same binaries as the panel's PG instance, different data dir and port.

install_postgresql_user() {
    print_header "Installing PostgreSQL 16 User Instance (port 5433)"

    # Ensure PostgreSQL 16 is already installed (panel instance)
    if ! dpkg -l postgresql-16 &>/dev/null; then
        log_error "PostgreSQL 16 not installed. Run the postgresql component first."
        return 1
    fi

    # Check if the userdata cluster already exists
    if pg_lsclusters -h | grep -q "16.*userdata"; then
        log_step "PostgreSQL 16/userdata cluster already exists, skipping creation..."
    else
        log_step "Creating PostgreSQL 16/userdata cluster on port 5433..."
        pg_createcluster 16 userdata --port=5433 --start || {
            log_error "Failed to create PostgreSQL userdata cluster"
            return 1
        }
    fi

    # Tune postgresql.conf for user workloads
    local pg_conf="/etc/postgresql/16/userdata/postgresql.conf"
    log_step "Tuning PostgreSQL userdata configuration..."

    backup_file "$pg_conf"

    # Apply performance settings
    sed -i "s/^#\?listen_addresses\s*=.*/listen_addresses = '127.0.0.1'/" "$pg_conf"
    sed -i "s/^#\?port\s*=.*/port = 5433/" "$pg_conf"
    sed -i "s/^#\?max_connections\s*=.*/max_connections = 200/" "$pg_conf"
    sed -i "s/^#\?shared_buffers\s*=.*/shared_buffers = 512MB/" "$pg_conf"
    sed -i "s/^#\?work_mem\s*=.*/work_mem = 4MB/" "$pg_conf"
    sed -i "s/^#\?log_min_duration_statement\s*=.*/log_min_duration_statement = 2000/" "$pg_conf"

    # Create admin role for the panel to manage user databases
    # We do this BEFORE tightening pg_hba.conf so peer auth still works for postgres
    local PG_USER_ADMIN_PASSWORD
    PG_USER_ADMIN_PASSWORD=$(generate_password 32)

    log_step "Creating amira_pgadmin role..."

    local role_exists
    role_exists=$(sudo -u postgres psql -X -w -p 5433 -tAc \
        "SELECT 1 FROM pg_roles WHERE rolname='amira_pgadmin'" 2>/dev/null || echo "")

    if [[ "$role_exists" != "1" ]]; then
        # The password on standard input, never on a command line.
        sudo -u postgres psql -X -w -q -v ON_ERROR_STOP=1 -p 5433 \
            <<<"CREATE ROLE amira_pgadmin WITH LOGIN PASSWORD '${PG_USER_ADMIN_PASSWORD}' CREATEDB CREATEROLE;" || {
            log_error "Failed to create amira_pgadmin role"
            return 1
        }
        # Grant pg_read_all_stats so admin can query pg_database_size() for any database
        sudo -u postgres psql -X -w -p 5433 -c "GRANT pg_read_all_stats TO amira_pgadmin;"
        log_success "Created amira_pgadmin role"
    else
        sudo -u postgres psql -X -w -q -v ON_ERROR_STOP=1 -p 5433 \
            <<<"ALTER ROLE amira_pgadmin WITH PASSWORD '${PG_USER_ADMIN_PASSWORD}';"
        log_step "amira_pgadmin role already exists, password updated"
    fi

    # Now configure pg_hba.conf — strict localhost-only with md5
    # Keep peer auth for postgres user (needed for pg_ctlcluster)
    local pg_hba="/etc/postgresql/16/userdata/pg_hba.conf"
    log_step "Configuring pg_hba.conf for userdata cluster..."

    backup_file "$pg_hba"

    cat > "$pg_hba" <<'PGEOF'
# PostgreSQL User Instance — pg_hba.conf
# Managed by Amira Solo installer. Strict localhost-only access with md5 auth.
# Peer auth for postgres user is required for pg_ctlcluster to work.

# TYPE  DATABASE        USER            ADDRESS                 METHOD
local   all             postgres                                peer
local   all             all                                     md5
host    all             all             127.0.0.1/32            md5
PGEOF

    # Restart to apply config changes
    pg_ctlcluster 16 userdata restart || {
        log_error "Failed to restart PostgreSQL userdata cluster"
        return 1
    }

    # Enable the cluster to start on boot
    log_step "Enabling PostgreSQL userdata cluster on boot..."
    systemctl enable postgresql@16-userdata 2>/dev/null || true

    postgresql_user_containers || log_warn "Docker apps cannot reach PostgreSQL at ${PG_CONTAINER_HOST}:5433"
    postgresql_user_postgis || log_warn "PostGIS was not installed — it cannot be switched on for databases"

    # Save credentials
    save_credential "PG_USER_HOST" "127.0.0.1"
    save_credential "PG_USER_PORT" "5433"
    save_credential "PG_USER_ADMIN_USER" "amira_pgadmin"
    save_credential "PG_USER_ADMIN_PASSWORD" "$PG_USER_ADMIN_PASSWORD"

    # Verify connection with md5 auth
    PGPASSWORD="$PG_USER_ADMIN_PASSWORD" psql -X -w -h 127.0.0.1 -p 5433 -U amira_pgadmin -d postgres -c "SELECT 1;" &>/dev/null && \
        log_success "PostgreSQL 16 userdata instance installed and configured (port 5433)" || \
        log_warn "PostgreSQL userdata installed but connection test failed — check pg_hba.conf"
}

# Docker apps reach the owner's PostgreSQL databases at 172.17.0.1:5433 (the
# host's address on Docker's default bridge), with the database user's
# password — the same access PHP sites have on 127.0.0.1. The cluster also
# listens on that address (ip_nonlocal_bind lets it start before Docker
# creates docker0), pg_hba accepts password logins from Docker networks
# (172.16.0.0/12: the default bridge and compose networks) and ufw opens only
# that port, only to Docker networks. Sourced by upgrade.sh too, so it uses no
# common.sh helpers. Idempotent; sets PG_CONTAINERS_CHANGED=1 when something
# changed (the cluster is restarted only then).
PG_CONTAINER_HOST="172.17.0.1"
PG_CONTAINER_NETS="172.16.0.0/12"

postgresql_user_containers() {
    local pg_conf="/etc/postgresql/16/userdata/postgresql.conf"
    local pg_hba="/etc/postgresql/16/userdata/pg_hba.conf"
    PG_CONTAINERS_CHANGED=0
    [[ -f "$pg_conf" && -f "$pg_hba" ]] || return 0

    local sysctl_file="/etc/sysctl.d/60-amira-container-db.conf"
    if [[ "$(cat "$sysctl_file" 2>/dev/null)" != "net.ipv4.ip_nonlocal_bind = 1" ]]; then
        echo "net.ipv4.ip_nonlocal_bind = 1" > "$sysctl_file"
    fi
    sysctl -q -w net.ipv4.ip_nonlocal_bind=1 || true

    local want="listen_addresses = '127.0.0.1,${PG_CONTAINER_HOST}'"
    if ! grep -qxF "$want" "$pg_conf"; then
        cp -p "$pg_conf" "${pg_conf}.bak-containers"
        sed -i "s/^#\?listen_addresses\s*=.*/${want}/" "$pg_conf"
        PG_CONTAINERS_CHANGED=1
    fi
    local hba_line="host    all             all             ${PG_CONTAINER_NETS}           md5"
    if ! grep -qE "^host[[:space:]]+all[[:space:]]+all[[:space:]]+${PG_CONTAINER_NETS//./\\.}[[:space:]]" "$pg_hba"; then
        cp -p "$pg_hba" "${pg_hba}.bak-containers"
        printf '# Docker apps (172.17.0.1:5433), password only\n%s\n' "$hba_line" >> "$pg_hba"
        PG_CONTAINERS_CHANGED=1
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw allow from "$PG_CONTAINER_NETS" to "$PG_CONTAINER_HOST" port 5433 proto tcp comment 'Docker apps to PostgreSQL' >/dev/null || true
    fi
    if (( PG_CONTAINERS_CHANGED )); then
        pg_ctlcluster 16 userdata restart || return 1
    fi
    ss -ltn | grep -q "${PG_CONTAINER_HOST}:5433 " || return 1
}

# PostGIS (maps) for PostgreSQL databases: the packages only, nothing is
# enabled. The owner switches it on per database in the panel (Databases →
# PostGIS), which runs CREATE EXTENSION through the root helper
# /usr/local/lib/amira-solo/pg-extension.sh (lib/sudoers.sh). Sourced by
# upgrade.sh too. Idempotent; sets PG_POSTGIS_INSTALLED=1 when it installed
# something.
postgresql_user_postgis() {
    PG_POSTGIS_INSTALLED=0
    if dpkg -s postgresql-16-postgis-3 &>/dev/null && dpkg -s postgresql-16-postgis-3-scripts &>/dev/null; then
        return 0
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
        postgresql-16-postgis-3 postgresql-16-postgis-3-scripts || return 1
    PG_POSTGIS_INSTALLED=1
}
