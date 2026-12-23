#!/usr/bin/env bash
# Amira Solo — PostgreSQL 16 Installer
# Panel database backend

install_postgresql() {
    print_header "Installing PostgreSQL 16"

    # Add PostgreSQL APT repo
    if [[ ! -f /etc/apt/sources.list.d/pgdg.list ]]; then
        log_step "Adding PostgreSQL APT repository..."
        curl -fsSL --connect-timeout 15 --max-time 120 --retry 3 https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor -o /usr/share/keyrings/postgresql-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/postgresql-keyring.gpg] http://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" > /etc/apt/sources.list.d/pgdg.list
        apt-get update -qq
    fi

    log_step "Installing PostgreSQL 16..."
    apt_install postgresql-16 postgresql-client-16 libpq-dev

    # Start service
    service_enable_start postgresql
    postgresql_resilience
    ensure_swap

    # Create amira_solo database and user
    local PG_PASSWORD
    PG_PASSWORD=$(generate_password 32)

    log_step "Creating amira_solo database and user..."
    sudo -u postgres psql -X -w -tc "SELECT 1 FROM pg_roles WHERE rolname='amira_solo'" | grep -q 1 || {
        # The password on standard input, never on a command line.
        sudo -u postgres psql -X -w -q -v ON_ERROR_STOP=1 <<<"CREATE ROLE amira_solo WITH LOGIN PASSWORD '$PG_PASSWORD';"
        log_info "Created PostgreSQL role: amira_solo"
    }

    sudo -u postgres psql -X -w -tc "SELECT 1 FROM pg_database WHERE datname='amira_solo'" | grep -q 1 || {
        sudo -u postgres psql -X -w -c "CREATE DATABASE amira_solo OWNER amira_solo;"
        log_info "Created PostgreSQL database: amira_solo"
    }

    # Grant privileges
    sudo -u postgres psql -X -w -c "GRANT ALL PRIVILEGES ON DATABASE amira_solo TO amira_solo;"

    # Allow password auth for amira_solo user (scram-sha-256 for modern PG)
    local pg_hba="/etc/postgresql/16/main/pg_hba.conf"
    if ! grep -q "amira_solo" "$pg_hba" 2>/dev/null; then
        backup_file "$pg_hba"
        # Add before the first local entry
        sed -i '/^local.*all.*all/i local   amira_solo   amira_solo                           scram-sha-256' "$pg_hba"
        sed -i '/^host.*all.*all.*127/i host    amira_solo   amira_solo   127.0.0.1/32        scram-sha-256' "$pg_hba"
        service_restart postgresql
    fi

    # Save credentials
    save_credential "PG_HOST" "127.0.0.1"
    save_credential "PG_PORT" "5432"
    save_credential "PG_USER" "amira_solo"
    save_credential "PG_PASSWORD" "$PG_PASSWORD"
    save_credential "PG_DATABASE" "amira_solo"
    save_credential "DATABASE_URL" "postgres://amira_solo:${PG_PASSWORD}@127.0.0.1:5432/amira_solo"

    # Verify connection
    PGPASSWORD="$PG_PASSWORD" psql -X -w -h 127.0.0.1 -U amira_solo -d amira_solo -c "SELECT 1;" &>/dev/null && \
        log_success "PostgreSQL 16 installed and configured" || \
        log_warn "PostgreSQL installed but connection test failed — check pg_hba.conf"
}

# A kernel OOM kill of one PostgreSQL backend made systemd stop the whole
# cluster (default OOMPolicy=stop); the stop then hung for an hour and the
# cluster stayed down with no Restart= — every customer database with it.
# PostgreSQL recovers from a crashed backend by
# itself, so let it, and start a cluster again if it does fail. Applies to
# every cluster (main and userdata). Idempotent; no restart needed.
postgresql_resilience() {
    local dir=/etc/systemd/system/postgresql@.service.d
    local f="$dir/10-amira-resilience.conf"
    local want='# Amira: an OOM kill of one backend must not stop the whole cluster;
# a cluster that does fail is started again instead of staying down.
[Service]
OOMPolicy=continue
Restart=on-failure
RestartSec=5s'
    [[ -f "$f" ]] && [[ "$(cat "$f")" == "$want" ]] && return 0
    mkdir -p "$dir"
    printf '%s\n' "$want" > "$f"
    systemctl daemon-reload
    echo "PostgreSQL clusters: OOMPolicy=continue, Restart=on-failure"
}

# A server with 16 GB of RAM or less and no swap at all is one busy moment
# away from the OOM killer. Adds a
# swap file (2 GB up to 4 GB RAM, else 4 GB) when there is no swap, enough
# free disk and the machine is not a container. Never touches existing swap.
ensure_swap() {
    [[ -n "$(swapon --noheadings 2>/dev/null)" ]] && return 0
    systemd-detect-virt --container -q 2>/dev/null && return 0
    local mem_kb size_g free_g
    mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    (( mem_kb > 16 * 1024 * 1024 )) && return 0
    size_g=4; (( mem_kb <= 4 * 1024 * 1024 )) && size_g=2
    free_g=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
    (( free_g < size_g + 10 )) && { echo "No swap added: only ${free_g} GB free on /"; return 0; }
    [[ -e /swapfile ]] && { echo "No swap added: /swapfile exists but is not in use"; return 0; }
    fallocate -l "${size_g}G" /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=$((size_g * 1024)) status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo 'vm.swappiness=10' > /etc/sysctl.d/60-amira-swap.conf
    sysctl -q -w vm.swappiness=10
    echo "Added a ${size_g} GB swap file (no swap before)"
}
