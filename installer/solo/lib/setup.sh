#!/usr/bin/env bash
# Amira Solo — Post-Install Setup
# Generates runtime config, systemd unit, sudoers, runs migrations,
# builds and deploys the panel.

install_setup() {
    print_header "Amira Solo Setup"

    setup_sudoers
    setup_solo_toml
    setup_systemd_unit
    setup_firewall
    setup_acme_dirs
    build_and_deploy
    setup_webmail
    run_migrations
    create_admin_account
    setup_logrotate
    send_install_telemetry

    log_success "Amira Solo setup complete!"
}

# ─── Sudoers ──────────────────────────────────────────────────────────

# The sudoers rules and the root-owned helper scripts they name live in
# lib/sudoers.sh, which installer/solo/upgrade.sh also sources — one source of
# truth, so an upgraded box never runs a new binary against old rules.
setup_sudoers() {
    # shellcheck source=installer/solo/lib/sudoers.sh
    source "$(dirname "${BASH_SOURCE[0]}")/sudoers.sh"
    install_amira_sudoers
}

# ─── solo.toml ───────────────────────────────────────────────────────

# The hardening of amira-solo.service, one line per property — the unit and
# the sandbox probe use the same list. ProtectKernelTunables is NOT in it:
# it puts read-only mounts over /proc/sys and friends, and the kernel then
# refuses the new /proc of every terminal sandbox ("Can't mount proc:
# Operation not permitted"). The panel changes sysctls through sudo
# anyway.
# RestrictNamespaces MUST stay unset — bubblewrap (bwrap) requires mount/user
# namespaces. NoNewPrivileges=no: the binary runs sudo. MemoryDenyWriteExecute
# MUST stay no — code-server uses Node.js/V8 JIT.
amira_panel_unit_hardening() {
    cat <<'EOF'
NoNewPrivileges=no
ProtectHome=no
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
LockPersonality=yes
EOF
}

# amira_sandbox_probe: a sandbox as the panel opens one (a new /proc, the
# real /dev, a private /dev/shm and /tmp) works for an unprivileged user
# inside a transient unit with the panel unit's hardening. Without
# systemd-run (containers), tried as `nobody` directly.
amira_sandbox_probe() {
    [[ -x /usr/bin/bwrap ]] || return 1
    local args=(--unshare-user --unshare-pid --ro-bind / / --proc /proc --dev-bind /dev /dev --tmpfs /dev/shm --tmpfs /tmp /bin/true)
    if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        local props=() line
        while IFS= read -r line; do props+=(-p "$line"); done < <(amira_panel_unit_hardening)
        timeout 60 systemd-run --quiet --wait --pipe --collect -p User=nobody "${props[@]}" /usr/bin/bwrap "${args[@]}" >/dev/null 2>&1
    else
        runuser -u nobody -- /usr/bin/bwrap "${args[@]}" >/dev/null 2>&1
    fi
}

setup_solo_toml() {
    log_step "Generating solo.toml configuration..."

    local config_file="${AMIRA_HOME}/config/solo.toml"

    # The terminal and code-server run in bubblewrap when it works here.
    # Tried INSIDE the panel unit's own sandbox: the unit's properties decide
    # whether bwrap can mount its /proc.
    local AMIRA_TERMINAL_SANDBOX=false
    if amira_sandbox_probe; then
        AMIRA_TERMINAL_SANDBOX=true
    else
        log_warn "bubblewrap does not work in the panel's service here: terminals run without the sandbox"
    fi

    # Read credentials saved by component installers
    local PG_PASSWORD MYSQL_ROOT_PASSWORD PDNS_API_KEY PDNS_API_URL PG_USER_ADMIN_PASSWORD REDIS_PASSWORD PDNS_DB_PASSWORD
    PG_PASSWORD=$(read_credential "PG_PASSWORD")
    MYSQL_ROOT_PASSWORD=$(read_credential "MYSQL_ROOT_PASSWORD")
    PDNS_API_KEY=$(read_credential "PDNS_API_KEY")
    PDNS_API_URL=$(read_credential "PDNS_API_URL")
    PG_USER_ADMIN_PASSWORD=$(read_credential "PG_USER_ADMIN_PASSWORD")
    REDIS_PASSWORD=$(read_credential "REDIS_PASSWORD")
    PDNS_DB_PASSWORD=$(read_credential "PDNS_DB_PASSWORD")

    # Generate JWT secret — 64 random bytes (512 bits of entropy) encoded as hex.
    # Using -hex avoids the need to strip base64 padding/special chars, which
    # could silently reduce output length below the desired 128 characters.
    local JWT_SECRET
    JWT_SECRET=$(openssl rand -hex 64)

    # Generate encryption key for AES-256-GCM (used to encrypt Cloudflare API tokens at rest)
    local ENCRYPTION_KEY
    ENCRYPTION_KEY=$(openssl rand -hex 32)

    # Detect server IP and hostname
    local SERVER_IPV4 SERVER_IPV6 SERVER_HOSTNAME
    SERVER_IPV4=$(ip -4 addr show scope global | grep -oP '(?<=inet )[\d.]+' | head -1)
    SERVER_IPV6=$(ip -6 addr show scope global | grep -oP '(?<=inet6 )[\da-f:]+' | head -1)
    SERVER_HOSTNAME=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "solo.example.com")

    # Ensure hostname is resolvable (prevents "sudo: unable to resolve host" warnings)
    local short_hostname
    short_hostname=$(hostname -s 2>/dev/null || hostname 2>/dev/null)
    if [[ -n "$short_hostname" ]] && ! grep -q "127\\.0\\.1\\.1.*${short_hostname}" /etc/hosts 2>/dev/null; then
        echo "127.0.1.1 ${short_hostname}" >> /etc/hosts
        log_info "Added ${short_hostname} to /etc/hosts"
    fi

    # Determine panel base URL: use FQDN if it looks like a domain, otherwise fall back to IP
    local PANEL_BASE_HOST
    if [[ "$SERVER_HOSTNAME" == *.* && "$SERVER_HOSTNAME" != "solo.example.com" ]]; then
        PANEL_BASE_HOST="$SERVER_HOSTNAME"
    else
        PANEL_BASE_HOST="$SERVER_IPV4"
    fi

    # Names derived from the base host are only meaningful when it is a domain:
    # with an IP they become admin@203.0.113.5 (Let's Encrypt refuses the
    # account) and ns1.203.0.113.5. The setup wizard fills in the real values.
    local ACME_EMAIL_LINE NS_LIST
    if [[ "$PANEL_BASE_HOST" == "$SERVER_HOSTNAME" ]]; then
        ACME_EMAIL_LINE="acme_contact_email = \"admin@${PANEL_BASE_HOST}\""
        NS_LIST="\"ns1.${PANEL_BASE_HOST}\", \"ns2.${PANEL_BASE_HOST}\""
    else
        ACME_EMAIL_LINE="# acme_contact_email = \"you@example.com\"  (set by the setup wizard)"
        NS_LIST="\"ns1.example.com\", \"ns2.example.com\""
    fi

    # MySQL credentials in a separate file.
    #
    # It lives in the root-owned /usr/local/lib/amira-solo, NOT under
    # ${AMIRA_HOME}: a MySQL *client* option file decides what the client
    # loads (`plugin_dir`, `default_auth`), so only root may write it.
    # root:root 0600: only root installer helpers (lib/db_client.sh) read
    # it — the panel takes the MySQL root password from solo.toml (0600).
    local my_cnf_dir="/usr/local/lib/amira-solo"
    local my_cnf_file="${my_cnf_dir}/my.cnf"
    mkdir -p "$my_cnf_dir"
    chown root:root "$my_cnf_dir"
    chmod 755 "$my_cnf_dir"
    rm -f "${AMIRA_HOME}/config/.my.cnf"
    # Never readable by anyone else, not even for a moment: a 0600 temporary
    # file of root's in the same folder, renamed into place.
    local my_cnf_tmp
    my_cnf_tmp="$( umask 077; mktemp "${my_cnf_dir}/.my.cnf.XXXXXX" )" || { log_error "Could not create ${my_cnf_file}"; return 1; }
    ( umask 077; cat > "$my_cnf_tmp" <<MYCNF_EOF
[client]
user=root
password=${MYSQL_ROOT_PASSWORD}
MYCNF_EOF
    ) && chown root:root "$my_cnf_tmp" && chmod 0600 "$my_cnf_tmp" && mv -fT -- "$my_cnf_tmp" "$my_cnf_file" \
        || { rm -f -- "$my_cnf_tmp"; log_error "Could not write ${my_cnf_file}"; return 1; }
    log_success "MySQL credentials file written to $my_cnf_file"

    # Determine the backend port (internal) vs panel port (nginx-facing).
    # Nginx listens on port 443 (primary) and PANEL_PORT (fallback), proxies to BACKEND_PORT (3090).
    local BACKEND_PORT=3090

    # Written by lib/safe-fs.py: config/ is the panel user's folder, and root
    # never follows a link there. New file, owner and mode set on the open
    # file.
    /usr/bin/python3 -I "$(dirname "${BASH_SOURCE[0]}")/safe-fs.py" write "$config_file" \
        "${AMIRA_USER}:${AMIRA_GROUP}" 0600 <<EOF || { log_error "solo.toml could not be written"; return 1; }
# Amira Solo — Configuration
# Generated by installer on $(date -u +%Y-%m-%dT%H:%M:%SZ)

[server]
host = "127.0.0.1"
port = ${BACKEND_PORT}

[database]
url = "postgres://amira_solo:${PG_PASSWORD}@localhost/amira_solo"

[paths]
home_base = "/home"
nginx_conf_dir = "/etc/nginx"
nginx_sites_available = "/etc/nginx/sites-available"
nginx_sites_enabled = "/etc/nginx/sites-enabled"
nginx_snippets_dir = "/etc/nginx/amira.d"
acme_challenge_dir = "${AMIRA_HOME}/acme-challenges"
backup_dir = "${AMIRA_HOME}/backups"

[panel]
base_url = "https://${PANEL_BASE_HOST}"
port = ${PANEL_PORT}

[jwt]
secret = "${JWT_SECRET}"
access_token_expiry = 900
refresh_token_expiry = 604800

[ssl]
acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory"
cert_base_dir = "${AMIRA_HOME}/ssl/certs"
acme_challenge_dir = "${AMIRA_HOME}/acme-challenges"
${ACME_EMAIL_LINE}
renewal_check_interval_hours = 6
renewal_days_before_expiry = 30
# panel_cert = "${AMIRA_HOME}/ssl/panel.crt"
# panel_key = "${AMIRA_HOME}/ssl/panel.key"

[dns]
powerdns_api_url = "${PDNS_API_URL:-http://127.0.0.1:8081}"
powerdns_api_key = "${PDNS_API_KEY}"
nameservers = [${NS_LIST}]
server_ipv4 = "${SERVER_IPV4}"
server_ipv6 = "${SERVER_IPV6:-}"
server_hostname = "${PANEL_BASE_HOST}"

[email]
virtual_domains_map = "/etc/postfix/virtual_domains"
virtual_mailbox_maps = "/etc/postfix/virtual_mailbox_maps"
virtual_alias_maps = "/etc/postfix/virtual_alias_maps"
dovecot_users_file = "/etc/dovecot/users"
mail_base_dir = "/var/mail/vhosts"
dkim_key_dir = "/etc/opendkim/keys"

[mysql]
host = "localhost"
port = 3306
# credentials_file is written for the operator; the panel does not read it
# (config::MysqlConfig has no such field). root_password below is the live
# setting: do NOT delete it.
credentials_file = "/usr/local/lib/amira-solo/my.cnf"
root_password = "${MYSQL_ROOT_PASSWORD}"

[postgres_user]
host = "localhost"
port = 5433
admin_user = "amira_pgadmin"
admin_password = "${PG_USER_ADMIN_PASSWORD}"

[terminal]
ttyd_path = "/usr/local/bin/ttyd"
code_server_path = "/usr/bin/code-server"
port_range_start = 10000
port_range_end = 10999
session_lifetime_secs = 28800
max_sessions_per_account = 2
sandbox_enabled = ${AMIRA_TERMINAL_SANDBOX:-false}
# proxy_ssl_cert = "/etc/letsencrypt/live/\${PANEL_DOMAIN}/fullchain.pem"
# proxy_ssl_key = "/etc/letsencrypt/live/\${PANEL_DOMAIN}/privkey.pem"

[monitoring]
collection_interval_secs = 5
aggregation_interval_secs = 300

[backups]
backup_dir = "${AMIRA_HOME}/backups"
encryption_key = "${ENCRYPTION_KEY}"

[redis]
host = "127.0.0.1"
port = 6379
password = "${REDIS_PASSWORD}"
EOF

    log_success "solo.toml generated at $config_file"
}

# ─── Amira Webmail ───────────────────────────────────────────────────

# The webmail built into the panel (lib/webmail.sh, shared with upgrade.sh):
# solo.toml [webmail], the Dovecot master user, the trusted login source,
# fail2ban and the webmail.<apex> server block. Needs solo.toml and the
# frontend build (for the server block's script hashes); nginx is reloaded
# by the setup wizard later.
setup_webmail() {
    # shellcheck source=installer/solo/lib/webmail.sh
    source "$(dirname "${BASH_SOURCE[0]}")/webmail.sh"
    WEBMAIL_NO_RELOAD=1 install_amira_webmail || log_warn "Amira Webmail setup needs attention (see above) — mail itself works"
}

# ─── Systemd Unit ────────────────────────────────────────────────────

setup_systemd_unit() {
    log_step "Installing systemd service unit..."

    # Ensure directories that the service needs exist
    mkdir -p /var/cache/nginx /run/php
    mkdir -p /var/log/amira-solo
    chown -h "${AMIRA_USER}:${AMIRA_GROUP}" /var/log/amira-solo

    # Single service — Solo uses one combined binary (not API + daemon like Pro)
    cat > /etc/systemd/system/amira-solo.service <<EOF
[Unit]
Description=Amira Solo Panel Server
After=network.target postgresql.service mysql.service nginx.service
Wants=postgresql.service mysql.service nginx.service

[Service]
Type=simple
User=amira
Group=amira
WorkingDirectory=/opt/amira-solo
ExecStart=/opt/amira-solo/bin/amira-solo
Restart=on-failure
RestartSec=5
StandardOutput=append:/var/log/amira-solo/amira-solo.log
StandardError=append:/var/log/amira-solo/amira-solo.log
SyslogIdentifier=amira-solo

Environment=RUST_LOG=info

# Security hardening: amira_panel_unit_hardening (the sandbox probe uses the
# same list). ProtectSystem and PrivateTmp are intentionally disabled: the
# binary writes systemd unit files via sudo and uses /tmp for files sudo cp
# must read from the host namespace.
$(amira_panel_unit_hardening)

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    log_success "Systemd unit installed (amira-solo.service)"
}

# ─── Firewall ─────────────────────────────────────────────────────────

setup_firewall() {
    log_step "Configuring UFW firewall..."

    ufw default deny incoming 2>/dev/null || true
    ufw default allow outgoing 2>/dev/null || true

    # SSH — the port sshd really listens on (not always 22; falls back to 22
    # when sshd -T cannot tell), so the installer never locks the owner out.
    local ssh_port
    ssh_port="$(sshd -T 2>/dev/null | awk '/^port / && !f {print $2; f=1}')" || ssh_port=""
    [[ "$ssh_port" =~ ^[0-9]+$ ]] || ssh_port=22
    ufw allow "${ssh_port}/tcp" comment "SSH" 2>/dev/null || true
    [[ "$ssh_port" == 22 ]] || log_info "SSH runs on port ${ssh_port}; allowed it in the firewall"

    # HTTP/HTTPS
    ufw allow 80/tcp comment "HTTP" 2>/dev/null || true
    ufw allow 443/tcp comment "HTTPS" 2>/dev/null || true

    # Panel
    ufw allow ${PANEL_PORT}/tcp comment "Amira Solo Panel" 2>/dev/null || true

    # Code-server / IDE sessions (Nginx SSL proxy on port+1000, password-protected)
    ufw allow 11000:11999/tcp comment "Code-Server Sessions" 2>/dev/null || true

    # DNS (if PowerDNS is authoritative)
    ufw allow 53/tcp comment "DNS TCP" 2>/dev/null || true
    ufw allow 53/udp comment "DNS UDP" 2>/dev/null || true

    # Email
    ufw allow 25/tcp comment "SMTP" 2>/dev/null || true
    ufw allow 465/tcp comment "SMTPS" 2>/dev/null || true
    ufw allow 587/tcp comment "Submission" 2>/dev/null || true
    ufw allow 993/tcp comment "IMAPS" 2>/dev/null || true
    ufw allow 995/tcp comment "POP3S" 2>/dev/null || true

    # Tenant isolation first, so the firewall starts with it
    # (lib/sandbox_firewall.sh: loopback DROP rules in ufw's before*.rules).
    log_step "Installing loopback sandbox rules for website code..."
    # shellcheck source=installer/solo/lib/sandbox_firewall.sh
    source "$(dirname "${BASH_SOURCE[0]}")/sandbox_firewall.sh"
    write_sandbox_rules || log_warn "Loopback sandbox rules were not written cleanly"
    sandbox_drop_legacy_live_rules

    # Enable firewall (non-interactive); a ufw that was already running only
    # re-reads before*.rules on reload.
    ufw --force enable >/dev/null 2>&1 || true
    ufw reload >/dev/null 2>&1 || log_error "'ufw reload' failed — check /etc/ufw/before.rules"

    if ! command -v ufw &>/dev/null || ! ufw_is_active; then
        log_error "ufw is not active after configuration — the box has no firewall and the panel's firewall page will fail"
        return 1
    fi
    # Loud, but not fatal: a kernel without the owner match (some container
    # VPSes) must not abort the whole install.
    if sandbox_verify_firewall; then
        log_success "Firewall configured (ufw active, on at boot; website code cannot reach the panel's internal services)"
    fi
}

# ─── ACME challenge dirs ──────────────────────────────────────────────

setup_acme_dirs() {
    log_step "Setting up ACME challenge directories..."

    # The panel's folders, made or fixed by lib/safe-fs.py without following
    # a link. Their contents are the panel's already.
    local sfs d
    sfs="$(dirname "${BASH_SOURCE[0]}")/safe-fs.py"
    for d in acme-challenges ssl ssl/certs; do
        /usr/bin/python3 -I "$sfs" mkdir "${AMIRA_HOME}/$d" "${AMIRA_USER}:${AMIRA_GROUP}" 0755 \
            || { log_error "${AMIRA_HOME}/$d could not be made"; return 1; }
    done

    log_success "ACME directories created"
}

# ─── Build & Deploy ───────────────────────────────────────────────────

build_and_deploy() {
    # Check if running from a release tarball (pre-built binary + frontend)
    if [[ -f "${RELEASE_DIR:-}/bin/amira-solo" ]]; then
        log_step "Deploying from release package..."

        # Deploy pre-built binary
        log_step "Deploying backend binary..."
        cp "${RELEASE_DIR}/bin/amira-solo" "${AMIRA_HOME}/bin/amira-solo"
        chown root:root "${AMIRA_HOME}/bin/amira-solo"  # program files are root's
        chmod 755 "${AMIRA_HOME}/bin/amira-solo"
        # Version record + the upgrader, kept for `amira-solo-upgrade`.
        [[ -f "${RELEASE_DIR}/VERSION" ]] && cp "${RELEASE_DIR}/VERSION" "${AMIRA_HOME}/VERSION"
        if [[ -f "${RELEASE_DIR}/installer/upgrade.sh" ]]; then
            install -m 755 "${RELEASE_DIR}/installer/upgrade.sh" /usr/local/sbin/amira-solo-upgrade
        fi
        # The libraries the installed upgrader's retry needs (upgrade.sh
        # UPGRADE_LIB_DIR).
        local upgrade_lib
        for upgrade_lib in webmail.sh mail_base.sh; do
            [[ -f "${RELEASE_DIR}/installer/lib/${upgrade_lib}" ]] || continue
            install -d -o root -g root -m 0755 /usr/local/lib/amira-solo/upgrade-lib
            install -o root -g root -m 0644 "${RELEASE_DIR}/installer/lib/${upgrade_lib}" "/usr/local/lib/amira-solo/upgrade-lib/${upgrade_lib}"
        done

        # Deploy pre-built frontend
        log_step "Deploying frontend..."
        rm -rf "${AMIRA_HOME}/frontend"
        mkdir -p "${AMIRA_HOME}/frontend"
        cp -r "${RELEASE_DIR}/frontend/"* "${AMIRA_HOME}/frontend/"
        chown -R root:root "${AMIRA_HOME}/frontend"
        # Ensure frontend files are readable by Nginx (www-data is in amira group)
        chmod -R g+r,o+r "${AMIRA_HOME}/frontend"
        find "${AMIRA_HOME}/frontend" -type d -exec chmod g+x,o+x {} \;

        # Deploy migrations
        log_step "Deploying migrations..."
        cp "${RELEASE_DIR}/migrations/"*.sql "${AMIRA_HOME}/migrations/" 2>/dev/null || true

        log_success "Release package deployed (no build needed)"
        return 0
    fi

    # Full source build path
    log_step "Building Amira Solo from source..."

    # Ensure BUILD_USER can access the project directory
    ensure_build_access

    # Build Rust backend
    log_step "Building backend (this may take several minutes on first build)..."
    sudo -u "$BUILD_USER" bash -c "
        source \"\$HOME/.cargo/env\" 2>/dev/null
        cd '${PROJECT_DIR}/backend'
        cargo build --release --bin amira-solo
    " || {
        log_error "Backend build failed!"
        return 1
    }

    # Copy binary
    log_step "Deploying backend binary..."
    cp "${PROJECT_DIR}/backend/target/release/amira-solo" "${AMIRA_HOME}/bin/amira-solo"
    chown root:root "${AMIRA_HOME}/bin/amira-solo"  # program files are root's
    chmod 755 "${AMIRA_HOME}/bin/amira-solo"

    # Build frontend
    log_step "Building frontend..."
    local NVM_DIR="${BUILD_HOME}/.nvm"
    sudo -u "$BUILD_USER" bash -c "
        source '${NVM_DIR}/nvm.sh' 2>/dev/null
        cd '${PROJECT_DIR}/frontends/solo'
        npm install
        npm run build
    " || {
        log_error "Frontend build failed!"
        return 1
    }

    # Deploy frontend
    log_step "Deploying frontend..."
    rm -rf "${AMIRA_HOME}/frontend"
    cp -r "${PROJECT_DIR}/frontends/solo/build" "${AMIRA_HOME}/frontend"
    chown -R root:root "${AMIRA_HOME}/frontend"
    # Ensure frontend files are readable by Nginx (www-data is in amira group)
    chmod -R g+r,o+r "${AMIRA_HOME}/frontend"
    find "${AMIRA_HOME}/frontend" -type d -exec chmod g+x,o+x {} \;

    # Copy migrations
    log_step "Deploying migrations..."
    if [[ -d "${PROJECT_DIR}/backend/amira-solo/migrations" ]]; then
        cp "${PROJECT_DIR}/backend/amira-solo/migrations/"*.sql "${AMIRA_HOME}/migrations/" 2>/dev/null || true
    fi

    log_success "Build and deploy complete"
}

# ─── Migrations ───────────────────────────────────────────────────────

run_migrations() {
    log_step "Running database migrations..."

    local PG_PASSWORD
    PG_PASSWORD=$(read_credential "PG_PASSWORD")
    local DATABASE_URL="postgres://amira_solo:${PG_PASSWORD}@localhost/amira_solo"

    if [[ "${RELEASE_MODE:-false}" == "true" ]]; then
        # Release mode: run .sql files directly via psql (no sqlx-cli needed)
        log_info "Running migrations via psql (release mode)..."

        # Create sqlx migrations tracking table if not exists
        sudo -u postgres psql amira_solo -c "
            CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                success BOOLEAN NOT NULL,
                checksum BYTEA NOT NULL,
                execution_time BIGINT NOT NULL DEFAULT 0
            );
        " 2>/dev/null || true

        # Ensure migration files are readable by postgres user
        chmod 644 "${AMIRA_HOME}/migrations/"*.sql 2>/dev/null || true

        # Run each migration file in order
        local migration_dir="${AMIRA_HOME}/migrations"
        local count=0
        for sql_file in $(ls "$migration_dir"/*.sql 2>/dev/null | sort); do
            local filename
            filename=$(basename "$sql_file")
            # Extract version number from filename (e.g., 20260101000001_name.sql -> 20260101000001)
            local version
            version=$(echo "$filename" | grep -oP '^\d+')

            # Skip if already applied
            if sudo -u postgres psql -t -A amira_solo -c "SELECT 1 FROM _sqlx_migrations WHERE version = ${version};" 2>/dev/null | grep -q 1; then
                continue
            fi

            log_info "  Applying: $filename"
            if sudo -u postgres psql --set ON_ERROR_STOP=on -1 amira_solo < "$sql_file" 2>&1; then
                # Record migration (SHA-384 of the file: the checksum sqlx
                # itself stores, so `sqlx migrate run` accepts these rows)
                local checksum
                checksum=$(sha384sum "$sql_file" | awk '{print $1}')
                sudo -u postgres psql amira_solo -c "
                    INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
                    VALUES (${version}, '${filename%.sql}', true, decode('${checksum}', 'hex'), 0);
                " 2>/dev/null || true
                count=$((count + 1))
            else
                log_error "Migration failed: $filename"
                return 1
            fi
        done

        # Grant permissions to the app DB user (tables were created by postgres superuser)
        sudo -u postgres psql amira_solo -c "
            GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO amira_solo;
            GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO amira_solo;
            ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO amira_solo;
            ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO amira_solo;
        " 2>/dev/null || true

        log_success "Database migrations complete ($count applied)"
    else
        # Source build mode: use sqlx-cli
        sudo -u "$BUILD_USER" bash -c "
            source \"\$HOME/.cargo/env\" 2>/dev/null
            cd '${PROJECT_DIR}/backend/amira-solo'
            DATABASE_URL='${DATABASE_URL}' sqlx migrate run
        " || {
            log_error "Migration failed!"
            return 1
        }

        log_success "Database migrations complete"
    fi
}

# ─── Create Admin ─────────────────────────────────────────────────────

create_admin_account() {
    log_step "Creating admin account..."

    local admin_password
    admin_password=$(generate_password 16)

    local server_hostname
    server_hostname=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "solo.example.com")
    # Ensure hostname has at least one dot (valid domain), otherwise use fallback
    if [[ "$server_hostname" != *.* ]]; then
        server_hostname="${server_hostname}.example.com"
    fi

    # Insert admin account directly via psql using bcrypt hash
    {
        local PG_PASSWORD
        PG_PASSWORD=$(read_credential "PG_PASSWORD")

        # Install python3-bcrypt if not already available
        /usr/bin/python3 -I -c "import bcrypt" 2>/dev/null || {
            apt_install python3-bcrypt 2>/dev/null || pip3 install bcrypt 2>/dev/null || true
        }

        local password_hash
        password_hash=$(AMIRA_PW="$admin_password" /usr/bin/python3 -I -c "
import bcrypt, os
pw = os.environ['AMIRA_PW'].encode('utf-8')
hashed = bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12))
print(hashed.decode('utf-8'))
" 2>/dev/null) || true

        if [[ -n "$password_hash" ]]; then
            # Create usr_admin Linux user if not exists
            # The panel reaches hosting accounts through the
            # `amira ALL=(%amira-hosting)` sudoers Runas GROUP grant (sudoers
            # cannot pattern-match Runas user names), so usr_admin must be a
            # member or every `sudo -u usr_admin …` is denied.
            getent group amira-hosting >/dev/null 2>&1 || groupadd -r amira-hosting
            if ! id usr_admin &>/dev/null; then
                useradd -m -d /home/usr_admin -s /bin/bash -u 5001 -G amira-hosting usr_admin
                log_info "Created system user usr_admin"
            else
                usermod -aG amira-hosting usr_admin
            fi
            # Same rule as services/system_user.rs ensure_web_access: useradd -m
            # on Ubuntu 22.04+ makes the home 0750, and then Nginx (www-data)
            # cannot reach public_html — every admin site answered 403 on fresh
            # installs until 1.6.1. The panel also heals this at every start.
            # public_html is made and opened BY usr_admin (root does not
            # write through a path that user controls). The home itself is
            # checked to be a real folder before root changes it.
            [[ -d /home/usr_admin && ! -L /home/usr_admin ]] || { log_error "/home/usr_admin is not a folder"; return 1; }
            # Home usr_admin:www-data 0750 (nginx and the panel, a
            # www-data member, enter it; other hosting accounts do not).
            chown -h usr_admin:www-data /home/usr_admin
            chmod 750 /home/usr_admin
            usermod -aG www-data "${AMIRA_USER:-amira}" 2>/dev/null || true
            runuser -u usr_admin -- mkdir -p -- /home/usr_admin/public_html
            runuser -u usr_admin -- chmod 755 -- /home/usr_admin/public_html
            usermod -aG usr_admin "${AMIRA_USER:-amira}" 2>/dev/null || true

            # Get the Solo plan ID
            local plan_id
            plan_id=$(sudo -u postgres psql -t -A amira_solo -c "SELECT id FROM plans LIMIT 1;" 2>/dev/null)

            # Use dollar-quoting ($$) to safely pass bcrypt hash containing $ characters
            # Use ON CONFLICT (username) to be idempotent across hostname changes on re-install
            sudo -u postgres psql amira_solo -c "
                INSERT INTO accounts (id, username, email, password_hash, role, status, system_username, home_directory, plan_id, created_at, updated_at)
                VALUES (gen_random_uuid(), 'admin', 'admin@${server_hostname}', \$\$${password_hash}\$\$, 'admin', 'active', 'usr_admin', '/home/usr_admin', '${plan_id}', NOW(), NOW())
                ON CONFLICT (username) DO UPDATE SET email = EXCLUDED.email, password_hash = EXCLUDED.password_hash;
            " 2>/dev/null || log_warn "Admin account may already exist"

            # Set hostname but leave setup_completed = false so the setup wizard runs on first login
            sudo -u postgres psql amira_solo -c "
                UPDATE panel_settings SET value = '${server_hostname}' WHERE key = 'hostname';
            " 2>/dev/null || true
        else
            log_warn "Could not generate bcrypt hash — install python3-bcrypt and re-run"
        fi
    }

    save_credential "PANEL_ADMIN_EMAIL" "admin@${server_hostname}"
    save_credential "PANEL_ADMIN_PASSWORD" "$admin_password"

    log_success "Admin account created (username: admin, password saved to credentials file)"
}

# ─── Logrotate ────────────────────────────────────────────────────────

setup_logrotate() {
    log_step "Installing logrotate configuration..."

    cat > /etc/logrotate.d/amira-solo <<'EOF'
/var/log/amira-solo/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    copytruncate
}
EOF

    chmod 644 /etc/logrotate.d/amira-solo
    chown root:root /etc/logrotate.d/amira-solo

    # Create log directories
    mkdir -p /var/log/amira-solo
    chown -h "${AMIRA_USER}:${AMIRA_GROUP}" /var/log/amira-solo

    log_success "Logrotate configuration installed"
}

# ─── Install Telemetry ────────────────────────────────────────────────

# One anonymous install report to the AmiraPanel license server: a random
# installation ID, version, installer type, OS, CPU cores, RAM and disk size
# (plus the license key, if one is already set). No hostname, domains or
# other content. Opt out with AMIRA_TELEMETRY=0, which also records
# telemetry_enabled=false so the panel never reports either.
telemetry_opted_out() {
    case "${AMIRA_TELEMETRY:-1}" in
        0|false|no|off) return 0 ;;
        *) return 1 ;;
    esac
}

# Product version (X.Y.Z): the release's VERSION file, else the crate.
solo_product_version() {
    local version=""
    if [[ -r "${RELEASE_DIR:-}/VERSION" ]]; then
        version=$(head -n1 "${RELEASE_DIR}/VERSION")
    else
        local cargo_toml
        cargo_toml="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/backend/amira-solo/Cargo.toml"
        [[ -r "$cargo_toml" ]] && version=$(grep -m1 '^version = ' "$cargo_toml" | cut -d'"' -f2)
    fi
    echo "${version:-dev}"
}

send_install_telemetry() {
    local PG_PASSWORD
    PG_PASSWORD=$(read_credential "PG_PASSWORD")

    if telemetry_opted_out; then
        PGPASSWORD="${PG_PASSWORD}" psql -U amira_solo -h localhost -d amira_solo -c "
            INSERT INTO panel_settings (key, value, category)
            VALUES ('telemetry_enabled', 'false', 'telemetry')
            ON CONFLICT (key) DO UPDATE SET value = 'false';
        " >/dev/null 2>&1 || true
        log_info "Telemetry off (AMIRA_TELEMETRY=0): nothing is sent"
        return 0
    fi

    log_step "Sending anonymous install report..."
    log_info "Sent to license.amirapanel.com: random install ID, version, OS, CPU cores, RAM, disk size"
    log_info "No hostname, domains or content. Opt out: re-run with AMIRA_TELEMETRY=0"

    (
        # Generate installation ID
        INSTALL_ID=$(cat /proc/sys/kernel/random/uuid)

        # Persist installation_id and telemetry_enabled in panel_settings
        PGPASSWORD="${PG_PASSWORD}" psql -U amira_solo -h localhost -d amira_solo -c "
            INSERT INTO panel_settings (key, value, category) VALUES
                ('installation_id', '${INSTALL_ID}', 'telemetry'),
                ('telemetry_enabled', 'true', 'telemetry')
            ON CONFLICT (key) DO NOTHING;
        " >/dev/null 2>&1

        # Gather server specs
        local TOTAL_RAM_MB CPU_CORES DISK_TOTAL_GB OS_NAME OS_VERSION
        TOTAL_RAM_MB=$(free -m | awk '/^Mem:/ {print $2}')
        CPU_CORES=$(nproc)
        DISK_TOTAL_GB=$(df -BG --output=size / | tail -1 | tr -d ' G')
        OS_NAME=$(lsb_release -si 2>/dev/null || echo "Linux")
        OS_VERSION=$(lsb_release -sr 2>/dev/null || echo "unknown")

        # Determine installer type
        local INSTALLER_TYPE="source"
        if [[ "${RELEASE_MODE:-false}" == "true" ]]; then
            INSTALLER_TYPE="tarball"
        fi

        # Read license key if set
        local LICENSE_KEY=""
        LICENSE_KEY=$(PGPASSWORD="${PG_PASSWORD}" psql -t -A -U amira_solo -h localhost -d amira_solo -c \
            "SELECT value FROM panel_settings WHERE key = 'license_key';" 2>/dev/null || echo "")

        local PRODUCT_VERSION
        PRODUCT_VERSION=$(solo_product_version)

        # Send telemetry
        curl -s --max-time 15 -X POST \
            "https://license.amirapanel.com/api/v1/license/telemetry/install" \
            -H "Content-Type: application/json" \
            -d "{
                \"installation_id\": \"${INSTALL_ID}\",
                \"product_type\": \"solo\",
                \"product_version\": \"${PRODUCT_VERSION}\",
                \"installer_type\": \"${INSTALLER_TYPE}\",
                \"license_key\": \"${LICENSE_KEY}\",
                \"os_info\": \"${OS_NAME} ${OS_VERSION}\",
                \"cpu_cores\": ${CPU_CORES},
                \"ram_mb\": ${TOTAL_RAM_MB},
                \"disk_gb\": ${DISK_TOTAL_GB}
            }" >/dev/null 2>&1

        log_success "Install report sent"
    ) || true
}
