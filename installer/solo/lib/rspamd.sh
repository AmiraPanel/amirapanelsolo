#!/usr/bin/env bash
# Amira Solo — Rspamd Anti-Spam Installer
# Milter-based spam filter with DKIM signing, ClamAV integration, Redis backend.

# /etc/rspamd/local.d/redis.conf carries the Redis password, so it is not
# world-readable.
# Rspamd reads its config as root before dropping to _rspamd, and reloads as
# _rspamd, so root:_rspamd 0640 (root:root 0600 without that group).
# Idempotent; also run by upgrade.sh.
secure_rspamd_redis_conf() {
    local f=/etc/rspamd/local.d/redis.conf group=root mode=0600
    [[ -f "$f" ]] || return 0
    if getent group _rspamd >/dev/null 2>&1; then
        group=_rspamd
        mode=0640
    fi
    chown "root:${group}" "$f"
    chmod "$mode" "$f"
}

install_rspamd() {
    print_header "Installing Rspamd"

    if command_exists rspamd; then
        log_info "Rspamd already installed: $(rspamd --version 2>&1 | head -1)"
    else
        log_step "Adding Rspamd repository..."
        apt_install lsb-release gnupg2
        curl -fsSL --connect-timeout 15 --max-time 120 --retry 3 https://rspamd.com/apt-stable/gpg.key | gpg --dearmor -o /usr/share/keyrings/rspamd.gpg
        echo "deb [signed-by=/usr/share/keyrings/rspamd.gpg] https://rspamd.com/apt-stable/ $(lsb_release -cs) main" \
            > /etc/apt/sources.list.d/rspamd.list
        apt-get update -qq

        log_step "Installing Rspamd..."
        apt_install rspamd
    fi

    # Ensure Redis is available (Rspamd uses it for stats)
    if ! command_exists redis-server; then
        log_step "Installing Redis for Rspamd..."
        apt_install redis-server
        service_enable_start redis-server
    fi

    # Configure Rspamd
    log_step "Configuring Rspamd..."
    mkdir -p /etc/rspamd/local.d /etc/rspamd/override.d

    # Milter settings
    cat > /etc/rspamd/local.d/worker-proxy.inc <<'EOF'
bind_socket = "127.0.0.1:11332";
milter = yes;
timeout = 120s;
upstream "local" {
    default = yes;
    self_scan = yes;
}
EOF

    # Redis backend (with authentication)
    local redis_password
    redis_password=$(read_credential "REDIS_PASSWORD")
    if [[ -n "$redis_password" ]]; then
        cat > /etc/rspamd/local.d/redis.conf <<REDIS_EOF
servers = "127.0.0.1:6379";
password = "${redis_password}";
REDIS_EOF
    else
        cat > /etc/rspamd/local.d/redis.conf <<'REDIS_EOF'
servers = "127.0.0.1:6379";
REDIS_EOF
    fi
    # It holds the Redis password: readable by Rspamd only, not world (0644).
    secure_rspamd_redis_conf

    # DKIM signing
    mkdir -p /etc/opendkim/keys
    cat > /etc/rspamd/local.d/dkim_signing.conf <<'EOF'
allow_hdrfrom_mismatch = true;
allow_hdrfrom_mismatch_sign_networks = true;
allow_username_mismatch = true;
use_domain = "envelope";
use_esld = false;
sign_authenticated = true;
path = "/etc/opendkim/keys/$domain/default.private";
selector = "default";
EOF

    # ClamAV integration (if available)
    if command_exists clamd || command_exists clamdscan; then
        cat > /etc/rspamd/local.d/antivirus.conf <<'EOF'
clamav {
    action = "reject";
    type = "clamav";
    servers = "/var/run/clamav/clamd.ctl";
    symbol = "CLAM_VIRUS";
    patterns {
        JUST_EICAR = "^Eicar-Test-Signature$";
    }
}
EOF
    fi

    # Enable and start
    service_enable_start rspamd

    log_success "Rspamd installed and configured"
}
