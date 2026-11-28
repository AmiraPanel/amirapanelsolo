#!/usr/bin/env bash
# Amira Solo — Redis Installer
# Used as backend for Rspamd statistics.

install_redis() {
    print_header "Installing Redis"

    if ! command_exists redis-server; then
        log_step "Installing Redis..."
        apt_install redis-server
    else
        log_info "Redis already installed: $(redis-server --version 2>/dev/null)"
    fi

    # Configure Redis regardless of whether it was just installed (idempotent)
    log_step "Configuring Redis..."
    local redis_conf="/etc/redis/redis.conf"

    # Reuse existing password if already saved, otherwise generate a new one
    local redis_password
    redis_password=$(read_credential "REDIS_PASSWORD")
    if [[ -z "$redis_password" ]]; then
        redis_password=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 32)
        save_credential "REDIS_PASSWORD" "$redis_password"
    fi

    if [[ -f "$redis_conf" ]]; then
        sed -i 's/^bind .*/bind 127.0.0.1 ::1/' "$redis_conf"
        # Set requirepass — handle both commented-out and active lines
        if grep -q '^requirepass\b' "$redis_conf"; then
            sed -i "s|^requirepass.*|requirepass ${redis_password}|" "$redis_conf"
        elif grep -q '^# requirepass' "$redis_conf"; then
            sed -i "s|^# requirepass.*|requirepass ${redis_password}|" "$redis_conf"
        else
            echo "requirepass ${redis_password}" >> "$redis_conf"
        fi
    fi

    service_enable_start redis-server
    # `start` is a no-op for a Redis that is already running (the package
    # starts it on install), so the bind/requirepass above only took effect
    # at the next reboot: until then Redis answered without a password.
    systemctl restart redis-server

    # Verify
    redis-cli -a "$redis_password" --no-auth-warning ping 2>/dev/null | grep -q "PONG" && \
        log_success "Redis installed and responding (auth enabled)" || \
        log_warn "Redis installed but ping failed"
}
