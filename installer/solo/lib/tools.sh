#!/usr/bin/env bash
# Amira Solo — Additional Tools Installer
# Installs: ttyd (web terminal), code-server (web IDE), WP-CLI, certbot,
# gunicorn, uvicorn (Python app servers).

install_tools() {
    print_header "Installing Additional Tools"

    # ─── fail2ban (brute-force protection) ──────────────────────────────
    # The panel's security tools call fail2ban-client (sudoers rule exists),
    # but fail2ban itself was never installed — mail servers were taking
    # unlimited SASL/IMAP password guesses. Install and enable jails for
    # sshd + postfix-sasl + dovecot.
    if ! command_exists fail2ban-client; then
        log_step "Installing fail2ban..."
        apt_install fail2ban
    fi
    # Jails for sshd, postfix-sasl, dovecot and proftpd (lib/mail_protection.sh,
    # shared with upgrade.sh). It creates the logs they read first — fail2ban
    # refuses to start when one is missing, which on a fresh Ubuntu 24.04 left
    # SSH and mail unprotected — and checks that every jail watches a file.
    log_step "Configuring fail2ban jails (sshd, postfix-sasl, dovecot, proftpd)..."
    # shellcheck source=installer/solo/lib/mail_protection.sh
    source "$SCRIPT_DIR/lib/mail_protection.sh"
    local f2b_out
    if f2b_out="$(mail_protection_fail2ban 2>&1)"; then
        printf '%s\n' "$f2b_out"
        log_success "fail2ban enabled (sshd, postfix-sasl, dovecot, proftpd)"
    else
        printf '%s\n' "$f2b_out"
        log_warn "fail2ban needs attention — mail logins may not be protected (fail2ban-client status; journalctl -u fail2ban)"
    fi

    # ─── ufw (host firewall) ────────────────────────────────────────────
    # Every service installer already runs `ufw allow <port>` (with `|| true`),
    # but ufw itself was never installed or enabled — so those allows were
    # silent no-ops, the panel's firewall tools errored with "command not
    # found", and servers ran with no host firewall at all. ufw is installed
    # in the base phase so the per-service allows take effect; enable it here,
    # after all of them have run.
    if command_exists ufw; then
        if ! ufw status 2>/dev/null | grep -q "Status: active"; then
            log_step "Enabling ufw firewall (deny incoming by default, allowed ports registered by each service)..."
            ufw default deny incoming >/dev/null 2>&1 || true
            ufw default allow outgoing >/dev/null 2>&1 || true
            ufw allow 22/tcp comment "SSH" >/dev/null 2>&1 || true
            ufw --force enable >/dev/null 2>&1 && log_success "ufw enabled" || log_warn "ufw enable failed — check 'ufw status'"
        else
            log_info "ufw already active"
        fi
    else
        log_warn "ufw not installed — host firewall disabled; panel firewall tools will not work"
    fi

    # ─── bubblewrap (filesystem sandbox) ────────────────────────────────
    if command_exists bwrap; then
        log_info "bubblewrap already installed: $(bwrap --version 2>&1 | head -1)"
    else
        log_step "Installing bubblewrap..."
        apt_install bubblewrap
        log_success "bubblewrap installed"
    fi

    # AppArmor profile: confined sandbox for bwrap + child processes (Ubuntu 24.04+)
    log_step "Installing bwrap AppArmor profile..."
    cat > /etc/apparmor.d/bwrap <<'APPARMOR_EOF'
abi <abi/4.0>,

profile bwrap /usr/bin/bwrap flags=(attach_disconnected) {
  # User namespace creation (required on Ubuntu 24.04+)
  userns,

  # Capabilities needed for bwrap namespace setup
  capability sys_admin,
  capability sys_ptrace,
  capability setpcap,
  capability dac_override,
  capability net_admin,

  # Mount operations for bwrap namespace setup
  mount,
  umount,
  pivot_root,
  ptrace,

  # Signals and IPC
  signal,
  unix,
  network,

  # Allow general file access — bwrap's mount namespace is the real sandbox.
  # AppArmor deny rules below provide defense-in-depth for sensitive paths.
  / r,
  /** rwlkm,
  /usr/** mrix,
  /usr/local/** mrix,

  # ── Deny sensitive paths ──
  deny /opt/amira-solo/config/** rwlk,
  deny /opt/amira-solo/bin/** rwx,
  deny /opt/amira-solo/backups/** rwlk,
  deny /root/** rwlk,
  deny /etc/shadow r,
  deny /etc/gshadow r,
  deny /etc/sudoers r,
  deny /etc/sudoers.d/** r,
  deny /etc/dovecot/** r,
  deny /etc/postfix/** r,
  deny /etc/redis/** r,
  deny /etc/mysql/** r,
}
APPARMOR_EOF
    apparmor_parser -r /etc/apparmor.d/bwrap 2>/dev/null || \
        log_warn "Failed to load bwrap AppArmor profile — sandbox may not work"

    # ─── ttyd (web terminal) ──────────────────────────────────────────
    if command_exists ttyd; then
        log_info "ttyd already installed: $(ttyd --version 2>&1 | head -1)"
    else
        log_step "Installing ttyd..."
        # Pinned and checked before it is installed (it runs every terminal
        # session): the release's own SHA256SUMS value for ttyd.x86_64.
        local ttyd_version="1.7.7"
        local ttyd_sha256="8a217c968aba172e0dbf3f34447218dc015bc4d5e59bf51db2f2cd12b7be4f55"
        local ttyd_url="https://github.com/tsl0922/ttyd/releases/download/${ttyd_version}/ttyd.x86_64"
        local ttyd_tmp
        ttyd_tmp="$(mktemp -d)"
        if curl -fsSL --connect-timeout 15 --max-time 300 --retry 3 "$ttyd_url" -o "${ttyd_tmp}/ttyd" \
            && echo "${ttyd_sha256}  ${ttyd_tmp}/ttyd" | sha256sum -c --status; then
            install -o root -g root -m 0755 "${ttyd_tmp}/ttyd" /usr/local/bin/ttyd
            log_success "ttyd ${ttyd_version} installed (checksum verified)"
        else
            log_warn "ttyd download failed or its checksum did not match — the web terminal will not work until it is installed"
        fi
        rm -rf "$ttyd_tmp"
    fi

    # ─── code-server (VS Code in browser) + WP-CLI ────────────────────
    # Pinned, checksum-verified releases shared with Amira Pro. The old
    # `curl https://code-server.dev/install.sh | sh` installed whatever was
    # current and reported success even when that script failed (it aborts
    # without HOME), leaving "Open in VS Code" broken.
    local pinned
    for pinned in "$SCRIPT_DIR/lib/pinned_tools.sh" "$SCRIPT_DIR/../lib/pinned_tools.sh"; do
        [[ -f "$pinned" ]] && { source "$pinned"; break; }
    done
    if declare -F install_pinned_code_server >/dev/null; then
        install_pinned_code_server || log_warn "code-server not installed — Open in VS Code will not work until it is"
        install_pinned_wp_cli || log_warn "WP-CLI not installed — WordPress tools will not work until it is"
        install_pinned_nodejs || log_warn "Node.js/PM2 not installed — Node.js apps will not start until they are"
        install_pinned_composer || log_warn "Composer not installed — Laravel installs will fail until it is"
        install_pinned_awscli || log_warn "AWS CLI not installed — S3/R2 backup destinations will not work"
    else
        log_warn "pinned_tools.sh missing from the installer — code-server and WP-CLI skipped"
    fi

    # ─── Certbot (Let's Encrypt) ──────────────────────────────────────
    if command_exists certbot; then
        log_info "Certbot already installed: $(certbot --version 2>&1)"
    else
        log_step "Installing Certbot..."
        apt_install certbot
        log_success "Certbot installed"
    fi

    # ─── GoAccess (Detailed report on a website's Analytics tab) ─────
    if ! command_exists goaccess; then
        log_step "Installing GoAccess..."
        apt_install goaccess || log_warn "GoAccess not installed — the Detailed report will not work until it is"
    fi

    # ─── Python app servers (gunicorn, uvicorn) ───────────────────────
    log_step "Installing Python app servers..."
    apt_install python3-pip python3-venv
    pip3 install --break-system-packages gunicorn uvicorn 2>/dev/null || \
        pip3 install gunicorn uvicorn || \
        log_warn "pip install failed — try manually: pip3 install gunicorn uvicorn"

    # Create symlinks if they don't exist
    for tool in gunicorn uvicorn; do
        local path
        path=$(which "$tool" 2>/dev/null)
        if [[ -n "$path" && ! -f "/usr/local/bin/$tool" ]]; then
            ln -sf "$path" "/usr/local/bin/$tool"
        fi
    done

    log_success "Additional tools installed"
}
