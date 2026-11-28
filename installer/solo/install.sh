#!/usr/bin/env bash
# Amira Solo — Main Installer
# Lightweight dev VPS panel with Nginx, single-user, MCP-first
#
# Usage: sudo bash install.sh [--component COMPONENT]
#
# Components:
#   all           — Full installation (default)
#   base          — System preparation only
#   rust          — Rust toolchain
#   nodejs_nvm    — Node.js via nvm + PM2
#   postgresql    — PostgreSQL 16 (panel database)
#   mysql8        — MySQL 8.0 (hosting clients + PowerDNS)
#   postgresql_user — PostgreSQL userdata cluster (port 5433)
#   nginx         — Nginx web server (replaces OLS in Pro)
#   php           — PHP-FPM + extensions (ondrej/php PPA)
#   powerdns      — PowerDNS authoritative DNS
#   redis         — Redis (for Rspamd + caching)
#   postfix       — Postfix mail server
#   dovecot       — Dovecot IMAP/POP3/LMTP
#   rspamd        — Rspamd anti-spam
#   mail_protection — mail log files + rotation, Unbound for blocklist lookups, spam → Junk, sending limits
#   clamav        — ClamAV antivirus
#   proftpd       — ProFTPD FTP server
#   tools         — ttyd, code-server, WP-CLI, certbot, gunicorn, uvicorn
#   setup         — Post-install setup (config, systemd, sudoers, build, deploy, migrations)
#   miraserve     — MiraServe, our own memory-safe web server: the default web server of a
#                   new install since 1.29.0 (binary from the release tarball, or
#                   AMIRA_MIRASERVE_BIN=/path/to/miraserve). AMIRA_SOLO_WEB_SERVER=nginx installs
#                   Nginx instead; `amira-solo-switch-webserver` moves an installed panel
#                   either way (docs/MIRASERVE.md)
#   openclaw      — OpenClaw AI assistant (WhatsApp/Telegram/Discord server management)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Unattended runs (cloud-init, `env -i`, some ssh wrappers) have no HOME, and
# third-party install scripts abort on it.
export HOME="${HOME:-/root}"
source "$SCRIPT_DIR/lib/common.sh"

print_header "Amira Solo Installer"

echo -e "${CYAN}"
cat << 'BANNER'
     _              _              ____        _
    / \   _ __ ___ (_)_ __ __ _  / ___|  ___ | | ___
   / _ \ | '_ ` _ \| | '__/ _` | \___ \ / _ \| |/ _ \
  / ___ \| | | | | | | | | (_| |  ___) | (_) | | (_) |
 /_/   \_\_| |_| |_|_|_|  \__,_| |____/ \___/|_|\___/

 Lightweight Dev VPS Panel — MiraServe + MCP-first
BANNER
echo -e "${NC}"

require_root
require_ubuntu
# "1 GB" VPSes report ~950-1000 MB of MemTotal (the kernel keeps some back),
# so the floor is 900 MB; the message still says 1 GB.
require_min_ram 900 "1GB"
require_min_disk 10

# Parse arguments
COMPONENT="${1:-all}"
if [[ "$COMPONENT" == "--component" ]]; then
    COMPONENT="${2:-all}"
fi

# Detect release tarball mode (pre-built binary + frontend available)
# RELEASE_DIR is set by the bootstrap script or can be overridden
if [[ -z "${RELEASE_DIR:-}" ]]; then
    # Check if .release marker exists relative to this script (tarball layout)
    local_release="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ -f "${local_release}/.release" ]]; then
        export RELEASE_DIR="$local_release"
    fi
fi

if [[ -n "${RELEASE_DIR:-}" && -f "${RELEASE_DIR}/.release" ]]; then
    RELEASE_MODE=true
    log_info "Release mode: deploying pre-built binary + frontend"
    log_info "Release: $(cat "${RELEASE_DIR}/.release")"
    # Before anything is installed: the package's programs must start here
    # (1.30.0: built for glibc 2.39, they do not start on older systems).
    if [[ -f "${RELEASE_DIR}/GLIBC" ]]; then
        need_glibc="$(head -n 1 "${RELEASE_DIR}/GLIBC")"
        have_glibc="$(solo_system_glibc)"
        if [[ -n "$need_glibc" && -n "$have_glibc" ]] && ! solo_version_le "$need_glibc" "$have_glibc"; then
            log_error "This release's programs need glibc ${need_glibc}; this system has ${have_glibc}. Install on Ubuntu 24.04 LTS. Nothing was installed."
            exit 1
        fi
    fi
    if [[ -f "${RELEASE_DIR}/bin/amira-solo" ]] && ! why="$(solo_program_runs "${RELEASE_DIR}/bin/amira-solo" amira-solo)"; then
        log_error "${why}. Nothing was installed."
        exit 1
    fi
    if [[ -f "${RELEASE_DIR}/miraserve/miraserve" ]] && ! why="$(solo_program_runs "${RELEASE_DIR}/miraserve/miraserve" miraserve)"; then
        log_error "${why}. Nothing was installed."
        exit 1
    fi
else
    RELEASE_MODE=false
fi
# Only now, after every check that refuses this system: the build user.
ensure_build_user

# ─── Web server ───────────────────────────────────────────────────────
# Since 1.29.0 MiraServe, our own memory-safe web server, is the default;
# Nginx remains available (AMIRA_SOLO_WEB_SERVER=nginx here, and the switch
# script `amira-solo-switch-webserver` both ways on an installed panel). A
# tarball built with --nginx-only carries no MiraServe binary: Nginx then.
if [[ -z "${AMIRA_SOLO_WEB_SERVER:-}" ]]; then
    if [[ -n "${AMIRA_MIRASERVE_BIN:-}" || ( -n "${RELEASE_DIR:-}" && -f "${RELEASE_DIR}/miraserve/miraserve" ) ]]; then
        AMIRA_SOLO_WEB_SERVER=miraserve
    else
        AMIRA_SOLO_WEB_SERVER=nginx
        if [[ "$RELEASE_MODE" == "true" ]]; then
            log_warn "This release tarball has no MiraServe binary (built with --nginx-only): installing Nginx"
        fi
    fi
fi
case "$AMIRA_SOLO_WEB_SERVER" in
    nginx|miraserve) ;;
    *) log_error "AMIRA_SOLO_WEB_SERVER must be nginx or miraserve (got: ${AMIRA_SOLO_WEB_SERVER})"; exit 1 ;;
esac
export AMIRA_SOLO_WEB_SERVER
if [[ "$AMIRA_SOLO_WEB_SERVER" == "miraserve" ]]; then
    log_info "Web server: MiraServe, our own memory-safe web server (the default; Nginx remains available with AMIRA_SOLO_WEB_SERVER=nginx)"
else
    log_info "Web server: Nginx (MiraServe can be switched to later: amira-solo-switch-webserver miraserve)"
fi

# ─── Phase 0: System preparation ─────────────────────────────────────

install_base() {
    print_header "System Preparation"

    log_step "Setting locale and timezone..."
    locale-gen en_US.UTF-8 || true
    update-locale LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8
    timedatectl set-timezone UTC

    log_step "Updating apt package lists..."
    apt-get update -qq

    log_step "Installing base dependencies..."
    apt_install \
        curl wget gnupg2 software-properties-common apt-transport-https \
        ca-certificates lsb-release unzip zip tar gzip bzip2 apache2-utils \
        build-essential gcc g++ make cmake pkg-config \
        libssl-dev libpq-dev libsqlite3-dev \
        git openssl ufw quota quotatool \
        htop iotop net-tools dnsutils jq \
        acl cron logrotate rsync sqlite3 \
        python3 python3-pip python3-venv

    log_step "Creating amira system user..."
    create_amira_user
    create_amira_dirs

    # www-data is NOT added to group amira: nginx reads the panel frontend,
    # ACME challenges and branding through their world-readable modes, sites
    # through each home's o+x / public_html o+rx, and PHP-FPM sockets are
    # www-data's own. Nginx needs none of the panel's group-readable files
    # (logs, configs).

    # Add amira to adm group for log file access (ufw.log, syslog, etc.)
    usermod -aG adm "$AMIRA_USER" 2>/dev/null || true

    log_success "System preparation complete"
}

# ─── Run individual components ────────────────────────────────────────

run_component() {
    local component="$1"
    local script=""

    # Check Solo lib/ first, then fall back to shared Pro lib/
    if [[ -f "$SCRIPT_DIR/lib/${component}.sh" ]]; then
        script="$SCRIPT_DIR/lib/${component}.sh"
    elif [[ -f "$SCRIPT_DIR/../lib/${component}.sh" ]]; then
        script="$SCRIPT_DIR/../lib/${component}.sh"
    fi

    if [[ -n "$script" && -f "$script" ]]; then
        log_step "Running component installer: $component"
        source "$script"
        "install_${component}" || {
            log_error "Failed to install component: $component"
            return 1
        }
    else
        log_error "Unknown component: $component (no script found in lib/)"
        return 1
    fi
}

# ─── Docker installation ─────────────────────────────────────────────

install_docker() {
    print_header "Installing Docker"

    if command_exists docker; then
        log_info "Docker already installed: $(docker --version)"
    else
        log_step "Adding Docker GPG key and repository..."

        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL --connect-timeout 15 --max-time 120 --retry 3 https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc

        echo \
            "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
            $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
            tee /etc/apt/sources.list.d/docker.list > /dev/null

        apt-get update -qq

        log_step "Installing Docker Engine and Compose..."
        apt_install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    fi

    # `amira` is NOT added to the docker group: membership is root (any
    # container with -v /:/host). Every docker call the panel makes goes
    # through sudo and the validated wrappers in /usr/local/lib/amira-solo.

    # Enable and start Docker
    service_enable_start docker

    # The build container image, as lib/docker.sh and the upgrade fetch it;
    # a failure is a warning (the first build fetches it).
    timeout -k 10 300 docker pull -q moby/buildkit:v0.35.0 >/dev/null 2>&1 \
        || log_warn "The build container image moby/buildkit:v0.35.0 could not be fetched now; the first Docker build fetches it"

    log_success "Docker installed"
    log_info "Docker: $(docker --version)"
    log_info "Compose: $(docker compose version)"
}

# ─── Main installation flow ──────────────────────────────────────────

main() {
    local start_time
    start_time=$(date +%s)

    if [[ "$COMPONENT" == "all" ]]; then
        # Phase 1: System preparation
        install_base

        # Phase 2: Build tools (skip if deploying from release tarball)
        if [[ "$RELEASE_MODE" == "true" ]]; then
            log_info "Skipping Rust & Node.js install (using pre-built release)"
        else
            run_component "rust"
            run_component "nodejs_nvm"
        fi

        # Phase 3: Databases
        run_component "postgresql"
        run_component "mysql8"
        run_component "postgresql_user"

        # Phase 4: Web server + PHP
        # MiraServe (the default, lib/miraserve.sh): Nginx is not installed;
        # MiraServe is set up after the panel files.
        if [[ "$AMIRA_SOLO_WEB_SERVER" == "miraserve" ]]; then
            log_info "Web server: MiraServe — Nginx is not installed (it is installed by the switch script if you ever move to it)"
        else
            run_component "nginx"
        fi
        run_component "php"

        # Phase 5: DNS
        run_component "powerdns"

        # Phase 6: Email stack
        run_component "redis"
        run_component "postfix"
        run_component "dovecot"
        run_component "rspamd"
        run_component "mail_protection"
        run_component "clamav"
        # (Roundcube is no longer installed: Amira Webmail is built into the
        # panel — lib/webmail.sh, run by the setup component.)

        # Phase 7: FTP
        run_component "proftpd"

        # Phase 8: Docker
        install_docker

        # Phase 9: Additional tools
        run_component "tools"

        # Phase 9b: Security tooling the Security pages / MCP tools drive —
        # ModSecurity + OWASP CRS (per-domain WAF), Lynis, rkhunter, chkrootkit
        run_component "security_tools"

        # Kernel network mitigations (CVE-2026-98432 IP-options drop)
        run_component "net_mitigations"

        # (phpMyAdmin is no longer installed: the panel has a built-in
        # database manager — Databases → Open.)

        # Phase 10: Panel setup (config, build, deploy, migrations)
        run_component "setup"

        # MiraServe (the default): binary, user, unit, sudoers, [web] in solo.toml.
        if [[ "$AMIRA_SOLO_WEB_SERVER" == "miraserve" ]]; then
            run_component "miraserve"
        else
            # On Nginx: the same as an upgraded server (upgrade.sh's MiraServe
            # step calls the same function) — the switch command and, when
            # this release carries it, the MiraServe program, inert until the
            # owner switches (Server -> Web Server). Nothing of MiraServe runs.
            log_step "MiraServe: switch command and program (not in use: this server runs Nginx)..."
            # shellcheck source=installer/solo/lib/miraserve.sh
            ( source "$SCRIPT_DIR/lib/miraserve.sh" && miraserve_keep_ready "$(_miraserve_source_binary)" 0 ) \
                || log_warn "The switch command was not installed: Server -> Web Server cannot switch until the next upgrade installs it"
        fi

        # rkhunter's baseline after every user, group and helper of the
        # install exists (lib/security_tools.sh).
        if [[ -f "$SCRIPT_DIR/lib/security_tools.sh" ]]; then
            # shellcheck source=installer/solo/lib/security_tools.sh
            ( source "$SCRIPT_DIR/lib/security_tools.sh" && refresh_rkhunter_baseline ) || true
        fi

        # Start panel service (single service, not two like Pro)
        log_step "Starting Amira Solo service..."
        systemctl enable amira-solo
        systemctl start amira-solo
        # AI Security Guard worker (Solo Full; idle until the owner switches
        # the AI on). Its unit was written with the sudoers step.
        if [[ -f /etc/systemd/system/amira-solo-guard-worker.service ]]; then
            systemctl enable amira-solo-guard-worker >/dev/null 2>&1 || true
            systemctl restart amira-solo-guard-worker >/dev/null 2>&1 || log_warn "amira-solo-guard-worker did not start"
        fi

        # Wait for it to come up
        wait_for_service amira-solo 15 || log_warn "Service may need manual attention"

        # Reload Nginx to pick up any final config changes
        if [[ "$AMIRA_SOLO_WEB_SERVER" == "nginx" ]]; then
            nginx -t 2>/dev/null && systemctl reload nginx || true
        fi

        # MiraServe: "done" is printed only after the panel's first start has
        # restarted MiraServe and the panel answers.
        if [[ "$AMIRA_SOLO_WEB_SERVER" == "miraserve" ]] && declare -F miraserve_wait_panel_ready >/dev/null; then
            miraserve_wait_panel_ready 90
        fi

        # Optional: OpenClaw co-install for WhatsApp/Telegram/Discord management.
        # AMIRA_INSTALL_OPENCLAW=y|n answers up front. Otherwise ask on the
        # terminal — never on stdin: under `curl … | bash` stdin is the script
        # itself (the answer would eat script lines), and with no terminal at
        # all `read` failed and `set -e` aborted the install before the summary.
        local INSTALL_OPENCLAW="${AMIRA_INSTALL_OPENCLAW:-}"
        if [[ -z "$INSTALL_OPENCLAW" ]] && { : </dev/tty; } 2>/dev/null; then
            echo ""
            read -r -p "[?] Install OpenClaw for WhatsApp/Telegram/Discord server management? [y/N]: " INSTALL_OPENCLAW </dev/tty || INSTALL_OPENCLAW=""
        fi
        if [[ "${INSTALL_OPENCLAW,,}" == "y" || "${INSTALL_OPENCLAW,,}" == "yes" ]]; then
            source "$SCRIPT_DIR/lib/openclaw.sh"
            install_openclaw || log_warn "OpenClaw install failed — retry: sudo bash install.sh --component openclaw"
        fi

        local end_time elapsed
        end_time=$(date +%s)
        elapsed=$(( end_time - start_time ))

        # Read credentials for display
        local admin_email admin_pass
        admin_email=$(read_credential "PANEL_ADMIN_EMAIL")
        admin_pass=$(read_credential "PANEL_ADMIN_PASSWORD")
        local panel_url="https://$(hostname -I | awk '{print $1}')"

        echo ""
        print_header "Installation Complete!"
        log_success "Amira Solo installed in ${elapsed} seconds"
        echo ""
        echo -e "${GREEN}  Panel URL:  ${CYAN}${panel_url}${NC}"
        echo -e "${GREEN}  Username:   ${CYAN}admin${NC}"
        echo -e "${GREEN}  Password:   ${CYAN}${admin_pass}${NC}"
        if [[ "$AMIRA_SOLO_WEB_SERVER" == "miraserve" ]]; then
            echo -e "${GREEN}  Web server: ${CYAN}MiraServe${NC} (our own memory-safe web server; Nginx remains available: amira-solo-switch-webserver nginx)"
        else
            echo -e "${GREEN}  Web server: ${CYAN}Nginx${NC} (MiraServe, the default since 1.29.0: amira-solo-switch-webserver miraserve)"
        fi
        echo ""
        echo -e "${GREEN}  Quick Start:${NC}"
        echo -e "  1. Point your domain DNS to this server's IP"
        echo -e "  2. Log in at the panel URL with the credentials above"
        echo -e "  3. Add your first site via the dashboard"
        echo ""
    else
        # Install a single component
        if [[ "$COMPONENT" == "base" ]]; then
            install_base
        elif [[ "$COMPONENT" == "docker" ]]; then
            install_docker
        elif [[ "$COMPONENT" == "openclaw" ]]; then
            source "$SCRIPT_DIR/lib/openclaw.sh"
            install_openclaw
        else
            run_component "$COMPONENT"
        fi
    fi
}

main
