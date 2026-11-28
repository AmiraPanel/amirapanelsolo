#!/usr/bin/env bash
# Amira Solo — ClamAV Antivirus Installer
#
# Installs ClamAV binaries + virus signatures for on-demand scanning (clamscan)
# but does NOT start the clamd daemon by default to save ~900MB RAM.
#
# The panel UI allows users to enable the real-time daemon later if they
# have enough RAM (4GB+ recommended).

install_clamav() {
    print_header "Installing ClamAV (on-demand mode)"

    if command_exists clamscan; then
        log_info "ClamAV already installed: $(clamscan --version 2>/dev/null | head -1)"
    else
        log_step "Installing ClamAV packages..."
        apt_install clamav clamav-daemon clamav-freshclam
    fi

    # Stop freshclam for initial update
    systemctl stop clamav-freshclam 2>/dev/null || true

    # Update virus definitions (needed for clamscan on-demand scanning)
    log_step "Updating ClamAV virus definitions (this may take a minute)..."
    freshclam || log_warn "freshclam update failed — will retry on service start"

    # Configure ClamAV daemon (pre-configure so it's ready if user enables it)
    log_step "Configuring ClamAV..."
    local clamd_conf="/etc/clamav/clamd.conf"
    if [[ -f "$clamd_conf" ]]; then
        # Ensure the daemon listens on a socket for Rspamd integration
        if ! grep -q "^LocalSocket" "$clamd_conf"; then
            echo "LocalSocket /var/run/clamav/clamd.ctl" >> "$clamd_conf"
        fi
    fi

    # Start freshclam (signature updater) — lightweight, ~8MB RAM
    service_enable_start clamav-freshclam

    # Do NOT start clamd daemon — it uses ~900MB RAM for signature database.
    # On-demand scanning via clamscan works without the daemon.
    # Users can enable the daemon from the panel UI if they have 4GB+ RAM.
    systemctl disable clamav-daemon 2>/dev/null || true
    systemctl stop clamav-daemon 2>/dev/null || true

    local total_ram_mb
    total_ram_mb=$(free -m | awk '/Mem:/{print $2}')
    log_success "ClamAV installed in on-demand mode (clamscan available)"
    log_info "clamd daemon is DISABLED to save ~900MB RAM (server has ${total_ram_mb}MB)"
    log_info "Enable real-time scanning from the panel UI (recommended for 4GB+ RAM)"
}
