#!/usr/bin/env bash
# Amira Solo — Rust Installer
# Installs the Rust toolchain via rustup for the build user

install_rust() {
    print_header "Installing Rust Toolchain"

    # BUILD_USER is set in common.sh (auto-detected from SUDO_USER)
    ensure_build_user

    if sudo -u "$BUILD_USER" bash -c 'source "$HOME/.cargo/env" 2>/dev/null && rustc --version' &>/dev/null; then
        local version
        version=$(sudo -u "$BUILD_USER" bash -c 'source "$HOME/.cargo/env" && rustc --version')
        log_info "Rust already installed: $version"
        return 0
    fi

    log_step "Installing Rust via rustup for user $BUILD_USER..."
    sudo -u "$BUILD_USER" bash -c 'curl --connect-timeout 15 --max-time 300 --retry 3 --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable'

    # Verify
    local version
    version=$(sudo -u "$BUILD_USER" bash -c 'source "$HOME/.cargo/env" && rustc --version')
    log_success "Rust installed: $version"

    # Install sqlx-cli for migrations
    log_step "Installing sqlx-cli..."
    sudo -u "$BUILD_USER" bash -c 'source "$HOME/.cargo/env" && cargo install sqlx-cli --no-default-features --features postgres,mysql' || {
        log_warn "sqlx-cli installation deferred (will install after first build)"
    }

    log_success "Rust toolchain ready"
}
