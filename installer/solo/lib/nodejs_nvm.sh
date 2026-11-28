#!/usr/bin/env bash
# Amira Solo — Node.js Installer (via nvm)
# Installs nvm + Node.js 22 LTS for the build user

install_nodejs_nvm() {
    print_header "Installing Node.js via nvm"

    # BUILD_USER and BUILD_HOME are set in common.sh (auto-detected from SUDO_USER)
    local NVM_DIR="${BUILD_HOME}/.nvm"
    local NODE_VERSION="22"

    if sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh 2>/dev/null && node --version" &>/dev/null; then
        local version
        version=$(sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && node --version")
        log_info "Node.js already installed: $version"
        return 0
    fi

    log_step "Installing nvm..."
    # The installer script is pinned and checked before it runs, as the build
    # user (it was piped from the network into bash). Same pin as Amira Pro
    # (installer/lib/pinned_tools.sh).
    local nvm_version="0.40.1"
    local nvm_sha256="abdb525ee9f5b48b34d8ed9fc67c6013fb0f659712e401ecd88ab989b3af8f53"
    local nvm_tmp
    nvm_tmp="$(mktemp -d)"
    if ! curl --connect-timeout 15 --max-time 300 --retry 3 -fsS \
            -o "${nvm_tmp}/nvm-install.sh" "https://raw.githubusercontent.com/nvm-sh/nvm/v${nvm_version}/install.sh" \
        || ! echo "${nvm_sha256}  ${nvm_tmp}/nvm-install.sh" | sha256sum -c --status; then
        rm -rf "$nvm_tmp"
        log_error "nvm installer download failed or its checksum did not match"
        return 1
    fi
    chmod 755 "$nvm_tmp" && chmod 644 "${nvm_tmp}/nvm-install.sh"
    sudo -u "$BUILD_USER" bash "${nvm_tmp}/nvm-install.sh"
    rm -rf "$nvm_tmp"

    log_step "Installing Node.js $NODE_VERSION LTS..."
    sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && nvm install $NODE_VERSION && nvm alias default $NODE_VERSION && nvm use default"

    # Verify
    local node_ver npm_ver
    node_ver=$(sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && node --version")
    npm_ver=$(sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && npm --version")
    log_success "Node.js installed: $node_ver (npm $npm_ver)"

    # Install global packages needed for builds
    log_step "Installing global npm packages..."
    sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && npm install -g pm2"

    # Create symlinks in /usr/local/bin so the amira service user can find node/npm/pm2
    log_step "Creating /usr/local/bin symlinks for node, npm, pm2..."
    local node_bin_dir
    node_bin_dir=$(sudo -u "$BUILD_USER" bash -c "source $NVM_DIR/nvm.sh && dirname \$(which node)")
    for bin in node npm npx pm2; do
        if [[ -f "${node_bin_dir}/${bin}" ]]; then
            ln -sf "${node_bin_dir}/${bin}" "/usr/local/bin/${bin}"
            log_info "Symlinked /usr/local/bin/${bin} -> ${node_bin_dir}/${bin}"
        fi
    done

    log_success "Node.js + nvm ready"
}
