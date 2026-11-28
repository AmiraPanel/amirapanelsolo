#!/usr/bin/env bash
# Amira Pro — third-party tools at a pinned, checksum-verified version.
#
# code-server (web IDE), WP-CLI and Composer used to be fetched once, from a
# moving URL (`curl https://code-server.dev/install.sh | sh`, the WP-CLI
# gh-pages build, composer-setup.php), and never updated again. They are now
# pinned HERE — the one place both the fresh install (lib/tools.sh,
# lib/composer.sh) and installer/upgrade.sh (Step 6d18) read — downloaded
# from the project's own release URL and checked against the SHA-256 recorded
# below before anything is installed.
#
# To move to a new release: change the version, download the artifact from the
# URL the function prints, check it against the upstream checksum, and record
# the SHA-256 here:
#   code-server  .deb from github.com/coder/code-server/releases (the release
#                page lists each asset's sha256)
#   WP-CLI       wp-cli-X.Y.Z.phar + .sha256 from github.com/wp-cli/wp-cli/releases
#   Composer     getcomposer.org/download/X.Y.Z/composer.phar.sha256sum
#
# Every function is idempotent: nothing is downloaded when the installed
# version already matches.

AMIRA_CODE_SERVER_VERSION="4.141.0"
AMIRA_CODE_SERVER_SHA256="f384beb4f3ba207e0bca27d0dbd36dd825d5aa909d78c6d4baa8703eaf6b77ba"

# The Node.js inside code-server (lib/node). code-server 4.141.0 ships Node.js
# 24.21.0, which the October 2026 Node.js security release fixes in 24.22.1;
# the official binary of the same major (same module ABI) replaces it until a
# code-server release bundles a fixed one. Drop this when it does.
AMIRA_CODE_SERVER_NODE_VERSION="24.22.1"
AMIRA_CODE_SERVER_NODE_SHA256_X64="6c172a9ab6718f7b801fb5a7bd486af2ee5e32758086a04b84fcce2aa77095e6"

AMIRA_WP_CLI_VERSION="2.12.0"
AMIRA_WP_CLI_SHA256="ce34ddd838f7351d6759068d09793f26755463b4a4610a5a5c0a97b68220d85c"

# Node.js LTS (nodejs.org/dist/vX/SHASUMS256.txt, linux-x64/arm64 .tar.xz)
# and PM2 (npm) — the runtime of Amira Solo's Node.js apps.
AMIRA_NODE_VERSION="22.23.4"
AMIRA_NODE_SHA256_X64="1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce"
AMIRA_NODE_SHA256_ARM64="6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b"
AMIRA_PM2_VERSION="6.0.14"

AMIRA_COMPOSER_VERSION="2.10.3"
AMIRA_COMPOSER_SHA256="7a2d379d5b8ffdaa028580ef26494c36d2feef4b178d3dd1473a4dbc5e17c8d6"

# AWS CLI v2 — the panel uploads backups to S3-compatible destinations
# (Cloudflare R2, AWS, Wasabi, MinIO) with `aws s3 cp`, but no installer ever
# put it on the server (Ubuntu 24.04 ships no awscli package), so every
# remote S3 backup failed with "failed to run aws CLI: No such file or
# directory". Official zip, GPG-verified against the AWS CLI Team key
# (FB5D B77F D5C1 18B8 0511 ADA8 A631 0ACC 4672 475C) when pinned.
AMIRA_AWSCLI_VERSION="2.39.3"
AMIRA_AWSCLI_SHA256_X64="14cb35809ad7547dd3c69fa9899a3975fbd850b6a6791f3fe264856490cd9a63"
AMIRA_AWSCLI_SHA256_ARM64="f6eb845fbacb11bee87de3f5fbe8043773cbe89d0414607b44b71e216eb9226b"

# OWASP Core Rule Set (lib/openlitespeed.sh), the GitHub tag archive
# github.com/coreruleset/coreruleset/archive/refs/tags/vX.Y.Z.tar.gz.
AMIRA_OWASP_CRS_VERSION="4.0.0"
AMIRA_OWASP_CRS_SHA256="e1f5cbf8627839820b4d40e54daf93365f4d6bd9edd22bbfd2898ddef17b9145"

# LiteSpeed apt repository signing keys (lib/openlitespeed.sh). They replace
# `wget https://repo.litespeed.sh | bash`, which ran a remote script as root;
# the repository itself is then verified by apt with these keys.
#   lst_debian_repo.gpg  DSA, fpr 4225 9994 257E 19EB 6A91  CA85 3F6F 6270 8308 4D0E
#   lst_repo.gpg         RSA, fpr 3E89 2522 DB44 E1B0 63D3  66C5 011A A62D EDA1 F085
AMIRA_LST_DEBIAN_KEY_SHA256="b465f0e857d1574ca9e045282a1b8113eebd7a8d2401bdb204803d0e0a9241aa"
AMIRA_LST_REPO_KEY_SHA256="186cd78298b9349134c38130f48b015e87fc228b9a9ca9aeb0c65e47630ed2d5"

# nvm installer (lib/nodejs_nvm.sh, build-from-source only), tag v0.40.1.
AMIRA_NVM_VERSION="0.40.1"
AMIRA_NVM_INSTALL_SHA256="abdb525ee9f5b48b34d8ed9fc67c6013fb0f659712e401ecd88ab989b3af8f53"

# upgrade.sh has its own log helpers; fall back to plain output elsewhere.
declare -F log_step >/dev/null    || log_step()    { echo "[STEP]  $*"; }
declare -F log_info >/dev/null    || log_info()    { echo "[INFO]  $*"; }
declare -F log_success >/dev/null || log_success() { echo "[OK]    $*"; }
declare -F log_warn >/dev/null    || log_warn()    { echo "[WARN]  $*"; }
declare -F log_error >/dev/null   || log_error()   { echo "[ERROR] $*" >&2; }

# pinned_download <url> <sha256> <dest> — download to <dest> and verify it.
# Leaves nothing at <dest> when the download or the checksum fails.
pinned_download() {
    local url="$1" sha="$2" dest="$3"
    rm -f "$dest"
    if ! curl -fsSL --retry 3 --connect-timeout 20 -o "$dest" "$url"; then
        rm -f "$dest"
        log_error "Download failed: ${url}"
        return 1
    fi
    if ! echo "${sha}  ${dest}" | sha256sum -c --status -; then
        log_error "Checksum mismatch for ${url} (expected sha256 ${sha}, got $(sha256sum "$dest" | cut -d' ' -f1)) — not installed"
        rm -f "$dest"
        return 1
    fi
}

# _pinned_file_matches <path> <sha256> — true when <path> is a regular file
# (not a link), owned by root, not writable by group or others, whose SHA-256
# is <sha256>. This is how "is the pinned version installed" is decided for
# the PHP phars: root never RUNS a tool to learn its version. Composer reads
# ./composer.json and autoloads its script classes even for --version, WP-CLI
# loads ./wp-cli.yml and $HOME/.wp-cli/config.yml (`require:`): both execute
# files of the working directory, which root does not control.
_pinned_file_matches() {
    local path="$1" sha="$2" meta got
    [[ -n "$sha" && -f "$path" && ! -L "$path" ]] || return 1
    meta="$(stat -c '%u %a' -- "$path" 2>/dev/null)" || return 1
    [[ "${meta%% *}" == 0 ]] || return 1
    (( (8#${meta##* } & 8#022) == 0 )) || return 1
    got="$(sha256sum -- "$path" 2>/dev/null)" || return 1
    [[ "${got%% *}" == "$sha" ]]
}

# _pinned_private_dir — print a new, empty, root-only (0700) directory to use
# as the working directory and HOME of a tool root must run (npm reads
# ./.npmrc and walks up from the working directory; no tool may see a
# directory someone else can write). The caller removes it.
_pinned_private_dir() {
    local d
    d="$(mktemp -d /run/amira-tool.XXXXXX 2>/dev/null)" || d="$(mktemp -d)" || return 1
    chmod 0700 "$d" && echo "$d"
}

# code-server: the .deb of the pinned release. `--only-upgrade` is for
# upgrade.sh: a server whose admin removed code-server stays without it.
install_pinned_code_server() {
    local mode="${1:-}"
    local installed
    installed="$(dpkg-query -W -f='${Status} ${Version}' code-server 2>/dev/null | awk '$3=="installed"{print $4}')"
    if [[ -z "$installed" ]]; then
        if [[ "$mode" == "--only-upgrade" ]]; then
            log_info "code-server is not installed — left as is"
            return 0
        fi
    elif [[ "$installed" == "$AMIRA_CODE_SERVER_VERSION" ]]; then
        log_info "code-server ${installed} (pinned version) already installed"
        pin_code_server_node
        return 0
    fi
    log_step "Installing code-server ${AMIRA_CODE_SERVER_VERSION}${installed:+ (was ${installed})}..."
    local tmp deb
    tmp="$(mktemp -d /tmp/amira-code-server.XXXXXX)"
    deb="${tmp}/code-server_${AMIRA_CODE_SERVER_VERSION}_amd64.deb"
    if ! pinned_download \
        "https://github.com/coder/code-server/releases/download/v${AMIRA_CODE_SERVER_VERSION}/code-server_${AMIRA_CODE_SERVER_VERSION}_amd64.deb" \
        "$AMIRA_CODE_SERVER_SHA256" "$deb"; then
        rm -rf "$tmp"
        return 1
    fi
    # Sessions are processes of amira-api (KillMode=control-group): the
    # upgrade has stopped them already, a fresh install has none. A session
    # started meanwhile would only be cut like a panel restart cuts it.
    if DEBIAN_FRONTEND=noninteractive dpkg -i "$deb" >/dev/null; then
        rm -rf "$tmp"
        log_success "code-server $(dpkg-query -W -f='${Version}' code-server 2>/dev/null) installed (sha256 verified)"
        pin_code_server_node
    else
        rm -rf "$tmp"
        log_error "dpkg could not install code-server ${AMIRA_CODE_SERVER_VERSION}"
        return 1
    fi
}

# Replace code-server's bundled lib/node with the pinned Node.js release when
# it is older and of the same major and module ABI (code-server's native
# modules are built for that ABI). A failure keeps the bundled binary.
pin_code_server_node() {
    local node=/usr/lib/code-server/lib/node have want="v${AMIRA_CODE_SERVER_NODE_VERSION:-}" tmp
    [[ -n "${AMIRA_CODE_SERVER_NODE_VERSION:-}" && -x "$node" ]] || return 0
    [[ "$(uname -m)" == x86_64 ]] || return 0
    have="$("$node" --version 2>/dev/null)" || return 0
    [[ "$have" == "$want" ]] && { log_info "code-server's Node.js is ${have}"; return 0; }
    [[ "${have%%.*}" == "${want%%.*}" ]] || { log_info "code-server bundles Node.js ${have} — left as is"; return 0; }
    printf '%s\n%s\n' "${have#v}" "${want#v}" | sort -V -C || { log_info "code-server bundles Node.js ${have} — left as is"; return 0; }
    tmp="$(mktemp -d /tmp/amira-cs-node.XXXXXX)"
    if ! pinned_download "https://nodejs.org/dist/${want}/node-${want}-linux-x64.tar.xz" \
        "$AMIRA_CODE_SERVER_NODE_SHA256_X64" "${tmp}/node.tar.xz" \
        || ! tar -xJf "${tmp}/node.tar.xz" -C "$tmp" --strip-components=2 --no-same-owner "node-${want}-linux-x64/bin/node"; then
        rm -rf "$tmp"
        log_warn "code-server keeps its bundled Node.js ${have} (download failed)"
        return 1
    fi
    if [[ "$("${tmp}/node" -p process.versions.modules 2>/dev/null)" != "$("$node" -p process.versions.modules 2>/dev/null)" ]]; then
        rm -rf "$tmp"
        log_warn "Node.js ${want} has another module ABI than code-server's ${have} — left as is"
        return 1
    fi
    install -m 0755 -o root -g root "${tmp}/node" "${node}.amira-new" && mv -f "${node}.amira-new" "$node"
    rm -rf "$tmp"
    log_success "code-server's Node.js ${have} replaced with ${want} (sha256 verified); open editor sessions keep ${have} until they restart"
}

install_pinned_wp_cli() {
    # Never run the installed phar (see _pinned_file_matches): compare its
    # checksum with the pinned release.
    if _pinned_file_matches /usr/local/bin/wp "$AMIRA_WP_CLI_SHA256"; then
        log_info "WP-CLI ${AMIRA_WP_CLI_VERSION} (pinned version) already installed"
        return 0
    fi
    local was=""
    [[ -e /usr/local/bin/wp || -L /usr/local/bin/wp ]] && was=" (replacing another build)"
    log_step "Installing WP-CLI ${AMIRA_WP_CLI_VERSION}${was}..."
    local tmp
    tmp="$(mktemp -d /tmp/amira-wp-cli.XXXXXX)"
    if ! pinned_download \
        "https://github.com/wp-cli/wp-cli/releases/download/v${AMIRA_WP_CLI_VERSION}/wp-cli-${AMIRA_WP_CLI_VERSION}.phar" \
        "$AMIRA_WP_CLI_SHA256" "${tmp}/wp"; then
        rm -rf "$tmp"
        return 1
    fi
    # install(1) writes a new inode and renames it into place: a wp command
    # running right now keeps the old file.
    install -o root -g root -m 0755 "${tmp}/wp" /usr/local/bin/.wp.amira-new
    mv -f /usr/local/bin/.wp.amira-new /usr/local/bin/wp
    rm -rf "$tmp"
    log_success "WP-CLI ${AMIRA_WP_CLI_VERSION} installed (sha256 verified)"
}

# Node.js + PM2 for Node.js apps: the official nodejs.org build in
# /opt/amira-node/node-vX-linux-<arch> (current → it), linked as
# /usr/local/bin/{node,npm,npx,pm2}, which is where the panel runs them.
# Installs from the release package used to skip Node.js as a "build tool",
# so a Node.js app on a fresh server could never start ("system command
# failed"). A node or pm2 in /usr/local/bin that is not ours (a source
# install's nvm, a distro package) is left alone.
install_pinned_nodejs() {
    local base=/opt/amira-node arch sha
    case "$(uname -m)" in
        x86_64)  arch=x64;   sha="$AMIRA_NODE_SHA256_X64" ;;
        aarch64) arch=arm64; sha="$AMIRA_NODE_SHA256_ARM64" ;;
        *) log_warn "Node.js: no pinned build for $(uname -m) — Node.js apps will not run"; return 1 ;;
    esac
    local dir="${base}/node-v${AMIRA_NODE_VERSION}-linux-${arch}" link target installed=""
    for link in node npm npx pm2; do
        target="$(readlink -f "/usr/local/bin/${link}" 2>/dev/null || true)"
        if [[ -e "/usr/local/bin/${link}" && "$target" != "${base}/"* ]]; then
            log_info "Node.js: /usr/local/bin/${link} is not managed by Amira (${target:-a file}) — left as is"
            return 0
        fi
    done
    [[ -x "${base}/current/bin/node" ]] && installed="$("${base}/current/bin/node" --version 2>/dev/null)"
    if [[ "${installed#v}" != "$AMIRA_NODE_VERSION" ]]; then
        log_step "Installing Node.js ${AMIRA_NODE_VERSION}${installed:+ (was ${installed#v})}..."
        local tmp
        tmp="$(mktemp -d /tmp/amira-node.XXXXXX)"
        if ! pinned_download \
            "https://nodejs.org/dist/v${AMIRA_NODE_VERSION}/node-v${AMIRA_NODE_VERSION}-linux-${arch}.tar.xz" \
            "$sha" "${tmp}/node.tar.xz"; then
            rm -rf "$tmp"
            return 1
        fi
        install -d -o root -g root -m 0755 "$base"
        rm -rf "${dir}.amira-new"
        mkdir "${dir}.amira-new"
        if ! tar -xJf "${tmp}/node.tar.xz" -C "${dir}.amira-new" --strip-components=1 --no-same-owner; then
            rm -rf "$tmp" "${dir}.amira-new"
            log_error "Node.js ${AMIRA_NODE_VERSION} could not be unpacked"
            return 1
        fi
        rm -rf "$tmp" "$dir"
        mv "${dir}.amira-new" "$dir"
        chmod -R go-w "$dir"
        ln -sfn "$dir" "${base}/current.amira-new" && mv -Tf "${base}/current.amira-new" "${base}/current"
        log_success "Node.js $("${base}/current/bin/node" --version) installed (sha256 verified)"
    fi
    for link in node npm npx; do
        ln -sfn "${base}/current/bin/${link}" "/usr/local/bin/${link}"
    done
    # PM2 lives in the Node.js tree, so a new Node.js version gets it again.
    local pm2_pkg="${base}/current/lib/node_modules/pm2/package.json" pm2_ver=""
    [[ -f "$pm2_pkg" ]] && pm2_ver="$("${base}/current/bin/node" -p "require('${pm2_pkg}').version" 2>/dev/null)"
    if [[ "$pm2_ver" != "$AMIRA_PM2_VERSION" ]]; then
        log_step "Installing PM2 ${AMIRA_PM2_VERSION}${pm2_ver:+ (was ${pm2_ver})}..."
        # npm in a root-only empty directory: it reads ./.npmrc and walks up
        # from the working directory, which is wherever root started this.
        local npm_dir
        npm_dir="$(_pinned_private_dir)" || { log_error "PM2: no private working directory"; return 1; }
        if ! (cd "$npm_dir" && HOME=/root PATH="${base}/current/bin:/usr/bin:/bin" \
            "${base}/current/bin/npm" install -g --no-fund --no-audit --loglevel=error "pm2@${AMIRA_PM2_VERSION}" >/dev/null); then
            rm -rf "$npm_dir"
            log_error "PM2 ${AMIRA_PM2_VERSION} could not be installed — Node.js apps will not start"
            return 1
        fi
        rm -rf "$npm_dir"
        log_success "PM2 ${AMIRA_PM2_VERSION} installed"
    fi
    ln -sfn "${base}/current/bin/pm2" /usr/local/bin/pm2
    # Older Node.js trees (PM2 daemons keep running from memory until restarted).
    find "$base" -mindepth 1 -maxdepth 1 -type d -name 'node-v*' ! -path "$dir" -exec rm -rf {} + 2>/dev/null || true
}

install_pinned_composer() {
    # Never run the installed phar (see _pinned_file_matches): compare its
    # checksum with the pinned release.
    if _pinned_file_matches /usr/local/bin/composer "$AMIRA_COMPOSER_SHA256"; then
        log_info "Composer ${AMIRA_COMPOSER_VERSION} (pinned version) already installed"
        return 0
    fi
    local was=""
    [[ -e /usr/local/bin/composer || -L /usr/local/bin/composer ]] && was=" (replacing another build)"
    log_step "Installing Composer ${AMIRA_COMPOSER_VERSION}${was}..."
    local tmp
    tmp="$(mktemp -d /tmp/amira-composer.XXXXXX)"
    if ! pinned_download \
        "https://getcomposer.org/download/${AMIRA_COMPOSER_VERSION}/composer.phar" \
        "$AMIRA_COMPOSER_SHA256" "${tmp}/composer"; then
        rm -rf "$tmp"
        return 1
    fi
    install -o root -g root -m 0755 "${tmp}/composer" /usr/local/bin/.composer.amira-new
    mv -f /usr/local/bin/.composer.amira-new /usr/local/bin/composer
    rm -rf "$tmp"
    log_success "Composer ${AMIRA_COMPOSER_VERSION} installed (sha256 verified)"
}

# AWS CLI v2 in /usr/local/aws-cli, linked as /usr/local/bin/aws (see the
# AMIRA_AWSCLI_* pins above). An aws that is already this version is kept.
install_pinned_awscli() {
    local installed="" arch sha
    if [[ -x /usr/local/bin/aws ]]; then
        installed="$(/usr/local/bin/aws --version 2>/dev/null | sed -n 's#^aws-cli/\([0-9.]*\).*#\1#p')"
    fi
    if [[ "$installed" == "$AMIRA_AWSCLI_VERSION" ]]; then
        log_info "AWS CLI ${installed} (pinned version) already installed"
        return 0
    fi
    case "$(uname -m)" in
        x86_64) arch=x86_64; sha="$AMIRA_AWSCLI_SHA256_X64" ;;
        aarch64|arm64) arch=aarch64; sha="$AMIRA_AWSCLI_SHA256_ARM64" ;;
        *) log_warn "AWS CLI: unsupported architecture $(uname -m) — S3 backup destinations will not work"; return 1 ;;
    esac
    command -v unzip >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unzip >/dev/null 2>&1 \
        || { log_error "AWS CLI: unzip is missing and could not be installed"; return 1; }
    log_step "Installing AWS CLI ${AMIRA_AWSCLI_VERSION}${installed:+ (was ${installed})} for S3 backup destinations..."
    local tmp
    tmp="$(mktemp -d /tmp/amira-awscli.XXXXXX)"
    if ! pinned_download "https://awscli.amazonaws.com/awscli-exe-linux-${arch}-${AMIRA_AWSCLI_VERSION}.zip" "$sha" "${tmp}/awscli.zip"; then
        rm -rf "$tmp"
        return 1
    fi
    if ! (cd "$tmp" && unzip -q awscli.zip && ./aws/install --update -i /usr/local/aws-cli -b /usr/local/bin >/dev/null); then
        rm -rf "$tmp"
        log_error "AWS CLI ${AMIRA_AWSCLI_VERSION} install failed"
        return 1
    fi
    rm -rf "$tmp"
    log_success "AWS CLI ${AMIRA_AWSCLI_VERSION} installed (sha256 verified)"
}
