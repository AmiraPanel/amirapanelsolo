#!/usr/bin/env bash
# Amira Solo — Shared installer functions
# Source this file from all installer scripts

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Paths — Solo uses /opt/amira-solo (not /opt/amira)
AMIRA_HOME="/opt/amira-solo"
AMIRA_LOG="/var/log/amira-solo"

# ─── Install log file ────────────────────────────────────────────────
# All output is tee'd to this file so users can review what happened.
# (The switch script names its own run: AMIRA_LOG_TITLE.)
INSTALL_LOG="/var/log/amira-solo-install.log"
mkdir -p "$(dirname "$INSTALL_LOG")"
{ touch "$INSTALL_LOG" && chmod 600 "$INSTALL_LOG"; } 2>/dev/null || true

# Only set up tee redirection once (avoid recursive sourcing issues)
if [[ -z "${AMIRA_LOG_REDIRECTED:-}" ]]; then
    export AMIRA_LOG_REDIRECTED=1
    exec > >(tee -a "$INSTALL_LOG") 2>&1
    echo ""
    echo "=== ${AMIRA_LOG_TITLE:-Amira Solo Install Log} — $(date) ==="
    echo ""
fi
AMIRA_USER="amira"
AMIRA_GROUP="amira"
PANEL_PORT=3080
SERVICE_NAME="amira-solo"

# Auto-detect project directory (two levels up from this script: lib/ -> solo/ -> installer/ -> project root)
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

# Detect build user: the non-root user who invoked sudo, or fall back to first regular user.
# If no regular user exists, create a dedicated 'builder' user for compilation.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    BUILD_USER="$SUDO_USER"
else
    BUILD_USER=$(getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 { print $1; exit }')
fi

BUILD_HOME=""
[[ -n "$BUILD_USER" ]] && BUILD_HOME=$(eval echo "~${BUILD_USER}")

# ensure_build_user: when no regular user exists, create a 'builder' user
# for compilation. Called after the system checks, so nothing is created on
# a system the installer refuses. Idempotent.
ensure_build_user() {
    if [[ -z "$BUILD_USER" ]]; then
        if ! id "builder" &>/dev/null; then
            useradd -m -s /bin/bash builder 2>/dev/null || true
        fi
        BUILD_USER="builder"
        BUILD_HOME=$(eval echo "~${BUILD_USER}")
    fi
}

# Ensure the project dir is accessible to the build user.
# If PROJECT_DIR is under /root/ (mode 700), copy it to BUILD_HOME.
ensure_build_access() {
    ensure_build_user
    if [[ "$PROJECT_DIR" == /root/* ]] && [[ "$BUILD_USER" != "root" ]]; then
        local build_src="${BUILD_HOME}/amirapanel"
        if [[ ! -d "$build_src" ]]; then
            log_info "Copying project to ${build_src} (${PROJECT_DIR} is not accessible to ${BUILD_USER})..."
            cp -a "$PROJECT_DIR" "$build_src"
            chown -R "${BUILD_USER}:${BUILD_USER}" "$build_src"
        fi
        PROJECT_DIR="$build_src"
    fi
}

# Logging
log_info() {
    echo -e "${GREEN}[INFO]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"
}

log_step() {
    echo -e "${CYAN}[STEP]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"
}

log_success() {
    echo -e "${GREEN}[OK]${NC} $(date '+%Y-%m-%d %H:%M:%S') $*"
}

# Check if running as root
require_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root (use sudo)"
        exit 1
    fi
}

# The systems a release runs on (lib/release_platform.sh: Ubuntu 24.04 only,
# since the release programs need glibc 2.39).
# shellcheck source=installer/solo/lib/release_platform.sh
source "$(dirname "${BASH_SOURCE[0]}")/release_platform.sh"

# Check Ubuntu 24.04 (1.30.0: 22.04 is refused before anything is installed —
# the release programs do not start there)
require_ubuntu() {
    if [[ ! -f /etc/os-release ]]; then
        log_error "Cannot detect OS version"
        exit 1
    fi
    source /etc/os-release
    local why
    if ! why="$(solo_os_supported "$ID" "$VERSION_ID" "$PRETTY_NAME")"; then
        log_error "$why"
        exit 1
    fi
    log_info "Detected $PRETTY_NAME"
}

# Check minimum RAM. $1 = floor in MB of MemTotal, $2 = the size to quote to
# the user. A "1 GB" VPS reports ~950-1000 MB (the kernel reserves some), so
# callers pass a floor below the nominal size and a label like "1GB".
require_min_ram() {
    local min_mb="${1:-900}"
    local label="${2:-${min_mb}MB}"
    local total_kb
    total_kb=$(grep MemTotal /proc/meminfo | awk '{print $2}')
    local total_mb=$((total_kb / 1024))
    if [[ $total_mb -lt $min_mb ]]; then
        log_error "Minimum ${label} RAM required. Detected: ${total_mb}MB"
        exit 1
    fi
    log_info "RAM: ${total_mb}MB (minimum ${label})"
}

# Check minimum disk space (10GB)
require_min_disk() {
    local min_gb="${1:-10}"
    local avail_kb
    avail_kb=$(df / | awk 'NR==2 {print $4}')
    local avail_gb=$((avail_kb / 1024 / 1024))
    if [[ $avail_gb -lt $min_gb ]]; then
        log_error "Minimum ${min_gb}GB disk space required. Available: ${avail_gb}GB"
        exit 1
    fi
    log_info "Disk: ${avail_gb}GB available (minimum ${min_gb}GB)"
}

# Install packages with retry
apt_install() {
    local packages=("$@")
    log_info "Installing packages: ${packages[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}" || {
        log_warn "First install attempt failed, retrying after apt update..."
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
    }
    log_success "Installed: ${packages[*]}"
}

# Check if a package is installed
is_installed() {
    dpkg -l "$1" 2>/dev/null | grep -q "^ii"
}

# Check if a command exists
command_exists() {
    command -v "$1" &>/dev/null
}

# Check if a systemd service is active
service_is_active() {
    systemctl is-active --quiet "$1" 2>/dev/null
}

# Enable and start a systemd service
service_enable_start() {
    local svc="$1"
    systemctl enable "$svc"
    systemctl start "$svc"
    log_success "Service $svc enabled and started"
}

# Restart a systemd service
service_restart() {
    local svc="$1"
    systemctl restart "$svc"
    log_success "Service $svc restarted"
}

# Create amira system user if not exists
create_amira_user() {
    if id "$AMIRA_USER" &>/dev/null; then
        log_info "User '$AMIRA_USER' already exists"
    else
        useradd --system --home-dir "$AMIRA_HOME" --shell /usr/sbin/nologin --create-home "$AMIRA_USER"
        log_success "Created system user '$AMIRA_USER'"
    fi
    # adm group grants read access to /var/log/syslog for the mail
    # troubleshooter's log check (no sudo needed).
    usermod -aG adm "$AMIRA_USER" 2>/dev/null || true
}

# Create standard directory structure for Solo
create_amira_dirs() {
    local dirs=(
        "$AMIRA_HOME"
        "$AMIRA_HOME/bin"
        "$AMIRA_HOME/config"
        "$AMIRA_HOME/data"
        "$AMIRA_HOME/data/geoip"
        "$AMIRA_HOME/data/wordfence"
        "$AMIRA_HOME/ssl"
        "$AMIRA_HOME/ssl/certs"
        "$AMIRA_HOME/backups"
        "$AMIRA_HOME/tmp"
        "$AMIRA_HOME/frontend"
        "$AMIRA_HOME/migrations"
        "$AMIRA_HOME/acme-challenges"
        "$AMIRA_LOG"
    )
    for dir in "${dirs[@]}"; do
        mkdir -p "$dir"
    done
    # The panel's folders only — never a recursive chown of the whole tree
    # (bin/, frontend/, guard/ and acme-webroot/ stay root's).
    local d
    for d in config data data/geoip data/wordfence ssl ssl/certs backups tmp acme-challenges; do
        [[ -d "$AMIRA_HOME/$d" && ! -L "$AMIRA_HOME/$d" ]] && chown -h "$AMIRA_USER:$AMIRA_GROUP" "$AMIRA_HOME/$d"
    done
    # The top folder and the program folders are root's
    # (the panel reads and runs them, never writes them); the data folders
    # above stay the panel's. upgrade.sh (harden_install_tree) does the same.
    chown root:"$AMIRA_GROUP" "$AMIRA_HOME"
    chmod 0755 "$AMIRA_HOME"
    chown -R root:root "$AMIRA_HOME/bin" "$AMIRA_HOME/frontend" "$AMIRA_HOME/migrations"
    # MiraServe's ACME webroot (a re-install over a MiraServe server): every
    # folder down to .well-known/acme-challenge root's and not group/other
    # writable, or MiraServe answers no token (W029).
    if [[ -d "$AMIRA_HOME/acme-webroot" && ! -L "$AMIRA_HOME/acme-webroot" ]]; then
        chown -R -h root:root "$AMIRA_HOME/acme-webroot"
        chmod -R go-w "$AMIRA_HOME/acme-webroot"
    fi
    # The switch command's scripts (lib/miraserve.sh), run by root.
    if [[ -d "$AMIRA_HOME/installer" && ! -L "$AMIRA_HOME/installer" ]]; then
        chown -R -h root:root "$AMIRA_HOME/installer"
        chmod -R go-w "$AMIRA_HOME/installer"
    fi
    # (No webmail/ any more: Roundcube is gone since 1.25.)
    mkdir -p "$AMIRA_HOME/quarantine" "$AMIRA_HOME/static" "$AMIRA_HOME/code-server"
    chown "$AMIRA_USER:$AMIRA_GROUP" "$AMIRA_HOME/quarantine" "$AMIRA_HOME/static" \
        "$AMIRA_HOME/code-server"
    # Nginx (www-data) needs to traverse /opt/amira-solo to serve frontend/uploads
    chmod o+x "$AMIRA_HOME"
    chown -R -h "$AMIRA_USER:$AMIRA_GROUP" "$AMIRA_LOG"
    log_success "Created Amira Solo directory structure"
}

# Generate a random password (alphanumeric only to avoid shell/SQL/URL escaping issues)
generate_password() {
    local length="${1:-32}"
    openssl rand -base64 "$((length * 2))" | tr -dc 'a-zA-Z0-9' | head -c "$length"
}

# Save credentials to a secure file
save_credential() {
    local name="$1"
    local value="$2"
    local cred_file="$AMIRA_HOME/config/.credentials"
    # Written by the panel user, whose file and folder it is (root does not
    # write through a path that user controls). Before that user exists the
    # folder is root's own.
    local -a as=()
    id "$AMIRA_USER" >/dev/null 2>&1 && as=(runuser -u "$AMIRA_USER" --)
    "${as[@]}" /bin/sh -c 'umask 077; f="$1"; touch -- "$f" && chmod 600 -- "$f" \
        && { grep -v "^$2=" -- "$f" > "$f.new" || true; } && printf "%s=%s\n" "$2" "$3" >> "$f.new" && mv -f -- "$f.new" "$f"' \
        save-credential "$cred_file" "$name" "$value" || { log_error "Could not save credential: $name"; return 1; }
    log_info "Saved credential: $name"
}

# Read a credential
read_credential() {
    local name="$1"
    local cred_file="$AMIRA_HOME/config/.credentials"
    # Read as the panel user, whose file it is (root does not open a path
    # that user controls).
    local -a as=()
    id "$AMIRA_USER" >/dev/null 2>&1 && as=(runuser -u "$AMIRA_USER" --)
    if [[ -f "$cred_file" && ! -L "$cred_file" ]]; then
        "${as[@]}" timeout 10 grep -- "^${name}=" "$cred_file" | cut -d'=' -f2-
    fi
}

# Wait for a service to be ready (with timeout)
wait_for_service() {
    local service="$1"
    local max_wait="${2:-30}"
    local count=0
    log_info "Waiting for $service to be ready..."
    while ! service_is_active "$service"; do
        sleep 1
        count=$((count + 1))
        if [[ $count -ge $max_wait ]]; then
            log_error "$service did not start within ${max_wait}s"
            return 1
        fi
    done
    log_success "$service is ready"
}

# Backup a file before modifying
backup_file() {
    local file="$1"
    if [[ -f "$file" ]]; then
        cp "$file" "${file}.bak.$(date +%Y%m%d%H%M%S)"
        log_info "Backed up: $file"
    fi
}

# Print section header
print_header() {
    echo ""
    echo -e "${BLUE}============================================${NC}"
    echo -e "${BLUE}  $*${NC}"
    echo -e "${BLUE}============================================${NC}"
    echo ""
}

# " http2" for "listen … ssl" lines when the installed Nginx has the HTTP/2
# fixes of CVE-2026-123007 / CVE-2026-123633 ("NGINX2Shell": 1.30.7+, 1.31.9+,
# or a distribution package whose changelog names the CVE); empty otherwise,
# so the server answers HTTP/1.1 only. Unknown means off.
nginx_http2_flag() {
    local v maj min pat
    v="$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')"
    IFS=. read -r maj min pat <<<"${v:-0.0.0}"
    maj=${maj:-0}; min=${min:-0}; pat=${pat:-0}
    if (( maj >= 2 )) || (( maj == 1 && min >= 32 )) \
        || (( maj == 1 && min == 31 && pat >= 9 )) || (( maj == 1 && min == 30 && pat >= 7 )); then
        echo " http2"; return 0
    fi
    if zgrep -qs "CVE-2026-123007" /usr/share/doc/nginx/changelog.Debian.gz /usr/share/doc/nginx-common/changelog.Debian.gz 2>/dev/null; then
        echo " http2"; return 0
    fi
    echo ""
}
