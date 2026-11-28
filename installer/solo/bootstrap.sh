#!/usr/bin/env bash
# Amira Solo — One-liner bootstrap installer
#
# Usage:
#   curl -fsSL https://amirapanel.com/downloads/solo/install.sh | bash
#
# What it does:
#   1. Checks system requirements (root, Ubuntu 24.04, RAM, disk)
#   2. Downloads the latest release tarball and verifies its published .sha256
#   3. Extracts and runs the full installer
#   4. Logs everything to /var/log/amira-solo-install.log

set -euo pipefail

# ─── Configuration ───────────────────────────────────────────────────
RELEASE_URL="https://amirapanel.com/downloads/solo/latest/amira-solo-release.tar.gz"
# INSTALL_DIR is a fresh `mktemp -d` (set after the root check): a fixed
# /tmp path could be pre-created by any local user, who would then own the
# directory the root installer is extracted into and run from.
INSTALL_DIR=""
INSTALL_LOG="/var/log/amira-solo-install.log"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# ─── Logging (tee to file) ──────────────────────────────────────────
mkdir -p "$(dirname "$INSTALL_LOG")"
# Root only, like Pro's (whose log ends with the admin password).
touch "$INSTALL_LOG" && chmod 600 "$INSTALL_LOG"
exec > >(tee -a "$INSTALL_LOG") 2>&1
# The installer (lib/common.sh) would tee into the same file again: every
# line was logged twice.
export AMIRA_LOG_REDIRECTED=1

echo ""
echo -e "${CYAN}"
cat << 'BANNER'
     _              _              ____        _
    / \   _ __ ___ (_)_ __ __ _  / ___|  ___ | | ___
   / _ \ | '_ ` _ \| | '__/ _` | \___ \ / _ \| |/ _ \
  / ___ \| | | | | | | | | (_| |  ___) | (_) | | (_) |
 /_/   \_\_| |_| |_|_|_|  \__,_| |____/ \___/|_|\___/

 Hosting panel for one server — MCP-first
BANNER
echo -e "${NC}"
echo "=== Amira Solo Bootstrap Installer — $(date) ==="
echo ""

# ─── Pre-flight checks ──────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR]${NC} This installer must be run as root."
    echo "  Run: curl -fsSL https://amirapanel.com/downloads/solo/install.sh | sudo bash"
    exit 1
fi

# Check OS. The prebuilt package runs on Ubuntu 24.04 only (its programs
# need glibc 2.39; on 22.04 they do not start). This script is downloaded
# alone, so the rule is a copy of lib/release_platform.sh's
# solo_os_supported (scripts/solo-release-platform-test.sh keeps them equal).
# BEGIN bootstrap_os_supported
bootstrap_os_supported() {
    local id="$1" version="$2" pretty="${3:-$1 $2}"
    if [[ "$id" != "ubuntu" ]]; then
        echo "Amira Solo needs Ubuntu 24.04 LTS. Detected: ${pretty}"
        return 1
    fi
    case "$version" in
        24.04) return 0 ;;
        22.04)
            echo "Ubuntu 22.04 is not supported: this release's programs (the panel and MiraServe) need Ubuntu 24.04 LTS (glibc 2.39). Install on Ubuntu 24.04 LTS."
            return 1
            ;;
        *)
            echo "Amira Solo needs Ubuntu 24.04 LTS. Detected: ${pretty}"
            return 1
            ;;
    esac
}
# END bootstrap_os_supported
if [[ ! -f /etc/os-release ]]; then
    echo -e "${RED}[ERROR]${NC} Cannot detect OS. Ubuntu 24.04 LTS required."
    exit 1
fi
source /etc/os-release
if ! os_why="$(bootstrap_os_supported "$ID" "$VERSION_ID" "$PRETTY_NAME")"; then
    echo -e "${RED}[ERROR]${NC} ${os_why}"
    exit 1
fi
echo -e "${GREEN}[OK]${NC} OS: $PRETTY_NAME"

# Check RAM
total_kb=$(grep MemTotal /proc/meminfo | awk '{print $2}')
total_mb=$((total_kb / 1024))
# A "1 GB" VPS reports ~950-1000 MB of MemTotal (the kernel keeps some back),
# so the floor is 900 MB.
if [[ $total_mb -lt 900 ]]; then
    echo -e "${RED}[ERROR]${NC} Minimum 1GB RAM required. Detected: ${total_mb}MB"
    exit 1
fi
echo -e "${GREEN}[OK]${NC} RAM: ${total_mb}MB"

# Check disk
avail_kb=$(df / | awk 'NR==2 {print $4}')
avail_gb=$((avail_kb / 1024 / 1024))
if [[ $avail_gb -lt 10 ]]; then
    echo -e "${RED}[ERROR]${NC} Minimum 10GB disk space required. Available: ${avail_gb}GB"
    exit 1
fi
echo -e "${GREEN}[OK]${NC} Disk: ${avail_gb}GB available"

# ─── Download release ───────────────────────────────────────────────
echo ""
echo -e "${CYAN}[STEP]${NC} Downloading Amira Solo release..."

# Ensure curl is available
if ! command -v curl &>/dev/null; then
    apt-get update -qq && apt-get install -y curl
fi

INSTALL_DIR="$(mktemp -d /tmp/amira-solo-install.XXXXXXXX)"
chmod 700 "$INSTALL_DIR"

if ! curl -fSL --connect-timeout 15 --max-time 1800 --retry 3 --progress-bar -o "${INSTALL_DIR}/release.tar.gz" "$RELEASE_URL"; then
    echo -e "${RED}[ERROR]${NC} Failed to download release from: $RELEASE_URL"
    echo ""
    echo "  Check your internet connection and try again."
    echo "  Or download the release manually: https://amirapanel.com/download"
    exit 1
fi

echo -e "${GREEN}[OK]${NC} Downloaded $(ls -lh "${INSTALL_DIR}/release.tar.gz" | awk '{print $5}')"

# ─── Verify ──────────────────────────────────────────────────────────
# Each published release ships <tarball>.sha256 next to it (scripts/
# publish-solo-release.sh: solo/v<X.Y.Z>/amira-solo-release.tar.gz.sha256,
# solo/latest/VERSION). Refuse to run a tarball that does not match: a
# truncated download or a tampered mirror must never reach `bash install.sh`
# as root. RELEASE_SHA256_URL can be overridden for staging mirrors.
RELEASE_SHA256_URL="${RELEASE_SHA256_URL:-}"
if [[ -z "$RELEASE_SHA256_URL" ]]; then
    latest_version="$(curl -fsSL --connect-timeout 15 --max-time 30 --retry 3 "${RELEASE_URL%/*}/VERSION" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$latest_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        RELEASE_SHA256_URL="${RELEASE_URL%/latest/*}/v${latest_version}/amira-solo-release.tar.gz.sha256"
    fi
fi
if [[ -n "$RELEASE_SHA256_URL" ]] && expected="$(curl -fsSL --connect-timeout 15 --max-time 30 --retry 3 "$RELEASE_SHA256_URL" 2>/dev/null | awk '{print $1}')" && [[ -n "$expected" ]]; then
    actual="$(sha256sum "${INSTALL_DIR}/release.tar.gz" | awk '{print $1}')"
    if [[ "$expected" != "$actual" ]]; then
        echo -e "${RED}[ERROR]${NC} Release checksum mismatch — refusing to install."
        echo "  expected: $expected"
        echo "  got:      $actual"
        echo "  If a new release was published during the download, simply run the installer again."
        exit 1
    fi
    echo -e "${GREEN}[OK]${NC} Checksum verified (${actual:0:16}…)"
else
    # Fail closed: an unverifiable tarball never reaches `bash install.sh`.
    echo -e "${RED}[ERROR]${NC} No published checksum found for this release — refusing to install."
    echo "  Try again in a few minutes; if it persists, contact support."
    rm -rf "$INSTALL_DIR"
    exit 1
fi

# ─── Extract ─────────────────────────────────────────────────────────
echo -e "${CYAN}[STEP]${NC} Extracting release package..."
cd "$INSTALL_DIR"
tar xzf release.tar.gz
rm release.tar.gz

echo -e "${GREEN}[OK]${NC} Extracted to $INSTALL_DIR"

# ─── Run installer ──────────────────────────────────────────────────
echo ""
echo -e "${CYAN}[STEP]${NC} Starting installation..."
echo ""

# Tell the installer where the release files are
export RELEASE_DIR="$INSTALL_DIR"

# Run the main installer
bash "$INSTALL_DIR/installer/install.sh"

# ─── Done ────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}Installation log saved to: ${INSTALL_LOG}${NC}"
echo ""
