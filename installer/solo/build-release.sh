#!/usr/bin/env bash
# Amira Solo — Build release tarball
#
# Creates a self-contained tarball with:
#   - Pre-compiled amira-solo binary (release build)
#   - Pre-built frontend (SvelteKit)
#   - SQL migrations
#   - Installer scripts
#
# Usage: bash build-release.sh [--skip-build] (--with-miraserve /path/to/miraserve | --nginx-only)
#
# Output: /tmp/amira-solo-release.tar.gz, or $AMIRA_RELEASE_OUT when set
# (scripts/publish-solo-release.sh passes a file in its own private folder).
#
# Since 1.29.0 MiraServe, our own memory-safe web server, is the default web
# server of a new install (Nginx remains available: AMIRA_SOLO_WEB_SERVER=nginx
# at install time, and `amira-solo-switch-webserver` both ways). A release
# tarball therefore carries the MiraServe binary (miraserve/miraserve):
# --with-miraserve names it, and the build refuses to run without it.
# --nginx-only builds a tarball without MiraServe on purpose (for example the
# Community edition); the installer then installs Nginx.
# (docs/MIRASERVE.md)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
# Private staging (mktemp -d, 0700), not a fixed name in /tmp; removed on
# exit.
RELEASE_DIR="$(mktemp -d /tmp/amira-solo-release.XXXXXXXX)"
trap 'rm -rf "$RELEASE_DIR" "$RELEASE_DIR.tar.gz"' EXIT
TARBALL="${AMIRA_RELEASE_OUT:-/tmp/amira-solo-release.tar.gz}"
SKIP_BUILD=""
MIRASERVE_BINARY=""
NGINX_ONLY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build) SKIP_BUILD="--skip-build"; shift ;;
        --with-miraserve)
            MIRASERVE_BINARY="${2:-}"
            if [[ -z "$MIRASERVE_BINARY" || ! -x "$MIRASERVE_BINARY" ]]; then
                echo "ERROR: --with-miraserve needs the path of an executable miraserve binary." >&2
                exit 1
            fi
            shift 2 ;;
        --nginx-only) NGINX_ONLY=1; shift ;;
        *) echo "ERROR: unknown option $1 (usage: build-release.sh [--skip-build] (--with-miraserve <binary> | --nginx-only))" >&2; exit 1 ;;
    esac
done
if [[ -n "$MIRASERVE_BINARY" && "$NGINX_ONLY" == 1 ]]; then
    echo "ERROR: --with-miraserve and --nginx-only exclude each other." >&2
    exit 1
fi
if [[ -z "$MIRASERVE_BINARY" && "$NGINX_ONLY" != 1 ]]; then
    echo "ERROR: a release tarball carries MiraServe, the default web server since 1.29.0." >&2
    echo "       Pass --with-miraserve /path/to/miraserve, or --nginx-only for a tarball" >&2
    echo "       without it (installs then use Nginx)." >&2
    exit 1
fi
# The MiraServe this release ships: 0.1.14. The panel uses its address lists
# (`deny-list`, the IP blocklists and Bot Protection's address rules of every
# site) and labelled rewrite rules (Bot Protection's User-Agent, Referer and
# path rules) when `miraserve version` lists `deny-list`. The features 0.1.14
# adds (security-log, security-mode, allow-list, server-rate-limit,
# rate-limit-deny-field) are accepted in the probe but not used yet; the log
# readers accept the `detect="…"` key its log lines may carry. Solo still
# writes the default unit and does not turn the file cache on. The released
# binary of the public tag v0.1.14 (684724a1), taken unchanged from the
# x86_64-unknown-linux-gnu archive of the release (archive sha256
# 68496b6ecda8c2e94f34db2cf7aa7c24efb830f1fc26d5222b77b546c3ad7b17); the
# source is public: https://github.com/MiraServe/miraserve (Apache-2.0 OR
# MIT); binaries and checksums:
# https://github.com/MiraServe/miraserve/releases/tag/v0.1.14.
# Another binary is refused unless AMIRA_MIRASERVE_ANY=1 (test builds only).
MIRASERVE_EXPECTED_VERSION="0.1.14"
MIRASERVE_EXPECTED_SHA256="ddb1a8ad6874c992a591d5d3a90d75622470074e9c2676139bb2af4a8038b0d0"
# MiraServe's licence texts and third-party notices travel with its binary
# (we distribute it): they must lie next to the binary given to
# --with-miraserve, with these checksums (LICENSE-APACHE and LICENSE-MIT from
# the release archive, THIRD-PARTY-LICENSES.md from the release, the same file
# as in the v0.1.14 source; LICENSE-h2-MIT is vendor/h2/LICENSE of that source).
MIRASERVE_NOTICES=(
    "LICENSE-APACHE:dfc2e6898debe049189e58e60e4c589b0fda58ea15ffc40f6c8f8ade9e6038e4"
    "LICENSE-MIT:4c46c2b4ad3f7a61862f7c6d1d8538802817fca54be01c3aed562d50ca0eacb2"
    "LICENSE-h2-MIT:b21623012e6c453d944b0342c515b631cfcbf30704c2621b291526b69c10724d"
    "THIRD-PARTY-LICENSES.md:3633634fa575dd0744502af287dd36e1bba4e83c30044e0d3ff192f126a39656"
)
MIRASERVE_SOURCE_URL="https://github.com/MiraServe/miraserve"
MIRASERVE_DOWNLOAD_URL="https://github.com/MiraServe/miraserve/releases/tag/v${MIRASERVE_EXPECTED_VERSION}"
if [[ -n "$MIRASERVE_BINARY" ]]; then
    ms_dir="$(dirname "$MIRASERVE_BINARY")"
    for entry in "${MIRASERVE_NOTICES[@]}"; do
        ms_file="${entry%%:*}"; ms_want="${entry#*:}"
        if [[ ! -f "$ms_dir/$ms_file" ]]; then
            echo "ERROR: $ms_dir/$ms_file is missing: MiraServe's licence files must lie next to its binary." >&2
            exit 1
        fi
        if [[ "${AMIRA_MIRASERVE_ANY:-0}" != 1 && "$(sha256sum "$ms_dir/$ms_file" | awk '{print $1}')" != "$ms_want" ]]; then
            echo "ERROR: $ms_dir/$ms_file is not the file of MiraServe ${MIRASERVE_EXPECTED_VERSION} (sha256 differs)." >&2
            exit 1
        fi
    done
fi
if [[ -n "$MIRASERVE_BINARY" && "${AMIRA_MIRASERVE_ANY:-0}" != 1 ]]; then
    ms_version="$("$MIRASERVE_BINARY" --version 2>/dev/null | head -1)"
    ms_sha="$(sha256sum "$MIRASERVE_BINARY" | awk '{print $1}')"
    if [[ "$ms_version" != "miraserve ${MIRASERVE_EXPECTED_VERSION}" || "$ms_sha" != "$MIRASERVE_EXPECTED_SHA256" ]]; then
        echo "ERROR: $MIRASERVE_BINARY is '${ms_version:-?}' sha256 ${ms_sha}; this release ships miraserve ${MIRASERVE_EXPECTED_VERSION} sha256 ${MIRASERVE_EXPECTED_SHA256} (set AMIRA_MIRASERVE_ANY=1 for a test build)." >&2
        exit 1
    fi
fi

echo "=== Amira Solo Release Builder ==="
echo ""

# ─── Build backend ───────────────────────────────────────────────────
if [[ "$SKIP_BUILD" != "--skip-build" ]]; then
    echo "[1/4] Building backend (release mode)..."
    cd "$PROJECT_DIR/backend"
    cargo build --release --bin amira-solo
    echo "      Backend built: $(ls -lh target/release/amira-solo | awk '{print $5}')"

    echo "[2/4] Building frontend..."
    cd "$PROJECT_DIR/frontends/solo"
    npm install --silent
    npm run build
    echo "      Frontend built"
else
    echo "[1/4] Skipping backend build (--skip-build)"
    echo "[2/4] Skipping frontend build (--skip-build)"
fi

# ─── Assemble release ───────────────────────────────────────────────
echo "[3/4] Assembling release package..."

# The tarball root keeps 0755 (mktemp makes 0700).
chmod 755 "$RELEASE_DIR"
mkdir -p "$RELEASE_DIR"/{bin,frontend,migrations,installer/lib}

# Binary
cp "$PROJECT_DIR/backend/target/release/amira-solo" "$RELEASE_DIR/bin/"
# The version the installer/upgrader record in /opt/amira-solo/VERSION.
grep -m1 '^version = ' "$PROJECT_DIR/backend/amira-solo/Cargo.toml" | cut -d'"' -f2 > "$RELEASE_DIR/VERSION"
# The binary must say the version the tarball records: a stale or
# hand-labelled build, or a release built with --skip-build from an older
# target/, is refused here.
BIN_VERSION="$("$RELEASE_DIR/bin/amira-solo" --version 2>/dev/null | awk 'NR == 1 { print $2 }' || true)"
if [[ "$BIN_VERSION" != "$(cat "$RELEASE_DIR/VERSION")" ]]; then
    echo "ERROR: backend/target/release/amira-solo reports '${BIN_VERSION:-nothing}', the release is $(cat "$RELEASE_DIR/VERSION") (Cargo.toml): rebuild, do not pack a stale binary." >&2
    exit 1
fi

# The newest glibc the package's programs need (objdump -T of both), in
# GLIBC next to VERSION; refused above SOLO_MAX_GLIBC (lib/release_platform.sh)
# so a toolchain change cannot raise it silently (1.30.0: the programs need
# 2.39 and do not start on Ubuntu 22.04).
# shellcheck source=installer/solo/lib/release_platform.sh
source "$SCRIPT_DIR/lib/release_platform.sh"
command -v objdump >/dev/null || { echo "ERROR: objdump is needed to record the glibc the programs need (apt install binutils)." >&2; exit 1; }
GLIBC_BINARIES=("$RELEASE_DIR/bin/amira-solo")
[[ -n "$MIRASERVE_BINARY" ]] && GLIBC_BINARIES+=("$MIRASERVE_BINARY")
NEED_GLIBC="$(objdump -T "${GLIBC_BINARIES[@]}" 2>/dev/null | solo_glibc_needed)"
if [[ -z "$NEED_GLIBC" ]]; then
    echo "ERROR: could not read the glibc the programs need (objdump -T ${GLIBC_BINARIES[*]})." >&2
    exit 1
fi
if ! solo_version_le "$NEED_GLIBC" "$SOLO_MAX_GLIBC"; then
    echo "ERROR: the programs need glibc ${NEED_GLIBC}, newer than ${SOLO_MAX_GLIBC} (SOLO_MAX_GLIBC in installer/solo/lib/release_platform.sh): the package would not start on Ubuntu 24.04." >&2
    exit 1
fi
echo "$NEED_GLIBC" > "$RELEASE_DIR/GLIBC"
echo "      The programs need glibc ${NEED_GLIBC} (at most ${SOLO_MAX_GLIBC})"

# Frontend
cp -r "$PROJECT_DIR/frontends/solo/build/"* "$RELEASE_DIR/frontend/"

# Migrations
cp "$PROJECT_DIR/backend/amira-solo/migrations/"*.sql "$RELEASE_DIR/migrations/"

# Installer scripts
cp "$SCRIPT_DIR/install.sh" "$RELEASE_DIR/installer/"
cp "$SCRIPT_DIR/uninstall.sh" "$RELEASE_DIR/installer/" 2>/dev/null || true
cp "$SCRIPT_DIR/upgrade.sh" "$RELEASE_DIR/installer/" 2>/dev/null || true
# switch-webserver.sh: Nginx ⇄ MiraServe on an installed panel (installed as
# amira-solo-switch-webserver; harmless on a box that never switches).
cp "$SCRIPT_DIR/switch-webserver.sh" "$RELEASE_DIR/installer/" 2>/dev/null || true
# switch-webserver-job.sh: what the panel's Server -> Web Server page and the
# web_server_switch MCP tool run (sudo, two exact rules) to start that switch
# outside the panel's own service; installed by lib/sudoers.sh as
# /usr/local/sbin/amira-solo-switch-webserver-job.
cp "$SCRIPT_DIR/switch-webserver-job.sh" "$RELEASE_DIR/installer/"
cp "$SCRIPT_DIR/lib/"*.sh "$RELEASE_DIR/installer/lib/"
# Python helpers next to the libraries: miraserve-cert.py (MiraServe's
# certificate copies, installed by lib/miraserve.sh) and safe-fs.py (root
# file operations in the panel user's folders without following links:
# lib/setup.sh, lib/nginx.sh, lib/miraserve.sh, the switch script) and
# panel-db.py (the panel database's address, as the panel reads it: the
# installer and the switch script; upgrade.sh carries its own copy).
cp "$SCRIPT_DIR/lib/"*.py "$RELEASE_DIR/installer/lib/"
# SQL files the installer applies after the migrations, when there are any
# (the Community tree has none).
compgen -G "$SCRIPT_DIR/lib/*.sql" >/dev/null && cp "$SCRIPT_DIR/lib/"*.sql "$RELEASE_DIR/installer/lib/"
for f in miraserve-cert.py safe-fs.py panel-db.py; do
    [[ -f "$RELEASE_DIR/installer/lib/$f" ]] || { echo "ERROR: installer/lib/$f missing from the release staging dir." >&2; exit 1; }
done
# cloudflare-helper.sh: root helper shared with Amira Pro (lib/sudoers.sh
# installs it from installer/ next to installer/lib/) behind the Cloudflare
# Zero Trust page — Tunnel (cloudflared, pinned + sha256) and real visitor IPs.
cp "$PROJECT_DIR/installer/cloudflare-helper.sh" "$RELEASE_DIR/installer/"
# security-checkup.sh (Security Checkup: sshd probes and fixes) and
# outbound-monitor.sh (Bot Protection → Outgoing, nftables): root helpers
# shared with Amira Pro, installed by lib/sudoers.sh the same way.
# Bot Protection is Solo Full: the Community tree (no `full` feature in
# amira-solo's Cargo.toml) has no outbound-monitor.sh.
SOLO_FULL_TREE=0
grep -q '^full = ' "$PROJECT_DIR/backend/amira-solo/Cargo.toml" && SOLO_FULL_TREE=1
cp "$PROJECT_DIR/installer/security-checkup.sh" "$RELEASE_DIR/installer/"
if [[ "$SOLO_FULL_TREE" == 1 ]]; then
    cp "$PROJECT_DIR/installer/outbound-monitor.sh" "$RELEASE_DIR/installer/"
fi
# os-updates.sh (Server → OS Updates: automatic security updates and the
# maintenance window): root helper shared with Amira Pro, installed the same way.
cp "$PROJECT_DIR/installer/os-updates.sh" "$RELEASE_DIR/installer/"
# guard-kill.sh (AI Security Guard root helper: process probe/kill, site-user
# crontabs, mail session kick, server persistence) and guard-worker-net.sh
# (the AI worker's outbound firewall): shared with Amira Pro, installed by
# lib/sudoers.sh into /usr/local/lib/amira-solo (Solo Full uses them).
# The Community source tree (scripts/export-solo-community.sh) has no Solo
# Full code and no `full` feature, and these two helpers are not in it: its
# package goes without them (lib/sudoers.sh then skips the guard worker).
if [[ "$SOLO_FULL_TREE" == 1 ]]; then
    cp "$PROJECT_DIR/installer/guard-kill.sh" "$RELEASE_DIR/installer/"
    cp "$PROJECT_DIR/installer/guard-worker-net.sh" "$RELEASE_DIR/installer/"
fi
# pinned_tools.sh: code-server and WP-CLI at the pinned, checksum-verified
# versions shared with Amira Pro (lib/tools.sh sources it).
cp "$PROJECT_DIR/installer/lib/pinned_tools.sh" "$RELEASE_DIR/installer/lib/"

# lib/sudoers.sh is load-bearing for REMOTE upgrades: upgrade.sh's
# refresh_sudoers() falls back to ${EXTRACT_DIR}/installer/lib/sudoers.sh when
# there is no installer tree on the box, and without it an upgraded host keeps
# last release's /etc/sudoers.d/amira-solo and last release's root helpers while
# running this release's binary. The glob above already picks it up — this is a
# guard so a future refactor of that line cannot silently drop it.
if [[ ! -f "$RELEASE_DIR/installer/lib/sudoers.sh" ]]; then
    echo "ERROR: installer/lib/sudoers.sh missing from the release staging dir." >&2
    echo "       Remote upgrades would not refresh sudoers rules or root helpers." >&2
    exit 1
fi

# MiraServe binary (lib/miraserve.sh installs it on a new install, the
# default, or when AMIRA_SOLO_WEB_SERVER=miraserve; the switch script uses it).
if [[ -n "$MIRASERVE_BINARY" ]]; then
    mkdir -p "$RELEASE_DIR/miraserve"
    install -m 0755 "$MIRASERVE_BINARY" "$RELEASE_DIR/miraserve/miraserve"
    "$MIRASERVE_BINARY" version > "$RELEASE_DIR/miraserve/VERSION" 2>/dev/null || true
    sha256sum "$RELEASE_DIR/miraserve/miraserve" | awk '{print $1}' > "$RELEASE_DIR/miraserve/SHA256"
    for entry in "${MIRASERVE_NOTICES[@]}"; do
        install -m 0644 "$(dirname "$MIRASERVE_BINARY")/${entry%%:*}" "$RELEASE_DIR/miraserve/${entry%%:*}"
    done
    cat > "$RELEASE_DIR/miraserve/SOURCE" <<MSSRC
MiraServe ${MIRASERVE_EXPECTED_VERSION}, the web server in this folder, is free software under
Apache-2.0 OR MIT (LICENSE-APACHE, LICENSE-MIT). Third-party notices:
THIRD-PARTY-LICENSES.md and LICENSE-h2-MIT.
Source: ${MIRASERVE_SOURCE_URL} (MiraServe ${MIRASERVE_EXPECTED_VERSION}); binaries and checksums: ${MIRASERVE_DOWNLOAD_URL}
This binary is the released one, unchanged: miraserve from
miraserve-v${MIRASERVE_EXPECTED_VERSION}-x86_64-unknown-linux-gnu.tar.gz, sha256 ${MIRASERVE_EXPECTED_SHA256}.
MSSRC
    echo "      MiraServe binary added: $(head -1 "$RELEASE_DIR/miraserve/VERSION") sha256 $(cat "$RELEASE_DIR/miraserve/SHA256")"
fi

# Config example
if [[ -f "$PROJECT_DIR/config/solo.toml.example" ]]; then
    cp "$PROJECT_DIR/config/solo.toml.example" "$RELEASE_DIR/"
fi

# Marker file so installer knows it's running from a release tarball
cat > "$RELEASE_DIR/.release" <<EOF
version=$(date +%Y%m%d)
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

# ─── Create tarball ──────────────────────────────────────────────────
echo "[4/4] Creating tarball..."
cd /tmp
# Written beside the private staging folder, then renamed into place (mv
# replaces a link instead of writing through it).
# Root's files in the archive: the upgrade takes its root helpers only from
# files root owns.
tar czf "$RELEASE_DIR.tar.gz" --owner=0 --group=0 --numeric-owner --mode=go-w -C "$RELEASE_DIR" .
mv -f -- "$RELEASE_DIR.tar.gz" "$TARBALL"

echo ""
echo "=== Release tarball created ==="
echo "  File: $TARBALL"
echo "  Size: $(ls -lh "$TARBALL" | awk '{print $5}')"
echo ""
echo "Upload to your server:"
# Unpacked into a new root-only folder, never into /tmp itself, so root owns
# every folder install.sh and the programs run from.
echo "  scp $TARBALL root@your-server:/root/"
echo "  ssh root@your-server 'd=\$(mktemp -d /root/amira-solo-release.XXXXXX) && tar xzf /root/amira-solo-release.tar.gz -C \"\$d\" && bash \"\$d/installer/install.sh\"'"
if [[ -n "$MIRASERVE_BINARY" ]]; then
    echo ""
    echo "Web server: MiraServe (the default). For Nginx instead:"
    echo "  ssh root@your-server 'd=\$(mktemp -d /root/amira-solo-release.XXXXXX) && tar xzf /root/amira-solo-release.tar.gz -C \"\$d\" && AMIRA_SOLO_WEB_SERVER=nginx bash \"\$d/installer/install.sh\"'"
else
    echo ""
    echo "Web server: Nginx (--nginx-only: this tarball has no MiraServe)."
fi
