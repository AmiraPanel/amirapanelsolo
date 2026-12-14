#!/usr/bin/env bash
# Amira Pro / Amira Solo — root helper: Cloudflare Tunnel (cloudflared) and
# real visitor IPs behind Cloudflare.
#
#   cloudflare-helper.sh install [--only-upgrade]
#                                   cloudflared at the pinned version below
#                                   (.deb from Cloudflare's GitHub release,
#                                   sha256-checked); --only-upgrade does
#                                   nothing where cloudflared is not installed
#   cloudflare-helper.sh set-token  tunnel token on STDIN → root-only
#                                   /etc/amira-cloudflared/token.env, writes
#                                   and (re)starts amira-cloudflared.service
#   cloudflare-helper.sh restart    restart amira-cloudflared
#   cloudflare-helper.sh remove     stop + disable the service, delete the
#                                   unit and the token (the package stays)
#   cloudflare-helper.sh firewall web|panel close|open
#                                   tunnel-only mode: close/open public
#                                   80+443 (web) or the panel ports (panel)
#                                   in ufw. SSH, mail and DNS are never touched.
#   cloudflare-helper.sh real-ip    trusted proxy networks on STDIN (one CIDR
#                                   per line; empty = trust nobody): Pro →
#                                   OpenLiteSpeed server-level
#                                   useIpInProxyHeader + T-suffixed
#                                   accessControl entries; Solo → nginx
#                                   real_ip (CF-Connecting-IP). Reloads the
#                                   web server (never restarts it) and records
#                                   the applied list in
#                                   /etc/amira-cloudflared/real-ip.list.
#
# The panel calls it through exact sudo rules (installer/lib/sudoers.sh,
# installer/solo/lib/sudoers.sh; one per subcommand shape). Secrets never go
# on the command line. Which product it serves is decided by where it is
# installed (/usr/local/lib/amira = Pro, /usr/local/lib/amira-solo = Solo),
# else by what is installed on the server.
set -euo pipefail
umask 022

# ─── Pinned cloudflared ──────────────────────────────────────────────────────
# To move to a new release: download cloudflared-linux-<arch>.deb from
# https://github.com/cloudflare/cloudflared/releases/tag/<version>, compare its
# sha256 with the digest GitHub lists for the asset, record both here and in
# backend/amira-api/src/services/cloudflare_tunnel.rs (PINNED_VERSION) and
# backend/amira-solo (same constant).
CLOUDFLARED_VERSION="2026.10.0"
CLOUDFLARED_SHA256_AMD64="9721287c28f78cb623e77c7b95a63feea87e909054d75666a0ec9eff20e5d548"
CLOUDFLARED_SHA256_ARM64="7e0d76de3858b6396bd234ae26182bee222133398667d2647b90381d00c00e98"

STATE_DIR=/etc/amira-cloudflared
TOKEN_FILE="${STATE_DIR}/token.env"
REAL_IP_LIST="${STATE_DIR}/real-ip.list"
UNIT=amira-cloudflared
UNIT_FILE="/etc/systemd/system/${UNIT}.service"
METRICS=127.0.0.1:20241

OLS_CONF=/usr/local/lsws/conf/httpd_config.conf
NGINX_REALIP=/etc/nginx/conf.d/amira-real-ip.conf

CLEANUP=()
cleanup() { local f; for f in "${CLEANUP[@]}"; do rm -rf -- "$f"; done; }
trap cleanup EXIT

log() { echo "[cloudflare-helper] $*"; }
die() { echo "[cloudflare-helper] $*" >&2; exit 1; }

usage() {
    die "usage: $0 install [--only-upgrade] | set-token | restart | remove | firewall web|panel close|open | real-ip"
}

[[ $EUID -eq 0 ]] || die "run as root"

product() {
    local self
    self="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
    case "$self" in
        /usr/local/lib/amira) echo pro; return ;;
        /usr/local/lib/amira-solo) echo solo; return ;;
    esac
    if [[ -d /opt/amira-solo ]]; then echo solo
    elif [[ -f "$OLS_CONF" ]]; then echo pro
    else die "neither Amira Pro (OpenLiteSpeed) nor Amira Solo found"
    fi
}

# ─── install ─────────────────────────────────────────────────────────────────

installed_version() {   # empty when not installed (dpkg-query fails then)
    { dpkg-query -W -f='${Status} ${Version}' cloudflared 2>/dev/null || true; } | awk '$3=="installed"{print $4}'
}

cmd_install() {
    local mode="${1:-}" installed arch sha tmp deb
    installed="$(installed_version)"
    if [[ -z "$installed" && "$mode" == "--only-upgrade" ]]; then
        log "cloudflared is not installed — nothing to upgrade"
        return 0
    fi
    if [[ "$installed" == "$CLOUDFLARED_VERSION" ]]; then
        log "cloudflared ${installed} (pinned version) already installed"
        return 0
    fi
    arch="$(dpkg --print-architecture)"
    case "$arch" in
        amd64) sha="$CLOUDFLARED_SHA256_AMD64" ;;
        arm64) sha="$CLOUDFLARED_SHA256_ARM64" ;;
        *) die "no pinned cloudflared build for architecture ${arch}" ;;
    esac
    tmp="$(mktemp -d /tmp/amira-cloudflared.XXXXXX)"
    CLEANUP+=("$tmp")
    deb="${tmp}/cloudflared-linux-${arch}.deb"
    if ! curl -fsSL --retry 3 --connect-timeout 20 --max-time 240 -o "$deb" \
        "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${arch}.deb"; then
        die "download of cloudflared ${CLOUDFLARED_VERSION} failed (does the server reach github.com?)"
    fi
    if ! echo "${sha}  ${deb}" | sha256sum -c --status -; then
        die "checksum mismatch for cloudflared ${CLOUDFLARED_VERSION} (expected ${sha}) — not installed"
    fi
    if [[ "$(dpkg-deb -f "$deb" Package)" != cloudflared ]]; then
        die "the download is not the cloudflared package — not installed"
    fi
    DEBIAN_FRONTEND=noninteractive dpkg -i "$deb" >/dev/null || die "dpkg could not install cloudflared ${CLOUDFLARED_VERSION}"
    log "cloudflared ${CLOUDFLARED_VERSION} installed${installed:+ (was ${installed})} (sha256 verified)"
    if systemctl is-active --quiet "$UNIT"; then
        systemctl restart "$UNIT" || true
    fi
}

# ─── set-token / restart / remove ────────────────────────────────────────────

write_unit() {
    cat > "${UNIT_FILE}.new" <<EOF
# Amira Panel — Cloudflare Tunnel connector. Written by cloudflare-helper.sh
# (Cloudflare page → Tunnel); edits here are overwritten. The tunnel token is
# in ${TOKEN_FILE} (root only); the ingress rules live in Cloudflare.
[Unit]
Description=Cloudflare Tunnel connector (Amira Panel)
Documentation=https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
EnvironmentFile=${TOKEN_FILE}
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate --metrics ${METRICS} run
Restart=on-failure
RestartSec=5s
TimeoutStartSec=0
DynamicUser=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${UNIT_FILE}.new"
    mv -f "${UNIT_FILE}.new" "$UNIT_FILE"
}

wait_ready() {
    local i
    for i in $(seq 1 20); do
        if curl -fsS --max-time 2 "http://${METRICS}/ready" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

cmd_set_token() {
    [[ -x /usr/bin/cloudflared ]] || die "cloudflared is not installed (run: $0 install)"
    local token
    token="$(head -c 8193 | tr -d '\r\n[:space:]')"
    [[ ${#token} -ge 20 && ${#token} -le 8192 ]] || die "no tunnel token on standard input"
    [[ "$token" =~ ^[A-Za-z0-9_=+/.-]+$ ]] || die "the tunnel token has unexpected characters"
    install -d -o root -g root -m 0755 "$STATE_DIR"
    ( umask 077; printf 'TUNNEL_TOKEN=%s\n' "$token" > "${TOKEN_FILE}.new" )
    chown root:root "${TOKEN_FILE}.new"
    chmod 0600 "${TOKEN_FILE}.new"
    mv -f "${TOKEN_FILE}.new" "$TOKEN_FILE"
    write_unit
    systemctl daemon-reload
    systemctl enable "$UNIT" >/dev/null 2>&1 || true
    systemctl restart "$UNIT" || true
    if wait_ready; then
        log "amira-cloudflared is connected to Cloudflare"
    elif systemctl is-active --quiet "$UNIT"; then
        log "amira-cloudflared is running; it has not reported a Cloudflare connection yet (outbound TCP/UDP 7844 must be allowed)"
    else
        local why
        why="$(journalctl -u "$UNIT" -n 30 --no-pager -o cat 2>/dev/null \
            | grep -v -E "^(${UNIT}\.service|Started|Starting|Stopped|Failed to start|See 'cloudflared)" | tail -1)"
        # A token cloudflared refuses would only restart-loop: stop it here.
        systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
        die "amira-cloudflared did not start: ${why:-see journalctl -u ${UNIT}}"
    fi
}

cmd_restart() {
    [[ -f "$UNIT_FILE" ]] || die "the tunnel service is not set up"
    systemctl restart "$UNIT"
    wait_ready || log "restarted; no Cloudflare connection reported yet"
}

cmd_remove() {
    if [[ -f "$UNIT_FILE" ]]; then
        systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
        rm -f "$UNIT_FILE"
        systemctl daemon-reload
        systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
    fi
    rm -f "$TOKEN_FILE" "${TOKEN_FILE}.new"
    log "amira-cloudflared stopped and removed (cloudflared itself stays installed)"
}

# ─── firewall (tunnel-only mode) ─────────────────────────────────────────────

ufw_rule_present() {   # <port/proto>: an ALLOW rule from Anywhere
    ufw status 2>/dev/null | awk -v p="$1" '$1==p && $2=="ALLOW" && $3=="Anywhere"{f=1} END{exit !f}'
}

cmd_firewall() {
    local what="$1" action="$2" spec comment
    command -v ufw >/dev/null 2>&1 || die "ufw is not installed"
    ufw status 2>/dev/null | grep -q "^Status: active" || die "the firewall (ufw) is off: turn it on first (Security → Firewall)"
    local -a ports
    case "$what:$(product)" in
        web:*) ports=("80/tcp:HTTP" "443/tcp:HTTPS") ;;
        panel:pro) ports=("3083/tcp:Amira Panel" "11000/tcp:Code editor") ;;
        panel:solo) ports=("3080/tcp:Amira Solo Panel" "11000:11999/tcp:Code-Server Sessions") ;;
    esac
    for entry in "${ports[@]}"; do
        spec="${entry%%:*}"
        comment="${entry#*:}"
        if [[ "$action" == close ]]; then
            ufw delete allow "$spec" >/dev/null 2>&1 || true
            # A UDP 443 rule (HTTP/3) is closed with HTTPS.
            if [[ "$spec" == 443/tcp ]]; then ufw delete allow 443/udp >/dev/null 2>&1 || true; fi
            ufw_rule_present "$spec" && die "port ${spec} is still open in ufw"
        else
            ufw allow "$spec" comment "$comment" >/dev/null
        fi
    done
    local done=closed
    [[ "$action" == open ]] && done=opened
    log "${what} ports ${done}: $(printf '%s ' "${ports[@]%%:*}")"
}

# ─── real-ip ─────────────────────────────────────────────────────────────────

# STDIN → normalised CIDRs, one per line (exits non-zero on anything else).
read_cidrs() {
    /usr/bin/python3 -I -c '
import ipaddress, sys
out = []
lines = [l.strip() for l in sys.stdin.read(65536).splitlines() if l.strip() and not l.strip().startswith("#")]
if len(lines) > 300:
    sys.exit("too many networks")
for l in lines:
    try:
        n = ipaddress.ip_network(l, strict=True)
    except ValueError as e:
        sys.exit("not a network: %r (%s)" % (l, e))
    if n.prefixlen < (8 if n.version == 4 else 16) and not n.is_loopback:
        sys.exit("refusing to trust %s: far too broad" % n)
    if str(n) not in out:
        out.append(str(n))
print("\n".join(out))
'
}

apply_ols() {   # list file
    local list="$1" backup entries=""
    [[ -f "$OLS_CONF" ]] || die "OpenLiteSpeed configuration not found"
    backup="$(mktemp /tmp/amira-httpd_config.XXXXXX)"
    cp -a "$OLS_CONF" "$backup"
    while IFS= read -r cidr; do
        [[ -n "$cidr" ]] && entries+=", ${cidr}T"
    done < "$list"
    /usr/bin/python3 -I - "$OLS_CONF" "$entries" <<'PY'
import re, sys
path, entries = sys.argv[1], sys.argv[2]
src = open(path, encoding="utf-8").read()
lines = src.split("\n")
# 1. useIpInProxyHeader at server level (outside any block).
want = "useIpInProxyHeader               %s" % ("2" if entries else "0")
def step(l):
    s = l.strip()
    return 1 if s.endswith("{") else (-1 if s == "}" else 0)
depth, found = 0, False
for i, l in enumerate(lines):
    s = l.strip()
    if depth == 0 and re.match(r"^useIpInProxyHeader\s", s):
        lines[i] = want
        found = True
    depth += step(l)
if not found:
    for i, l in enumerate(lines):
        if re.match(r"^showVersionNumber\s", l.strip()) or re.match(r"^serverName\b", l.strip()):
            lines.insert(i + 1, want)
            found = True
            break
if not found:
    lines.insert(0, want)
# 2. The server-level accessControl block: keep the non-trusted entries,
#    replace the trusted (T-suffixed) ones.
depth, start = 0, None
for i, l in enumerate(lines):
    if depth == 0 and re.match(r"^accessControl\s*\{", l.strip()):
        start = i
        break
    depth += step(l)
if start is None:
    lines += ["accessControl{", "\tallow                                   ALL" + entries, "\tdeny", "}"]
else:
    end = start
    while end < len(lines) and lines[end].strip() != "}":
        end += 1
    allow_idx = None
    for j in range(start + 1, end):
        if re.match(r"^\s*allow\b", lines[j]):
            allow_idx = j
            break
    keep = ["ALL"]
    if allow_idx is not None:
        value = lines[allow_idx].strip()[len("allow"):].strip()
        keep = [e.strip() for e in value.split(",") if e.strip() and not e.strip().endswith("T")] or ["ALL"]
    new_allow = "\tallow                                   " + ", ".join(keep) + entries
    if allow_idx is None:
        lines.insert(start + 1, new_allow)
    else:
        lines[allow_idx] = new_allow
open(path + ".amira-new", "w", encoding="utf-8").write("\n".join(lines))
PY
    chown --reference="$OLS_CONF" "${OLS_CONF}.amira-new"
    chmod --reference="$OLS_CONF" "${OLS_CONF}.amira-new"
    mv -f "${OLS_CONF}.amira-new" "$OLS_CONF"
    # A graceful reload (no listener changes here); never a restart.
    if ! systemctl reload lsws >/dev/null 2>&1 || { sleep 3; ! systemctl is-active --quiet lsws; }; then
        cp -a "$backup" "$OLS_CONF"
        systemctl reload lsws >/dev/null 2>&1 || true
        rm -f "$backup"
        die "OpenLiteSpeed did not accept the trusted proxy list; previous configuration restored"
    fi
    rm -f "$backup"
}

apply_nginx() {   # list file
    local list="$1" backup=""
    [[ -d /etc/nginx/conf.d ]] || die "nginx is not installed"
    if [[ -f "$NGINX_REALIP" ]]; then
        backup="$(mktemp /tmp/amira-real-ip.XXXXXX)"
        cp -a "$NGINX_REALIP" "$backup"
    fi
    {
        echo "# Amira Solo — real visitor IPs behind Cloudflare (proxied DNS and Tunnel)."
        echo "# Written by cloudflare-helper.sh real-ip (Cloudflare page); edits here are overwritten."
        echo "# CF-Connecting-IP is believed only from these networks: Cloudflare's published"
        echo "# ranges, and 127.0.0.1/::1 (cloudflared) while a tunnel is set up."
        if grep -q . "$list"; then
            while IFS= read -r cidr; do
                [[ -n "$cidr" ]] && echo "set_real_ip_from ${cidr};"
            done < "$list"
            echo "real_ip_header CF-Connecting-IP;"
            echo "real_ip_recursive off;"
        fi
    } > "${NGINX_REALIP}.new"
    chmod 0644 "${NGINX_REALIP}.new"
    mv -f "${NGINX_REALIP}.new" "$NGINX_REALIP"
    if ! nginx -t >/dev/null 2>&1; then
        if [[ -n "$backup" ]]; then cp -a "$backup" "$NGINX_REALIP"; else rm -f "$NGINX_REALIP"; fi
        rm -f "$backup"
        die "nginx rejected the trusted proxy list ($(nginx -t 2>&1 | grep -m1 emerg || true)); previous configuration restored"
    fi
    rm -f "$backup"
    # MiraServe serves the sites and Nginx is stopped (a switch back to Nginx
    # prepares its files): nginx reads the file when it starts. Anywhere
    # else (every Nginx server): reloaded, and a reload that fails fails.
    if [[ -e /etc/miraserve/active ]] && ! systemctl is-active --quiet nginx; then
        return 0
    fi
    systemctl reload nginx
}

cmd_real_ip() {
    local tmp
    tmp="$(mktemp /tmp/amira-real-ip-list.XXXXXX)"
    CLEANUP+=("$tmp")
    read_cidrs > "$tmp" || die "the trusted network list was refused"
    case "$(product)" in
        pro) apply_ols "$tmp" ;;
        solo) apply_nginx "$tmp" ;;
    esac
    install -d -o root -g root -m 0755 "$STATE_DIR"
    {
        echo "# Networks the web server trusts for CF-Connecting-IP (cloudflare-helper.sh real-ip)."
        cat "$tmp"
    } > "${REAL_IP_LIST}.new"
    chmod 0644 "${REAL_IP_LIST}.new"
    mv -f "${REAL_IP_LIST}.new" "$REAL_IP_LIST"
    log "web server trusts $(grep -c . "$tmp" || true) proxy network(s) for visitor addresses"
}

# ─── dispatch ────────────────────────────────────────────────────────────────

case "${1:-}" in
    install)
        [[ $# -eq 1 || ( $# -eq 2 && "$2" == --only-upgrade ) ]] || usage
        cmd_install "${2:-}" ;;
    set-token)
        [[ $# -eq 1 ]] || usage
        cmd_set_token ;;
    restart)
        [[ $# -eq 1 ]] || usage
        cmd_restart ;;
    remove)
        [[ $# -eq 1 ]] || usage
        cmd_remove ;;
    firewall)
        [[ $# -eq 3 && ( "$2" == web || "$2" == panel ) && ( "$3" == close || "$3" == open ) ]] || usage
        cmd_firewall "$2" "$3" ;;
    real-ip)
        [[ $# -eq 1 ]] || usage
        cmd_real_ip ;;
    *) usage ;;
esac
