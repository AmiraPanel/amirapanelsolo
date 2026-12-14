#!/usr/bin/env bash
# Amira Solo — MiraServe, our own memory-safe web server
#
# Since 1.29.0 the default web server of a new install (install.sh sets
# AMIRA_SOLO_WEB_SERVER=miraserve when it is not set and the release carries
# the binary); AMIRA_SOLO_WEB_SERVER=nginx installs Nginx instead, and the
# switch script moves an installed panel either way. upgrade.sh uses
# miraserve_install_switch_script and the binary checks (miraserve_step).
# Details: docs/MIRASERVE.md.
#
# MiraServe is separate free software (Apache-2.0 OR MIT,
# https://github.com/MiraServe/miraserve). The binary comes from:
#   <release tarball>/miraserve/miraserve       (build-release.sh --with-miraserve), or
#   AMIRA_MIRASERVE_BIN=/path/to/miraserve      a binary you built or downloaded
#
# What this sets up:
#   /usr/local/bin/miraserve                    the binary (root:root 0755)
#   user + group `miraserve`                    unprivileged; member of www-data
#                                               so it can use the PHP-FPM sockets
#   /etc/miraserve/conf/                        amira:miraserve 2750 — the panel
#                                               writes the one KDL file here,
#                                               MiraServe only reads it
#   /etc/systemd/system/miraserve.service       from `miraserve service generate`
#   /etc/systemd/system/miraserve.service.d/amira-solo.conf
#   /etc/sudoers.d/amira-solo-miraserve         check (one file) + reload as `miraserve`, certificate helper
#   /usr/local/lib/amira-solo/miraserve-cert    root helper: copies a certificate + key
#   /var/lib/amira-solo-certs/<site>/           the copies MiraServe reads (root:miraserve)
#   /var/log/miraserve/miraserve.log            MiraServe's own log   } rotated by MiraServe:
#   /var/log/miraserve/access.log               one line per request  } 50 MB, 5 old files
#   /var/log/miraserve-sites/<domain>.access.log written by the panel, per site
#                                                (never /var/log/nginx: root's
#                                                nginx -t opens files there)
#   /opt/amira-solo/miraserve/                  the panel's site records
#   /opt/amira-solo/web/suspended/index.html    page of a suspended account
#   /opt/amira-solo/acme-webroot/               HTTP-01 webroot (see below)
#   [web] in solo.toml                          server = "miraserve"
# Nginx is not installed; if it is present it is stopped and disabled.

MIRASERVE_BIN_DEST="/usr/local/bin/miraserve"
# The licence and source notices of the installed binary (root:root 0644).
MIRASERVE_DOC_DIR="/usr/share/doc/miraserve"
MIRASERVE_NOTICES=(LICENSE-APACHE LICENSE-MIT LICENSE-h2-MIT THIRD-PARTY-LICENSES.md SOURCE)
MIRASERVE_USER="miraserve"
MIRASERVE_CONF_DIR="/etc/miraserve/conf"
MIRASERVE_CONF="${MIRASERVE_CONF_DIR}/miraserve.kdl"
# "MiraServe may run": the unit's ConditionPathExists (see the drop-in).
MIRASERVE_ACTIVE_MARKER="/etc/miraserve/active"
MIRASERVE_PID="/run/miraserve/miraserve.pid"
MIRASERVE_SUDOERS="/etc/sudoers.d/amira-solo-miraserve"
# Root's file operations in folders the panel user can write go through
# this (no link is ever followed).
MIRASERVE_SAFE_FS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe-fs.py"
safe_fs() { /usr/bin/python3 -I "$MIRASERVE_SAFE_FS" "$@"; }
# safe_mkdirs <owner:group> <mode> <folder>…
safe_mkdirs() {
    local owner="$1" mode="$2" d; shift 2
    for d in "$@"; do safe_fs mkdir "$d" "$owner" "$mode" || return 1; done
}
MIRASERVE_LOG_DIR="/var/log/miraserve"
MIRASERVE_LOG="${MIRASERVE_LOG_DIR}/miraserve.log"
MIRASERVE_ACCESS_LOG="${MIRASERVE_LOG_DIR}/access.log"
# MiraServe rotates both files itself (it holds the folder open; under
# Landlock nothing else could): at this size, keeping this many old files.
MIRASERVE_LOG_MAX_BYTES=52428800
MIRASERVE_LOG_KEEP=5
MIRASERVE_CERT_HELPER="/usr/local/lib/amira-solo/miraserve-cert"
MIRASERVE_CERT_DIR="/var/lib/amira-solo-certs"
MIRASERVE_CANDIDATE="${MIRASERVE_CONF_DIR}/candidate.kdl"

# The names the panel answers on before the setup wizard gives it a hostname:
# every global IPv4 address, every stable global IPv6 address (in brackets,
# the way a browser sends it — MiraServe 0.1.0 and later take that as a
# site name) and this machine's full name. One name per line.
#
# The name: `hostname -f` asks the resolver for the canonical name and
# prints nothing (or only the short name) when /etc/hosts does not carry
# the full one — on such a machine `hostname` itself often IS the full name
# (set with hostnamectl). Both are asked; a name without a dot is dropped.
# No line here may end the list early: each one is allowed to find nothing.
_miraserve_panel_names() {
    {
        ip -4 addr show scope global 2>/dev/null | grep -oP '(?<=inet )[\d.]+' || true
        # No temporary (privacy) addresses: they change. The panel drops an
        # entry MiraServe would not take, so an odd form costs nothing.
        # A deprecated address only when the machine has no other global
        # one: then it is the one in DNS.
        local v6
        v6="$(ip -6 addr show scope global -temporary -deprecated -tentative 2>/dev/null | grep -oP '(?<=inet6 )[0-9a-f:]+' || true)"
        [[ -z "$v6" ]] && v6="$(ip -6 addr show scope global -temporary -tentative 2>/dev/null | grep -oP '(?<=inet6 )[0-9a-f:]+' || true)"
        [[ -n "$v6" ]] && echo "$v6" | sed 's/.*/[&]/'
        { hostname -f 2>/dev/null || true; hostname 2>/dev/null || true; } | tr 'A-Z' 'a-z' | grep -E '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' || true
    } | awk 'NF && !seen[$0]++'
}

# True when HTTP/3 is switched on: `http3 = true` in solo.toml
# ([web.miraserve]). Off by default. \$1: the file (tests).
miraserve_http3_on() {
    local f="${1:-${AMIRA_HOME}/config/solo.toml}" text
    # (The panel's file: never opened by root through a link or a FIFO;
    # outside the installer, the tests, a plain read.)
    [[ -f "$f" && ! -L "$f" ]] || return 1
    # A plain read only where there is no safe_fs (the tests): a refusal of
    # safe_fs (a link in the path, not a regular file) is never read by root
    # another way.
    if declare -F safe_fs >/dev/null; then
        text="$(safe_fs read "$f" - - 2>/dev/null)" || return 1
    else
        text="$(timeout 5 cat -- "$f")"
    fi
    grep -Eq '^[[:space:]]*http3[[:space:]]*=[[:space:]]*true([[:space:]]|#|$)' <<< "$text"
}

# The line earlier installers wrote was `http3 = true` under this
# exact comment — their default, not the owner's choice. It becomes the new
# default (off). An owner who wants HTTP/3 writes `http3 = true` again; the
# new comment above it is then left alone. \$1: the file.
miraserve_http3_default_off() {
    local f="$1"
    [[ -f "$f" && ! -L "$f" ]] || return 0
    # (The panel's file: read and written without following a link.)
    local text
    text="$(safe_fs read "$f" - -)" || return 1
    grep -q '^# HTTP/3 (UDP 443)\. Changing this restarts MiraServe at the next panel start\.$' <<< "$text" || return 0
    printf '%s\n' "$text" | sed '/^# HTTP\/3 (UDP 443)\. Changing this restarts MiraServe at the next panel start\.$/{s|.*|# HTTP/3 (UDP 443): off by default. To use it: true, `ufw allow 443/udp`, restart the panel.|;n;s/^http3 = true$/http3 = false/}' | safe_fs write "$f" "$AMIRA_USER:$AMIRA_GROUP" 0600
}

# True when this install uses MiraServe instead of Nginx.
web_server_is_miraserve() {
    [[ "${AMIRA_SOLO_WEB_SERVER:-nginx}" == "miraserve" ]]
}

# Path of the miraserve binary to install, or nothing.
_miraserve_source_binary() {
    if [[ -n "${AMIRA_MIRASERVE_BIN:-}" ]]; then
        echo "$AMIRA_MIRASERVE_BIN"
    elif [[ -n "${RELEASE_DIR:-}" && -f "${RELEASE_DIR}/miraserve/miraserve" ]]; then
        echo "${RELEASE_DIR}/miraserve/miraserve"
    elif [[ -x "$MIRASERVE_BIN_DEST" ]]; then
        echo "$MIRASERVE_BIN_DEST"
    fi
}

# The switch between the web servers must be there after a reboot too (the
# release folder in /tmp is not). It runs as root, so the script and every
# library it sources live in a ROOT-OWNED folder that the panel's user
# cannot change:
#   /usr/local/lib/amira-solo/switch/switch-webserver.sh   root:root 0755
#   /usr/local/lib/amira-solo/switch/lib/*                  root:root 0644
#   /usr/local/sbin/amira-solo-switch-webserver             the command; it
#     refuses to run when any of those files or their folders (up to /) is
#     not root's or can be written by another user.
#   sudo amira-solo-switch-webserver nginx|miraserve
# MIRASERVE_INSTALL_ROOT: a prefix for the test harness.
MIRASERVE_SWITCH_DIR="/usr/local/lib/amira-solo/switch"
# miraserve_check_quiet: `miraserve check --fs` of the configuration. When
# it refuses, everything it says is shown. When it accepts, the warnings the
# panel causes on purpose are counted, not printed: W002 (TLS 1.2 kept for
# older visitors)
# and W022 (Cloudflare's address ranges as trusted proxies — real ranges, not
# single addresses). Any other warning is shown.
miraserve_check_quiet() {
    local out rc
    # MiraServe 0.1.0 and later: the warnings the panel causes on purpose are
    # named to `check --strict` (the rest stay errors); a binary without
    # `--allow-warning`: `check --fs`.
    # W032 (MiraServe 0.1.3): a whole-site password over plain HTTP on a site
    # without a valid certificate — what the panel writes on purpose (Rust
    # accepted_warnings); an older binary never raises it.
    # MiraServe 0.1.8: W035 (this check could not confirm Landlock; the
    # panel accepts it too) and W033 (one site's PHP socket the server account
    # cannot use: the panel leaves that site out; here it is shown, and one
    # site never stops the whole switch). Older binaries take unknown codes.
    local allow=()
    if "$MIRASERVE_BIN_DEST" check --help 2>&1 | grep -q -- '--allow-warning'; then allow=(--strict --allow-warning W022 --allow-warning W002 --allow-warning W005 --allow-warning W023 --allow-warning W024 --allow-warning W026 --allow-warning W027 --allow-warning W032 --allow-warning W033 --allow-warning W035); fi
    out="$(sudo -u "$MIRASERVE_USER" "$MIRASERVE_BIN_DEST" check "${allow[@]}" --fs "$MIRASERVE_CONF" 2>&1)"; rc=$?
    if [[ $rc -ne 0 ]]; then
        printf '%s\n' "$out"
        return "$rc"
    fi
    # W029 (a folder down to the ACME challenge folder or a users-file folder
    # is a link, not root's, or group/other-writable): never accepted — the
    # installer, the upgrade and the switch make paths that pass.
    if grep -q 'W029' <<< "$out"; then
        printf '%s\n' "$out"
        log_error "MiraServe: a folder it reads tokens or users files from is not safe (W029)"
        return 1
    fi
    miraserve_filter_warnings <<< "$out"
    return 0
}

# miraserve_filter_warnings: stdin = check output; prints what is not one of
# the expected codes and a count of what was left out.
miraserve_filter_warnings() {
    awk '
        function flush() { if (block != "") { if (code ~ /^(W002|W022)$/) hidden++; else printf "%s", block } block = ""; code = "" }
        match($0, /miraserve::W[0-9]+/) { flush(); code = substr($0, RSTART + 11, RLENGTH - 11) }
        { if (code != "" || block != "") block = block $0 "\n"; else if ($0 !~ /^[[:space:]]*$/) print }
        END { flush(); if (hidden) printf "(%d warning(s) the panel causes on purpose are not shown: W002 TLS 1.2 for older visitors, W022 Cloudflare address ranges as trusted proxies)\n", hidden }
    '
}

miraserve_install_switch_script() {
    local root="${MIRASERVE_INSTALL_ROOT:-}" lib src dest f
    lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    src="$(dirname "$lib")"
    dest="${root}${MIRASERVE_SWITCH_DIR}"
    [[ -f "$src/switch-webserver.sh" ]] || { log_warn "switch-webserver.sh is not next to the installer libraries: not installed"; return 0; }
    # A link where a folder belongs is removed, never followed (merge 1.29).
    if [[ -L "$dest" ]]; then rm -f -- "$dest"; fi
    if [[ -L "$dest/lib" ]]; then rm -f -- "$dest/lib"; fi
    install -d -o root -g root -m 0755 "${root}/usr/local/lib/amira-solo" "$dest" "$dest/lib"
    # Run by the installed switch itself (its own copy): nothing to copy —
    # `install` refuses a file onto itself.
    if [[ "$(realpath -m "$src")" != "$(realpath -m "$dest")" ]]; then
        install -o root -g root -m 0755 "$src/switch-webserver.sh" "$dest/switch-webserver.sh" || return 1
        for f in "$lib"/*.sh "$lib"/*.py; do
            if [[ -f "$f" ]]; then install -o root -g root -m 0644 "$f" "$dest/lib/$(basename "$f")" || return 1; fi
        done
    fi
    # The copy an older build put into the panel's folder must not be used.
    rm -f "${root}${AMIRA_HOME}/installer/switch-webserver.sh"
    install -d -m 0755 "${root}/usr/local/sbin"
    cat > "${root}/usr/local/sbin/amira-solo-switch-webserver" <<LAUNCHER
#!/bin/bash -p
# (-p: \$BASH_ENV and \$ENV are not read, no function or SHELLOPTS comes in
# from the environment.)
# Amira Solo: switch the web server (Nginx <-> MiraServe). See the script for what it does.
# Runs as root: refuses when what it would run could be changed by another user.
set -u
# A trusted place to run from and a fixed search path: nothing is ever
# loaded from the caller's folder, and nothing the
# caller's environment names is run or sourced.
cd / || exit 3
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV CDPATH GLOBIGNORE PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PERL5LIB PERL5OPT PERLLIB RUBYLIB RUBYOPT NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
IFS=\$' \t\n'
umask 022
dir="${MIRASERVE_SWITCH_DIR}"
unsafe() {
    local p="\$1" owner mode
    if [[ -L "\$p" ]]; then echo "\$p: a symbolic link"; return 0; fi
    while :; do
        read -r owner mode < <(stat -c '%u %a' -- "\$p" 2>/dev/null) || { echo "\$p: missing"; return 0; }
        if [[ "\$owner" != 0 ]]; then echo "\$p: owned by uid \$owner, not root"; return 0; fi
        # group or others may write (a sticky folder such as /tmp is never on the path)
        if (( (8#\$mode & 8#022) != 0 )); then echo "\$p: writable by group or others (mode \$mode)"; return 0; fi
        [[ "\$p" == "/" ]] && return 1
        p="\$(dirname -- "\$p")"
    done
}
for f in "\$dir/switch-webserver.sh" "\$dir"/lib/*; do
    if why="\$(unsafe "\$f")"; then
        echo "amira-solo-switch-webserver: REFUSED — \$why. The switch runs as root and must only run files that no other user can change; install the panel again (its installer puts them in \$dir)." >&2
        exit 3
    fi
done
exec /usr/bin/env -u SHELLOPTS -u BASHOPTS -u BASH_ENV -u ENV /bin/bash --noprofile --norc -p "\$dir/switch-webserver.sh" "\$@"
LAUNCHER
    chown root:root "${root}/usr/local/sbin/amira-solo-switch-webserver" 2>/dev/null || true
    chmod 0755 "${root}/usr/local/sbin/amira-solo-switch-webserver"
    # The panel's own command line (`amira-solo webserver import-htaccess …`,
    # `amira-solo reset-2fa`) for root — run AS THE PANEL'S USER: the binary
    # in /opt/amira-solo/bin is the panel's to replace, so root never
    # executes it. A file only
    # root can read is given on standard input: `… import-htaccess D1 - < file`.
    rm -f "${root}/usr/local/sbin/amira-solo"
    cat > "${root}/usr/local/sbin/amira-solo" <<LAUNCHER2
#!/bin/bash
# Amira Solo: the panel's command line, run as the panel's user (never as root).
cd / || exit 1
exec runuser -u ${AMIRA_USER:-amira} -- "${AMIRA_HOME}/bin/amira-solo" "\$@"
LAUNCHER2
    chown root:root "${root}/usr/local/sbin/amira-solo" 2>/dev/null || true
    chmod 0755 "${root}/usr/local/sbin/amira-solo"
}

# Whether the miraserve binary "$1" is one this panel build can use: it
# runs here, and it knows (or refuses) what each round of the variant
# relies on. Called on the NEW binary before it is put in place, so a
# running server never ends up with an unusable file under its name.
miraserve_binary_fits() {
    local bin="$1"
    if ! "$bin" version >/dev/null 2>&1; then
        log_error "$bin does not run on this machine (wrong architecture or libc?)"
        return 1
    fi
    log_info "MiraServe: $("$bin" version | head -1)"
    if ! "$bin" check --help 2>/dev/null | grep -q -- '--fs'; then
        log_error "This miraserve is too old for the panel (no 'check --fs')."
        return 1
    fi
    # Needed: its own access-log file with rotation, the site index order,
    # and {rest} in redirects (all in MiraServe 0.1.0).
    if ! "$bin" run --help 2>/dev/null | grep -q -- '--access-log'; then
        log_error "This miraserve is too old for this panel build (no 'run --access-log'): MiraServe 0.1.0 or later is needed."
        return 1
    fi
    # Needed (MiraServe 0.1.0): `respond` (suspended sites), `strip-prefix`
    # (terminal, code editor), `rewrite` (regex redirects, .htaccess import),
    # `pass`, `(?i)` and the condition block of a rule (hotlink protection),
    # and `replay-safe-methods` on a FastCGI route (a GET lost in a PHP-FPM
    # reload is sent once more; off by default). The same release's static
    # lookup also works under this unit's RestrictSUIDSGID=yes, which
    # `check` cannot show.
    # An older binary refuses the file; this one must call it valid.
    local probe probe_out
    probe="$(mktemp --suffix=.kdl)"
    printf 'server {\n    listen "127.0.0.1:65001" protocols="h2,h1"\n}\nsite "probe.invalid" {\n    root "/var/empty-amira-probe"\n    route "*.php" {\n        fastcgi-pass "unix:/run/amira-probe.sock" replay-safe-methods=#true\n    }\n    route "/t/*" {\n        reverse-proxy {\n            upstream "http://127.0.0.1:65002"\n            strip-prefix #true\n        }\n    }\n    route "/*" {\n        respond 503\n    }\n    rewrite {\n        rule "(?i)^/probe$" pass=#true {\n            not-header "Referer" "."\n        }\n    }\n}\n' > "$probe"
    probe_out="$("$bin" check "$probe" 2>&1 || true)"
    rm -f "$probe"
    if ! echo "$probe_out" | grep -q 'is valid'; then
        log_error "This miraserve is too old for this panel build (it needs 'respond', 'strip-prefix', rewrite rules with 'pass', '(?i)' and a condition block, and 'replay-safe-methods' on a FastCGI route): MiraServe 0.1.0 or later is needed."
        echo "$probe_out" | grep -i 'error\|\[E[0-9]' | head -5 >&2 || true
        return 1
    fi
    # Needed (MiraServe 0.1.0): a `deny` rule also covers the path an
    # internal rewrite ends at, and `miraserve reload` does not end a server
    # that is still starting. The second cannot be seen from outside; the
    # first comes with a check that can: `respond 401` is refused. A binary
    # that calls this file valid is older.
    probe="$(mktemp --suffix=.kdl)"
    printf 'server {\n    listen "127.0.0.1:65001" protocols="h2,h1"\n}\nsite "probe.invalid" {\n    route "/*" {\n        respond 401\n    }\n}\n' > "$probe"
    probe_out="$("$bin" check "$probe" 2>&1 || true)"
    rm -f "$probe"
    if echo "$probe_out" | grep -q 'is valid'; then
        log_error "This miraserve is too old for this panel build (it accepts 'respond 401'): MiraServe 0.1.0 or later is needed."
        return 1
    fi
    # Needed (MiraServe 0.1.0): a deny rule also covers the script the
    # server picks itself (index file, try-files fallback), and `miraserve
    # reload` says at once when the running server is from an older
    # MiraServe. What `check` can show of it: `try-files … "=401"` is
    # refused. (The wording of the reload answer cannot be told this way.)
    probe="$(mktemp --suffix=.kdl)"
    printf 'server {\n    listen "127.0.0.1:65001" protocols="h2,h1"\n}\nsite "probe.invalid" {\n    root "/var/empty-amira-probe"\n    route "/*" {\n        try-files "{path}" "=401"\n    }\n}\n' > "$probe"
    probe_out="$("$bin" check "$probe" 2>&1 || true)"
    rm -f "$probe"
    if echo "$probe_out" | grep -q 'is valid'; then
        log_error "This miraserve is too old for this panel build (it accepts 'try-files … \"=401\"'): MiraServe 0.1.0 or later is needed."
        return 1
    fi
    # Needed (MiraServe 0.1.0): the panel writes
    # `min-response-rate-bytes-per-sec`; HTTP/2 slow downloads are not cut;
    # the compressed-file cache and ETag include the inode change time.
    # What `check` can show: whether the name
    # `min-response-rate-bytes-per-sec` is known.
    probe="$(mktemp --suffix=.kdl)"
    printf 'server {\n    listen "127.0.0.1:65001" protocols="h2,h1"\n    timeouts {\n        min-response-rate-bytes-per-sec 2048\n    }\n}\nsite "probe.invalid" {\n    route "/*" {\n        respond 503\n    }\n}\n' > "$probe"
    probe_out="$("$bin" check "$probe" 2>&1 || true)"
    rm -f "$probe"
    if ! echo "$probe_out" | grep -q 'is valid'; then
        log_error "This miraserve is too old for this panel build (no 'min-response-rate-bytes-per-sec'): MiraServe 0.1.0 or later is needed."
        return 1
    fi
    return 0
}

# The binary under a RUNNING server was replaced by another one ($1 = 1:
# the service was active before, $2 = 1: the file differs). Restart the
# service at once, so that no `miraserve reload` of the new binary ever
# meets a server of the old one (it would answer "was started by an older
# MiraServe … No signal was sent"). The file the server restarts with is
# the one it runs with; when the new binary does not accept that file the
# server is left running on the old binary — the install writes a new file
# and restarts further down — and the panel restarts it itself if it wants
# a reload before that.
# `systemctl restart miraserve`. MiraServe 0.1.0 and later exit non-zero
# when they stop with access-log lines they could not write ("… not
# written; they are lost"); when the restart answers an error but the new
# process runs, that is said and counts as a restart — it must not block an
# install, an upgrade or a switch.
miraserve_restart_unit() {
    # The process before the restart: a restart that answered an error
    # counts only when ANOTHER process runs now.
    local old_pid new_pid
    old_pid="$(systemctl show -p MainPID --value miraserve 2>/dev/null || true)"
    systemctl restart miraserve && { MIRASERVE_RESTARTED=1; return 0; }
    new_pid="$(systemctl show -p MainPID --value miraserve 2>/dev/null || true)"
    if systemctl is-active --quiet miraserve && [[ -n "$new_pid" && "$new_pid" != 0 && "$new_pid" != "$old_pid" ]]; then
        log_warn "MiraServe runs, but its restart answered an error (the old process may have lost access-log lines: journalctl -u miraserve -n 20)"
        MIRASERVE_RESTARTED=1
        return 0
    fi
    systemctl is-active --quiet miraserve && log_warn "MiraServe's restart failed and the old process still runs (pid ${old_pid:-?}): it was not restarted"
    return 1
}

# miraserve_restart_for_new_frontend <on MiraServe 0|1> <frontend replaced 0|1>
# An upgrade replaces the panel's frontend folder (removed, then copied
# anew). MiraServe's sandbox (Landlock, `read-tree` .../frontend) holds the
# folder it started with, so a running MiraServe refuses every reload after
# that until it is restarted ("restart required: path(s) outside the startup
# Landlock policy: /opt/amira-solo/frontend"). One
# planned restart here, before the new panel starts — none when the
# binary step above already restarted it (MIRASERVE_RESTARTED), when
# MiraServe does not serve this server or does not run.
miraserve_restart_for_new_frontend() {
    local on="${1:-0}" replaced="${2:-0}"
    [[ "$on" == "1" && "$replaced" == "1" ]] || return 0
    [[ "${MIRASERVE_RESTARTED:-0}" == "1" ]] && return 0
    systemctl is-active --quiet miraserve 2>/dev/null || return 0
    log_step "MiraServe: one planned restart (the panel's frontend folder was replaced; MiraServe's sandbox takes a new folder only at start)..."
    if miraserve_restart_unit && miraserve_serving; then
        log_info "MiraServe restarted and serves"
        return 0
    fi
    log_error "MiraServe does not serve after its restart: journalctl -u miraserve -n 30"
    return 1
}

miraserve_restart_after_binary_change() {
    local was_running="${1:-0}" changed="${2:-0}"
    [[ "$was_running" == "1" && "$changed" == "1" ]] || return 0
    if [[ -f "$MIRASERVE_CONF" ]] && ! sudo -u "$MIRASERVE_USER" "$MIRASERVE_BIN_DEST" check --fs "$MIRASERVE_CONF" >/dev/null 2>&1; then
        log_warn "The new miraserve binary does not accept the configuration the server runs with; the server stays on the old binary until its configuration is written again"
        return 0
    fi
    log_step "The miraserve binary changed under a running server: restarting it now..."
    if miraserve_restart_unit; then
        log_info "MiraServe restarted with the new binary"
    else
        log_warn "MiraServe did not restart with the new binary: journalctl -u miraserve -n 30"
        return 1
    fi
}

# miraserve_install_sudoers: MiraServe's own sudoers file. The install and
# the upgrade both write it, so the file always matches the calls the new
# panel makes.
miraserve_install_sudoers() {
    # The panel runs `check` and `reload` as the miraserve user — not as
    # root — so the check sees exactly what the server will be able to read,
    # and the reload signal comes from the server's own user. Restarting the
    # unit uses the `systemctl restart *` rule the panel already has.
    log_step "Installing the sudoers rule for MiraServe..."
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# Amira Solo — MiraServe variant (installer/solo/lib/miraserve.sh)
# check: exactly ONE file, the panel's candidate (no wildcard).
${AMIRA_USER} ALL=(${MIRASERVE_USER}) NOPASSWD: ${MIRASERVE_BIN_DEST} check --strict --fs --format json ${MIRASERVE_CANDIDATE}
${AMIRA_USER} ALL=(${MIRASERVE_USER}) NOPASSWD: ${MIRASERVE_BIN_DEST} reload --pid-file ${MIRASERVE_PID} --config ${MIRASERVE_CONF}
${AMIRA_USER} ALL=(${MIRASERVE_USER}) NOPASSWD: ${MIRASERVE_BIN_DEST} reload --format json --pid-file ${MIRASERVE_PID} --config ${MIRASERVE_CONF}
# Certificate copies. The helper takes a site name and finds the panel's two files; it opens
# them without following any link, checks they are a certificate and its key,
# and never changes them (installer/solo/lib/miraserve-cert.py).
# The site name only; the helper finds the panel's files itself and
# takes host names (and _default) only — no path, no '..'.
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} install [a-z0-9_]*
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} remove [a-z0-9_]*
# Users files of password-protected sites: the verb alone, no arguments
# (the site and the source come on standard input; the helper checks both).
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} auth-copy
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} auth-remove
# Address lists (MiraServe 0.1.11 deny-list): the verb alone, no arguments.
# list-write takes the kind and the list on standard input and checks every
# line; list-prune removes the files no configuration names any more.
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} list-write
${AMIRA_USER} ALL=(root) NOPASSWD: ${MIRASERVE_CERT_HELPER} list-prune
EOF
    if visudo -cf "$tmp" >/dev/null; then
        install -o root -g root -m 0440 "$tmp" "$MIRASERVE_SUDOERS" || return 1
        rm -f "$tmp"
    else
        rm -f "$tmp"
        log_error "The MiraServe sudoers rule did not pass visudo"
        return 1
    fi
}

# miraserve_install_cert_helper: the certificate helper, root's, run with
# `python3 -I` (shared by the install and the upgrade).
miraserve_install_cert_helper() {
    local src="${1:-$(dirname "${BASH_SOURCE[0]}")/miraserve-cert.py}"
    [[ -f "$src" ]] || { log_error "miraserve-cert.py not found next to lib/miraserve.sh"; return 1; }
    mkdir -p "$(dirname "$MIRASERVE_CERT_HELPER")" || return 1
    install -o root -g root -m 0755 "$src" "${MIRASERVE_CERT_HELPER}.new" \
        && sed -i '1s|.*|#!/usr/bin/python3 -I|' "${MIRASERVE_CERT_HELPER}.new" \
        && mv -f "${MIRASERVE_CERT_HELPER}.new" "$MIRASERVE_CERT_HELPER"
}

# miraserve_acme_webroot: the server-level ACME webroot, root's (MiraServe
# serves only root's tokens and grants its sandbox only folders that exist
# when it starts — W028/W029): made before MiraServe (re)starts.
miraserve_acme_webroot() {
    safe_mkdirs "root:root" 0755 "${AMIRA_HOME}/acme-webroot" "${AMIRA_HOME}/acme-webroot/.well-known" \
        "${AMIRA_HOME}/acme-webroot/.well-known/acme-challenge"
}

# miraserve_lists_dir: /etc/miraserve/lists, root:miraserve 0750 — the one
# folder MiraServe 0.1.11 reads address lists from (files root:miraserve
# 0640, written by the certificate helper's list-write). A link in its place
# is removed first. MiraServe grants it read-only at start when it exists,
# so it is made before MiraServe (re)starts.
miraserve_lists_dir() {
    local d=/etc/miraserve/lists
    [[ ! -L "$d" ]] || rm -f -- "$d"
    install -d -o root -g "$MIRASERVE_USER" -m 0750 "$d"
}

# miraserve_runtime_refresh <lib dir>: everything of MiraServe's runtime a
# new panel needs, the same for an install and an upgrade: helper, its
# folders, the sudoers file, the ACME webroot, protected links.
# miraserve_site_logs: the per-site files Nginx wrote are root:root 0644,
# and the panel appends each site's lines to them. On a server that came
# from Nginx they become the panel's, as the files it creates are — owner
# and mode set on the open file, never through a link. At install and at
# every upgrade of a MiraServe server.
MIRASERVE_SITE_LOG_DIR="/var/log/miraserve-sites"
miraserve_site_logs() {
    # The panel's own folder for the per-site logs, and /var/log/nginx root's
    # (root's `nginx -t` opens the files named there).
    [[ ! -L "$MIRASERVE_SITE_LOG_DIR" ]] || rm -f -- "$MIRASERVE_SITE_LOG_DIR"
    install -d -o "$AMIRA_USER" -g adm -m 0750 "$MIRASERVE_SITE_LOG_DIR" || return 1
    [[ -d /var/log/nginx && ! -L /var/log/nginx ]] || return 0
    chown root:adm /var/log/nginx && chmod 0755 /var/log/nginx || return 1
    # Nginx's own site logs stay where they are (a failed switch rolls back
    # to Nginx; they are its files). MiraServe starts its own logs here.
}

miraserve_runtime_refresh() {
    local libdir="${1:-$(dirname "${BASH_SOURCE[0]}")}"
    miraserve_install_cert_helper "${libdir}/miraserve-cert.py" || return 1
    install -d -o root -g "$MIRASERVE_USER" -m 0750 "$MIRASERVE_CERT_DIR" || return 1
    install -d -o root -g root -m 0755 /etc/miraserve || return 1
    install -d -o root -g "$MIRASERVE_USER" -m 0750 /etc/miraserve/auth || return 1
    # Address lists (MiraServe 0.1.11): MiraServe grants this folder at
    # start only when it exists then (made before MiraServe (re)starts).
    miraserve_lists_dir || return 1
    miraserve_acme_webroot || return 1
    miraserve_protected_links || return 1
    miraserve_site_logs || return 1
    miraserve_install_sudoers
}

# miraserve_stage_binary <new binary>: the new miraserve replaces the old one
# only when it accepts the configuration the server runs with (checked as
# the miraserve user BEFORE anything is replaced); the old binary is kept as
# <dest>.prev. Returns 1 when the new binary is not installed.
miraserve_stage_binary() {
    local src="$1"
    install -o root -g root -m 0755 "$src" "${MIRASERVE_BIN_DEST}.new" || return 1
    if [[ -f "$MIRASERVE_CONF" ]] && ! sudo -u "$MIRASERVE_USER" "${MIRASERVE_BIN_DEST}.new" check --fs "$MIRASERVE_CONF" >/dev/null 2>&1; then
        log_error "The new miraserve binary does not accept the configuration the server runs with: not installed"
        rm -f "${MIRASERVE_BIN_DEST}.new"
        return 1
    fi
    if [[ -x "$MIRASERVE_BIN_DEST" ]]; then
        cp -a "$MIRASERVE_BIN_DEST" "${MIRASERVE_BIN_DEST}.prev" || return 1
    fi
    mv -f "${MIRASERVE_BIN_DEST}.new" "$MIRASERVE_BIN_DEST"
}

# miraserve_unstage_binary: the previous binary back (after a failed restart).
miraserve_unstage_binary() {
    [[ -x "${MIRASERVE_BIN_DEST}.prev" ]] || return 1
    cp -a "${MIRASERVE_BIN_DEST}.prev" "${MIRASERVE_BIN_DEST}.new" && mv -f "${MIRASERVE_BIN_DEST}.new" "$MIRASERVE_BIN_DEST"
}

# miraserve_install_notices <binary>: the licence files beside the release's
# binary (miraserve/LICENSE-*, THIRD-PARTY-LICENSES.md, SOURCE) go to
# /usr/share/doc/miraserve, so a server keeps the notices of the program it
# runs (they were only in the unpacked package). Nothing for the installed
# binary itself (no notices beside /usr/local/bin/miraserve).
miraserve_install_notices() {
    local src="$1" dir f
    [[ -n "$src" && "$src" != "$MIRASERVE_BIN_DEST" ]] || return 0
    dir="$(dirname "$src")"
    for f in "${MIRASERVE_NOTICES[@]}"; do
        [[ -f "$dir/$f" && ! -L "$dir/$f" ]] || continue
        mkdir -p "$MIRASERVE_DOC_DIR" && chmod 0755 "$MIRASERVE_DOC_DIR" || return 1
        install -o root -g root -m 0644 "$dir/$f" "$MIRASERVE_DOC_DIR/$f" || return 1
    done
}

# miraserve_serving: MiraServe runs and answers on its HTTPS port.
miraserve_serving() {
    local i code
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if systemctl is-active --quiet miraserve; then
            code="$(curl -sk -o /dev/null -m 5 -w '%{http_code}' https://127.0.0.1/ 2>/dev/null || true)"
            [[ -n "$code" && "$code" != "000" ]] && return 0
        fi
        sleep 1
    done
    return 1
}

# fs.protected_hardlinks / fs.protected_symlinks = 1, kept across reboots
# (/etc/sysctl.d/60-amira-protected-links.conf). Ubuntu ships both on, but
# a host may have turned them off; MiraServe warns at start when hard links
# are not protected (a user could link a root file into a folder the server
# reads). Idempotent.
miraserve_protected_links() {
    local f=/etc/sysctl.d/60-amira-protected-links.conf
    printf '# Amira Solo (lib/miraserve.sh): links in shared folders only by their owner.\nfs.protected_hardlinks = 1\nfs.protected_symlinks = 1\n' > "${f}.new" \
        && chmod 0644 "${f}.new" && mv -f "${f}.new" "$f" || return 1
    sysctl -q -p "$f" >/dev/null 2>&1 || sysctl -q -w fs.protected_hardlinks=1 fs.protected_symlinks=1 >/dev/null 2>&1 || true
    [[ "$(cat /proc/sys/fs/protected_hardlinks 2>/dev/null)" == 1 ]]
}

# miraserve_keep_ready <binary or ""> <on_miraserve 0|1>: what every server
# gets, whatever web server it runs — upgrade.sh's MiraServe step and a
# fresh Nginx install (install.sh) both call this: the switch command
# (amira-solo-switch-webserver, root's), protected links and, when the
# release carries one that fits, the miraserve binary in
# /usr/local/bin/miraserve. On Nginx nothing of MiraServe runs: no unit, no
# configuration (the switch installs them). On a MiraServe server
# (on_miraserve=1) also its runtime refresh, and a changed binary restarts
# a running MiraServe (back to the previous binary if it does not serve).
# Returns 1 only for what must fail the caller (on MiraServe: anything;
# on Nginx: the switch command).
miraserve_keep_ready() {
    local src="${1:-}" on_miraserve="${2:-0}" libdir
    libdir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    miraserve_install_switch_script || { log_error "the switch command was not installed"; return 1; }
    # Hard and symbolic links protected, also after a reboot (MiraServe
    # warns at start otherwise; harmless on Nginx).
    miraserve_protected_links || log_warn "fs.protected_hardlinks could not be set to 1"
    # A MiraServe server gets the SAME runtime as an install:
    # certificate helper, its folders, MiraServe's
    # sudoers file (JSON reload, site-name-only helper), the ACME
    # webroot — before MiraServe or the new panel starts. A failure
    # fails the upgrade (rolled back).
    if (( on_miraserve )); then
        miraserve_runtime_refresh "$libdir" || { log_error "MiraServe's helper, folders or sudoers file could not be refreshed"; return 1; }
    fi
    if [[ -z "$src" ]]; then
        log_info "This release carries no MiraServe binary: the switch to MiraServe is refused until one is installed (an Amira Solo release built with MiraServe)"
        return 0
    fi
    if ! miraserve_binary_fits "$src"; then
        if (( on_miraserve )); then log_error "The release's miraserve binary does not fit this panel build"; return 1; fi
        log_warn "The release's miraserve binary does not fit this panel build — not installed"
        return 0
    fi
    local changed=0 was_running=0
    if [[ ! -x "$MIRASERVE_BIN_DEST" ]] || ! cmp -s "$src" "$MIRASERVE_BIN_DEST"; then changed=1; fi
    if systemctl is-active --quiet miraserve 2>/dev/null; then was_running=1; fi
    if (( changed )); then
        # Staged and checked against the running configuration first;
        # the old binary stays as .prev.
        miraserve_stage_binary "$src" || { (( on_miraserve )) && return 1; log_warn "the miraserve binary was not updated"; return 0; }
        log_info "miraserve binary installed: $("$MIRASERVE_BIN_DEST" version 2>/dev/null | head -1)"
    fi
    # The notices of the binary that is installed (also when it was already).
    if cmp -s "$src" "$MIRASERVE_BIN_DEST"; then
        miraserve_install_notices "$src" || log_warn "the MiraServe licence files were not copied to ${MIRASERVE_DOC_DIR}"
    fi
    if (( on_miraserve && was_running && changed )); then
        if ! miraserve_restart_unit || ! miraserve_serving; then
            log_error "MiraServe did not serve with the new binary: the previous binary goes back"
            miraserve_unstage_binary && miraserve_restart_unit
            return 1
        fi
        log_info "MiraServe restarted with the new binary and serves"
    fi
    return 0
}

install_miraserve() {
    print_header "Installing MiraServe (our own memory-safe web server)"

    local src
    src="$(_miraserve_source_binary)"
    if [[ -z "$src" || ! -f "$src" ]]; then
        log_error "No miraserve binary. Set AMIRA_MIRASERVE_BIN=/path/to/miraserve, or use a release"
        log_error "tarball built with: installer/solo/build-release.sh --with-miraserve /path/to/miraserve"
        return 1
    fi

    # ─── Binary ───────────────────────────────────────────────────────────
    # Whether a running server is about to get another binary under it:
    # since MiraServe 0.1.0 a new `miraserve reload` does not signal a server that
    # an older MiraServe started, so that server has to be restarted before
    # anything asks it to reload (miraserve_restart_after_binary_change).
    local binary_changed=0 was_running=0
    if [[ -x "$MIRASERVE_BIN_DEST" ]] && ! cmp -s "$src" "$MIRASERVE_BIN_DEST"; then binary_changed=1; fi
    if systemctl is-active --quiet miraserve 2>/dev/null; then was_running=1; fi
    miraserve_binary_fits "$src" || return 1
    if [[ "$src" != "$MIRASERVE_BIN_DEST" ]]; then
        log_step "Installing the miraserve binary..."
        install -o root -g root -m 0755 "$src" "$MIRASERVE_BIN_DEST" || return 1
        miraserve_install_notices "$src" || log_warn "the MiraServe licence files were not copied to ${MIRASERVE_DOC_DIR}"
    fi
    # The binary is one this panel build can use. A server that runs the
    # old one is restarted now — before the panel, or anything below, can
    # ask it to reload.
    miraserve_restart_after_binary_change "$was_running" "$binary_changed" || true

    # ─── Nginx must not hold ports 80/443 ─────────────────────────────────
    # (MIRASERVE_NO_START=1 — switch-webserver.sh preparing the target while
    # Nginx still serves: nothing is stopped, started, masked or switched
    # here; the script does that at its cut over.)
    if [[ "${MIRASERVE_NO_START:-0}" != "1" ]] && systemctl list-unit-files nginx.service >/dev/null 2>&1 && systemctl list-unit-files nginx.service | grep -q nginx; then
        log_step "Stopping and disabling Nginx (MiraServe takes ports 80 and 443)..."
        systemctl disable --now nginx >/dev/null 2>&1 || true
    fi

    miraserve_protected_links || log_warn "fs.protected_hardlinks could not be set to 1 (MiraServe warns about it at start)"

    # ─── User ─────────────────────────────────────────────────────────────
    # Unprivileged, no shell, no home. Reaches sites as "others" exactly like
    # Nginx's www-data does (home 751, public_html 755) — it is NOT put in any
    # account's group. www-data as a supplementary group lets it connect to
    # the per-account PHP-FPM sockets (listen.group = www-data, 0660); the PHP
    # code itself still runs as the account's own user.
    log_step "Creating the miraserve user..."
    getent group "$MIRASERVE_USER" >/dev/null || groupadd --system "$MIRASERVE_USER"
    id "$MIRASERVE_USER" >/dev/null 2>&1 || useradd --system --gid "$MIRASERVE_USER" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$MIRASERVE_USER"
    getent group www-data >/dev/null || groupadd --system www-data
    usermod -aG www-data "$MIRASERVE_USER" || return 1

    # ─── Folders ──────────────────────────────────────────────────────────
    log_step "Creating MiraServe folders..."
    # The panel (amira) writes the KDL file and its candidates; MiraServe
    # reads. setgid so new files get the miraserve group.
    install -d -o root -g root -m 0755 /etc/miraserve || return 1
    install -d -o "$AMIRA_USER" -g "$MIRASERVE_USER" -m 2750 "$MIRASERVE_CONF_DIR" || return 1
    install -d -o "$MIRASERVE_USER" -g "$MIRASERVE_USER" -m 0750 /var/lib/miraserve /var/lib/miraserve/acme || return 1
    safe_mkdirs "$AMIRA_USER:$AMIRA_GROUP" 0750 "${AMIRA_HOME}/miraserve" "${AMIRA_HOME}/miraserve/sites" "${AMIRA_HOME}/miraserve/lb" || return 1
    # Session records hold the sessions' secrets: the panel alone (www-data
    # and the PHP users of the panel's group must not read them).
    safe_mkdirs "$AMIRA_USER:$AMIRA_GROUP" 0700 "${AMIRA_HOME}/miraserve/terminal" || return 1
    local term
    while IFS= read -r -d '' term; do safe_fs meta "$term" - 0600 || true; done < <(find "${AMIRA_HOME}/miraserve/terminal" -maxdepth 1 -type f -print0 2>/dev/null)
    safe_mkdirs "$AMIRA_USER:$AMIRA_GROUP" 0755 "${AMIRA_HOME}/web" "${AMIRA_HOME}/web/suspended" "${AMIRA_HOME}/web/error-pages" || return 1
    # MiraServe refuses a server log inside a site root (it
    # could be served). Every site root is under /home or the panel's
    # folder; the logs are not, and this stays so.
    case "$MIRASERVE_LOG_DIR/" in
        /home/*|"${AMIRA_HOME}"/*|/var/www/*) log_error "MiraServe's logs ($MIRASERVE_LOG_DIR) must not be inside a site root"; return 1 ;;
    esac
    # MiraServe's logs (the unit's drop-in passes --log-file and
    # --access-log): the panel reads the access log and writes one per site,
    # in the Nginx product's format and place, for the statistics and the
    # log viewer. MiraServe creates the files 0640; the default ACL lets the
    # panel read them, also after a rotation.
    install -d -o "$MIRASERVE_USER" -g "$MIRASERVE_USER" -m 0750 "$MIRASERVE_LOG_DIR" || return 1
    setfacl -m "u:${AMIRA_USER}:rx" "$MIRASERVE_LOG_DIR" || return 1
    setfacl -d -m "u:${AMIRA_USER}:r" "$MIRASERVE_LOG_DIR" || return 1
    miraserve_site_logs || return 1
    cat > /etc/logrotate.d/amira-solo-miraserve <<EOF || return 1
# Amira Solo, MiraServe variant (installer/solo/lib/miraserve.sh)
# MiraServe's own files in ${MIRASERVE_LOG_DIR} are rotated by MiraServe
# (--log-max-bytes, --log-keep), not here.
${MIRASERVE_SITE_LOG_DIR}/*.access.log {
    su ${AMIRA_USER} adm
    weekly
    rotate 8
    missingok
    notifempty
    compress
    delaycompress
    create 0640 ${AMIRA_USER} adm
}
EOF
    safe_mkdirs "$AMIRA_USER:$AMIRA_GROUP" 0755 "${AMIRA_HOME}/ssl" || return 1
    # The panel's own web files are root's (as setup.sh and every upgrade
    # leave them): amira owning the folder could rename and replace them.
    safe_mkdirs root:root 0755 "${AMIRA_HOME}/frontend" || return 1
    mkdir -p /run/php || return 1

    # HTTP-01. MiraServe's port-80 listener redirects every configured name
    # to HTTPS (Let's Encrypt follows it and accepts any certificate there),
    # and it has no alias: a request for /.well-known/acme-challenge/<token>
    # is read from <root>/.well-known/acme-challenge/<token>. So the webroot
    # holds that folder, and the panel's usual challenge folder becomes a
    # link to it — solo.toml keeps `acme_challenge_dir` as on Nginx.
    # Root's: MiraServe serves a token from its
    # server-level acme-webroot only when the folder and the file are root's
    # or its own and not group/other-writable; the panel writes tokens
    # through the root helper (`rootfs acme-token put`), root:root 0644.
    safe_mkdirs "root:root" 0755 "${AMIRA_HOME}/acme-webroot" "${AMIRA_HOME}/acme-webroot/.well-known" "${AMIRA_HOME}/acme-webroot/.well-known/acme-challenge" || return 1
    if [[ -d "${AMIRA_HOME}/acme-challenges" && ! -L "${AMIRA_HOME}/acme-challenges" ]]; then
        rmdir "${AMIRA_HOME}/acme-challenges" 2>/dev/null || mv "${AMIRA_HOME}/acme-challenges" "${AMIRA_HOME}/acme-challenges.nginx"
    fi
    ln -sfn "${AMIRA_HOME}/acme-webroot/.well-known/acme-challenge" "${AMIRA_HOME}/acme-challenges" || return 1
    chown -h "$AMIRA_USER:$AMIRA_GROUP" "${AMIRA_HOME}/acme-challenges" || return 1

    # The page a suspended account's sites show (503).
    if [[ ! -e "${AMIRA_HOME}/web/suspended/index.html" && ! -L "${AMIRA_HOME}/web/suspended/index.html" ]]; then
        safe_fs write "${AMIRA_HOME}/web/suspended/index.html" "$AMIRA_USER:$AMIRA_GROUP" 0644 <<'HTML'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Account suspended</title>
<style>
body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, sans-serif; background: #f4f6fa; color: #0d2652; }
main { max-width: 32rem; padding: 2rem; text-align: center; }
h1 { font-size: 1.5rem; margin: 0 0 0.75rem; }
p { margin: 0; line-height: 1.5; color: #44536b; }
</style>
</head>
<body>
<main>
<h1>This hosting account has been suspended</h1>
<p>If this is your website, please contact your hosting provider.</p>
</main>
</body>
</html>
HTML
    fi

    # ─── Placeholder certificate ──────────────────────────────────────────
    # Same self-signed certificate the Nginx install makes for the panel. On
    # MiraServe it is also what a new site answers with until it has its own.
    local ssl_dir="${AMIRA_HOME}/ssl"
    if [[ -L "$ssl_dir/panel.crt" || -L "$ssl_dir/panel.key" || ! -s "$ssl_dir/panel.crt" || ! -s "$ssl_dir/panel.key" ]]; then
        log_step "Generating the self-signed placeholder certificate..."
        # Made in a folder of root's, then written into the panel's folder
        # without following a link.
        local gen
        gen="$(mktemp -d)" || return 1
        openssl req -x509 -nodes -days 3650 \
            -newkey rsa:2048 \
            -keyout "$gen/panel.key" \
            -out "$gen/panel.crt" \
            -subj "/C=LA/ST=Vientiane/L=Vientiane/O=MTS/CN=amira-solo" \
            2>/dev/null \
            && safe_fs write "$ssl_dir/panel.key" "$AMIRA_USER:$AMIRA_GROUP" 0600 < "$gen/panel.key" \
            && safe_fs write "$ssl_dir/panel.crt" "$AMIRA_USER:$AMIRA_GROUP" 0644 < "$gen/panel.crt"
        local rc=$?
        rm -rf "$gen"
        [[ $rc -eq 0 ]] || { log_error "The placeholder certificate could not be written"; return 1; }
    fi

    # ─── Certificates: copies in a root-owned folder ──────────────────────
    # Nginx's master reads private keys as root; MiraServe never runs as
    # root. Nothing is granted on the panel's own key files: the root helper
    # copies a certificate and its key (after checking that they are one
    # pair) into ${MIRASERVE_CERT_DIR}/<site>/, root:${MIRASERVE_USER} 0640,
    # and the configuration names only the copies.
    log_step "Installing the certificate helper..."
    mkdir -p "$(dirname "$MIRASERVE_CERT_HELPER")" || return 1
    install -o root -g root -m 0755 "$(dirname "${BASH_SOURCE[0]}")/miraserve-cert.py" "$MIRASERVE_CERT_HELPER" || return 1
    # No environment, no user site-packages for a script root runs.
    sed -i '1s|.*|#!/usr/bin/python3 -I|' "$MIRASERVE_CERT_HELPER" || return 1
    install -d -o root -g "$MIRASERVE_USER" -m 0750 "$MIRASERVE_CERT_DIR" || return 1
    # Users files of password-protected sites (MiraServe basic-auth): made
    # before any configuration names one; only the helper writes in it.
    install -d -o root -g root -m 0755 /etc/miraserve || return 1
    install -d -o root -g "$MIRASERVE_USER" -m 0750 /etc/miraserve/auth || return 1
    # Address lists: granted by MiraServe at start only when it exists.
    miraserve_lists_dir || return 1
    rm -f /usr/local/lib/amira-solo/miraserve-grant.sh
    # ACLs of an earlier build of this variant on the panel's key files.
    # -P: no link followed, a link given as the folder itself skipped.
    setfacl -P -R -x "u:${MIRASERVE_USER}" "$ssl_dir" 2>/dev/null || true
    # The helper writes a generation (_default/g<time>/…) and prints its two
    # paths: the first configuration names exactly those.
    local pair
    if ! pair="$("$MIRASERVE_CERT_HELPER" install _default)"; then
        log_error "The placeholder certificate could not be installed for MiraServe"
        return 1
    fi
    MIRASERVE_DEFAULT_CERT="$(sed -n 's/^cert=//p' <<< "$pair" | head -1)"
    MIRASERVE_DEFAULT_KEY="$(sed -n 's/^key=//p' <<< "$pair" | head -1)"
    if [[ "$MIRASERVE_DEFAULT_CERT" != "${MIRASERVE_CERT_DIR}/_default/"*/fullchain.pem \
        || "$MIRASERVE_DEFAULT_KEY" != "${MIRASERVE_CERT_DIR}/_default/"*/privkey.pem \
        || ! -f "$MIRASERVE_DEFAULT_CERT" || ! -f "$MIRASERVE_DEFAULT_KEY" ]]; then
        log_error "The certificate helper did not name the placeholder's copy: ${pair}"
        return 1
    fi

    # ─── What the miraserve user may read under /opt/amira-solo ───────────
    # The panel's public files only (frontend, suspended page, error page
    # copies, ACME webroot): a named-user ACL, nothing for "others".
    log_step "Granting the miraserve user read access to the panel's public files..."
    setfacl -m "u:${MIRASERVE_USER}:x" "$AMIRA_HOME" || return 1
    local d
    for d in "${AMIRA_HOME}/frontend" "${AMIRA_HOME}/web" "${AMIRA_HOME}/acme-webroot"; do
        setfacl -P -R -m "u:${MIRASERVE_USER}:rX" "$d" || return 1
        setfacl -P -R -d -m "u:${MIRASERVE_USER}:rX" "$d" || return 1
    done

    # ─── First configuration ──────────────────────────────────────────────
    # Enough to start: the panel on this server's addresses. The panel
    # rewrites the file from its records at every start and every change.
    if [[ ! -L "$MIRASERVE_CONF" && ! -s "$MIRASERVE_CONF" ]]; then
        log_step "Writing the first MiraServe configuration..."
        _miraserve_write_bootstrap_config
    elif [[ "${MIRASERVE_NO_START:-0}" == "1" && ! -L "$MIRASERVE_CONF" ]] \
        && ! sudo -u "$MIRASERVE_USER" "$MIRASERVE_BIN_DEST" check --fs "$MIRASERVE_CONF" >/dev/null 2>&1; then
        # A switch to MiraServe (not running): the file is the one an
        # earlier MiraServe period left, written for another binary. The
        # switch writes every site again next; start from the first one.
        log_info "The MiraServe configuration left by an earlier switch does not suit this binary: writing the first configuration (every site is written again next)"
        _miraserve_write_bootstrap_config
    fi
    # The folder is the panel's: never follow a link it put there.
    safe_fs meta "$MIRASERVE_CONF" "$AMIRA_USER:$MIRASERVE_USER" 0640 || { log_error "$MIRASERVE_CONF is not a plain file (a symbolic link?) — refused"; return 1; }

    # ─── solo.toml ────────────────────────────────────────────────────────
    # An older [web.miraserve] section names miraserve.log as
    # the access log: the request lines are in access.log now. (The panel
    # also finds the new file by itself; this keeps the setting truthful.)
    miraserve_http3_default_off "${AMIRA_HOME}/config/solo.toml"
    # (Read once, without following a link.)
    local toml_text=""
    [[ -f "${AMIRA_HOME}/config/solo.toml" ]] && toml_text="$(safe_fs read "${AMIRA_HOME}/config/solo.toml" - -)"
    if grep -q "^access_log = \"${MIRASERVE_LOG}\"" <<< "$toml_text"; then
        printf '%s\n' "$toml_text" | sed "s|^access_log = \"${MIRASERVE_LOG}\"|access_log = \"${MIRASERVE_ACCESS_LOG}\"|" | safe_fs write "${AMIRA_HOME}/config/solo.toml" "$AMIRA_USER:$AMIRA_GROUP" 0600 || return 1
    fi
    if [[ "${MIRASERVE_KEEP_TOML:-0}" == "1" ]]; then
        :
    elif [[ -f "${AMIRA_HOME}/config/solo.toml" ]]; then
        miraserve_configure_solo_toml "${AMIRA_HOME}/config/solo.toml"
    else
        log_warn "${AMIRA_HOME}/config/solo.toml not found — add the [web] section by hand (docs/MIRASERVE.md)"
    fi

    # ─── PHP-FPM: a reload must not cut running requests ──────────────────
    # The panel reloads PHP-FPM when a site's PHP settings change. With the
    # default process_control_timeout (0) the workers are killed at once and
    # a request in flight answers 502 — Nginx retried it, MiraServe does not.
    local fpm_dir
    for fpm_dir in /etc/php/*/fpm/pool.d; do
        [[ -d "$fpm_dir" ]] || continue
        cat > "$fpm_dir/00-amira-global.conf" <<'EOF' || return 1
; Amira Solo, MiraServe variant (installer/solo/lib/miraserve.sh)
[global]
process_control_timeout = 20s
EOF
        local fpm_ver
        fpm_ver="$(echo "$fpm_dir" | cut -d/ -f4)"
        # A PHP-FPM that runs must take it; one that does not run reads it
        # when it starts.
        if systemctl is-active --quiet "php${fpm_ver}-fpm" 2>/dev/null; then
            systemctl reload "php${fpm_ver}-fpm" >/dev/null 2>&1 || { log_error "PHP ${fpm_ver}-FPM did not reload its configuration"; return 1; }
        fi
    done

    # ─── systemd ──────────────────────────────────────────────────────────
    log_step "Installing the MiraServe systemd unit..."
    # --home-docroots: ProtectHome=read-only instead of yes (sites are in /home).
    "$MIRASERVE_BIN_DEST" service generate --target systemd \
        --binary "$MIRASERVE_BIN_DEST" --config "$MIRASERVE_CONF" \
        --user "$MIRASERVE_USER" --group "$MIRASERVE_USER" --home-docroots \
        > /etc/systemd/system/miraserve.service
    if ! grep -q '^ProtectHome=read-only' /etc/systemd/system/miraserve.service; then
        log_error "This miraserve does not write ProtectHome=read-only (MiraServe 0.1.0 or later is needed): sites under /home would be invisible."
        return 1
    fi
    mkdir -p /etc/systemd/system/miraserve.service.d || return 1
    cat > /etc/systemd/system/miraserve.service.d/amira-solo.conf <<EOF || return 1
# Amira Solo (installer/solo/lib/miraserve.sh)
[Unit]
# PHP-FPM creates /run/php; MiraServe's sandbox lists that folder at start.
After=network-online.target
# MiraServe runs only while it is the panel's web server. This unit file is
# in /etc/systemd/system, and systemd cannot mask such a unit ("File …
# already exists"); switch-webserver.sh removes this file when Nginx takes
# over and writes it again when MiraServe does.
ConditionPathExists=${MIRASERVE_ACTIVE_MARKER}
[Service]
# Per-account PHP-FPM sockets are www-data:www-data 0660.
SupplementaryGroups=www-data
# /root and /run/user stay hidden; /home is read-only (the unit's own
# ProtectHome=read-only). The worker still reaches only what its user may.
# Restart quickly: every site is down while MiraServe is.
RestartSec=1s
# Log to files the panel can read (per-site statistics) instead of the
# journal only: the server's own log and one line per request, both rotated
# by MiraServe. Same command as the generated unit plus the four log options.
LogsDirectory=miraserve
LogsDirectoryMode=0750
ExecStart=
ExecStart="${MIRASERVE_BIN_DEST}" run "${MIRASERVE_CONF}" --acme-dir "/var/lib/miraserve/acme" --pid-file ${MIRASERVE_PID} --log-file ${MIRASERVE_LOG} --access-log ${MIRASERVE_ACCESS_LOG} --log-max-bytes ${MIRASERVE_LOG_MAX_BYTES} --log-keep ${MIRASERVE_LOG_KEEP}
EOF
    systemctl daemon-reload || return 1

    # ─── sudoers ──────────────────────────────────────────────────────────
    miraserve_install_sudoers || return 1

    # ─── Start ────────────────────────────────────────────────────────────
    log_step "Checking the configuration as the miraserve user..."
    if ! miraserve_check_quiet; then
        log_error "MiraServe refuses its first configuration (see above)"
        return 1
    fi
    miraserve_install_switch_script
    if [[ "${MIRASERVE_NO_START:-0}" == "1" ]]; then
        log_success "MiraServe set up (not started)"
        return 0
    fi
    : > "$MIRASERVE_ACTIVE_MARKER" || return 1
    # One log-rotation rule per file: the Nginx package's rule (if Nginx was
    # ever installed here) names the same per-site logs as the rule above.
    if [[ -f /etc/logrotate.d/nginx ]]; then mv -f /etc/logrotate.d/nginx /etc/logrotate.d/nginx.disabled; fi
    systemctl enable miraserve >/dev/null 2>&1 || true
    miraserve_restart_unit || { log_error "MiraServe did not start: journalctl -u miraserve -n 30"; return 1; }
    sleep 1
    grep -a "sandbox applied" "$MIRASERVE_LOG" 2>/dev/null | tail -1 | sed 's/\x1b\[[0-9;]*m//g' || true

    # ─── Firewall ─────────────────────────────────────────────────────────
    # HTTP/3 (QUIC, UDP 443) is off unless solo.toml switches it on: the
    # port is open only then, and closed again when it was opened before.
    # The code editor is under the panel's own address on the variant, so
    # its port range is closed. 80, 443 and the panel port were opened by
    # the setup step.
    if command -v ufw >/dev/null 2>&1; then
        if miraserve_http3_on; then
            ufw allow 443/udp comment "HTTP/3 (MiraServe)" >/dev/null 2>&1 || true
        else
            ufw delete allow 443/udp >/dev/null 2>&1 || true
        fi
        ufw delete allow 11000:11999/tcp >/dev/null 2>&1 || true
        # The rules above are in ufw's files; the kernel has them only after
        # a reload when the firewall is already active (seen on the first VM:
        # 443/udp was closed until a reboot).
        if ufw status 2>/dev/null | grep -q "^Status: active"; then
            ufw reload >/dev/null 2>&1 || log_warn "ufw reload failed — run 'ufw reload' by hand"
            if ! miraserve_http3_on; then
                log_info "Firewall: UDP 443 stays closed (HTTP/3 is off; [web.miraserve] http3 = true switches it on)"
            elif iptables -S 2>/dev/null | grep -Eq -- '-p udp .*--dport 443 .*-j ACCEPT'; then
                log_info "Firewall: UDP 443 is open (HTTP/3)"
            else
                log_warn "Firewall: UDP 443 is NOT in the live rules — HTTP/3 will not work until 'ufw reload'"
            fi
            if iptables -S 2>/dev/null | grep -q -- '--dport 11000:11999'; then
                log_warn "Firewall: 11000:11999/tcp is still open in the live rules"
            fi
        fi
    fi

    # ─── Nginx must never start next to MiraServe ─────────────────────────
    # The panel unit asks for nginx.service (Wants=); with Nginx installed
    # (after a switch) it would be started at every panel start and at boot
    # and take ports 80/443. Masked while MiraServe is the web server, and
    # the panel unit waits for MiraServe instead.
    systemctl mask nginx >/dev/null 2>&1 || true
    miraserve_write_panel_dropin
    systemctl daemon-reload || return 1

    local first_name
    first_name="$(_miraserve_panel_names | grep -v '^[0-9.]*$' | grep -v '^\[' | head -1)"
    [[ -z "$first_name" ]] && first_name="$(_miraserve_panel_names | head -1)"
    log_success "MiraServe installed (the web server of this panel; Nginx remains available: amira-solo-switch-webserver nginx)"
    log_info "Open the panel at: https://${first_name:-<server address>}/   (also on port ${PANEL_PORT})"
    log_info "The panel answers on: $(_miraserve_panel_names | tr '\n' ' ')— other names get 421 until the setup wizard sets the hostname"
}

# Wait until the panel has made MiraServe its own. At its first start the
# panel writes the configuration from its records and RESTARTS MiraServe
# (a first request in that moment fails). "Ready" is: the panel wrote its
# state file next to the
# configuration, and the panel's name answers 200 twice, one step apart.
# Never fails the install: after the wait it says what to check and goes on.
# \$1: seconds to wait (default 90).
miraserve_wait_panel_ready() {
    local max="${1:-90}" step="${MIRASERVE_WAIT_STEP:-1}" name code good=0 waited=0
    name="$(_miraserve_panel_names | grep -v '^[0-9.]*$' | grep -v '^\[' | head -1 || true)"
    [[ -z "$name" ]] && name="$(_miraserve_panel_names | head -1 || true)"
    if [[ -z "$name" ]]; then
        log_warn "The panel's address is not known: not waiting for its first start"
        return 0
    fi
    log_info "Waiting for the panel's first start (it restarts MiraServe once) and for https://${name}/ ..."
    while [[ "$waited" -lt "$max" ]]; do
        code=""
        if [[ -f "${MIRASERVE_CONF}.state" ]]; then
            code="$(curl -sk -m 5 -o /dev/null -w '%{http_code}' --resolve "${name}:443:127.0.0.1" "https://${name}/" 2>/dev/null || true)"
        fi
        if [[ "$code" == "200" ]]; then
            good=$((good + 1))
            if [[ "$good" -ge 2 ]]; then
                log_success "The panel answers on https://${name}/"
                return 0
            fi
        else
            good=0
        fi
        sleep "$step"
        waited=$((waited + 1))
    done
    log_warn "The panel did not answer 200 on https://${name}/ within ${max} s (last answer: ${code:-none}). The install is complete; check 'systemctl status amira-solo miraserve' before opening the panel."
    return 0
}

# The panel unit waits for MiraServe, not for Nginx (its unit file says
# Wants=nginx.service; with Nginx installed it would be started at every
# panel start and at boot and take the ports).
miraserve_write_panel_dropin() {
    mkdir -p /etc/systemd/system/amira-solo.service.d
    cat > /etc/systemd/system/amira-solo.service.d/webserver.conf <<EOF
# Amira Solo: the web server is MiraServe (installer/solo/lib/miraserve.sh,
# switch-webserver.sh). Empty assignments drop the unit's nginx.service.
[Unit]
Wants=
Wants=postgresql.service mysql.service miraserve.service
After=
After=network.target postgresql.service mysql.service miraserve.service
EOF
}

# Server block + the panel site, the way the panel itself writes them
# (backend/amira-miraserve): kept small on purpose.
_miraserve_write_bootstrap_config() {
    local hosts="" name
    while read -r name; do
        hosts="${hosts} \"${name}\""
    done < <(_miraserve_panel_names)
    [[ -z "$hosts" ]] && hosts=' "localhost"'
    local route
    {
        cat <<EOF
// Managed by Amira (first configuration, written by the installer).
// Do not edit: the panel rewrites this file.
server {
    listen ":443" protocols="$(miraserve_http3_on && echo 'h3,h2,h1' || echo 'h2,h1')"
    listen ":80" redirect-https=#true
    listen ":${PANEL_PORT}" protocols="h2,h1"
    tls {
        min-version "1.2"
        cert "${MIRASERVE_DEFAULT_CERT:?}"
        key "${MIRASERVE_DEFAULT_KEY:?}"
    }
    sandbox {
        landlock #true
        seccomp "strict"
        read-tree "/home" "${AMIRA_HOME}/acme-webroot" "${AMIRA_HOME}/frontend" "${AMIRA_HOME}/web" "${MIRASERVE_CERT_DIR}"
        socket-tree "/run/php"
    }
    timeouts {
        upstream-response-timeout "120s"
        min-response-rate-bytes-per-sec 2048
    }
    limits {
        max-body-bytes "524288KiB"
    }
}

// site amira-panel
site${hosts} {
    security-headers "standard"
    root "${AMIRA_HOME}/frontend"
    route "/.well-known/acme-challenge/*" {
        root "${AMIRA_HOME}/acme-webroot"
        static {
        }
    }
EOF
        for route in "/authorize" "/register" "/token" "/.well-known/*" "/api/*"; do
            cat <<EOF
    route "${route}" {
        reverse-proxy {
            upstream "http://127.0.0.1:3090"
            streaming-flush "immediate"
            preserve-host #true
            upstream-response-timeout "3600s"
            upstream-body-idle-timeout "86400s"
        }
    }
EOF
        done
        cat <<EOF
    route "/*" {
        try-files "{path}" "{path}/" "/index.html"
    }
}
EOF
    } | safe_fs write "$MIRASERVE_CONF" "$AMIRA_USER:$MIRASERVE_USER" 0640
}

# Append `[web]` to solo.toml (called by lib/setup.sh, variant only).
miraserve_configure_solo_toml() {
    local config_file="$1" hosts="" name port
    # Read without following a link.
    safe_fs read "$config_file" - - 2>/dev/null | grep -q '^\[web\]' && return 0
    # The panel's own port as solo.toml has it (`[panel] port`, an install
    # with another port than 3080), else the installer's.
    port="$(safe_fs read "$config_file" - - 2>/dev/null | /usr/bin/python3 -I -c '
import sys, tomllib
try:
    p = tomllib.loads(sys.stdin.read()).get("panel", {}).get("port")
except Exception:
    p = None
if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535:
    print(p)
' 2>/dev/null)"
    port="${port:-${PANEL_PORT}}"
    while read -r name; do
        hosts="${hosts}${hosts:+, }\"${name}\""
    done < <(_miraserve_panel_names)
    safe_fs append "$config_file" "$AMIRA_USER:$AMIRA_GROUP" 0600 <<EOF

# Web server: MiraServe (docs/MIRASERVE.md). To move to Nginx:
# sudo amira-solo-switch-webserver nginx (do not edit this by hand).
[web]
server = "miraserve"

[web.miraserve]
binary = "${MIRASERVE_BIN_DEST}"
config_path = "${MIRASERVE_CONF}"
pid_file = "${MIRASERVE_PID}"
run_as = "${MIRASERVE_USER}"
panel_port = ${port}
panel_hosts = [${hosts}]
landlock = true
# HTTP/3 (UDP 443): off by default. To use it: true, \`ufw allow 443/udp\`, restart the panel.
http3 = false
# Also accept TLS 1.2 (old clients). false = TLS 1.3 only.
tls12 = true
access_log = "${MIRASERVE_ACCESS_LOG}"
EOF
    log_success "solo.toml: [web] server = \"miraserve\""
}
