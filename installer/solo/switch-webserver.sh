#!/usr/bin/env bash
# Amira Solo — switch the web server of an installed panel: Nginx ⇄ MiraServe.
#
#   sudo amira-solo-switch-webserver nginx
#   sudo AMIRA_MIRASERVE_BIN=/path/to/miraserve amira-solo-switch-webserver miraserve
#   (the same as: sudo bash /opt/amira-solo/installer/switch-webserver.sh <target>;
#    the installer of the variant puts both there)
#
# MiraServe is the default web server of a new install since 1.29.0; Nginx
# remains available, and this script moves an installed panel either way
# (docs/MIRASERVE.md). In order:
#
#   P. PRECONDITIONS, nothing is touched: root, an installed panel, no other
#      switch running, the database answers, and nothing a site has today
#      would be lost on the target — on MiraServe also an Nginx file no
#      panel writer produces (rules written by hand, custom snippets: the
#      target is built from the database). (Nginx has no imported .htaccess
#      rewrite rules: the switch is refused with the list, unless
#      AMIRA_SWITCH_ACCEPT_LOSS=1. Redirects of a folder, of the whole site
#      and of www are written for Nginx too: they are no loss.)
#   0. SNAPSHOT into /root/amira-switch-<time>/ (root only): solo.toml, the
#      panel's certificate and key with modes and ACLs, both servers'
#      configuration, the certificate copies, the panel's MiraServe records,
#      the units' drop-ins, the log-rotation rules, which units are enabled
#      or masked, the owner of /var/log/nginx, whether the Nginx packages
#      were installed, table web_proxy_sites — and what every site answers
#      right now: `/`, every redirect of the Redirects page, a PATH_INFO
#      address for a PHP site.
#   1. PREPARE the target while the current server keeps serving: install it
#      without starting it, then `amira-solo webserver convert <target>`
#      writes every site from the database and tests the result.
#   2. CUT OVER (the only downtime, a few seconds): stop the current server
#      and switch it off for good, start the target, switch `[web]` in
#      solo.toml and the panel unit's Wants, restart the panel. Apps are not
#      touched: they run in their own services. A lock file tells the panel's
#      process monitor to keep its hands off the web servers meanwhile.
#   3. VERIFY every probe against what the SOURCE server answered: a page
#      (200) is the same page; a redirect is the same status and the same
#      Location (its body is never compared: Nginx sends a "301 Moved" page,
#      MiraServe none); never 421; never the panel instead of a site. An
#      address the source did not serve (404) and the target does is said,
#      and is not a failure.
#   4. On ANY failure after step 0: restore the snapshot exactly — files
#      (in place: a configuration directory is never replaced, only its
#      files), unit states, packages, table — start the previous server,
#      verify it against the snapshot too, start the panel.
#
# Exit codes:
#   0  switched and verified (or: the target is already the web server).
#   1  FAILED and ROLLED BACK: everything is as before — files, owners,
#      units, packages, table; the previous server answers as before.
#      Also after Ctrl-C / SIGTERM / SIGHUP once the switch had begun, and
#      when the script itself ends where nobody expected it.
#   2  FAILED and NOT fully restored: needs a look. The last lines say what
#      is not as before and name the snapshot folder.
#   3  REFUSED: a precondition failed or another switch holds the lock;
#      nothing was changed.
#   64 usage.
# The panel is started on every path that changed something; the lock and
# /usr/sbin/policy-rc.d never stay behind.
#
# How MiraServe is kept off while Nginx serves: its unit file is in
# /etc/systemd/system, and such a unit cannot be masked ("File … already
# exists"). The unit's drop-in has ConditionPathExists=/etc/miraserve/active
# instead; the switch removes that file (and disables the unit) on Nginx
# and creates it on MiraServe. Nginx's unit is the package's and is masked.
#
# The script reads NO variable of a test. scripts/switch-webserver-test.sh
# installs it into a root of its own and runs it there with a clean
# environment; the commands it calls are found on PATH. (AMIRA_SWITCH_LIB_ONLY=1
# only defines the functions, for the function tests of that harness.)

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Never work in the caller's folder (nothing is loaded from it). The
# launcher does this too.
[[ "${AMIRA_SWITCH_LIB_ONLY:-0}" == "1" ]] || cd / || exit 3
# Root's file operations in the panel user's folders (no link followed;
# no link followed). The same helper the installer libraries use.
safe_fs() { /usr/bin/python3 -I "$SCRIPT_DIR/lib/safe-fs.py" "$@"; }

SW_SETTLE=8
AMIRA_HOME_DEFAULT="/opt/amira-solo"
# In a folder of root's only the panel's group may enter (root:amira 0750,
# files 0640), so only root and the panel can hold the lock. The same
# folder as upgrade.sh's AMIRA_LOCK_DIR and services::webserver.
SW_LOCK_DIR="${SW_LOCK_DIR:-/run/amira-solo-locks}"
SW_LOCK="${SW_LOCK_DIR}/switch.lock"
sw_group() { getent group amira >/dev/null 2>&1 && echo amira || echo root; }
# sw_lock_file <file>: an existing root:<group> 0640 file in its 0750 folder.
sw_lock_file() {
    local d; d="$(dirname "$1")"
    if [[ -L "$d" ]] || { [[ -e "$d" ]] && [[ ! -d "$d" ]]; }; then rm -f -- "$d"; fi
    install -d -m 0750 "$d" 2>/dev/null || return 1
    { chown root:"$(sw_group)" "$d" 2>/dev/null || chown root:root "$d" 2>/dev/null; } && chmod 0750 "$d" || return 1
    [[ ! -L "$1" ]] || rm -f -- "$1"
    ( umask 027; : >> "$1" ) && { chown root:"$(sw_group)" "$1" 2>/dev/null || chown root:root "$1" 2>/dev/null; } && chmod 0640 "$1"
}
# Written before every step once something is changed; a run that finds it
# without a live holder of the lock rolls that switch back (a SIGKILL, a
# power loss). Removed at the end of every run that finishes.
SW_JOURNAL="/var/lib/amira-solo-switch.journal"
# The upgrade's lock and journal (installer/solo/upgrade.sh): a switch never
# runs during an upgrade, nor on top of an interrupted one. The upgrade has
# a lock of its own and does not take the switch's (the panel reads the
# switch's lock as a switch).
SW_UPGRADE_LOCK="${SW_UPGRADE_LOCK:-${SW_LOCK_DIR}/upgrade.lock}"
SW_UPGRADE_JOURNAL="${SW_UPGRADE_JOURNAL:-/var/lib/amira-solo/upgrade.journal}"
SW_MIRASERVE_MARKER="/etc/miraserve/active"
SW_PATHINFO_RE="$(printf '\t')/index\.php/amira-switch-probe/x$(printf '\t')"

# What a switch can change. Restored exactly on failure.
sw_paths() {
    cat <<EOF
${AMIRA_HOME_DEFAULT}/config/solo.toml
${AMIRA_HOME_DEFAULT}/ssl/panel.crt
${AMIRA_HOME_DEFAULT}/ssl/panel.key
${AMIRA_HOME_DEFAULT}/miraserve
${AMIRA_HOME_DEFAULT}/acme-challenges
${AMIRA_HOME_DEFAULT}/acme-webroot
${AMIRA_HOME_DEFAULT}/web
/var/lib/miraserve
/etc/nginx
/etc/miraserve
/var/lib/amira-solo-certs
/etc/systemd/system/amira-solo.service.d/webserver.conf
/etc/systemd/system/miraserve.service
/etc/systemd/system/miraserve.service.d
/etc/sudoers.d/amira-solo-miraserve
/etc/logrotate.d/amira-solo-miraserve
/etc/logrotate.d/nginx
/etc/logrotate.d/nginx.disabled
/etc/amira-cloudflared/real-ip.list
EOF
    # The PHP-FPM [global] file install_miraserve
    # writes for every PHP version.
    local d
    for d in /etc/php/*/fpm/pool.d; do
        [[ -d "$d" ]] && echo "$d/00-amira-global.conf"
    done
    # The per-site PHP settings files the
    # conversion writes, moves or removes (90-amira-site-<domain>.ini), for
    # every PHP version and every site — a file that is not there now is
    # noted as absent, and a failed switch removes it again.
    local name
    for d in /etc/php/*/fpm/conf.d; do
        [[ -d "$d" ]] || continue
        for name in "$d"/90-amira-site-*.ini; do [[ -e "$name" ]] && echo "$name"; done
        # (The list of sites: the run's inventory, also while it is still in
        # the scratch folder — the snapshot is taken before it moves.)
        local list="${SW_SITES_FILE:-${SW_SITES:-}}"
        if [[ -n "$list" && -f "$list" ]]; then
            while IFS=$'\t' read -r name _; do
                [[ -n "$name" && ! -e "$d/90-amira-site-${name}.ini" ]] && echo "$d/90-amira-site-${name}.ini"
            done < "$list"
        fi
    done
    return 0
}

# sw_acme_dir_for_nginx: Nginx serves HTTP-01 tokens from the panel's
# challenge folder, which the panel writes as its own user. On MiraServe it
# is a link into the root-owned ACME webroot (MiraServe serves only root's
# tokens): back to Nginx it is a folder of the panel's again.
sw_acme_dir_for_nginx() {
    local dir="${AMIRA_HOME_DEFAULT}/acme-challenges"
    if [[ -L "$dir" ]]; then
        rm -f -- "$dir" || return 1
    fi
    if [[ -d "$dir" ]]; then
        chown -h "${AMIRA_USER:-amira}:${AMIRA_GROUP:-amira}" "$dir" && chmod 0755 "$dir"
    else
        install -d -o "${AMIRA_USER:-amira}" -g "${AMIRA_GROUP:-amira}" -m 0755 "$dir"
    fi
}

# sw_hook_acme_put <server> <token> <content> / sw_hook_acme_remove <server> <token>:
# a token where the panel puts it on that server — on Nginx as the panel's
# user into its challenge folder, on MiraServe root's into the webroot.
sw_hook_acme_put() {
    local dir="${AMIRA_HOME_DEFAULT}/acme-challenges"
    if [[ "$1" == "nginx" ]]; then
        [[ -d "$dir" && ! -L "$dir" ]] || return 1
        printf '%s' "$3" | sudo -u "${AMIRA_USER:-amira}" tee "${dir}/$2" > /dev/null
    else
        dir="${AMIRA_HOME_DEFAULT}/acme-webroot/.well-known/acme-challenge"
        [[ -d "$dir" && ! -L "$dir" ]] || return 1
        ( umask 022; printf '%s' "$3" > "${dir}/.$2.tmp" ) && mv -f -- "${dir}/.$2.tmp" "${dir}/$2"
    fi
}
sw_hook_acme_remove() {
    if [[ "$1" == "nginx" ]]; then
        rm -f -- "${AMIRA_HOME_DEFAULT}/acme-challenges/$2"
    else
        rm -f -- "${AMIRA_HOME_DEFAULT}/acme-webroot/.well-known/acme-challenge/$2"
    fi
}

# sw_acme_check <server>: a test token is written the way the panel writes
# one for that server and fetched the way Let's Encrypt does — BY NAME:
# http://<name>/.well-known/acme-challenge/<token>, sent to this server.
# MiraServe answers a request for no name it serves (Host: an address) with
# 421, so 127.0.0.1 is never asked. The
# name: the panel's hostname, else the first site.
sw_acme_name() {
    local h
    h="$(sw_hook_panel_host 2>/dev/null || true)"
    if [[ -z "$h" || "$h" == "localhost" ]] && [[ -n "${SW_SITES:-}" && -f "$SW_SITES" ]]; then
        h="$(awk -F '\t' 'NF && $1 != "" { print $1; exit }' "$SW_SITES")"
    fi
    [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$h" == *.* ]] && printf '%s' "$h"
}
sw_acme_check() {
    local tok body code want ok=1 name
    name="$(sw_acme_name || true)"
    if [[ -z "$name" ]]; then
        echo "  no panel hostname and no site: certificate tokens not checked (nothing to issue a certificate for)"
        return 0
    fi
    tok="amira-switch-probe-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
    want="${tok}.AmiraSwitchProbeAmiraSwitchProbeAmiraSwitch"
    sw_hook_acme_put "$1" "$tok" "$want" 2>/dev/null || { echo "  the panel cannot write a certificate token for ${1}"; return 1; }
    body="$(sw_mktemp)"
    local idh=()
    mapfile -t idh < <(sw_probe_headers "$1")
    code="$(curl -s -m 15 -o "$body" -w '%{http_code}' "${idh[@]}" --resolve "${name}:80:127.0.0.1" "http://${name}/.well-known/acme-challenge/${tok}" 2>/dev/null || true)"
    code="${code//[^0-9]/}"
    if [[ "$code" == "200" && "$(cat "$body")" == "$want" ]]; then ok=0; else echo "  a certificate token is not served for ${name} (HTTP ${code:-000}): Let's Encrypt could not issue or renew"; fi
    sw_hook_acme_remove "$1" "$tok" 2>/dev/null
    rm -f -- "$body"
    return "$ok"
}

# fpm_globals_sum: one line per PHP version: the checksum of its [global]
# file and of the per-site settings files (90-amira-site-*.ini) — a version
# whose line changed is reloaded after a restore.
fpm_globals_sum() {
    local d c
    for d in /etc/php/*/fpm/pool.d; do
        [[ -d "$d" ]] || continue
        if [[ -f "$d/00-amira-global.conf" ]]; then echo "$d $(md5sum < "$d/00-amira-global.conf")"; else echo "$d absent"; fi
        c="${d%/pool.d}/conf.d"
        [[ -d "$c" ]] && echo "$c $(cd "$c" && for f in 90-amira-site-*.ini; do [[ -f "$f" ]] && printf '%s %s\n' "$f" "$(md5sum < "$f")"; done | md5sum)"
    done
}

# logs_for <target>: one log-rotation rule per file. Both the variant's rule
# (amira-solo-miraserve) and the Nginx package's rule (nginx) name the
# per-site logs in /var/log/nginx, and logrotate refuses the whole run with
# "duplicate log entry" when two rules name one file.
#   nginx:     the variant's rule goes; the package's rule is active.
#   miraserve: the package's rule — there when Nginx was ever installed —
#              is parked as nginx.disabled (an ending logrotate skips); the
#              variant's rule is written by install_miraserve.
logs_for() {
    local d="/etc/logrotate.d"
    if [[ "$1" == "nginx" ]]; then
        rm -f "$d/amira-solo-miraserve"
        if [[ -f "$d/nginx.disabled" ]]; then
            if [[ -f "$d/nginx" ]]; then rm -f "$d/nginx.disabled"; else mv -f "$d/nginx.disabled" "$d/nginx"; fi
        fi
    else
        if [[ -f "$d/nginx" ]]; then mv -f "$d/nginx" "$d/nginx.disabled"; fi
    fi
    return 0
}

# unit_state <unit> → "<enabled word> <active word>", always exactly two
# words. (`systemctl is-enabled` prints "masked" AND exits non-zero: with
# `|| echo absent` the old snapshot held two lines for one unit, and the
# restore then ran `systemctl disable absent`.)
unit_state() {
    local enabled active
    enabled="$(systemctl is-enabled "$1" 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
    active="$(systemctl is-active "$1" 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
    echo "${enabled:-absent} ${active:-inactive}"
}

# snapshot_take <dir>: tar with modes, owners and ACLs; paths that do not
# exist are listed so a restore removes what the switch created.
snapshot_take() {
    local dir="$1" p unit
    mkdir -p "$dir" && chmod 700 "$dir" || return 1
    : > "$dir/present"; : > "$dir/absent"
    while read -r p; do
        if [[ -e "${p}" || -L "${p}" ]]; then echo "${p#/}" >> "$dir/present"; else echo "$p" >> "$dir/absent"; fi
    done < <(sw_paths)
    tar --acls --xattrs -cpf "$dir/files.tar" -C / -T "$dir/present" 2>"$dir/tar.err" || { cat "$dir/tar.err" >&2; return 1; }
    for unit in nginx miraserve; do
        echo "$unit $(unit_state "$unit")"
    done > "$dir/units"
    # The ACLs install_miraserve adds on the
    # panel's folders outside the tar (the folder itself, its frontend),
    # and the whole SSL tree too (preparation removes
    # MiraServe's old ACLs there). -P: no link followed.
    # A snapshot whose ACLs could not be read is no snapshot.
    if command -v getfacl >/dev/null 2>&1; then
        getfacl -P --absolute-names "$AMIRA_HOME_DEFAULT" > "$dir/acl-home" 2>"$dir/acl.err" || { cat "$dir/acl.err" >&2; return 1; }
        local t
        for t in frontend ssl; do
            if [[ -d "$AMIRA_HOME_DEFAULT/$t" && ! -L "$AMIRA_HOME_DEFAULT/$t" ]]; then
                getfacl -R -P --absolute-names "$AMIRA_HOME_DEFAULT/$t" > "$dir/acl-$t" 2>"$dir/acl.err" || { cat "$dir/acl.err" >&2; return 1; }
            fi
        done
    fi
    # /var/log/nginx changes hands between the two servers — and so does
    # every log file in it (the preparation gives each site's log to the
    # panel).
    if [[ -d "/var/log/nginx" ]]; then
        stat -c '%u:%g %a' "/var/log/nginx" > "$dir/nginx-log-dir" || return 1
        find -P /var/log/nginx -mindepth 1 -maxdepth 1 -type f -printf '%U:%G %m %P\n' > "$dir/nginx-log-files" || return 1
    else
        echo "absent" > "$dir/nginx-log-dir"
        : > "$dir/nginx-log-files"
    fi
    return 0
}

# snapshot_restore <dir>: every path back as it was, byte for byte.
# A directory is restored IN PLACE: what is not in the snapshot is removed
# from it, the rest is written over — the directory itself is never removed
# and made again. (MiraServe's sandbox holds its configuration directory;
# after a replaced directory a reload reads nothing until a restart.)
snapshot_restore() {
    local dir="$1" p rc=0 entry fpm_before
    [[ -f "$dir/files.tar" ]] || return 1
    fpm_before="$(fpm_globals_sum)"
    tar -tf "$dir/files.tar" 2>/dev/null | sed 's|/$||' | sort -u > "$dir/members" || return 1
    # The members that ARE links: any other link in these trees is not part
    # of the snapshot — it goes before anything is written.
    /usr/bin/python3 -I -c 'import sys, tarfile
for m in tarfile.open(sys.argv[1]):
    if m.issym() or m.islnk():
        print(m.name.rstrip("/"))' "$dir/files.tar" 2>/dev/null | sort -u > "$dir/links"
    # Nothing of the panel user runs while root restores in its folders
    # (no link can be put back between the check and the write).
    sw_freeze_panel_user
    while read -r p; do
        [[ -n "$p" ]] || continue
        if [[ -L "/$p" ]] && ! grep -qxF "$p" "$dir/links"; then
            rm -f -- "/$p"
        elif [[ -d "/$p" && ! -L "/$p" ]] && grep -qxF "$p" "$dir/members"; then
            # Deepest first, so a directory that must go is empty by then.
            while IFS= read -r -d '' entry; do
                if ! grep -qxF "${entry#/}" "$dir/members"; then
                    rm -rf -- "$entry"
                elif [[ -L "$entry" ]] && ! grep -qxF "${entry#/}" "$dir/links"; then
                    rm -f -- "$entry"
                fi
            done < <(find -P "/$p" -mindepth 1 -depth -print0 2>/dev/null)
        else
            rm -rf -- "/$p"
        fi
    done < "$dir/present"
    while read -r p; do
        # Only what this script names (sw_paths) is ever removed.
        # (grep reads all of it: `grep -q` stops reading and sw_paths
        # would write into a closed pipe.)
        # (A site's PHP settings file noted as absent is one too — a recovery
        # run has no inventory to list it.)
        if [[ -n "$p" ]] && { sw_paths | grep -xF -- "$p" >/dev/null \
            || [[ "$p" =~ ^/etc/php/[0-9]+\.[0-9]+/fpm/conf\.d/90-amira-site-[a-z0-9.-]+\.ini$ ]]; }; then rm -rf -- "$p"; fi
    done < "$dir/absent"
    if ! tar --acls --xattrs -xpf "$dir/files.tar" -C / 2>"$dir/restore.err"; then
        # A file that cannot be written again (chattr +i, a read-only mount)
        # and did not change is no failure: compare before failing.
        if tar --acls --xattrs -dpf "$dir/files.tar" -C / >"$dir/restore-compare.txt" 2>&1; then
            echo "  (some files could not be written again, but they are as in the snapshot: $(grep -c 'Cannot' "$dir/restore.err") — see $dir/restore.err)"
        else
            cat "$dir/restore.err" >&2
            sed 's/^/  differs: /' "$dir/restore-compare.txt" | head -n 20 >&2
            rc=1
        fi
    fi
    if [[ -f "$dir/nginx-log-dir" && -d /var/log/nginx ]]; then
        local owner="" mode=""
        read -r owner mode < "$dir/nginx-log-dir" || true
        if [[ "$owner" != "absent" && -n "$mode" ]]; then
            # Never back to the panel user (root's nginx -t opens files
            # there): any other owner in a snapshot is set to root:adm 0755.
            case "$owner" in 0:* | root:*) ;; *) owner="root:adm"; mode=755 ;; esac
            chown "$owner" /var/log/nginx 2>/dev/null || rc=1
            chmod "$mode" /var/log/nginx 2>/dev/null || rc=1
        fi
        # Each log file as it was (a file that is a link now is left alone).
        local name
        while read -r owner mode name; do
            [[ -n "$name" && "$name" != */* && -f "/var/log/nginx/$name" && ! -L "/var/log/nginx/$name" ]] || continue
            chown "$owner" "/var/log/nginx/$name" 2>/dev/null || rc=1
            chmod "$mode" "/var/log/nginx/$name" 2>/dev/null || rc=1
        done < "${dir}/nginx-log-files"
    fi
    local acl
    # Not `setfacl --restore`: it follows links and restores owners by path
    # in folders the panel user can write. Each entry is opened
    # without following a link and its ACL set on that descriptor.
    for acl in "$dir/acl-home" "$dir/acl-frontend" "$dir/acl-ssl"; do
        [[ -s "$acl" ]] || continue
        safe_fs acl-restore "$acl" - - || { echo "  the ACLs of ${acl##*/acl-} could not all be put back" >&2; rc=1; }
    done
    sw_thaw_panel_user
    # A PHP-FPM whose [global] file or site settings changed back is
    # reloaded; a reload that fails makes the roll back incomplete (4c 15).
    local line ver
    while read -r line; do
        [[ -n "$line" ]] || continue
        grep -qxF "$line" <<< "$fpm_before" && continue
        ver="$(cut -d/ -f4 <<< "$line")"
        if systemctl is-active --quiet "php${ver}-fpm" 2>/dev/null; then
            systemctl reload "php${ver}-fpm" >/dev/null 2>&1 || { echo "  PHP ${ver}-FPM did not reload the restored settings" >&2; rc=1; }
        fi
    done < <(fpm_globals_sum)
    return "$rc"
}

# units_restore <dir>: enabled / masked as before. Never stops because one
# systemctl call fails; returns 1 when a line of the file is not a unit
# state (then nothing was done for that line).
units_restore() {
    local unit enabled active rest rc=0
    while read -r unit enabled active rest; do
        [[ -z "${unit:-}" ]] && continue
        if [[ "$unit" != "nginx" && "$unit" != "miraserve" ]] || [[ -n "${rest:-}" || -z "${active:-}" ]]; then
            rc=1
            continue
        fi
        case "$enabled" in
            masked | masked-runtime) systemctl mask "$unit" >/dev/null 2>&1 || true ;;
            enabled | enabled-runtime) systemctl unmask "$unit" >/dev/null 2>&1 || true; systemctl enable "$unit" >/dev/null 2>&1 || true ;;
            absent | not-found) : ;;
            disabled) systemctl unmask "$unit" >/dev/null 2>&1 || true; systemctl disable "$unit" >/dev/null 2>&1 || true ;;
            *) systemctl unmask "$unit" >/dev/null 2>&1 || true ;;      # static, alias, …: nothing to enable
        esac
    done < "$1/units"
    systemctl daemon-reload >/dev/null 2>&1 || true
    return "$rc"
}

# Temporary files of a run live in one folder of the switch; every run
# empties it when it takes the lock, so a recovery cleans what a killed run
# left.
SW_TMPDIR_DEFAULT="/run/amira-solo-switch.tmp"
sw_mktemp() {
    if [[ -n "${SW_TMPDIR:-}" && -d "$SW_TMPDIR" ]]; then mktemp -p "$SW_TMPDIR" "$@"; else mktemp "$@"; fi
}

# sw_maint_take / sw_maint_release: the panel's maintenance lock (a
# PostgreSQL advisory lock, services/maintenance.rs MAINTENANCE), taken
# EXCLUSIVELY before the snapshot. Every writer of
# the panel — API requests, background tasks, the CLI — holds it shared for
# its whole change: this waits until those are done (at most 2 minutes), and
# no new change starts (they answer 423) until the switch has ended. A psql
# session holds it; ending that session releases it.
SW_MAINT_KEY="1095584082, 1"
SW_MAINT_APP="amira-switch-maintenance"
# The panel's database as the panel's role: a login of that role with its
# own password, never a postgres session (a superuser session keeps its
# rights under any role it switches to). lib/panel-db.py reads solo.toml's
# [database] url as the panel reads it (sqlx) and starts psql with it in the
# environment only (no password on a command line, nothing read as a
# connection string, no password file). When solo.toml cannot be used
# (missing, a link, empty, cut short or not valid: a switch killed while it
# was being put back), the copy in this switch's snapshot (root's own,
# named in root's journal; its path resolved here, as /root may be a link).
# psql runs neither as root nor as the panel user, but as an account of its
# own (SW_DB_CLIENT: no login, no home folder, no password file): the
# switch stops every process of the panel user while it works
# (sw_freeze_panel_user), and whatever the server answers, psql holds no
# rights of root's. Started by root, the helper connects only to the panel's
# own database (amira_solo in the main cluster); solo.toml gives the role
# and its password only. Saved rows are never read as psql commands
# (sw_hook_db_save, sw_hook_db_restore).
# sw_panel_exec REPLACES the calling shell with psql (the maintenance
# session is then the very process sw_maint_take started); sw_panel_psql
# runs it in a subshell. Options of psql in "$@".
SW_DB_CLIENT="amira-dbclient"
sw_db_client_ready() {
    getent passwd "$SW_DB_CLIENT" >/dev/null 2>&1 && return 0
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group "$SW_DB_CLIENT" >/dev/null 2>&1
    getent passwd "$SW_DB_CLIENT" >/dev/null 2>&1 || { echo "the system user ${SW_DB_CLIENT} could not be made" >&2; return 1; }
}
sw_panel_exec() {
    local toml="${AMIRA_HOME_DEFAULT}/config/solo.toml" snap
    sw_db_client_ready || return 1
    local -a src=(--toml "$toml")
    snap="$(journal_get snap)"
    if [[ -n "$snap" && -f "$snap/files.tar" ]] && snap="$(realpath -e -- "$snap/files.tar")"; then
        src+=(--toml-tar "$snap" "${toml#/}")
    fi
    exec /usr/bin/python3 -I "$SCRIPT_DIR/lib/panel-db.py" run "$SW_DB_CLIENT" "${src[@]}" -- psql -X -w "$@"
}
sw_panel_psql() { ( sw_panel_exec "$@" ); }
sw_hook_maint_session() { sw_panel_exec -q -At -v ON_ERROR_STOP=1; }
# Sessions of an earlier switch that still hold the lock. Only one switch
# runs at a time (this one holds the switch lock), so every such session is
# an orphan: ended here, which releases its lock.
sw_hook_maint_orphans() {
    ( sw_panel_psql -q -At -c \
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '${SW_MAINT_APP}' AND pid <> pg_backend_pid()" >/dev/null )
}
# The session lives exactly as long as this script:
# psql reads its commands from a pipe whose writer waits while this shell
# exists (and no stop file is there). When the script ends — however, even
# by SIGKILL — the writer ends within a second, psql reads end of input,
# its session ends and PostgreSQL releases the lock. The
# session gets neither fd 9 nor the switch's input.
sw_maint_take() {
    [[ -n "${SW_MAINT_PID:-}" ]] && return 0
    local out i parent=$$
    out="$(sw_mktemp)" || return 1
    SW_MAINT_STOP="${out}.stop"
    rm -f -- "$SW_MAINT_STOP"
    sw_hook_maint_orphans 2>/dev/null || sw_log WARN "  sessions of an earlier switch could not be looked for"
    ( {
        # (\echo as an argument: in the format, printf read "\e" as an ESC
        # character — psql got "<ESC>cho …", a syntax error, and no switch
        # could take the lock.)
        # client_connection_check_interval: a session whose psql is gone
        # leaves PostgreSQL's lock queue within a second (it would wait
        # there for the lock otherwise, and every change of the panel would
        # be refused meanwhile).
        printf "SET application_name = '%s';\nSET client_connection_check_interval = '1s';\nSET lock_timeout = '120s';\nSELECT pg_advisory_lock(%s);\n%s\n" "$SW_MAINT_APP" "$SW_MAINT_KEY" '\echo amira-maintenance-locked'
        # An empty line each second (psql skips it): when psql has ended
        # (it could not connect, or the lock was refused) the write fails
        # and this ends too, so sw_maint_take sees it at once.
        while kill -0 "$parent" 2>/dev/null && [[ ! -e "$SW_MAINT_STOP" ]]; do
            /usr/bin/sleep 1
            printf '\n' 2>/dev/null || break
        done
    } | sw_hook_maint_session ) 9>&- 7>&- < /dev/null > "$out" 2>&1 &
    SW_MAINT_PID=$!
    for i in $(seq 1 1300); do
        grep -q '^amira-maintenance-locked$' "$out" 2>/dev/null && return 0
        kill -0 "$SW_MAINT_PID" 2>/dev/null || break
        /usr/bin/sleep 0.1
    done
    sw_log ERROR "  the panel's changes could not be stopped for the switch: $(tail -n 2 "$out" | tr '\n' ' ')"
    sw_maint_release
    return 1
}
sw_maint_release() {
    [[ -n "${SW_MAINT_PID:-}" ]] || return 0
    [[ -n "${SW_MAINT_STOP:-}" ]] && : > "$SW_MAINT_STOP" 2>/dev/null
    # The whole tree: the pipe's writer, its sleep and psql.
    sw_kill_tree TERM "$SW_MAINT_PID"
    wait "$SW_MAINT_PID" 2>/dev/null
    SW_MAINT_PID=""
    # Its session on the server too, should it still wait for the lock
    # (only one switch runs at a time: every such session is this one's).
    sw_hook_maint_orphans 2>/dev/null || true
}

# sw_freeze_panel_user / sw_thaw_panel_user: stop every process of the panel
# user (SIGSTOP) while root works in its folders, and let them go on. The
# end of every run thaws them too (sw_finish).
sw_freeze_panel_user() {
    # Always sent, whatever an earlier run noted: a panel started since then
    # must not go on while the roll back writes into its folders.
    pkill -STOP -u "${AMIRA_USER:-amira}" 2>/dev/null
    SW_FROZEN=1
}
sw_thaw_panel_user() {
    [[ "${SW_FROZEN:-0}" == "1" ]] || return 0
    pkill -CONT -u "${AMIRA_USER:-amira}" 2>/dev/null
    SW_FROZEN=0
}

# page_mark <status> <body file> <content type>: what identifies a PAGE.
# Only an answer 200 has one; for every other status it is "-": the body of
# a redirect or of an error page is never compared (Nginx sends a "301 Moved
# Permanently" page with a redirect, MiraServe sends none).
#   "<content type>|t:<md5 of the <title> text>"   a page with a title
#   "<content type>|b:<md5 of the whole body>"      a page without one
# (The content type without its parameters, in lower case.) Never fails.
page_mark() {
    local t ct
    [[ "$1" == "200" ]] || { echo "-"; return 0; }
    ct="$(printf '%s' "${3:-}" | cut -d';' -f1 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    # A proxied site (an app, a container, a load balancer) is
    # compared by status and content type only. Its body depends on the web
    # server in front (whoami prints the proxy's headers; Nginx sends a load
    # balancer's requests to its first backend, MiraServe round robin).
    if [[ "${SW_KIND:-}" == "proxy" ]]; then printf '%s|proxy\n' "$ct"; return 0; fi
    t="$(tr '\n' ' ' < "$2" 2>/dev/null | grep -o -i '<title>[^<]*' 2>/dev/null | head -n 1 || true)"
    if [[ -n "$t" ]]; then
        printf '%s|t:%s\n' "$ct" "$(printf '%s' "$t" | md5sum | cut -d' ' -f1)"
    else
        printf '%s|b:%s\n' "$ct" "$(md5sum < "$2" 2>/dev/null | cut -d' ' -f1)"
    fi
}

# mark_verdict <mark before> <mark after>: prints why the two are NOT the same
# page (nothing when they are). A page without a title is not simply
# compared by its whole body: a load balancer with two backends or a
# `whoami` container shows a different body on every request.
#   - "<type>|dyn" (the source gave two different bodies for two requests,
#     see probe_url): the page changes by itself; the status is all there is
#     to compare.
#   - another content type: another page.
#   - both have a title: the titles.
#   - otherwise the bodies — but not with SW_LENIENT=1 (the check after a
#     roll back: the old server serves its old files again; a body that
#     differs there is a page that changes, never a reason to say "INCOMPLETE").
# A mark without "|" (the function tests) is compared as it is.
mark_verdict() {
    local b="$1" a="$2" bct="" act="" bk="$1" ak="$2"
    [[ "$b" == "$a" ]] && return 0
    if [[ "$b" == *"|"* ]]; then bct="${b%%|*}"; bk="${b#*|}"; fi
    if [[ "$a" == *"|"* ]]; then act="${a%%|*}"; ak="${a#*|}"; fi
    [[ "$bk" == "dyn" || "$ak" == "dyn" ]] && return 0
    if [[ -n "$bct" && -n "$act" && "$bct" != "$act" ]]; then
        echo "shows another kind of content than before (${bct}, now ${act})"
        return 0
    fi
    [[ "$bk" == "proxy" || "$ak" == "proxy" ]] && return 0
    if [[ "$bk" == t:* && "$ak" == t:* ]]; then
        echo "shows a different page than before (another title: a placeholder or another site)"
    elif [[ "${SW_LENIENT:-0}" != "1" || ( "$bk" != t:* && "$bk" != b:* ) ]]; then
        echo "shows a different page than before (placeholder or another site)"
    fi
    return 0
}

# The probe identity (docs/MIRASERVE.md, "The probe address"),
# decided by the panel's binary (`amira-solo webserver probe-identity
# <target>`; the same rule as the panel's own checks): with a Cloudflare
# Tunnel loopback is a trusted proxy, and MiraServe refuses a loopback
# request without a visitor address on a site with address lists or access
# lines. Then the switch's probes claim one visitor on BOTH servers —
# MiraServe: X-Forwarded-For, Nginx: CF-Connecting-IP (believed from
# loopback only while a tunnel is set up). Chosen ONCE in the pre-checks
# (a stored block that covers the address refuses the switch there), kept
# in the snapshot (probe-id, also when empty) and read back for the
# "after", the roll back and a recovery. Without a tunnel, or with nothing
# that refuses an unknown visitor: nothing is sent, as before.
SW_PROBE_ID=""
# sw_probe_identity <target>: the address, or nothing; exit 3 when a stored
# block covers it (stderr says which), anything else when undecided.
sw_probe_identity() {
    sudo -u "${AMIRA_USER:-amira}" "${AMIRA_HOME_DEFAULT}/bin/amira-solo" webserver probe-identity "$1"
}
# sw_probe_id_load <snapshot>: the identity the snapshot holds. A snapshot
# without a readable probe-id (an older one, a damaged one) asks the
# panel's binary again, with a warning.
sw_probe_id_load() {
    if [[ -r "$1/probe-id" ]]; then
        SW_PROBE_ID="$(head -n 1 "$1/probe-id")"
    else
        sw_log WARN "$1/probe-id is missing or cannot be read: the visitor of the checks is asked again"
        SW_PROBE_ID="$(sw_probe_identity "$SW_TARGET" 2>/dev/null || true)"
    fi
    [[ "$SW_PROBE_ID" =~ ^[0-9.]*$ ]] || SW_PROBE_ID=""
    SW_PROBE_ID_SET=1
}
# sw_probe_headers <server>: the curl arguments of the probe identity.
sw_probe_headers() {
    [[ -n "$SW_PROBE_ID" ]] || return 0
    if [[ "$1" == "miraserve" ]]; then
        printf '%s\n' -H "X-Forwarded-For: ${SW_PROBE_ID}"
    else
        printf '%s\n' -H "CF-Connecting-IP: ${SW_PROBE_ID}"
    fi
}
SW_PROBE_SERVER=""

# fetch <host> <scheme> <path> <body file> [<address>] [<Referer>]
#   → "<status><TAB><content type><TAB><Location or empty>"
# <address>: where the name is resolved to (default 127.0.0.1; an IPv6
# address without brackets).
fetch() {
    local host="$1" scheme="$2" path="$3" port=443 out addr="${5:-127.0.0.1}" ref=()
    [[ "$scheme" == "http" ]] && port=80
    [[ "$addr" == *:* ]] && addr="[${addr}]"
    [[ -n "${6:-}" ]] && ref=(-H "Referer: $6")
    local idh=()
    mapfile -t idh < <(sw_probe_headers "$SW_PROBE_SERVER")
    out="$(curl -sk -m 15 -o "$4" -w '%{http_code}\t%{content_type}\t%{redirect_url}' --resolve "${host}:${port}:${addr}" -H 'Accept: text/html' "${idh[@]}" "${ref[@]}" "${scheme}://${host}${path}" 2>/dev/null || true)"
    case "$out" in
        *$'\t'*$'\t'*) ;;
        *) out="${out%%$'\t'*}"; out="${out:-000}"$'\t\t' ;;
    esac
    printf '%s\n' "$out"
}

# probe_url <host> <scheme> <path> [<address>] [<Referer>]
#   → "<status>\t<page mark>\t<Location or ->"
# With SW_PROBE_TWICE=1 (the snapshot: the SOURCE server) a page is asked a
# second time; when the two answers are not the same page its mark is
# "<content type>|dyn" and it is compared by status only.
probe_url() {
    local body out code ct loc mark out2 mark2 code2 ct2
    body="$(sw_mktemp)"
    out="$(fetch "$1" "$2" "$3" "$body" "${4:-}" "${5:-}")"
    # (Not `read`: a tab is white space to it, and an empty content type
    # between two tabs would move the Location into its place.)
    code="${out%%$'\t'*}"; ct="${out#*$'\t'}"; loc="${ct#*$'\t'}"; ct="${ct%%$'\t'*}"
    code="${code:-000}"
    mark="$(page_mark "$code" "$body" "$ct")"
    if [[ "${SW_PROBE_TWICE:-0}" == "1" && "$code" == "200" ]]; then
        out2="$(fetch "$1" "$2" "$3" "$body" "${4:-}" "${5:-}")"
        code2="${out2%%$'\t'*}"; ct2="${out2#*$'\t'}"; ct2="${ct2%%$'\t'*}"
        mark2="$(page_mark "${code2:-000}" "$body" "${ct2:-}")"
        [[ "$mark2" == "$mark" ]] || mark="${mark%%|*}|dyn"
    fi
    printf '%s\t%s\t%s\n' "$code" "$mark" "${loc:--}"
    rm -f "$body"
}

# probe_site <domain> <scheme> → "<status>\t<page mark>"
probe_site() {
    probe_url "$1" "$2" "/" | cut -f1,2
}

# scheme_for <server> <has certificate: t|f>: how a site is asked on a server.
# MiraServe serves every site over HTTPS (placeholder certificate until the
# site has one); Nginx has no HTTPS block for a site without a certificate.
scheme_for() {
    if [[ "$1" == "nginx" && "$2" != "t" ]]; then echo http; else echo https; fi
}

# probe_all <server> <sites file: "domain<TAB>t|f[<TAB>kind]"> → "domain<TAB>status<TAB>page mark"
probe_all() {
    local server="$1" domain cert kind
    SW_PROBE_SERVER="$server"
    while IFS=$'\t' read -r domain cert kind; do
        [[ -z "$domain" ]] && continue
        printf '%s\t%s\n' "$domain" "$(SW_KIND="${kind:-}" probe_site "$domain" "$(scheme_for "$server" "$cert")")"
    done < "$2"
}

# cert_probe_all <sites file>: "domain<TAB>fingerprint" of the certificate
# the server presents for each site that has one of its own (every page
# check uses `curl -k`, so the certificate is compared here).
cert_probe_all() {
    local domain cert
    while IFS=$'\t' read -r domain cert _; do
        [[ -n "$domain" && "$cert" == "t" ]] || continue
        printf '%s\t%s\n' "$domain" "$(sw_hook_served_cert "$domain" 2>/dev/null)"
    done < "$1"
}

# compare_certs <before> <after>: prints each site that presented a
# certificate before and another one (or none) now; fails when there is one.
compare_certs() {
    local domain fp now bad=0
    while IFS=$'\t' read -r domain fp; do
        [[ -n "$domain" && -n "$fp" ]] || continue
        now="$(awk -F'\t' -v d="$domain" '$1 == d { print $2 }' "$2")"
        if [[ "$now" != "$fp" ]]; then
            echo "  ${domain}: presents another certificate than before (${now:-none}; it had ${fp:0:23}…) — a placeholder or a missing copy"
            bad=$((bad + 1))
        fi
    done < "$1"
    # A status, not the count: an exit status wraps at 256.
    (( bad == 0 ))
}

# regex_literal_path <pattern>: the one address a regular expression matches
# when it is a plain address (^/item/x\.html$ → /item/x.html); nothing when
# it is a real pattern.
regex_literal_path() {
    local p="$1" rest
    [[ "$p" == ^/*'$' ]] || return 0
    p="${p#^}"; p="${p%\$}"
    rest="$(printf '%s' "$p" | sed 's/\\[./-]//g')"
    [[ "$rest" =~ [][\\.*+?(){}|^\$] ]] && return 0
    printf '%s' "$p" | sed 's/\\\([./-]\)/\1/g'
}

# probe_extra <server> <sites file> <redirects file: "domain<TAB>source path">
#             [<regex redirects file>] [<hotlink file: "domain<TAB>extension">]
#             [<IPv6 address>]
#   → "domain<TAB>label<TAB>status<TAB>page mark<TAB>location"
# The addresses that `/` says nothing about:
#   - every redirect of the Redirects page (a folder redirect is asked with a
#     path below it, a www redirect on the www name), and each once more
#     with the query string ?x=1;
#   - a regular-expression redirect whose pattern is a plain address;
#   - for a PHP site an address with PATH_INFO;
#   - with hotlink protection: a protected file asked with a foreign Referer
#     (label "<path> (hotlink)");
#   - with a global IPv6 address: `/` of every site on it (label
#     "/ (IPv6 <address>)").
probe_extra() {
    local server="$1" sites="$2" redirects="$3" regex="${4:-}" hotlink="${5:-}" v6="${6:-}" protected="${7:-}" domain cert kind source host path scheme ext
    SW_PROBE_SERVER="$server"
    while IFS=$'\t' read -r domain cert kind; do
        [[ -z "$domain" ]] && continue
        scheme="$(scheme_for "$server" "$cert")"
        if [[ "${kind:-}" == "php" ]]; then
            path="/index.php/amira-switch-probe/x"
            printf '%s\t%s\t%s\n' "$domain" "$path" "$(probe_url "$domain" "$scheme" "$path")"
        fi
        if [[ -f "$redirects" ]]; then
            while IFS=$'\t' read -r _ source; do
                host="$domain"
                case "$source" in
                    @www) host="www.${domain}"; path="/amira-switch-probe" ;;
                    @apex) path="/amira-switch-probe" ;;
                    */\*) path="${source%\*}amira-switch-probe/x" ;;
                    /*) path="$source" ;;
                    *) continue ;;
                esac
                printf '%s\t%s\t%s\n' "$host" "$path" "$(probe_url "$host" "$scheme" "$path")"
                [[ "$path" == *\?* ]] && continue
                printf '%s\t%s\t%s\n' "$host" "${path}?x=1" "$(probe_url "$host" "$scheme" "${path}?x=1")"
            done < <(awk -F'\t' -v d="$domain" '$1 == d' "$redirects")
        fi
        if [[ -n "$regex" && -f "$regex" ]]; then
            while IFS=$'\t' read -r _ source; do
                path="$(regex_literal_path "$source")"
                [[ -n "$path" ]] || continue
                printf '%s\t%s\t%s\n' "$domain" "$path" "$(probe_url "$domain" "$scheme" "$path")"
            done < <(awk -F'\t' -v d="$domain" '$1 == d' "$regex")
        fi
        if [[ -n "$hotlink" && -f "$hotlink" ]]; then
            ext="$(awk -F'\t' -v d="$domain" '$1 == d { print $2; exit }' "$hotlink" | tr -cd 'a-zA-Z0-9')"
            if [[ -n "$ext" ]]; then
                path="/amira-switch-probe.${ext}"
                printf '%s\t%s\t%s\n' "$domain" "${path} (hotlink)" "$(probe_url "$domain" "$scheme" "$path" "" "https://amira-switch-probe.invalid/")"
            fi
        fi
        if [[ -n "$v6" ]]; then
            printf '%s\t%s\t%s\n' "$domain" "/ (IPv6 ${v6})" "$(SW_KIND="${kind:-}" probe_url "$domain" "$scheme" "/" "$v6")"
        fi
        if [[ -n "$protected" && -f "$protected" ]]; then
            while IFS=$'\t' read -r _ path; do
                [[ -n "$path" ]] || continue
                printf '%s\t%s\t%s\n' "$domain" "${path} (protected)" "$(probe_url "$domain" "$scheme" "$path")"
            done < <(awk -F'\t' -v d="$domain" '$1 == d' "$protected")
        fi
    done < "$sites"
}

# compare_probes <before> <after>: prints one line per site that is NOT
# served as the source served it; returns 1 when there is one, else 0 (a
# status, not the count: an exit status wraps at 256).
#   - no answer, or 421 (the server does not know the name)
#   - answered 2xx/3xx before and 4xx/5xx now
#   - answered 200 before and now, and not the same page (mark_verdict).
#     The body of a redirect is never compared.
compare_probes() {
    local before="$1" after="$2" bad=0 domain b_code b_mark a_code a_mark why
    while IFS=$'\t' read -r domain b_code b_mark; do
        [[ -z "$domain" ]] && continue
        a_code=""; a_mark=""
        IFS=$'\t' read -r a_code a_mark < <(awk -F'\t' -v d="$domain" '$1 == d { print $2 "\t" $3 }' "$after") || true
        a_code="${a_code:-000}"
        if [[ "$a_code" == "000" || "$a_code" == "421" ]]; then
            echo "  ${domain}: no answer for this name (HTTP ${a_code})"; bad=$((bad + 1))
        elif [[ "$b_code" =~ ^[23] && "$a_code" =~ ^[45] ]]; then
            echo "  ${domain}: answered ${b_code} before, ${a_code} now"; bad=$((bad + 1))
        elif [[ "$b_code" =~ ^2 && "$a_code" =~ ^3 ]]; then
            # A page that now redirects (a site without a certificate
            # answers 200 on Nginx; a MiraServe that serves only HTTPS
            # redirects it).
            if [[ "${AMIRA_SWITCH_ACCEPT_LOSS:-0}" == "1" ]]; then
                echo "  ${domain}: answered ${b_code} before, redirects (${a_code}) now (accepted with AMIRA_SWITCH_ACCEPT_LOSS=1)" >&2
            else
                echo "  ${domain}: answered ${b_code} before, redirects (${a_code}) now — a site without a certificate is sent to HTTPS"; bad=$((bad + 1))
            fi
        elif [[ "$b_code" =~ ^(401|403|503)$ && "$a_code" =~ ^[23] ]]; then
            # A protected or suspended site that opens (the upgrade's
            # verify has the same rule).
            echo "  ${domain}: answered ${b_code} before (protected or suspended), ${a_code} now"; bad=$((bad + 1))
        elif [[ "$b_code" == "200" && "$a_code" == "200" ]]; then
            why="$(mark_verdict "$b_mark" "$a_mark")"
            if [[ -n "$why" ]]; then echo "  ${domain}: ${why}"; bad=$((bad + 1)); fi
        fi
    done < "$before"
    [[ "$bad" -eq 0 ]]
}

# no_query <location>: the location without a query string ?x=1 / &x=1.
no_query() { local l="${1//&x=1/}"; printf '%s' "${l//\?x=1/}"; }

# compare_extra <before> <after> [<better file>] [<query file>]: the extra
# addresses against what the SOURCE server answered. Prints the failures,
# returns their number:
#   - a redirect before: the same status and the same Location now (never
#     its body);
#   - a page (200) before: 200 and the same page now (mark_verdict);
#   - no answer or 421 now; an error (5xx) now where there was none;
#   - hotlink protection: the same status as before, whatever it was.
# Not failures: an address that already failed before (5xx, no answer); an
# address the source did NOT serve (4xx) that is a page or a redirect now —
# a redirect of the Redirects page that only the target serves (written to
# <better file>); and a redirect asked with ?x=1 whose Location differs only
# by that query string (written to <query file>: the released Nginx product
# drops the query string of a page redirect).
compare_extra() {
    local before="$1" after="$2" better="${3:-/dev/null}" query="${4:-/dev/null}" protected="${4:+${4}.protected}" bad=0 host path b_code b_mark b_loc a_code a_mark a_loc why
    protected="${protected:-/dev/null}"
    [[ -f "$before" ]] || return 0
    while IFS=$'\t' read -r host path b_code b_mark b_loc; do
        [[ -z "$host" ]] && continue
        # (421 before: the source did not know that name either.)
        [[ "$b_code" == "000" || "$b_code" == "421" || "$b_code" =~ ^5 ]] && continue
        a_code=""; a_mark=""; a_loc=""
        IFS=$'\t' read -r a_code a_mark a_loc < <(awk -F'\t' -v h="$host" -v p="$path" '$1 == h && $2 == p { print $3 "\t" $4 "\t" $5 }' "$after") || true
        a_code="${a_code:-000}"; a_loc="${a_loc:--}"
        if [[ "$a_code" == "000" || "$a_code" == "421" ]]; then
            echo "  ${host}${path}: no answer (HTTP ${a_code})"; bad=$((bad + 1))
        elif [[ "$path" == *" (protected)" && "$a_code" =~ ^(401|403)$ ]]; then
            # Protected now: as before, or protected again (it was public on
            # a server that did not take the folder's password).
            [[ "$b_code" =~ ^(401|403)$ ]] || echo "  ${host}${path}: answered ${b_code} before, ${a_code} now — protected again" >> "$protected"
        elif [[ "$path" == *" (protected)" && "$b_code" =~ ^(401|403)$ && ! "$a_code" =~ ^(401|403)$ ]]; then
            if [[ "${AMIRA_SWITCH_ACCEPT_LOSS:-0}" == "1" ]]; then
                echo "  ${host}${path}: answered ${b_code} before, ${a_code} now — the folder is PUBLIC (accepted with AMIRA_SWITCH_ACCEPT_LOSS=1)" >> "$protected"
            else
                echo "  ${host}${path}: answered ${b_code} before, ${a_code} now — no longer protected"; bad=$((bad + 1))
            fi
        elif [[ "$path" == *" (hotlink)" && "$a_code" != "$b_code" ]]; then
            echo "  ${host}${path}: answered ${b_code} before, ${a_code} now"; bad=$((bad + 1))
        elif [[ "$b_code" =~ ^4 ]]; then
            if [[ "$a_code" =~ ^5 ]]; then
                echo "  ${host}${path}: answered ${b_code} before, ${a_code} now"; bad=$((bad + 1))
            elif [[ "$a_code" =~ ^3 ]]; then
                echo "  ${host}${path}: answers now (${a_code} to ${a_loc}); ${b_code} before" >> "$better"
            elif [[ "$a_code" =~ ^2 ]]; then
                echo "  ${host}${path}: answers now (${a_code}); ${b_code} before" >> "$better"
            fi
        elif [[ "$a_code" != "$b_code" ]]; then
            echo "  ${host}${path}: answered ${b_code} before, ${a_code} now"; bad=$((bad + 1))
        elif [[ "$b_code" =~ ^3 && "$a_loc" != "${b_loc:--}" ]]; then
            if [[ "$path" == *"?x=1" && "$(no_query "$a_loc")" == "$(no_query "${b_loc:--}")" ]]; then
                echo "  ${host}${path}: redirected to ${b_loc} before, to ${a_loc} now (the query string is $([[ "$a_loc" == *x=1* ]] && echo "kept" || echo "dropped") now)" >> "$query"
            else
                echo "  ${host}${path}: redirected to ${b_loc} before, to ${a_loc} now"; bad=$((bad + 1))
            fi
        elif [[ "$b_code" == "200" ]]; then
            why="$(mark_verdict "$b_mark" "$a_mark")"
            if [[ -n "$why" ]]; then echo "  ${host}${path}: ${why}"; bad=$((bad + 1)); fi
        fi
    done < "$before"
    [[ "$bad" -eq 0 ]]
}

# The panel, recognised by what only the panel answers: its API. The
# panel's page has no <title>, and an app may look like anything; but
# GET /api/v1/health is answered by the panel on both web servers (Nginx:
# the panel's block proxies /api/; MiraServe: the panel site's route), with
# the same few bytes.
#   panel_marks <panel host> → sets SW_PANEL_PAGE and SW_PANEL_HEALTH (md5
#   of the bodies); both empty when the panel does not answer on its name.
panel_marks() {
    local body out
    SW_PANEL_PAGE=""; SW_PANEL_HEALTH=""
    [[ -n "$1" && "$1" != "localhost" ]] || return 0
    body="$(sw_mktemp)"
    out="$(fetch "$1" https /api/v1/health "$body")"
    if [[ "${out%%$'\t'*}" == "200" && -s "$body" ]]; then
        SW_PANEL_HEALTH="$(md5sum < "$body" | cut -d' ' -f1)"
        out="$(fetch "$1" https / "$body")"
        if [[ "${out%%$'\t'*}" == "200" && -s "$body" ]]; then SW_PANEL_PAGE="$(md5sum < "$body" | cut -d' ' -f1)"; fi
    fi
    rm -f "$body"
    [[ -n "$SW_PANEL_PAGE" ]] || SW_PANEL_HEALTH=""
    return 0
}

# shows_panel <sites file>: prints "domain<TAB>t|f" (t: the site has a
# certificate) for every site whose HTTPS address is answered by the panel:
# the panel's page on `/` AND the panel's answer on /api/v1/health.
shows_panel() {
    local domain cert kind body out
    [[ -n "${SW_PANEL_HEALTH:-}" ]] || return 0
    body="$(sw_mktemp)"
    while IFS=$'\t' read -r domain cert kind; do
        [[ -z "$domain" ]] && continue
        out="$(fetch "$domain" https / "$body")"
        [[ "${out%%$'\t'*}" == "200" && "$(md5sum < "$body" | cut -d' ' -f1)" == "$SW_PANEL_PAGE" ]] || continue
        out="$(fetch "$domain" https /api/v1/health "$body")"
        if [[ "${out%%$'\t'*}" == "200" && "$(md5sum < "$body" | cut -d' ' -f1)" == "$SW_PANEL_HEALTH" ]]; then printf '%s\t%s\n' "$domain" "$cert"; fi
    done < "$1"
    rm -f "$body"
    return 0
}

# toml_set_nginx <file>: remove the [web] sections the variant added.
toml_set_nginx() {
    sw_toml_strip_web "$1" apply
}

# sw_toml_strip_web <file> check|apply: solo.toml without its web server
# part — every way TOML can write it: the tables [web] and [web.miraserve]
# (spaces or quotes around the names and the dot), and `web.…` dotted keys
# before the first table. The result must read as valid TOML without any
# `web` key (Python's tomllib), else nothing is written and it fails:
# `check` says so before a switch starts.
sw_toml_strip_web() {
    local text tmp rc=0
    text="$(safe_fs read "$1" - -)" || return 1
    tmp="$(sw_mktemp)" || return 1
    /usr/bin/python3 -I -c '
import re, sys, tomllib
mode = sys.argv[1]
def name(h):
    return ".".join(p.strip().strip("\"").strip("\x27") for p in h.split("."))
out, skip, in_table = [], False, False
source = sys.stdin.read()
for line in source.splitlines():
    head = re.match(r"^\s*\[\[?([^\[\]]+)\]\]?\s*(#.*)?$", line)
    if head:
        in_table = True
        skip = name(head.group(1)) in ("web", "web.miraserve")
    elif not in_table and re.match(r"^\s*[\"\x27]?web[\"\x27]?\s*\.", line):
        continue
    if not skip and not line.startswith("# Web server: MiraServe") and not line.startswith("# Remove this section (and install Nginx)") \
            and not line.startswith("# sudo amira-solo-switch-webserver nginx"):
        out.append(line)
result = "\n".join(out).rstrip("\n") + "\n"
# Exactly the file without its web server tables: anything else that was
# lost (or a web table left) refuses.
try:
    before = tomllib.loads(source)
    after = tomllib.loads(result)
except tomllib.TOMLDecodeError:
    sys.exit(3)
before.pop("web", None)
if "web" in after or after != before:
    sys.exit(3)
if mode == "apply":
    sys.stdout.write(result)
' "$2" <<< "$text" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    if [[ "$2" == "apply" ]]; then
        safe_fs write "$1" "${AMIRA_USER:-amira}:${AMIRA_GROUP:-amira}" 0600 < "$tmp" || rc=1
    fi
    rm -f -- "$tmp"
    return "$rc"
}

# toml_web_server <file> → nginx | miraserve (`[web] server`, read with the
# one TOML reader). A file that cannot be read is refused, never "nginx".
toml_web_server() {
    local v
    v="$(sw_toml_get "$1" web.server)" || return 1
    if [[ "$v" == "miraserve" ]]; then echo miraserve; else echo nginx; fi
}

unit_of() { if [[ "$1" == "nginx" ]]; then echo nginx; else echo miraserve; fi; }

# server_off <server>: stopped, and it cannot come back by itself (boot,
# the panel unit's Wants=, the panel's monitor).
server_off() {
    local was_failed=0
    systemctl is-failed --quiet "$(unit_of "$1")" 2>/dev/null && was_failed=1
    systemctl stop "$(unit_of "$1")" >/dev/null 2>&1 || true
    [[ "$was_failed" == 1 ]] || sw_stop_note "$1"
    systemctl disable "$(unit_of "$1")" >/dev/null 2>&1 || true
    if [[ "$1" == "nginx" ]]; then
        systemctl mask nginx >/dev/null 2>&1 || true
    else
        sw_miraserve_condition
        rm -f "${SW_MIRASERVE_MARKER}"
    fi
    return 0
}

# sw_stop_note <server>: a server that ended with an error when it was
# stopped is said, never a reason to stop a switch or a roll back. (Only
# when it was not "failed" already before this stop.) (MiraServe
# 0.1.0 and later exit non-zero when access-log lines could not be written
# at the stop — "… not written; they are lost"; systemd keeps the unit
# "failed" until it is started again.)
sw_stop_note() {
    local unit
    unit="$(unit_of "$1")"
    if systemctl is-failed --quiet "$unit" 2>/dev/null; then
        sw_log WARN "${1} ended with an error when it was stopped (for MiraServe: access-log lines that could not be written are lost — journalctl -u ${unit} -n 20). The switch goes on."
    fi
    return 0
}

# The unit's "may run" condition, for an install made before the installer
# wrote it into the unit's own drop-in.
sw_miraserve_condition() {
    local d="/etc/systemd/system/miraserve.service.d"
    [[ -f "/etc/systemd/system/miraserve.service" ]] || return 0
    grep -qs "^ConditionPathExists=${SW_MIRASERVE_MARKER}\$" "$d"/*.conf && return 0
    mkdir -p "$d"
    printf '# Amira Solo (switch-webserver.sh): MiraServe runs only while it is the web server.\n[Unit]\nConditionPathExists=%s\n' "$SW_MIRASERVE_MARKER" > "$d/amira-solo-switch.conf"
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# server_on <server>: allowed to run, enabled, (re)started. Returns
# systemctl's answer for the start.
server_on() {
    if [[ "$1" == "nginx" ]]; then
        systemctl unmask nginx >/dev/null 2>&1 || true
    else
        mkdir -p "$(dirname "$SW_MIRASERVE_MARKER")"
        : > "${SW_MIRASERVE_MARKER}"
        sw_miraserve_condition
    fi
    systemctl enable "$(unit_of "$1")" >/dev/null 2>&1 || true
    systemctl restart "$(unit_of "$1")"
}

# ── the parts that talk to the server: database, packages, the installers ───
sw_log() { echo "[$1] ${*:2}"; }
# As the panel's role, never as the postgres superuser: the database is
# amira_solo's, and what its owner defines runs with that owner's rights.
sw_hook_psql() { sw_panel_psql -At -F $'\t' "$@"; }

# "domain<TAB>t|f<TAB>php|proxy"
sw_hook_sites() {
    sw_hook_psql -c "SELECT d.domain, CASE WHEN d.ssl_enabled AND d.ssl_cert_path IS NOT NULL THEN 't' ELSE 'f' END, CASE WHEN EXISTS (SELECT 1 FROM web_proxy_sites w WHERE w.domain = d.domain) THEN 'proxy' ELSE 'php' END FROM domains d ORDER BY d.domain"
}

# "domain<TAB>source" of every active redirect (not the regular expressions).
sw_hook_redirects() {
    sw_hook_psql -c "SELECT d.domain, r.source_path FROM url_redirects r JOIN domains d ON d.id = r.domain_id WHERE r.is_active AND NOT r.is_regex ORDER BY 1, 2"
}

# What a site has today that the target cannot serve; one line each.
# Nginx: the rewrite rules of a .htaccess import made on MiraServe (the
# conversion to Nginx is another one: "Convert .htaccess" there). Redirects
# of a folder, of the whole site and of www are written for both servers.
# sw_miraserve_guards: the installed MiraServe protects a whole site with a
# password and enforces visitor lists — MiraServe 0.1.0 or later (not its
# 0.1.0-alpha candidates), and `access_auth = false` (the emergency
# off-switch) not set in [web.miraserve]. The panel turns both on then.
sw_miraserve_guards() {
    local v pre maj min pat
    v="$(/usr/local/bin/miraserve version 2>/dev/null | head -n 1)"
    [[ "$v" =~ ^miraserve\ ([0-9]+)\.([0-9]+)\.([0-9]+)(-[^[:space:]]+)?([[:space:]]|$) ]] || return 1
    maj="${BASH_REMATCH[1]}" min="${BASH_REMATCH[2]}" pat="${BASH_REMATCH[3]}" pre="${BASH_REMATCH[4]}"
    (( maj == 0 && min == 0 )) && return 1
    if (( maj == 0 && min == 1 && pat == 0 )) && [[ -n "$pre" ]]; then return 1; fi
    if safe_fs read "${AMIRA_HOME_DEFAULT}/config/solo.toml" - - 2>/dev/null \
        | sed -n '/^\[web\.miraserve\]/,/^\[/p' | grep -Eq '^[[:space:]]*access_auth[[:space:]]*=[[:space:]]*false'; then
        return 1
    fi
    return 0
}

# sw_miraserve_has_lists: the MiraServe binary names `deny-list` (address
# lists, 0.1.11) on the `features:` line of `miraserve version`.
sw_miraserve_has_lists() {
    "${AMIRA_MIRASERVE_BIN:-/usr/local/bin/miraserve}" version 2>/dev/null | awk '/^features:/ { gsub(/,/, " "); for (i = 1; i <= NF; i++) if ($i == "deny-list") f = 1 } END { exit !f }'
}

# sw_miraserve_lists_off: the binary has address lists and `[web.miraserve]
# deny_lists = false` (the kill switch) turns them off.
sw_miraserve_lists_off() {
    sw_miraserve_has_lists || return 1
    sw_toml_lists_off "${AMIRA_HOME_DEFAULT}/config/solo.toml"
}

# sw_miraserve_lists: MiraServe enforces IP block lists and Bot Protection
# rules as address lists (the binary has them, the kill switch is not off).
sw_miraserve_lists() {
    sw_miraserve_has_lists && ! sw_miraserve_lists_off
}

# sw_miraserve_plain_http: the MiraServe binary the switch installs serves a
# site over plain HTTP (`http "serve"`, MiraServe 0.1.3) — the same three
# shapes the panel's feature probe asks for (amira-miraserve features.rs,
# HTTP_PROBES). Then a site without a certificate keeps answering http://
# after the switch, as on Nginx, and is no loss. A probe that cannot be
# made says "no" (the loss is listed: fail closed).
sw_miraserve_plain_http() {
    local bin="${AMIRA_MIRASERVE_BIN:-/usr/local/bin/miraserve}" dir body rc=0
    [[ -x "$bin" ]] || return 1
    dir="$(sw_mktemp -d)" || return 1
    for body in 'http "redirect"' 'http "serve"' $'basic-auth "/nonexistent/amira-probe" realm="probe"\n    http "serve" credentials=#true'; do
        # The root is never read (`check` without --fs) but must not lie in
        # a system state folder: the switch's temp dir is under /run, which
        # MiraServe refuses as a site root.
        printf 'server {\n    listen "127.0.0.1:65001" protocols="h2,h1"\n}\nsite "probe.invalid" {\n    root "/home/amira-probe.invalid/www"\n    %b\n    route "/*" {\n        respond 503\n    }\n}\n' "$body" > "$dir/probe.kdl" || { rc=1; break; }
        "$bin" check "$dir/probe.kdl" 2>&1 | grep -q "is valid" || { rc=1; break; }
    done
    rm -rf "$dir"
    return "$rc"
}

# The Nginx files that no panel writer produces for the current database,
# one line each ("<site>: … <file> … MiraServe will not serve …"). The
# panel's own binary knows what it writes (services/webserver/foreign.rs);
# run as the panel's user, as the panel's switch page runs it.
sw_hook_foreign_files() {
    sudo -u "${AMIRA_USER:-amira}" "${AMIRA_HOME_DEFAULT}/bin/amira-solo" webserver foreign-files
}

sw_hook_losses() {
    if [[ "$1" == "miraserve" ]]; then
        # Security controls MiraServe does not
        # enforce. Going there would make a protected folder PUBLIC, an
        # address list or a bot rule silent: the switch is refused with the
        # list unless accepted. A query that fails refuses too (fail closed).
        # With MiraServe 0.1.0+ the whole-site password and the IP block
        # lists are enforced (owner decision): only a password on ONE
        # folder is lost then.
        local folders="p.is_active" lists="SELECT 'every site: IP block list ' || name || ' — not enforced by MiraServe' FROM ip_blocklists WHERE is_active UNION ALL "
        local rules="SELECT 'every site: bot protection rule ' || name || ' — not enforced by MiraServe' FROM bot_protection_rules WHERE is_active AND (expires_at IS NULL OR expires_at > NOW()) UNION ALL "
        if sw_miraserve_guards; then
            folders="p.is_active AND trim(both '/' from p.directory_path) <> ''"
            # Before address lists (0.1.11) the lists are `access` lines;
            # with the kill switch off nothing enforces them.
            sw_miraserve_lists_off || lists=""
        fi
        # Address lists (0.1.11+): the lists and the rules MiraServe can
        # express are carried over; the panel's binary lists the others.
        local rule_lines=""
        if sw_miraserve_lists; then
            lists="" rules=""
            rule_lines="$(sudo -u "${AMIRA_USER:-amira}" "${AMIRA_HOME_DEFAULT}/bin/amira-solo" webserver rule-losses)" || return 1
        fi
        # Before MiraServe 0.1.3 a site is served only over HTTPS:
        # one without a certificate would redirect to a
        # certificate error. With `http "serve"` it answers http:// as on
        # Nginx.
        local nocert="UNION ALL SELECT domain || ': no certificate — this MiraServe serves sites only over HTTPS: visitors of http:// would be redirected and see a certificate error (issue a certificate first, or install MiraServe 0.1.3 or later)' FROM domains WHERE NOT COALESCE(ssl_enabled, false) "
        if sw_miraserve_plain_http; then
            nocert=""
        fi
        local db_lines files
        db_lines="$(sw_hook_psql -c "SELECT d.domain || ': password-protected folder /' || trim(both '/' from p.directory_path) || ' — MiraServe protects only a whole site: it would be PUBLIC' FROM directory_privacy p JOIN domains d ON d.id = p.domain_id WHERE ${folders} UNION ALL ${lists}${rules}SELECT 'every site: the web application firewall (ModSecurity) — MiraServe has none' FROM waf_config WHERE enabled UNION ALL SELECT d.domain || ': Cloudflare origin lock — not enforced by MiraServe' FROM domain_cf_configs c JOIN domains d ON d.id = c.domain_id WHERE c.origin_lockdown ${nocert}ORDER BY 1")" || return 1
        # Nginx files no panel writer produces (rules written by hand, custom
        # snippets), and rules of panel snippets the database cannot give
        # MiraServe (AI Guard blocks of paths that are not hidden, Convert
        # .htaccess made for Nginx): MiraServe is built from the database
        # and would drop them without a word. A listing that fails refuses
        # (fail closed).
        files="$(sw_hook_foreign_files)" || return 1
        [[ -z "$db_lines" ]] || printf '%s\n' "$db_lines"
        [[ -z "$rule_lines" ]] || printf '%s\n' "$rule_lines"
        [[ -z "$files" ]] || printf '%s\n' "$files"
        return 0
    fi
    # Bot Protection rules Nginx leaves out (beyond its 500 rules, or a
    # pattern it cannot compile; MiraServe may enforce them today): the
    # panel's binary lists them. A listing that fails refuses (fail closed).
    local nginx_rules
    nginx_rules="$(sudo -u "${AMIRA_USER:-amira}" "${AMIRA_HOME_DEFAULT}/bin/amira-solo" webserver rule-losses nginx)" || return 1
    [[ -z "$nginx_rules" ]] || printf '%s\n' "$nginx_rules"
    # Rules of an .htaccess import. Only a table or column this version does
    # not have yet is "nothing to say"; a query that fails refuses (fail
    # closed).
    local have
    have="$(sw_hook_psql -c "SELECT (to_regclass('public.web_rewrite_rules') IS NOT NULL)::int || ':' || (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'web_rewrite_rules' AND column_name = 'extras'))::int")" || return 1
    [[ "$have" == 1:* ]] || return 0
    sw_hook_psql -c "SELECT domain || ': ' || jsonb_array_length(rules::jsonb) || ' rewrite rule(s) from its .htaccess files (on Nginx: run Convert .htaccess again)' FROM web_rewrite_rules WHERE jsonb_array_length(rules::jsonb) > 0 ORDER BY 1" || return 1
    # Response headers / visitor lists of an import (column of a
    # later migration: no column, nothing to say).
    [[ "$have" == "1:1" ]] || return 0
    sw_hook_psql -c "SELECT domain || ': response headers or visitor lists from its .htaccess files (on Nginx: run Convert .htaccess again)' FROM web_rewrite_rules WHERE extras <> '{}'::jsonb AND jsonb_array_length(rules::jsonb) = 0 ORDER BY 1" || return 1
}

# The panel's own port besides 443 (`[panel] port` in solo.toml; 3080 by the
# installer), or nothing.
sw_panel_port() {
    local v
    # (A file that cannot be read is a failure, never "no port".)
    v="$(sw_toml_get "${AMIRA_HOME_DEFAULT}/config/solo.toml" panel.port)" || return 1
    [[ "$v" =~ ^[0-9]{1,5}$ ]] && printf '%s\n' "$v"
    return 0
}

# sw_toml_get <solo.toml> <dotted key>: the value as TOML reads it (Python's
# tomllib: every valid way of writing a table or a key), `true`/`false` for
# a boolean, nothing when it is not set. Returns 2 when the file cannot be
# read or is not valid TOML. The one reader of solo.toml in this script.
sw_toml_get() {
    local text
    text="$(safe_fs read "$1" - - 2>/dev/null)" || return 2
    /usr/bin/python3 -I -c '
import sys, tomllib
try:
    d = tomllib.loads(sys.stdin.read())
except Exception:
    sys.exit(2)
for k in sys.argv[1].split("."):
    if not isinstance(d, dict) or k not in d:
        sys.exit(0)
    d = d[k]
if isinstance(d, bool):
    print("true" if d else "false")
elif isinstance(d, (int, float, str)):
    print(d)
' "$2" <<< "$text"
}

# sw_panel_port_code <host> <port>: what the panel's health address answers
# on its own port (MiraServe must listen on it after a switch).
sw_panel_port_code() {
    local code
    [[ -n "$1" && -n "$2" && "$2" != 443 ]] || return 0
    code="$(curl -sk -m 15 -o /dev/null -w '%{http_code}' --resolve "${1}:${2}:127.0.0.1" "https://${1}:${2}/api/v1/health" 2>/dev/null || true)"
    printf '%s' "${code%% *}"
}

sw_hook_panel_host() {
    sw_hook_psql -c "SELECT value FROM panel_settings WHERE key = 'hostname'" 2>/dev/null | head -n 1 || true
}

# Table web_proxy_sites (which sites are proxies): the conversion writes it.
# Saved as COPY text, and kept only when it is that and nothing else:
# lines of fields (tab between them) in which every backslash starts an
# escape PostgreSQL writes (\\ \b \f \n \r \t \v, octal, hex, a field \N),
# all with as many fields, UTF-8, no NUL, the last line ended.
sw_copy_text_ok() { # <file>
    /usr/bin/python3 -I - "$1" <<'PY'
import re, sys
field = r"(?:\\N|(?:[^\\\t\n\r\x00]|\\[\\bfnrtv]|\\[0-7]{1,3}|\\x[0-9A-Fa-f]{1,2})*)"
line_re = re.compile(field + r"(?:\t" + field + r")*")
try:
    with open(sys.argv[1], "rb") as f:
        data = f.read((64 << 20) + 1)
    text = data.decode("utf-8")
except (OSError, UnicodeError):
    sys.exit(1)
if len(data) > 64 << 20 or (text and not text.endswith("\n")):
    sys.exit(1)
width = None
for line in text.split("\n")[:-1]:
    if line_re.fullmatch(line) is None:
        sys.exit(1)
    n = line.count("\t") + 1
    if width is None:
        width = n
    elif n != width:
        sys.exit(1)
PY
}
sw_hook_db_save() {
    sw_hook_psql -c "COPY web_proxy_sites TO STDOUT" > "$1/web_proxy_sites.copy" || return 1
    sw_copy_text_ok "$1/web_proxy_sites.copy" && return 0
    rm -f -- "$1/web_proxy_sites.copy"
    echo "table web_proxy_sites: the database's answer is not COPY text data" >&2
    return 1
}
# Only the rows of the domains the snapshot knows go back; a domain made
# after the snapshot keeps its row. (The panel refuses changes while a
# switch holds the lock; this is the second line of defence.)
sw_hook_db_restore() {
    [[ -f "$1/web_proxy_sites.copy" ]] || return 0
    local list
    list="$(cut -f1 "$1/sites.tsv" 2>/dev/null | grep -E '^[a-z0-9.-]+$' | sed "s/.*/'&'/" | paste -sd, -)"
    [[ -n "$list" ]] || list="''"
    sw_copy_text_ok "$1/web_proxy_sites.copy" || { echo "$1/web_proxy_sites.copy is not COPY text data" >&2; return 1; }
    # One transaction; the rows go in on psql's data path (\copy … FROM
    # pstdin), never through its command parser.
    sw_hook_psql -q -1 -v ON_ERROR_STOP=1 -c "DELETE FROM web_proxy_sites WHERE domain IN (${list})" \
        -c '\copy web_proxy_sites FROM pstdin' < "$1/web_proxy_sites.copy" >/dev/null
}

# "domain<TAB>pattern" of every active regular-expression redirect.
sw_hook_regex_redirects() {
    sw_hook_psql -c "SELECT d.domain, r.source_path FROM url_redirects r JOIN domains d ON d.id = r.domain_id WHERE r.is_active AND r.is_regex ORDER BY 1, 2"
}

# "domain<TAB>/folder/" of every password-protected folder (its address must
# keep answering 401 after a switch).
sw_hook_protected() {
    sw_hook_psql -c "SELECT d.domain, '/' || CASE WHEN trim(both '/' from p.directory_path) = '' THEN '' ELSE trim(both '/' from p.directory_path) || '/' END FROM directory_privacy p JOIN domains d ON d.id = p.domain_id WHERE p.is_active ORDER BY 1, 2"
}

# "domain<TAB>first protected extension" of every site with hotlink protection.
sw_hook_hotlink() {
    sw_hook_psql -c "SELECT d.domain, split_part(h.protected_extensions, ',', 1) FROM hotlink_protection h JOIN domains d ON d.id = h.domain_id WHERE h.is_enabled ORDER BY 1"
}

# The server's first global IPv6 address (nothing when it has none).
sw_hook_ipv6() {
    ip -6 -o addr show scope global 2>/dev/null | awk '{ print $4 }' | cut -d/ -f1 | grep -v '^fe80' | head -n 1 || true
}

# sw_hook_served_cert <host>: the SHA-256 fingerprint of the certificate the
# web server on 127.0.0.1:443 presents for <host> (SNI); empty: none.
sw_hook_served_cert() {
    timeout 15 openssl s_client -connect 127.0.0.1:443 -servername "$1" < /dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed -n 's/^.*Fingerprint=//p'
}
sw_hook_nginx_pkg_installed() { dpkg-query -W -f='${Status}' nginx-common 2>/dev/null | grep -q 'install ok installed'; }
# (The Nginx packages are never purged. nginx-common's purge
# removes /var/log/nginx — the variant writes every site's access log there
# — and a purge would run while no web server is up. A roll back leaves the
# packages installed, stopped and masked; the next switch to Nginx uses them.)

# Install the target without starting it. Runs in a shell of its own with
# the installer's strict options: an error anywhere inside is this
# function's failure, not the end of the switch script.
sw_hook_install() {
    local target="$1"
    if [[ "$target" == "nginx" ]]; then
        if command -v nginx >/dev/null 2>&1 && [[ -f /etc/nginx/nginx.conf && -f /etc/nginx/sites-available/amira-solo-panel.conf ]]; then
            # Installed by an earlier switch, stopped and masked by a roll back.
            systemctl stop nginx >/dev/null 2>&1 || true
            # Its panel site listens on the panel port solo.toml has now.
            sw_nginx_panel_port apply "${SW_PANEL_PORT:-$(sw_panel_port)}" || return 1
            return 0
        fi
        sw_log STEP "Installing the Nginx component (not started)..."
        systemctl unmask nginx >/dev/null 2>&1 || true
        # Packages start their service on install: forbid it for this step.
        if [[ ! -e /usr/sbin/policy-rc.d ]]; then
            printf '#!/bin/sh\n# amira-solo-switch-webserver (removed at the end of the switch)\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d
            SW_POLICY_RC_D=1
        fi
        # (The package is there but its files in /etc/nginx are not: dpkg
        # does not write configuration files again unless it is told to.)
        sw_strict '
            if command -v nginx >/dev/null 2>&1 && [[ ! -f /etc/nginx/nginx.conf ]]; then
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall -o Dpkg::Options::=--force-confmiss nginx-common nginx nginx-extras
            fi
            source "$SCRIPT_DIR/lib/nginx.sh"
            service_enable_start() { :; }
            mkdir -p /var/log/nginx && chown root:adm /var/log/nginx && chmod 0755 /var/log/nginx || exit 1
            install_nginx' && sw_install_verify nginx
        local rc=$?
        sw_policy_cleanup
        systemctl stop nginx >/dev/null 2>&1 || true
        # The package's own script unmasks its unit (deb-systemd-helper); it
        # stays masked until the cut over starts it.
        systemctl mask nginx >/dev/null 2>&1 || true
        return "$rc"
    fi
    sw_log STEP "Setting up MiraServe (not started)..."
    sw_strict '
        AMIRA_SOLO_WEB_SERVER=miraserve MIRASERVE_NO_START=1 MIRASERVE_KEEP_TOML=1 install_miraserve || exit 1' && sw_install_verify miraserve
}

# sw_nginx_panel_port check|apply <port>: the Nginx panel site's own port
# (the managed pair in the server block that listens on 443: one IPv4 and
# one IPv6 `listen` of the same port, or the IPv4 one alone) becomes
# <port> (nothing to do for 443 or 80) — nothing else in the
# file changes, its mode and owner stay, nothing is written when the port
# is already right. `check` only says whether that pair can be found.
# Returns 3 when it cannot (another listener was added to that block, or
# the block is not there), 4 for a port that cannot be the panel's.
SW_PANEL_PORT_PY="$(cat <<'PYEOF'
import os, re, sys, tempfile
mode, path, port = sys.argv[1], sys.argv[2], sys.argv[3]
if not re.fullmatch(r"[0-9]{1,5}", port) or not (1 <= int(port) <= 65535):
    sys.exit(4)
with open(path, encoding="utf-8") as f:
    text = f.read()
lines = text.split("\n")
# Every listen line of the server blocks: (line, address part, params).
LISTEN = re.compile(r"^(\s*listen\s+)(\S+?)(\s+[^;#]*)?;\s*(#.*)?$")
blocks, depth, cur = [], 0, None
for i, line in enumerate(lines):
    code = line.split("#", 1)[0]
    if depth == 0 and re.match(r"\s*server\s*\{", code):
        cur = []
    elif cur is not None and depth == 1 and re.match(r"\s*listen\s", code):
        m = LISTEN.match(line)
        if not m:
            sys.exit(3)
        cur.append((i, m.group(2), m.group(3) or ""))
    depth += code.count("{") - code.count("}")
    if depth == 0 and cur is not None:
        blocks.append(cur)
        cur = None
def port_of(spec):
    m = re.fullmatch(r"(?:\[[0-9a-fA-F:.]*\]:|[^\[\]:]+:)?([0-9]{1,5})", spec)
    return m.group(1) if m else None
panel = [b for b in blocks if any(port_of(a) == "443" for _, a, _ in b)]
if len(panel) != 1:
    sys.exit(3)
has_v6_443 = any(a == "[::]:443" for _, a, _ in panel[0])
own = [(i, a, prm) for i, a, prm in panel[0] if port_of(a) not in ("80", "443")]
# The panel site's own pair: `listen N ssl;` and, when the 443 listeners
# have an IPv6 one, `listen [::]:N ssl;` — no address bound, TLS. Anything
# else is someone's own listener: refused, never rewritten.
for _, a, prm in own:
    if not (re.fullmatch(r"[0-9]{1,5}", a) or re.fullmatch(r"\[::\]:[0-9]{1,5}", a)):
        sys.exit(3)
    if not re.search(r"(^|\s)ssl(\s|$)", prm):
        sys.exit(3)
if own:
    ports = {port_of(a) for _, a, _ in own}
    if len(ports) != 1 or sorted(a.startswith("[") for _, a, _ in own) != ([False, True] if has_v6_443 else [False]):
        sys.exit(3)
    cur_port = ports.pop()
else:
    cur_port = None
# The panel on 443 or 80: served by those listeners; a pair left from an
# earlier panel port is removed (it would keep that port bound).
if port in ("80", "443"):
    if mode == "check" or not own:
        sys.exit(0)
    drop = {i for i, _, _ in own}
    lines = [l for n, l in enumerate(lines) if n not in drop]
elif not own:
    # No pair left (an earlier switch with the panel on 443 or 80): written
    # again after the block's last listener, as the installer writes it.
    if mode == "check":
        sys.exit(0)
    last = max(i for i, _, _ in panel[0])
    indent = re.match(r"^(\s*)", lines[last]).group(1)
    pair = [indent + "listen " + port + " ssl;"] + ([indent + "listen [::]:" + port + " ssl;"] if has_v6_443 else [])
    lines[last + 1:last + 1] = pair
else:
    if mode == "check" or cur_port == port:
        sys.exit(0)
    for i, a, _ in own:
        m = LISTEN.match(lines[i])
        lines[i] = m.group(1) + ("[::]:" if a.startswith("[") else "") + port + (m.group(3) or "") + ";" + ((" " + m.group(4)) if m.group(4) else "")
st = os.stat(path)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".amira-panel-port-")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.chmod(tmp, st.st_mode & 0o7777)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)
except BaseException:
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    raise
PYEOF
)"
sw_nginx_panel_port() {
    local mode="$1" port="$2" f=/etc/nginx/sites-available/amira-solo-panel.conf
    [[ -n "$port" && -f "$f" && ! -L "$f" ]] || return 0
    /usr/bin/python3 -I -c "$SW_PANEL_PORT_PY" "$mode" "$f" "$port"
}

# sw_install_verify <server>: what the install step must have left behind,
# checked after it — a step that "succeeded" with a failed command in the
# middle does not get past this.
sw_install_verify() {
    local missing=()
    if [[ "$1" == "nginx" ]]; then
        command -v nginx >/dev/null 2>&1 || missing+=("the nginx program")
        [[ -f /etc/nginx/nginx.conf ]] || missing+=("/etc/nginx/nginx.conf")
        [[ -f /etc/nginx/sites-available/amira-solo-panel.conf ]] || missing+=("the panel's Nginx site")
        [[ "$(stat -c '%U:%G' /var/log/nginx 2>/dev/null)" == "root:adm" ]] || missing+=("/var/log/nginx owned by root:adm")
        [[ ${#missing[@]} -gt 0 ]] || nginx -t >/dev/null 2>&1 || missing+=("a configuration that passes nginx -t")
    else
        [[ -x "$MIRASERVE_BIN_DEST" ]] || missing+=("$MIRASERVE_BIN_DEST")
        [[ -f "$MIRASERVE_CONF" ]] || missing+=("$MIRASERVE_CONF")
        [[ -f "$MIRASERVE_SUDOERS" ]] || missing+=("$MIRASERVE_SUDOERS")
        [[ -x /usr/local/sbin/amira-solo-switch-webserver ]] || missing+=("the switch command")
        [[ "$(stat -c '%U' "$MIRASERVE_SITE_LOG_DIR" 2>/dev/null)" == "$AMIRA_USER" ]] || missing+=("${MIRASERVE_SITE_LOG_DIR} owned by ${AMIRA_USER}")
        # Never the panel user's: root's nginx -t.
        if [[ -e /var/log/nginx ]]; then
            [[ "$(stat -c '%U' /var/log/nginx 2>/dev/null)" == root ]] || missing+=("/var/log/nginx owned by root")
        fi
        # What the panel needs at run time: read
        # MiraServe's logs (ACL, also on files made later), read the users
        # files' folder through MiraServe, its configuration as a plain file.
        local acl
        acl="$(getfacl -p "$MIRASERVE_LOG_DIR" 2>/dev/null)"
        grep -q "^user:${AMIRA_USER}:r-x" <<< "$acl" || missing+=("the panel's read access to ${MIRASERVE_LOG_DIR} (ACL user:${AMIRA_USER}:r-x)")
        grep -q "^default:user:${AMIRA_USER}:r" <<< "$acl" || missing+=("the default ACL on ${MIRASERVE_LOG_DIR} (default:user:${AMIRA_USER}:r)")
        [[ -d /etc/miraserve/auth && ! -L /etc/miraserve/auth ]] || missing+=("/etc/miraserve/auth")
        [[ -d /etc/miraserve/lists && ! -L /etc/miraserve/lists ]] || missing+=("/etc/miraserve/lists")
        [[ -f "$MIRASERVE_CONF" && ! -L "$MIRASERVE_CONF" ]] || missing+=("$MIRASERVE_CONF as a plain file")
    fi
    [[ ${#missing[@]} -eq 0 ]] && return 0
    sw_log ERROR "  the install step ended without: $(IFS=';'; echo "${missing[*]}")"
    return 1
}

# sw_strict <commands>: the install step in a bash process of its own (a
# subshell's `set -e` is switched off by a `… || sw_rollback` caller). The
# component libraries are run the
# way install.sh runs them (their own return status, pipefail; they are not
# written for errexit: `grep` finding nothing is not a failure there); their
# result is then checked by sw_install_verify. The process is noted in the
# journal: a recovery waits for it.
sw_strict() {
    # Root works in the panel user's folders (ACLs, the configuration): that
    # user's processes are stopped meanwhile.
    sw_freeze_panel_user
    # The child changes nothing until its process number is in the journal
    # (a recovery must be able to wait for it). It waits for a "go" file.
    local go
    go="$(sw_mktemp -u)"
    bash -c '
        for _ in $(seq 1 1200); do [[ -e "$3" ]] && break; /usr/bin/sleep 0.05; done
        [[ -e "$3" ]] || exit 97
        SCRIPT_DIR="$1"
        source "$SCRIPT_DIR/lib/common.sh" >/dev/null 2>&1
        # The panel port solo.toml has (common.sh sets the installer default).
        [[ -n "${4:-}" ]] && PANEL_PORT="$4"
        source "$SCRIPT_DIR/lib/miraserve.sh"
        set +e -u -o pipefail       # as install.sh runs a component; every step returns its failure
        eval "$2"
    ' sw-install "$SCRIPT_DIR" "$1" "$go" "${SW_PANEL_PORT:-$(sw_panel_port)}" &
    SW_CHILD_PID=$!
    if ! sw_journal_note "install_pid=$SW_CHILD_PID"; then
        kill -KILL "$SW_CHILD_PID" 2>/dev/null; wait "$SW_CHILD_PID" 2>/dev/null; SW_CHILD_PID=""
        sw_log ERROR "  the install step could not be noted in the journal: not started"
        return 1
    fi
    : > "$go"
    local rc
    wait "$SW_CHILD_PID"; rc=$?
    SW_CHILD_PID=""
    rm -f -- "$go"
    # The panel user goes on once root's step is over.
    sw_thaw_panel_user
    return "$rc"
}

# sw_kill_tree <signal> <pid>: the process and all its descendants.
sw_kill_tree() {
    local sig="$1" pid="$2" child
    for child in $(pgrep -P "$pid" 2>/dev/null); do sw_kill_tree "$sig" "$child"; done
    kill -"$sig" "$pid" 2>/dev/null
}

# sw_reap_child: a signal ends `wait` at once and the trap starts the roll
# back while the install step goes on. The roll back
# first lets it end (a dpkg killed in the middle leaves a broken package),
# at most 5 minutes, then stops it.
sw_reap_child() {
    local pid="${SW_CHILD_PID:-}" t0=$SECONDS
    [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null || { SW_CHILD_PID=""; return 0; }
    sw_log WARN "  the install step (process ${pid}) is still running: waiting for it to end before the roll back..."
    while kill -0 "$pid" 2>/dev/null && (( SECONDS - t0 < 300 )); do /usr/bin/sleep 0.2; done
    if kill -0 "$pid" 2>/dev/null; then
        sw_log WARN "  …it still runs after 5 minutes: stopped."
        # Its children too (an apt-get or a conversion it started).
        sw_kill_tree TERM "$pid"; /usr/bin/sleep 5; sw_kill_tree KILL "$pid"
    fi
    wait "$pid" 2>/dev/null
    SW_CHILD_PID=""
}

# /var/log/nginx on Nginx: root:adm 0755, the package's own — on the first
# switch and on every later one alike (also when the package was installed
# already). Also on MiraServe (the panel's per-site
# logs are in /var/log/miraserve-sites).
sw_nginx_log_dir() {
    mkdir -p /var/log/nginx && chown root:adm /var/log/nginx && chmod 0755 /var/log/nginx
}

# sw_prune_snapshots <keep>: the switch's snapshots of earlier switches
# beyond the newest <keep> go (each holds a copy of the configuration; the
# new one makes <keep>+1). Only folders of the switch's own name pattern,
# never through a link.
sw_prune_snapshots() {
    local keep="$1" d
    find /root -maxdepth 1 -type d -regextype posix-extended -regex '/root/amira-switch-[0-9]{14}(-r[0-9]+)?' -printf '%f\n' 2>/dev/null \
        | sort -r | tail -n +$((keep + 1)) | while read -r d; do
            [[ -n "$d" && ! -L "/root/$d" ]] && rm -rf -- "/root/$d"
        done
    return 0
}

sw_hook_convert() {
    # AMIRA_SWITCH_PID: the conversion ends itself when this switch is gone
    # (it must not go on writing under a recovery).
    # AMIRA_SWITCH_ACCEPT_LOSS: what the owner accepted to lose is a note,
    # anything else not carried over fails the conversion.
    # To MiraServe: solo.toml gets its [web.miraserve] section only after
    # the conversion (sw_hook_panel_config); the conversion writes the panel
    # site with the SAME names and port that section will hold, so the panel
    # answers by its addresses from MiraServe's first request.
    local names="" port=""
    if [[ "$1" == "miraserve" ]]; then
        names="$(_miraserve_panel_names | paste -sd, -)"
        # The port solo.toml's [panel] has (what miraserve_configure_solo_toml
        # writes next), else the installer's.
        port="${SW_PANEL_PORT:-$(sw_panel_port)}"
        port="${port:-${PANEL_PORT:-}}"
    fi
    sudo -u "${AMIRA_USER:-amira}" env AMIRA_SWITCH_PID="$$" AMIRA_SWITCH_ACCEPT_LOSS="${AMIRA_SWITCH_ACCEPT_LOSS:-0}" \
        AMIRA_SWITCH_PANEL_HOSTS="$names" AMIRA_SWITCH_PANEL_PORT="$port" \
        "${AMIRA_HOME_DEFAULT}/bin/amira-solo" webserver convert "$1"
}

# solo.toml and what the panel's unit waits for.
sw_hook_panel_config() {
    local target="$1" toml="${AMIRA_HOME_DEFAULT}/config/solo.toml" lists_off=0
    # The kill switch of the address lists (`[web.miraserve] deny_lists =
    # false`) is the owner's: kept across the rewrite, in both directions
    # (the conversion already read it).
    local rc=0
    sw_toml_lists_off "$toml" || rc=$?
    case "$rc" in
        0) lists_off=1 ;;
        2) return 1 ;;
    esac
    toml_set_nginx "$toml" || return 1
    mkdir -p "/etc/systemd/system/amira-solo.service.d"
    if [[ "$target" == "miraserve" ]]; then
        ( set -eo pipefail; miraserve_configure_solo_toml "$toml"; miraserve_write_panel_dropin ) || return 1
    else
        rm -f "/etc/systemd/system/amira-solo.service.d/webserver.conf"
    fi
    if (( lists_off )); then
        sw_toml_put_lists_off "$toml" || return 1
    fi
    safe_fs meta "$toml" "${AMIRA_USER:-amira}:${AMIRA_GROUP:-amira}" - || return 1
}

# sw_toml_lists_off <solo.toml>: `[web.miraserve] deny_lists = false` is set.
sw_toml_lists_off() {
    # 0: switched off; 1: not; 2: the file cannot be read (never "on").
    local v
    v="$(sw_toml_get "$1" web.miraserve.deny_lists)" || return 2
    [[ "$v" == "false" ]]
}

# sw_toml_put_lists_off <solo.toml>: `deny_lists = false` in [web.miraserve]
# (the section made when it is not there: Nginx keeps it for the next switch).
sw_toml_put_lists_off() {
    local text tmp rc
    text="$(safe_fs read "$1" - -)" || return 1
    tmp="$(sw_mktemp)" || return 1
    /usr/bin/python3 -I -c '
import re, sys, tomllib
text = sys.stdin.read()
def off(t):
    try:
        return tomllib.loads(t).get("web", {}).get("miraserve", {}).get("deny_lists") is False
    except Exception:
        return None
if off(text):
    out = text
else:
    lines, done = text.splitlines(), False
    res = []
    for line in lines:
        res.append(line)
        if not done and re.match(r"^\s*\[\s*web\s*\.\s*miraserve\s*\]\s*(#.*)?$", line):
            res.append("deny_lists = false")
            done = True
    if not done:
        res += ["", "[web.miraserve]", "# Address lists switched off (kept across web server switches).", "deny_lists = false"]
    out = "\n".join(res).rstrip("\n") + "\n"
    # Written only as valid TOML that says it.
    if not off(out):
        sys.exit(1)
sys.stdout.write(out)
' <<< "$text" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    safe_fs write "$1" "${AMIRA_USER:-amira}:${AMIRA_GROUP:-amira}" 0600 < "$tmp"
    rc=$?
    rm -f -- "$tmp"
    return "$rc"
}

sw_policy_cleanup() {
    if [[ "${SW_POLICY_RC_D:-0}" == "1" ]]; then
        rm -f /usr/sbin/policy-rc.d
        SW_POLICY_RC_D=0
    fi
    return 0
}

# ── the switch ──────────────────────────────────────────────────────────────
# The lock: flock(1) on file descriptor 9, held for the whole run. The kernel
# drops it when the process ends — however it ends, also by SIGKILL. The
# file itself means nothing; only a holder does. It is NEVER removed: every
# run must lock the same inode.
sw_lock_take() {
    sw_lock_file "$SW_LOCK" || return 1
    { exec 9<"$SW_LOCK"; } 2>/dev/null || return 1
    flock -w 5 9 || { exec 9>&-; return 1; }
    SW_LOCK_MINE=1
    SW_TMPDIR="$SW_TMPDIR_DEFAULT"
    rm -rf -- "$SW_TMPDIR" && mkdir -m 0700 -- "$SW_TMPDIR" || SW_TMPDIR=""
    return 0
}

# sw_journal <stage>: what a later run needs to roll this one back. Written
# and synced to disk BEFORE the step; when that fails the step is not
# taken: returns 1, and the caller stops.
sw_journal() {
    [[ -n "${SW_SNAP:-}" ]] || { SW_STAGE="$1"; return 0; }
    local dir
    dir="$(dirname "$SW_JOURNAL")"
    if mkdir -p "$dir" \
        && printf 'snap=%s\ncurrent=%s\ntarget=%s\nstage=%s\n' "$SW_SNAP" "$SW_CURRENT" "$SW_TARGET" "$1" > "${SW_JOURNAL}.tmp" \
        && sync -- "${SW_JOURNAL}.tmp" 2>/dev/null \
        && mv -f "${SW_JOURNAL}.tmp" "$SW_JOURNAL" \
        && sync -- "$dir" 2>/dev/null \
        && [[ "$(sed -n 's/^stage=//p' "$SW_JOURNAL" 2>/dev/null)" == "$1" ]]; then
        SW_JOURNAL_MINE=1
        SW_STAGE="$1"
        return 0
    fi
    sw_log ERROR "The switch journal ${SW_JOURNAL} could not be written (disk full or read-only?): the step '$1' is not taken."
    return 1
}

# sw_journal_note <key=value>: one more line in the journal (the install's
# process: a SIGKILL of the script leaves it running).
sw_journal_note() {
    # Durable: appended, synced, read back.
    [[ -f "$SW_JOURNAL" ]] || return 1
    printf '%s\n' "$1" >> "$SW_JOURNAL" && sync -- "$SW_JOURNAL" 2>/dev/null && grep -qxF -- "$1" "$SW_JOURNAL"
}

# journal_get <key>
journal_get() { sed -n "s/^$1=//p" "$SW_JOURNAL" 2>/dev/null | tail -n 1; }

# The end of every run, whatever happened: the lock, the journal and
# policy-rc.d go, the panel runs, one last line says what the state is.
sw_finish() {
    trap - EXIT
    trap '' INT TERM HUP QUIT PIPE ALRM USR1 USR2
    if [[ "${SW_DONE:-0}" != "1" ]]; then
        # The script ended where nobody expected it (an error of the shell, a
        # signal that is not handled). After the snapshot that is a failed
        # switch like any other: roll back.
        case "${SW_STAGE:-preconditions}" in
            prepare | "cut over" | verify)
                if [[ "${SW_ROLLING_BACK:-0}" == "1" ]]; then
                    SW_RESULT=2
                    SW_SUMMARY="SWITCH FAILED and the ROLL BACK IS INCOMPLETE: the roll back itself ended unexpectedly. Snapshot: ${SW_SNAP:-?}"
                else
                    sw_do_rollback "the script ended unexpectedly at '${SW_STAGE}'"
                fi ;;
            *)
                SW_RESULT=2
                SW_SUMMARY="SWITCH FAILED: the script ended unexpectedly at '${SW_STAGE:-preconditions}', before anything was switched. Look at the lines above." ;;
        esac
    fi
    sw_policy_cleanup
    # The journal stays when the roll back is incomplete (exit 2): the next
    # run tries the roll back again.
    if [[ "${SW_JOURNAL_MINE:-0}" == "1" && "${SW_RESULT}" != 2 ]]; then rm -f "$SW_JOURNAL" "${SW_JOURNAL}.tmp"; fi
    sw_thaw_panel_user
    sw_maint_release
    if [[ "${SW_LOCK_MINE:-0}" == "1" ]]; then
        [[ -n "${SW_TMPDIR:-}" ]] && rm -rf -- "$SW_TMPDIR"
        exec 9>&- 7>&-
    fi
    if [[ "${SW_RESULT}" -ne 3 && "${SW_RESULT}" -ne 64 && "${SW_TOUCHED:-0}" == "1" ]]; then
        systemctl start amira-solo >/dev/null 2>&1 || true
    fi
    echo ""
    if [[ "$SW_RESULT" -eq 0 ]]; then sw_log OK "$SW_SUMMARY"; else sw_log ERROR "$SW_SUMMARY"; fi
    exit "$SW_RESULT"
}

sw_refuse() {
    SW_RESULT=3; SW_DONE=1
    SW_SUMMARY="SWITCH NOT STARTED (nothing was changed): $1"
    exit 3
}

# Restore the snapshot exactly and start the previous server. Sets SW_RESULT
# (1: everything is as before; 2: not everything) and SW_SUMMARY. Never
# exits, never stops at a failing step. The previous server is started
# BEFORE anything of the target is cleaned up, so the time without a web
# server is as short as it can be.
sw_do_rollback() {
    local reason="$1" ok=1 n
    SW_ROLLING_BACK=1
    trap '' INT TERM HUP QUIT PIPE ALRM USR1 USR2                      # a second Ctrl-C must not leave half a roll back
    sw_log ERROR "Switch failed at '${SW_STAGE}': ${reason}"
    sw_reap_child
    sw_log STEP "Rolling back to ${SW_CURRENT} from ${SW_SNAP} ..."
    systemctl stop amira-solo >/dev/null 2>&1 || true
    local target_failed=0
    systemctl is-failed --quiet "$(unit_of "$SW_TARGET")" 2>/dev/null && target_failed=1
    systemctl stop "$(unit_of "$SW_TARGET")" >/dev/null 2>&1 || true
    [[ "$target_failed" == 1 ]] || sw_stop_note "$SW_TARGET"
    sw_policy_cleanup
    # Nginx packages this attempt installed stay installed (never purged):
    # their files stay too (the next attempt uses them, and the panel's
    # tasks keep finding Nginx installed). The package's
    # log-rotation rule is parked as on any server that runs MiraServe.
    local keep_nginx=0
    if [[ "$SW_TARGET" == "nginx" && "$(cat "$SW_SNAP/nginx-pkg" 2>/dev/null)" == "absent" && -d /etc/nginx ]] && sw_hook_nginx_pkg_installed; then
        keep_nginx=1
        rm -rf "$SW_SNAP/nginx-kept"; mkdir -p "$SW_SNAP/nginx-kept"
        cp -a /etc/nginx "$SW_SNAP/nginx-kept/etc-nginx" 2>/dev/null || keep_nginx=0
        [[ -f /etc/logrotate.d/nginx ]] && cp -a /etc/logrotate.d/nginx "$SW_SNAP/nginx-kept/logrotate"
    fi
    snapshot_restore "$SW_SNAP" || { ok=0; sw_log ERROR "  files could not be restored from $SW_SNAP/files.tar (the files that differ are listed above)"; }
    if [[ "$keep_nginx" == 1 && ! -e /etc/nginx ]]; then
        cp -a "$SW_SNAP/nginx-kept/etc-nginx" /etc/nginx || { ok=0; sw_log ERROR "  /etc/nginx of the installed package could not be put back (apt-get install --reinstall nginx-common fixes it)"; }
        if [[ -f "$SW_SNAP/nginx-kept/logrotate" && ! -e /etc/logrotate.d/nginx ]]; then cp -a "$SW_SNAP/nginx-kept/logrotate" /etc/logrotate.d/nginx.disabled; fi
    fi
    sw_hook_db_restore "$SW_SNAP" || { ok=0; sw_log ERROR "  table web_proxy_sites could not be restored from $SW_SNAP/web_proxy_sites.copy"; }
    units_restore "$SW_SNAP" || { ok=0; sw_log ERROR "  $SW_SNAP/units is not readable as unit states"; }
    systemctl daemon-reload >/dev/null 2>&1 || true
    # Failed (or killed) in prepare: the previous server was never stopped
    # and its files are as they were — it keeps serving, with no restart.
    # Otherwise restart, not
    # reload: the server must read the restored files afresh.
    if [[ "$SW_STAGE" == "prepare" ]] && systemctl is-active --quiet "$(unit_of "$SW_CURRENT")"; then
        sw_log INFO "  ${SW_CURRENT} was not stopped by this switch: it keeps serving (not restarted)."
    elif ! systemctl restart "$(unit_of "$SW_CURRENT")" >/dev/null 2>&1; then
        ok=0
        sw_log ERROR "  ${SW_CURRENT} did not start: journalctl -u $(unit_of "$SW_CURRENT") -n 30"
    fi
    systemctl start amira-solo >/dev/null 2>&1 || { ok=0; sw_log ERROR "  the panel did not start: journalctl -u amira-solo -n 30"; }
    # Now the target's clean-up. Nginx packages this attempt installed stay
    # installed — stopped and masked, never purged (the purge removes
    # /var/log/nginx with every site's access log).
    if [[ "$SW_TARGET" == "nginx" && "$(cat "$SW_SNAP/nginx-pkg" 2>/dev/null)" == "absent" ]] && sw_hook_nginx_pkg_installed; then
        systemctl stop nginx >/dev/null 2>&1 || true
        systemctl mask nginx >/dev/null 2>&1 || true
        sw_log INFO "  The Nginx packages this attempt installed stay installed, stopped and masked (a later switch uses them; remove them with apt-get remove — not purge — if you want)."
    fi
    sleep "$SW_SETTLE"
    if ! systemctl is-active --quiet "$(unit_of "$SW_CURRENT")"; then
        ok=0
        sw_log ERROR "  ${SW_CURRENT} is not running after the roll back"
    fi
    # The old server serves its old files: a body that differs is a page
    # that changes by itself, not a failed restore (SW_LENIENT).
    # (A recovery in a new run: the same identity as the snapshot's.)
    [[ -n "${SW_PROBE_ID_SET:-}" ]] || sw_probe_id_load "$SW_SNAP"
    probe_all "$SW_CURRENT" "$SW_SITES" > "$SW_SNAP/after-rollback.tsv"
    probe_extra "$SW_CURRENT" "$SW_SITES" "$SW_SNAP/redirects.tsv" "$SW_SNAP/regex-redirects.tsv" "$SW_SNAP/hotlink.tsv" "$(cat "$SW_SNAP/ipv6" 2>/dev/null)" "$SW_SNAP/protected.tsv" > "$SW_SNAP/after-rollback-extra.tsv"
    n=0
    SW_LENIENT=1 compare_probes "$SW_SNAP/before.tsv" "$SW_SNAP/after-rollback.tsv" || n=1
    SW_LENIENT=1 compare_extra "$SW_SNAP/before-extra.tsv" "$SW_SNAP/after-rollback-extra.tsv" || n=1
    if [[ "$n" -ne 0 ]]; then
        ok=0
        sw_log ERROR "  after the roll back not every address answers as before (lines above)"
    fi
    SW_DONE=1
    if [[ "$ok" -eq 1 ]]; then
        SW_RESULT=1
        SW_SUMMARY="SWITCH FAILED and was ROLLED BACK: the server is on ${SW_CURRENT} again, everything is as before. Reason (at '${SW_STAGE}'): ${reason}"
    else
        SW_RESULT=2
        SW_SUMMARY="SWITCH FAILED and the ROLL BACK IS INCOMPLETE — look at the lines above. Snapshot: ${SW_SNAP}. Reason (at '${SW_STAGE}'): ${reason}"
    fi
    return 0
}

sw_rollback() {
    sw_do_rollback "$1"
    exit "$SW_RESULT"
}

# A journal and nobody holds the lock (we hold it now): a switch was killed
# (SIGKILL, power loss) after it had changed something. Roll it back to its
# snapshot, whatever this run was asked for.
sw_recover() {
    local snap stage ipid waited=0
    snap="$(journal_get snap)"; stage="$(journal_get stage)"
    # No change of the panel while the interrupted switch is rolled back.
    sw_maint_take || sw_refuse "an interrupted switch was found, but the panel's changes could not be stopped to roll it back (its maintenance lock); run this again"
    # The killed switch's install (apt-get, dpkg) goes on without it: let it
    # end before anything is restored — a dpkg that is killed in the middle
    # leaves a half-configured package, and one that ends later would undo
    # the roll back (unmask the unit, write its files).
    # A conversion the killed switch left running is stopped (with its
    # children) before anything is restored.
    local cpid
    cpid="$(journal_get convert_pid)"
    if [[ "$cpid" =~ ^[0-9]+$ ]] && grep -qas 'webserver' "/proc/${cpid}/cmdline"; then
        sw_log WARN "The conversion of the interrupted switch is still running (process ${cpid}): stopped."
        sw_kill_tree TERM "$cpid"; /usr/bin/sleep 2; sw_kill_tree KILL "$cpid"
    fi
    ipid="$(journal_get install_pid)"
    if [[ "$ipid" =~ ^[0-9]+$ ]] && grep -qas 'amira-solo/switch' "/proc/${ipid}/cmdline"; then
        sw_log WARN "The install step of the interrupted switch is still running (process ${ipid}); waiting for it to end (at most 5 minutes)..."
        local t0=$SECONDS
        while kill -0 "$ipid" 2>/dev/null && grep -qas 'amira-solo/switch' "/proc/${ipid}/cmdline"; do
            sleep 1
            waited=$((SECONDS - t0))
            if [[ "$waited" -ge 300 ]]; then
                sw_refuse "the install step of an interrupted switch is still running (process ${ipid}); run this again when it has ended"
            fi
        done
        sw_log INFO "…it ended after $((SECONDS - t0)) s."
    fi
    SW_JOURNAL_MINE=1
    if [[ -z "$snap" || ! -f "$snap/files.tar" ]]; then
        SW_RESULT=2; SW_DONE=1
        SW_SUMMARY="An interrupted switch was found (${SW_JOURNAL}) but its snapshot (${snap:-none named}) is not there. Nothing was changed; look at the web servers by hand."
        SW_JOURNAL_MINE=0
        exit 2
    fi
    SW_SNAP="$snap"; SW_SITES="$snap/sites.tsv"
    SW_CURRENT="$(journal_get current)"; SW_TARGET="$(journal_get target)"; SW_STAGE="${stage:-prepare}"
    SW_TOUCHED=1
    # A switch killed while it installed Nginx left its policy-rc.d behind.
    if grep -qs '^# amira-solo-switch-webserver' /usr/sbin/policy-rc.d; then rm -f /usr/sbin/policy-rc.d; fi
    sw_log WARN "A switch ${SW_CURRENT} → ${SW_TARGET} was interrupted at '${SW_STAGE}' (killed: its lock had no holder any more). Rolling it back first."
    sw_do_rollback "the switch was killed at '${SW_STAGE}' — this run RECOVERED it"
    if [[ "$SW_RESULT" == "1" ]]; then
        SW_SUMMARY="RECOVERED: an interrupted switch (${SW_CURRENT} → ${SW_TARGET}, killed at '${SW_STAGE}') was rolled back; the server is on ${SW_CURRENT}, everything is as before. Nothing else was done: run the command again to switch."
    fi
    exit "$SW_RESULT"
}

# sw_is_serving <server>: running, enabled (MiraServe: allowed to run) and
# some site or the panel answers.
sw_is_serving() {
    local unit domain cert kind code body
    unit="$(unit_of "$1")"
    systemctl is-active --quiet "$unit" || return 1
    [[ "$(systemctl is-enabled "$unit" 2>/dev/null | head -n 1)" == enabled* ]] || return 1
    [[ "$1" != "miraserve" || -e "$SW_MIRASERVE_MARKER" ]] || return 1
    body="$(sw_mktemp)"
    while IFS=$'\t' read -r domain cert kind; do
        [[ -z "$domain" ]] && continue
        code="$(fetch "$domain" "$(scheme_for "$1" "$cert")" / "$body")"; code="${code%%$'\t'*}"
        if [[ "$code" != "000" ]]; then rm -f "$body"; return 0; fi
    done < <(sw_hook_sites 2>/dev/null)
    rm -f "$body"
    # No site, or none answers: the port at least.
    code="$(curl -sk -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1/ 2>/dev/null || true)"
    [[ -n "$code" && "$code" != "000" ]]
}

sw_main() {
    SW_TARGET="${1:-}"
    SW_STAGE="preconditions"
    SW_RESULT=2; SW_DONE=0; SW_LOCK_MINE=0; SW_POLICY_RC_D=0; SW_TOUCHED=0; SW_ROLLING_BACK=0; SW_JOURNAL_MINE=0
    SW_SUMMARY=""; SW_SNAP=""; SW_CURRENT=""; SW_SITES=""; SW_PANEL_PAGE=""; SW_PANEL_HEALTH=""
    case "$SW_TARGET" in
        nginx | miraserve) ;;
        *) echo "usage: $0 nginx|miraserve" >&2; exit 64 ;;
    esac
    trap sw_finish EXIT
    # Ctrl-C, a kill, a closed terminal — any signal that would end the
    # script — after the switch began: roll back, do not leave half a switch.
    trap 'case "$SW_STAGE" in preconditions | snapshot) sw_refuse "interrupted" ;; *) sw_rollback "interrupted" ;; esac' INT TERM HUP QUIT PIPE ALRM USR1 USR2

    # ── P. preconditions: nothing is touched ────────────────────────────────
    local toml="${AMIRA_HOME_DEFAULT}/config/solo.toml"
    [[ "$(id -u)" -eq 0 ]] || sw_refuse "this script must run as root"
    # The lock first: while another switch runs, solo.toml says nothing reliable.
    sw_lock_take || sw_refuse "another switch is running (it holds ${SW_LOCK})"
    # No upgrade at the same time (fd 7, held for the whole run), none
    # interrupted: it is recovered by running the upgrade again.
    sw_lock_file "$SW_UPGRADE_LOCK" && { exec 7<"$SW_UPGRADE_LOCK"; } 2>/dev/null && flock -n 7 \
        || sw_refuse "an upgrade of the panel is running (it holds ${SW_UPGRADE_LOCK}); switch when it has ended"
    [[ -f "$SW_UPGRADE_JOURNAL" ]] \
        && sw_refuse "an interrupted upgrade must be recovered first (${SW_UPGRADE_JOURNAL}): run the upgrade again, then switch"
    # A switch that was killed after it had changed something — BEFORE the
    # files a roll back itself replaces are looked at (a switch killed while
    # solo.toml was being restored must still be recovered).
    [[ -f "$SW_JOURNAL" ]] && sw_recover
    [[ -f "$toml" && -x "${AMIRA_HOME_DEFAULT}/bin/amira-solo" ]] || sw_refuse "Amira Solo is not installed here (${AMIRA_HOME_DEFAULT}/config/solo.toml, ${AMIRA_HOME_DEFAULT}/bin/amira-solo)"
    SW_CURRENT="$(toml_web_server "$toml")" || sw_refuse "${toml} cannot be read as TOML: fix it first"
    # The switch rewrites its web server part: a form it cannot rewrite
    # safely is refused here, before anything is changed.
    sw_toml_strip_web "$toml" check || sw_refuse "the [web] part of ${toml} is written in a form the switch cannot rewrite safely: keep [web] and [web.miraserve] as plain tables, then run this again"
    if [[ "$SW_CURRENT" == "$SW_TARGET" ]]; then
        # "Nothing to do" only when the target really serves.
        if sw_is_serving "$SW_TARGET"; then
            SW_RESULT=0; SW_DONE=1; SW_SUMMARY="The panel already uses ${SW_TARGET} and it serves; nothing to do."
            exit 0
        fi
        sw_log WARN "The panel uses ${SW_TARGET}, but ${SW_TARGET} was not running, enabled and serving. Starting and enabling it."
        SW_TOUCHED=1
        local other=nginx
        [[ "$SW_TARGET" == "nginx" ]] && other=miraserve
        if systemctl is-active --quiet "$(unit_of "$other")"; then server_off "$other"; fi
        if server_on "$SW_TARGET" >/dev/null 2>&1 && sleep 2 && systemctl is-active --quiet "$(unit_of "$SW_TARGET")"; then
            SW_RESULT=0; SW_DONE=1; SW_SUMMARY="The panel already used ${SW_TARGET}; ${SW_TARGET} was not running or not enabled and is started and enabled now."
            exit 0
        fi
        SW_RESULT=2; SW_DONE=1
        SW_SUMMARY="The panel uses ${SW_TARGET}, and ${SW_TARGET} did not start: journalctl -u $(unit_of "$SW_TARGET") -n 30"
        exit 2
    fi
    if [[ "$SW_TARGET" == "miraserve" ]]; then
        [[ -x "${AMIRA_MIRASERVE_BIN:-/usr/local/bin/miraserve}" ]] || sw_refuse "no miraserve binary (set AMIRA_MIRASERVE_BIN=/path/to/miraserve)"
    fi
    SW_SNAP="/root/amira-switch-$(date +%Y%m%d%H%M%S)"
    local n=2
    while [[ -e "$SW_SNAP" ]]; do SW_SNAP="${SW_SNAP%-r[0-9]*}-r${n}"; n=$((n + 1)); done
    SW_SITES="$SW_SNAP/sites.tsv"
    local scratch losses
    # The panel's writers are drained and held off BEFORE anything is read
    # (the list of domains and the table copy must show the same sites).
    # Ended by sw_finish however this run ends.
    sw_maint_take || sw_refuse "the panel's changes could not be stopped (its maintenance lock)"
    scratch="$(sw_mktemp -d)"
    sw_hook_sites > "$scratch/sites.tsv" 2>/dev/null || { rm -rf "$scratch"; sw_refuse "the list of domains could not be read from the database"; }
    sw_hook_redirects > "$scratch/redirects.tsv" 2>/dev/null || { rm -rf "$scratch"; sw_refuse "the redirects could not be read from the database"; }
    sw_hook_regex_redirects > "$scratch/regex-redirects.tsv" 2>/dev/null || : > "$scratch/regex-redirects.tsv"
    sw_hook_hotlink > "$scratch/hotlink.tsv" 2>/dev/null || : > "$scratch/hotlink.tsv"
    sw_hook_protected > "$scratch/protected.tsv" 2>/dev/null || : > "$scratch/protected.tsv"
    losses="$(sw_hook_losses "$SW_TARGET" 2>/dev/null)" || { rm -rf "$scratch"; sw_refuse "what would be lost on ${SW_TARGET} could not be read (from the database, or the Nginx files)"; }
    if [[ -n "$losses" ]]; then
        if [[ "${AMIRA_SWITCH_ACCEPT_LOSS:-0}" == "1" ]]; then
            sw_log WARN "Not served on ${SW_TARGET} (accepted with AMIRA_SWITCH_ACCEPT_LOSS=1; the settings stay in the database):"
            echo "$losses" | sed 's/^/  /'
        else
            sw_log ERROR "${SW_TARGET} cannot serve these; they would stop working:"
            echo "$losses" | sed 's/^/  /'
            rm -rf "$scratch"
            sw_refuse "$(echo "$losses" | wc -l) thing(s) would be lost on ${SW_TARGET} (listed above). Remove them first, or accept the loss: AMIRA_SWITCH_ACCEPT_LOSS=1"
        fi
    fi

    # The probe identity, once, before anything changes.
    local pid_rc=0 pid_err
    pid_err="$(sw_mktemp)"
    SW_PROBE_ID="$(sw_probe_identity "$SW_TARGET" 2>"$pid_err")" || pid_rc=$?
    if (( pid_rc != 0 )); then
        local why
        why="$(awk 'NR <= 3 { sub(/^amira-solo: /, ""); print }' "$pid_err")"
        rm -f "$pid_err"; rm -rf "$scratch"
        if (( pid_rc == 3 )); then sw_refuse "$why"; fi
        sw_refuse "the visitor address of the checks could not be decided (${why:-no answer})"
    fi
    rm -f "$pid_err"
    [[ "$SW_PROBE_ID" =~ ^[0-9.]*$ ]] || { rm -rf "$scratch"; sw_refuse "the visitor address of the checks is not an address (${SW_PROBE_ID})"; }
    printf '%s\n' "$SW_PROBE_ID" > "$scratch/probe-id"
    SW_PROBE_ID_SET=1

    # An Nginx kept from an earlier switch gets the panel port of solo.toml
    # on its panel site: refused here when that site's own pair of listeners
    # cannot be told apart (another listener was added to it).
    if [[ "$SW_TARGET" == "nginx" ]] && command -v nginx >/dev/null 2>&1 && [[ -f /etc/nginx/nginx.conf && -f /etc/nginx/sites-available/amira-solo-panel.conf ]]; then
        local pport rc=0
        pport="$(sw_panel_port)"
        sw_nginx_panel_port check "$pport" || rc=$?
        if (( rc != 0 )); then
            rm -rf "$scratch"
            sw_refuse "the panel port ${pport} cannot be set on the panel's Nginx site (/etc/nginx/sites-available/amira-solo-panel.conf: besides 443 its 443 server block must have exactly the panel's own pair — \"listen <port> ssl;\" and, when it listens on [::]:443, \"listen [::]:<port> ssl;\" — with no address); edit it, then run this again"
        fi
    fi

    echo ""
    echo "== Switching the web server: ${SW_CURRENT} → ${SW_TARGET} =="

    # ── 0. snapshot ─────────────────────────────────────────────────────────
    SW_STAGE="snapshot"
    # Older snapshots: the newest two stay next to this one (only a switch
    # that takes one prunes).
    sw_prune_snapshots 2
    sw_log STEP "Snapshot into ${SW_SNAP} ..."
    SW_SITES_FILE="$scratch/sites.tsv"
    if ! snapshot_take "$SW_SNAP"; then rm -rf "$scratch"; sw_refuse "the snapshot could not be taken"; fi
    SW_SITES_FILE=""
    mv "$scratch/sites.tsv" "$SW_SITES"; mv "$scratch/redirects.tsv" "$SW_SNAP/redirects.tsv"
    mv "$scratch/regex-redirects.tsv" "$SW_SNAP/regex-redirects.tsv"; mv "$scratch/hotlink.tsv" "$SW_SNAP/hotlink.tsv"; mv "$scratch/protected.tsv" "$SW_SNAP/protected.tsv"; mv "$scratch/probe-id" "$SW_SNAP/probe-id"; rm -rf "$scratch"
    if sw_hook_nginx_pkg_installed; then echo installed > "$SW_SNAP/nginx-pkg"; else echo absent > "$SW_SNAP/nginx-pkg"; fi
    sw_hook_db_save "$SW_SNAP" 2>/dev/null || sw_refuse "table web_proxy_sites could not be saved"
    sw_hook_ipv6 > "$SW_SNAP/ipv6"
    local v6 regex_left
    v6="$(cat "$SW_SNAP/ipv6")"
    [[ -n "$v6" ]] || sw_log INFO "The server has no global IPv6 address: IPv6 is not probed."
    regex_left=0
    while IFS=$'\t' read -r _ n; do [[ -n "$n" && -z "$(regex_literal_path "$n")" ]] && regex_left=$((regex_left + 1)); done < "$SW_SNAP/regex-redirects.tsv"
    [[ "$regex_left" -eq 0 ]] || sw_log INFO "${regex_left} redirect(s) with a regular expression that matches more than one address: not probed (the conversion writes them; check one by hand)."
    # What the source server answers now. The panel is asked by its
    # configured name (the bare address answers 421 once a hostname is set).
    # Every page twice: a page that changes by itself is compared by status.
    local panel_host
    panel_host="$(sw_hook_panel_host || true)"
    # (fetch sends the probe identity's header for this server.)
    SW_PROBE_SERVER="$SW_CURRENT"
    panel_marks "$panel_host"
    SW_PANEL_PORT="$(sw_panel_port)"
    SW_PANEL_PORT_BEFORE="$(sw_panel_port_code "$panel_host" "$SW_PANEL_PORT")"
    [[ -n "$SW_PANEL_HEALTH" ]] || sw_log WARN "The panel did not answer on its name (${panel_host:-no hostname set}): a site that shows the panel instead of its own page will not be recognised."
    # One probe identity for the whole switch (before, after, roll back),
    # chosen in the pre-checks.
    [[ -z "$SW_PROBE_ID" ]] || sw_log INFO "A Cloudflare Tunnel is set up and sites refuse unknown visitors: every check asks as the visitor ${SW_PROBE_ID} (on both servers)"
    SW_PROBE_TWICE=1 probe_all "$SW_CURRENT" "$SW_SITES" > "$SW_SNAP/before.tsv"
    SW_PROBE_TWICE=1 probe_extra "$SW_CURRENT" "$SW_SITES" "$SW_SNAP/redirects.tsv" "$SW_SNAP/regex-redirects.tsv" "$SW_SNAP/hotlink.tsv" "$v6" "$SW_SNAP/protected.tsv" > "$SW_SNAP/before-extra.tsv"
    shows_panel "$SW_SITES" > "$SW_SNAP/before-panel.tsv"
    cert_probe_all "$SW_SITES" > "$SW_SNAP/before-certs.tsv"
    sw_log INFO "$(wc -l < "$SW_SITES") site(s), $(wc -l < "$SW_SNAP/before-extra.tsv") more address(es); what each answers now is in $SW_SNAP/before.tsv and before-extra.tsv"
    local dynamic
    dynamic="$( { awk -F'\t' '$3 ~ /\|dyn$/ { print "  " $1 "/" }' "$SW_SNAP/before.tsv"; awk -F'\t' '$4 ~ /\|dyn$/ { print "  " $1 $2 }' "$SW_SNAP/before-extra.tsv"; } )"
    if [[ -n "$dynamic" ]]; then
        sw_log INFO "These pages changed by themselves between two requests (a load balancer, a whoami container, a clock): they are compared by status only:"
        echo "$dynamic" | sed 's/$/: changes by itself at every request/'
    fi

    # ── 1. prepare the target; the current server keeps serving ─────────────
    sw_journal "prepare" || sw_refuse "the switch journal could not be written; nothing was changed"
    SW_TOUCHED=1
    sw_hook_install "$SW_TARGET" 9>&- 7>&- || sw_rollback "${SW_TARGET} could not be installed"
    if [[ "$SW_TARGET" == "nginx" ]]; then
        sw_acme_dir_for_nginx || sw_rollback "the certificate challenge folder could not be given back to the panel"
    fi
    sw_log STEP "Writing every site for ${SW_TARGET} from the database (${SW_CURRENT} keeps serving; nothing is started)..."
    # In the background, noted in the journal before it writes anything: a
    # recovery stops a conversion its switch left behind, and a signal here
    # lets it end first (sw_reap_child).
    # (It waits for a "go" file: nothing is written before its number is in
    # the journal.)
    local cgo
    cgo="$(sw_mktemp -u)"
    (
        for _ in $(seq 1 1200); do [[ -e "$cgo" ]] && break; /usr/bin/sleep 0.05; done
        [[ -e "$cgo" ]] || exit 97
        sw_hook_convert "$SW_TARGET"
    ) > "$SW_SNAP/convert.log" 2>&1 9>&- 7>&- &
    SW_CHILD_PID=$!
    if ! sw_journal_note "convert_pid=$SW_CHILD_PID"; then
        sw_kill_tree KILL "$SW_CHILD_PID"; wait "$SW_CHILD_PID" 2>/dev/null; SW_CHILD_PID=""
        sw_rollback "the conversion could not be noted in the switch journal"
    fi
    : > "$cgo"
    local convert_rc=0
    wait "$SW_CHILD_PID" || convert_rc=$?
    SW_CHILD_PID=""
    rm -f -- "$cgo"
    cat "$SW_SNAP/convert.log"
    [[ "$convert_rc" -eq 0 ]] || sw_rollback "not every site could be written for ${SW_TARGET} (see the lines above)"

    # ── 2. cut over ─────────────────────────────────────────────────────────
    sw_journal "cut over" || sw_rollback "the switch journal could not be written before the cut over"
    sw_log STEP "Cut over: ${SW_CURRENT} off, ${SW_TARGET} on..."
    local t0
    t0=$(date +%s)
    server_off "$SW_CURRENT"
    if [[ "$SW_TARGET" == "nginx" ]]; then sw_nginx_log_dir; fi
    server_on "$SW_TARGET" 9>&- 7>&- || sw_rollback "${SW_TARGET} did not start"
    sw_log INFO "Sites were without a web server for $(( $(date +%s) - t0 )) s"

    # The panel follows: solo.toml and what its unit waits for.
    sw_hook_panel_config "$SW_TARGET" || sw_rollback "the panel's configuration could not be written"
    logs_for "$SW_TARGET"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart amira-solo 9>&- 7>&- || sw_rollback "the panel did not start"
    local waited=0
    until systemctl is-active --quiet amira-solo; do
        sleep 1; waited=$((waited + 1))
        [[ "$waited" -ge 20 ]] && sw_rollback "the panel did not come up"
    done
    sleep "$SW_SETTLE"             # the panel applies its configuration at start

    # ── 3. verify against what the source server answered ───────────────────
    sw_journal "verify" || sw_rollback "the switch journal could not be written before the verify"
    sw_log STEP "Checking every address against what it answered before..."
    systemctl is-active --quiet "$(unit_of "$SW_TARGET")" || sw_rollback "${SW_TARGET} is not running after the panel started"
    if systemctl is-active --quiet "$(unit_of "$SW_CURRENT")"; then sw_rollback "${SW_CURRENT} is running again next to ${SW_TARGET}"; fi
    # The target twice as well: a page that changes on EITHER
    # server is compared by status.
    SW_PROBE_TWICE=1 probe_all "$SW_TARGET" "$SW_SITES" > "$SW_SNAP/after.tsv"
    SW_PROBE_TWICE=1 probe_extra "$SW_TARGET" "$SW_SITES" "$SW_SNAP/redirects.tsv" "$SW_SNAP/regex-redirects.tsv" "$SW_SNAP/hotlink.tsv" "$v6" "$SW_SNAP/protected.tsv" > "$SW_SNAP/after-extra.tsv"
    local bad pathinfo note="" better query
    bad=0
    compare_probes "$SW_SNAP/before.tsv" "$SW_SNAP/after.tsv" || bad=1
    cert_probe_all "$SW_SITES" > "$SW_SNAP/after-certs.tsv"
    compare_certs "$SW_SNAP/before-certs.tsv" "$SW_SNAP/after-certs.tsv" || bad=1
    sw_acme_check "$SW_TARGET" || bad=1
    # Redirects: the same status and Location on either server.
    grep -v "$SW_PATHINFO_RE" "$SW_SNAP/before-extra.tsv" > "$SW_SNAP/before-redirects.tsv" || true
    grep "$SW_PATHINFO_RE" "$SW_SNAP/before-extra.tsv" > "$SW_SNAP/before-pathinfo.tsv" || true
    : > "$SW_SNAP/better.txt"; : > "$SW_SNAP/query.txt"
    compare_extra "$SW_SNAP/before-redirects.tsv" "$SW_SNAP/after-extra.tsv" "$SW_SNAP/better.txt" "$SW_SNAP/query.txt" || bad=1
    pathinfo="$(compare_extra "$SW_SNAP/before-pathinfo.tsv" "$SW_SNAP/after-extra.tsv" "$SW_SNAP/better.txt")"
    # A site that the panel answers for — and that it did not answer for before.
    local panel_now panel_new="" panel_released="" domain cert
    panel_now="$(shows_panel "$SW_SITES")"
    while IFS=$'\t' read -r domain cert; do
        [[ -z "$domain" ]] && continue
        grep -q "^${domain}	" "$SW_SNAP/before-panel.tsv" 2>/dev/null && continue
        # Nginx as released: a name without a certificate has no HTTPS block,
        # and the panel's block answers every unknown name on 443.
        if [[ "$SW_TARGET" == "nginx" && "$cert" != "t" ]]; then panel_released="${panel_released}${domain} "; else panel_new="${panel_new}${domain} "; fi
    done <<< "$panel_now"
    if [[ -n "$panel_new" ]]; then
        for domain in $panel_new; do echo "  ${domain}: its HTTPS address shows the panel, not the site"; done
        bad=$((bad + 1))
    fi
    # The panel's own port answers as before (it did: it must again).
    if [[ "${SW_PANEL_PORT_BEFORE:-}" == 200 ]]; then
        local port_now
        port_now="$(sw_panel_port_code "$(sw_hook_panel_host || true)" "$SW_PANEL_PORT")"
        if [[ "$port_now" != 200 ]]; then
            echo "  the panel's own port ${SW_PANEL_PORT} answers ${port_now:-nothing} (it answered 200 on ${SW_CURRENT})"
            bad=$((bad + 1))
        fi
    fi
    [[ "$bad" -eq 0 ]] || sw_rollback "not every address answers on ${SW_TARGET} as it did on ${SW_CURRENT}"
    if [[ -n "$pathinfo" ]]; then
        # Nginx as released: its PHP block takes addresses that END in .php
        # only; /index.php/some/route is not passed to PHP. MiraServe passes
        # it. Said, not a reason to roll back.
        sw_log WARN "An address with a path after the script (/index.php/route) is passed to PHP by MiraServe and not by Nginx (the released product does that); these sites answer it differently now:"
        echo "$pathinfo"
        note=" Note: $(echo "$pathinfo" | wc -l) PHP site(s) answer /index.php/<route> differently on ${SW_TARGET} (see the log)."
    fi
    # Password-protected folders: their own heading.
    local protected_notes
    protected_notes="$(cat "$SW_SNAP/query.txt.protected" 2>/dev/null || true)"
    if [[ -n "$protected_notes" ]]; then
        sw_log WARN "Password-protected folders answer differently than before:"
        echo "$protected_notes"
        note="${note} Note: $(echo "$protected_notes" | wc -l) protected folder(s) answer differently (see the log)."
    fi
    query="$(cat "$SW_SNAP/query.txt")"
    if [[ -n "$query" ]]; then
        # An older panel binary wrote a page redirect for Nginx
        # without the visitor's query string, whatever "keep the query
        # string" said. Said, not a reason to roll back.
        sw_log WARN "A redirect asked with a query string (?x=1) does not carry the query string as before (an older panel binary drops it on Nginx; Save the redirect again after an upgrade):"
        echo "$query"
        note="${note} Note: $(echo "$query" | wc -l) redirect(s) carry the query string differently (see the log)."
    fi
    if [[ -n "$panel_released" ]]; then
        sw_log WARN "On Nginx the HTTPS address of a site WITHOUT a certificate shows the panel's login page (the released product does that): ${panel_released}"
        note="${note} Note: $(echo "$panel_released" | wc -w) site(s) without a certificate show the panel over HTTPS (see the log)."
    fi
    better="$(cat "$SW_SNAP/better.txt")"
    if [[ -n "$better" ]]; then
        sw_log INFO "Better than before — ${SW_CURRENT} did not serve these, ${SW_TARGET} does:"
        echo "$better"
    fi

    SW_RESULT=0; SW_DONE=1
    SW_SUMMARY="SWITCH OK: ${SW_CURRENT} → ${SW_TARGET}, $(wc -l < "$SW_SITES") site(s) answer as before, $(wc -l < "$SW_SNAP/before-extra.tsv") more address(es) (redirects with and without a query string, PATH_INFO, hotlink, IPv6) were compared.${note} Snapshot kept in ${SW_SNAP}. To go back: sudo amira-solo-switch-webserver ${SW_CURRENT}"
    exit 0
}

[[ "${AMIRA_SWITCH_LIB_ONLY:-0}" == "1" ]] && return 0 2>/dev/null

# ────────────────────────────────────────────────────────────────────────────
# The run's title in the shared log.
AMIRA_LOG_TITLE="Amira Solo web server switch (${1:-?})"
# shellcheck source=installer/solo/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=installer/solo/lib/miraserve.sh
source "$SCRIPT_DIR/lib/miraserve.sh"
# The libraries switch on `set -euo pipefail` for the installer. Here every
# step is checked by hand and a failure must reach the roll back, never end
# the script where it stands: a pipeline whose grep finds nothing is not an
# error. (The install functions run in a bash of their own: sw_strict.)
set +e
set +o pipefail
sw_log() {
    case "$1" in
        STEP) log_step "${*:2}" ;;
        INFO) log_info "${*:2}" ;;
        WARN) log_warn "${*:2}" ;;
        OK) log_success "${*:2}" ;;
        *) log_error "${*:2}" ;;
    esac
}
sw_main "$@"
