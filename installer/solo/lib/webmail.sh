#!/usr/bin/env bash
# Amira Solo — Amira Webmail, server side (Solo 1.11; ported from Amira
# Pro). Replaces Roundcube: nothing on the webmail
# host runs PHP any more.
#
#   * solo.toml [webmail]: Dovecot master user + password, IMAP/SMTP/Sieve
#     endpoints, upload and image-cache directories. The password is
#     generated ONCE and kept forever; Dovecot is re-synced to it every run.
#   * Dovecot: master passdb `amira-webmail` (the panel opens every mailbox
#     session as "<mailbox>*amira-webmail"; allow_real_nets = loopback),
#     login_trusted_networks = 127.0.0.2 (the panel's own source address; it
#     passes the visitor's IP with IMAP ID), ManageSieve on loopback only,
#     imap_quota for the quota bar.
#   * Firewall: hosting users (uid 5001-65533) may not send from 127.0.0.2;
#     ManageSieve (4190) is no longer open to the internet.
#   * fail2ban jail `amira-webmail` on the panel's
#     "webmail login failed for <email> from <ip>" log lines.
#   * nginx server block webmail.<apex>: the panel frontend build (route
#     /webmail) and only the webmail API, branding and health proxied to the
#     panel binary. Same text as services/webmail/vhost.rs::render (a unit
#     test compares them).
#   * Roundcube removal (upgrades): every mailbox's address book and
#     identity is imported (`amira-solo webmail-import-roundcube`), Roundcube
#     is backed up to /var/lib/amira-solo/backups/roundcube-removed and deleted.
#
# Sourced by lib/setup.sh (fresh install) and upgrade.sh (every upgrade), so
# nothing here may rely on installer-only helpers: every logger has a
# fallback, and every function is idempotent. Mail delivery is never put at
# risk: dovecot.conf is only replaced after `doveconf -n` accepts the new
# file, and nginx files are put back when `nginx -t` refuses them.

if ! declare -F log_step >/dev/null 2>&1; then
    log_step()    { echo "[STEP]  $*"; }
fi
if ! declare -F log_info >/dev/null 2>&1; then
    log_info()    { echo "[INFO]  $*"; }
fi
if ! declare -F log_success >/dev/null 2>&1; then
    log_success() { echo "[OK]    $*"; }
fi
if ! declare -F log_warn >/dev/null 2>&1; then
    log_warn()    { echo "[WARN]  $*" >&2; }
fi

WEBMAIL_HOME="${AMIRA_HOME:-/opt/amira-solo}"
WEBMAIL_SVC_USER="${AMIRA_USER:-amira}"
WEBMAIL_SVC_GROUP="${AMIRA_GROUP:-amira}"
WEBMAIL_TOML="${WEBMAIL_HOME}/config/solo.toml"
WEBMAIL_CREDENTIALS="${WEBMAIL_HOME}/config/.credentials"
WEBMAIL_BIN="${WEBMAIL_HOME}/bin/amira-solo"
WEBMAIL_MASTER_USER="amira-webmail"
WEBMAIL_MASTER_USERS_FILE="/etc/dovecot/master-users"
WEBMAIL_DOVECOT_CONF="/etc/dovecot/dovecot.conf"
WEBMAIL_UPLOAD_DIR="${WEBMAIL_HOME}/data/webmail-uploads"
WEBMAIL_IMAGE_CACHE_DIR="${WEBMAIL_HOME}/data/webmail-image-cache"
WEBMAIL_FRONTEND_DIR="${WEBMAIL_HOME}/frontend"
WEBMAIL_ROUNDCUBE_DIR="${WEBMAIL_HOME}/webmail"
# Root's backups live in a root-only folder (${WEBMAIL_HOME}/backups is the
# panel user's).
WEBMAIL_ROOT_BACKUPS="/var/lib/amira-solo/backups"
WEBMAIL_ROUNDCUBE_BACKUP_DIR="${WEBMAIL_ROOT_BACKUPS}/roundcube-removed"
WEBMAIL_NGINX_BACKUP_DIR="${WEBMAIL_ROOT_BACKUPS}/nginx"

# webmail_root_dir <dir>: a root-only folder below /var/lib/amira-solo (every
# part root's and not a link).
webmail_root_dir() {
    local d
    for d in /var/lib/amira-solo "$WEBMAIL_ROOT_BACKUPS" "$1"; do
        [[ ! -L "$d" ]] || { log_error "${d} is a symbolic link"; return 1; }
        install -d -o root -g root -m 0700 "$d" || return 1
    done
}
WEBMAIL_VHOST="/etc/nginx/sites-available/webmail.conf"
WEBMAIL_VHOST_LINK="/etc/nginx/sites-enabled/webmail.conf"
WEBMAIL_PANEL_VHOST="/etc/nginx/sites-available/amira-solo-panel.conf"
WEBMAIL_LOG_FILE="/var/log/amira-solo/amira-solo.log"
# The panel's own loopback source address for IMAP/ManageSieve. Dovecot
# trusts it as a login network (IMAP ID x-originating-ip carries the
# visitor's address, so failed logins are penalised and logged per visitor,
# not per server); hosting users cannot send from it (webmail_firewall).
# 127.0.0.1 stays untrusted: every local process shares it.
WEBMAIL_LOGIN_SOURCE="127.0.0.2"
WEBMAIL_MASTER_ALLOW_NETS="127.0.0.1/32,${WEBMAIL_LOGIN_SOURCE}/32,::1/128"

# ─── solo.toml ──────────────────────────────────────────────────────────

# webmail_as_panel <command…>: run as the panel user. Root never reads or
# writes the panel user's files itself. Before that user exists (a fresh
# install) the folders are root's own and the command runs as root.
webmail_as_panel() {
    if id "$WEBMAIL_SVC_USER" >/dev/null 2>&1; then
        runuser -u "$WEBMAIL_SVC_USER" -- "$@"
    else
        "$@"
    fi
}

# Print `[webmail] master_password` from solo.toml (empty when absent).
webmail_toml_password() {
    [[ -f "$WEBMAIL_TOML" ]] || return 0
    webmail_as_panel timeout 10 /usr/bin/python3 -I - "$WEBMAIL_TOML" <<'PY' 2>/dev/null || true
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    data = tomllib.load(f)
pw = data.get("webmail", {}).get("master_password", "")
if isinstance(pw, str):
    print(pw)
PY
}

# The master password: solo.toml first (source of truth on a running
# server), then the installer's credentials file, else a new one —
# generated once and recorded in the credentials file so a re-run finds it.
webmail_master_password() {
    local pw
    pw="$(webmail_toml_password)"
    if [[ -z "$pw" && -f "$WEBMAIL_CREDENTIALS" ]]; then
        pw="$(webmail_as_panel timeout 10 grep '^WEBMAIL_MASTER_PASSWORD=' "$WEBMAIL_CREDENTIALS" 2>/dev/null | head -1 | cut -d= -f2-)" || true
    fi
    if [[ -z "$pw" ]]; then
        # Hex: safe in TOML, in an IMAP quoted string and in SASL PLAIN.
        pw="$(openssl rand -hex 32)"
        # Written by the panel user, whose file it is.
        webmail_as_panel /bin/sh -c 'umask 077; f="$1"; mkdir -p -- "$(dirname -- "$f")" && touch -- "$f" && chmod 600 -- "$f" \
            && sed -i "/^WEBMAIL_MASTER_PASSWORD=/d" -- "$f" && printf "WEBMAIL_MASTER_PASSWORD=%s\n" "$2" >> "$f"' \
            webmail-credentials "$WEBMAIL_CREDENTIALS" "$pw"
    fi
    printf '%s\n' "$pw"
}

# Add the [webmail] table to solo.toml, or the keys it lacks. Existing
# values (the master password above all) are never changed.
#   $1 = master password
webmail_ensure_toml_section() {
    local pw="$1"
    [[ -f "$WEBMAIL_TOML" ]] || { log_warn "${WEBMAIL_TOML} not found — [webmail] not written"; return 1; }
    [[ "$pw" =~ ^[A-Za-z0-9]+$ ]] || { log_warn "Refusing a webmail master password with unexpected characters"; return 1; }

    local present
    present="$(webmail_as_panel timeout 10 /usr/bin/python3 -I - "$WEBMAIL_TOML" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    data = tomllib.load(f)
wm = data.get("webmail")
if wm is None:
    print("NO_TABLE")
else:
    print(" ".join(sorted(wm.keys())))
PY
)" || { log_warn "${WEBMAIL_TOML} does not parse — [webmail] not written"; return 1; }

    local -a keys=(master_user master_password imap_host imap_port smtp_host smtp_port sieve_host sieve_port upload_dir image_cache_dir)
    local -A vals=(
        [master_user]="\"${WEBMAIL_MASTER_USER}\""
        [master_password]="\"${pw}\""
        [imap_host]='"127.0.0.1"'
        [imap_port]='143'
        [smtp_host]='"127.0.0.1"'
        [smtp_port]='587'
        [sieve_host]='"127.0.0.1"'
        [sieve_port]='4190'
        [upload_dir]="\"${WEBMAIL_UPLOAD_DIR}\""
        [image_cache_dir]="\"${WEBMAIL_IMAGE_CACHE_DIR}\""
    )

    if [[ "$present" == "NO_TABLE" ]]; then
        {
            echo ""
            echo "[webmail]"
            echo "# Amira Webmail. The panel opens every mailbox as \"<mailbox>*${WEBMAIL_MASTER_USER}\""
            echo "# (Dovecot master user, ${WEBMAIL_MASTER_USERS_FILE}, loopback only). The password"
            echo "# was generated once; installer/solo/lib/webmail.sh keeps Dovecot in sync with it."
            local k
            for k in "${keys[@]}"; do
                echo "${k} = ${vals[$k]}"
            done
        } | webmail_as_panel tee -a -- "$WEBMAIL_TOML" > /dev/null
        log_success "Added [webmail] to ${WEBMAIL_TOML}"
    else
        local -a missing=() k
        for k in "${keys[@]}"; do
            [[ " ${present} " == *" ${k} "* ]] || missing+=("${k} = ${vals[$k]}")
        done
        if (( ${#missing[@]} > 0 )); then
            local text new
            # Read, changed in memory, checked and written back by the panel
            # user.
            text="$(webmail_as_panel timeout 10 cat -- "$WEBMAIL_TOML")" || text=""
            # Insert right below the [webmail] header.
            new="$(awk -v add="$(printf '%s\n' "${missing[@]}")" '
                { print }
                !done && $0 ~ /^[[:space:]]*\[webmail\][[:space:]]*(#.*)?$/ { print add; done = 1 }
            ' <<< "$text")"
            if [[ -n "$text" ]] && printf '%s\n' "$new" | /usr/bin/python3 -I -c 'import sys,tomllib; tomllib.loads(sys.stdin.read())' 2>/dev/null \
                && printf '%s\n' "$new" | webmail_as_panel tee -- "$WEBMAIL_TOML" > /dev/null; then
                log_success "Added ${#missing[@]} missing [webmail] key(s) to ${WEBMAIL_TOML}"
            else
                log_warn "Could not add the missing [webmail] keys to ${WEBMAIL_TOML}"
            fi
        fi
    fi
    webmail_as_panel chmod 600 -- "$WEBMAIL_TOML"
}

# ─── Dovecot master user ────────────────────────────────────────────────

# The passdb block, between markers so an upgrade can replace it.
#
# Dovecot 2.3: a `master = yes` passdb is consulted only for logins of the
# form "<user>*<master>" (or SASL PLAIN with an authorization id), and only
# master passdbs are; normal logins never see it. `result_success = continue`
# then looks the target up in the normal passdb WITHOUT checking its password,
# so a deleted or disabled mailbox (absent from /etc/dovecot/users) is
# refused. allow_real_nets lives in the master-users entry: it checks the
# address of the connection itself, not the visitor's address the panel
# passes with IMAP ID (which allow_nets would check, and refuse).
webmail_dovecot_block() {
    cat <<EOF
# BEGIN AMIRA WEBMAIL MASTER USER
# Amira Webmail opens mailboxes as "<mailbox>*${WEBMAIL_MASTER_USER}" with the
# password in solo.toml [webmail]; loopback only (allow_real_nets in the file).
# Managed by installer/solo/lib/webmail.sh.
auth_master_user_separator = *
passdb {
    driver = passwd-file
    master = yes
    args = scheme=SHA512-CRYPT username_format=%u ${WEBMAIL_MASTER_USERS_FILE}
    result_success = continue
}
# END AMIRA WEBMAIL MASTER USER
EOF
}

# Does the SHA512-CRYPT hash $1 belong to password $2?
_webmail_hash_matches() {
    local hash="$1" pw="$2" salt
    [[ "$hash" == '$6$'* ]] || return 1
    salt="${hash#\$6\$}"
    salt="${salt%%\$*}"
    [[ -n "$salt" ]] || return 1
    [[ "$(printf '%s\n' "$pw" | openssl passwd -6 -salt "$salt" -stdin 2>/dev/null)" == "$hash" ]]
}

# Write /etc/dovecot/master-users for password $1 unless it already holds a
# matching hash. root:dovecot 0640. Sets WEBMAIL_MASTER_CHANGED=1 on a write.
webmail_sync_master_users() {
    local pw="$1" line hash tmp
    WEBMAIL_MASTER_CHANGED=0
    if [[ -f "$WEBMAIL_MASTER_USERS_FILE" ]]; then
        line="$(grep "^${WEBMAIL_MASTER_USER}:" "$WEBMAIL_MASTER_USERS_FILE" | head -1)" || true
        hash="$(printf '%s' "$line" | cut -d: -f2)"
        hash="${hash#\{SHA512-CRYPT\}}"
        if [[ "$line" == *":allow_real_nets=${WEBMAIL_MASTER_ALLOW_NETS}" ]] && _webmail_hash_matches "$hash" "$pw"; then
            chown root:dovecot "$WEBMAIL_MASTER_USERS_FILE" 2>/dev/null || true
            chmod 0640 "$WEBMAIL_MASTER_USERS_FILE"
            return 0
        fi
    fi
    hash="$(printf '%s\n' "$pw" | openssl passwd -6 -stdin)" || return 1
    [[ "$hash" == '$6$'* ]] || return 1
    tmp="$(mktemp "$(dirname "$WEBMAIL_MASTER_USERS_FILE")/.master-users.XXXXXX")"
    printf '%s\n' \
        "# Amira Webmail master user — managed by installer/solo/lib/webmail.sh; the password is solo.toml [webmail] master_password." \
        "${WEBMAIL_MASTER_USER}:{SHA512-CRYPT}${hash}::::::allow_real_nets=${WEBMAIL_MASTER_ALLOW_NETS}" > "$tmp"
    chown root:dovecot "$tmp" 2>/dev/null || true
    chmod 0640 "$tmp"
    mv -f "$tmp" "$WEBMAIL_MASTER_USERS_FILE"
    WEBMAIL_MASTER_CHANGED=1
    log_success "Wrote the Dovecot master user to ${WEBMAIL_MASTER_USERS_FILE}"
}

# The trusted login source, ManageSieve on loopback, and imap_quota (the
# webmail's quota bar asks GETQUOTAROOT; the quota plugin itself is in the
# base dovecot.conf, lib/dovecot.sh).
webmail_dovecot_login_block() {
    cat <<EOF
# BEGIN AMIRA WEBMAIL LOGIN
# The panel connects from ${WEBMAIL_LOGIN_SOURCE} and passes the visitor's address
# with IMAP ID (x-originating-ip) before it logs in: failed logins are
# penalised, logged and banned per visitor, not for the whole server. Only
# that address is trusted (hosting users cannot send from it). ManageSieve
# serves the webmail on this server only. Managed by installer/solo/lib/webmail.sh.
login_trusted_networks = ${WEBMAIL_LOGIN_SOURCE}/32
service managesieve-login {
    inet_listener sieve {
        address = 127.0.0.1
    }
}
protocol imap {
    mail_plugins = \$mail_plugins imap_quota
}
# END AMIRA WEBMAIL LOGIN
EOF
}

# Replace the "# BEGIN/END AMIRA <name>" block of file $1 with the text in
# file $3, in place. A missing block goes ($4):
#   passdb  — above the first passdb section
#   section — above the first top-level service/plugin/protocol section
#             outside the other AMIRA blocks (global settings must come
#             before the protocol sections that extend them)
_webmail_conf_put_block() {
    local file="$1" name="$2" blockfile="$3" where="$4" tmp
    tmp="$(mktemp "${file}.XXXXXX")"
    awk -v blockfile="$blockfile" -v begin="# BEGIN AMIRA ${name}" -v end="# END AMIRA ${name}" -v where="$where" '
        function emit(   l) { while ((getline l < blockfile) > 0) print l; close(blockfile); done = 1 }
        $0 == begin { skip = 1; if (!done) emit(); next }
        skip && $0 == end { skip = 0; next }
        skip { next }
        /^# BEGIN AMIRA / { other = 1 }
        /^# END AMIRA / { other = 0; print; next }
        !done && !other && where == "passdb" && /^[[:space:]]*passdb[[:space:]]*\{/ { emit(); print "" }
        !done && !other && where == "section" && /^(service|plugin|protocol)[[:space:]]/ { emit(); print "" }
        { print }
        END { if (!done) { print ""; emit() } }
    ' "$file" > "$tmp" && cat "$tmp" > "$file"
    rm -f "$tmp"
}

# A refusal of the Dovecot step: warned here and, for upgrade.sh's panel
# alert, kept in ${WEBMAIL_REFUSAL_FILE} when it names one.
_webmail_refused() {
    log_warn "$1"
    [[ -n "${WEBMAIL_REFUSAL_FILE:-}" ]] && printf '%s\n' "$1" >> "$WEBMAIL_REFUSAL_FILE"
    return 0
}

# _webmail_put_back_master <had> <copy>: the master user file as it was
# before this run changed it: the copy back (checked; kept, and named, when
# that fails), or — when there was none before — the new one removed.
_webmail_put_back_master() {
    local had="$1" prev="$2"
    if [[ "$WEBMAIL_MASTER_CHANGED" == 1 ]]; then
        if [[ "$had" == 1 ]]; then
            if cp -a "$prev" "$WEBMAIL_MASTER_USERS_FILE" && cmp -s "$prev" "$WEBMAIL_MASTER_USERS_FILE"; then
                rm -f -- "$prev"
            else
                log_warn "the previous ${WEBMAIL_MASTER_USERS_FILE} could not be put back: it is kept as ${prev}"
            fi
            return 0
        fi
        rm -f -- "$WEBMAIL_MASTER_USERS_FILE"
    fi
    rm -f -- "$prev"
}

# Master user file + both dovecot.conf blocks, checked with doveconf before
# the file is replaced; the new dovecot.conf and Dovecot's reload are one
# step: when the reload fails the previous dovecot.conf (and the previous
# master user file, when this run changed it) are put back, so what is on
# disk is what Dovecot runs. A changed master user file alone needs no
# reload (Dovecot re-reads a passwd-file when it changes).
webmail_ensure_dovecot() {
    local pw="$1" conf="$WEBMAIL_DOVECOT_CONF" tmp blockfile conf_changed=0 backup="" mu_prev="" mu_had=0 out imap
    command -v dovecot >/dev/null 2>&1 || { log_warn "Dovecot not installed — webmail master user skipped"; return 0; }
    [[ -f "$conf" ]] || { _webmail_refused "${conf} not found — Dovecot not configured for webmail"; return 1; }
    # The master user file as it was, for a put-back: when it exists and
    # its copy cannot be made whole, nothing is changed (it is never removed
    # for want of a copy).
    if [[ -f "$WEBMAIL_MASTER_USERS_FILE" ]]; then
        mu_had=1
        mu_prev="$(mktemp "$(dirname "$WEBMAIL_MASTER_USERS_FILE")/.master-users.prev.XXXXXX" 2>/dev/null)" || mu_prev=""
        if [[ -z "$mu_prev" ]] || ! cp -a "$WEBMAIL_MASTER_USERS_FILE" "$mu_prev" || ! cmp -s "$WEBMAIL_MASTER_USERS_FILE" "$mu_prev"; then
            rm -f -- "$mu_prev"
            _webmail_refused "a copy of ${WEBMAIL_MASTER_USERS_FILE} could not be made (a full disk?) — nothing changed"
            return 1
        fi
    fi
    webmail_sync_master_users "$pw" || { rm -f -- "$mu_prev"; _webmail_refused "Could not write ${WEBMAIL_MASTER_USERS_FILE}"; return 1; }

    tmp="$(mktemp "${conf}.XXXXXX")"
    cat "$conf" > "$tmp"
    blockfile="$(mktemp)"
    webmail_dovecot_block > "$blockfile"
    _webmail_conf_put_block "$tmp" "WEBMAIL MASTER USER" "$blockfile" passdb
    webmail_dovecot_login_block > "$blockfile"
    _webmail_conf_put_block "$tmp" "WEBMAIL LOGIN" "$blockfile" section
    rm -f "$blockfile"
    if cmp -s "$tmp" "$conf"; then
        rm -f "$tmp"
    else
        chmod --reference="$conf" "$tmp" 2>/dev/null || chmod 0644 "$tmp"
        chown --reference="$conf" "$tmp" 2>/dev/null || true
        if ! doveconf -n -c "$tmp" >/dev/null 2>&1; then
            _webmail_refused "Dovecot rejects the webmail settings — ${conf} left unchanged: $(doveconf -n -c "$tmp" 2>&1 | tail -1 | cut -c1-200 || true)"
            rm -f "$tmp" "$mu_prev"
            return 1
        fi
        # IMAP needs quota AND imap_quota (imap_quota alone: every IMAP
        # login fails with "Plugin quota must be loaded also"); delivery
        # needs quota.
        imap=" $(doveconf -c "$tmp" -f protocol=imap -h mail_plugins 2>/dev/null || true) "
        if [[ "$imap" != *" imap_quota "* || "$imap" != *" quota "* ]] \
            || [[ " $(doveconf -c "$tmp" -f protocol=lmtp -h mail_plugins 2>/dev/null || true) " != *" quota "* ]]; then
            _webmail_refused "With the webmail settings, ${conf} would not load the quota plugins (quota and imap_quota for IMAP, quota for delivery): the file lacks the base's 'mail_plugins = \$mail_plugins quota', or a later mail_plugins line or a protocol block of the owner's overrides it — left unchanged"
            rm -f "$tmp" "$mu_prev"
            return 1
        fi
        # (A name of its own: the mail base step's backup is another file.)
        backup="${conf}.bak.webmail.$(date +%Y%m%d%H%M%S)"
        if ! cp -a "$conf" "$backup" || ! cmp -s "$conf" "$backup"; then
            rm -f -- "$tmp" "$backup"
            _webmail_refused "the backup of ${conf} could not be written (${backup}; a full disk?) — ${conf} left unchanged"
            _webmail_put_back_master "$mu_had" "$mu_prev"
            return 1
        fi
        if ! mv -f "$tmp" "$conf"; then
            rm -f -- "$tmp"
            _webmail_refused "the new ${conf} could not be put in place — it is as it was"
            _webmail_put_back_master "$mu_had" "$mu_prev"
            return 1
        fi
        conf_changed=1
    fi
    if [[ "$conf_changed" == 1 ]] && systemctl is-active --quiet dovecot; then
        # A reload re-reads the listeners too (ManageSieve).
        if ! out="$(systemctl reload dovecot 2>&1)"; then
            if cp -a "$backup" "$conf" && cmp -s "$backup" "$conf"; then
                _webmail_put_back_master "$mu_had" "$mu_prev"
                _webmail_refused "Dovecot could not reload: ${out:-systemctl reload dovecot failed} — the previous dovecot.conf was put back"
            else
                _webmail_refused "Dovecot could not reload: ${out:-systemctl reload dovecot failed} — and the previous dovecot.conf could NOT be put back: copy ${backup} over ${conf} by hand${mu_prev:+ (the previous master user file is kept as ${mu_prev})}"
            fi
            return 1
        fi
    fi
    rm -f -- "$mu_prev"
    if [[ "$conf_changed" == 1 ]]; then
        log_success "Dovecot: webmail master user, trusted login source ${WEBMAIL_LOGIN_SOURCE}, ManageSieve on loopback (${conf})"
    fi
}

# ─── Firewall ───────────────────────────────────────────────────────────

# Hosting users must not send from 127.0.0.2: it is the panel's own source
# address, which Dovecot trusts to name the visitor's address.
# A live rule in OUTPUT (works whether ufw is on or off), and
# the same rule in ufw's before.rules so it comes back with ufw after a
# reboot: there it is inserted ahead of ufw's "accept everything on
# loopback" rule (in after.rules, which names chains ufw creates later, it
# would never load — Amira Pro's lib/setup.sh write_sandbox_rules).
# ManageSieve (4190) is closed to the internet: only the webmail on this
# server uses it.
webmail_firewall() {
    local rule=(-o lo -s "$WEBMAIL_LOGIN_SOURCE" -m owner --uid-owner 5001-65533 -j DROP)
    local begin="# BEGIN AMIRA WEBMAIL SOURCE" end="# END AMIRA WEBMAIL SOURCE" file=/etc/ufw/before.rules i ufw_on=0
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active' && ufw_on=1
    # With ufw on, the rule lives in ufw's chain only (it comes back at
    # boot); a live copy in OUTPUT would be a duplicate that a reboot drops,
    # so it is removed. Without ufw the live rule is the only one.
    if command -v iptables >/dev/null 2>&1; then
        if [[ "$ufw_on" != 1 || ! -f "$file" ]]; then
            iptables -C OUTPUT "${rule[@]}" 2>/dev/null || iptables -I OUTPUT 1 "${rule[@]}" \
                || log_warn "Could not add the iptables rule for ${WEBMAIL_LOGIN_SOURCE}"
        fi
    fi
    if [[ -f "$file" ]]; then
        sed -i "/^${begin}\$/,/^${end}\$/d" "$file"
        {
            echo "$begin"
            echo "# Hosting users (uid 5001+) must not send from ${WEBMAIL_LOGIN_SOURCE}, the address Dovecot trusts"
            echo "# to name the webmail visitor's IP. Managed by installer/solo/lib/webmail.sh."
            echo "*filter"
            echo "-I ufw-before-output ${rule[*]}"
            echo "COMMIT"
            echo "$end"
        } >> "$file"
        if [[ "$ufw_on" == 1 ]]; then
            ufw reload >/dev/null 2>&1 || log_warn "ufw reload failed — check /etc/ufw/before.rules"
            if iptables -C ufw-before-output "${rule[@]}" 2>/dev/null; then
                for i in 1 2 3 4; do iptables -D OUTPUT "${rule[@]}" 2>/dev/null || break; done
            else
                log_warn "the webmail source rule is not in ufw's chain after the reload — added live"
                iptables -C OUTPUT "${rule[@]}" 2>/dev/null || iptables -I OUTPUT 1 "${rule[@]}"
            fi
        fi
    fi
    if command -v ufw >/dev/null 2>&1; then
        for i in 1 2 3 4; do
            ufw status 2>/dev/null | grep -qE '^4190(/tcp)?([[:space:]]|$)' || break
            ufw --force delete allow 4190/tcp >/dev/null 2>&1 || break
        done
        if ufw status 2>/dev/null | grep -qE '^4190(/tcp)?([[:space:]]|$)'; then
            log_warn "ufw still allows 4190 (ManageSieve) — remove it in Security → Firewall"
        fi
    fi
}

# ─── fail2ban ───────────────────────────────────────────────────────────

# The panel logs to ${WEBMAIL_LOG_FILE} (systemd StandardOutput) with ANSI
# colours. The address must be the last thing on the line: anchoring there
# means an attempted "email" that contains " from <ip>" cannot get another
# address banned.
webmail_configure_fail2ban() {
    command -v fail2ban-client >/dev/null 2>&1 || { log_warn "fail2ban not installed — amira-webmail jail skipped"; return 0; }
    mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d
    local filter=/etc/fail2ban/filter.d/amira-webmail.conf jail=/etc/fail2ban/jail.d/amira-webmail.conf
    local tf tj changed=0
    tf="$(mktemp)"; tj="$(mktemp)"
    cat > "$tf" <<'EOF'
# Amira Webmail login failures — managed by installer/solo/lib/webmail.sh.
# The panel logs: "webmail login failed for <email> from <ip>" (with ANSI
# colour codes). The address is anchored to the end of the line.
[Definition]
failregex = webmail login failed for .+ from <HOST>(?:\x1b\[[0-9;]*m)*\s*$
ignoreregex =
EOF
    cat > "$tj" <<EOF
# Amira Webmail — managed by installer/solo/lib/webmail.sh.
# The webmail answers on 80/443 (webmail.<apex>) and the panel port 3080.
[amira-webmail]
enabled = true
backend = auto
filter = amira-webmail
logpath = ${WEBMAIL_LOG_FILE}
port = http,https,3080
maxretry = 10
findtime = 10m
bantime = 1h
EOF
    cmp -s "$tf" "$filter" || { install -m 0644 -o root -g root "$tf" "$filter"; changed=1; }
    cmp -s "$tj" "$jail" || { install -m 0644 -o root -g root "$tj" "$jail"; changed=1; }
    rm -f "$tf" "$tj"
    # fail2ban refuses a jail whose log file does not exist yet. The panel
    # user makes it in its own folder.
    if [[ ! -e "$WEBMAIL_LOG_FILE" && ! -L "$WEBMAIL_LOG_FILE" ]]; then
        [[ -d "$(dirname "$WEBMAIL_LOG_FILE")" ]] || install -d -o "$WEBMAIL_SVC_USER" -g "$WEBMAIL_SVC_GROUP" "$(dirname "$WEBMAIL_LOG_FILE")" 2>/dev/null || true
        webmail_as_panel /bin/sh -c 'umask 027; : >> "$1"' webmail-log "$WEBMAIL_LOG_FILE" 2>/dev/null || true
    fi
    if systemctl is-active --quiet fail2ban; then
        if [[ "$changed" == 1 ]] || ! fail2ban-client status amira-webmail >/dev/null 2>&1; then
            fail2ban-client reload >/dev/null 2>&1 || systemctl restart fail2ban || true
        fi
        if fail2ban-client status amira-webmail >/dev/null 2>&1; then
            log_success "fail2ban jail amira-webmail active"
        else
            log_warn "fail2ban jail amira-webmail is not running — check: fail2ban-client -t"
        fi
    fi
}

# ─── Directories ────────────────────────────────────────────────────────

webmail_ensure_dirs() {
    id "$WEBMAIL_SVC_USER" >/dev/null 2>&1 || return 0
    # The panel user makes its own folders.
    [[ -d "${WEBMAIL_HOME}/data" ]] || install -d -o "$WEBMAIL_SVC_USER" -g "$WEBMAIL_SVC_GROUP" -m 0755 "${WEBMAIL_HOME}/data"
    webmail_as_panel mkdir -p -- "$WEBMAIL_UPLOAD_DIR" "$WEBMAIL_IMAGE_CACHE_DIR"
    webmail_as_panel chmod 0700 -- "$WEBMAIL_UPLOAD_DIR" "$WEBMAIL_IMAGE_CACHE_DIR"
}

# ─── nginx server block ─────────────────────────────────────────────────

# script-src for the installed frontend build: 'self' plus the sha256 of each
# inline <script> in index.html (SvelteKit's bootstrap; the hash changes with
# every build, and every upgrade re-renders this server block after
# installing the new build). Falls back to 'unsafe-inline' when there is no
# build to read. Same rule as services/webmail/vhost.rs::script_src.
webmail_script_src() {
    local index="${AMIRA_HOME:-/opt/amira-solo}/frontend/index.html" hashes=""
    if [[ -f "$index" ]] && command -v python3 >/dev/null; then
        hashes="$(/usr/bin/python3 -I - "$index" <<'PY'
import base64, hashlib, re, sys
html = open(sys.argv[1], encoding="utf-8").read()
for body in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S):
    print("'sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() + "'", end=" ")
PY
)"
    fi
    if [[ -n "${hashes// /}" ]]; then
        echo "script-src 'self' ${hashes% }"
    else
        echo "script-src 'self' 'unsafe-inline'"
    fi
}

# Print the server block.
#   $1 = webmail host name  $2 = certificate  $3 = key  $4 = ACME directory
#   $5 = script-src (webmail_script_src)
# Keep identical to services/webmail/vhost.rs::render.
webmail_render_vhost() {
    local domain="$1" cert="$2" key="$3" acme="$4" script_src="$5"
    local csp="default-src 'self'; ${script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'; frame-src 'self' about: blob:; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    cat <<EOF
# Amira Webmail — managed by Amira Solo (routes/setup.rs, installer/solo/lib/webmail.sh);
# edits here are overwritten.
#   /                 the panel frontend build; / redirects to /webmail
#   /api/v1/webmail/  the panel binary (also /api/v1/branding, /api/v1/health)
#   other /api/ paths 404: the panel API is not served on this host
#   /roundcube/, /index.php, *.php   Roundcube was removed: /webmail
server {
    listen 80;
    listen [::]:80;
    server_name ${domain};

    location ^~ /.well-known/acme-challenge/ {
        alias ${acme}/;
    }

    location / {
        return 301 https://${domain}\$request_uri;
    }
}

server {
    listen 443 ssl$(nginx_http2_flag);
    listen [::]:443 ssl$(nginx_http2_flag);
    server_name ${domain};

    ssl_certificate     ${cert};
    ssl_certificate_key ${key};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    root /opt/amira-solo/frontend;
    index index.html;
    # Attachments: the binary limits each upload itself (Postfix's
    # message_size_limit); this only has to let them through.
    client_max_body_size 80m;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;

    location ^~ /.well-known/acme-challenge/ {
        alias ${acme}/;
    }

    # The webmail API. The binary sets its own security headers (a stricter
    # CSP for attachments); the add_header here only stops the server-level
    # ones from being added twice. No buffering: /events is a stream.
    location ^~ /api/v1/webmail/ {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_connect_timeout 60s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        add_header Strict-Transport-Security "max-age=31536000" always;
    }

    # Panel branding (logo, colours, /panel-urls) and the health check.
    location ^~ /api/v1/branding {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
    }

    location = /api/v1/health {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
    }

    location ^~ /api/ {
        return 404;
    }

    # Uploaded branding files (logo, favicon): images only, sandboxed.
    location ^~ /static/branding/ {
        alias /opt/amira-solo/static/branding/;
        expires 7d;
        add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; sandbox" always;
        add_header X-Content-Type-Options "nosniff" always;
        try_files \$uri =404;
    }

    # Roundcube's old addresses (it was removed): the new webmail.
    location ^~ /roundcube {
        return 301 /webmail;
    }
    location ~ \.php\$ {
        return 301 /webmail;
    }

    location = / {
        return 302 /webmail;
    }

    # The app page: its Content-Security-Policy (script-src = the build's
    # inline bootstrap). The message iframe is a srcdoc document under this
    # policy too, so img-src keeps https: for "allow remote images"; the
    # iframe's own meta policy narrows it while images are blocked.
    location = /index.html {
        add_header Content-Security-Policy "${csp}" always;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header Cache-Control "no-cache" always;
    }

    location ^~ /_app/immutable/ {
        expires 30d;
        add_header Cache-Control "public, immutable" always;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options "nosniff" always;
        try_files \$uri =404;
    }

    # SvelteKit fallback: every app path is index.html.
    location / {
        try_files \$uri /index.html;
    }
}
EOF
}

# First value of directive $2 in nginx file $1 (e.g. ssl_certificate).
_webmail_nginx_value() {
    [[ -f "$1" ]] || return 0
    awk -v d="$2" '$1 == d { v = $2; sub(/;$/, "", v); print v; exit }' "$1"
}

_webmail_valid_host() {
    [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]
}

_webmail_valid_path() {
    [[ "$1" =~ ^/[A-Za-z0-9/._-]+$ && "$1" != *..* ]]
}

# The webmail host name: the current server block's, else webmail.<apex of
# the panel hostname> (the name routes/setup.rs gives it).
webmail_vhost_domain() {
    local name host apex
    name="$(_webmail_nginx_value "$WEBMAIL_VHOST" server_name | tr 'A-Z' 'a-z')"
    if _webmail_valid_host "$name"; then
        printf '%s\n' "$name"
        return 0
    fi
    host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    host="$(printf '%s' "$host" | tr 'A-Z' 'a-z')"
    apex="$(awk -F. 'NF >= 3 { print $(NF-1) "." $NF; next } { print }' <<<"$host")"
    _webmail_valid_host "webmail.${apex}" && printf 'webmail.%s\n' "$apex"
}

# Write the server block for the current name and certificate (the webmail
# block's own, else the panel's, else the self-signed panel certificate),
# enable it and reload nginx. When nginx refuses the result, the previous
# file is put back. Set WEBMAIL_NO_RELOAD=1 to skip the reload (fresh install:
# nginx is (re)started later).
webmail_write_vhost() {
    command -v nginx >/dev/null 2>&1 || { log_warn "nginx not installed — webmail server block skipped"; return 0; }
    local domain cert key acme tmp backup="" had_link=0
    domain="$(webmail_vhost_domain)"
    [[ -n "$domain" ]] || { log_warn "No valid webmail host name — webmail server block not written"; return 1; }
    cert="$(_webmail_nginx_value "$WEBMAIL_VHOST" ssl_certificate)"
    key="$(_webmail_nginx_value "$WEBMAIL_VHOST" ssl_certificate_key)"
    if [[ -z "$cert" || -z "$key" ]]; then
        cert="$(_webmail_nginx_value "$WEBMAIL_PANEL_VHOST" ssl_certificate)"
        key="$(_webmail_nginx_value "$WEBMAIL_PANEL_VHOST" ssl_certificate_key)"
    fi
    [[ -n "$cert" && -n "$key" ]] || { cert="${WEBMAIL_HOME}/ssl/panel.crt"; key="${WEBMAIL_HOME}/ssl/panel.key"; }
    acme="$(webmail_as_panel timeout 10 cat -- "$WEBMAIL_TOML" 2>/dev/null | awk '/^\[ssl\]/{f=1;next} /^\[/{f=0} f && $1 == "acme_challenge_dir" { v = $0; sub(/^[^=]*=[[:space:]]*"?/, "", v); sub(/"?[[:space:]]*$/, "", v); print v; exit }')"
    acme="${acme:-${WEBMAIL_HOME}/acme-challenges}"
    acme="${acme%/}"
    local p
    for p in "$cert" "$key" "$acme"; do
        _webmail_valid_path "$p" || { log_warn "Unsafe path for the webmail server block: ${p} — not written"; return 1; }
    done

    tmp="$(mktemp)"
    webmail_render_vhost "$domain" "$cert" "$key" "$acme" "$(webmail_script_src)" > "$tmp"
    [[ -L "$WEBMAIL_VHOST_LINK" ]] && had_link=1
    if cmp -s "$tmp" "$WEBMAIL_VHOST" && [[ "$had_link" == 1 ]]; then
        rm -f "$tmp"
        return 0
    fi
    if [[ -f "$WEBMAIL_VHOST" ]]; then
        webmail_root_dir "$WEBMAIL_NGINX_BACKUP_DIR" || { rm -f "$tmp"; return 1; }
        backup="${WEBMAIL_NGINX_BACKUP_DIR}/webmail.conf.$(date +%Y%m%d%H%M%S)"
        cp -a "$WEBMAIL_VHOST" "$backup"
    fi
    install -m 0644 -o root -g root "$tmp" "$WEBMAIL_VHOST"
    rm -f "$tmp"
    ln -sfn "$WEBMAIL_VHOST" "$WEBMAIL_VHOST_LINK"
    if ! nginx -t >/dev/null 2>&1; then
        log_warn "nginx refuses the new webmail server block — the previous one is kept:"
        nginx -t 2>&1 | tail -3 >&2 || true
        if [[ -n "$backup" ]]; then
            cp -a "$backup" "$WEBMAIL_VHOST"
        else
            rm -f "$WEBMAIL_VHOST"
        fi
        [[ "$had_link" == 1 ]] || rm -f "$WEBMAIL_VHOST_LINK"
        return 1
    fi
    if [[ "${WEBMAIL_NO_RELOAD:-0}" != 1 ]] && systemctl is-active --quiet nginx; then
        systemctl reload nginx || { log_warn "nginx reload failed — run: systemctl reload nginx"; return 1; }
    fi
    log_success "Webmail server block for ${domain} serves Amira Webmail (${WEBMAIL_VHOST})"
}

# ─── Roundcube removal ──────────────────────────────────────────────────

webmail_roundcube_present() {
    [[ -d "$WEBMAIL_ROUNDCUBE_DIR" ]]
}

# Import every mailbox's Roundcube address book and identity into Amira
# Webmail, back Roundcube up and delete it. Roundcube stays (with a warning)
# when anything before the deletion fails. Needs the new binary, the
# migrated database and the new server block (no nginx config may still
# point into Roundcube's folder).
webmail_retire_roundcube() {
    webmail_roundcube_present || return 0
    log_step "Moving Roundcube's address books to Amira Webmail, then removing Roundcube..."
    local rc="$WEBMAIL_ROUNDCUBE_DIR" db="${WEBMAIL_ROUNDCUBE_DIR}/db/roundcube.db" work="" ts out
    ts="$(date +%Y%m%d%H%M%S)"
    if grep -rqsF "$rc" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null; then
        log_warn "nginx still serves ${rc} — Roundcube kept (rerun amira-solo-upgrade once the webmail server block is switched)"
        return 1
    fi
    [[ -x "$WEBMAIL_BIN" ]] || { log_warn "${WEBMAIL_BIN} not found — Roundcube kept"; return 1; }
    webmail_root_dir "$WEBMAIL_ROUNDCUBE_BACKUP_DIR" || return 1

    if [[ -f "$db" ]]; then
        if ! command -v sqlite3 >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sqlite3 >/dev/null 2>&1 \
                || { log_warn "sqlite3 is not installed — Roundcube kept"; return 1; }
        fi
        # A consistent copy in a folder of root's own; the panel user gets
        # its own copy in a folder it makes itself.
        # Root never opens the panel user's file by its path:
        # safe-fs reads it with no link followed; sqlite3 works on root's
        # copy only. (Roundcube is no longer served here: the file is quiet.)
        local own
        own="$(mktemp -d)"
        if ! safe_fs read "$db" - - > "${own}/source.db" 2>/dev/null \
            || ! sqlite3 "${own}/source.db" ".backup '${own}/roundcube.db'" 2>/dev/null; then
            log_warn "Could not copy ${db} — Roundcube kept"
            rm -rf "$own"
            return 1
        fi
        rm -f -- "${own}/source.db"
        [[ -d "${WEBMAIL_HOME}/data" ]] || install -d -o "$WEBMAIL_SVC_USER" -g "$WEBMAIL_SVC_GROUP" -m 0755 "${WEBMAIL_HOME}/data"
        work="$(webmail_as_panel mktemp -d "${WEBMAIL_HOME}/data/.roundcube-import.XXXXXX")" || { rm -rf "$own"; return 1; }
        if ! webmail_as_panel /bin/sh -c 'umask 077; cat > "$1"' webmail-copy "${work}/roundcube.db" < "${own}/roundcube.db"; then
            log_warn "Could not give the panel a copy of ${db} — Roundcube kept"
            webmail_as_panel rm -rf -- "$work"; rm -rf "$own"
            return 1
        fi
        if ! out="$(runuser -u "$WEBMAIL_SVC_USER" -- "$WEBMAIL_BIN" webmail-import-roundcube --db "${work}/roundcube.db" 2>&1)"; then
            log_warn "Importing Roundcube's address books failed — Roundcube kept:"
            printf '%s\n' "$out" | tail -5 >&2
            webmail_as_panel rm -rf -- "$work"; rm -rf "$own"
            return 1
        fi
        log_info "$out"
        webmail_as_panel rm -rf -- "$work"
        # Backup: the full database as SQL, and the file itself (root's copy).
        if ! sqlite3 "${own}/roundcube.db" .dump > "${WEBMAIL_ROUNDCUBE_BACKUP_DIR}/roundcube-${ts}.sql" 2>/dev/null; then
            log_warn "Could not back up Roundcube's database — Roundcube kept"
            rm -rf "$own"
            return 1
        fi
        cp "${own}/roundcube.db" "${WEBMAIL_ROUNDCUBE_BACKUP_DIR}/roundcube-${ts}.db"
        rm -rf "$own"
    fi
    # Read with no link followed anywhere on the path (not only the last
    # name), into root's own folder.
    safe_fs read "${rc}/config/config.inc.php" - - > "${WEBMAIL_ROUNDCUBE_BACKUP_DIR}/config.inc.php-${ts}" 2>/dev/null \
        || rm -f -- "${WEBMAIL_ROUNDCUBE_BACKUP_DIR}/config.inc.php-${ts}"
    chown -R -h root:root "$WEBMAIL_ROUNDCUBE_BACKUP_DIR"
    chmod 0700 "$WEBMAIL_ROUNDCUBE_BACKUP_DIR"
    find -P "$WEBMAIL_ROUNDCUBE_BACKUP_DIR" -type f -exec chmod 0600 {} +

    rm -rf --one-file-system -- "$rc"
    log_success "Roundcube removed (backup in ${WEBMAIL_ROUNDCUBE_BACKUP_DIR})"
}

# ─── Everything ─────────────────────────────────────────────────────────

# Mail side: solo.toml [webmail], Dovecot, firewall, fail2ban, directories.
# Runs before the panel starts (it reads [webmail] at start). Each part is
# independent: one failing is reported and the others still run.
install_amira_webmail_mail() {
    log_step "Setting up Amira Webmail (Dovecot master user, trusted login source, fail2ban)..."
    local pw rc=0
    pw="$(webmail_master_password)"
    if [[ -z "$pw" ]]; then
        log_warn "No webmail master password — Amira Webmail not configured"
        return 1
    fi
    webmail_ensure_toml_section "$pw" || rc=1
    webmail_ensure_dovecot "$pw" || rc=1
    webmail_firewall || rc=1
    webmail_ensure_dirs || rc=1
    webmail_configure_fail2ban || rc=1
    return $rc
}

# Fresh install (lib/setup.sh): the mail side and the server block. There is
# no Roundcube to remove.
install_amira_webmail() {
    local rc=0
    install_amira_webmail_mail || rc=1
    webmail_write_vhost || rc=1
    return $rc
}
