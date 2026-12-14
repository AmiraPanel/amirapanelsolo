#!/usr/bin/env bash
# Amira Solo — an older dovecot.conf brought up to what the webmail needs.
#
# Servers installed before the mailbox quota (2026-09) have a dovecot.conf
# without the quota plugin and the default quota rule. The webmail's Dovecot
# step (lib/webmail.sh) refuses to write next to such a file, so the webmail
# master user was never wired in and the webmail sign-in failed.
#
# Sourced by upgrade.sh before the webmail step. Only Dovecot is touched,
# and only with what the webmail's step requires and a fresh install has in
# dovecot.conf (lib/dovecot.sh): the global quota plugin line, the default
# quota rule, and ManageSieve (the webmail's filters) when it is installed.
# The changed file is checked with doveconf on a copy before it is put in
# place (a backup stays next to it); the change and Dovecot's reload are one
# step: when the reload fails the previous file is put back at once, so the
# file on disk is always what Dovecot runs. A current server is left as it
# is. With the plugin and the rule, the mailbox quotas saved in the panel
# apply at delivery, as on a fresh install.

if ! declare -F log_info >/dev/null 2>&1; then
    log_info()    { echo "[INFO]  $*"; }
fi
if ! declare -F log_success >/dev/null 2>&1; then
    log_success() { echo "[OK]    $*"; }
fi
if ! declare -F log_warn >/dev/null 2>&1; then
    log_warn()    { echo "[WARN]  $*" >&2; }
fi

MAIL_BASE_DOVECOT_CONF="${MAIL_BASE_DOVECOT_CONF:-/etc/dovecot/dovecot.conf}"
MAIL_BASE_USERS="${MAIL_BASE_USERS:-/etc/dovecot/users}"
# How long asking Dovecot for every mailbox's quota may take, in seconds.
MAIL_BASE_QUOTA_BUDGET="${MAIL_BASE_QUOTA_BUDGET:-60}"
# What the last run did, for upgrade.sh (alerts, the pending mark):
#   MAIL_BASE_REASON      why it was refused (empty: nothing refused)
#   MAIL_BASE_ADDED       the parts added to dovecot.conf
#   MAIL_BASE_ENFORCED    1: the saved mailbox quotas apply at delivery from this run on
#                         (set only once Dovecot took the file, or reads it at its start)
#   MAIL_BASE_FULL        (mail_base_quota_report) mailboxes at or over their quota
#   MAIL_BASE_UNKNOWN     (mail_base_quota_report) how many Dovecot did not answer for
MAIL_BASE_REASON=""
MAIL_BASE_ADDED=""
MAIL_BASE_ENFORCED=0
MAIL_BASE_FULL=()
MAIL_BASE_UNKNOWN=0

# mail_base_dovecot_missing <conf>: one word per part the file lacks, as
# Dovecot itself reads it (doveconf; every protocol's effective plugins):
# plugins (the quota plugin for all protocols), rule (the default quota
# rule), lmtp (delivery loads quota, then sieve), imap (IMAP loads quota:
# the webmail's imap_quota needs it), sieve (ManageSieve).
mail_base_dovecot_missing() {
    local c="$1" lmtp
    [[ " $(doveconf -c "$c" -h mail_plugins 2>/dev/null || true) " == *" quota "* ]] || echo plugins
    [[ -n "$(doveconf -c "$c" -h plugin/quota 2>/dev/null || true)" ]] || echo rule
    lmtp=" $(doveconf -c "$c" -f protocol=lmtp -h mail_plugins 2>/dev/null || true) "
    [[ "$lmtp" =~ \ quota\ (.*\ )?sieve\  ]] || echo lmtp
    [[ " $(doveconf -c "$c" -f protocol=imap -h mail_plugins 2>/dev/null || true) " == *" quota "* ]] || echo imap
    [[ " $(doveconf -c "$c" -h protocols 2>/dev/null || true) " == *" sieve "* ]] || echo sieve
}

# mail_base_dovecot_edit <conf> <missing words...>: the corrected text on
# standard output. The global plugin line goes before the first !include /
# !include_try and before the first section of any kind (indented or not,
# `name {` or `name{`), so every `protocol … { mail_plugins = $mail_plugins … }`
# after it — in the file or in an included one — inherits quota; the rest is
# appended in blocks of their own.
mail_base_dovecot_edit() {
    local c="$1"; shift
    local want=" $* "
    awk -v plugins="$([[ "$want" == *" plugins "* ]] && echo 1)" '
        function emit() {
            print "# Quota enforcement (added by the upgrade, as a fresh install writes it):"
            print "# the panel writes userdb_quota_rule for every mailbox with a quota."
            print "mail_plugins = $mail_plugins quota"
            print ""
            done = 1
        }
        plugins && !done && /^[[:space:]]*!include(_try)?[[:space:]]/ { emit() }
        plugins && !done && /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*([[:space:]]+[^={]*)?[[:space:]]*\{[[:space:]]*(#.*)?$/ { emit() }
        { print }
        END { if (plugins && !done) { print ""; emit() } }
    ' "$c"
    if [[ "$want" == *" rule "* ]]; then
        echo ""
        echo "# BEGIN AMIRA MAIL BASE QUOTA"
        echo "plugin {"
        echo "    # Default rule; per-user overrides arrive as userdb_quota_rule."
        echo "    quota = maildir:User quota"
        echo "}"
        echo "# END AMIRA MAIL BASE QUOTA"
    fi
    if [[ "$want" == *" sieve "* ]]; then
        echo ""
        echo "# BEGIN AMIRA MAIL BASE MANAGESIEVE"
        echo "protocols = \$protocols sieve"
        echo "# END AMIRA MAIL BASE MANAGESIEVE"
    fi
}

# mail_base_dovecot_plan <conf> <out>: write the corrected copy to <out>
# (MAIL_BASE_ADDED: what it adds); return 1 (MAIL_BASE_REASON says why) when
# the parts missing cannot be added safely or doveconf refuses the result.
# Run in the current shell (never in $(...)): the variables are its answer.
# Pure apart from <out>: the live file is never touched.
mail_base_dovecot_plan() {
    local c="$1" out="$2" missing=() fixable=() m left="" absent=" "
    MAIL_BASE_REASON=""; MAIL_BASE_ADDED=""
    mapfile -t missing < <(mail_base_dovecot_missing "$c")
    [[ ${#missing[@]} -eq 0 ]] && { cat "$c" > "$out"; return 0; }
    for m in "${missing[@]}"; do
        case "$m" in
            # A protocol block of the owner's that does not inherit (or a
            # delivery block without sieve): never rewritten (a second block
            # could drop plugins the owner added there); with the global
            # line before it, a block that inherits gets quota.
            lmtp|imap) ;;
            sieve) [[ -x /usr/lib/dovecot/managesieve ]] && fixable+=(sieve) ;;
            *) fixable+=("$m") ;;
        esac
    done
    mail_base_dovecot_edit "$c" "${fixable[@]}" > "$out"
    if ! doveconf -n -c "$out" >/dev/null 2>&1; then
        # (awk reads to the end: a reader that stops early would break
        # doveconf under pipefail.)
        MAIL_BASE_REASON="Dovecot does not accept ${c} with the parts it lacks ($(doveconf -n -c "$out" 2>&1 | awk 'tolower($0) ~ /error|fatal/ && !f { f = substr($0, 1, 200) } END { print f }'))"
        return 1
    fi
    # ManageSieve that is not installed stays missing without refusing the rest.
    [[ -x /usr/lib/dovecot/managesieve ]] || absent+="sieve "
    while read -r m; do
        [[ -z "$m" || "$absent" == *" $m "* ]] || left+="$m "
    done < <(mail_base_dovecot_missing "$out")
    [[ "$absent" == " " ]] || log_warn "Mail server: ManageSieve is not installed here (the webmail's filters need it)"
    if [[ -n "$left" ]]; then
        MAIL_BASE_REASON="${c} still lacks: ${left% } (a later setting overrides it: another mail_plugins line, or a protocol imap / lmtp block of the owner's that sets mail_plugins without \$mail_plugins, or an lmtp block without sieve)"
        return 1
    fi
    MAIL_BASE_ADDED="${fixable[*]}"
}

# mail_base_step_run: the upgrade step, in the current shell. The new file
# and Dovecot's reload are one step: when the reload fails the previous file
# is put back (checked) and the step counts as refused. 0: done, or nothing
# to do; 1: refused (MAIL_BASE_REASON; dovecot.conf as it was).
mail_base_step_run() {
    local conf="$MAIL_BASE_DOVECOT_CONF" tmp before_missing backup out
    MAIL_BASE_REASON=""; MAIL_BASE_ADDED=""; MAIL_BASE_ENFORCED=0
    command -v doveconf >/dev/null 2>&1 && [[ -f "$conf" ]] || return 0
    tmp="$(mktemp "${conf}.XXXXXX")"
    if ! mail_base_dovecot_plan "$conf" "$tmp"; then
        rm -f "$tmp"
        log_warn "Mail server: ${MAIL_BASE_REASON:-dovecot.conf could not be brought up to what the webmail needs} — ${conf} left unchanged"
        return 1
    fi
    if cmp -s "$tmp" "$conf"; then
        rm -f "$tmp"
        return 0
    fi
    before_missing=" $(mail_base_dovecot_missing "$conf" | tr '\n' ' ') "
    chmod --reference="$conf" "$tmp" 2>/dev/null || chmod 0644 "$tmp"
    chown --reference="$conf" "$tmp" 2>/dev/null || true
    # (A name of its own: the webmail step's backup of the same second is
    # another file.) Nothing is replaced unless the backup is whole.
    backup="${conf}.bak.mailbase.$(date +%Y%m%d%H%M%S)"
    if ! cp -a "$conf" "$backup" || ! cmp -s "$conf" "$backup"; then
        rm -f -- "$tmp" "$backup"
        MAIL_BASE_REASON="the backup of ${conf} could not be written (${backup}; a full disk?)"
        log_warn "Mail server: ${MAIL_BASE_REASON} — ${conf} left unchanged"
        return 1
    fi
    if ! mv -f "$tmp" "$conf"; then
        rm -f -- "$tmp"
        MAIL_BASE_REASON="the new ${conf} could not be put in place"
        log_warn "Mail server: ${MAIL_BASE_REASON} — it is as it was"
        return 1
    fi
    if systemctl is-active --quiet dovecot 2>/dev/null; then
        if ! out="$(systemctl reload dovecot 2>&1)"; then
            # Back as it was: what is on disk is what Dovecot runs.
            if cp -a "$backup" "$conf" && cmp -s "$backup" "$conf"; then
                doveconf -n -c "$conf" >/dev/null 2>&1 || log_warn "Mail server: the previous ${conf} was put back, but doveconf does not take it either"
                MAIL_BASE_REASON="Dovecot could not reload: ${out:-systemctl reload dovecot failed} — the previous dovecot.conf was put back"
            else
                MAIL_BASE_REASON="Dovecot could not reload: ${out:-systemctl reload dovecot failed} — and the previous dovecot.conf could NOT be put back: copy ${backup} over ${conf} by hand"
            fi
            log_warn "Mail server: ${MAIL_BASE_REASON}"
            return 1
        fi
        log_success "Dovecot: added what the webmail needs (${MAIL_BASE_ADDED}) and reloaded; the previous file is kept as ${backup}"
    else
        log_success "Dovecot: added what the webmail needs (${MAIL_BASE_ADDED}); Dovecot is stopped and reads the file when it starts; the previous file is kept as ${backup}"
    fi
    # The saved quotas apply once both the plugin and the default rule are
    # there, and one of them was not before.
    if [[ "$before_missing" == *" plugins "* || "$before_missing" == *" rule "* ]]; then
        MAIL_BASE_ENFORCED=1
        log_info "Mail server: the mailbox quotas saved in the panel apply from now on — mail for a full mailbox bounces at delivery"
    fi
    return 0
}

# mail_base_quota_report: MAIL_BASE_FULL = the mailboxes with a saved quota
# (the userdb_quota_rule of ${MAIL_BASE_USERS}) that Dovecot reports at or
# over their storage limit; MAIL_BASE_UNKNOWN = how many it did not answer
# for within ${MAIL_BASE_QUOTA_BUDGET} s (never guessed). Ask it with the
# panel running: this only reads.
mail_base_quota_report() {
    local line email start=$SECONDS left out
    MAIL_BASE_FULL=(); MAIL_BASE_UNKNOWN=0
    command -v doveadm >/dev/null 2>&1 && [[ -r "$MAIL_BASE_USERS" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" == \#* || "$line" != *"userdb_quota_rule=*:storage="* ]] && continue
        email="${line%%:*}"
        # One plain address (doveadm -u takes wildcards: never one here).
        [[ "$email" =~ ^[^[:space:]@*?%]+@[^[:space:]@*?%]+$ ]] || continue
        left=$(( MAIL_BASE_QUOTA_BUDGET - (SECONDS - start) ))
        if (( left <= 0 )); then MAIL_BASE_UNKNOWN=$((MAIL_BASE_UNKNOWN + 1)); continue; fi
        # Quota name, Type, Value, Limit, % (KiB for STORAGE); "-": no limit.
        if ! out="$(timeout "$left" doveadm -f tab quota get -u "$email" 2>/dev/null)"; then
            MAIL_BASE_UNKNOWN=$((MAIL_BASE_UNKNOWN + 1)); continue
        fi
        out="$(awk -F'\t' '$2 == "STORAGE" && $4 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 + 0 > 0 { if ($3 + 0 >= $4 + 0) printf "%d/%d MB", $3 / 1024, $4 / 1024 }' <<< "$out")"
        [[ -z "$out" ]] || MAIL_BASE_FULL+=("${email} ${out}")
    done < "$MAIL_BASE_USERS"
    return 0
}
