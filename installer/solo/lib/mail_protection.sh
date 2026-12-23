#!/usr/bin/env bash
# Amira Solo — mail abuse protection. Shared by install.sh (component
# "mail_protection", and lib/tools.sh for the fail2ban jails) and upgrade.sh,
# so it uses no installer-only helpers (plain echo, no log_*). Every function
# is idempotent. Ported from Amira Pro (installer/lib/mail_protection.sh,
# installer/lib/postfix.sh, installer/lib/rspamd.sh).
#
# - Mail logs exist with the right owner before fail2ban starts, and the
#   Dovecot logs are rotated (mail_protection_logs).
# - fail2ban jails that really read those logs (mail_protection_fail2ban).
# - Unbound on 127.0.0.1 for blocklist (DNSBL) lookups (configure_local_resolver).
# - Spam (Rspamd score 6+, X-Spam: Yes) goes to Junk (mail_protection_spam).
# - Sending limits: an Rspamd plugin counts the recipients each sender and
#   the whole server send per hour and day, and holds mail over a limit in
#   Postfix (mail_protection_limits; services::mail_limits writes the map).

install_mail_protection() {
    mail_protection_logs || echo "WARNING: mail log files not prepared"
    local rspamd_opts=/etc/rspamd/local.d/options.inc opts_prev
    opts_prev="$(mktemp)"
    cp -a "$rspamd_opts" "$opts_prev" 2>/dev/null || : > "$opts_prev"
    if configure_local_resolver; then
        if [[ "${LOCAL_RESOLVER_CHANGED:-0}" == 1 ]] && systemctl is-active --quiet rspamd; then
            if rspamadm configtest >/dev/null 2>&1; then
                systemctl reload rspamd || echo "WARNING: Rspamd reload failed — run: systemctl reload rspamd"
            else
                echo "WARNING: Rspamd rejects the resolver setting; previous settings restored"
                if [[ -s "$opts_prev" ]]; then cp -a "$opts_prev" "$rspamd_opts"; else rm -f "$rspamd_opts"; fi
            fi
        fi
    else
        echo "WARNING: local DNS resolver not set up — Spamhaus blocklist checks may be unreliable"
    fi
    rm -f "$opts_prev"
    mail_protection_spam || echo "WARNING: spam is not moved to Junk"
    mail_protection_phishing_links || echo "WARNING: phishing-link rule not added"
    local plugin=/etc/rspamd/lua.local.d/amira_limits.lua plugin_prev actions=/etc/rspamd/local.d/actions.conf actions_prev
    plugin_prev="$(mktemp)"; actions_prev="$(mktemp)"
    cp -a "$plugin" "$plugin_prev" 2>/dev/null || : > "$plugin_prev"
    cp -a "$actions" "$actions_prev" 2>/dev/null || : > "$actions_prev"
    mail_protection_limits || echo "WARNING: sending limits not set up"
    if [[ "${MAIL_LIMITS_CHANGED:-0}" == 1 ]] && systemctl is-active --quiet rspamd; then
        if rspamadm configtest >/dev/null 2>&1; then
            systemctl reload rspamd || echo "WARNING: Rspamd reload failed — run: systemctl reload rspamd"
            echo "Sending limits: Rspamd plugin installed (limits in Email Admin → Sending Limits)"
        else
            echo "WARNING: Rspamd rejects the sending-limits plugin; previous version restored"
            if [[ -s "$plugin_prev" ]]; then cp -a "$plugin_prev" "$plugin"; else rm -f "$plugin"; fi
            if [[ -s "$actions_prev" ]]; then cp -a "$actions_prev" "$actions"; else rm -f "$actions"; fi
        fi
    fi
    rm -f "$plugin_prev" "$actions_prev"
    return 0
}

# Ubuntu 24.04 ships /var/log 0755 root:syslog, so rsyslog (user syslog)
# cannot create /var/log/mail.log itself: on a fresh install Postfix logged
# only to the journal, and the postfix-sasl jail and the panel's mail logs saw
# nothing. Dovecot logs to its own files (log_path / info_log_path in
# lib/dovecot.sh), created root 0600 on first write and never rotated. All
# of them must exist before fail2ban starts: it refuses to start when a
# jail's log file is missing. Group adm (the panel user is a member) may read.
mail_protection_logs() {
    local f created=0 conf=/etc/logrotate.d/amira-dovecot tmp
    if getent passwd syslog >/dev/null 2>&1; then
        for f in /var/log/mail.log /var/log/mail.err; do
            if [[ ! -e "$f" ]]; then
                install -m 0640 -o syslog -g adm /dev/null "$f" && created=1
            fi
        done
        if [[ "$created" == 1 ]] && systemctl is-active --quiet rsyslog; then
            systemctl restart rsyslog || true
        fi
    fi
    # Created even before Dovecot is installed: the dovecot jail needs them.
    for f in /var/log/dovecot.log /var/log/dovecot-info.log; do
        [[ -e "$f" ]] || install -m 0640 -o root -g adm /dev/null "$f"
        chgrp adm "$f" && chmod 0640 "$f"
    done
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
# Amira Solo (installer/solo/lib/mail_protection.sh)
/var/log/dovecot.log /var/log/dovecot-info.log {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root adm
    sharedscripts
    postrotate
        doveadm log reopen >/dev/null 2>&1 || true
    endscript
}
EOF
    if ! cmp -s "$tmp" "$conf"; then
        install -m 0644 -o root -g root "$tmp" "$conf"
    fi
    rm -f "$tmp"
    return 0
}

# The fail2ban filter of the amira-postfix-relay jail (printed, so that
# scripts/check-fail2ban-filters.sh tests the text that gets installed; same
# rules as Amira Pro's installer/lib/mail_protection.sh).
#
# Machines that connect to port 25 and ask this server to pass mail on to
# outside addresses — open-relay probes and spam bots — are refused:
#   NOQUEUE: reject: RCPT from unknown[192.0.2.7]: 454 4.7.1 <x@gmail.com>:
#   Relay access denied; from=<...> to=<x@gmail.com> proto=ESMTP helo=<...>
# Logged-in senders are never refused this way.
#   - The address banned is the one right after "RCPT from": the rest of the
#     line is the client's own text and cannot move it.
#   - Only clients without matching reverse DNS ("unknown": Postfix logs a
#     name only when reverse and forward DNS agree, so a bot cannot claim
#     one). A real mail server retrying mail for a domain whose MX still
#     points here after it left must not lose its mail to every other
#     domain here; nearly all probers have no reverse DNS.
#   - Only port 25 (postfix/smtpd). On 587/465 (postfix/submission/smtpd,
#     postfix/submissions/smtpd) a mail app with authentication switched
#     off gets the same answer and must not be banned for it.
mail_protection_relay_filter() {
    cat <<'EOF'
# Amira Solo — relay probers (installer/solo/lib/mail_protection.sh;
# rewritten by every upgrade). Jail: amira-postfix-relay.
[INCLUDES]
before = common.conf

[Definition]
_daemon = postfix(-\w+)?/smtpd
failregex = ^%(__prefix_line)sNOQUEUE: reject: RCPT from unknown\[<HOST>\](?::\d+)?: (?:454 4\.7\.1|554 5\.7\.1) <.*>: Relay access denied(?:;|$)
ignoreregex =
EOF
}

# The jail files. Why the old ones protected nothing: Ubuntu's
# /etc/fail2ban/jail.d/defaults-debian.conf sets `backend = systemd`, which
# ignores logpath and reads the journal instead — but Postfix runs as
# postfix@-.service (the jail matches postfix.service) and Dovecot logs to
# files, so neither jail ever saw a failed login. The dovecot jail also read
# /var/log/mail.log, where Dovecot does not log. Now: backend = auto with the
# real files (fail2ban-client status <jail> lists them under "File list").
mail_protection_write_jails() {
    local jail=/etc/fail2ban/jail.d/amira.local ftp=/etc/fail2ban/jail.d/amira-ftp.local tmp jail_tmp
    MAIL_F2B_CHANGED=0
    mkdir -p /etc/fail2ban/jail.d
    tmp="$(mktemp)"
    cat > "$tmp" <<'F2B_EOF'
# Amira Solo — SSH and mail brute-force protection
# (installer/solo/lib/mail_protection.sh; rewritten by every upgrade).
[DEFAULT]
# Never ban loopback (webmail IMAP/SMTP arrives via 127.0.0.1). No private
# ranges here: every other address is banned alike.
ignoreip = 127.0.0.1/8 ::1
bantime = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true

# SASL AUTH failures on 25/465/587. backend = auto: Debian's default
# (systemd) ignores logpath, and Postfix runs as postfix@-.service.
# Rotating-IP campaigns drip one attempt per IP per minute; a long window
# and day-long ban still catches them.
[postfix-sasl]
enabled = true
backend = auto
logpath = /var/log/mail.log
port = smtp,465,submission
findtime = 6h
bantime = 24h

# Dovecot logs to its own files (log_path / info_log_path); "auth failed"
# lines land in dovecot-info.log.
[dovecot]
enabled = true
backend = auto
logpath = /var/log/dovecot-info.log
          /var/log/dovecot.log
port = pop3,pop3s,imap,imaps,sieve
findtime = 6h
bantime = 24h

# Machines that try to send spam through this server: they ask it to pass
# mail on to outside addresses ("Relay access denied" on port 25). Filter:
# filter.d/amira-postfix-relay.conf (mail_protection_relay_filter). They
# drip — every few hours for days — hence 3 a day, banned for a week.
[amira-postfix-relay]
enabled = true
backend = auto
filter = amira-postfix-relay
logpath = /var/log/mail.log
port = smtp,465,submission
maxretry = 3
findtime = 1d
bantime = 7d
F2B_EOF
    jail_tmp="$tmp"
    # The filter first: a jail naming a missing filter stops fail2ban.
    tmp="$(mktemp)"
    mkdir -p /etc/fail2ban/filter.d
    mail_protection_relay_filter > "$tmp"
    if ! cmp -s "$tmp" /etc/fail2ban/filter.d/amira-postfix-relay.conf; then
        install -m 0644 -o root -g root "$tmp" /etc/fail2ban/filter.d/amira-postfix-relay.conf
        MAIL_F2B_CHANGED=1
    fi
    rm -f "$tmp"
    tmp="$jail_tmp"
    if ! cmp -s "$tmp" "$jail"; then
        install -m 0644 -o root -g root "$tmp" "$jail"
        MAIL_F2B_CHANGED=1
    fi
    rm -f "$tmp"

    # FTP/FTPS logins (lib/proftpd.sh): failures go to proftpd.log, which the
    # stock `proftpd` filter reads. No ProFTPD, no jail (its log never appears).
    if ! command -v proftpd >/dev/null 2>&1; then
        [[ -e "$ftp" ]] && { rm -f "$ftp"; MAIL_F2B_CHANGED=1; }
    else
        install -d -m 0755 /var/log/proftpd
        [[ -e /var/log/proftpd/proftpd.log ]] || install -m 0640 -o root -g adm /dev/null /var/log/proftpd/proftpd.log
        tmp="$(mktemp)"
        cat > "$tmp" <<'F2B_EOF'
# Amira Solo — FTP/FTPS logins (installer/solo/lib/mail_protection.sh).
# backend = auto: Debian's default (systemd) ignores logpath, and ProFTPD
# logs to its own file.
[proftpd]
enabled = true
backend = auto
port = ftp,ftp-data,ftps,ftps-data
logpath = /var/log/proftpd/proftpd.log
maxretry = 5
findtime = 1h
bantime = 12h
F2B_EOF
        if ! cmp -s "$tmp" "$ftp"; then
            install -m 0644 -o root -g root "$tmp" "$ftp"
            MAIL_F2B_CHANGED=1
        fi
        rm -f "$tmp"
    fi
    # Trusted shared addresses (offices, mobile networks): ignorecommand on
    # the mail-login jails (mail_protection_shared_address).
    mail_protection_shared_address || echo "WARNING: shared mail addresses (offices, mobile networks) are banned for one device's failed logins"
    return 0
}

# Trusted shared mail addresses (services::mail_shared_ip). An office,
# school, hotel or mobile carrier puts many people behind one address; one
# misconfigured device there got the whole address banned from IMAP/SMTP
# for 24 hours although it had hundreds of successful logins. Before the
# dovecot, postfix-sasl and amira-webmail jails count a failed login they
# run this script (fail2ban `ignorecommand`, as root). It answers 0
# ("ignore") only when the panel lists the address as trusted in its file
# and the file is fresh; otherwise 1, and fail2ban bans exactly as before:
# panel down (the file is rewritten every 2 minutes; older than 15 minutes
# = stale), file missing or unreadable, no or malformed address. The panel
# writes only addresses with successful logins by several mailboxes and no
# password guessing on several mailboxes. The file is the panel user's; the
# script only compares whole lines (grep -xF), so its content cannot run
# anything. Printed, so scripts/check-mail-shared-address.sh tests the text
# that gets installed.
mail_protection_shared_script() {
    cat <<'EOF'
#!/bin/sh
# Amira Solo — fail2ban ignorecommand for trusted shared mail addresses
# (installer/solo/lib/mail_protection.sh; rewritten by every upgrade).
# Usage: mail-shared-address <ip> [<file>]
# Exit 0: do not count this failure (the panel lists <ip> as a trusted shared
# address in <file>, services::mail_shared_ip). Exit 1: count it as usual —
# also whenever anything is wrong (no/odd address, file missing, unreadable,
# older than 15 minutes because the panel is down).
ip=$(printf '%s' "${1:-}" | tr 'A-F' 'a-f')
ip=${ip#::ffff:}
file=${2:-/opt/amira-solo/data/mail-shared-addresses}
case "$ip" in
    '' | *[!0-9a-f.:]*) exit 1 ;;
esac
shared_listed() {
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        return 1
    fi
    now=$(date +%s) || return 1
    changed=$(stat -c %Y -- "$file" 2>/dev/null) || return 1
    age=$((now - changed))
    if [ "$age" -lt -60 ] || [ "$age" -gt 900 ]; then
        return 1
    fi
    grep -qxF -- "$ip" "$file"
}
if shared_listed; then
    exit 0
fi
exit 1
EOF
}

# The jail options: ignorecommand on the three mail-login jails (merged
# into their sections; a section of a jail that is not set up stays a
# disabled jail). ignorecache: one script run per address and 5 minutes.
mail_protection_shared_jails() {
    cat <<'EOF'
# Amira Solo — trusted shared mail addresses (installer/solo/lib/mail_protection.sh;
# rewritten by every upgrade). Before these jails count a failed login they
# ask the panel's list of trusted shared addresses (offices, schools, mobile
# networks with many successful logins). Panel down or list stale: counted
# as before.
[dovecot]
ignorecommand = /usr/local/lib/amira-solo/mail-shared-address <ip> /opt/amira-solo/data/mail-shared-addresses
ignorecache = key="<ip>", max-count=10000, max-time=5m

[postfix-sasl]
ignorecommand = /usr/local/lib/amira-solo/mail-shared-address <ip> /opt/amira-solo/data/mail-shared-addresses
ignorecache = key="<ip>", max-count=10000, max-time=5m

[amira-webmail]
ignorecommand = /usr/local/lib/amira-solo/mail-shared-address <ip> /opt/amira-solo/data/mail-shared-addresses
ignorecache = key="<ip>", max-count=10000, max-time=5m
EOF
}

# Install (or refresh) the script and the jail options, reload fail2ban.
# Rolled back when fail2ban accepted its configuration before and rejects it
# after. Returns 1 when the options are not active.
mail_protection_shared_address() {
    local script=/usr/local/lib/amira-solo/mail-shared-address jail=/etc/fail2ban/jail.d/amira-shared-address.local
    local ts tj jprev changed=0 valid_before=0
    command -v fail2ban-client >/dev/null 2>&1 || { echo "fail2ban not installed — shared mail addresses skipped"; return 0; }
    install -d -m 0755 /usr/local/lib/amira-solo
    ts="$(mktemp)"; tj="$(mktemp)"; jprev="$(mktemp)"
    mail_protection_shared_script > "$ts"
    mail_protection_shared_jails > "$tj"
    # Replaced by a rename in the same folder (fail2ban may be running the
    # script right now: it sees the old or the new one, never a half one).
    if ! cmp -s "$ts" "$script"; then
        local tn
        if ! { tn="$(mktemp "${script}.XXXXXX")" && cat -- "$ts" > "$tn" && chown root:root "$tn" \
                && chmod 0755 "$tn" && mv -f -- "$tn" "$script"; }; then
            [[ -n "${tn:-}" ]] && rm -f -- "$tn"
            rm -f -- "$ts" "$tj" "$jprev"
            echo "WARNING: ${script} could not be replaced"
            return 1
        fi
    fi
    fail2ban-client -t >/dev/null 2>&1 && valid_before=1
    cp -a "$jail" "$jprev" 2>/dev/null || : > "$jprev"
    cmp -s "$tj" "$jail" || { mkdir -p /etc/fail2ban/jail.d; install -m 0644 -o root -g root "$tj" "$jail"; changed=1; }
    rm -f "$ts" "$tj"
    if [[ "$changed" == 1 && "$valid_before" == 1 ]] && ! fail2ban-client -t >/dev/null 2>&1; then
        echo "fail2ban rejects the shared-address options; previous file restored"
        if [[ -s "$jprev" ]]; then cp -a "$jprev" "$jail"; else rm -f "$jail"; fi
        rm -f "$jprev"
        return 1
    fi
    rm -f "$jprev"
    # mail_protection_fail2ban reloads fail2ban when anything changed.
    [[ "$changed" == 1 ]] && MAIL_F2B_CHANGED=1
    echo "fail2ban: trusted shared mail addresses are not banned for one device's mistakes (dovecot, postfix-sasl, amira-webmail)"
    return 0
}


# Print "<jail>: <files>" for every running jail; returns 1 when a jail that
# should read log files watches none (fail2ban-client status <jail> shows an
# empty "File list"). sshd reads the journal ("Journal matches"), which is
# fine.
mail_protection_f2b_verify() {
    local jails jail status files rc=0
    jails="$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ')"
    if [[ -z "${jails// /}" ]]; then
        echo "WARNING: fail2ban runs no jails"
        return 1
    fi
    for jail in $jails; do
        status="$(fail2ban-client status "$jail" 2>/dev/null)"
        files="$(printf '%s\n' "$status" | sed -n 's/.*File list:[[:space:]]*//p' | xargs 2>/dev/null)"
        if [[ -n "$files" ]]; then
            echo "fail2ban jail ${jail}: watching ${files}"
        elif printf '%s\n' "$status" | grep -q 'Journal matches'; then
            echo "fail2ban jail ${jail}: reading the systemd journal"
        else
            echo "WARNING: fail2ban jail ${jail} watches no log file — it bans nobody"
            rc=1
        fi
    done
    for jail in postfix-sasl dovecot amira-postfix-relay; do
        if ! printf ' %s ' "$jails" | grep -q " ${jail} "; then
            echo "WARNING: fail2ban jail ${jail} is not running"
            rc=1
        fi
    done
    return "$rc"
}

# Jails + logs, (re)start fail2ban when it is not running or the jails
# changed, then check every jail really watches a file. Returns 1 (with a
# message) when mail logins are still unprotected.
mail_protection_fail2ban() {
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        echo "WARNING: fail2ban is not installed — SSH and mail logins are not protected against password guessing"
        return 1
    fi
    mail_protection_logs || true
    mail_protection_write_jails
    # A fail2ban too old for the stock proftpd filter must not lose the mail
    # jails over it: drop the FTP jail and test again.
    if ! fail2ban-client -t >/dev/null 2>&1 && [[ -e /etc/fail2ban/jail.d/amira-ftp.local ]]; then
        rm -f /etc/fail2ban/jail.d/amira-ftp.local
        echo "WARNING: fail2ban rejected the FTP jail — FTP logins are not rate-limited"
    fi
    if ! fail2ban-client -t >/dev/null 2>&1; then
        echo "WARNING: fail2ban rejects its configuration (run: fail2ban-client -t)"
        return 1
    fi
    systemctl enable fail2ban >/dev/null 2>&1 || true
    if ! systemctl is-active --quiet fail2ban; then
        systemctl restart fail2ban || true
    elif [[ "${MAIL_F2B_CHANGED:-0}" == 1 ]]; then
        fail2ban-client reload >/dev/null 2>&1 || systemctl restart fail2ban || true
    fi
    # The socket appears a moment after the unit is active.
    local _
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        fail2ban-client ping >/dev/null 2>&1 && break
        sleep 1
    done
    if ! systemctl is-active --quiet fail2ban; then
        echo "WARNING: fail2ban did not start — SSH and mail are not protected against password guessing (journalctl -u fail2ban)"
        return 1
    fi
    if mail_protection_f2b_verify; then
        echo "fail2ban is active: SSH, Postfix SMTP AUTH, Dovecot IMAP/POP3 and FTP logins are protected; relay probers are banned"
        return 0
    fi
    return 1
}

# Local recursive resolver for blocklist lookups. Spamhaus and other DNSBLs
# do not answer queries arriving through public resolvers (8.8.8.8 and
# 1.1.1.1 — what lib/powerdns.sh puts in resolv.conf): Spamhaus answers
# 127.255.255.254 ("public resolver") or nothing, so Rspamd let listed
# spammers through and the RBL monitor could not tell whether this server is
# listed. Unbound listens on 127.0.0.1:53 only (PowerDNS binds the public
# addresses), Rspamd uses it, the panel's RBL checks ask it first.
# resolv.conf is left alone, so the rest of the server resolves as before.
# Sets LOCAL_RESOLVER_CHANGED=1 when the Rspamd file changed (caller reloads).
configure_local_resolver() {
    local conf=/etc/unbound/unbound.conf.d/amira.conf
    local rspamd_opts=/etc/rspamd/local.d/options.inc
    local tmp answer _
    LOCAL_RESOLVER_CHANGED=0

    # Something else already answers on 127.0.0.1:53 (or every address): leave it.
    if ss -lnup 2>/dev/null | grep -E '(127\.0\.0\.1|0\.0\.0\.0|\*):53 ' | grep -vq unbound; then
        echo "127.0.0.1:53 is taken by another service; not installing Unbound"
        return 1
    fi
    if ! command -v unbound >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -qq unbound >/dev/null 2>&1 || {
            echo "apt-get install unbound failed"
            return 1
        }
    fi
    # Ubuntu's helper points resolv.conf at Unbound when resolvconf is
    # installed; the system resolver stays as it is.
    systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true

    mkdir -p /etc/unbound/unbound.conf.d
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
# Amira Solo: local resolver for Rspamd and the RBL monitor
# (installer/solo/lib/mail_protection.sh).
server:
    interface: 127.0.0.1
    port: 53
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.0/8 allow
    prefetch: yes
    hide-identity: yes
    hide-version: yes
EOF
    if ! cmp -s "$tmp" "$conf"; then
        install -m 0644 -o root -g root "$tmp" "$conf"
        if ! unbound-checkconf >/dev/null 2>&1; then
            rm -f "$conf" "$tmp"
            echo "unbound-checkconf rejected the configuration"
            return 1
        fi
        systemctl enable unbound >/dev/null 2>&1 || true
        systemctl restart unbound || { rm -f "$tmp"; echo "Unbound did not start"; return 1; }
    else
        systemctl enable --now unbound >/dev/null 2>&1 || true
    fi
    rm -f "$tmp"

    # Spamhaus's test entry must come back listed through Unbound before
    # Rspamd is pointed at it.
    answer=""
    for _ in 1 2 3 4 5; do
        answer="$(dig +short +time=3 +tries=1 @127.0.0.1 2.0.0.127.zen.spamhaus.org A 2>/dev/null)"
        [[ "$answer" == *127.0.0.2* ]] && break
        sleep 2
    done
    if [[ "$answer" != *127.0.0.2* ]]; then
        echo "Unbound does not resolve DNSBL queries yet; Rspamd keeps the system resolver"
        return 1
    fi
    echo "Unbound answers blocklist lookups on 127.0.0.1"

    if [[ -d /etc/rspamd/local.d ]]; then
        tmp="$(mktemp)"
        cat > "$tmp" <<'EOF'
# Amira Solo: DNSBL lookups through the local Unbound
# (installer/solo/lib/mail_protection.sh).
dns {
    nameserver = ["127.0.0.1:53"];
}
EOF
        if ! cmp -s "$tmp" "$rspamd_opts"; then
            install -m 0644 -o root -g root "$tmp" "$rspamd_opts"
            LOCAL_RESOLVER_CHANGED=1
        fi
        rm -f "$tmp"
    fi
    return 0
}

# Phishing links. Fake "mailbox deactivation" / "password expiry" notices
# link to a login page on an IPFS gateway (Rspamd HAS_IPFS_GATEWAY_URL,
# +6). Senders use real domains that pass SPF/DMARC, which takes points
# back off, so one landed in the Inbox at 5.7 of 6 (2026-11-02). Business
# mail almost never links to IPFS: AMIRA_IPFS_LINK adds 4 more (the
# symbol stays, policy leave), so such mail reaches Junk for the server
# default and for mailboxes with their own spam score. Leaves a
# composites.conf the admin wrote alone; reloads Rspamd itself and puts the
# previous file back when Rspamd rejects the new one.
mail_protection_phishing_links() {
    local conf=/etc/rspamd/local.d/composites.conf prev tmp
    [[ -d /etc/rspamd/local.d ]] || return 0
    if [[ -e "$conf" ]] && ! grep -q '^# Amira Panel' "$conf"; then
        echo "Phishing links: ${conf} is the admin's own — AMIRA_IPFS_LINK not added"
        return 0
    fi
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
# Amira Panel (mail_protection.sh): links to IPFS gateways are phishing
# login pages; add 4 points on top of HAS_IPFS_GATEWAY_URL.
AMIRA_IPFS_LINK {
  expression = "HAS_IPFS_GATEWAY_URL";
  score = 4.0;
  policy = "leave";
  description = "Links to an IPFS gateway (phishing login pages)";
}
EOF
    if cmp -s "$tmp" "$conf"; then rm -f "$tmp"; return 0; fi
    prev="$(mktemp)"
    cp -a "$conf" "$prev" 2>/dev/null || : > "$prev"
    install -m 0644 -o root -g root "$tmp" "$conf"
    rm -f "$tmp"
    if ! rspamadm configtest >/dev/null 2>&1; then
        echo "WARNING: Rspamd rejects the phishing-link rule; previous settings restored"
        if [[ -s "$prev" ]]; then cp -a "$prev" "$conf"; else rm -f "$conf"; fi
        rm -f "$prev"
        return 1
    fi
    rm -f "$prev"
    if systemctl is-active --quiet rspamd; then
        systemctl reload rspamd || return 1
    fi
    echo "Phishing links: mail linking to an IPFS gateway goes to Junk (AMIRA_IPFS_LINK +4)"
    return 0
}

# Spam to Junk. Rspamd marked spam (X-Spam: Yes, score 6+) but nothing moved
# it: it landed in the Inbox. Dovecot runs a server-wide sieve_before script
# that files X-Spam: Yes into Junk (created when missing); the mailbox's own
# filters and vacation reply (webmail) run after it as before.
mail_protection_spam() {
    local conf=/etc/dovecot/dovecot.conf
    local dir=/var/lib/dovecot/sieve script=/var/lib/dovecot/sieve/amira-before.sieve tmp vmail block
    command -v sievec >/dev/null 2>&1 && [[ -f "$conf" ]] || return 0
    # Dovecot compiles the script at the first delivery, as the mail user,
    # and keeps the binary next to it: the directory belongs to that user.
    vmail="$(stat -c %U /var/mail/vhosts 2>/dev/null || echo vmail)"
    mkdir -p "$dir"
    chown "$vmail" "$dir" 2>/dev/null || true
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
# Amira Solo: spam (Rspamd score 6+) goes to Junk
# (installer/solo/lib/mail_protection.sh).
require ["fileinto", "mailbox"];
if header :is "X-Spam" "Yes" {
    fileinto :create "Junk";
    stop;
}
EOF
    if ! cmp -s "$tmp" "$script"; then
        install -m 0644 -o root -g root "$tmp" "$script"
        rm -f "${script%.sieve}.svbin"
    fi
    rm -f "$tmp"
    block="$(printf '%s\n' '# BEGIN AMIRA SPAM (installer/solo/lib/mail_protection.sh)' 'plugin {' \
        "    sieve_before = ${script}" '}' '# END AMIRA SPAM')"
    if [[ "$(sed -n '/^# BEGIN AMIRA SPAM/,/^# END AMIRA SPAM/p' "$conf")" != "$block" ]]; then
        tmp="$(mktemp "${conf}.XXXXXX")"
        sed '/^# BEGIN AMIRA SPAM/,/^# END AMIRA SPAM/d' "$conf" > "$tmp"
        printf '\n%s\n' "$block" >> "$tmp"
        chmod --reference="$conf" "$tmp" 2>/dev/null || chmod 0644 "$tmp"
        chown --reference="$conf" "$tmp" 2>/dev/null || true
        if ! doveconf -n -c "$tmp" >/dev/null 2>&1; then
            echo "Dovecot rejects sieve_before — ${conf} left unchanged"
            rm -f "$tmp"
            return 1
        fi
        cp -a "$conf" "${conf}.bak.$(date +%Y%m%d%H%M%S)"
        mv -f "$tmp" "$conf"
        if systemctl is-active --quiet dovecot; then
            systemctl reload dovecot || return 1
        fi
    fi
    echo "Spam (Rspamd score 6+) is filed into each mailbox's Junk folder"
    return 0
}

# The Rspamd side of the sending limits (ported from Amira Pro's
# installer/lib/mail_protection.sh). The panel writes the limits to
# /etc/rspamd/amira/send-limits.map: the directory is amira:_rspamd 2750, so
# the panel writes it itself and Rspamd reads the 0640 file through the
# group (it holds the secret that lets the panel's own campaigns and
# notifications through). Mail over a limit gets Rspamd's "quarantine"
# action, which Postfix (milter) turns into its hold queue. Solo has one
# owner: the second tier is the whole server instead of a hosting account.
# Sets MAIL_LIMITS_CHANGED=1 when the plugin or actions changed (caller
# checks rspamadm configtest and reloads).
mail_protection_limits() {
    local plugin=/etc/rspamd/lua.local.d/amira_limits.lua dir=/etc/rspamd/amira tmp
    MAIL_LIMITS_CHANGED=0
    [[ -d /etc/rspamd ]] || return 0
    mkdir -p /etc/rspamd/lua.local.d "$dir"
    if getent passwd amira >/dev/null 2>&1 && getent group _rspamd >/dev/null 2>&1; then
        chown amira:_rspamd "$dir" && chmod 2750 "$dir"
    else
        echo "user amira or group _rspamd missing — the panel cannot write the sending limits"
        return 1
    fi
    tmp="$(mktemp)"
    cat > "$tmp" <<'LUA'
-- Amira Solo: sending limits per mailbox and for the whole server
-- (installer/solo/lib/mail_protection.sh; limits from services::mail_limits).
-- Counts recipients of outgoing mail (SMTP AUTH, and local mail: PHP,
-- webmail) per hour and per day in Redis; mail over a limit is put on hold
-- in Postfix (quarantine) for the owner to release or delete.
local lua_redis = require "lua_redis"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"

local LIMITS = '/etc/rspamd/amira/send-limits.map'
local N = 'amira_limits'

local cache = {}
local function load(path, parse)
  local now = rspamd_util.get_time()
  local c = cache[path]
  if c and now - c.checked < 10 then return c.data end
  local err, st = rspamd_util.stat(path)
  local mtime = (not err and st) and st.mtime or -1
  if not c or c.mtime ~= mtime then
    c = { data = parse(path), mtime = mtime }
    cache[path] = c
  end
  c.checked = now
  return c.data
end

local function parse_limits(path)
  local d = { enabled = false, mailbox = {} }
  local f = io.open(path, 'r')
  if not f then return d end
  for line in f:lines() do
    local w = {}
    for t in line:gmatch('%S+') do w[#w + 1] = t end
    local k = w[1]
    if k == 'enabled' then d.enabled = (w[2] == '1')
    elseif k == 'secret' then d.secret = w[2]
    elseif k == 'default_mailbox' then d.dm = { tonumber(w[2]) or -1, tonumber(w[3]) or -1 }
    elseif k == 'server' then d.server = { tonumber(w[2]) or -1, tonumber(w[3]) or -1 }
    elseif k == 'mailbox' and w[2] then d.mailbox[w[2]:lower()] = { tonumber(w[3]) or -1, tonumber(w[4]) or -1 }
    end
  end
  f:close()
  return d
end

-- Over a limit: the first key whose count would pass it (1-4), else count
-- the recipients against all four and return 0. A limit < 0 is unlimited.
local script = [[
local n = tonumber(ARGV[1])
for i = 1, 4 do
  local lim = tonumber(ARGV[i + 1])
  if lim >= 0 then
    local cur = tonumber(redis.call('GET', KEYS[i]) or '0')
    if cur + n > lim then return i end
  end
end
for i = 1, 4 do
  if tonumber(ARGV[i + 1]) >= 0 then
    redis.call('INCRBY', KEYS[i], n)
    redis.call('EXPIRE', KEYS[i], (i % 2 == 1) and 7200 or 172800)
  end
end
return 0
]]

local redis_params = lua_redis.parse_redis_server(N)
if not redis_params then
  rspamd_logger.warnx(rspamd_config, 'amira_limits: no Redis configured; sending limits are off')
  return
end
local script_id = lua_redis.add_redis_script(script, redis_params)

local function check(task)
  local limits = load(LIMITS, parse_limits)
  if not limits.enabled then return end

  -- The panel's own campaigns and notifications carry the secret.
  local bulk = task:get_header('X-Amira-Bulk')
  if bulk then
    task:set_milter_reply({ remove_headers = { ['X-Amira-Bulk'] = 0 } })
    if limits.secret and bulk == limits.secret then return end
  end

  local user = task:get_user()
  local ip = task:get_from_ip()
  local local_mail = not ip or not ip:is_valid()
    or ip:to_string() == '::1' or ip:to_string():sub(1, 4) == '127.'
  local sender
  if user then
    sender = user:lower()
  elseif local_mail then
    local efrom = (task:get_from('smtp') or {})[1]
    sender = efrom and (efrom.addr or ''):lower() or ''
  else
    return -- inbound
  end
  if sender == '' then return end

  -- The server's own system mail (cron, the panel's alerts to root) to a
  -- local address only — root@<hostname>, a bare 'root' — never leaves the
  -- box: not counted, so it is not held.
  if local_mail then
    local host = (rspamd_util.get_hostname() or ''):lower()
    local all_local = true
    for _, r in ipairs(task:get_recipients('smtp') or {}) do
      local d = (r.domain or ''):lower()
      if not (d == '' or d == 'localhost' or d == host) then all_local = false; break end
    end
    if all_local then return end
  end

  local ml = limits.mailbox[sender] or limits.dm or { -1, -1 }
  local sl = limits.server or { -1, -1 }
  if ml[1] < 0 and ml[2] < 0 and sl[1] < 0 and sl[2] < 0 then return end

  local rcpts = task:get_recipients('smtp') or {}
  local n = math.max(#rcpts, 1)
  local hour, day = os.date('!%Y%m%d%H'), os.date('!%Y%m%d')
  local keys = {
    'amira:sl:m:' .. sender .. ':' .. hour, 'amira:sl:m:' .. sender .. ':' .. day,
    'amira:sl:s:' .. hour, 'amira:sl:s:' .. day,
  }
  local labels = {
    'mailbox ' .. sender .. ' ' .. ml[1] .. '/hour', 'mailbox ' .. sender .. ' ' .. ml[2] .. '/day',
    'server ' .. sl[1] .. '/hour', 'server ' .. sl[2] .. '/day',
  }
  local function done(err, data)
    if err then
      rspamd_logger.warnx(task, 'amira_limits: Redis error %s; mail not limited', err)
      return
    end
    local over = tonumber(data) or 0
    if over > 0 then
      local why = 'Amira sending limit: ' .. labels[over]
      task:insert_result('AMIRA_SEND_LIMIT', 1.0, labels[over])
      task:set_pre_result('quarantine', why, N)
      rspamd_logger.infox(task, '%s; %s recipient(s) held', why, n)
    end
  end
  lua_redis.exec_redis_script(script_id, { task = task, is_write = true }, done, keys,
    { tostring(n), tostring(ml[1]), tostring(ml[2]), tostring(sl[1]), tostring(sl[2]) })
end

rspamd_config:register_symbol({
  name = 'AMIRA_SEND_LIMIT',
  type = 'prefilter',
  priority = 9,
  callback = check,
  flags = 'empty,nostat',
  score = 0.0,
  group = 'amira',
})
LUA
    if ! cmp -s "$tmp" "$plugin"; then
        install -m 0644 -o root -g root "$tmp" "$plugin"
        MAIL_LIMITS_CHANGED=1
    fi
    rm -f "$tmp"

    # "quarantine" is not one of Rspamd's built-in actions: without this
    # block set_pre_result fails and the mail is sent anyway.
    local actions=/etc/rspamd/local.d/actions.conf
    if ! grep -qs '^quarantine {' "$actions"; then
        mkdir -p /etc/rspamd/local.d
        printf '%s\n' \
            '# Amira Solo: hold mail over a sending limit (installer/solo/lib/mail_protection.sh).' \
            'quarantine {' \
            '  flags = ["no_threshold"];' \
            '}' >> "$actions"
        chmod 0644 "$actions"
        MAIL_LIMITS_CHANGED=1
    fi
    return 0
}
