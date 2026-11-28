#!/usr/bin/env bash
# Amira Solo — Postfix Mail Server Installer
# Virtual domain/mailbox setup with Dovecot SASL and Rspamd milter.

install_postfix() {
    print_header "Installing Postfix"

    if command_exists postfix; then
        log_info "Postfix already installed: $(postconf mail_version 2>/dev/null | awk '{print $NF}')"
    else
        log_step "Installing Postfix..."
        debconf-set-selections <<< "postfix postfix/mailname string $(hostname -f)"
        debconf-set-selections <<< "postfix postfix/main_mailer_type string 'Internet Site'"
        apt_install postfix postfix-mysql
    fi

    local hostname
    hostname=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "localhost")

    # The name Postfix greets other servers with (HELO) must be a FQDN that
    # matches the IP's reverse DNS, or Gmail/Microsoft score the mail as spam.
    # A VPS often ships with a bare hostname ("panel"): the first production
    # mail box ran for months as `myhostname = panel`, which also bounced all of
    # its own system mail ("Name service error for name=panel"). Resolution
    # order: MAIL_HOSTNAME env > FQDN system hostname > PTR of the public IPv4
    # (only if it resolves back to that IP) > a loud warning.
    if [[ -n "${MAIL_HOSTNAME:-}" ]]; then
        hostname="$MAIL_HOSTNAME"
    elif [[ "$hostname" != *.* ]]; then
        local pub_ip ptr
        pub_ip=$(curl -4 -s --max-time 5 https://ifconfig.me 2>/dev/null || true)
        ptr=$(dig +short -x "$pub_ip" 2>/dev/null | head -1 | sed 's/\.$//')
        if [[ -n "$ptr" && "$ptr" == *.* ]] && dig +short A "$ptr" 2>/dev/null | grep -qx "$pub_ip"; then
            log_info "System hostname '$hostname' is not a FQDN — using the IP's reverse DNS '${ptr}' for Postfix"
            hostname="$ptr"
        else
            log_warn "System hostname '$hostname' is not a FQDN and ${pub_ip:-the public IP} has no matching reverse DNS"
            log_warn "Mail will be flagged as spam until fixed: set MAIL_HOSTNAME=mail.yourdomain.com (with PTR) and re-run"
        fi
    fi
    if [[ "$hostname" == *.* && "$(cat /etc/mailname 2>/dev/null)" != "$hostname" ]]; then
        echo "$hostname" > /etc/mailname
    fi

    # Extract apex domain (last 2 labels) for mydomain
    local parts apex_domain
    IFS='.' read -ra parts <<< "$hostname"
    if [[ ${#parts[@]} -ge 3 ]]; then
        apex_domain="${parts[-2]}.${parts[-1]}"
        # A panel subdomain (panel.example.com) becomes mail.{apex}; an explicit
        # MAIL_HOSTNAME or a PTR-derived name is already the mail name — keep it.
        if [[ -z "${MAIL_HOSTNAME:-}" && "${parts[0]}" != "mail" && "${parts[0]}" != "mx" && "${parts[0]}" != "smtp" ]]; then
            hostname="mail.${apex_domain}"
            log_info "Panel hostname is a subdomain — setting Postfix myhostname to ${hostname}"
        fi
    elif [[ ${#parts[@]} -eq 2 ]]; then
        apex_domain="$hostname"
    else
        apex_domain="$hostname"
    fi

    # Create virtual mail user
    if ! id vmail &>/dev/null; then
        log_step "Creating vmail user..."
        groupadd -g 5000 vmail
        useradd -g vmail -u 5000 -d /var/mail/vhosts -s /usr/sbin/nologin -m vmail
    fi
    mkdir -p /var/mail/vhosts
    chown -R vmail:vmail /var/mail/vhosts

    # Create virtual map files
    log_step "Creating Postfix virtual map files..."
    local maps_dir="/etc/postfix"
    touch "${maps_dir}/virtual_domains"
    touch "${maps_dir}/virtual_mailbox_maps"
    touch "${maps_dir}/virtual_alias_maps"
    postmap "${maps_dir}/virtual_domains" 2>/dev/null || true
    postmap "${maps_dir}/virtual_mailbox_maps" 2>/dev/null || true
    postmap "${maps_dir}/virtual_alias_maps" 2>/dev/null || true

    # Configure main.cf
    log_step "Configuring Postfix..."
    backup_file /etc/postfix/main.cf

    cat > /etc/postfix/main.cf <<EOF
# Postfix configuration — managed by Amira Solo

# Basic
smtpd_banner = \$myhostname ESMTP
biff = no
append_dot_mydomain = no
readme_directory = no
compatibility_level = 3.6

# Hostname
myhostname = ${hostname}
mydomain = ${apex_domain}
# System mail (cron, root, the panel's own notices) is addressed to the host
# name and delivered locally — \$mydomain is usually a hosted VIRTUAL domain
# where root@ does not exist, so it would bounce.
myorigin = \$myhostname
mydestination = \$myhostname, localhost.\$mydomain, localhost
# Debian's default alias_maps includes nis:mail.aliases → a NIS warning on every delivery.
alias_maps = hash:/etc/aliases
alias_database = hash:/etc/aliases

# Network
inet_interfaces = all
inet_protocols = all
# Deliver outbound over IPv4 when a destination offers both: Gmail/Microsoft
# apply stricter reputation and PTR checks to IPv6 senders, and a fresh VPS's
# IPv6 has no sending history (mail can land in Gmail spam over IPv6 with
# SPF/DKIM/DMARC all passing).
smtp_address_preference = ipv4
mynetworks = 127.0.0.0/8 [::1]/128

# Virtual domains
virtual_mailbox_domains = hash:/etc/postfix/virtual_domains
virtual_mailbox_maps = hash:/etc/postfix/virtual_mailbox_maps
virtual_alias_maps = hash:/etc/postfix/virtual_alias_maps
virtual_mailbox_base = /var/mail/vhosts
virtual_minimum_uid = 5000
virtual_uid_maps = static:5000
virtual_gid_maps = static:5000

# TLS (inbound)
smtpd_tls_cert_file = ${AMIRA_HOME}/ssl/panel.crt
smtpd_tls_key_file = ${AMIRA_HOME}/ssl/panel.key
smtpd_tls_security_level = may
smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1
smtpd_tls_loglevel = 1

# TLS (outbound)
smtp_tls_security_level = may
smtp_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1
smtp_tls_loglevel = 1

# SASL via Dovecot
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
smtpd_sasl_auth_enable = yes
smtpd_sasl_security_options = noanonymous

# Restrictions
smtpd_helo_required = yes
# check_policy_service asks Dovecot's quota-status service whether the
# recipient's mailbox is over quota, so over-quota mail is refused at RCPT
# instead of being accepted and backscattered. It runs last, after the
# relay/recipient checks, and answers DUNNO for unknown users.
smtpd_recipient_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_unauth_destination,
    reject_unknown_recipient_domain,
    check_policy_service inet:127.0.0.1:12340

# Rspamd milter
smtpd_milters = inet:127.0.0.1:11332
non_smtpd_milters = inet:127.0.0.1:11332
milter_default_action = accept
milter_protocol = 6

# Message limits
message_size_limit = 52428800
mailbox_size_limit = 0

# Delivery via Dovecot LMTP
virtual_transport = lmtp:unix:private/dovecot-lmtp
EOF

    # Enable submission port (587) in master.cf
    backup_file /etc/postfix/master.cf
    if ! grep -q "^submission" /etc/postfix/master.cf; then
        cat >> /etc/postfix/master.cf <<'EOF'

submission inet n       -       y       -       -       smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_tls_auth_only=yes
  -o smtpd_reject_unlisted_recipient=no
  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  -o milter_macro_daemon_name=ORIGINATING
EOF
    fi

    # SMTPS (465, implicit TLS — what many mail clients pick by default);
    # same rules as 587. Upgrades add it via upgrade.sh::postfix_submissions_step.
    if ! grep -q "^submissions" /etc/postfix/master.cf; then
        cat >> /etc/postfix/master.cf <<'EOF'

submissions inet n      -       y       -       -       smtpd
  -o syslog_name=postfix/submissions
  -o smtpd_tls_wrappermode=yes
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_reject_unlisted_recipient=no
  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  -o milter_macro_daemon_name=ORIGINATING
EOF
    fi

    # Senders on 587/465 must be the logged-in mailbox (or a forwarder it
    # receives). Needs the submission services above.
    amira_sender_login_setup

    # Enable and start
    service_enable_start postfix

    # Open mail ports
    ufw allow 25/tcp comment "SMTP" 2>/dev/null || true
    ufw allow 465/tcp comment "SMTPS" 2>/dev/null || true
    ufw allow 587/tcp comment "Submission" 2>/dev/null || true

    log_success "Postfix installed and configured"
}

# ─── Sender ownership on the submission ports ───────────────────────────
#
# A mailbox may send on 587/465 only as an address it owns (Rspamd DKIM-signs
# what is sent for a domain):
#   smtpd_sender_login_maps = unionmap:{identity regexp, forwarder owners}
#     * every address is owned by the login of the same name (webmail logs in
#       as <mailbox>*<master>; Postfix sees <mailbox>, checked live);
#     * a forwarder address is also owned by the mailboxes it delivers to
#       (/etc/postfix/amira_sender_logins, written by the panel:
#       services::postfix::rebuild_virtual_aliases; catch-alls excluded);
#   reject_sender_login_mismatch on the submission/submissions services;
#   reject_authenticated_sender_login_mismatch in main.cf, so a client that
#   AUTHenticates on port 25 (SASL is offered there too) is held to the same
#   rule, while unauthenticated incoming mail on 25 is untouched.
# Local sendmail (PHP mail(), cron) does not use these restrictions. Idempotent; also run by upgrade.sh. Returns non-zero
# (leaving everything as it was) when `postfix check` fails.
AMIRA_SENDER_IDENTITY=/etc/postfix/amira_sender_identity.regexp
AMIRA_SENDER_LOGINS=/etc/postfix/amira_sender_logins

amira_sender_login_setup() {
    local mc=/etc/postfix/master.cf backup svc changed=0
    [[ -f "$mc" ]] || return 0
    backup="$(mktemp -d)"
    cp -a "$mc" "$backup/master.cf"
    cp -a /etc/postfix/main.cf "$backup/main.cf"

    printf '%s\n' '# Generated by Amira Solo: every sender address is owned by the login of the same name.' \
        '/^(.+)$/ ${1}' > "$AMIRA_SENDER_IDENTITY"
    chmod 0644 "$AMIRA_SENDER_IDENTITY"
    # The forwarder map starts empty: the panel writes it from its own
    # records at every start and on every forwarder change, keeping only
    # destinations that are mailboxes of the forwarder's own account. It used
    # to be seeded from the raw alias map, so a forwarder to another
    # account's mailbox let that mailbox send (DKIM-signed) as this address.
    if [[ ! -f "$AMIRA_SENDER_LOGINS" ]]; then
        : > "$AMIRA_SENDER_LOGINS"
    fi
    chmod 0644 "$AMIRA_SENDER_LOGINS"
    postmap "hash:$AMIRA_SENDER_LOGINS"

    postconf -e "smtpd_sender_login_maps = unionmap:{regexp:${AMIRA_SENDER_IDENTITY}, hash:${AMIRA_SENDER_LOGINS}}"

    # Port 25: an authenticated sender must own the address as well.
    local cur
    cur="$(postconf -h smtpd_sender_restrictions 2>/dev/null || true)"
    if [[ "$cur" != *reject_authenticated_sender_login_mismatch* ]]; then
        if [[ -z "${cur//[[:space:],]/}" ]]; then
            postconf -e "smtpd_sender_restrictions = reject_authenticated_sender_login_mismatch"
        else
            postconf -e "smtpd_sender_restrictions = reject_authenticated_sender_login_mismatch, ${cur}"
        fi
    fi

    for svc in submission submissions; do
        grep -q "^${svc} " "$mc" || continue
        # Already set inside this service's block?
        if awk -v s="$svc" '$1 == s { inb = 1; next } inb && /^[^[:space:]]/ { inb = 0 }
                inb && /smtpd_sender_restrictions=/ { found = 1 } END { exit !found }' "$mc"; then
            continue
        fi
        sed -i "/^${svc} /a\\  -o smtpd_sender_restrictions=reject_sender_login_mismatch" "$mc"
        changed=1
    done

    if postfix check >/dev/null 2>&1; then
        rm -rf "$backup"
        if systemctl is-active --quiet postfix; then
            systemctl reload postfix >/dev/null 2>&1 || true
        fi
        return 0
    fi
    cp -a "$backup/master.cf" "$mc"
    cp -a "$backup/main.cf" /etc/postfix/main.cf
    rm -rf "$backup"
    return 1
}
