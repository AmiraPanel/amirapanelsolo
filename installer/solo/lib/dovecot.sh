#!/usr/bin/env bash
# Amira Solo — Dovecot IMAP/POP3/LMTP Server Installer
# passwd-file auth, Sieve support, LMTP delivery for Postfix.

install_dovecot() {
    print_header "Installing Dovecot"

    if command_exists dovecot; then
        log_info "Dovecot already installed: $(dovecot --version 2>/dev/null)"
    else
        log_step "Installing Dovecot..."
        apt_install dovecot-core dovecot-imapd dovecot-pop3d dovecot-lmtpd \
            dovecot-sieve dovecot-managesieved
    fi

    # Create vmail user if not exists
    if ! id vmail &>/dev/null; then
        groupadd -g 5000 vmail
        useradd -g vmail -u 5000 -d /var/mail/vhosts -s /usr/sbin/nologin -m vmail
    fi
    mkdir -p /var/mail/vhosts
    chown -R vmail:vmail /var/mail/vhosts

    # Create users file (passwd-file auth)
    log_step "Creating Dovecot users file..."
    local users_file="/etc/dovecot/users"
    touch "$users_file"
    # root:dovecot 0640, as the root helper keeps it (sudoers.sh target
    # table): the panel writes it through that helper, never directly.
    chown root:dovecot "$users_file"
    chmod 640 "$users_file"

    # Write Dovecot configuration
    log_step "Configuring Dovecot..."
    backup_file /etc/dovecot/dovecot.conf

    cat > /etc/dovecot/dovecot.conf <<EOF
# Dovecot configuration — managed by Amira Solo

protocols = imap pop3 lmtp sieve

# Listening
listen = *, ::

# SSL
ssl = yes
ssl_cert = <${AMIRA_HOME}/ssl/panel.crt
ssl_key = <${AMIRA_HOME}/ssl/panel.key
ssl_dh = </etc/dovecot/dh.pem
ssl_min_protocol = TLSv1.2

# Real mail TLS certificate override — written by the panel once an ACME
# certificate for mail.<apex> is issued (later settings win in Dovecot).
!include_try /etc/dovecot/amira-tls.conf

# Per-domain certificates for mail.<domain> and <domain> (SNI) — written by
# /usr/local/lib/amira-solo/mail-sni.sh (services::mail_sni).
!include_try /etc/dovecot/amira-sni.conf

# Authentication
auth_mechanisms = plain login

passdb {
    driver = passwd-file
    args = scheme=CRYPT username_format=%u /etc/dovecot/users
}

userdb {
    driver = passwd-file
    args = username_format=%u /etc/dovecot/users
    default_fields = uid=5000 gid=5000 home=/var/mail/vhosts/%d/%n
}

# Mail location
mail_location = maildir:/var/mail/vhosts/%d/%n/Maildir
mail_privileged_group = vmail
first_valid_uid = 5000

# Quota enforcement — the panel writes userdb_quota_rule=*:storage=<N>M into
# /etc/dovecot/users for every mailbox that has a quota. Without the quota
# plugin loaded those fields are inert and mailbox limits are never applied.
mail_plugins = \$mail_plugins quota

# LMTP for Postfix delivery
service lmtp {
    unix_listener /var/spool/postfix/private/dovecot-lmtp {
        mode = 0600
        user = postfix
        group = postfix
    }
}

# SASL for Postfix
service auth {
    unix_listener /var/spool/postfix/private/auth {
        mode = 0660
        user = postfix
        group = postfix
    }
}

# Sieve + quota
plugin {
    sieve = file:~/sieve;active=~/.dovecot.sieve
    sieve_max_script_size = 1M

    # Default rule; per-user overrides arrive as userdb_quota_rule.
    quota = maildir:User quota

    # Answers for the Postfix quota-status policy service below.
    quota_status_success = DUNNO
    quota_status_nouser = DUNNO
    quota_status_overquota = "552 5.2.2 Mailbox is full"
}

# \$mail_plugins already carries quota (set above), so LMTP delivery — the
# path that actually has to refuse an over-quota message — loads both.
protocol lmtp {
    mail_plugins = \$mail_plugins sieve
}

# Recipient quota check for Postfix (check_policy_service): lets the SMTP
# server reject mail for a full mailbox at RCPT time instead of accepting it
# and bouncing later.
service quota-status {
    executable = /usr/lib/dovecot/quota-status -p postfix
    inet_listener {
        address = 127.0.0.1
        port = 12340
    }
    client_limit = 1
}

# ManageSieve
service managesieve-login {
    inet_listener sieve {
        port = 4190
    }
}

# Logging
log_path = /var/log/dovecot.log
info_log_path = /var/log/dovecot-info.log
EOF

    # Generate DH parameters for Dovecot SSL (required for DHE cipher suites)
    if [[ ! -f /etc/dovecot/dh.pem ]]; then
        log_step "Generating Diffie-Hellman parameters (this may take a moment)..."
        openssl dhparam -out /etc/dovecot/dh.pem 2048 2>/dev/null
        chmod 644 /etc/dovecot/dh.pem
    fi

    # Enable and start
    service_enable_start dovecot

    # Open mail ports
    ufw allow 993/tcp comment "IMAPS" 2>/dev/null || true
    ufw allow 995/tcp comment "POP3S" 2>/dev/null || true
    ufw allow 143/tcp comment "IMAP" 2>/dev/null || true
    ufw allow 110/tcp comment "POP3" 2>/dev/null || true

    log_success "Dovecot installed and configured"
}
