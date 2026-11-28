#!/usr/bin/env bash
# Amira Solo — ProFTPD installer
# Installs ProFTPD with virtual user support via passwd file.

install_proftpd() {
    print_header "Installing ProFTPD"

    local FTP_PASSWD="/etc/proftpd/ftpd.passwd"
    local FTP_GROUP="/etc/proftpd/ftpd.group"

    if command_exists proftpd; then
        log_info "ProFTPD already installed"
    else
        log_step "Installing ProFTPD..."
        apt_install proftpd proftpd-mod-crypto
    fi

    # Create virtual user passwd file
    mkdir -p /etc/proftpd
    touch "${FTP_PASSWD}"
    chmod 640 "${FTP_PASSWD}"
    chown root:root "${FTP_PASSWD}"

    # Create virtual group file
    echo "ftpvirtual:x:2001:" > "${FTP_GROUP}"

    # Write main config
    log_step "Configuring ProFTPD..."
    backup_file /etc/proftpd/proftpd.conf

    cat > /etc/proftpd/proftpd.conf <<EOFCFG
# ProFTPD configuration — managed by Amira Solo

ServerName                      "Amira Solo FTP"
ServerType                      standalone
DefaultServer                   on
Port                            21
UseIPv6                         off
Umask                           022
MaxInstances                    30
User                            proftpd
Group                           nogroup

# Timeouts
TimeoutNoTransfer               600
TimeoutStalled                  600
TimeoutIdle                     1200

# Virtual users via passwd file
AuthUserFile                    /etc/proftpd/ftpd.passwd
AuthGroupFile                   /etc/proftpd/ftpd.group
AuthOrder                       mod_auth_file.c

# Jail users to home directory. A symlink as (part of) the home must not
# move the jail: ProFTPD would chroot into wherever it points.
DefaultRoot                     ~
AllowChrootSymlinks             off
RequireValidShell               off

# Logging
TransferLog                     /var/log/proftpd/xferlog
SystemLog                       /var/log/proftpd/proftpd.log

# Passive port range
PassivePorts                    49152 50175

# TLS configuration
<IfModule mod_tls.c>
    TLSEngine                   on
    TLSLog                      /var/log/proftpd/tls.log
    TLSProtocol                 TLSv1.2 TLSv1.3
    TLSRSACertificateFile       ${AMIRA_HOME}/ssl/panel.crt
    TLSRSACertificateKeyFile    ${AMIRA_HOME}/ssl/panel.key
    TLSOptions                  NoSessionReuseRequired
    TLSRequired                 off
</IfModule>
EOFCFG

    # Open FTP ports
    ufw allow 21/tcp comment "FTP" 2>/dev/null || true
    ufw allow 990/tcp comment "FTPS" 2>/dev/null || true
    ufw allow 49152:50175/tcp comment "FTP passive" 2>/dev/null || true

    # Enable and start
    service_enable_start proftpd

    log_success "ProFTPD installed and configured"
}
