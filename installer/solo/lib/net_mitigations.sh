#!/bin/bash
# Kernel network mitigations, applied by nftables at boot.
#
# CVE-2026-98432 (Oct 2026, CVSS 9.8, remote root): a use-after-free in the
# IPv4 TCP handshake, reachable only when the SYN carries IP options. No
# Ubuntu kernel fix yet. Normal traffic never sends IP options, so IPv4 TCP
# packets with any (header length != 5 words) are dropped before the stack
# sees them. Own nftables table: ufw, Docker and fail2ban are untouched.
# Also makes sure the hostname resolves (below). Idempotent; shared by Pro
# and Solo (installer/solo/lib keeps a copy).

NET_MITIGATIONS_NFT=/usr/local/lib/amira/net-mitigations.nft
NET_MITIGATIONS_UNIT=/etc/systemd/system/amira-net-mitigations.service

install_net_mitigations() {
    # First: independent of nftables being available.
    ensure_sctp_disabled
    if ! command -v nft >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y nftables >/dev/null 2>&1 || {
            echo "nft not available — network mitigations NOT applied" >&2
            return 0
        }
    fi
    mkdir -p "$(dirname "$NET_MITIGATIONS_NFT")"
    cat > "$NET_MITIGATIONS_NFT" <<'NFT'
# Managed by Amira (installer/lib/net_mitigations.sh) — rewritten at upgrade.
# CVE-2026-98432: drop IPv4 TCP packets that carry IP options.
table ip amira_net_mitigations
delete table ip amira_net_mitigations
table ip amira_net_mitigations {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		ip protocol tcp ip hdrlength != 5 counter drop
	}
}
NFT
    cat > "$NET_MITIGATIONS_UNIT" <<UNIT
# Installed by Amira (installer/lib/net_mitigations.sh).
[Unit]
Description=Amira kernel network mitigations (nftables)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f $NET_MITIGATIONS_NFT

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable amira-net-mitigations.service >/dev/null 2>&1 || true
    # restart, not start: a rewritten rule file must apply now
    if systemctl restart amira-net-mitigations.service; then
        echo "Network mitigations active (IPv4 TCP with IP options dropped)"
    else
        echo "amira-net-mitigations.service failed — see: journalctl -u amira-net-mitigations" >&2
    fi
    ensure_hostname_resolves
    return 0
}

# SCTP is never used by a hosting server and its kernel module has a history
# of remotely reachable bugs: the module is not loaded at all. Written once
# (an admin who needs SCTP removes or edits the file and it is left alone);
# a module already loaded stays until the next reboot. Applied by hand on
# the fleet on 2026-11-19; this makes fresh installs and upgrades match.
AMIRA_SCTP_MODPROBE=/etc/modprobe.d/amira-disable-sctp.conf
ensure_sctp_disabled() {
    [[ -e "$AMIRA_SCTP_MODPROBE" ]] && return 0
    mkdir -p "$(dirname "$AMIRA_SCTP_MODPROBE")"
    printf '%s\n' '# Installed by Amira (installer/solo/lib/net_mitigations.sh): SCTP is not used.' \
        'install sctp /bin/false' 'blacklist sctp' > "$AMIRA_SCTP_MODPROBE"
    chmod 0644 "$AMIRA_SCTP_MODPROBE"
    echo "SCTP kernel module disabled ($AMIRA_SCTP_MODPROBE)"
    return 0
}

# The server's own hostname must resolve: ProFTPD refuses to start without
# it ("unable to determine IP address … no valid servers configured"), so
# FTP stayed down after every boot on a box whose name is in no DNS and not
# in /etc/hosts (a home server behind NAT). Adds the Debian/Ubuntu
# `127.0.1.1 <hostname>` line only when the name does not resolve, then
# starts ProFTPD again if it had failed. Idempotent.
ensure_hostname_resolves() {
    local name
    name="$(hostname 2>/dev/null)"
    [[ -n "$name" ]] || return 0
    # cloud-init (Proxmox / cloud images with manage_etc_hosts) rewrites
    # /etc/hosts at every boot from the VM's template name, dropping the
    # line added here: ProFTPD failed again after each reboot.
    # Stop it managing /etc/hosts.
    if [[ -d /etc/cloud/cloud.cfg.d ]] && grep -qs "manage_etc_hosts" /etc/hosts && \
       [[ ! -f /etc/cloud/cloud.cfg.d/99-amira-etc-hosts.cfg ]]; then
        printf '# Amira: keep the hostname line the panel adds (ProFTPD needs it)\nmanage_etc_hosts: false\n' \
            > /etc/cloud/cloud.cfg.d/99-amira-etc-hosts.cfg
        echo "cloud-init no longer rewrites /etc/hosts at boot"
    fi
    getent hosts "$name" >/dev/null 2>&1 && return 0
    printf '127.0.1.1\t%s\n' "$name" >> /etc/hosts
    echo "Hostname ${name} added to /etc/hosts (it resolved nowhere)"
    if systemctl is-failed --quiet proftpd 2>/dev/null; then
        systemctl restart proftpd 2>/dev/null && echo "ProFTPD started again"
    fi
    return 0
}
