#!/usr/bin/env bash
# Amira Pro / Amira Solo — Security Checkup root helper.
#
# Installed root-owned at /usr/local/lib/amira/security-checkup.sh by
# installer/lib/sudoers.sh (Pro) and at /usr/local/lib/amira-solo/ by
# installer/solo/lib/sudoers.sh (Solo, which does not grant `fix fail2ban`),
# which grant the panel user (amira) exactly the subcommands below — no
# other arguments:
#
#   probe ssh                 effective sshd settings (`sshd -T`)
#   probe root-keys           root's authorized_keys WITHOUT the key material
#                             (options + key type per line), so the panel can
#                             tell whether root can log in with a key
#   fix unattended-upgrades   turn on automatic security updates
#   fix ssh-root-login        PermitRootLogin prohibit-password
#   fix ssh-password-auth     PasswordAuthentication no, KbdInteractiveAuthentication no
#   fix ssh-hardening         X11Forwarding no, PermitEmptyPasswords no
#   fix fail2ban              create missing jail log files, validate, restart
#
# The panel (services::security_checkup) only runs a fix when an admin asked
# for it after a confirmation; the SSH fixes are offered only when root still
# has a working key login. SSH settings go to one drop-in,
# /etc/ssh/sshd_config.d/00-amira-hardening.conf (first match wins in sshd,
# and 00- sorts first); every change is validated with `sshd -t`, verified in
# `sshd -T`, and rolled back if either fails. Undo: delete that file and run
# `systemctl reload ssh`.
set -euo pipefail
umask 022
export LC_ALL=C

HARDEN=/etc/ssh/sshd_config.d/00-amira-hardening.conf
BACKUP_DIR=/var/backups/amira

die() {
    echo "error: $*" >&2
    exit 2
}

[[ $EUID -eq 0 ]] || die "must run as root"

sshd_bin() {
    local b
    for b in /usr/sbin/sshd /usr/bin/sshd; do
        [[ -x "$b" ]] && { echo "$b"; return 0; }
    done
    return 1
}

probe_ssh() {
    local sshd
    sshd="$(sshd_bin)" || die "OpenSSH server (sshd) is not installed"
    # `sshd -T` needs the privilege separation directory, which socket-
    # activated ssh on Ubuntu 24.04 only creates once ssh.service started.
    [[ -d /run/sshd ]] || install -d -m 0755 /run/sshd
    "$sshd" -T
}

probe_root_keys() {
    local f
    for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2; do
        [[ -f "$f" ]] || continue
        # Keep options and key type, drop the key itself and its comment.
        sed -E 's/((ssh|ecdsa-sha2|sk-ssh|sk-ecdsa)-[^[:space:]]+)[[:space:]]+[A-Za-z0-9+\/=]+.*$/\1/' "$f"
    done
}

# ssh_apply "Key value" ... — set directives in the hardening drop-in.
ssh_apply() {
    local sshd tmp prev="" line key existing k skip eff want
    sshd="$(sshd_bin)" || die "OpenSSH server (sshd) is not installed"
    [[ -d /run/sshd ]] || install -d -m 0755 /run/sshd
    install -d -m 0755 /etc/ssh/sshd_config.d
    if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        die "/etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d/*.conf — change the setting there by hand"
    fi
    local keys=()
    for line in "$@"; do keys+=("${line%% *}"); done

    tmp="$(mktemp /etc/ssh/.amira-hardening.XXXXXX)"
    {
        echo "# Managed by Amira Panel — Admin > Security > Security Checkup fixes."
        echo "# Undo: delete this file and run: systemctl reload ssh"
        if [[ -f "$HARDEN" ]]; then
            while IFS= read -r existing; do
                [[ -z "$existing" || "$existing" == \#* ]] && continue
                k="${existing%% *}"
                skip=0
                for key in "${keys[@]}"; do
                    [[ "${k,,}" == "${key,,}" ]] && skip=1
                done
                [[ "$skip" == 0 ]] && echo "$existing"
            done < "$HARDEN"
        fi
        printf '%s\n' "$@"
    } > "$tmp"
    chmod 0644 "$tmp"

    if [[ -f "$HARDEN" ]]; then
        prev="$(mktemp /etc/ssh/.amira-hardening-prev.XXXXXX)"
        cp -a "$HARDEN" "$prev"
    fi
    mv -f "$tmp" "$HARDEN"

    restore() {
        if [[ -n "$prev" ]]; then mv -f "$prev" "$HARDEN"; else rm -f "$HARDEN"; fi
    }

    local err
    if ! err="$("$sshd" -t 2>&1)"; then
        restore
        die "sshd rejected the new configuration (nothing changed): ${err}"
    fi
    eff="$("$sshd" -T 2>/dev/null)" || { restore; die "sshd -T failed after the change (nothing changed)"; }
    for line in "$@"; do
        key="${line%% *}"
        want="${line#* }"
        want="${want,,}"
        # sshd -T prints prohibit-password as without-password.
        [[ "$want" == "prohibit-password" ]] && want="(prohibit-password|without-password)"
        if ! grep -qiE "^${key,,} ${want}\$" <<<"$eff"; then
            restore
            die "another sshd setting overrides ${key} (a Match block, or a value set before the Include line in /etc/ssh/sshd_config); nothing changed"
        fi
    done
    [[ -n "$prev" ]] && rm -f "$prev"
    # Existing sessions are not affected by a reload.
    systemctl try-reload-or-restart ssh.service >/dev/null 2>&1 \
        || systemctl try-reload-or-restart sshd.service >/dev/null 2>&1 || true
    local joined
    joined="$(printf '%s; ' "$@")"
    echo "ok: ${HARDEN} now sets ${joined%; }"
}

fix_unattended_upgrades() {
    local f=/etc/apt/apt.conf.d/20auto-upgrades tmp v
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -q unattended-upgrades >/dev/null 2>&1 \
            || die "apt-get could not install unattended-upgrades (another apt run may hold the lock; try again in a few minutes)"
    fi
    install -d -m 0700 "$BACKUP_DIR"
    [[ -f "$f" ]] && cp -a "$f" "${BACKUP_DIR}/20auto-upgrades.$(date +%Y%m%d%H%M%S)"
    tmp="$(mktemp /etc/apt/.amira-auto-upgrades.XXXXXX)"
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > "$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$f"
    systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
    v="$(apt-config dump 2>/dev/null | awk '$1 == "APT::Periodic::Unattended-Upgrade" { gsub(/[";]/, "", $2); val = $2 } END { print val }')"
    if [[ "$v" == "0" || -z "$v" ]]; then
        die "another file in /etc/apt/apt.conf.d turns unattended upgrades off again (APT::Periodic::Unattended-Upgrade \"${v}\")"
    fi
    echo "ok: automatic security updates on (old file kept in ${BACKUP_DIR})"
}

fix_fail2ban() {
    local f owner=root
    command -v fail2ban-client >/dev/null 2>&1 || die "fail2ban is not installed (apt-get install fail2ban)"
    id syslog >/dev/null 2>&1 && owner=syslog
    # A jail whose log file does not exist stops fail2ban from starting.
    for f in /var/log/mail.log /var/log/dovecot-info.log /var/log/dovecot.log; do
        [[ -e "$f" ]] || install -m 0640 -o "$owner" -g adm /dev/null "$f"
    done
    if [[ -f /etc/proftpd/proftpd.conf ]]; then
        install -d -m 0755 /var/log/proftpd
        [[ -e /var/log/proftpd/proftpd.log ]] || install -m 0640 -o root -g adm /dev/null /var/log/proftpd/proftpd.log
    fi
    local err
    if ! err="$(fail2ban-client -t 2>&1)"; then
        die "fail2ban rejects its configuration: $(tail -n 3 <<<"$err")"
    fi
    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban
    local i
    for i in $(seq 1 20); do
        fail2ban-client ping >/dev/null 2>&1 && { echo "ok: fail2ban restarted"; return 0; }
        sleep 1
    done
    die "fail2ban did not come back after the restart (journalctl -u fail2ban)"
}

case "${1:-} ${2:-}" in
    "probe ssh") [[ $# -eq 2 ]] || die "usage"; probe_ssh ;;
    "probe root-keys") [[ $# -eq 2 ]] || die "usage"; probe_root_keys ;;
    "fix unattended-upgrades") [[ $# -eq 2 ]] || die "usage"; fix_unattended_upgrades ;;
    "fix ssh-root-login") [[ $# -eq 2 ]] || die "usage"; ssh_apply "PermitRootLogin prohibit-password" ;;
    "fix ssh-password-auth") [[ $# -eq 2 ]] || die "usage"; ssh_apply "PasswordAuthentication no" "KbdInteractiveAuthentication no" ;;
    "fix ssh-hardening") [[ $# -eq 2 ]] || die "usage"; ssh_apply "X11Forwarding no" "PermitEmptyPasswords no" ;;
    "fix fail2ban") [[ $# -eq 2 ]] || die "usage"; fix_fail2ban ;;
    *) die "usage: $0 probe ssh|root-keys | fix unattended-upgrades|ssh-root-login|ssh-password-auth|ssh-hardening|fail2ban" ;;
esac
