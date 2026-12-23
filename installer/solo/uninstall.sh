#!/usr/bin/env bash
# Amira Solo — Uninstaller
#
# Usage: sudo bash uninstall.sh [--keep-data] [--yes]
#
# Options:
#   --keep-data   Preserve user data (home directories, databases, email)
#   --yes         Skip the interactive confirmation prompt

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

AMIRA_HOME="/opt/amira-solo"
SERVICE_NAME="amira-solo"

log_info()  { echo -e "${GREEN}[INFO]${NC}  $(date '+%H:%M:%S') $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $(date '+%H:%M:%S') $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $(date '+%H:%M:%S') $*"; }
log_step()  { echo -e "${CYAN}[STEP]${NC}  $(date '+%H:%M:%S') $*"; }

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------

KEEP_DATA=false
AUTO_YES=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep-data) KEEP_DATA=true; shift ;;
        --yes)       AUTO_YES=true; shift ;;
        *)           log_error "Unknown option: $1"; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------

if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root (use sudo)."
    exit 1
fi

if [[ ! -d "$AMIRA_HOME" ]]; then
    log_error "Amira Solo does not appear to be installed ($AMIRA_HOME not found)."
    exit 1
fi

# ---------------------------------------------------------------------------
# Confirmation
# ---------------------------------------------------------------------------

echo ""
echo -e "${RED}=============================================${NC}"
echo -e "${RED}  AMIRA SOLO UNINSTALLER${NC}"
echo -e "${RED}=============================================${NC}"
echo ""
if $KEEP_DATA; then
    echo "Mode: REMOVE PANEL, KEEP USER DATA"
    echo "  - Panel binary, config, and service will be removed"
    echo "  - User home directories, databases, and email will be PRESERVED"
else
    echo -e "${RED}Mode: FULL REMOVAL (ALL DATA WILL BE DELETED)${NC}"
    echo "  - Panel binary, config, and service will be removed"
    echo "  - User home directories will be removed"
    echo "  - Panel database will be dropped"
    echo "  - User MySQL databases will be dropped"
fi
echo ""

if ! $AUTO_YES; then
    echo -e "${YELLOW}Type UNINSTALL to confirm:${NC} "
    read -r confirmation
    if [[ "$confirmation" != "UNINSTALL" ]]; then
        echo "Aborted."
        exit 0
    fi
fi

# ---------------------------------------------------------------------------
# Optional: backup before removal
# ---------------------------------------------------------------------------

if ! $AUTO_YES; then
    echo ""
    read -r -p "Create a panel backup before uninstalling? [y/N] " backup_answer
    if [[ "${backup_answer,,}" == "y" ]]; then
        if [[ -x "$AMIRA_HOME/bin/amira-solo" ]]; then
            log_step "Creating panel backup..."
            "$AMIRA_HOME/bin/amira-solo" backup-panel 2>/dev/null || log_warn "Backup failed, continuing anyway."
        else
            log_warn "amira-solo binary not found, skipping backup."
        fi
    fi
fi

echo ""
log_info "Starting Amira Solo uninstallation..."

# ---------------------------------------------------------------------------
# Step 1: Stop and disable the panel service
# ---------------------------------------------------------------------------

log_step "Stopping and disabling Amira Solo service..."

if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl stop "$SERVICE_NAME" || true
fi
if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl disable "$SERVICE_NAME" || true
fi
rm -f "/etc/systemd/system/${SERVICE_NAME}.service"

systemctl daemon-reload || true

# Stop any running code-server and ttyd instances managed by the panel
pkill -f "code-server.*--port" 2>/dev/null || true
pkill -f "ttyd.*--port" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Step 2: Remove panel files
# ---------------------------------------------------------------------------

log_step "Removing panel binary and configuration..."

# Remove binary
rm -f "$AMIRA_HOME/bin/amira-solo"

# Remove panel config
rm -rf "$AMIRA_HOME/config"
rm -rf "$AMIRA_HOME/frontend"
rm -rf "$AMIRA_HOME/ssl"
rm -rf "$AMIRA_HOME/acme-challenges"
rm -rf "$AMIRA_HOME/migrations"
rm -rf "$AMIRA_HOME/tmp"

# Remove backups (panel backups, not user backups)
rm -rf "$AMIRA_HOME/backups/panel"

# Remove log directory
rm -rf /var/log/amira-solo

# Remove logrotate config
rm -f /etc/logrotate.d/amira-solo

# Remove sudoers file
rm -f /etc/sudoers.d/amira-solo

# Remove the root-owned helper scripts the sudoers rules named
# (docker-run.sh, and the stashed copy of lib/sudoers.sh used by upgrades);
# first drop the Outgoing counters/limits table outbound-monitor.sh made.
if [[ -x /usr/local/lib/amira-solo/outbound-monitor.sh ]]; then
    /usr/local/lib/amira-solo/outbound-monitor.sh remove 2>/dev/null || true
fi
# The MiraMail checker and the helper stay while Dovecot may still run
# them (above: kept, loudly).
if [[ ${miramail_keep:-0} == 1 ]]; then
    [[ ! -d /usr/local/lib/amira-solo ]] || find /usr/local/lib/amira-solo -mindepth 1 -maxdepth 1 ! -name miramail-checker ! -name rootfs -exec rm -rf -- {} +
else
    rm -rf /usr/local/lib/amira-solo
fi
# (end of the helper directory's removal)

# ---------------------------------------------------------------------------
# Step 3: Remove Nginx panel vhost configuration
# ---------------------------------------------------------------------------

log_step "Removing Nginx panel vhost configuration..."

rm -f /etc/nginx/sites-enabled/amira-solo-panel.conf
rm -f /etc/nginx/sites-available/amira-solo-panel.conf

# Amira Webmail: its server block proxies to the panel (upstream
# amira_solo_api, defined in the panel vhost just removed), so it goes too,
# with its fail2ban jail, upload/image-cache folders and any Roundcube
# leftover. The Dovecot master user stays (dovecot.conf names its file);
# without the panel's solo.toml nothing knows its password.
rm -f /etc/nginx/sites-enabled/webmail.conf /etc/nginx/sites-available/webmail.conf
rm -f /etc/fail2ban/jail.d/amira-webmail.conf /etc/fail2ban/filter.d/amira-webmail.conf
rm -f /etc/fail2ban/jail.d/amira-shared-address.local /usr/local/lib/amira-solo/mail-shared-address
rm -rf "$AMIRA_HOME/data/webmail-uploads" "$AMIRA_HOME/data/webmail-image-cache" "$AMIRA_HOME/webmail"
if command -v fail2ban-client &>/dev/null; then
    fail2ban-client reload >/dev/null 2>&1 || true
fi

# Remove Amira snippets directory
rm -rf /etc/nginx/amira.d

# Reload Nginx if running (user sites may still be served)
if command -v nginx &>/dev/null; then
    nginx -t 2>/dev/null && systemctl reload nginx 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# Step 4: Remove panel database
# ---------------------------------------------------------------------------

if ! $KEEP_DATA; then
    log_step "Dropping panel database and user..."

    if command -v psql &>/dev/null; then
        sudo -u postgres psql -X -w -c "DROP DATABASE IF EXISTS amira_solo;" 2>/dev/null || true
        sudo -u postgres psql -X -w -c "DROP ROLE IF EXISTS amira_solo;" 2>/dev/null || true
    fi
fi

# ---------------------------------------------------------------------------
# Step 5: Remove hosting user data (if not keeping)
# ---------------------------------------------------------------------------

if ! $KEEP_DATA; then
    log_step "Removing hosting user accounts and data..."

    # Remove all usr_* system users created by the panel
    for user in $(getent passwd | awk -F: '/^usr_/ { print $1 }'); do
        log_info "  Removing system user: $user"
        # Kill any processes
        pkill -u "$user" 2>/dev/null || true
        sleep 1
        # Remove crontab
        crontab -u "$user" -r 2>/dev/null || true
        # Remove user and home directory
        userdel -r "$user" 2>/dev/null || true
    done

    # Remove user MySQL databases (prefixed with the system username)
    if command -v mysql &>/dev/null; then
        log_step "Dropping hosting MySQL databases..."
        for db in $(mysql -N -e "SHOW DATABASES LIKE 'usr\_%';" 2>/dev/null || true); do
            log_info "  Dropping MySQL database: $db"
            mysql -e "DROP DATABASE IF EXISTS \`$db\`;" 2>/dev/null || true
        done
        # Drop MySQL users created by the panel
        for dbuser in $(mysql -N -e "SELECT User FROM mysql.user WHERE User LIKE 'usr\_%';" 2>/dev/null || true); do
            log_info "  Dropping MySQL user: $dbuser"
            mysql -e "DROP USER IF EXISTS '$dbuser'@'localhost';" 2>/dev/null || true
            mysql -e "DROP USER IF EXISTS '$dbuser'@'%';" 2>/dev/null || true
        done
        mysql -e "FLUSH PRIVILEGES;" 2>/dev/null || true
    fi

    # Remove hosting PostgreSQL databases (on userdata cluster)
    if command -v psql &>/dev/null; then
        log_step "Dropping hosting PostgreSQL databases..."
        for db in $(sudo -u postgres psql -X -w -p 5433 -t -c "SELECT datname FROM pg_database WHERE datname LIKE 'usr_%';" 2>/dev/null | xargs || true); do
            log_info "  Dropping PG database: $db"
            sudo -u postgres psql -X -w -p 5433 -c "DROP DATABASE IF EXISTS \"$db\";" 2>/dev/null || true
        done
    fi

    # Remove PowerDNS zones created by the panel
    if command -v mysql &>/dev/null; then
        log_step "Cleaning up PowerDNS zones..."
        mysql pdns -e "DELETE FROM records;" 2>/dev/null || true
        mysql pdns -e "DELETE FROM domains;" 2>/dev/null || true
    fi

    # Remove user backups
    rm -rf "$AMIRA_HOME/backups"

    # Remove Dovecot users file
    rm -f /etc/dovecot/users

    # Remove Postfix virtual maps
    rm -f /etc/postfix/virtual_domains /etc/postfix/virtual_domains.db
    rm -f /etc/postfix/virtual_mailboxes /etc/postfix/virtual_mailboxes.db
    rm -f /etc/postfix/virtual_aliases /etc/postfix/virtual_aliases.db

    # Remove Nginx site configs created by the panel
    log_step "Removing Nginx site configurations created by the panel..."
    for conf in /etc/nginx/sites-available/amira-*.conf; do
        [[ -f "$conf" ]] || continue
        # Top level, not a function: `local` here was an error that stopped
        # the uninstall (set -e) at the first panel site.
        conf_name=$(basename "$conf")
        rm -f "/etc/nginx/sites-enabled/${conf_name}"
        rm -f "$conf"
        log_info "  Removed: $conf_name"
    done
    nginx -t 2>/dev/null && systemctl reload nginx 2>/dev/null || true
else
    log_info "Keeping user data as requested (--keep-data)."
fi

# ---------------------------------------------------------------------------
# Step 6: Clean up remaining panel directories
# ---------------------------------------------------------------------------

log_step "Cleaning up remaining panel directories..."

# Remove the bin directory (already emptied)
rmdir "$AMIRA_HOME/bin" 2>/dev/null || true

# If keep-data, don't remove the entire directory
if ! $KEEP_DATA; then
    rm -rf "$AMIRA_HOME"
else
    # Just remove the empty shell
    rmdir "$AMIRA_HOME" 2>/dev/null || true
fi

# Remove the amira system user (panel service account)
if id amira &>/dev/null; then
    userdel amira 2>/dev/null || true
fi
# The web server switch's database account (switch-webserver.sh)
if id amira-dbclient &>/dev/null; then
    userdel amira-dbclient 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

echo ""
echo -e "${GREEN}=============================================${NC}"
echo -e "${GREEN}  Amira Solo has been uninstalled.${NC}"
echo -e "${GREEN}=============================================${NC}"
echo ""
if $KEEP_DATA; then
    echo "User data has been preserved."
    echo "  - Home directories: /home/usr_*"
    echo "  - MySQL databases: usr_* (still in MySQL)"
    echo "  - PostgreSQL databases: usr_* (still on port 5433)"
    echo "  - Email data: /var/mail/vhosts/"
fi
echo ""
echo "The following services were NOT removed (may still be needed):"
echo "  - PostgreSQL, MySQL, Nginx, Postfix, Dovecot"
echo "  - Rspamd, ClamAV, PowerDNS, ProFTPD, Redis"
echo "  - Node.js, Docker, code-server, ttyd"
echo ""
echo "To fully remove all services, use your package manager:"
echo "  apt remove --purge postgresql mysql-server nginx postfix dovecot-core ..."
echo ""
