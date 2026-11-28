#!/usr/bin/env bash
# Amira Solo — MySQL 8.0 Installer
# Used for hosting client databases

install_mysql8() {
    print_header "Installing MySQL 8.0"

    if command_exists mysqld; then
        log_info "MySQL already installed: $(mysqld --version 2>/dev/null | head -1)"
    else
        log_step "Installing MySQL 8.0..."
        apt_install mysql-server-8.0 mysql-client-8.0 libmysqlclient-dev
    fi

    # Start service
    service_enable_start mysql

    # Generate admin password
    local MYSQL_ROOT_PASSWORD
    MYSQL_ROOT_PASSWORD=$(generate_password 32)

    local MYSQL_AMIRA_PASSWORD
    MYSQL_AMIRA_PASSWORD=$(generate_password 32)

    log_step "Securing MySQL installation..."

    # Set root password and secure
    mysql -u root <<-EOSQL || log_warn "Root password may already be set"
ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '${MYSQL_ROOT_PASSWORD}';
DELETE FROM mysql.user WHERE User='';
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
EOSQL

    log_step "Creating amira admin user for MySQL..."
    mysql -u root -p"${MYSQL_ROOT_PASSWORD}" <<-EOSQL || log_warn "Amira MySQL user may already exist"
CREATE USER IF NOT EXISTS 'amira_admin'@'localhost' IDENTIFIED BY '${MYSQL_AMIRA_PASSWORD}';
GRANT ALL PRIVILEGES ON *.* TO 'amira_admin'@'localhost' WITH GRANT OPTION;
FLUSH PRIVILEGES;
EOSQL

    # Configure MySQL for hosting
    local mycnf="/etc/mysql/mysql.conf.d/amira.cnf"
    if [[ ! -f "$mycnf" ]]; then
        log_step "Writing MySQL configuration..."
        # Calculate InnoDB buffer pool size based on available RAM (25%, min 128M, max 2G)
        local total_ram_mb
        total_ram_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
        local buffer_pool_mb=$(( total_ram_mb / 4 ))
        [[ $buffer_pool_mb -lt 128 ]] && buffer_pool_mb=128
        [[ $buffer_pool_mb -gt 2048 ]] && buffer_pool_mb=2048

        cat > "$mycnf" <<EOF
[mysqld]
# Amira Solo MySQL configuration

# Performance (buffer pool = 25% of RAM, capped at 2G)
innodb_buffer_pool_size = ${buffer_pool_mb}M
innodb_log_file_size = 256M
innodb_flush_log_at_trx_commit = 2
innodb_flush_method = O_DIRECT

# Connections
max_connections = 500
max_user_connections = 50
wait_timeout = 300
interactive_timeout = 300

# Query limits
max_allowed_packet = 64M
tmp_table_size = 64M
max_heap_table_size = 64M

# Slow query log
slow_query_log = 1
slow_query_log_file = /var/log/mysql/slow.log
long_query_time = 2

# Security
local_infile = 0
skip_symbolic_links = yes

# Character set
character_set_server = utf8mb4
collation_server = utf8mb4_unicode_ci
EOF
        # Triggers/functions from non-SUPER logins (the panel's database
        # client, customers' own users) — see lib/db_client.sh.
        # shellcheck source=installer/solo/lib/db_client.sh
        source "$(dirname "${BASH_SOURCE[0]}")/db_client.sh"
        write_mysql_hosting_cnf
        service_restart mysql
    fi

    # Save credentials
    save_credential "MYSQL_ROOT_PASSWORD" "$MYSQL_ROOT_PASSWORD"
    save_credential "MYSQL_AMIRA_USER" "amira_admin"
    save_credential "MYSQL_AMIRA_PASSWORD" "$MYSQL_AMIRA_PASSWORD"
    save_credential "MYSQL_HOST" "127.0.0.1"
    save_credential "MYSQL_PORT" "3306"

    # Verify
    mysql -u amira_admin -p"${MYSQL_AMIRA_PASSWORD}" -e "SELECT 1;" &>/dev/null && \
        log_success "MySQL 8.0 installed and configured" || \
        log_warn "MySQL installed but connection test failed"
}
