#!/usr/bin/env bash
# Amira Solo — PHP Configuration
# Installs PHP 8.3-FPM from ondrej/php PPA with common extensions
# and creates the FPM pool template used by the panel for per-user pools.
# Additional PHP versions can be installed later from the admin UI.

install_php() {
    print_header "Configuring PHP"

    enable_php_security_updates

    # ─── Add ondrej/php PPA ─────────────────────────────────────────────
    if [[ ! -f /etc/apt/sources.list.d/ondrej-ubuntu-php-*.list ]] && \
       [[ ! -f /etc/apt/sources.list.d/ondrej-php.list ]]; then
        log_step "Adding ondrej/php PPA..."
        apt_install software-properties-common
        add-apt-repository -y ppa:ondrej/php
        apt-get update -qq
    else
        log_info "ondrej/php PPA already configured"
    fi

    # ─── Install PHP 8.3 FPM + extensions ───────────────────────────────
    local php_ver="8.3"
    local extensions=(
        fpm cli common mysql pgsql sqlite3 curl gd mbstring xml zip
        bcmath soap intl readline ldap imap imagick redis
    )

    log_step "Installing PHP ${php_ver} with extensions..."
    local packages=()
    for ext in "${extensions[@]}"; do
        packages+=("php${php_ver}-${ext}")
    done
    apt_install "${packages[@]}" || log_warn "Some PHP ${php_ver} extensions may not be available"

    # Enable and start php-fpm service
    log_step "Enabling php${php_ver}-fpm service..."
    systemctl enable "php${php_ver}-fpm" 2>/dev/null || true
    systemctl start "php${php_ver}-fpm" 2>/dev/null || true

    # ─── Set default PHP CLI version ────────────────────────────────────
    log_step "Setting default PHP CLI to ${php_ver}..."
    update-alternatives --set php "/usr/bin/php${php_ver}" 2>/dev/null || \
        log_warn "Could not set default PHP version — may need manual update-alternatives"

    # ─── Create PHP-FPM pool template ───────────────────────────────────
    log_step "Creating PHP-FPM pool template..."
    local template_dir="$AMIRA_HOME/config/templates"
    mkdir -p "$template_dir"
    chown -R "$AMIRA_USER:$AMIRA_GROUP" "$template_dir"

    cat > "$template_dir/php-fpm-pool.conf.hbs" <<'EOF'
[{{username}}]
user = {{username}}
group = {{username}}

listen = /run/php/php{{php_version}}-fpm-{{username}}.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660

pm = ondemand
pm.max_children = {{max_children}}
pm.process_idle_timeout = 60s
pm.max_requests = 500

; Resource limits
php_admin_value[memory_limit] = {{memory_limit}}
php_admin_value[max_execution_time] = {{max_execution_time}}
php_admin_value[max_input_time] = 120
php_admin_value[post_max_size] = {{upload_max_size}}
php_admin_value[upload_max_filesize] = {{upload_max_size}}
php_admin_value[max_file_uploads] = 20

; Paths
php_admin_value[open_basedir] = /home/{{username}}/:/usr/share/php/
php_admin_value[session.save_path] = /home/{{username}}/tmp
php_admin_value[upload_tmp_dir] = /home/{{username}}/tmp
php_admin_value[sys_temp_dir] = /home/{{username}}/tmp
php_admin_value[soap.wsdl_cache_dir] = /home/{{username}}/tmp

; Logging
php_admin_value[error_log] = /home/{{username}}/logs/php_error.log
php_admin_flag[log_errors] = on
php_admin_flag[display_errors] = off

; Security
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source
php_admin_flag[allow_url_fopen] = on
php_admin_flag[allow_url_include] = off

; OPcache
php_admin_value[opcache.enable] = 1
php_admin_value[opcache.memory_consumption] = 128
php_admin_value[opcache.interned_strings_buffer] = 8
php_admin_value[opcache.max_accelerated_files] = 10000
php_admin_value[opcache.revalidate_freq] = 60
EOF

    # ─── Create Nginx vhost template ────────────────────────────────────
    cat > "$template_dir/nginx-vhost.conf.hbs" <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name {{domain}} www.{{domain}};
    root /home/{{username}}/public_html/{{domain}};
    index index.php index.html index.htm;

    access_log /home/{{username}}/logs/{{domain}}.access.log;
    error_log /home/{{username}}/logs/{{domain}}.error.log warn;

    # ACME challenge
    include /etc/nginx/amira.d/acme-challenge.conf;

    # Security rules
    include /etc/nginx/amira.d/security.conf;

    # PHP-FPM
    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_pass unix:/run/php/php{{php_version}}-fpm-{{username}}.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }

    # Try files / pretty URLs
    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    # Static asset caching
    location ~* \.(js|css|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot)$ {
        expires 30d;
        add_header Cache-Control "public, immutable";
        try_files $uri =404;
    }
}
EOF

    chown -R "$AMIRA_USER:$AMIRA_GROUP" "$template_dir"

    log_success "PHP configured with FPM pool and Nginx vhost templates"
}

# PHP security fixes ship in the ondrej/php PPA, not in Ubuntu's archive, and
# unattended-upgrades only installs Ubuntu's own origins by default: PHP
# stayed at whatever version the installer put on the server (seen with
# PHP2Shell, CVE-2026-109618/109619, October 2026). Let it install the PPA's
# updates too; the php-fpm package restarts its service itself. An apt hook
# gives every PHP version Amira's PHP security settings (amira-security.ini),
# so a version installed later from the panel gets them too. Also used by
# upgrade.sh.
enable_php_security_updates() {
    install -d -m 0755 /usr/local/lib/amira
    cat > /usr/local/lib/amira/php-security-ini.sh <<'HOOK'
#!/bin/sh
# apt hook (/etc/apt/apt.conf.d/52amira-php-updates): every PHP version gets
# Amira's PHP security settings; PHP-FPM reloads when they changed.
ini='; Amira Solo (installer/solo/lib/php.sh), written by /usr/local/lib/amira/php-security-ini.sh.
; priority=99
; Session upload progress off: the PHP project'"'"'s advice for CVE-2026-109619
; and CVE-2026-115560 (October 2026). Few applications use it.
session.upload_progress.enabled = 0'
for dir in /etc/php/[0-9]*.[0-9]*; do
    [ -d "$dir/mods-available" ] || continue
    ver="${dir##*/}"
    changed=0
    if ! printf '%s\n' "$ini" | cmp -s - "$dir/mods-available/amira-security.ini"; then
        printf '%s\n' "$ini" > "$dir/mods-available/amira-security.ini"
        chmod 0644 "$dir/mods-available/amira-security.ini"
        changed=1
    fi
    for sapi in fpm cli; do
        if [ -d "$dir/$sapi/conf.d" ] && [ ! -e "$dir/$sapi/conf.d/99-amira-security.ini" ]; then
            ln -sf ../../mods-available/amira-security.ini "$dir/$sapi/conf.d/99-amira-security.ini"
            changed=1
        fi
    done
    if [ "$changed" = 1 ] && systemctl is-active --quiet "php${ver}-fpm"; then
        systemctl reload "php${ver}-fpm" || true
    fi
done
exit 0
HOOK
    chown root:root /usr/local/lib/amira/php-security-ini.sh
    chmod 0755 /usr/local/lib/amira/php-security-ini.sh
    /usr/local/lib/amira/php-security-ini.sh
    cat > /etc/apt/apt.conf.d/52amira-php-updates <<'CONF'
// Amira Solo (installer/solo/lib/php.sh): automatic updates also install PHP
// from the ondrej/php PPA, where PHP security fixes are published. The hook
// keeps Amira's PHP security settings on every PHP version.
Unattended-Upgrade::Origins-Pattern:: "origin=LP-PPA-ondrej-php";
DPkg::Post-Invoke:: "if [ -x /usr/local/lib/amira/php-security-ini.sh ]; then /usr/local/lib/amira/php-security-ini.sh; fi";
CONF
    chmod 0644 /etc/apt/apt.conf.d/52amira-php-updates
    ensure_automatic_updates
}

# Automatic updates on (Ubuntu's default; some VPS images ship without it).
# An admin who turned them off on purpose keeps that choice.
ensure_automatic_updates() {
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q unattended-upgrades >/dev/null 2>&1 || return 0
    fi
    if [[ ! -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then
        printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
            > /etc/apt/apt.conf.d/20auto-upgrades
        chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades
    fi
}
