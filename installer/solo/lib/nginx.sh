#!/usr/bin/env bash
# Amira Solo — Nginx Installer
# Installs and configures Nginx as the web server (replaces OLS in Pro)

install_nginx() {
    print_header "Installing Nginx"

    # ─── Install Nginx ────────────────────────────────────────────────────
    if command_exists nginx; then
        log_info "Nginx already installed: $(nginx -v 2>&1)"
    else
        log_step "Installing Nginx and nginx-extras..."
        apt_install nginx nginx-extras
    fi

    # ─── Configure Nginx defaults ─────────────────────────────────────────
    log_step "Configuring Nginx defaults..."
    backup_file /etc/nginx/nginx.conf

    # Determine worker count based on CPU cores
    local cpu_cores
    cpu_cores=$(nproc)

    cat > /etc/nginx/nginx.conf <<EOF
user www-data;
worker_processes ${cpu_cores};
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 1024;
    multi_accept on;
    use epoll;
}

http {
    ##
    # Basic Settings
    ##
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;
    server_tokens off;
    client_max_body_size 512m;

    # MIME types
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    ##
    # Logging
    ##
    access_log /var/log/nginx/access.log;
    error_log /var/log/nginx/error.log;

    ##
    # Gzip Compression
    ##
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 4;
    gzip_min_length 256;
    gzip_types
        text/plain
        text/css
        text/xml
        text/javascript
        application/json
        application/javascript
        application/xml
        application/xml+rss
        application/xhtml+xml
        application/atom+xml
        image/svg+xml
        font/woff
        font/woff2;

    ##
    # Security headers (defaults, can be overridden per vhost)
    ##
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    ##
    # Rate limiting zones
    ##
    limit_req_zone \$binary_remote_addr zone=api_limit:10m rate=30r/s;
    limit_req_zone \$binary_remote_addr zone=login_limit:10m rate=5r/m;

    ##
    # Virtual Host Configs
    ##
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
    # Code-server standalone server blocks (need http-level include for server {} blocks)
    include /etc/nginx/amira.d/terminal/cs_*.conf;
}
EOF

    # ─── Access log format for the built-in website analytics ─────────────
    # Same text as services/nginx.rs LOG_FORMAT_CONF (a unit test keeps them
    # equal); the panel also rewrites it at every start.
    mkdir -p /etc/nginx/conf.d
    cat > /etc/nginx/conf.d/amira-log-format.conf <<'AMIRA_LOG_EOF'
# Amira Solo — access log format for the built-in website analytics.
# Managed by Amira Solo (services/nginx.rs, installer/solo/lib/nginx.sh); rewritten at every panel start.
# The Combined format plus the response time (seconds), so tools that read Combined still work.
log_format amira '$remote_addr - $remote_user [$time_local] "$request" '
                 '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                 'rt=$request_time';
# A request for a file that does not exist is a 404 in the access log only:
# no "open() ... failed (2: No such file or directory)" error line per request
# (4.3 GB of error log in two minutes under a scanner). Every server block
# inherits it, the panel's too.
log_not_found off;
AMIRA_LOG_EOF
    chmod 0644 /etc/nginx/conf.d/amira-log-format.conf

    # ─── Create Amira snippets directory ──────────────────────────────────
    log_step "Creating Nginx snippets directory..."
    mkdir -p /etc/nginx/amira.d
    mkdir -p /etc/nginx/amira.d/terminal
    mkdir -p /etc/nginx/sites-available
    mkdir -p /etc/nginx/sites-enabled

    # Built-in database client snippet (long-running imports, redirect of old
    # /phpmyadmin links). phpMyAdmin itself is no longer installed.
    # shellcheck source=installer/solo/lib/db_client.sh
    source "$(dirname "${BASH_SOURCE[0]}")/db_client.sh"
    write_db_client_snippet

    # ─── Create common Nginx snippets ─────────────────────────────────────
    log_step "Creating common Nginx snippets..."

    # PHP-FPM upstream snippet (will be included by site configs)
    cat > /etc/nginx/amira.d/php-fpm-params.conf <<'SNIPPET'
# PHP-FPM fastcgi params — included by site vhosts
# Usage in site config: include /etc/nginx/amira.d/php-fpm-params.conf;
# Then: fastcgi_pass unix:/run/php/phpX.Y-fpm-USERNAME.sock;
SNIPPET

    # Security snippet for hosting sites
    cat > /etc/nginx/amira.d/security.conf <<'SNIPPET'
# Common security rules for hosted sites
location ~ /\.ht {
    deny all;
}
location ~ /\.git {
    deny all;
}
location ~ /\.env {
    deny all;
}
location ~ /\.svn {
    deny all;
}
SNIPPET

    # ACME challenge snippet
    cat > /etc/nginx/amira.d/acme-challenge.conf <<SNIPPET
# ACME challenge directory for Let's Encrypt
location /.well-known/acme-challenge/ {
    alias ${AMIRA_HOME}/acme-challenges/;
    try_files \$uri =404;
}
SNIPPET

    # ─── Generate self-signed SSL certificate for the panel ───────────────
    log_step "Generating self-signed SSL certificate for panel..."
    local ssl_dir="$AMIRA_HOME/ssl"
    [[ -L "$ssl_dir" ]] && { log_error "$ssl_dir is a symbolic link — refused"; return 1; }
    mkdir -p "$ssl_dir"
    # Never replace a certificate that is already there: this component is
    # also run on an installed server (switch-webserver.sh), where a new key
    # would no longer match what the running web server was started with.
    if [[ ! -L "$ssl_dir/panel.crt" && ! -L "$ssl_dir/panel.key" && -s "$ssl_dir/panel.crt" && -s "$ssl_dir/panel.key" ]]; then
        log_info "Panel certificate already present — kept"
    else
        # Made in root's own folder, then written into the panel's folder
        # without following a link the panel user put there.
        local gen sfs
        sfs="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe-fs.py"
        gen="$(mktemp -d)" || return 1
        openssl req -x509 -nodes -days 3650 \
            -newkey rsa:2048 \
            -keyout "$gen/panel.key" \
            -out "$gen/panel.crt" \
            -subj "/C=LA/ST=Vientiane/L=Vientiane/O=MTS/CN=amira-solo" \
            2>/dev/null \
            && /usr/bin/python3 -I "$sfs" write "$ssl_dir/panel.key" "$AMIRA_USER:$AMIRA_GROUP" 0600 < "$gen/panel.key" \
            && /usr/bin/python3 -I "$sfs" write "$ssl_dir/panel.crt" "$AMIRA_USER:$AMIRA_GROUP" 0644 < "$gen/panel.crt"
        local rc=$?
        rm -rf "$gen"
        [[ $rc -eq 0 ]] || { log_error "The panel certificate could not be written"; return 1; }
    fi

    # ─── Create panel reverse proxy vhost ─────────────────────────────────
    log_step "Creating panel reverse proxy configuration..."
    setup_panel_nginx_vhost

    # ─── Remove default site ─────────────────────────────────────────────
    rm -f /etc/nginx/sites-enabled/default

    # ─── Enable and start Nginx ───────────────────────────────────────────
    log_step "Testing Nginx configuration..."
    nginx -t || {
        log_error "Nginx configuration test failed!"
        return 1
    }

    service_enable_start nginx

    log_success "Nginx installed and configured"
    log_info "Panel will be served via Nginx on port 443 (primary) and port ${PANEL_PORT} (fallback)"
}

# ─── The default server of port 80 ──────────────────────────────────────
# A request for a name no site has (or the bare address) is closed (444):
# without a default server Nginx answers it with the FIRST site of the
# list.
# Port 443's default is the panel's own server block (its login page).
# The same text as upgrade.sh nginx_default_server_step (a test compares).
write_default_http_server() {
    cat > /etc/nginx/sites-available/amira-solo-default.conf <<'AMIRA_DEFAULT_EOF'
# Amira Solo — port 80 for names no site has: closed, never a tenant's site.
# Managed by Amira Solo (installer/solo/lib/nginx.sh, upgrade.sh).
# The certificate authority's HTTP-01 requests are still answered from the
# panel's challenge folder: a certificate can name a host without a site of
# its own (mail.<domain>, ssl.rs certificate_names).
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    location /.well-known/acme-challenge/ {
        alias /opt/amira-solo/acme-challenges/;
        try_files $uri =404;
    }

    location / {
        return 444;
    }
}
AMIRA_DEFAULT_EOF
    chmod 0644 /etc/nginx/sites-available/amira-solo-default.conf
    ln -sf /etc/nginx/sites-available/amira-solo-default.conf /etc/nginx/sites-enabled/amira-solo-default.conf
}

# ─── Panel Vhost ─────────────────────────────────────────────────────────

setup_panel_nginx_vhost() {
    local server_ip
    server_ip=$(ip -4 addr show scope global | grep -oP '(?<=inet )[\d.]+' | head -1)

    cat > /etc/nginx/sites-available/amira-solo-panel.conf <<EOF
# Amira Solo — Panel reverse proxy + frontend static files
# Primary access on port 443 (clean URL), fallback on port ${PANEL_PORT}

upstream amira_solo_api {
    server 127.0.0.1:3090;
    keepalive 32;
}

server {
    listen 443 ssl$(nginx_http2_flag) default_server;
    listen [::]:443 ssl$(nginx_http2_flag) default_server;
    listen ${PANEL_PORT} ssl$(nginx_http2_flag);
    listen [::]:${PANEL_PORT} ssl$(nginx_http2_flag);
    server_name ${server_ip} _;

    # SSL (self-signed by default, replaced with LE cert during setup wizard)
    ssl_certificate     ${AMIRA_HOME}/ssl/panel.crt;
    ssl_certificate_key ${AMIRA_HOME}/ssl/panel.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    # Frontend static files (SvelteKit build output)
    root ${AMIRA_HOME}/frontend;
    index index.html;

    # ACME challenge
    include /etc/nginx/amira.d/acme-challenge.conf;

    # Built-in database client (long imports) + redirect of old /phpmyadmin links
    include /etc/nginx/amira.d/db-client.conf;

    # API proxy — all /api/ requests go to the Rust backend
    location /api/ {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
        proxy_connect_timeout 60s;
        proxy_send_timeout 120s;
        proxy_read_timeout 120s;
        proxy_buffering off;

        # Rate limiting for API
        limit_req zone=api_limit burst=60 nodelay;
    }

    # WebSocket for live monitoring (the /api/ block above drops Upgrade)
    location /api/v1/admin/monitoring/ws {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    # WebSocket proxy for terminal sessions
    location /api/v1/terminal/ {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    # MCP endpoint (Streamable HTTP)
    location /api/v1/mcp {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 300s;
    }

    # OAuth discovery endpoints (proxied to Rust backend)
    location /.well-known/ {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    # OAuth endpoints (proxied to Rust backend)
    location /register {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        limit_req zone=login_limit burst=5 nodelay;
    }

    location = /authorize {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location /token {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        limit_req zone=login_limit burst=5 nodelay;
    }

    # Terminal (ttyd) session proxies — location blocks inside the panel vhost
    include /etc/nginx/amira.d/terminal/ttyd_*.conf;
    # A /terminal/ URL without a live session (not live yet, or ended) is a
    # 404 — never the panel SPA on the panel origin without the sandbox.
    location ^~ /terminal/ {
        return 404;
    }

    # Uploaded branding assets (logo/favicon/login background) live outside
    # the frontend build; without this the upload "succeeds" but 404s.
    location ^~ /static/branding/ {
        alias /opt/amira-solo/static/branding/;
        expires 7d;
        try_files \$uri =404;
    }

    # SvelteKit fallback — serve index.html for client-side routing
    location / {
        try_files \$uri \$uri/ /index.html;
    }

    # Cache static assets
    location ~* \.(js|css|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot)$ {
        expires 30d;
        add_header Cache-Control "public, immutable";
        try_files \$uri =404;
    }
}
EOF

    # Create a port 80 server block for panel hostname — serves ACME challenges
    # and redirects all other traffic to HTTPS. This enables LE cert provisioning
    # during the setup wizard.
    cat > /etc/nginx/sites-available/amira-solo-panel-http.conf <<EOF
# HTTP redirect + ACME renewal for panel hostname
server {
    listen 80;
    listen [::]:80;
    server_name ${server_ip};

    location /.well-known/acme-challenge/ {
        alias /opt/amira-solo/acme-challenges/;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF

    # Enable the panel vhosts
    ln -sf /etc/nginx/sites-available/amira-solo-panel.conf /etc/nginx/sites-enabled/amira-solo-panel.conf
    ln -sf /etc/nginx/sites-available/amira-solo-panel-http.conf /etc/nginx/sites-enabled/amira-solo-panel-http.conf
    write_default_http_server

    log_success "Panel Nginx vhost created"
}
