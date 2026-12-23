#!/usr/bin/env bash
# Amira Solo — built-in database client: nginx snippet + phpMyAdmin retirement.
#
# The panel's own database manager (Databases → Open; backend
# services/db_client.rs) replaced phpMyAdmin. This file is sourced by
# lib/nginx.sh (fresh installs) and by upgrade.sh (every upgrade, both
# modes). It only defines functions and must not depend on common.sh: an
# upgrade sources it without the rest of the installer.
#
# Everything here is idempotent — safe to run on a box that never had
# phpMyAdmin, on one that still has it, and again after a successful run.

DB_CLIENT_SNIPPET="/etc/nginx/amira.d/db-client.conf"
LEGACY_PMA_SNIPPET="/etc/nginx/amira.d/phpmyadmin.conf"
PANEL_VHOST="/etc/nginx/sites-available/amira-solo-panel.conf"

_dbc_log()  { echo "[db-client] $*"; }
_dbc_warn() { echo "[db-client] WARNING: $*" >&2; }

# (Re)write the nginx snippet included by the panel vhost (server context):
#   - /api/v1/db-client/ gets a long read timeout and the upload size the
#     import accepts. The generic /api/ location times out after 120 s, which
#     would cut a large import off mid-way while the panel keeps running it.
#     Keep client_max_body_size in step with
#     services::db_client::MAX_IMPORT_BYTES (256 MiB) + multipart framing.
#   - Old /phpmyadmin bookmarks land on the Databases page.
#   - /api/v1/domains/<id>/deploy/upload (Deploy page, Solo Full) gets the
#     same treatment: the upload is up to 256 MB (routes/deploy_upload.rs
#     MAX_UPLOAD) and the request answers only after npm install / npm run
#     build / pip install have run on the server (each up to 10 minutes);
#     the generic /api/ location would cut it off after 120 s with a 504
#     while the deploy kept running.
# This snippet is rewritten by upgrade.sh on every upgrade
# (retire_phpmyadmin_step), so existing servers get changes made here.
write_db_client_snippet() {
    mkdir -p "$(dirname "$DB_CLIENT_SNIPPET")"
    cat > "${DB_CLIENT_SNIPPET}.tmp" <<'EOF'
# Amira Solo — built-in database client (written by the installer/upgrade;
# local edits are overwritten). Included by amira-solo-panel.conf.

# Imports run statement by statement inside the panel and may take many
# minutes before the request answers.
location /api/v1/db-client/ {
    proxy_pass http://amira_solo_api;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Connection "";
    proxy_connect_timeout 60s;
    proxy_send_timeout 1800s;
    proxy_read_timeout 1860s;
    proxy_buffering off;
    client_max_body_size 260m;

    limit_req zone=api_limit burst=60 nodelay;
}

# Deploy page uploads (ZIP / project folder, up to 256 MB): installing and
# building on the server can take many minutes before the request answers.
location ~ ^/api/v1/domains/[0-9a-fA-F-]+/deploy/upload$ {
    proxy_pass http://amira_solo_api;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Connection "";
    proxy_connect_timeout 60s;
    proxy_send_timeout 1800s;
    proxy_read_timeout 1860s;
    proxy_buffering off;
    client_max_body_size 260m;
    client_body_timeout 300s;

    limit_req zone=api_limit burst=60 nodelay;
}

# phpMyAdmin was removed: the panel has its own database manager.
location ^~ /phpmyadmin {
    return 301 /databases;
}
EOF
    chmod 644 "${DB_CLIENT_SNIPPET}.tmp"
    mv -f "${DB_CLIENT_SNIPPET}.tmp" "$DB_CLIENT_SNIPPET"
}

# MySQL 8 has binary logging on by default, and with it MySQL refuses
# CREATE TRIGGER / CREATE FUNCTION from every non-SUPER login unless function
# creators are trusted — that includes the database client's helper login
# (imports of WordPress/Laravel dumps with triggers fail) and customers' own
# database users. Nothing replicates from a Solo server, so trust creators
# and keep binary logs 3 days instead of 30. Same file as Amira Pro
# (installer/lib/mysql8.sh::write_mysql_hosting_cnf).
MYSQL_HOSTING_CNF="/etc/mysql/mysql.conf.d/amira-hosting.cnf"

write_mysql_hosting_cnf() {
    [[ -d "$(dirname "$MYSQL_HOSTING_CNF")" ]] || return 0
    cat > "$MYSQL_HOSTING_CNF" <<'EOF'
[mysqld]
# Amira Solo: hosting server, no replication (see installer/solo/lib/db_client.sh)
log_bin_trust_function_creators = 1
binlog_expire_logs_seconds = 259200
EOF
    chmod 0644 "$MYSQL_HOSTING_CNF"
}

# Upgrade path: write the file once and apply it live (both settings are
# dynamic — no MySQL restart).
ensure_mysql_hosting_cnf() {
    [[ -d "$(dirname "$MYSQL_HOSTING_CNF")" ]] || return 0
    [[ -f "$MYSQL_HOSTING_CNF" ]] && return 0
    write_mysql_hosting_cnf
    local -a my=(mysql)
    if [[ -r /usr/local/lib/amira-solo/my.cnf ]]; then
        my=(mysql --defaults-extra-file=/usr/local/lib/amira-solo/my.cnf)
    elif [[ -r /etc/mysql/debian.cnf ]]; then
        my=(mysql --defaults-file=/etc/mysql/debian.cnf)
    fi
    if "${my[@]}" -e "SET GLOBAL log_bin_trust_function_creators = 1; SET GLOBAL binlog_expire_logs_seconds = 259200;" >/dev/null 2>&1; then
        _dbc_log "MySQL now accepts triggers/functions from non-SUPER logins (no restart needed)"
    else
        _dbc_warn "wrote $MYSQL_HOSTING_CNF; it takes effect at the next MySQL restart"
    fi
}

# Make the panel vhost include db-client.conf instead of phpmyadmin.conf.
# Validates with `nginx -t` and restores the previous vhost on failure.
# Returns 0 when the vhost includes db-client.conf afterwards.
_dbc_switch_vhost_include() {
    [[ -f "$PANEL_VHOST" ]] || { _dbc_warn "$PANEL_VHOST not found — skipping vhost update"; return 1; }
    # nginx loads sites-enabled/: on older boxes that is a separate copy of
    # the panel vhost, not a link to $PANEL_VHOST. Switching only
    # $PANEL_VHOST and then deleting phpmyadmin.conf left nginx refusing its
    # configuration (found on a 1.2.1 → 1.7.2 upgrade). Both files are
    # switched, and nothing is kept unless `nginx -t` accepts the result.
    local enabled="/etc/nginx/sites-enabled/$(basename "$PANEL_VHOST")"
    local files=("$PANEL_VHOST")
    if [[ -f "$enabled" && ! -L "$enabled" ]]; then
        files+=("$enabled")
    fi

    local f all_done=true
    for f in "${files[@]}"; do
        grep -q 'include /etc/nginx/amira.d/db-client.conf;' "$f" || all_done=false
    done
    $all_done && return 0

    local backups=() backup
    for f in "${files[@]}"; do
        backup="$(mktemp /tmp/amira-solo-panel.conf.XXXXXX)"
        cp -a "$f" "$backup"
        backups+=("$backup")
    done

    local ok=true
    for f in "${files[@]}"; do
        grep -q 'include /etc/nginx/amira.d/db-client.conf;' "$f" && continue
        if grep -q 'include /etc/nginx/amira.d/phpmyadmin.conf;' "$f"; then
            sed -i \
                -e 's|^\([[:space:]]*\)# phpMyAdmin (if installed)[[:space:]]*$|\1# Built-in database client (long imports) + redirect of old /phpmyadmin links|' \
                -e 's|include /etc/nginx/amira.d/phpmyadmin.conf;|include /etc/nginx/amira.d/db-client.conf;|' \
                "$f"
        elif grep -q 'include /etc/nginx/amira.d/acme-challenge.conf;' "$f"; then
            # Hand-edited vhost without the old include: add ours after the ACME one.
            sed -i '/include \/etc\/nginx\/amira.d\/acme-challenge.conf;/a\    include /etc/nginx/amira.d/db-client.conf;' "$f"
        else
            _dbc_warn "could not find where to include db-client.conf in $f — add"
            _dbc_warn "  include /etc/nginx/amira.d/db-client.conf;"
            _dbc_warn "inside its server block by hand (long imports will time out until then)."
            ok=false
        fi
    done

    if $ok && ! nginx -t >/dev/null 2>&1; then
        _dbc_warn "nginx -t failed after switching the panel vhost to db-client.conf — restored"
        ok=false
    fi
    local i
    for i in "${!files[@]}"; do
        $ok || cp -a "${backups[$i]}" "${files[$i]}"
        rm -f "${backups[$i]}"
    done
    $ok
}

# Drop phpMyAdmin's optional configuration-storage database ("pmadb") and its
# control user, but only when the database is clearly phpMyAdmin's (it holds
# pma__* tables) and the panel does not track a database of that name.
# Best effort: never fails the upgrade.
_dbc_drop_pma_storage() {
    command -v mysql >/dev/null 2>&1 || return 0
    local -a my=(mysql)
    if [[ -r /usr/local/lib/amira-solo/my.cnf ]]; then
        my=(mysql --defaults-extra-file=/usr/local/lib/amira-solo/my.cnf)
    fi
    "${my[@]}" -e 'SELECT 1' >/dev/null 2>&1 || return 0

    local db
    db="$("${my[@]}" -N -B -e "SELECT DISTINCT table_schema FROM information_schema.tables \
          WHERE table_schema IN ('phpmyadmin','pmadb') AND table_name = 'pma__bookmark'" 2>/dev/null | head -1)"
    if [[ -n "$db" ]]; then
        # As the panel's role (install.sh / upgrade.sh: panel_psql), never
        # as postgres. Not asked (no panel_psql), or no answer: kept.
        local tracked="unknown"
        if declare -F panel_psql >/dev/null; then
            tracked="$(panel_psql -q -t -A -c "SELECT 'yes' FROM public.databases WHERE name = '${db}' LIMIT 1" 2>/dev/null)" \
                && [[ -z "$tracked" ]] && tracked="no"
        fi
        if [[ "$tracked" == "no" ]]; then
            if "${my[@]}" -e "DROP DATABASE \`${db}\`" >/dev/null 2>&1; then
                _dbc_log "dropped phpMyAdmin configuration storage database '${db}'"
            else
                _dbc_warn "could not drop phpMyAdmin storage database '${db}' — drop it by hand"
            fi
        fi
    fi
    if [[ -n "$("${my[@]}" -N -B -e "SELECT 1 FROM mysql.user WHERE user = 'pma' AND host = 'localhost'" 2>/dev/null)" ]]; then
        "${my[@]}" -e "DROP USER 'pma'@'localhost'" >/dev/null 2>&1 \
            && _dbc_log "dropped phpMyAdmin control user 'pma'@'localhost'" \
            || _dbc_warn "could not drop MySQL user 'pma'@'localhost' — drop it by hand"
    fi
    return 0
}

# Remove phpMyAdmin from an existing box and put the database client's nginx
# snippet in place. Order matters: the vhost must stop including
# phpmyadmin.conf before that file is deleted, or nginx would refuse to load.
#   $1 — Amira Solo home (default /opt/amira-solo)
retire_phpmyadmin() {
    local amira_home="${1:-/opt/amira-solo}"
    local reload=false

    if ! command -v nginx >/dev/null 2>&1; then
        _dbc_warn "nginx not found — skipping the nginx part of the phpMyAdmin removal"
    else
        write_db_client_snippet
        if _dbc_switch_vhost_include; then
            reload=true
            if [[ -e "$LEGACY_PMA_SNIPPET" ]]; then
                rm -f "$LEGACY_PMA_SNIPPET"
                _dbc_log "removed $LEGACY_PMA_SNIPPET"
            fi
        elif [[ -e "$LEGACY_PMA_SNIPPET" ]] && grep -q 'location /phpmyadmin' "$LEGACY_PMA_SNIPPET"; then
            # The vhost still includes the old snippet: keep the file (nginx
            # needs it) but stop it serving phpMyAdmin.
            cat > "$LEGACY_PMA_SNIPPET" <<'EOF'
# phpMyAdmin was removed: the panel has its own database manager.
location ^~ /phpmyadmin {
    return 301 /databases;
}
EOF
            reload=true
            _dbc_warn "kept $LEGACY_PMA_SNIPPET as a redirect (vhost still includes it)"
        fi
    fi

    if [[ -d "${amira_home}/phpmyadmin" ]]; then
        rm -rf "${amira_home:?}/phpmyadmin"
        _dbc_log "removed ${amira_home}/phpmyadmin"
    fi

    _dbc_drop_pma_storage
    ensure_mysql_hosting_cnf

    # Only when Nginx serves (on MiraServe it is stopped and masked).
    if $reload && systemctl is-active --quiet nginx 2>/dev/null; then
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx 2>/dev/null || _dbc_warn "nginx reload failed — run: systemctl reload nginx"
        else
            _dbc_warn "nginx -t failed after the phpMyAdmin removal — NOT reloading; check: nginx -t"
            return 1
        fi
    fi
    return 0
}
