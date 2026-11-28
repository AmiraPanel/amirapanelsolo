#!/usr/bin/env bash
# Amira Solo — security tooling: ModSecurity WAF (nginx connector + OWASP CRS 4)
# and the Lynis / rkhunter / chkrootkit scanners the Security pages and MCP
# tools drive.
#
# Sourced by install.sh (`run_component security_tools`) and by upgrade.sh
# (security_tools_step), so it must work without lib/common.sh: every helper
# below falls back to plain echo/apt-get when common.sh is not loaded.
# Everything is idempotent — safe to re-run on every upgrade.
#
# What the backend expects (backend/amira-solo):
#   services/modsecurity.rs  renders /etc/modsecurity/modsecurity.conf from the
#                            waf_config row (SecRuleEngine On|Off, audit log
#                            /var/log/modsec_audit.log (Serial, parts ABFHZ;
#                            read into waf_events by services/waf_audit_log.rs),
#                            SecTmpDir/SecDataDir
#                            /var/cache/modsecurity/tmp|data, Include of
#                            /etc/modsecurity/owasp-crs/crs-setup.conf and
#                            /etc/modsecurity/owasp-crs/rules/*.conf).
#   services/nginx.rs        per-domain toggle: writes
#                            /etc/nginx/amira.d/<domain>/modsecurity.conf
#                            ("modsecurity on;") which the site's server
#                            block includes. The rules are loaded once, at
#                            http level, by the panel-written
#                            /etc/nginx/conf.d/amira-modsecurity.conf
#                            ("modsecurity_rules_file
#                            /etc/modsecurity/modsecurity.conf;") while the
#                            WAF switch is on — never once per site (about
#                            40 MB each). A site is filtered only once the
#                            toggle is on for it.
#   config.rs                lynis_path /usr/bin/lynis, rkhunter_path
#                            /usr/bin/rkhunter, chkrootkit_path
#                            /usr/bin/chkrootkit (Ubuntu ships lynis and
#                            chkrootkit in /usr/sbin — see link_sbin_scanner).

# OWASP CRS — same version Amira Pro installs (installer/lib/openlitespeed.sh),
# pinned by sha256 of the GitHub tag archive.
AMIRA_CRS_VERSION="${AMIRA_CRS_VERSION:-4.0.0}"
AMIRA_CRS_SHA256="${AMIRA_CRS_SHA256:-e1f5cbf8627839820b4d40e54daf93365f4d6bd9edd22bbfd2898ddef17b9145}"
AMIRA_CRS_URL="https://github.com/coreruleset/coreruleset/archive/refs/tags/v${AMIRA_CRS_VERSION}.tar.gz"

AMIRA_MODSEC_DIR="/etc/modsecurity"
AMIRA_MODSEC_CONF="${AMIRA_MODSEC_DIR}/modsecurity.conf"
AMIRA_CRS_DIR="${AMIRA_MODSEC_DIR}/owasp-crs"
AMIRA_MODSEC_AUDIT_LOG="/var/log/modsec_audit.log"

# ─── Helpers (common.sh when loaded, plain echo otherwise) ────────────────

_st_info() { if declare -F log_info >/dev/null; then log_info "$*"; else echo "[INFO]  $*"; fi; }
_st_warn() { if declare -F log_warn >/dev/null; then log_warn "$*"; else echo "[WARN]  $*"; fi; }
_st_ok()   { if declare -F log_success >/dev/null; then log_success "$*"; else echo "[OK]    $*"; fi; }
_st_step() { if declare -F log_step >/dev/null; then log_step "$*"; else echo "[STEP]  $*"; fi; }

_st_pkg_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

# True when apt has an installable candidate for the package on this release.
_st_pkg_available() {
    local cand
    cand="$(apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2; exit}')"
    [[ -n "$cand" && "$cand" != "(none)" ]]
}

_st_apt_updated=0
_st_apt_install() {
    # Upgrades run on boxes whose package lists may be weeks old; refresh once.
    if (( ! _st_apt_updated )); then
        apt-get update -qq -o DPkg::Lock::Timeout=120 >/dev/null 2>&1 || true
        _st_apt_updated=1
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
        -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold "$@"
}

# ─── Scanners: Lynis, rkhunter, chkrootkit ───────────────────────────────

# Ubuntu installs lynis and chkrootkit in /usr/sbin, while the panel's
# defaults (config.rs) and its sudoers rules name /usr/bin. A symlink keeps
# both working without touching solo.toml; a real /usr/bin binary (manual or
# upstream install) is never replaced.
link_sbin_scanner() {
    local name="$1"
    if [[ ! -e "/usr/bin/${name}" && -x "/usr/sbin/${name}" ]]; then
        ln -s "/usr/sbin/${name}" "/usr/bin/${name}"
        _st_info "Linked /usr/bin/${name} -> /usr/sbin/${name}"
    fi
}

configure_rkhunter() {
    command -v rkhunter >/dev/null 2>&1 || return 0

    # /etc/default/rkhunter: the panel schedules its own weekly scans, so no
    # daily cron run (and no mail to root); keep the file-properties database
    # current after apt upgrades so every package update is not a "warning".
    local def=/etc/default/rkhunter
    if [[ -f "$def" ]]; then
        sed -i \
            -e 's/^CRON_DAILY_RUN=.*/CRON_DAILY_RUN="false"/' \
            -e 's/^CRON_DB_UPDATE=.*/CRON_DB_UPDATE="false"/' \
            -e 's/^APT_AUTOGEN=.*/APT_AUTOGEN="true"/' \
            "$def"
    fi

    # /etc/rkhunter.conf.local (read after rkhunter.conf; package-owned file
    # untouched). No network access ever — a scan must not hang on a mirror.
    # Distro wrapper scripts rkhunter flags as "replaced by a script" are
    # whitelisted only when they exist and really are scripts (rkhunter
    # rejects non-existent paths). Validated with `rkhunter -C`.
    local local_conf=/etc/rkhunter.conf.local f
    {
        echo "# Managed by Amira Solo (installer/solo/lib/security_tools.sh)"
        echo "UPDATE_MIRRORS=0"
        echo "MIRRORS_MODE=1"
        echo "WEB_CMD=/bin/false"
        for f in /usr/bin/egrep /usr/bin/fgrep /usr/bin/which /usr/bin/which.debianutils \
                 /usr/bin/ldd /usr/bin/lwp-request /usr/sbin/adduser; do
            if [[ -f "$f" && ! -L "$f" ]] && [[ "$(head -c2 "$f" 2>/dev/null)" == "#!" ]]; then
                echo "SCRIPTWHITELIST=${f}"
            fi
        done
    } > "${local_conf}.amira-new"
    if [[ -f "$local_conf" ]] && ! grep -q "Managed by Amira Solo" "$local_conf"; then
        _st_info "Keeping the existing ${local_conf} (not managed by Amira)"
        rm -f "${local_conf}.amira-new"
    else
        mv -f "${local_conf}.amira-new" "$local_conf"
        chmod 0644 "$local_conf"
        if ! rkhunter -C >/dev/null 2>&1; then
            _st_warn "rkhunter rejected ${local_conf}; removed it (distribution defaults apply)"
            rm -f "$local_conf"
        fi
    fi

    # Baseline file-properties database, once. Without it every scan reports
    # "file properties database is empty" instead of real findings.
    if [[ ! -s /var/lib/rkhunter/db/rkhunter.dat ]]; then
        _st_step "Building the rkhunter file-properties baseline..."
        rkhunter --propupd --nocolors >/dev/null 2>&1 \
            || _st_warn "rkhunter --propupd failed; run it once by hand before the first scan"
    fi
}

# The rkhunter baseline again, at the END of an install or upgrade: the
# steps after the scanners add users and groups (usr_admin, miraserve,
# amira-guard) and helpers, and a baseline taken before them made the first
# scan report "passwd/group changed" on a fresh server.
refresh_rkhunter_baseline() {
    command -v rkhunter >/dev/null 2>&1 || return 0
    rkhunter --propupd --nocolors >/dev/null 2>&1 \
        || _st_warn "rkhunter --propupd failed; run it once by hand before the first scan"
}

install_security_scanners() {
    _st_step "Installing security scanners (Lynis, rkhunter, chkrootkit)..."
    local pkgs=() p
    for p in lynis rkhunter chkrootkit; do
        _st_pkg_installed "$p" || pkgs+=("$p")
    done
    if (( ${#pkgs[@]} )); then
        if ! _st_apt_install "${pkgs[@]}"; then
            _st_warn "Could not install ${pkgs[*]} — the matching Security scans will report 'not installed'"
        fi
    fi

    link_sbin_scanner lynis
    link_sbin_scanner chkrootkit
    configure_rkhunter

    # Ubuntu's own daily chkrootkit run mails root its whole report whenever
    # it differs from /var/log/chkrootkit/log.expected, which nobody creates;
    # without a `mail` command it fails every day instead (a red unit in
    # `systemctl --failed`). The panel runs chkrootkit itself (Security >
    # Rootkit Scanner) and alerts through its channels, so the daily run is
    # off — as on Pro.
    if [[ -f /etc/chkrootkit/chkrootkit.conf ]]; then
        sed -i 's/^RUN_DAILY=.*/RUN_DAILY="false"/' /etc/chkrootkit/chkrootkit.conf
        systemctl reset-failed chkrootkit.service >/dev/null 2>&1 || true
    fi

    for p in lynis rkhunter chkrootkit; do
        if [[ -x "/usr/bin/${p}" ]]; then
            _st_ok "${p}: /usr/bin/${p}"
        else
            _st_warn "${p} is not available at /usr/bin/${p}"
        fi
    done
}

# ─── ModSecurity WAF ─────────────────────────────────────────────────────

# Exactly what services/modsecurity.rs::render_modsec_conf renders for a
# fresh server (waf_config seed: enabled = FALSE, no disabled rules, no
# exceptions; a test there compares them). The panel overwrites this file
# whenever WAF settings change. The panel defaults are a quoted heredoc:
# their `\`-continued lines must reach ModSecurity unchanged.
write_modsecurity_baseline() {
    {
        cat <<EOF
# ModSecurity configuration -- auto-generated by Amira Solo.
# Do not edit manually; changes will be overwritten.

SecRuleEngine Off
SecRequestBodyAccess On
SecResponseBodyAccess Off

SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 1048576

SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABFHZ
SecAuditLogType Serial
SecAuditLog ${AMIRA_MODSEC_AUDIT_LOG}

SecTmpDir /var/cache/modsecurity/tmp
SecDataDir /var/cache/modsecurity/data
EOF
        cat <<'AMIRADEFAULTS'

# ── Panel defaults (before the CRS setup) ─────────────────────────────
# JSON request bodies: without a body processor ModSecurity hands the CRS
# no arguments for application/json, so {"email":"x' OR '1'='1' --"} was
# never inspected. CRS 4 only sets the URLENCODED fallback itself (901350).
# Disable rule 1000010 to stop inspecting JSON server-wide.
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9.-]+\+)?json(?:[;\s]|$)" "id:1000010,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"
# A body sent as JSON that does not parse has no arguments to inspect;
# refusing it (400) closes that way around the rules. Empty bodies are fine.
# Only bodies ModSecurity read in full (Content-Length within
# SecRequestBodyNoFilesLimit): refusing a longer one answered 400 to every
# large JSON save (bulk edits, page builders). A body over the limit gives
# the rules NO arguments at all (not "inspected up to the limit"); where a
# virtual patch keys on an argument, such a body is refused on the patched
# endpoints instead (vpatch body guard).
SecRule REQBODY_PROCESSOR "@streq JSON" "id:1000011,phase:2,deny,status:400,log,t:none,msg:'Request body is not valid JSON',chain"
    SecRule REQBODY_ERROR "!@eq 0" "t:none,chain"
    SecRule REQUEST_HEADERS:Content-Length "@le 1048576" "t:none"

# HTTP methods: CRS 911100 allows only GET HEAD POST OPTIONS, so REST apps
# answered 403 to PUT /api/settings and PATCH /api/users/4. TRACE, CONNECT
# and invented methods stay refused. Set before crs-setup.conf: REQUEST-901
# keeps a value that is already there.
SecAction "id:1000400,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"

# Password fields on every site: libinjection (942100) read "Test1234!@#" as
# SQL and a sign-up form answered 403. Passwords are hashed, never put into
# SQL or HTML; every other field and every other rule family (command
# injection, file access, PHP/Node injection) still inspects them.
SecAction "id:1000401,phase:1,pass,nolog,t:none,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password2,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:password2,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password_confirm,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:password_confirm,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:confirm_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:confirm_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:confirmpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:confirmpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:current_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:current_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:currentpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:currentpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:new_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:new_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:newpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:newpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:new_password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:new_password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:old_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:old_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:oldpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:oldpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:passwd,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:passwd,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:pass,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:pass,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.password2,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.password2,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.password_confirm,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.password_confirm,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.confirm_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.confirm_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.confirmpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.confirmpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.current_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.current_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.currentpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.currentpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.new_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.new_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.newpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.newpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.new_password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.new_password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.old_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.old_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.oldpassword,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.oldpassword,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.passwd,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.passwd,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.pass,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.pass,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.user.password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.user.password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.user.password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.user.password_confirmation,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.user.current_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.user.current_password,\
    ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.user.new_password,\
    ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.user.new_password"

# WordPress REST saves (block editor) send X-HTTP-Method-Override: allowed
# on REST paths only (CRS 920450).
SecRule REQUEST_HEADERS:X-HTTP-Method-Override "@rx ^(?:PUT|PATCH|DELETE)$" "id:1000402,phase:1,pass,nolog,t:none,chain"
    SecRule REQUEST_FILENAME|ARGS_GET_NAMES "@rx (?:^/(?:[a-z0-9._~-]+/)*wp-json/|^rest_route$)" "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,setvar:'tx.restricted_headers_basic=/content-encoding/ /proxy/ /lock-token/ /content-range/ /if/ /x-http-method/ /x-method-override/'"
AMIRADEFAULTS
        cat <<EOF

Include ${AMIRA_CRS_DIR}/crs-setup.conf
Include ${AMIRA_CRS_DIR}/rules/*.conf
EOF
    } > "${AMIRA_MODSEC_CONF}.amira-new"
    chmod 0644 "${AMIRA_MODSEC_CONF}.amira-new"
    mv -f "${AMIRA_MODSEC_CONF}.amira-new" "$AMIRA_MODSEC_CONF"
}

install_owasp_crs() {
    if [[ -d "${AMIRA_CRS_DIR}/rules" ]] && compgen -G "${AMIRA_CRS_DIR}/rules/*.conf" >/dev/null; then
        _st_info "OWASP CRS already present in ${AMIRA_CRS_DIR}"
    else
        _st_step "Downloading OWASP CRS ${AMIRA_CRS_VERSION} (sha256-pinned)..."
        local tmp
        tmp="$(mktemp -d /tmp/amira-crs.XXXXXX)"
        if ! curl -fsSL --connect-timeout 15 --max-time 600 --retry 3 -o "${tmp}/crs.tar.gz" "$AMIRA_CRS_URL"; then
            _st_warn "Could not download OWASP CRS from ${AMIRA_CRS_URL}"
            rm -rf "$tmp"
            return 1
        fi
        if ! echo "${AMIRA_CRS_SHA256}  ${tmp}/crs.tar.gz" | sha256sum -c --status -; then
            _st_warn "OWASP CRS checksum mismatch (expected ${AMIRA_CRS_SHA256}, got $(sha256sum "${tmp}/crs.tar.gz" | cut -d' ' -f1)) — not installed"
            rm -rf "$tmp"
            return 1
        fi
        mkdir -p "${tmp}/x"
        if ! tar -xzf "${tmp}/crs.tar.gz" -C "${tmp}/x" --strip-components=1 --no-same-owner \
            || [[ ! -d "${tmp}/x/rules" || ! -f "${tmp}/x/crs-setup.conf.example" ]]; then
            _st_warn "OWASP CRS archive could not be unpacked — not installed"
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$AMIRA_CRS_DIR"
        mkdir -p "$AMIRA_CRS_DIR"
        # Only what ModSecurity loads, plus the licence.
        cp -a "${tmp}/x/rules" "${tmp}/x/crs-setup.conf.example" "$AMIRA_CRS_DIR/"
        cp -a "${tmp}/x/LICENSE" "$AMIRA_CRS_DIR/" 2>/dev/null || true
        [[ -d "${tmp}/x/plugins" ]] && cp -a "${tmp}/x/plugins" "$AMIRA_CRS_DIR/"
        echo "$AMIRA_CRS_VERSION" > "${AMIRA_CRS_DIR}/VERSION"
        chown -R root:root "$AMIRA_CRS_DIR"
        rm -rf "$tmp"
        _st_ok "OWASP CRS ${AMIRA_CRS_VERSION} installed in ${AMIRA_CRS_DIR}"
    fi
    if [[ ! -f "${AMIRA_CRS_DIR}/crs-setup.conf" ]]; then
        cp "${AMIRA_CRS_DIR}/crs-setup.conf.example" "${AMIRA_CRS_DIR}/crs-setup.conf"
    fi
}

# Parse a throwaway nginx config that turns ModSecurity on exactly the way
# the panel does (rules at http level, `modsecurity on;` in the site). Proves the module, modsecurity.conf and the CRS load
# together without touching the live configuration.
modsecurity_selftest() {
    local t
    t="$(mktemp -d /tmp/amira-modsec-test.XXXXXX)"
    cat > "${t}/nginx.conf" <<EOF
include /etc/nginx/modules-enabled/*.conf;
pid ${t}/nginx.pid;
error_log ${t}/error.log;
events { worker_connections 16; }
http {
    access_log off;
    modsecurity_rules_file ${AMIRA_MODSEC_CONF};
    server {
        listen 127.0.0.1:65531;
        modsecurity on;
    }
}
EOF
    local rc=0
    nginx -t -q -c "${t}/nginx.conf" >"${t}/out" 2>&1 || rc=$?
    if (( rc != 0 )); then
        _st_warn "ModSecurity self-test failed — enabling the WAF on a domain would break nginx:"
        sed 's/^/        /' "${t}/out" >&2 || true
    fi
    rm -rf "$t"
    return "$rc"
}

install_modsecurity_waf() {
    _st_step "Installing the ModSecurity WAF (nginx module + OWASP CRS ${AMIRA_CRS_VERSION})..."
    command -v nginx >/dev/null 2>&1 || { _st_warn "nginx is not installed — WAF skipped"; return 0; }

    if ! _st_pkg_installed libnginx-mod-http-modsecurity; then
        if ! _st_pkg_available libnginx-mod-http-modsecurity; then
            # Ubuntu 22.04 has libmodsecurity3 but no nginx connector package
            # (it first ships in 24.04, universe).
            _st_warn "libnginx-mod-http-modsecurity is not packaged for this Ubuntu release — WAF not installed."
            _st_warn "Do not enable the WAF on a domain on this server: nginx would refuse the 'modsecurity' directive."
            return 0
        fi
        if ! _st_apt_install libnginx-mod-http-modsecurity; then
            _st_warn "Could not install libnginx-mod-http-modsecurity — WAF not installed"
            return 0
        fi
    fi

    # The connector package ships /etc/nginx/modules-enabled/50-mod-http-modsecurity.conf
    # (load_module only — it enables nothing by itself) and an unused sample
    # site; make sure that sample is never enabled.
    rm -f /etc/nginx/sites-enabled/default-modsecurity.conf

    mkdir -p "$AMIRA_MODSEC_DIR"
    install_owasp_crs || { _st_warn "WAF rules missing — the WAF cannot be enabled until the CRS is installed"; return 0; }

    # Global config: write the panel's fresh-server rendering when there is
    # none yet. A file the panel already rendered (it carries its header) is
    # left alone — it reflects the admin's WAF settings. Anything else is kept
    # as .amira-bak and replaced, since every per-domain toggle points here.
    if [[ ! -f "$AMIRA_MODSEC_CONF" ]]; then
        write_modsecurity_baseline
        _st_info "Wrote ${AMIRA_MODSEC_CONF} (SecRuleEngine Off until the WAF is enabled in the panel)"
    elif ! grep -q "auto-generated by Amira Solo" "$AMIRA_MODSEC_CONF"; then
        cp -a "$AMIRA_MODSEC_CONF" "${AMIRA_MODSEC_CONF}.amira-bak"
        write_modsecurity_baseline
        _st_info "Replaced ${AMIRA_MODSEC_CONF} with the panel's version (old file: ${AMIRA_MODSEC_CONF}.amira-bak)"
    fi

    # SecTmpDir / SecDataDir: under /var/cache (root's), not at fixed names
    # in the world-writable /tmp, where the name can exist already before
    # the root `chown`.
    install -d -o root -g root -m 0755 /var/cache/modsecurity
    install -d -o www-data -g www-data -m 0750 /var/cache/modsecurity/tmp /var/cache/modsecurity/data
    rm -f /etc/tmpfiles.d/amira-modsecurity.conf
    # The old /tmp folders: removed when empty (rmdir never follows a link
    # and never removes anything that is not an empty directory).
    for d in /tmp/modsec_tmp /tmp/modsec_data; do
        [[ -d "$d" && ! -L "$d" ]] && rmdir -- "$d" 2>/dev/null || true
    done
    if [[ -f "$AMIRA_MODSEC_CONF" ]] && grep -q "auto-generated by Amira Solo" "$AMIRA_MODSEC_CONF"; then
        sed -i -e 's#^SecTmpDir /tmp/modsec_tmp$#SecTmpDir /var/cache/modsecurity/tmp#' \
               -e 's#^SecDataDir /tmp/modsec_data$#SecDataDir /var/cache/modsecurity/data#' "$AMIRA_MODSEC_CONF"
    fi

    # Audit log: written by nginx, readable by the panel (amira is in adm).
    touch "$AMIRA_MODSEC_AUDIT_LOG"
    chown www-data:adm "$AMIRA_MODSEC_AUDIT_LOG"
    chmod 0640 "$AMIRA_MODSEC_AUDIT_LOG"
    cat > /etc/logrotate.d/amira-modsecurity <<EOF
${AMIRA_MODSEC_AUDIT_LOG} {
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF

    if modsecurity_selftest; then
        _st_ok "ModSecurity ready (per-domain toggles; not enabled on any site by default)"
    fi

    # The live configuration now loads the module; make sure nginx still
    # accepts it, otherwise take the module back out rather than leave nginx
    # unable to reload.
    if nginx -t >/dev/null 2>&1; then
        if systemctl is-active --quiet nginx; then systemctl reload nginx || true; fi
    else
        local mod_link=/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf mod_target=""
        [[ -L "$mod_link" ]] && mod_target="$(readlink "$mod_link")"
        rm -f "$mod_link"
        if nginx -t >/dev/null 2>&1; then
            _st_warn "nginx -t failed with the ModSecurity module loaded — module unloaded, WAF unavailable"
            if systemctl is-active --quiet nginx; then systemctl reload nginx || true; fi
        else
            # Broken for some other reason: the module is not the culprit.
            [[ -n "$mod_target" ]] && ln -s "$mod_target" "$mod_link"
            _st_warn "nginx -t fails for a reason unrelated to ModSecurity — check 'nginx -t' by hand"
        fi
    fi
}

# ─── Entry point ─────────────────────────────────────────────────────────

install_security_tools() {
    if declare -F print_header >/dev/null; then print_header "Installing Security Tools"; fi
    install_security_scanners || true
    install_modsecurity_waf || true
    return 0
}
