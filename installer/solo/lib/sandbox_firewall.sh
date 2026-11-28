#!/usr/bin/env bash
# Amira Solo — tenant isolation rules in ufw, and the firewall repair run by
# every upgrade. Sourced by lib/setup.sh (install) and upgrade.sh.
#
# Website code runs as the hosting users (uid 5001-65533; vmail is 5000,
# nobody 65534). It must not reach the panel's own services over loopback:
#   3090         the panel API itself (Nginx fronts it on 3080/443)
#   6379         Redis
#   8081         the PowerDNS API
#   11332        the Rspamd milter/proxy
#   11334        the Rspamd controller, which treats every loopback client as
#                its administrator (Bayes training, actions, maps)
#   4190         ManageSieve
#   5432         the panel's own PostgreSQL (sites' databases are on 5433)
#   11333        the Rspamd normal worker (DKIM signing, per-sender limits)
#   12340        Dovecot's quota-status service (Postfix asks it per mail)
#   10000-10999  terminal and code-server sessions (code-server runs without a
#                password behind the panel's proxy)
#
# Port 25 stays reachable. PHP mail() does not use it (it calls the sendmail
# binary, which hands mail to Postfix through postdrop), but Node.js/Python
# apps that send through localhost:25 would break, and on single-owner Solo
# every hosted domain belongs to the same person, so loopback relay gives a
# site nothing the sendmail binary does not. (Amira Pro, multi-tenant, does
# block 25.) PostgreSQL 5433 (the sites' cluster) and MySQL 3306 also stay
# reachable: sites use their own databases, with password authentication.
# SMTP submission on 587/465 stays reachable too. Earlier lists named both,
# but those rules never matched (below); the panel itself tells sites to log
# in on port 587, traffic to the server's own name is loopback traffic too,
# and with port 25 open closing them protects nothing.
#
# The rules go in ufw's before*.rules with -I, ahead of its "accept
# everything on loopback" rule: anywhere later they never match. Until
# 1.28.2 they were in after*.rules and named ufw-user-output — a chain ufw
# creates only after it has loaded that file (and that is called
# ufw6-user-output for IPv6). So loading the file failed at boot and at every
# `ufw reload`, the rules were never in place, and a failed reload makes ufw
# write ENABLED=no: no firewall after the next reboot.
# (Same design as Amira Pro, installer/lib/setup.sh write_sandbox_rules.)

AMIRA_SOLO_SANDBOX_PORTS="3090 6379 8081 11332 11333 11334 4190 5432 12340 10000:10999"
# Lists of earlier releases, for removing their live OUTPUT rules.
AMIRA_SOLO_SANDBOX_OLD_PORTS="3090 6379 8081 11332 465 587 4190 10000:10999"
AMIRA_SOLO_SANDBOX_UIDS="5001-65533"
AMIRA_SOLO_SANDBOX_BEGIN="# BEGIN AMIRA SANDBOX ISOLATION"
AMIRA_SOLO_SANDBOX_END="# END AMIRA SANDBOX ISOLATION"

if ! declare -F log_info >/dev/null 2>&1; then
    log_info()    { echo "[INFO]  $*"; }
fi
if ! declare -F log_success >/dev/null 2>&1; then
    log_success() { echo "[OK]    $*"; }
fi
if ! declare -F log_warn >/dev/null 2>&1; then
    log_warn()    { echo "[WARN]  $*" >&2; }
fi
if ! declare -F log_error >/dev/null 2>&1; then
    log_error()   { echo "[ERROR] $*" >&2; }
fi

# True when <file> holds the isolation block.
sandbox_block_present() {
    [[ -f "$1" ]] && grep -qxF "$AMIRA_SOLO_SANDBOX_BEGIN" "$1"
}

# True when the block of the releases up to 1.28.2 is still in after*.rules:
# with it, every `ufw reload` fails and switches the firewall off at boot.
sandbox_old_block_present() {
    sandbox_block_present /etc/ufw/after.rules || sandbox_block_present /etc/ufw/after6.rules
}

# Remove the isolation block from <file>; everything else stays. A BEGIN
# without its END is left alone (deleting to the end of the file could take
# an admin's own rules with it).
sandbox_strip_block() {
    local file="$1" begins ends
    [[ -f "$file" ]] || return 0
    begins=$(grep -cxF "$AMIRA_SOLO_SANDBOX_BEGIN" "$file" || true)
    ends=$(grep -cxF "$AMIRA_SOLO_SANDBOX_END" "$file" || true)
    [[ "$begins" == 0 && "$ends" == 0 ]] && return 0
    if [[ "$begins" != "$ends" ]]; then
        log_warn "${file}: the AMIRA SANDBOX ISOLATION markers do not pair up — remove that block by hand, then run: ufw reload"
        return 1
    fi
    sed -i "/^${AMIRA_SOLO_SANDBOX_BEGIN}\$/,/^${AMIRA_SOLO_SANDBOX_END}\$/d" "$file"
}

# Write the isolation rules where ufw loads them and they match; take the
# old block out of after*.rules. Idempotent. Does not reload ufw.
write_sandbox_rules() {
    local family file chain port rc=0
    for family in "" 6; do
        sandbox_strip_block "/etc/ufw/after${family}.rules" || rc=1
        file="/etc/ufw/before${family}.rules"
        chain="ufw${family}-before-output"
        [[ -f "$file" ]] || continue
        sandbox_strip_block "$file" || { rc=1; continue; }
        {
            echo "$AMIRA_SOLO_SANDBOX_BEGIN"
            echo "# Hosting users (uid 5001+) must not reach the panel's own services over loopback."
            echo "# Managed by Amira Solo (installer/solo/lib/sandbox_firewall.sh) — rewritten at every upgrade."
            echo "*filter"
            for port in $AMIRA_SOLO_SANDBOX_PORTS; do
                echo "-I ${chain} -o lo -p tcp --dport ${port} -m owner --uid-owner ${AMIRA_SOLO_SANDBOX_UIDS} -j DROP"
            done
            echo "COMMIT"
            echo "$AMIRA_SOLO_SANDBOX_END"
        } >> "$file"
    done
    return "$rc"
}

# Earlier releases also appended the rules to OUTPUT by hand. Behind ufw's
# own chains they never matched, and with ufw off they would close 587/465
# to sites. Remove them; the ones in before*.rules are the real ones.
sandbox_drop_legacy_live_rules() {
    local cmd port i
    for cmd in iptables ip6tables; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        for port in $AMIRA_SOLO_SANDBOX_OLD_PORTS; do
            for i in 1 2 3 4 5; do
                "$cmd" -D OUTPUT -o lo -p tcp --dport "$port" -m owner --uid-owner "$AMIRA_SOLO_SANDBOX_UIDS" -j DROP 2>/dev/null || break
            done
        done
    done
}

ufw_is_active()        { ufw status 2>/dev/null | grep -q "^Status: active"; }
ufw_enabled_at_boot()  { grep -qiE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes' /etc/ufw/ufw.conf 2>/dev/null; }
ufw_ipv6_on()          { ! grep -qiE '^[[:space:]]*IPV6[[:space:]]*=[[:space:]]*"?no' /etc/default/ufw 2>/dev/null; }

# Are the isolation rules in the running firewall, ahead of ufw's loopback
# ACCEPT, for IPv4 and (when ufw handles it) IPv6? Prints what is missing.
sandbox_rules_loaded() {
    local cmd chain port rules accept_line drop_line missing=""
    for cmd in iptables ip6tables; do
        chain=ufw-before-output
        if [[ "$cmd" == ip6tables ]]; then
            ufw_ipv6_on || continue
            chain=ufw6-before-output
        fi
        rules="$("$cmd" -S "$chain" 2>/dev/null)" || rules=""
        accept_line="$(grep -n -- '-o lo -j ACCEPT' <<<"$rules" | head -n1 | cut -d: -f1)"
        for port in $AMIRA_SOLO_SANDBOX_PORTS; do
            drop_line="$(grep -n -- "--dport ${port} .*--uid-owner ${AMIRA_SOLO_SANDBOX_UIDS} -j DROP" <<<"$rules" | head -n1 | cut -d: -f1)"
            if [[ -z "$drop_line" ]] || { [[ -n "$accept_line" ]] && (( drop_line > accept_line )); }; then
                missing+=" ${cmd}:${port}"
            fi
        done
    done
    [[ -z "$missing" ]] && return 0
    echo "${missing# }"
    return 1
}

# Firewall on, on at boot, isolation rules loaded? Says so loudly if not.
sandbox_verify_firewall() {
    local missing ok=0
    if ! ufw_is_active; then
        log_error "FIREWALL CHECK FAILED: ufw is not active — this server has no firewall. Run: ufw --force enable"
        ok=1
    fi
    if ! ufw_enabled_at_boot; then
        log_error "FIREWALL CHECK FAILED: /etc/ufw/ufw.conf does not say ENABLED=yes — the firewall would be off after a reboot. Run: ufw --force enable"
        ok=1
    fi
    if ! missing=$(sandbox_rules_loaded); then
        log_error "FIREWALL CHECK FAILED: tenant isolation rules are not loaded (${missing}) — hosting users can reach the panel's internal services. Check /etc/ufw/before.rules and before6.rules, then run: ufw reload"
        ok=1
    fi
    return "$ok"
}

# The upgrade step. Always returns 0: it never fails an upgrade, it reports.
#   - ufw not installed: nothing to do here.
#   - Rules rewritten into before*.rules, the old block removed.
#   - ufw active: enable (boot flag) + reload + verify.
#   - ufw off with ENABLED=no and the old block: switched off by the failing
#     reload, not by the admin — sshd's port is allowed, ufw is enabled.
#   - ufw off otherwise: the admin's choice; the files are fixed, ufw stays off.
repair_sandbox_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then
        log_info "ufw is not installed — tenant isolation rules not written"
        return 0
    fi
    local had_old_block=0 active=0 written=1 sshp=""
    sandbox_old_block_present && had_old_block=1
    ufw_is_active && active=1

    if ! write_sandbox_rules; then
        written=0
        log_error "FIREWALL CHECK FAILED: the isolation rules could not be rewritten cleanly (see above)"
    fi
    sandbox_drop_legacy_live_rules

    if [[ "$active" == 0 ]]; then
        if [[ "$had_old_block" == 1 ]] && ! ufw_enabled_at_boot; then
            log_warn "The firewall was off because of the old isolation rules in /etc/ufw/after.rules (a failed 'ufw reload' disabled it) — switching it back on"
            # sshd's real port first (no `exit` in awk: see host_firewall_step).
            sshp="$(sshd -T 2>/dev/null | awk '/^port / && !f {print $2; f=1}')" || sshp=""
            [[ "$sshp" =~ ^[0-9]+$ ]] || sshp=22
            ufw allow "${sshp}/tcp" comment "SSH" >/dev/null 2>&1 || true
        else
            log_warn "The firewall (ufw) is off and was not switched off by the old isolation rules — left off. Turn it on in Security → Firewall; the tenant isolation rules load with it."
            return 0
        fi
    fi

    # Also sets ENABLED=yes for servers whose running firewall a failed
    # reload had already marked as disabled.
    ufw --force enable >/dev/null 2>&1 || log_warn "'ufw --force enable' reported an error"
    if ! ufw reload >/dev/null 2>&1; then
        log_error "'ufw reload' failed — run it by hand to see why"
        # A failed reload leaves ENABLED=no: do not leave the firewall off.
        ufw --force enable >/dev/null 2>&1 || true
    fi
    if sandbox_verify_firewall && [[ "$written" == 1 ]]; then
        if [[ "$had_old_block" == 1 ]]; then
            log_success "Firewall repaired: isolation rules moved to /etc/ufw/before.rules, ufw reloads cleanly, on at boot"
        else
            log_success "Firewall active, on at boot, tenant isolation rules loaded"
        fi
    fi
    return 0
}
