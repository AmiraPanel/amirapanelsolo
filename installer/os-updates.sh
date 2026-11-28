#!/usr/bin/env bash
# Amira Pro / Amira Solo — automatic OS updates root helper
# (services::os_updates in both products).
#
# Installed root-owned at /usr/local/lib/amira/os-updates.sh by
# installer/lib/sudoers.sh (Pro) and at /usr/local/lib/amira-solo/ by
# installer/solo/lib/sudoers.sh (Solo). Sudoers grants the panel user exactly
# these verbs and NO other arguments; package names come on stdin and are
# re-validated here, whatever the caller sent:
#
#   refresh    apt-get update (package lists)
#   probe      read-only: running containers, failed systemd units,
#              /run/reboot-required (+ .pkgs)
#   apply      stdin: one package name per line (`name` or `name:arch`, as
#              apt-get -s dist-upgrade printed it). Each must be installed
#              (dpkg status ii). Runs
#                apt-get install --only-upgrade --no-remove <names>
#              with DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l and
#              --force-confdef/--force-confold, so nothing new is installed
#              by name, nothing is removed and no config file is replaced.
#              Before that, the installed version of each package is saved
#              (apt-get download name=version) for a rollback.
#   rollback   stdin: `name=version` lines. Only versions whose .deb is in
#              apt's cache or the helper's own rollback cache are installed
#              (--allow-downgrades --no-remove); nothing is downloaded.
#
# apply/rollback run in a transient systemd unit (systemd-run), outside the
# panel's service: a panel restart or upgrade during the run never kills
# dpkg half-way. The run's output is printed when it ends, followed by
# `exit_code=N`, and appended to /var/log/amira-os-updates.log.
#
# After PHP updates: Pro's lsphp hook (/usr/local/lib/amira/lsphp-reload.sh:
# graceful `systemctl reload lsws` + .lsphp_restart.txt for detached lsphp
# workers) and `systemctl reload phpX.Y-fpm` for Sury/Ubuntu PHP (Solo).
# OpenLiteSpeed is never restarted, only reloaded gracefully.
set -euo pipefail
umask 022
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

STATE_DIR=/var/lib/amira-os-updates
CACHE_DIR=/var/cache/amira-os-updates/rollback
LOG=/var/log/amira-os-updates.log
LOCK=/run/amira-os-updates.lock
MAX_PKGS=500
NAME_RE='^[a-z0-9][a-z0-9+.-]{1,99}(:[a-z0-9]{1,16})?$'
VER_RE='^([0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]{0,127}$'

die() {
    echo "error: $*" >&2
    exit 2
}

[[ $EUID -eq 0 ]] || die "must run as root"

SELF=$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")

apt_env() {
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l APT_LISTCHANGES_FRONTEND=none
}

APT_OPTS=(-q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

installed_version() {
    { dpkg-query -W -f='${db:Status-Abbrev}\t${Version}\n' "$1" 2>/dev/null || true; } | awk -F'\t' '$1 ~ /^ii/ {print $2; exit}'
}

# ── refresh ──────────────────────────────────────────────────────────
do_refresh() {
    local out rc=0
    apt_env
    out=$(apt-get -q -o DPkg::Lock::Timeout=300 -o Acquire::Retries=2 update 2>&1) || rc=$?
    printf '%s\n' "$out" | tail -n 40
    return "$rc"
}

# ── probe (read-only) ────────────────────────────────────────────────
do_probe() {
    local n
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
        if n=$(timeout 20 docker ps -q 2>/dev/null | wc -l); then
            echo "containers_running=${n// /}"
        else
            echo "containers_running=none"
        fi
    else
        echo "containers_running=none"
    fi
    systemctl list-units --state=failed --plain --no-legend --no-pager 2>/dev/null | awk '{print "failed_unit=" $1}' | head -n 100
    if [[ -e /run/reboot-required ]]; then echo "reboot_required=1"; else echo "reboot_required=0"; fi
    if [[ -r /run/reboot-required.pkgs ]]; then
        sort -u /run/reboot-required.pkgs | head -n 200 | sed 's/^/reboot_pkg=/'
    fi
}

# ── reading stdin ────────────────────────────────────────────────────
read_names() {
    local line count=0
    NAMES=()
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ -z $line ]] && continue
        [[ $line =~ $NAME_RE ]] || die "invalid package name: ${line:0:80}"
        count=$((count + 1))
        ((count <= MAX_PKGS)) || die "more than ${MAX_PKGS} packages"
        [[ -n $(installed_version "$line") ]] || die "not installed: ${line}"
        NAMES+=("$line")
    done
    ((${#NAMES[@]} > 0)) || die "no package names on stdin"
}

read_pins() {
    local line name ver count=0
    PINS=()
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ -z $line ]] && continue
        name=${line%%=*}
        ver=${line#*=}
        [[ $line == *=* && $name =~ $NAME_RE && $ver =~ $VER_RE ]] || die "invalid name=version: ${line:0:80}"
        count=$((count + 1))
        ((count <= MAX_PKGS)) || die "more than ${MAX_PKGS} packages"
        PINS+=("${name}=${ver}")
    done
    ((${#PINS[@]} > 0)) || die "no name=version lines on stdin"
}

# The cached .deb of name=version (apt's cache or ours), or nothing.
cached_deb() {
    local name=$1 ver=$2 base arch enc dir f
    base=${name%%:*}
    arch='*'
    [[ $name == *:* ]] && arch=${name#*:}
    enc=${ver//:/%3a}
    for dir in "$CACHE_DIR" /var/cache/apt/archives; do
        for f in "$dir"/"${base}_${enc}_"${arch}.deb "$dir"/"${base}_${enc}_all.deb"; do
            if [[ -f $f && ! -L $f ]]; then
                printf '%s\n' "$f"
                return 0
            fi
        done
    done
    return 1
}

# ── run in a transient unit ──────────────────────────────────────────
run_detached() {
    local verb=$1 plan=$2 status runlog unit rc
    status="${plan}.status"
    runlog="${plan}.log"
    rm -f -- "$status"
    : >"$runlog"
    unit="amira-os-updates-${verb#__}-$(date +%Y%m%d%H%M%S)-$$"
    if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemd-run --quiet --collect --wait --unit="$unit" \
            -p RuntimeMaxSec=7200 -p KillMode=mixed \
            /bin/bash "$SELF" "$verb" "$plan" >/dev/null 2>&1 || true
    else
        /bin/bash "$SELF" "$verb" "$plan" || true
    fi
    rc=1
    [[ -f $status ]] && rc=$(<"$status")
    [[ $rc =~ ^[0-9]+$ ]] || rc=1
    tail -c 65536 "$runlog"
    cat "$runlog" >>"$LOG" 2>/dev/null || true
    rm -f -- "$runlog" "$plan" "$status"
    echo "exit_code=${rc}"
    return "$rc"
}

new_plan() {
    install -d -o root -g root -m 0700 "$STATE_DIR"
    mktemp "${STATE_DIR}/plan.XXXXXXXX"
}

do_apply() {
    read_names
    local plan
    plan=$(new_plan)
    printf '%s\n' "${NAMES[@]}" >"$plan"
    run_detached __apply "$plan"
}

do_rollback() {
    read_pins
    local plan pin f
    plan=$(new_plan)
    for pin in "${PINS[@]}"; do
        if f=$(cached_deb "${pin%%=*}" "${pin#*=}"); then
            printf '%s\n' "$f" >>"$plan"
            echo "found=${pin}"
        else
            echo "missing=${pin}"
        fi
    done
    if [[ ! -s $plan ]]; then
        rm -f -- "$plan"
        echo "exit_code=3"
        return 3
    fi
    run_detached __rollback "$plan"
}

# What to reload after the packages changed (names from the plan).
post_reload() {
    local n lsphp=0 ols=0 v
    declare -A fpm=()
    for n in "$@"; do
        n=${n##*/}
        n=${n%%_*}
        n=${n%%:*}
        case $n in
            lsphp*) lsphp=1 ;;
            ols-*) ols=1 ;;
        esac
        if [[ $n =~ ^php([0-9]+\.[0-9]+)(-|$) ]]; then
            fpm[${BASH_REMATCH[1]}]=1
        fi
    done
    if ((lsphp)) && [[ -x /usr/local/lib/amira/lsphp-reload.sh ]]; then
        echo "post: lsphp-reload.sh (graceful OpenLiteSpeed reload, lsphp workers replaced)"
        /usr/local/lib/amira/lsphp-reload.sh || echo "post: lsphp-reload.sh failed"
    fi
    if ((ols)) && systemctl is-active --quiet lsws 2>/dev/null; then
        echo "post: systemctl reload lsws (graceful)"
        systemctl reload lsws || echo "post: lsws reload failed"
    fi
    for v in "${!fpm[@]}"; do
        if systemctl is-active --quiet "php${v}-fpm" 2>/dev/null; then
            echo "post: systemctl reload php${v}-fpm"
            systemctl reload "php${v}-fpm" || echo "post: php${v}-fpm reload failed"
        fi
    done
}

inner_common() {
    local plan=$1
    [[ $plan == "$STATE_DIR"/plan.* && -f $plan && ! -L $plan ]] || die "bad plan file"
    exec >>"${plan}.log" 2>&1
    exec 9>"$LOCK"
    if ! flock -w 600 9; then
        echo "another update run holds the lock"
        echo 75 >"${plan}.status"
        exit 75
    fi
    apt_env
}

inner_apply() {
    local plan=$1 n v rc
    inner_common "$plan"
    mapfile -t NAMES <"$plan"
    for n in "${NAMES[@]}"; do
        [[ $n =~ $NAME_RE ]] || { echo "bad name in plan"; echo 2 >"${plan}.status"; exit 2; }
    done
    echo "== $(date -u +%FT%TZ) apply: ${NAMES[*]}"
    # Keep the installed versions for a rollback (best effort).
    install -d -o root -g root -m 0755 "$CACHE_DIR"
    find "$CACHE_DIR" -maxdepth 1 -name '*.deb' -mtime +14 -delete 2>/dev/null || true
    for n in "${NAMES[@]}"; do
        v=$(installed_version "$n")
        [[ -n $v && $v =~ $VER_RE ]] || continue
        cached_deb "$n" "$v" >/dev/null && continue
        (cd "$CACHE_DIR" && timeout 120 apt-get -q -o Acquire::Retries=1 download "${n}=${v}" >/dev/null 2>&1) \
            || echo "note: the installed ${n} ${v} could not be saved for a rollback"
    done
    rc=0
    apt-get "${APT_OPTS[@]}" --only-upgrade --no-remove install "${NAMES[@]}" || rc=$?
    post_reload "${NAMES[@]}"
    echo "== $(date -u +%FT%TZ) apply finished: exit ${rc}"
    echo "$rc" >"${plan}.status"
}

inner_rollback() {
    local plan=$1 f rc
    inner_common "$plan"
    mapfile -t FILES <"$plan"
    for f in "${FILES[@]}"; do
        [[ ($f == "$CACHE_DIR"/*.deb || $f == /var/cache/apt/archives/*.deb) && $f != *..* && -f $f && ! -L $f ]] \
            || { echo "bad file in plan"; echo 2 >"${plan}.status"; exit 2; }
    done
    echo "== $(date -u +%FT%TZ) rollback: ${FILES[*]##*/}"
    rc=0
    apt-get "${APT_OPTS[@]}" --allow-downgrades --no-remove install "${FILES[@]}" || rc=$?
    post_reload "${FILES[@]}"
    echo "== $(date -u +%FT%TZ) rollback finished: exit ${rc}"
    echo "$rc" >"${plan}.status"
}

main() {
    case "${1:-}:$#" in
        refresh:1) do_refresh ;;
        probe:1) do_probe ;;
        apply:1) do_apply ;;
        rollback:1) do_rollback ;;
        __apply:2) inner_apply "$2" ;;
        __rollback:2) inner_rollback "$2" ;;
        *) die "usage: $0 refresh|probe|apply|rollback (names on stdin)" ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
