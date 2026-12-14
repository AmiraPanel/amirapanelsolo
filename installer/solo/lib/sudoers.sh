#!/usr/bin/env bash
# Amira Solo — sudoers + root helper installation (single source of truth).
#
# Sourced by BOTH installer/solo/lib/setup.sh (fresh install) and
# installer/solo/upgrade.sh (every upgrade), so a box that upgrades never keeps
# running last release's sudoers rules or last release's root helper scripts
# while running this release's binary. `install_amira_sudoers` is idempotent:
# it rewrites both artefacts from scratch, validates the sudoers file with
# `visudo -cf` BEFORE it replaces the live one, and leaves the previous file in
# place if the new one does not parse.
#
# Root-executed helper scripts live in /usr/local/lib/amira-solo (root:root),
# never under ${AMIRA_HOME} (/opt/amira-solo): common.sh `create_directories()`
# runs `chown -R amira:amira /opt/amira-solo`, so `amira` can unlink and
# replace anything in that tree. A script the caller can rewrite is not a
# privilege boundary, and a sudoers rule naming such a script as its *program*
# is equivalent to NOPASSWD: ALL.
#
# Verified by scripts/check-solo-sudo-shapes.sh.

# Standalone-safe logging: upgrade.sh does not source lib/common.sh.
if ! declare -F log_step >/dev/null 2>&1; then
    log_step()    { echo "[STEP]  $*"; }
fi
if ! declare -F log_success >/dev/null 2>&1; then
    log_success() { echo "[OK]    $*"; }
fi
if ! declare -F log_error >/dev/null 2>&1; then
    log_error()   { echo "[ERROR] $*" >&2; }
fi
if ! declare -F log_warn >/dev/null 2>&1; then
    log_warn()    { echo "[WARN]  $*" >&2; }
fi

# Root-owned directory for every helper script a sudoers rule names as its
# program. Deliberately NOT under /opt/amira-solo (amira-owned).
AMIRA_SUDO_HELPER_DIR="/usr/local/lib/amira-solo"

# Runas GROUP for the `sudo -u <hosting user>` grant.
#
# sudoers does NOT pattern-match Runas user names — only hosts, commands and
# command arguments are globbed — so "any usr_*" cannot be spelled as a user
# pattern. It CAN be spelled as a group: `(%amira-hosting)` authorises `-u` for
# every member of this group. Hosting accounts join it at creation time
# (services::system_user::create_system_user, installer usr_admin creation) and
# `ensure_amira_hosting_group` backfills any that predate this change.
AMIRA_HOSTING_GROUP="amira-hosting"

# Create the hosting Runas group and make every existing usr_* account a
# member. Idempotent; safe to call on every install and every upgrade.
ensure_amira_hosting_group() {
    if ! getent group "$AMIRA_HOSTING_GROUP" >/dev/null 2>&1; then
        groupadd -r "$AMIRA_HOSTING_GROUP"
        log_success "Created Runas group '${AMIRA_HOSTING_GROUP}'"
    fi

    # Backfill: every managed hosting account must be a member, otherwise the
    # `(%amira-hosting)` grant does not apply to it and `sudo -u <user>` is
    # denied exactly the way the broken pattern rule denied everything.
    # Only real hosting accounts (usr_* name, uid and gid in
    # 1000-65533, home /home/<name>; account-user.sh itself needs 5001+);
    # anything else found in the group (root, a system user, a usr_* name
    # with a low uid) is removed: the grant is for hosting accounts only.
    local user uid gid home member
    while IFS=: read -r user _ uid gid _ home _; do
        [[ "$user" =~ ^usr_[a-z0-9_]{1,28}$ ]] || continue
        [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]] || continue
        (( uid >= 1000 && uid <= 65533 && gid >= 1000 && gid <= 65533 )) || continue
        [[ "$home" == "/home/$user" ]] || continue
        if ! id -nG "$user" 2>/dev/null | tr ' ' '\n' | grep -qx "$AMIRA_HOSTING_GROUP"; then
            usermod -aG "$AMIRA_HOSTING_GROUP" "$user" \
                && log_success "Added '${user}' to '${AMIRA_HOSTING_GROUP}'"
        fi
    done < <(getent passwd)
    for member in $(getent group "$AMIRA_HOSTING_GROUP" | cut -d: -f4 | tr ',' ' '); do
        IFS=: read -r _ _ uid gid _ home _ < <(getent passwd "$member" || true)
        if ! [[ "$member" =~ ^usr_[a-z0-9_]{1,28}$ && "${uid:-0}" =~ ^[0-9]+$ && "${gid:-0}" =~ ^[0-9]+$ ]] \
            || (( uid < 1000 || uid > 65533 || gid < 1000 || gid > 65533 )) || [[ "$home" != "/home/$member" ]]; then
            gpasswd -d "$member" "$AMIRA_HOSTING_GROUP" >/dev/null 2>&1 \
                && log_warn "Removed '${member}' from '${AMIRA_HOSTING_GROUP}': not a hosting account"
        fi
    done
    # No account may have the group as its primary group either.
    local hgid
    hgid="$(getent group "$AMIRA_HOSTING_GROUP" | cut -d: -f3)"
    while IFS=: read -r user _ uid gid _; do
        [[ -n "$hgid" && "$gid" == "$hgid" ]] && log_warn "'${user}' has ${AMIRA_HOSTING_GROUP} as primary group; fix it by hand"
    done < <(getent passwd)
    return 0
}

# Path of this library, so install_amira_sudoers can stash a root-owned copy
# for upgrades that run from a release tarball without the installer tree.
_AMIRA_SUDOERS_LIB_SELF="${BASH_SOURCE[0]}"

# /usr/local/lib/amira-solo/docker-compose-up.sh — the only way the panel runs
# `docker compose` as root (sudoers: `amira ALL=(root) NOPASSWD:
# /usr/local/lib/amira-solo/docker-compose-up.sh *`). Written atomically; a
# copy that does not parse is never installed.
install_solo_compose_up_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/docker-compose-up.sh" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.docker-compose-up.XXXXXX")"
    solo_compose_up_script > "$tmp"
    if ! bash -n "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
    if [[ ! -x /usr/bin/jq ]]; then
        log_warn "jq is missing — Docker Compose deploys will be refused until it is installed (apt-get install jq)"
    fi
    # The pinned bind sources of Compose stacks are
    # mounted again at boot, before Docker starts their containers.
    local unit=/etc/systemd/system/amira-solo-compose-binds.service
    cat > "${unit}.tmp" <<'UNIT'
[Unit]
Description=Amira Solo: pin the bind-mounted folders of Docker containers and Compose stacks again
Before=docker.service
After=local-fs.target

[Service]
Type=oneshot
# Once per boot: a later docker.service start (a Docker package update,
# say) does not run it again on a live host.
RemainAfterExit=yes
ExecStart=/usr/local/lib/amira-solo/docker-compose-up.sh repin

[Install]
WantedBy=multi-user.target docker.service
UNIT
    mv -f "${unit}.tmp" "$unit"
    chmod 0644 "$unit"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable amira-solo-compose-binds.service >/dev/null 2>&1 || true
    fi
}

# /usr/local/lib/amira-solo/account-user.sh — the only way the panel creates,
# changes and removes hosting accounts' Linux users (sudoers: `amira ALL=(root)
# NOPASSWD: /usr/local/lib/amira-solo/account-user.sh *`). Replaces the bare
# `useradd *`, `userdel *`, `usermod *`, `groupadd *` and `setquota *` grants,
# any of which was root (`usermod -o -u 0 …`, `usermod -aG sudo amira`,
# `userdel -r root`).
install_solo_account_user_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/account-user.sh" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.account-user.XXXXXX")"
    solo_account_user_script > "$tmp"
    if ! bash -n "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

# /usr/local/lib/amira-solo/docker-guard.sh — the docker verbs the panel runs
# as root, each with exactly the arguments the panel emits (sudoers:
# `docker-guard.sh *`, and the deadline-bound builds under `timeout -k 10 600`).
# The direct `docker start amira_*`-style rules let a second container, volume
# or image be appended (sudo joins the arguments), and a `*` inside a build
# tag let options such as `--secret src=/etc/shadow` in. sudoers regexes
# fixed that only on sudo >= 1.9.10 (not Ubuntu 22.04). `create`/`run` stay
# in docker-run.sh, `compose` in docker-compose-up.sh.
install_solo_docker_guard_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/docker-guard.sh" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.docker-guard.XXXXXX")"
    solo_docker_guard_script > "$tmp"
    if ! bash -n "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

solo_docker_guard_script() {
    cat <<'DOCKER_GUARD_EOF'
#!/usr/bin/env bash
# Amira Solo — the docker verbs the panel runs as root, one shape each.
# Generated by installer/solo/lib/sudoers.sh (solo_docker_guard_script); edit
# it there, not here. Mirrors services::docker::DOCKER_GUARD callers.
#
#   start|stop|restart|check-mounts <amira_*>
#   legacy-norestart                 (no Docker restart policy on host-bind containers)
#   pinned <amira_*>                 (pinned | unpinned | none: its host binds)
#   image-exists <image>             (yes | no)
#   builders-sweep                   (throwaway builders no live helper owns)
#   states                           (name and state of every amira_ container)
#   rm -f <amira_*>                  rmi -f <amira_built_amira_*[:tag]>
#   rmi-account <8 hex>              (a deleted account's amira_<id8>/* and amira-mcp-<id8>-* images)
#   update --memory=<n>m --memory-swap=<n>m --cpus=<x> <amira_*>
#   volume rm <amira_*|amira-vol-*>  volume ls --quiet --filter=name=<prefix>
#   inspect -f {{.State.Running}}|{{.State.Status}}|{{.Config.User}} <amira_*>
#   handover <amira_*> [--all]       (its pinned host folders' objects the account
#                                    does not own become the account's)
#   logs --tail <n> <amira_*>        stats --no-stream --format {{json .}} <amira_*>
#   pull <image reference>
#   build -t <amira_built_amira_*:tag> -f <file> <context>   (/tmp/amira-docker-build-*)
#   build --network=none|default -t <amira-mcp-*:tag> /tmp/amira-mcp-docker-<uuid>
#   build --network=none|default -t <amira_<hex>/name:tag> /tmp/amira_docker_build_<uuid>
#
# Exit 64 = refused.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DOCKER=/usr/bin/docker
DRYRUN=0
if [ "${AMIRA_DOCKER_GUARD_DRYRUN:-0}" = 1 ]; then
    [ "$(id -u)" -ne 0 ] || { echo "amira-docker-guard: dry run is not available to root" >&2; exit 64; }
    DRYRUN=1
fi

die() {
    printf 'amira-docker-guard: %s\n' "$*" >&2
    exit 64
}

run() {
    if [ "$DRYRUN" = 1 ]; then
        printf 'RUN docker'
        printf ' %q' "$@"
        printf '\n'
        exit 0
    fi
    exec "$DOCKER" "$@"
}

NAME_RE='^amira_[A-Za-z0-9][A-Za-z0-9_.-]*$'
PART_RE='[A-Za-z0-9_][A-Za-z0-9_.-]*'

container() { [[ "$1" =~ $NAME_RE ]] || die "not a panel container: $1"; }

# ── Pinned host folders of single containers. docker-run.sh pins every
# host bind of a container
# (/var/lib/amira-solo/container-binds/<name>/<key>, record: tenant, then
# key, kind, device:inode, source) and gives dockerd the staging path. Every
# start and restart pins them AGAIN right before dockerd runs — the same
# descriptor walk (bind-pin.py) — so nothing dockerd resolves can have been
# swapped since; after the start, the container's mounts are compared with
# the pins. A container whose host binds are not pinned (created before this
# release) is not started: rebuild it (the panel says so).
CBINDS_BASE=/var/lib/amira-solo/container-binds
BIND_PIN_PY=/usr/local/lib/amira-solo/bind-pin.py
# The one build frontend (BUILDKIT_SYNTAX).
BUILD_FRONTEND=docker/dockerfile:1
BX_DOCKER="$DOCKER"
# Every build by a hosting account runs in a THROWAWAY docker-container
# buildx builder. A docker-container builder cannot see the local image
# store at all, so FROM, COPY --from and RUN --mount from= take registry
# images only (the default builder's fetched Dockerfile frontend, needed
# for custom `# syntax=` frontends, does not apply --pull to local images).
# --no-cache and a builder per build: no layer or cache-mount reuse between
# builds or accounts.
# The builder is removed on EXIT and on
# TERM, INT, HUP and PIPE, whoever got the signal (this helper, or the sudo /
# timeout above it: they pass it on), also while the build runs (it runs in
# the background and `wait` is interrupted); the removal runs in a session
# of its own (a group KILL from `timeout -k` does not reach it) under its own
# deadline, with further signals ignored. Each builder has an owner file
# (this helper's PID and start time); bx_sweep removes every builder whose
# owner is gone, at the start of every build and from the panel.
BUILDKIT_IMAGE=moby/buildkit:v0.35.0
BUILD_MEMORY=2g
BUILD_CPU_QUOTA=200000
BX_OWNERS=/run/amira-solo-builders
BX_INSTANCES=/root/.docker/buildx/instances
# Last resort only: longer than any build deadline (60 minutes) plus margin.
BX_MAX_AGE=7200
BX_BUILDERS=()
BX_BUILD_PID=""
bx() { env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" "$@"; }
# A process's start time (clock ticks after boot), "" when it is gone.
bx_proc_start() {
    local st
    st="$(cat "/proc/$1/stat" 2>/dev/null)" || return 0
    st="${st##*) }"
    # shellcheck disable=SC2086
    set -- $st
    printf '%s' "${20:-}"
}
# Whether a live helper owns the builder (its owner file names a process
# that still runs with the same start time, and is younger than the limit).
bx_owned() {
    local f="$BX_OWNERS/$1" pid st
    [ -f "$f" ] || return 1
    [ $(( $(date +%s) - $(stat -c %Y -- "$f") )) -le "$BX_MAX_AGE" ] || return 1
    read -r pid st < "$f" || return 1
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    [ -n "$st" ] && [ "$(bx_proc_start "$pid")" = "$st" ]
}
# Remove one builder, its container and its _state volume: each step in a
# session of its own, under its own deadline.
bx_remove_one() {
    local n="$1"
    setsid -w timeout -k 5 30 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx rm -f "$n" >/dev/null 2>&1 || true
    setsid -w timeout -k 5 20 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" rm -f -- "buildx_buildkit_${n}0" >/dev/null 2>&1 || true
    setsid -w timeout -k 5 20 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" volume rm -f -- "buildx_buildkit_${n}0_state" >/dev/null 2>&1 || true
    rm -f -- "$BX_OWNERS/$n"
}
bx_cleanup() {
    trap '' TERM INT HUP PIPE
    local b
    for b in "${BX_BUILDERS[@]}"; do
        bx_remove_one "$b"
    done
    BX_BUILDERS=()
}
bx_on_signal() {
    trap '' TERM INT HUP PIPE
    # The build's `timeout` passes it to the build.
    [ -z "$BX_BUILD_PID" ] || kill -TERM "$BX_BUILD_PID" 2>/dev/null || true
    bx_cleanup
    exit 143
}
# Every amira-bld-* builder, container and volume no live helper owns.
bx_sweep() {
    local f n c v
    for f in "$BX_INSTANCES"/amira-bld-*; do
        [ -f "$f" ] || continue
        n="${f##*/}"
        [[ "$n" =~ ^amira-bld-[0-9a-f]{16}$ ]] || continue
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED builder %s\n' "$n"
    done
    while IFS= read -r c; do
        [[ "$c" =~ ^buildx_buildkit_(amira-bld-[0-9a-f]{16})0$ ]] || continue
        n="${BASH_REMATCH[1]}"
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED container %s\n' "$c"
    done < <(bx ps -a --filter "name=^buildx_buildkit_amira-bld-" --format '{{.Names}}' 2>/dev/null)
    while IFS= read -r v; do
        [[ "$v" =~ ^buildx_buildkit_(amira-bld-[0-9a-f]{16})0_state$ ]] || continue
        n="${BASH_REMATCH[1]}"
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED volume %s\n' "$v"
    done < <(bx volume ls --filter "name=^buildx_buildkit_amira-bld-" --format '{{.Name}}' 2>/dev/null)
    for f in "$BX_OWNERS"/amira-bld-*; do
        [ -f "$f" ] || continue
        bx_owned "${f##*/}" || rm -f -- "$f"
    done
}
# isolated_build <deadline s> <tag> <account id> <buildx build args...>
# (the context tar on stdin; the build's output on stdout). Everything from
# the builder's creation to its removal stays inside the deadline.
isolated_build() {
    local deadline="$1" tag="$2" acct="$3" b rc=0 old new log end left boot
    shift 3
    end=$(( $(date +%s) + deadline ))
    trap 'bx_on_signal' TERM INT HUP PIPE
    bx_sweep >&2
    b="amira-bld-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    install -d -o root -g root -m 0700 "$BX_OWNERS" 2>/dev/null || mkdir -p -- "$BX_OWNERS"
    # Complete before it has its name: written under a name the sweep never
    # matches, then renamed into place, before the builder exists (a sweep
    # never sees an empty owner file).
    printf '%s %s\n' "$$" "$(bx_proc_start "$$")" > "$BX_OWNERS/.$b.new"
    mv -f -- "$BX_OWNERS/.$b.new" "$BX_OWNERS/$b"
    BX_BUILDERS+=("$b")
    old="$(bx image inspect -f '{{.Id}}' -- "$tag" 2>/dev/null || true)"
    if ! timeout -k 5 30 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx create \
        --name "$b" --driver docker-container --driver-opt "image=$BUILDKIT_IMAGE" \
        --driver-opt "memory=$BUILD_MEMORY" --driver-opt "memory-swap=$BUILD_MEMORY" \
        --driver-opt "cpu-quota=$BUILD_CPU_QUOTA" --driver-opt cpu-period=100000 \
        --driver-opt restart-policy=no >/dev/null; then
        bx_cleanup
        printf 'amira: the build could not be prepared (docker buildx create failed)\n' >&2
        return 1
    fi
    # The builder starts within two minutes
    # (its image is fetched then, when the upgrade could not), or the build
    # fails with that reason instead of hanging.
    left=$(( end - $(date +%s) )); boot=120
    [ "$left" -ge "$boot" ] || boot="$left"
    [ "$boot" -gt 0 ] || boot=1
    if ! timeout -k 5 "$boot" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx inspect \
        --builder "$b" --bootstrap >/dev/null 2>&1; then
        bx_cleanup
        printf 'amira: the build container (%s) did not start within %s s: its image could not be fetched from Docker Hub, or Docker is busy; try again later\n' "$BUILDKIT_IMAGE" "$boot" >&2
        return 1
    fi
    left=$(( end - $(date +%s) ))
    [ "$left" -gt 0 ] || left=1
    log="$(mktemp)"
    # In the background, so a signal to this helper interrupts `wait` and
    # the trap runs at once; $! is the build's own `timeout` (its process
    # group is its own: a group signal from above does not reach it, the
    # trap passes it on). The context keeps coming from our stdin (fd 7);
    # the output is shown when the build has ended.
    exec 7<&0
    timeout -k 10 "$left" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx build \
        --builder "$b" --progress=plain --pull --no-cache \
        --build-arg "BUILDKIT_SYNTAX=$BUILD_FRONTEND" --build-arg "BUILDKIT_CACHE_MOUNT_NS=amira-$acct" \
        "$@" --load -t "$tag" - <&7 > "$log" 2>&1 &
    BX_BUILD_PID=$!
    exec 7<&-
    wait "$BX_BUILD_PID" || rc=$?
    BX_BUILD_PID=""
    cat -- "$log"
    if [ "$rc" != 0 ] && grep -qE 'failed to do request|dial tcp|lookup registry|i/o timeout' "$log"; then
        printf 'amira: the build could not reach the image registry: builds by hosting accounts fetch the Dockerfile frontend, the builder and every base image from a registry (Docker Hub) each time\n' >&2
    fi
    rm -f -- "$log"
    bx_cleanup
    trap 'bx_on_signal' TERM INT HUP PIPE
    # The image this build replaced, if nothing else uses or names it.
    if [ "$rc" = 0 ] && [ -n "$old" ]; then
        new="$(bx image inspect -f '{{.Id}}' -- "$tag" 2>/dev/null || true)"
        if [ -n "$new" ] && [ "$new" != "$old" ] && [ -z "$(bx image inspect -f '{{join .RepoTags ""}}' -- "$old" 2>/dev/null)" ]; then
            bx image rm -- "$old" >/dev/null 2>&1 || true
        fi
    fi
    return "$rc"
}
if [ "$DRYRUN" = 1 ]; then
    CBINDS_BASE="${AMIRA_DOCKER_GUARD_TEST_CBINDS:-/nonexistent}"
    BIND_PIN_PY="${AMIRA_BIND_PIN_PY:-$BIND_PIN_PY}"
fi

# The bind sources Docker has for the container, one per line.
bind_sources() { # <name>
    if [ "$DRYRUN" = 1 ]; then
        [ -z "${AMIRA_DOCKER_GUARD_TEST_MOUNTS:-}" ] || printf '%s\n' "$AMIRA_DOCKER_GUARD_TEST_MOUNTS"
        return 0
    fi
    "$DOCKER" inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$1"
}

# A container created before pinning that ran as another user
# than its account (root, or the image's own user) wrote files the account
# does not own into its host folders; converted, it runs as the account and
# cannot write them (seen: SQLite "attempt to write a readonly database").
# After the conversion's create, the panel hands them to the account: for
# each pinned host folder in the container's record, bind-pin.py handover
# (the pin's descriptor walk from the home, the pinned object only, never
# the home itself; below it fchown by descriptor, no link followed, one
# filesystem, hard-linked files and anything that is not a folder or a
# regular file left as it is). One deadline for the whole call
# (HANDOVER_SECS, shorter than the panel's wait for this helper), each
# folder getting what is left of it, and at most HANDOVER_MAX entries per
# folder (--all, for an administrator at a root shell: HANDOVER_ALL_MAX
# and HANDOVER_ALL_SECS). The record of pins is read under its lock, which
# is released before the walk: each folder is checked against the pinned
# object itself. The changed entries and their previous owners go to a
# root-only record in HANDOVER_DIR (the newest HANDOVER_KEEP per container
# are kept; one with no entry is removed). Prints `folder<TAB><result><TAB>
# <source>` per folder (also for one the deadline left untouched) and
# `record<TAB><file>`; exit 0 when every folder is done, 2 when not.
HANDOVER_DIR=/var/lib/amira-solo/handover
HANDOVER_SECS=240
HANDOVER_MAX=100000
HANDOVER_ALL_SECS=3000
HANDOVER_ALL_MAX=5000000
HANDOVER_KEEP=5
# The panel's own user (the panel never asks for --all).
HANDOVER_PANEL_USER=amira
# The records of <name> other than the newest HANDOVER_KEEP are removed.
prune_handover_records() { # <name> [<record to keep>]
    local f base keep=() i
    for f in "$HANDOVER_DIR/$1-"*.tsv; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        [ "$f" != "${2:-}" ] || continue
        base="${f#"$HANDOVER_DIR/$1-"}"
        [[ "$base" =~ ^[0-9]{8}T[0-9]{6}Z-[0-9]+\.tsv$ ]] || continue
        keep+=("$f")
    done
    # The record just written is always kept and counts as one of them.
    local k="$HANDOVER_KEEP"
    [ -z "${2:-}" ] || [ ! -e "$2" ] || k=$(( k - 1 ))
    [ "${#keep[@]}" -gt "$k" ] || return 0
    mapfile -t keep < <(printf '%s\n' "${keep[@]}" | sort)
    for (( i = 0; i < ${#keep[@]} - k; i++ )); do
        rm -f -- "${keep[$i]}"
    done
}
handover_container() { # <name> [--all]
    local name="$1" max="$HANDOVER_MAX" secs="$HANDOVER_SECS" rec tenant pwline r_uid r_gid r_home key kind devino psrc out rc list status=0 end left line rest lines=()
    if [ "${2:-}" = --all ]; then
        # For an administrator only: never on the panel's behalf.
        [ "${SUDO_USER:-}" != "$HANDOVER_PANEL_USER" ] || die "handover --all is run by an administrator as root, not by the panel"
        max="$HANDOVER_ALL_MAX"; secs="$HANDOVER_ALL_SECS"
    fi
    if [ "$DRYRUN" = 1 ]; then
        printf 'HANDOVER %s %s %s\n' "$name" "$max" "$secs"
        exit 0
    fi
    end=$(( $(date +%s) + secs ))
    rec="$CBINDS_BASE/$name/record"
    [ -f "$rec" ] && [ ! -L "$rec" ] || die "$name has no pinned host folders"
    tenant="$(head -n 1 -- "$rec" | awk -F'\t' '$1 == "tenant" {print $2}')"
    [[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || die "the pin record of $name names no tenant"
    pwline="$(getent passwd "$tenant")" || die "no such system user: $tenant"
    IFS=: read -r _ _ r_uid r_gid _ r_home _ <<<"$pwline"
    [[ "$r_uid" =~ ^[0-9]+$ ]] && [ "$r_uid" -ge 5001 ] && [ "$r_uid" -le 65533 ] || die "$tenant is not a hosting account"
    [[ "$r_gid" =~ ^[0-9]+$ ]] && [ "$r_gid" -ge 1 ] || die "$tenant has no group"
    [ "$(realpath -e -- "$r_home" 2>/dev/null)" = "$r_home" ] || die "the home of $tenant is not canonical"
    # The record, read whole while no re-pin writes it; the lock is not
    # held during the walk.
    exec 9>"$CBINDS_BASE/$name/.record.lock"
    flock -w 60 9 || die "the pin record of $name is busy; try again"
    mapfile -t lines < "$rec" || die "the pin record of $name could not be read"
    exec 9>&-
    install -d -o root -g root -m 0700 "$HANDOVER_DIR" || die "cannot make $HANDOVER_DIR"
    list="$HANDOVER_DIR/$name-$(date -u +%Y%m%dT%H%M%SZ)-$$.tsv"
    for line in "${lines[@]}"; do
        # <key> TAB <kind> TAB <dev:ino> TAB <source> (split in the shell:
        # nothing here depends on a temporary file).
        key="${line%%$'\t'*}"; rest="${line#*$'\t'}"
        kind="${rest%%$'\t'*}"; rest="${rest#*$'\t'}"
        devino="${rest%%$'\t'*}"; psrc="${rest#*$'\t'}"
        [[ "$key" =~ ^[0-9a-f]{16}$ ]] || continue
        left=$(( end - $(date +%s) ))
        if [ "$left" -le 0 ]; then
            printf 'folder\tincomplete-deadline not started\t%s\n' "$psrc"
            status=2
            continue
        fi
        rc=0
        # The walk ends itself at its deadline; `timeout` is the backstop.
        out="$(timeout -k 5 $(( left + 10 )) python3 -I "$BIND_PIN_PY" handover "$psrc" "$r_home" "$r_uid" "$r_gid" "$devino" "$list" "$max" "$left" 2>&1)" || rc=$?
        out="${out//$'\n'/ }"
        out="${out//$'\t'/ }"
        case "$rc" in
            0) printf 'folder\t%s\t%s\n' "$out" "$psrc" ;;
            2) printf 'folder\t%s\t%s\n' "$out" "$psrc"; status=2 ;;
            124|137) printf 'folder\tincomplete-deadline stopped %s\t%s\n' "$out" "$psrc"; status=2 ;;
            *) printf 'folder\trefused: %s\t%s\n' "$out" "$psrc"; status=2 ;;
        esac
    done
    if [ -f "$list" ] && [ ! -s "$list" ]; then
        rm -f -- "$list"
    fi
    [ ! -e "$list" ] || printf 'record\t%s\n' "$list"
    prune_handover_records "$name" "$list"
    exit "$status"
}

# Pin every host folder of <name> again; refuse an unpinned one.
repin_container() { # <name>
    local name="$1" src rec tenant pwline r_uid r_home key kind devino psrc out pinned=0 tmp
    while IFS= read -r src; do
        [ -n "$src" ] || continue
        if [[ "$src" == "$CBINDS_BASE/$name/"* ]]; then
            pinned=1
        else
            die "unpinned: the container $name was created before its host folders were pinned ($src); rebuild it to start it again"
        fi
    done < <(bind_sources "$name")
    [ "$pinned" = 1 ] || return 0
    rec="$CBINDS_BASE/$name/record"
    [ -f "$rec" ] && [ ! -L "$rec" ] || die "the pins of $name have no record; rebuild the container"
    tenant="$(head -n 1 -- "$rec" | awk -F'\t' '$1 == "tenant" {print $2}')"
    [[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || die "the pin record of $name names no tenant"
    if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_DOCKER_GUARD_FAKE_PASSWD:-}" ]; then
        pwline="$AMIRA_DOCKER_GUARD_FAKE_PASSWD"
    else
        pwline="$(getent passwd "$tenant")" || die "no such system user: $tenant"
    fi
    IFS=: read -r _ _ r_uid _ _ r_home _ <<<"$pwline"
    [[ "$r_uid" =~ ^[0-9]+$ ]] && [ "$r_uid" -ge 5001 ] && [ "$r_uid" -le 65533 ] || die "$tenant is not a hosting account"
    [ "$(realpath -e -- "$r_home" 2>/dev/null)" = "$r_home" ] || die "the home of $tenant is not canonical"
    # One re-pin of this container at a time, and the record replaced in
    # one step.
    exec 9>"$CBINDS_BASE/$name/.record.lock"
    flock 9
    tmp="$(mktemp "$CBINDS_BASE/$name/.record.XXXXXX")"
    head -n 1 -- "$rec" > "$tmp"
    while IFS=$'\t' read -r key kind devino psrc; do
        [[ "$key" =~ ^[0-9a-f]{16}$ ]] || continue
        out="$(python3 -I "$BIND_PIN_PY" pin "$psrc" "$r_home" "$CBINDS_BASE/$name/$key" "$DRYRUN" 2>&1)" \
            || { rm -f -- "$tmp"; die "the host folder $psrc of $name is not safe to mount ($out); fix it or rebuild the container"; }
        read -r kind devino <<<"$out"
        printf '%s\t%s\t%s\t%s\n' "$key" "$kind" "$devino" "$psrc" >> "$tmp"
    done < <(tail -n +2 -- "$rec")
    chmod 0600 -- "$tmp"
    mv -f -- "$tmp" "$rec"
}

# mountinfo escapes space, tab, newline and backslash as \ooo.
unoctal() { printf '%b' "${1//\\/\\0}"; }

# After a start: every pinned mount of the container must be its pin.
check_started() { # <name>
    [ "$DRYRUN" != 1 ] || return 0
    local name="$1" pid dest src want got mm _id _parent root mp _rest
    pid="$("$DOCKER" inspect -f '{{.State.Pid}}' "$name" 2>/dev/null)" || return 0
    [ "${pid:-0}" != 0 ] || return 0
    while IFS=$'\t' read -r dest src; do
        [[ "$src" == "$CBINDS_BASE/$name/"* ]] || continue
        # The pin as Docker's mount namespace has it.
        want="$(python3 -I "$BIND_PIN_PY" expect "$src" 2>&1)" || want="(no single mount: $want)"
        got=""
        while read -r _id _parent mm root mp _rest; do
            [ "$(unoctal "$mp")" = "$dest" ] && got="$mm $(unoctal "$root")"
        done < "/proc/$pid/mountinfo"
        if [ "$got" != "$want" ]; then
            "$DOCKER" stop "$name" >/dev/null 2>&1 || true
            die "stopped again: $dest is not its pinned folder ($got, expected $want)"
        fi
    done < <("$DOCKER" inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Destination}}{{"\t"}}{{.Source}}{{println}}{{end}}{{end}}' "$name")
}

# Remove the pins of a removed container (never anything still mounted).
unpin_container() { # <name>
    local d="$CBINDS_BASE/$1" t
    [ -d "$d" ] || return 0
    local left=0
    for t in "$d"/*; do
        [ -e "$t" ] || continue
        [ "${t##*/}" != record ] || continue
        if [ "$DRYRUN" = 1 ]; then
            rmdir -- "$t" 2>/dev/null || rm -f -- "$t"
        else
            # Every layer unmounted, a verified placeholder removed.
            python3 -I "$BIND_PIN_PY" unpin "$t" >&2 || left=1
        fi
    done
    # The record goes only with its pins (else a retry would not find them).
    [ "$left" = 0 ] || die "some pins of $1 could not be removed; try again"
    rm -f -- "$d/record"
    rm -f -- "$d"/.*.lock
    rmdir -- "$d" 2>/dev/null || true
}

# A path inside one build directory `<prefix><id>`: no newline, no `.`/`..`
# component. Prints the directory.
build_dir_of() {
    local p="$1" prefix="$2"
    [[ "$p" =~ ^${prefix}[A-Za-z0-9-]+(/.*)?$ ]] || die "not inside a build directory: $p"
    [[ "$p" != *$'\n'* && "$p" != *//* ]] || die "malformed path"
    case "$p/" in */./*|*/../*) die "a path must not contain . or .. components" ;; esac
    printf '%s' "$p" | cut -d/ -f1-3
}

# Build from the context folder `$1` (Dockerfile path relative to it, or "").
# The folder is opened once (fd 3) and the opened object checked to BE that
# folder, not a link swapped in (the panel user owns /tmp/amira-*); the
# context is then streamed from the pinned folder (`tar -C /proc/self/fd/3`,
# links archived as links, never followed) into `docker build -`. Docker
# never reads the folder by path.
build_pinned() { # <context> <dockerfile or ""> <account id> <build args...>
    local ctx="$1" rel="$2" ns="$3"
    shift 3
    [[ "$ns" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die "the build names no account"
    if [ "$DRYRUN" = 1 ]; then
        printf 'RUN tar -C %q -cf - . | docker buildx build --builder amira-bld-<new> --pull --no-cache --build-arg BUILDKIT_SYNTAX=%s --build-arg BUILDKIT_CACHE_MOUNT_NS=amira-%s' "$ctx" "$BUILD_FRONTEND" "$ns"
        printf ' %q' "$@"
        [ -z "$rel" ] || printf ' -f %q' "$rel"
        printf ' -\n'
        exit 0
    fi
    exec 3<"$ctx" || die "cannot open the build folder"
    [ "$(readlink "/proc/$$/fd/3")" = "$ctx" ] || die "the build folder was replaced by a link"
    [ -d "/proc/$$/fd/3" ] || die "the build folder is not a folder"
    # The tag (after -t) for the replaced-image clean-up; the rest as given.
    local tag="" a rest=()
    while [ "$#" -gt 0 ]; do
        if [ "$1" = -t ]; then tag="$2"; shift 2; continue; fi
        rest+=("$1"); shift
    done
    [ -n "$tag" ] || die "build has no tag"
    [ -z "$rel" ] || rest+=(-f "$rel")
    trap 'bx_cleanup' EXIT
    set -o pipefail
    # Inside the panel's own `timeout 600`: the builder is removed first.
    # Not in a pipeline: isolated_build runs in THIS shell, so the EXIT trap
    # sees every builder it made.
    local rc=0
    isolated_build 540 "$tag" "$ns" "${rest[@]}" < <(tar -C /proc/self/fd/3 -cf - .) || rc=$?
    exit "$rc"
}

[ "$#" -ge 1 ] || die "usage: docker-guard.sh <verb> ..."
case "$1" in
    image-exists)
        # Read only: whether an image is in the local store (the conversion
        # removes nothing before it knows).
        [ "$#" -eq 2 ] && [[ "$2" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || die "usage: image-exists <image>"
        if [ "$DRYRUN" = 1 ]; then echo "IMAGE-EXISTS $2"; exit 0; fi
        if "$DOCKER" image inspect -- "$2" >/dev/null 2>&1; then echo yes; else echo no; fi
        exit 0
        ;;
    pinned)
        # Read only: whether the container's host binds are its pins (a
        # container created before pinning: "unpinned"; the owner's message
        # depends on it).
        [ "$#" -eq 2 ] || die "usage: pinned <container>"
        container "$2"
        state=none
        while IFS= read -r src; do
            [ -n "$src" ] || continue
            if [[ "$src" == "$CBINDS_BASE/$2/"* ]]; then
                [ "$state" = unpinned ] || state=pinned
            else
                state=unpinned
            fi
        done < <(bind_sources "$2")
        echo "$state"
        exit 0
        ;;
    states)
        # Name and state of every panel container, one Docker call.
        [ "$#" -eq 1 ] || die "usage: states"
        run ps -a --filter "name=^amira_" --format '{{.Names}} {{.State}}'
        ;;
    builders-sweep)
        # Throwaway builders no live helper owns: the panel's start, every
        # few minutes, and every build.
        [ "$#" -eq 1 ] || die "usage: builders-sweep"
        [ "$DRYRUN" != 1 ] || { echo "SWEEP builders"; exit 0; }
        bx_sweep
        exit 0
        ;;
    legacy-norestart)
        # A panel container (single or Compose) with a host folder that
        # still has a Docker restart policy (created by an older release)
        # gets the policy "no": only the panel starts a container with a
        # host folder (docker-guard start, which pins first and refuses an
        # unpinned one).
        [ "$#" -eq 1 ] || die "usage: legacy-norestart"
        if [ "$DRYRUN" = 1 ]; then
            lines="${AMIRA_DOCKER_GUARD_TEST_INSPECT:-}"
        else
            ids="$("$DOCKER" ps -aq)"
            [ -n "$ids" ] || exit 0
            # shellcheck disable=SC2086
            lines="$("$DOCKER" inspect -f '{{.Id}}|{{.Name}}|{{.HostConfig.RestartPolicy.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|{{range .Mounts}}{{if eq .Type "bind"}}B{{end}}{{end}}|{{.State.Running}}|{{.State.Restarting}}|{{.State.StartedAt}}' $ids || true)"
        fi
        # A restart Docker has already queued survives `update --restart=no`,
        # and watching for it only sees it after it ran.
        # Each such container is STOPPED first (a manual
        # stop ends Docker's own restarting), then its policy goes; the panel
        # recreates it pinned right away (supervision and the Compose sweep:
        # a single container recorded as running, a stack that is down). The
        # watch below stays as a second line. A container whose policy is
        # already "no" is not touched (Docker never starts it by itself).
        watch=()
        failed=0
        # "|"-separated: an empty field (no Compose label) must stay a field.
        while IFS='|' read -r id name policy project binds running restarting started; do
            [ -n "${id:-}" ] || continue
            [[ "${name#/}" == amira_* || "${project:-}" == amira_* ]] || continue
            [[ "${binds:-}" == *B* ]] || continue
            case "${policy:-}" in ""|no) continue ;; esac
            if [ "$DRYRUN" = 1 ] || "$DOCKER" stop "$id" >/dev/null 2>&1; then
                printf 'STOPPED %s %s (recreated pinned by the panel)\n' "$id" "${name#/}"
            else
                printf 'amira-docker-guard: could not stop %s\n' "${name#/}" >&2
                failed=1
            fi
            if [ "$DRYRUN" = 1 ]; then
                printf 'NORESTART %s %s\n' "$id" "${name#/}"
            elif "$DOCKER" update --restart=no "$id" >/dev/null; then
                printf 'NORESTART %s %s\n' "$id" "${name#/}"
            else
                printf 'amira-docker-guard: could not clear the restart policy of %s\n' "${name#/}" >&2
                failed=1
            fi
            # Every updated container is watched by its start time (one that
            # runs when looked at may exit before its update, with a restart
            # queued under the old policy).
            watch+=("$id|${name#/}|${started:-}|${running:-false}")
        done <<<"$lines"
        [ "$DRYRUN" != 1 ] || exit 0
        # The settle: a queued restart that still fires is stopped again.
        for _ in 1 2 3 4 5; do
            [ "${#watch[@]}" -gt 0 ] || break
            sleep 1
            for w in "${watch[@]}"; do
                IFS='|' read -r wid wname wstarted wrunning <<<"$w"
                state="$("$DOCKER" inspect -f '{{.State.Running}}|{{.State.Restarting}}|{{.State.StartedAt}}' "$wid" 2>/dev/null || true)"
                IFS='|' read -r nrunning nrestarting nstarted <<<"$state"
                # Stopped above: running or restarting again is a queued
                # restart that still fired.
                if [ "$nrestarting" = true ] || [ "$nrunning" = true ]; then
                    "$DOCKER" stop "$wid" >/dev/null 2>&1 || true
                    printf 'STOPPED %s %s (a queued restart started it)\n' "$wid" "$wname"
                fi
            done
        done
        exit "$failed"
        ;;
    stop)
        [ "$#" -eq 2 ] || die "usage: $1 <container>"
        container "$2"
        run "$1" "$2"
        ;;
    start|restart)
        [ "$#" -eq 2 ] || die "usage: $1 <container>"
        container "$2"
        # Never a bare `docker restart`: stop first, then pin again, then
        # start (the pins are made while the container is stopped).
        if [ "$1" = restart ] && [ "$DRYRUN" != 1 ]; then
            "$DOCKER" stop "$2" >/dev/null
        fi
        repin_container "$2"
        if [ "$DRYRUN" = 1 ]; then
            run start "$2"
        fi
        "$DOCKER" start "$2"
        check_started "$2"
        ;;
    check-mounts)
        # The panel's hourly sweep: a running container whose pinned mounts
        # are not its pins is stopped (exit 64). A container created before
        # pinning keeps running; it is refused at its next start.
        [ "$#" -eq 2 ] || die "usage: check-mounts <container>"
        container "$2"
        if [ "$DRYRUN" = 1 ]; then
            echo "CHECK-MOUNTS $2"
            exit 0
        fi
        check_started "$2"
        echo "OK $2"
        ;;
    rm)
        [ "$#" -eq 3 ] && [ "$2" = -f ] || die "usage: rm -f <container>"
        container "$3"
        if [ "$DRYRUN" = 1 ]; then
            unpin_container "$3"
            run rm -f "$3"
        fi
        rc=0
        "$DOCKER" rm -f "$3" || rc=$?
        # The container is gone (or was not there): its pins go with it.
        if [ "$rc" = 0 ] || ! "$DOCKER" inspect "$3" >/dev/null 2>&1; then
            unpin_container "$3"
        fi
        exit "$rc"
        ;;
    rmi)
        [ "$#" -eq 3 ] && [ "$2" = -f ] || die "usage: rmi -f <image>"
        [[ "$3" =~ ^amira_built_amira_[A-Za-z0-9_.-]+(:${PART_RE})?$ ]] || die "not a panel-built image"
        run rmi -f "$3"
        ;;
    rmi-account)
        # A deleted account's own images (services::accounts::delete_account):
        # `amira_<id8>/<name>` (docker_build_image) and `amira-mcp-<id8>-<name>`
        # (MCP deploys). `image rm` without -f: an image a container still
        # uses stays.
        [ "$#" -eq 2 ] && [[ "$2" =~ ^[0-9a-f]{8}$ ]] || die "usage: rmi-account <first 8 hex digits of the account id>"
        if [ "$DRYRUN" = 1 ]; then
            echo "RMI-ACCOUNT $2"
            exit 0
        fi
        "$DOCKER" image ls --format '{{.Repository}}:{{.Tag}}' | while IFS= read -r ref; do
            case "$ref" in
                "amira_$2/"*|"amira-mcp-$2-"*) "$DOCKER" image rm "$ref" >/dev/null 2>&1 || true ;;
            esac
        done
        ;;
    update)
        [ "$#" -eq 5 ] || die "usage: update --memory=<n>m --memory-swap=<n>m --cpus=<x> <container>"
        [[ "$2" =~ ^--memory=[0-9]{1,7}m$ && "$3" =~ ^--memory-swap=[0-9]{1,7}m$ && "$4" =~ ^--cpus=[0-9]{1,3}(\.[0-9]{1,3})?$ ]] \
            || die "only memory, swap and CPU limits may change"
        container "$5"
        run update "$2" "$3" "$4" "$5"
        ;;
    volume)
        case "${2:-}" in
            rm)
                [ "$#" -eq 3 ] || die "usage: volume rm <volume>"
                [[ "$3" =~ ^(amira_|amira-vol-)[A-Za-z0-9_.-]+$ ]] || die "not a panel volume"
                run volume rm "$3"
                ;;
            ls)
                [ "$#" -eq 4 ] && [ "$3" = --quiet ] || die "usage: volume ls --quiet --filter=name=<prefix>"
                [[ "$4" =~ ^--filter=name=(amira_|amira-vol-)[A-Za-z0-9_.-]*$ ]] || die "not a panel volume prefix"
                run volume ls --quiet "$4"
                ;;
            *) die "volume verb not allowed" ;;
        esac
        ;;
    handover)
        { [ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ "$3" = --all ]; }; } || die "usage: handover <container> [--all]"
        container "$2"
        handover_container "$2" "${3:-}"
        ;;
    inspect)
        [ "$#" -eq 4 ] && [ "$2" = -f ] || die "usage: inspect -f <format> <container>"
        case "$3" in
            '{{.State.Running}}'|'{{.State.Status}}'|'{{.Config.User}}') ;;
            *) die "inspect format not allowed" ;;
        esac
        container "$4"
        run inspect -f "$3" "$4"
        ;;
    logs)
        [ "$#" -eq 4 ] && [ "$2" = --tail ] && [[ "$3" =~ ^[0-9]{1,6}$ ]] || die "usage: logs --tail <n> <container>"
        container "$4"
        run logs --tail "$3" "$4"
        ;;
    stats)
        [ "$#" -eq 5 ] && [ "$2" = --no-stream ] && [ "$3" = --format ] && [ "$4" = '{{json .}}' ] \
            || die "usage: stats --no-stream --format {{json .}} <container>"
        container "$5"
        run stats --no-stream --format "$4" "$5"
        ;;
    pull)
        [ "$#" -eq 2 ] && [[ "$2" =~ ^[A-Za-z0-9][A-Za-z0-9_./:@-]*$ ]] || die "usage: pull <image reference>"
        # A deadline (a registry may never answer).
        [ "$DRYRUN" = 1 ] && run pull "$2"
        exec timeout -k 30 1800 "$DOCKER" pull "$2"
        ;;
    build)
        # --account=<full account id>: the cache-mount
        # namespace is the whole id; its first eight characters must be
        # the build tag's.
        [[ "${2:-}" =~ ^--account=([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die "build needs --account=<account id>"
        acct_full="${2#--account=}"
        acct8="${BASH_REMATCH[1]}"
        set -- "$1" "${@:3}"
        if [ "$#" -eq 6 ] && [ "$2" = -t ] && [ "$4" = -f ]; then
            # services::docker git build: Dockerfile and context in one clone.
            [[ "$3" =~ ^amira_built_amira_[A-Za-z0-9_.-]+:${PART_RE}$ ]] || die "not a panel build tag"
            d1="$(build_dir_of "$5" /tmp/amira-docker-build-)"
            d2="$(build_dir_of "$6" /tmp/amira-docker-build-)"
            [ "$d1" = "$d2" ] || die "the Dockerfile and the context are in different build directories"
            # The Dockerfile travels inside the context stream.
            [[ "$5" == "$6"/* ]] || die "the Dockerfile must be inside the build context folder"
            t="${3%%:*}"
            [ "${t##*_}" = "$acct8" ] || die "the build tag is not this account's"
            build_pinned "$6" "${5#"$6"/}" "$acct_full" -t "$3"
        elif [ "$#" -eq 5 ] && [ "$3" = -t ]; then
            case "$2" in --network=none|--network=default) ;; *) die "network must be none or default" ;; esac
            if [[ "$4" =~ ^amira-mcp-([0-9a-f]{8})-[A-Za-z0-9_.-]+:${PART_RE}$ ]]; then
                ns="${BASH_REMATCH[1]}"
                [[ "$5" =~ ^/tmp/amira-mcp-docker-[0-9a-f-]+$ ]] || die "not an MCP build directory"
            elif [[ "$4" =~ ^amira_([0-9a-f]{8})/[a-z0-9][a-z0-9._/-]*:${PART_RE}$ ]]; then
                ns="${BASH_REMATCH[1]}"
                [[ "$5" =~ ^/tmp/amira_docker_build_[0-9a-f-]+$ ]] || die "not an image build directory"
            else
                die "not a panel build tag"
            fi
            [ "$ns" = "$acct8" ] || die "the build tag is not this account's"
            build_pinned "$5" "" "$acct_full" "$2" -t "$4"
        else
            die "build shape not allowed"
        fi
        ;;
    *)
        die "docker verb not allowed"
        ;;
esac
DOCKER_GUARD_EOF
}

# /usr/local/lib/amira-solo/rootfs — every root file operation and service
# command the panel runs (sudoers: `rootfs *`; panel side
# backend/amira-solo/src/sudo.rs). sudoers globs cannot say "one argument,
# this shape" (sudo regexes do not exist on Ubuntu 22.04), so there is no
# wildcard file or service rule: the helper takes the real argv,
# accepts exactly the shapes the panel emits, checks every path (no `.`/`..`,
# inside its tree, no link in trees others can write) and performs the
# operation without following links. Python 3 (standard library only).
# The configuration root daemons read is root's. Set every managed file to
# the one owner and mode the helper enforces (idempotent; missing files are
# skipped; files of older releases are converted), and take write access
# away from the panel user anywhere in those trees.
repair_daemon_config_ownership() {
    local f g spec
    for spec in \
        "/etc/dovecot/users root:dovecot 0640" \
        "/etc/dovecot/dovecot.conf root:root 0644" \
        "/etc/dovecot/amira-tls.conf root:root 0644" \
        "/etc/postfix/master.cf root:root 0644" \
        "/etc/postfix/main.cf root:root 0644" \
        "/etc/proftpd/ftpd.passwd root:root 0640" \
        "/etc/modsecurity/modsecurity.conf root:root 0644"; do
        # shellcheck disable=SC2086
        set -- $spec
        [ -f "$1" ] && [ ! -L "$1" ] || continue
        chown "$2" -- "$1" && chmod "$3" -- "$1"
    done
    for f in /etc/postfix/virtual_domains /etc/postfix/virtual_mailbox_maps /etc/postfix/virtual_alias_maps \
        /etc/postfix/sender_transport_maps /etc/postfix/amira_sender_logins \
        /etc/rspamd/local.d/multimap.conf /etc/rspamd/local.d/greylist.conf \
        /etc/rspamd/local.d/greylist-whitelist-domains.inc; do
        for g in "$f" "$f.db"; do
            [ -f "$g" ] && [ ! -L "$g" ] || continue
            chown root:root -- "$g" && chmod 0644 -- "$g"
        done
    done
    # PHP-FPM pools and MiraServe's site PHP settings: root:www-data 0640 (the
    # master reads them as root, the panel is a www-data member; hosting
    # accounts do not read each other's limits and sites; files of older
    # releases are converted).
    for f in /etc/php/[0-9].[0-9]/fpm/pool.d/usr_*.conf /etc/php/[0-9].[0-9]/fpm/conf.d/90-amira-site-*.ini; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        chown root:www-data -- "$f" && chmod 0640 -- "$f"
    done
    # Nothing in the daemon trees owned by or writable for the panel user.
    find /etc/nginx /etc/php /etc/postfix /etc/dovecot /etc/proftpd /etc/rspamd/local.d /etc/modsecurity /etc/opendkim \
        -xdev ! -type l -user amira -exec chown root -- {} + 2>/dev/null || true
    find /etc/nginx /etc/php /etc/postfix /etc/dovecot /etc/proftpd /etc/rspamd/local.d /etc/modsecurity /etc/opendkim \
        -xdev ! -type l -group amira -exec chgrp root -- {} + 2>/dev/null || true
    find /etc/nginx /etc/php /etc/postfix /etc/dovecot /etc/proftpd /etc/rspamd/local.d /etc/modsecurity \
        -xdev ! -type l -perm /002 -exec chmod o-w -- {} + 2>/dev/null || true
    return 0
}

install_solo_rootfs_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/rootfs" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.rootfs.XXXXXX")"
    solo_rootfs_script > "$tmp"
    if ! /usr/bin/python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

solo_rootfs_script() {
    cat <<'ROOTFS_EOF'
#!/usr/bin/python3 -I
# Amira Solo — root file operations and service commands, one validated
# argv per call (sudoers: `rootfs *`). Generated by
# installer/solo/lib/sudoers.sh (solo_rootfs_script); edit it there, not
# here. The panel side is backend/amira-solo/src/sudo.rs.
#
#   rootfs <program> <args...>
#
# The argv must be one of SHAPES below, token by token: a wildcard never
# spans two arguments (sudo's own matching joined them, so `cat -- /etc/x
# /etc/shadow` matched `cat -- /etc/*`). Paths: repeated and trailing `/`
# are normalised; `.` and `..` components are refused. Every path must be
# inside its tree:
#   - trees only root writes (/etc/nginx, /etc/postfix, ...): the resolved
#     path must stay inside the tree, and a write must name one of the exact
#     files the panel manages (TARGETS), with content that passes that
#     file's check (a daemon reads these as root: no log/temp path outside
#     its own folders, no module loading, no root pool, ...);
#   - trees others write (/home, /opt/amira-solo, /tmp, /var/mail/vhosts,
#     /var/cache/nginx, /var/log, /run/amira-solo-terminal): no symbolic
#     link anywhere below the tree's top, and the operation itself never
#     follows one (every directory is opened with O_NOFOLLOW).
# Recursive copies and deletes are done here, file by file through open
# directory handles; a program that walks a tree (find, du, tar) runs with
# its working directory on a handle opened without following links, and a
# probe of an account's files (stat, test, realpath, find, ls) runs as that
# account. Systemd units are generated here from validated fields
# (`unit-install`), never copied from caller text.
# Exit 64 = refused.
import errno
import fcntl
import fnmatch
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import sys

DRYRUN = os.environ.get("AMIRA_ROOTFS_DRYRUN") == "1" and os.getuid() != 0
# Tests only: every filesystem path is looked up below this directory.
PREFIX = os.environ.get("AMIRA_ROOTFS_PREFIX", "") if DRYRUN else ""


def _in_user_namespace():
    try:
        with open("/proc/self/uid_map") as f:
            return f.read().split() != ["0", "0", "4294967295"]
    except OSError:
        return False


# Effect tests only (scripts/solo-rootfs-harness.py, run as uid 0 of a user
# namespace): the trees live below AMIRA_ROOTFS_TESTROOT, owners and
# privilege drops are recorded in AMIRA_ROOTFS_OWNLOG instead of applied
# (a one-uid namespace cannot chown), and users come from
# AMIRA_ROOTFS_USERS. Never active for the real root: the initial user
# namespace is refused, and sudo resets the environment anyway.
HARNESS = os.environ.get("AMIRA_ROOTFS_HARNESS") == "1" and _in_user_namespace()
TESTROOT = os.environ.get("AMIRA_ROOTFS_TESTROOT", "") if HARNESS else ""

BIN = {
    "cat": "/usr/bin/cat", "tee": "/usr/bin/tee", "cp": "/usr/bin/cp", "mv": "/usr/bin/mv",
    "rm": "/usr/bin/rm", "chmod": "/usr/bin/chmod", "chown": "/usr/bin/chown", "mkdir": "/usr/bin/mkdir",
    "touch": "/usr/bin/touch", "test": "/usr/bin/test", "stat": "/usr/bin/stat", "realpath": "/usr/bin/realpath",
    "sha256sum": "/usr/bin/sha256sum", "ls": "/usr/bin/ls", "du": "/usr/bin/du", "find": "/usr/bin/find",
    "htpasswd": "/usr/bin/htpasswd", "ln": "/usr/bin/ln", "tar": "/usr/bin/tar", "tail": "/usr/bin/tail",
    "install": "/usr/bin/install", "openssl": "/usr/bin/openssl", "postmap": "/usr/sbin/postmap",
    "postconf": "/usr/sbin/postconf", "postsuper": "/usr/sbin/postsuper", "apt-get": "/usr/bin/apt-get",
    "systemctl": "/usr/bin/systemctl", "fail2ban-client": "/usr/bin/fail2ban-client",
    "journalctl": "/usr/bin/journalctl", "clamscan": "/usr/bin/clamscan", "crontab": "/usr/bin/crontab",
    "ufw": "/usr/sbin/ufw", "unit-install": None, "freshclam": "/usr/bin/freshclam", "config-put": None,
    "acme-token": None,
}

# Trees others can write: no link below the top, never followed.
WRITABLE = ("/home", "/opt/amira-solo", "/tmp", "/var/mail/vhosts", "/var/cache/nginx", "/var/log",
            "/run/amira-solo-terminal")
# Parts of /opt/amira-solo root never writes into: programs and scripts.
# Root's own parts of /opt/amira-solo: the guard worker's folder and token,
# the ACME webroot — written only by `acme-token` — and the VERSION file.
OPT_NO_WRITE = ("/opt/amira-solo/bin", "/opt/amira-solo/installer", "/opt/amira-solo/scripts",
                "/opt/amira-solo/lib", "/opt/amira-solo/migrations", "/opt/amira-solo/frontend",
                "/opt/amira-solo/guard", "/opt/amira-solo/acme-webroot", "/opt/amira-solo/VERSION")
READ_CAP = 512 << 20
CONTENT_CAP = 16 << 20


def die(msg):
    sys.stderr.write(f"amira-rootfs: {msg}\n")
    sys.exit(64)


def fs(p):
    """The real location of a panel path (tests: below PREFIX/TESTROOT)."""
    if PREFIX:
        return PREFIX + p
    if TESTROOT:
        return TESTROOT + p
    return p


def norm(p):
    """Repeated and trailing slashes normalised (`.`/`..` stay, refused later)."""
    if not p.startswith("/"):
        return p
    p = re.sub(r"/{2,}", "/", p)
    return p.rstrip("/") or "/"


# ---------------------------------------------------------------------------
# Token kinds
# ---------------------------------------------------------------------------
class P:
    """A path matching `glob` (fnmatch; `*` crosses `/`, never an argument)."""

    def __init__(self, glob, link_ok=False, src=False):
        self.glob = glob
        self.link_ok = link_ok  # the last component may itself be a link (not followed)
        self.src = src  # a panel-made /tmp source: a regular file of the caller

    def top(self):
        lit = re.split(r"[*?\[]", self.glob, maxsplit=1)[0]
        if lit == self.glob:
            return lit
        return lit.rsplit("/", 1)[0] or "/"


class R:
    """A regex token (full match)."""

    def __init__(self, rx):
        self.rx = re.compile(rx)


class Rep:
    """One or more tokens of the inner kind."""

    def __init__(self, inner):
        self.inner = inner


USR = r"usr_[a-z0-9_]{1,28}"
# Units the panel manages; never an arbitrary unit (debug-shell, emergency).
UNIT = (r"(amira-solo|amira-[a-z0-9-]{1,40}|amira-app-[A-Za-z0-9_.-]{1,128}|pm2-usr_[a-z0-9_]{1,28}|nginx|miraserve|"
        r"php[0-9]\.[0-9]-fpm|postgresql(@[0-9]{1,2}-[a-z]{1,16})?|mysql|redis-server|redis|unbound|postfix|dovecot|rspamd|"
        r"clamav-daemon|clamav-freshclam|docker|containerd|fail2ban|proftpd|opendkim|cron|ufw|ssh|sshd|"
        r"unattended-upgrades|apt-daily-upgrade|apt-daily)(\.service|\.timer)?")
# What each state-changing verb may touch: only what the panel's
# features do (apps, PHP versions, the monitor's start/restart, ClamAV,
# fail2ban). Never stop ssh, the firewall or the panel's databases here.
SFX = r"(\.service)?"
APP_UNITS = r"amira-app-[A-Za-z0-9_.-]{1,128}" + SFX + r"|pm2-usr_[a-z0-9_]{1,28}" + SFX
PHP_UNIT = r"php[0-9]\.[0-9]-fpm" + SFX
# MiraServe (since 1.29 the default web server) is started and restarted
# like nginx: the services page, and the panel after its binary changed.
MONITORED = (r"(amira-solo|nginx|miraserve|postgresql@[0-9]{1,2}-[a-z]{1,16}|mysql|redis-server|postfix|dovecot|rspamd|"
             r"clamav-daemon|docker)" + SFX)
VERB_UNITS = {
    "start": "|".join([APP_UNITS, PHP_UNIT, MONITORED]),
    "restart": "|".join([APP_UNITS, MONITORED, r"(fail2ban|clamav-freshclam)" + SFX]),
    "stop": "|".join([APP_UNITS, PHP_UNIT, r"(redis-server|postfix|dovecot|rspamd|clamav-daemon)" + SFX]),
    "reload": "|".join([PHP_UNIT, r"(nginx|postfix|dovecot|rspamd)" + SFX]),
    "enable": "|".join([APP_UNITS, PHP_UNIT, r"(fail2ban|clamav-daemon|clamav-freshclam)" + SFX]),
    "disable": "|".join([APP_UNITS, PHP_UNIT]),
}
IP = r"[0-9A-Fa-f.:]{2,45}(/[0-9]{1,3})?"
JAIL = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
MODE3 = R(r"0?[0-7]{3}")
UFW_PORTS = r"[0-9]{1,5}([:,][0-9]{1,5}){0,14}"
UFW_COMMENT = r"[^\x00-\x1f\x7f'\-][^\x00-\x1f\x7f']{0,254}"

SHAPES = {
    "cat": [
        # /etc/postfix: only the panel's own maps and the two main files —
        # never amira_sni_map(.db), which holds private keys.
        ["--", P("/etc/nginx/*")], ["--", R(r"/etc/postfix/(virtual_domains|virtual_mailbox_maps|virtual_alias_maps|"
                                             r"sender_transport_maps|amira_sender_logins|master\.cf|main\.cf)")],
        ["--", P("/etc/proftpd/*")],
        ["--", P("/etc/rspamd/local.d/*")], ["--", P("/opt/amira-solo/*")], ["--", P("/var/log/nginx/*")],
        ["--", P("/etc/modsecurity/modsecurity.conf")], ["--", P("/home/*")],
        ["--", P("/etc/php/[0-9].[0-9]/fpm/pool.d/usr_*.conf")], ["--", P("/etc/dovecot/users")],
        # An app's unit (1.28.5 wrote them 0600 root): `amira-solo
        # migrate-app-env` compares it with what 1.28.5 rendered (merge of
        # 1.28.6). Read with no link followed (an alias is a link: refused).
        ["--", R(r"/etc/systemd/system/amira-app-[A-Za-z0-9_.-]{1,128}\.service")],
    ],
    "tee": [
        ["--", P("/etc/dovecot/*")], ["-a", "--", P("/etc/dovecot/dovecot.conf")], ["--", P("/etc/nginx/amira-auth/*")],
        ["--", P("/etc/opendkim/keys/*")], ["--", P("/etc/postfix/*")], ["--", P("/etc/proftpd/*")],
        ["--", P("/etc/rspamd/local.d/*")], ["--", P("/home/*")], ["--", P("/opt/amira-solo/*")],
    ],
    "chmod": [
        [R(r"0[0-7]{3}"), "--", Rep(P("/etc/nginx/amira-auth*"))], [R(r"0[0-7]{3}"), "--", P("/etc/proftpd/*")],
        [R(r"0[0-7]{3}"), "--", P("/etc/rspamd/local.d/*")], [MODE3, "--", Rep(P("/opt/amira-solo/*"))],
        [R(r"0[0-7]{3}"), "--", P("/tmp/amira-extract-*")], [MODE3, "--", P("/etc/dovecot/*")],
        [MODE3, "--", P("/etc/opendkim/keys/*")], [MODE3, "--", P("/etc/postfix/*")],
        [R(r"[0-7]{1,3}"), "--", P("/home/*")],
    ],
    "chown": [
        ["amira:amira", "--", P("/opt/amira-solo/*")], ["-R", "amira:amira", "--", P("/opt/amira-solo/backups/panel")],
        ["amira:dovecot", "--", P("/etc/dovecot/*")], ["-h", R(r"[0-9]{1,10}:[0-9]{1,10}"), "--", P("/home/*", link_ok=True)],
        ["root:root", "--", P("/etc/proftpd/*")], ["root:root", "--", P("/etc/rspamd/local.d/*")],
        ["root:_rspamd", "--", P("/etc/opendkim/keys/*")], ["root:www-data", "--", Rep(P("/etc/nginx/amira-auth*"))],
        ["-R", R(USR + r"(:" + USR + r")?"), "--", P("/home/*")], ["-R", "vmail:vmail", "--", P("/var/mail/vhosts*")],
        [R(USR + r"(:" + USR + r")?"), "--", P("/home/*")], [R(USR), "--", P("/tmp/amira-extract-*")],
        ["www-data:www-data", "--", P("/var/cache/nginx/*")],
    ],
    "cp": [
        ["-a", "--", P("/etc/dovecot/users"), P("/opt/amira-solo/backups/panel/*")],
        ["-a", "--", P("/opt/amira-solo/config/*"), P("/opt/amira-solo/backups/panel/*")],
        ["-a", "--", P("/opt/amira-solo/ssl"), P("/opt/amira-solo/backups/panel/*")],
        ["-aT", "--", P("/home/usr_*"), P("/opt/amira-solo/backups/*")],
        # The kept staging copy of a full backup (unchanged files keep
        # their inode, removed ones go).
        ["-aT", "--delete", "--", P("/home/usr_*"), P("/opt/amira-solo/backups/*/full_stage/*")],
        ["-aT", "--delete", "--", P("/var/mail/vhosts/*"), P("/opt/amira-solo/backups/*/full_stage/*")],
        ["-aT", "--", P("/tmp/amira_solo_restore_*"), P("/home/usr_*")],
        ["-aT", "--", P("/tmp/amira_solo_restore_*"), P("/var/mail/vhosts/*")],
        ["-aT", "--", P("/var/mail/vhosts/*"), P("/opt/amira-solo/backups/*")],
        ["--", P("/etc/nginx/sites-available/*"), P("/etc/nginx/sites-available/*")],
        ["--", P("/tmp/amira-nginx-*", src=True), P("/opt/amira-solo/*")],
        ["--", P("/tmp/amira-nginx-*", src=True), P("/var/cache/nginx/*")],
        ["--", P("/tmp/amira_wp_*", src=True), P("/home/*")],
    ],
    "du": (
        [["-b", "--max-depth=1", "--", P(t)] for t in (
            "/home", "/home/*", "/opt/amira-solo", "/opt/amira-solo/*", "/tmp", "/tmp/*", "/usr", "/usr/*",
            "/var/cache/nginx", "/var/cache/nginx/*", "/var/lib/containerd", "/var/lib/containerd/*",
            "/var/lib/docker", "/var/lib/docker/*", "/var/lib/mysql", "/var/lib/mysql/*", "/var/lib/postgresql",
            "/var/lib/postgresql/*", "/var/log", "/var/log/*", "/var/mail/vhosts", "/var/mail/vhosts/*")]
        + [["-sb", "--", P(t)] for t in (
            "/home", "/home/*", "/opt/amira-solo", "/opt/amira-solo/*", "/tmp", "/tmp/*", "/var/cache/nginx",
            "/var/cache/nginx/*", "/var/lib/mysql", "/var/lib/mysql/*", "/var/lib/postgresql", "/var/lib/postgresql/*",
            "/var/log", "/var/log/*", "/root", "/usr", "/var/lib/containerd", "/var/lib/docker", "/var/mail/vhosts",
            "/var/mail/vhosts/*")]
        + [["-sm", "--", Rep(P("/var/mail/vhosts/*"))]]
    ),
    "find": [
        ["/home", "-maxdepth", "1", "-mindepth", "1", "-printf", R(r"[^\x00]{1,200}")],
        [P("/home/*"), "-maxdepth", "1", "-mindepth", "1", "-printf", R(r"[^\x00]{1,200}")],
        [P("/home/*"), "-mindepth", "1", "-delete"],
        [P("/var/cache/nginx/*"), "-type", "f"],
        ["/var/log", "(", "-name", "*.gz", "-o", "-name", "*.old", ")", "-type", "f", "-delete"],
        [P("/var/mail/vhosts/*"), "-mindepth", "1", "-delete"],
        ["/tmp", "-type", "f", "-mtime", "+7", "-delete"],
        ["/var/cache/nginx", "-mindepth", "2", "-type", "f", "-delete"],
        ["/var/cache/nginx", "-type", "f"],
        ["/var/mail/vhosts", "-type", "d"], ["/var/mail/vhosts", "-type", "f"],
        ["/var/mail/vhosts", "-type", "d", "(", "!", "-user", "vmail", "-o", "!", "-group", "vmail", ")"],
        ["/var/mail/vhosts", "-type", "f", "(", "!", "-user", "vmail", "-o", "!", "-group", "vmail", ")"],
        ["/var/mail/vhosts", "-type", "d", "-perm", "/077"], ["/var/mail/vhosts", "-type", "f", "-perm", "/077"],
        ["/var/mail/vhosts", "-type", "d", "-exec", "chmod", "700", "{}", "+"],
        ["/var/mail/vhosts", "-type", "f", "-exec", "chmod", "600", "{}", "+"],
    ],
    "htpasswd": [
        ["-D", P("/etc/nginx/amira-auth/*"), R(r"[A-Za-z0-9._@-]{1,64}")],
        ["-i", "-B", P("/etc/nginx/amira-auth/*"), R(r"[A-Za-z0-9._@-]{1,64}")],
    ],
    "install": [
        ["-d", "-o", R(USR), "-g", R(USR), "-m", "0700", R(r"/run/amira-solo-terminal/[A-Za-z0-9_-]{1,64}")],
        ["-d", "-o", "root", "-g", "root", "-m", "0711", "/run/amira-solo-terminal"],
    ],
    "ln": [
        # Only a site's checked .conf is ever linked into sites-enabled (a
        # .conf.quarantined or a temporary file holds unchecked text).
        ["-sf", "--", P("/etc/nginx/sites-available/*.conf"), P("/etc/nginx/sites-enabled/*", link_ok=True)],
        ["-sfn", "--", P("/etc/nginx/sites-available/*.conf"), P("/etc/nginx/sites-enabled/*", link_ok=True)],
    ],
    "ls": [["-1", "--", P("/etc/nginx/amira.d/*")]],
    "mkdir": [["-p", "--", Rep(P(t))] for t in (
        "/etc/nginx/*", "/etc/opendkim/keys/*", "/home/*", "/opt/amira-solo/*", "/var/cache/nginx/*",
        "/var/mail/vhosts/*")],
    "mv": [
        ["--", P("/etc/nginx/*"), P("/etc/nginx/*")], ["--", P("/etc/postfix/*"), P("/etc/postfix/*")],
        ["--", P("/home/*", link_ok=True), P("/home/*")],
        ["--", P("/home/*", link_ok=True), P("/opt/amira-solo/quarantine/*")],
        ["--", P("/opt/amira-solo/*", link_ok=True), P("/opt/amira-solo/*")],
        ["--", P("/opt/amira-solo/quarantine/*"), P("/home/*")],
        ["--", P("/tmp/.amira-acme-private-*", src=True), P("/opt/amira-solo/ssl/*")],
        ["-f", "--", P("/etc/proftpd/*"), P("/etc/proftpd/*")],
        ["-f", "--", P("/etc/rspamd/local.d/*"), P("/etc/rspamd/local.d/*")],
        ["-fT", "--", P("/etc/dovecot/*"), P("/etc/dovecot/*")],
        ["-fT", "--", P("/etc/postfix/*"), P("/etc/postfix/*")],
    ],
    "realpath": [
        ["-e", "--", P("/home")], ["-e", "--", P("/home/*")], ["-m", "--", P("/home")], ["-m", "--", P("/home/*")],
        ["-e", "--", P("/var/mail/vhosts")], ["-e", "--", P("/var/mail/vhosts/*")],
    ],
    "rm": (
        [["-f", "--", Rep(P(t, link_ok=True))] for t in (
            "/etc/dovecot/*", "/etc/nginx/*", "/etc/postfix/*", "/etc/proftpd/*", "/etc/rspamd/local.d/*",
            "/etc/systemd/system/amira-app-*.service", "/etc/systemd/system/pm2-usr_*.service", "/home/*",
            "/opt/amira-solo/*", "/etc/php/[0-9].[0-9]/fpm/pool.d/usr_*.conf",
            "/etc/php/[0-9].[0-9]/fpm/conf.d/90-amira-site-*.ini")]
        + [["-rf", "--", P(t, link_ok=True)] for t in (
            "/etc/nginx/*", "/etc/opendkim/keys/*", "/opt/amira-solo/*", "/run/amira-solo-terminal/*",
            "/var/cache/nginx/*", "/var/mail/vhosts/*", "/home/*")]
    ),
    "sha256sum": [["--", P("/home/*")]],
    "stat": [
        ["-c", "%s %a %u %g", "--", P("/home/*")], ["-c", "%s", "--", P("/etc/proftpd/*")],
        ["-c", "%s", "--", P("/etc/rspamd/local.d/*")], ["-c", "%s", "--", P("/home/*")],
        ["-L", "-c", "%u", "--", P("/home/*")], ["--printf=%s", "--", P("/home/*")],
    ],
    "tail": [["-n", R(r"[0-9]{1,6}"), P("/var/log/*")], ["-c", "16777216", "--", P("/var/log/syslog")]],
    "tar": [
        ["czf", P("/opt/amira-solo/backups/*"), "-C", P("/opt/amira-solo/backups/*"), "."],
        ["--listed-incremental", P("/opt/amira-solo/backups/*"), "-czf", P("/opt/amira-solo/backups/*"), "-C",
         P("/home/usr_*"), "."],
        ["--listed-incremental", P("/opt/amira-solo/backups/*"), "-czf", P("/opt/amira-solo/backups/*"), "-C",
         P("/opt/amira-solo/backups/*"), "."],
    ],
    "test": [
        ["-d", P("/home")], ["-d", P("/home/*")], ["-d", P("/var/mail/vhosts/*")], ["-e", P("/etc/nginx/amira-auth/*")],
        ["!", "-e", P("/etc/proftpd/*")], ["!", "-e", P("/etc/rspamd/local.d/*")], ["-e", P("/home")],
        ["-e", P("/home/*")], ["-e", P("/var/mail/vhosts/*")], ["-f", P("/etc/nginx/*")], ["-f", P("/home/*")],
    ],
    "touch": [["--", P("/etc/dovecot/*")], ["--", P("/etc/postfix/*")], ["--", P("/home/*")]],
    # --- service tools (their old rules ended in a bare `*`) ---
    "openssl": [["x509", "-enddate", "-noout", "-in", P("/opt/amira-solo/ssl/certs/*")]],
    # The panel's own maps only — never amira_sni_map, which holds private
    # keys.
    "postmap": [[R(r"/etc/postfix/(virtual_domains|virtual_mailbox_maps|virtual_alias_maps|sender_transport_maps|amira_sender_logins)")], ["-q", R(r"[^\s]{1,320}"), R(r"/etc/postfix/(virtual_domains|virtual_mailbox_maps|virtual_alias_maps|sender_transport_maps|amira_sender_logins)")]],
    "postconf": [
        ["-h", R(r"[a-z0-9_]{1,64}")],
        # Item 36: exactly the values the panel sets; no `..`, no other map type.
        ["-e", R(r"default_transport=(smtp|smtp_pool_[A-Za-z0-9_]{1,64}):?")],
        ["-e", "sender_dependent_default_transport_maps=hash:/etc/postfix/sender_transport_maps"],
        ["-e", R(r"smtpd_tls_cert_file = (/opt/amira-solo/ssl|/etc/letsencrypt)(/[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,200}){1,8}"), R(r"smtpd_tls_key_file = (/opt/amira-solo/ssl|/etc/letsencrypt)(/[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,200}){1,8}")],
    ],
    # Queue IDs only, in -d/-H pairs (postsuper_ok): never `-d ALL`.
    "postsuper": [[Rep(R(r"-H|-d|[A-Za-z0-9]{6,20}"))]],
    "apt-get": [
        ["install", "-y", "--no-install-recommends", Rep(R(r"php[0-9]\.[0-9]-[a-z0-9]{1,20}"))],
        ["remove", "-y", R(r"php[0-9]\.[0-9]-\*")], ["autoremove", "-y"],
        ["install", "-y", Rep(R(r"clamav|clamav-daemon|clamav-freshclam|unattended-upgrades|fail2ban|rkhunter|lynis"))],
        ["-s", "-o", "Debug::NoLocking=true", "dist-upgrade"],
    ],
    "systemctl": (
        [[v, R(VERB_UNITS[v])] for v in ("start", "stop", "restart", "reload", "enable", "disable")]
        + [[v, R(UNIT)] for v in ("is-active", "is-enabled", "status")]
        + [["enable", "--now", R(r"(clamav-daemon|clamav-freshclam)" + SFX)],
           ["disable", "--now", R(r"clamav-daemon" + SFX)]]
        + [["--quiet", v, R(UNIT)] for v in ("is-active", "is-enabled")]
        + [[v, "--quiet", R(UNIT)] for v in ("is-active", "is-enabled")]
        + [[v, "--", R(UNIT)] for v in ("is-active", "is-enabled")]
        + [["daemon-reload"], ["reboot", "--force"], ["reboot"]]
    ),
    "fail2ban-client": [
        ["-t"], ["ping"], ["status"], ["status", R(JAIL)], ["get", R(JAIL), "ignoreip"],
        ["set", R(JAIL), R(r"banip|unbanip|addignoreip|delignoreip"), R(IP)],
    ],
    "journalctl": [["--unit=" + "{unit}", "--no-pager", "-n", R(r"[0-9]{1,6}"), "-o", R(r"cat|short-iso")]],
    "clamscan": [["-r", "--no-summary", "-i", R(r"--max-filesize=[0-9]{1,6}[KM]?"),
                  R(r"--max-scansize=[0-9]{1,6}[KM]?"), P("/home/usr_*")]],
    "crontab": [["-u", R(USR), "-"], ["-u", R(USR), "-l"]],
    # services::firewall: status, on/off, delete by number, the panel's
    # default policy, and allow/deny rules from validated parts. No option
    # (--rootdir, --datadir, --dry-run) fits any slot.
    "ufw": (
        [["status"], ["status", "numbered"], ["status", "verbose"], ["--force", "enable"], ["disable"],
         ["--force", "delete", R(r"[1-9][0-9]{0,3}")], ["default", "deny", "incoming"]]
        + [[a, R(UFW_PORTS + r"(/(tcp|udp))?")] for a in ("allow", "deny")]
        + [[a, R(UFW_PORTS + r"(/(tcp|udp))?"), "comment", R(UFW_COMMENT)] for a in ("allow", "deny")]
        + [pre + [a, "from", R(IP)] + tail + com
           for pre, acts in (([], ("allow", "deny", "reject")), (["prepend"], ("deny", "reject")))
           for a in acts
           for tail in ([], ["to", "any", "port", R(UFW_PORTS)],
                        ["to", "any", "port", R(UFW_PORTS), "proto", R(r"tcp|udp")])
           for com in ([], ["comment", R(UFW_COMMENT)])]
    ),
    "unit-install": [[R(r"amira-app-[A-Za-z0-9_.-]{1,128}")], [R(r"pm2-usr_[a-z0-9_]{1,28}")]],
    # MiraServe: an HTTP-01 token file (acme_token), the key authorisation on stdin.
    "acme-token": [["put", R(r"[A-Za-z0-9_-]{1,255}")], ["remove", R(r"[A-Za-z0-9_-]{1,255}")]],
    # Item 22: the signature update, no option (`--config-file`, `--datadir`).
    "freshclam": [[]],
    # A root daemon's configuration file, content on stdin, with
    # whose file it is (site account, its loopback ports, the site id: from
    # the panel's database) so the content check knows the site's bounds.
    "config-put": [[P(t), R(r"-|" + USR), R(r"-|[0-9]{1,5}(,[0-9]{1,5}){0,199}"),
                    R(r"-|[0-9a-f]{32}")]
                   for t in ("/etc/nginx/*", "/etc/php/*", "/etc/modsecurity/*")],
}
UNIT_ARG = re.compile(r"--unit=" + UNIT)

# ---------------------------------------------------------------------------
# The exact files the panel writes in trees only root writes, and the
# check their content must pass. A temporary file next to one of them
# (`.<name>.amira-<id>.tmp`, `<name>.<id>.tmp`) may be written freely; its
# content is checked when it is moved onto the real name.
# ---------------------------------------------------------------------------
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}"
# (path, content kind, owner, group, mode). Each managed file has ONE
# owner and mode, set by the helper whenever it writes the file; chmod and
# chown on these paths only re-apply them. Root daemons read every one of
# them, so none is owned by or writable for the panel user.
TARGETS = [
    (r"/etc/nginx/sites-available/" + NAME + r"\.conf(\.presuspend)?", "nginx", "root", "root", 0o644),
    # A quarantined site file holds the reason the site was taken offline
    # (the raw `nginx: [emerg] ...` line). The helper turns whatever is
    # written into Nginx comment lines (quarantine_text): inert wherever it
    # is included, copied or moved.
    (r"/etc/nginx/sites-available/" + NAME + r"\.conf\.quarantined", "quarantine", "root", "root", 0o644),
    (r"/etc/nginx/sites-enabled/" + NAME + r"\.conf", "link", "root", "root", None),
    (r"/etc/nginx/amira\.d/" + NAME, "dir", "root", "root", 0o755),
    (r"/etc/nginx/amira\.d/" + NAME + "/" + NAME, "nginx", "root", "root", 0o644),
    (r"/etc/nginx/conf\.d/(amira|upstream)-" + NAME + r"\.conf", "nginx", "root", "root", 0o644),
    (r"/etc/nginx/amira-blocklist\.geo", "geo", "root", "root", 0o644),
    (r"/etc/nginx/amira-auth", "dir", "root", "www-data", 0o750),
    (r"/etc/nginx/amira-auth/" + NAME, "dir", "root", "www-data", 0o750),
    (r"/etc/nginx/amira-auth/" + NAME + "/" + NAME, "htpasswd", "root", "www-data", 0o640),
    # 0640 root:www-data: PHP-FPM's
    # master reads them as root, the panel (a www-data member) checks them;
    # hosting accounts do not read each other's limits and sites.
    (r"/etc/php/[0-9]\.[0-9]/fpm/pool\.d/(" + USR + r")\.conf", "fpm_pool", "root", "www-data", 0o640),
    # MiraServe variant: a site's PHP settings (services::php::write_site_ini).
    (r"/etc/php/[0-9]\.[0-9]/fpm/conf\.d/90-amira-site-" + NAME + r"\.ini", "php_site_ini", "root", "www-data", 0o640),
    (r"/etc/modsecurity/modsecurity\.conf", "modsec", "root", "root", 0o644),
    (r"/etc/postfix/(virtual_domains|virtual_mailbox_maps|virtual_alias_maps|sender_transport_maps|"
     r"amira_sender_logins)(\.db)?", "postmap", "root", "root", 0o644),
    (r"/etc/postfix/master\.cf", "master_cf", "root", "root", 0o644),
    (r"/etc/dovecot/users", "dovecot_users", "root", "dovecot", 0o640),
    (r"/etc/dovecot/amira-tls\.conf", "dovecot_tls", "root", "root", 0o644),
    (r"/etc/dovecot/dovecot\.conf", "dovecot_main", "root", "root", 0o644),
    (r"/etc/proftpd/ftpd\.passwd", "ftpd_passwd", "root", "root", 0o640),
    (r"/etc/rspamd/local\.d/(multimap\.conf|greylist\.conf|greylist-whitelist-domains\.inc)", "rspamd", "root",
     "root", 0o644),
    (r"/etc/opendkim/keys/" + NAME, "dir", "root", "_rspamd", 0o750),
    (r"/etc/opendkim/keys/" + NAME + "/" + NAME + r"\.private", "text", "root", "_rspamd", 0o640),
    (r"/etc/opendkim/keys/" + NAME + "/" + NAME + r"\.txt", "text", "root", "root", 0o644),
    (r"/etc/systemd/system/(amira-app-[A-Za-z0-9_.-]{1,128}|pm2-usr_[a-z0-9_]{1,28})\.service", "unit", "root",
     "root", 0o644),
]
TARGETS = [(re.compile(t[0]),) + t[1:] for t in TARGETS]
TEMP_RX = re.compile(r"(?P<dir>/.*)/\.?(?P<name>[A-Za-z0-9][A-Za-z0-9._-]{0,200}?)"
                     r"(\.amira-[A-Za-z0-9-]{1,64}|\.[A-Za-z0-9-]{1,64})\.tmp")
ROOT_TREES = ("/etc/", "/run/php/")


def target_of(path):
    """(kind, is_temp, (owner, group, mode)) for a managed root-tree path."""
    for rx, kind, o, g, m in TARGETS:
        if rx.fullmatch(path):
            return kind, False, (o, g, m)
    m = TEMP_RX.fullmatch(path)
    if m:
        final = m.group("dir") + "/" + m.group("name")
        for rx, kind, o, g, mode in TARGETS:
            if rx.fullmatch(final) and kind not in ("dir", "link", "unit"):
                return kind, True, (o, g, mode)
    die(f"refused: {path} is not a file the panel manages")


def apply_attrs(path):
    """S3: give a managed root-tree file its one owner and mode."""
    if not path.startswith(ROOT_TREES) or DRYRUN:
        return
    _k, _t, (o, g, mode) = target_of(path)
    if mode is None:
        return
    try:
        st = os.lstat(fs(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        die(f"refused {path!r}: a symbolic link")
    fd = os.open(fs(path), os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        uid, gid = owner_ids(f"{o}:{g}")
        os.chown(f"/proc/self/fd/{fd}", uid, gid)
        os.chmod(f"/proc/self/fd/{fd}", mode)
    finally:
        os.close(fd)


def target_kind(path):
    """(kind, is_temp) for a root-tree path the panel may write, else die."""
    kind, temp, _a = target_of(path)
    return kind, temp


HOSTING_GROUP = "amira-hosting"


def hosting_account(name):
    """The passwd entry of a hosting account `name` (usr_*, home
    /home/<name>, uid >= 1000, in the amira-hosting group), else None."""
    if not re.fullmatch(USR, name):
        return None
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return None
    if pw.pw_dir.rstrip("/") != "/home/" + name or pw.pw_uid < 1000:
        return None
    try:
        g = grp.getgrnam(HOSTING_GROUP)
    except KeyError:
        return None
    if name not in getattr(g, "gr_mem", []) and pw.pw_gid != g.gr_gid:
        return None
    return pw


def home_class_ok(path):
    """S4: below /home only hosting accounts' homes, or a folder that is no
    user's home at all (the admin file manager's stray folders). Never the
    home of a login or service user (ubuntu, amira, ...)."""
    parts = path.split("/")
    if not path.startswith("/home/") or len(parts) < 3:
        return
    top = parts[2]
    if hosting_account(top):
        return
    for pw in pwd.getpwall():
        if pw.pw_dir.rstrip("/") == "/home/" + top:
            die(f"refused path {path!r}: /home/{top} is the home of {pw.pw_name}, not a hosting account")


def writes_into(path):
    """Die unless `path` may be written (B3: exact files in root trees; no
    programs in /opt/amira-solo; S4: hosting homes only)."""
    home_class_ok(path)
    if path.startswith(ROOT_TREES):
        return target_kind(path)
    if path.rstrip("/") == "/opt/amira-solo":
        die("refused: /opt/amira-solo itself is root's")
    for p in OPT_NO_WRITE:
        if path == p or path.startswith(p + "/"):
            die(f"refused: {path} holds programs or root's own files")
    return None, False


# ---------------------------------------------------------------------------
# Content checks: a daemon reads these files as root.
# ---------------------------------------------------------------------------
def ngx_tokens(text):
    """nginx's own lexer (ngx_conf_read_token, src/core/ngx_conf_file.c,
    nginx 1.24), ported rule by rule; returns statements as (words, ender)
    with ender ';', '{' or '}'. A quote starts a string ONLY
    at the start of a token (inside a word it is a literal character); a
    backslash makes the next character part of the word; `${` does not open
    a block; `#` starts a comment only at the start of a token; a word ends
    only at white space, `;` or `{` (a `}` inside a word is literal); after a
    closing quote only white space, `;`, `{` or `)` may follow. Words are
    unescaped as nginx does (\\" \\' \\\\ \\t \\r \\n). Control characters other
    than LF and TAB are refused."""
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        die("refused content: control characters")
    stmts, args = [], []
    last_space, need_space, sharp, quoted = True, False, False, False
    d_quoted = s_quoted = variable = False
    start = 0
    n = len(text)
    i = 0

    def unescape(raw):
        out, j = [], 0
        while j < len(raw):
            c = raw[j]
            if c == "\\" and j + 1 < len(raw):
                nxt = raw[j + 1]
                if nxt in "\"'\\":
                    out.append(nxt)
                    j += 2
                    continue
                if nxt in "trn":
                    out.append({"t": "\t", "r": "\r", "n": "\n"}[nxt])
                    j += 2
                    continue
            out.append(c)
            j += 1
        return "".join(out)

    while i < n:
        ch = text[i]
        i += 1
        if ch == "\n" and sharp:
            sharp = False
        if sharp:
            continue
        if quoted:
            quoted = False
            continue
        if need_space:
            if ch in " \t\n":
                last_space, need_space = True, False
                continue
            if ch == ";":
                stmts.append((args, ";"))
                args, last_space, need_space = [], True, False
                continue
            if ch == "{":
                stmts.append((args, "{"))
                args, last_space, need_space = [], True, False
                continue
            if ch == ")":
                last_space, need_space = True, False
            else:
                die(f"refused content: unexpected {ch!r} after a quoted string")
        if last_space:
            start = i - 1
            if ch in " \t\n":
                continue
            if ch in ";{":
                if not args:
                    die(f"refused content: unexpected {ch!r}")
                stmts.append((args, ch))
                args = []
                continue
            if ch == "}":
                if args:
                    die("refused content: unexpected '}'")
                stmts.append(([], "}"))
                continue
            if ch == "#":
                sharp = True
                continue
            if ch == "\\":
                quoted, last_space = True, False
                continue
            if ch == '"':
                start, d_quoted, last_space = start + 1, True, False
                continue
            if ch == "'":
                start, s_quoted, last_space = start + 1, True, False
                continue
            if ch == "$":
                variable, last_space = True, False
                continue
            last_space = False
            continue
        if ch == "{" and variable:
            continue
        variable = False
        if ch == "\\":
            quoted = True
            continue
        if ch == "$":
            variable = True
            continue
        found = False
        if d_quoted:
            if ch == '"':
                d_quoted, need_space, found = False, True, True
        elif s_quoted:
            if ch == "'":
                s_quoted, need_space, found = False, True, True
        elif ch in " \t\n;{":
            last_space, found = True, True
        if found:
            args.append(unescape(text[start:i - 1]))
            if ch in ";{":
                stmts.append((args, ch))
                args = []
    if d_quoted or s_quoted or args or not last_space and not need_space:
        die("refused content: unexpected end of file (a statement must end with ';')")
    return stmts




NGX_ALLOWED = set("""
listen server_name root alias index try_files location if set return rewrite rewrite_log break error_page
add_header add_trailer expires etag charset charset_types source_charset default_type types types_hash_max_size
types_hash_bucket_size client_max_body_size client_body_buffer_size client_body_timeout client_header_timeout
client_header_buffer_size keepalive_timeout keepalive_requests send_timeout large_client_header_buffers
gzip gzip_vary gzip_proxied gzip_comp_level gzip_types gzip_min_length gzip_buffers gzip_http_version
gzip_disable gzip_static gunzip autoindex autoindex_exact_size autoindex_format autoindex_localtime allow deny
auth_basic auth_basic_user_file limit_req limit_req_zone limit_req_status limit_req_log_level limit_conn
limit_conn_zone limit_conn_status limit_rate limit_rate_after limit_except satisfy internal
proxy_pass proxy_set_header proxy_http_version proxy_read_timeout proxy_connect_timeout proxy_send_timeout
proxy_buffering proxy_buffers proxy_buffer_size proxy_busy_buffers_size proxy_redirect proxy_cache_bypass
proxy_no_cache proxy_hide_header proxy_pass_header proxy_intercept_errors proxy_next_upstream
proxy_next_upstream_tries proxy_next_upstream_timeout proxy_request_buffering proxy_max_temp_file_size
proxy_ssl_server_name proxy_ssl_name proxy_ssl_verify proxy_ssl_protocols proxy_cookie_path
proxy_cookie_domain proxy_headers_hash_max_size proxy_headers_hash_bucket_size proxy_ignore_headers
proxy_pass_request_headers proxy_pass_request_body proxy_set_body proxy_method proxy_socket_keepalive
fastcgi_pass fastcgi_param fastcgi_index fastcgi_split_path_info fastcgi_read_timeout fastcgi_send_timeout
fastcgi_connect_timeout fastcgi_buffers fastcgi_buffer_size fastcgi_busy_buffers_size fastcgi_buffering
fastcgi_intercept_errors fastcgi_cache fastcgi_cache_key fastcgi_cache_valid fastcgi_cache_use_stale
fastcgi_cache_lock fastcgi_cache_lock_timeout fastcgi_cache_bypass fastcgi_no_cache fastcgi_cache_methods
fastcgi_cache_min_uses fastcgi_cache_revalidate fastcgi_cache_background_update fastcgi_hide_header
fastcgi_pass_header fastcgi_ignore_headers fastcgi_keep_conn fastcgi_request_buffering
fastcgi_max_temp_file_size fastcgi_cache_path
ssl_certificate ssl_certificate_key ssl_protocols ssl_ciphers ssl_prefer_server_ciphers ssl_session_cache
ssl_session_timeout ssl_session_tickets ssl_stapling ssl_stapling_verify ssl_trusted_certificate ssl_dhparam
ssl_ecdh_curve ssl_early_data ssl_buffer_size ssl_reject_handshake ssl_conf_command http2 http3 quic_retry
upstream server keepalive keepalive_time keepalive_timeout least_conn ip_hash hash random zone
geo map split_clients map_hash_bucket_size map_hash_max_size include access_log error_log log_format
log_not_found log_subrequest open_log_file_cache server_tokens real_ip_header set_real_ip_from
real_ip_recursive modsecurity modsecurity_rules_file modsecurity_rules sub_filter sub_filter_once
sub_filter_types sub_filter_last_modified sendfile tcp_nopush tcp_nodelay resolver resolver_timeout
valid_referers referer_hash_bucket_size referer_hash_max_size absolute_redirect port_in_redirect
server_name_in_redirect merge_slashes underscores_in_headers ignore_invalid_headers chunked_transfer_encoding
recursive_error_pages output_buffers postpone_output if_modified_since msie_padding msie_refresh
secure_link secure_link_md5 secure_link_secret stub_status empty_gif ssi ssi_types ssi_silent_errors
server_names_hash_bucket_size server_names_hash_max_size variables_hash_max_size variables_hash_bucket_size
open_file_cache open_file_cache_valid open_file_cache_min_uses open_file_cache_errors disable_symlinks
max_ranges reset_timedout_connection lingering_close lingering_time lingering_timeout keepalive_disable
http2_max_concurrent_streams http2_body_preread_size http2_chunk_size map_hash proxy_cache_valid
proxy_cache proxy_cache_key proxy_cache_use_stale proxy_cache_lock proxy_cache_lock_timeout proxy_cache_methods
proxy_cache_min_uses proxy_cache_revalidate proxy_cache_background_update proxy_cache_path
""".split())
# Blocks whose inner statements are values, not directives (only an
# `include` inside them is a directive).
NGX_DATA_BLOCKS = {"map", "geo", "types", "split_clients"}
# An Nginx include names Nginx files only: a file of another kind
# (ModSecurity text, say) passes other checks than nginx_ok.
NGX_READ_OK = ("/etc/nginx/",)
NGX_CERT_OK = ("/opt/amira-solo/ssl/", "/etc/letsencrypt/", "/etc/ssl/")
NGX_ROOT_OK = ("/opt/amira-solo/frontend/", "/opt/amira-solo/static/", "/opt/amira-solo/acme-challenges",
               "/usr/share/nginx/html", "/var/www/html")


def clean_path(p):
    return p.startswith("/") and ".." not in p.split("/") and "\0" not in p and "$" not in p


# What a config file may say depends on WHOSE file it is.
# The caller passes the site's account, the loopback ports that account's
# apps/containers own (from the panel's database) and the site's id
# (`config-put <dest> <account|-> <ports|-> <site id|->`); nothing is
# guessed from the content. Panel files (its own vhosts, terminal proxies,
# conf.d) are checked as before.
CTX = {"account": None, "ports": set(), "siteid": None}
SITE_FILE = re.compile(r"/etc/nginx/sites-available/(?!amira-solo-|amira-acme-)(?!webmail\.conf)(" + NAME + r")\.conf(\.presuspend)?")
SNIPPET_FILE = re.compile(r"/etc/nginx/amira\.d/(?!terminal/)(" + NAME + r")/(" + NAME + r")")
# Server-level directives only the panel's own server block may use.
NGX_SITE_BLOCK_ONLY = {"listen", "server_name", "disable_symlinks", "ssl_certificate", "ssl_certificate_key",
                       "ssl_trusted_certificate", "ssl_dhparam", "ssl_protocols", "ssl_ciphers",
                       "ssl_prefer_server_ciphers", "ssl_session_cache", "ssl_session_timeout",
                       "ssl_session_tickets", "ssl_stapling", "ssl_stapling_verify", "ssl_ecdh_curve",
                       "ssl_early_data", "ssl_buffer_size", "ssl_reject_handshake", "http2", "http3", "quic_retry"}
# Never in a site's files (http-level, network-wide, or trust settings).
NGX_NOT_IN_SITES = {"set_real_ip_from", "real_ip_header", "real_ip_recursive", "ssl_conf_command", "upstream",
                    "zone", "fastcgi_cache_path", "proxy_cache_path", "limit_req_zone",
                    "limit_conn_zone", "log_format", "geo", "split_clients", "resolver", "map", "map_hash_bucket_size",
                    "map_hash_max_size", "server_names_hash_bucket_size", "server_names_hash_max_size",
                    "variables_hash_max_size", "variables_hash_bucket_size", "types_hash_max_size",
                    "types_hash_bucket_size", "open_log_file_cache"}
NGX_REL_INCLUDES = {"fastcgi_params", "fastcgi.conf", "snippets/fastcgi-php.conf", "mime.types", "proxy_params"}
LOOPBACK = re.compile(r"(127\.[0-9.]+|localhost|\[::1\]|0\.0\.0\.0|\[::\])")
PHP_VALUE_BLOCKED = {"disable_functions", "disable_classes", "open_basedir", "doc_root", "extension_dir",
                     "extension", "zend_extension", "include_path", "sendmail_path", "auto_prepend_file",
                     "auto_append_file", "user_dir", "mail.log", "error_log", "session.save_handler"}
PHP_PATH_KEYS = {"upload_tmp_dir", "session.save_path", "sys_temp_dir", "soap.wsdl_cache_dir"}
PHP_VALUE_LIMITS = {
    # (The same ranges the PHP page checks; never memory_limit = -1.)
    "memory_limit": r"[0-9]{1,6}[KMG]", "upload_max_filesize": r"[0-9]{1,6}[KMG]",
    "post_max_size": r"[0-9]{1,6}[KMG]", "max_execution_time": r"[0-9]{1,5}",
    "max_input_time": r"-1|[0-9]{1,5}", "max_input_vars": r"[0-9]{1,6}",
    "max_file_uploads": r"[0-9]{1,5}", "session.gc_maxlifetime": r"[0-9]{1,9}",
}
# The settings a site may set — an
# allowlist (services::php::ALLOWED_SETTINGS, the same list). A site's
# MiraServe ini is read with system rights.
PHP_VALUE_ALLOWED = {"memory_limit", "max_execution_time", "max_input_time", "max_input_vars", "max_input_nesting_level", "post_max_size", "upload_max_filesize", "max_file_uploads", "display_errors", "display_startup_errors", "log_errors", "error_reporting", "html_errors", "date.timezone", "default_charset", "default_socket_timeout", "short_open_tag", "output_buffering", "implicit_flush", "zlib.output_compression", "zlib.output_compression_level", "session.gc_maxlifetime", "session.gc_probability", "session.gc_divisor", "session.cookie_lifetime", "session.cookie_secure", "session.cookie_httponly", "session.cookie_samesite", "session.cookie_path", "session.cookie_domain", "session.use_strict_mode", "session.use_only_cookies", "session.use_cookies", "session.name", "session.cache_limiter", "session.cache_expire", "session.sid_length", "session.sid_bits_per_character", "session.save_path", "upload_tmp_dir", "sys_temp_dir", "soap.wsdl_cache_dir", "soap.wsdl_cache_enabled", "soap.wsdl_cache_ttl", "arg_separator.output", "arg_separator.input", "precision", "serialize_precision", "ignore_user_abort", "user_agent", "pcre.backtrack_limit", "pcre.recursion_limit", "pcre.jit", "allow_url_fopen", "expose_php", "intl.default_locale", "mbstring.language", "mbstring.substitute_character", "mail.add_x_header", "auto_detect_line_endings", "opcache.enable"}


def php_value_ok(value, account):
    """fastcgi_param PHP_VALUE "k=v\\nk=v" in a site's files: no blocked
    key, paths only in the account's home or /tmp (F2: no other account's)."""
    for line in value.split("\n"):
        line = line.strip()
        if not line:
            continue
        k, sep, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if not sep or not re.fullmatch(r"[a-z0-9_.]{1,64}", k) or re.search(r"[\"$;{}\\]", v):
            die(f"refused content: PHP setting {line[:60]!r}")
        if k in PHP_VALUE_BLOCKED or k not in PHP_VALUE_ALLOWED:
            die(f"refused content: PHP setting {k} cannot be set per site")
        # The limits keep the grammar of the panel's own fields.
        if k in PHP_VALUE_LIMITS and not re.fullmatch(PHP_VALUE_LIMITS[k], v):
            die(f"refused content: PHP setting {k} value {v[:40]!r}")
        if k in PHP_PATH_KEYS:
            if not (clean_path(v) and account and (v.rstrip("/") + "/").startswith(f"/home/{account}/")):
                die(f"refused content: PHP setting {k} must stay in the account's own folders")


def ngx_proxy_ok(name, arg, ports, owner):
    """A site's backend: its own PHP socket, a loopback port its account
    owns, a load balancer upstream, or a host elsewhere; never a unix socket
    and never another local port (the panel 3090, MySQL, Redis, rspamd...)."""
    low = arg.lower()
    if name == "fastcgi_pass":
        if owner and re.fullmatch(r"unix:/run/php/php[0-9]\.[0-9]-fpm-" + re.escape(owner) + r"\.sock", arg):
            return True
        m = re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})", arg)
        return bool(m and int(m.group(2)) in ports)
    if "unix:" in low or "$" in arg:
        return False
    m = re.fullmatch(r"(?:https?|grpcs?)://([^/:\s]+|\[[0-9a-fA-F:]+\])(?::([0-9]{1,5}))?(/[^\s;{}]*)?", arg)
    if not m:
        return False
    host, port = m.group(1), m.group(2)
    if LOOPBACK.fullmatch(host):
        return port is not None and int(port) in ports
    if re.fullmatch(r"amira_lb_[0-9a-f]{32}", host):
        return True
    return True


def nginx_ok(text, path=""):
    m_site, m_snip = SITE_FILE.fullmatch(path), SNIPPET_FILE.fullmatch(path)
    site = m_site or m_snip
    if site:
        domain = site.group(1)
        owner = CTX["account"]
        if not owner or not hosting_account(owner):
            if not DRYRUN:
                die("refused content: a site's file needs its hosting account (config-put <dest> <account> ...)")
        ports, siteid = CTX["ports"], CTX["siteid"]
        home = (f"/home/{owner}/",) if owner else ()
        logs = re.compile(r"/var/log/nginx/" + re.escape(domain) + r"\.(access|error)\.log")
        certs = (f"/opt/amira-solo/ssl/certs/{domain}/", f"/etc/letsencrypt/live/{domain}/")
    stack = []
    for words, ender in ngx_tokens(text):
        if ender == "}":
            if stack:
                stack.pop()
            else:
                die("refused content: unbalanced braces")
            continue
        name, args = words[0], words[1:]
        low = name.lower()
        in_data = bool(stack) and stack[-1] in NGX_DATA_BLOCKS
        if ender == "{":
            stack.append(low)
        if in_data and low != "include":
            continue
        if low not in NGX_ALLOWED:
            die(f"refused content: nginx directive {name!r} is not allowed")
        a = args[0] if args else ""
        if site:
            if low in NGX_NOT_IN_SITES:
                die(f"refused content: {name} is not allowed in a site's configuration")
            if m_snip and low in NGX_SITE_BLOCK_ONLY:
                die(f"refused content: {name} belongs to the panel's server block, not to a snippet")
            if low == "listen":
                if "default_server" in args or not re.fullmatch(r"(\[::\]:)?(80|443)", a) \
                        or any(x not in ("ssl", "http2", "quic", "reuseport") for x in args[1:]):
                    die("refused content: listen only on 80/443 without default_server")
            elif low == "server_name":
                for n in args:
                    if not (n == domain or n.endswith("." + domain)):
                        die(f"refused content: server_name {n!r} is not this site's name")
            elif low == "disable_symlinks":
                if a != "if_not_owner" or any(x != f"from=/home/{owner}" for x in args[1:]):
                    die("refused content: disable_symlinks must stay if_not_owner")
            elif low in ("ssl_certificate", "ssl_certificate_key", "ssl_trusted_certificate"):
                if not (clean_path(a) and a.startswith(certs)):
                    die(f"refused content: {name} must be this site's own certificate")
            elif low in ("ssl_dhparam",):
                die(f"refused content: {name}")
            elif low in ("access_log", "error_log"):
                if not (a in ("off",) or (clean_path(a) and logs.fullmatch(a))):
                    die(f"refused content: {name} must be this site's own log file")
            elif low == "include":
                own = f"/etc/nginx/amira.d/{domain}/"
                if not (a in NGX_REL_INCLUDES or (clean_path(a.replace("*", "x")) and a.startswith(own)
                                                  and ".." not in a and include_name_ok(a))):
                    die(f"refused content: include {a!r} is not this site's own folder")
            elif low == "auth_basic_user_file":
                if not (siteid and clean_path(a) and a.startswith(f"/etc/nginx/amira-auth/{siteid}/")):
                    die("refused content: auth_basic_user_file must be this site's own")
            elif low in ("root", "alias"):
                if not (clean_path(a) and (home and (a.rstrip("/") + "/").startswith(home)
                                           or a.startswith("/opt/amira-solo/acme-challenges"))):
                    die(f"refused content: {name} {a!r} is outside this site's account")
            elif low in ("fastcgi_pass", "proxy_pass"):
                if not ngx_proxy_ok(low, a, ports, owner):
                    die(f"refused content: {name} {a!r} is not this site's own backend")
            elif low == "fastcgi_param" and a.upper() in ("PHP_VALUE", "PHP_ADMIN_VALUE"):
                if a.upper() == "PHP_ADMIN_VALUE":
                    die("refused content: PHP_ADMIN_VALUE")
                php_value_ok(args[1] if len(args) > 1 else "", owner)
            elif low == "modsecurity_rules" and args:
                modsec_ok(" ".join(args), inline=True)
            elif low == "modsecurity_rules_file":
                if not (clean_path(a) and a.startswith(f"/etc/nginx/amira.d/{domain}/") and include_name_ok(a)):
                    die("refused content: modsecurity_rules_file must be in this site's folder")
            continue
        # Panel files (its own vhosts, terminal proxies, conf.d, upstreams).
        if low in ("access_log", "error_log") and args:
            if not (a in ("off", "stderr") or a.startswith("syslog:")
                    or (clean_path(a) and a.startswith("/var/log/nginx/"))):
                die(f"refused content: {name} must write a fixed file below /var/log/nginx/")
        elif low in ("fastcgi_cache_path", "proxy_cache_path"):
            if not (clean_path(a) and a.startswith("/var/cache/nginx/")):
                die(f"refused content: {name} must be below /var/cache/nginx/")
        elif low == "include":
            rel_ok = a in NGX_REL_INCLUDES or (not a.startswith("/") and ".." not in a.split("/") and "$" not in a
                                               and include_name_ok(a))
            if not (rel_ok or (clean_path(a.replace("*", "x")) and a.startswith(NGX_READ_OK) and include_name_ok(a))):
                die(f"refused content: include {a!r} is outside the server's configuration folders")
        elif low == "modsecurity_rules_file":
            # The ModSecurity configuration and the CRS only — never a file
            # in /etc/nginx.
            if not (clean_path(a) and (a == "/etc/modsecurity/modsecurity.conf"
                                       or a.startswith(("/etc/modsecurity/", "/usr/share/modsecurity-crs/")))):
                die("refused content: modsecurity_rules_file outside the ModSecurity folders")
        elif low in ("ssl_certificate", "ssl_certificate_key", "ssl_trusted_certificate", "ssl_dhparam"):
            if not (clean_path(a) and a.startswith(NGX_CERT_OK)):
                die(f"refused content: {name} {a!r} is outside the certificate folders")
        elif low == "auth_basic_user_file":
            if not (clean_path(a) and a.startswith("/etc/nginx/amira-auth/")):
                die("refused content: auth_basic_user_file outside /etc/nginx/amira-auth/")
        elif low in ("root", "alias"):
            if not (clean_path(a) and (a.startswith(NGX_ROOT_OK) or a.rstrip("/") in [p.rstrip("/") for p in NGX_ROOT_OK])):
                die(f"refused content: {name} {a!r} is outside the panel's folders")
        elif low in ("fastcgi_pass", "proxy_pass"):
            if "unix:" in a.lower() or "$" in a:
                die(f"refused content: {name} {a!r}")
        elif low == "ssl_conf_command":
            die("refused content: ssl_conf_command")
        elif low == "modsecurity_rules" and args:
            modsec_ok(" ".join(args), inline=True)
    if stack:
        die("refused content: unbalanced braces")


def include_name_ok(a):
    """An include (or a rules file) names checked configuration only: never a
    temporary file, a quarantined, suspended-backup or hidden file, and a
    pattern only of `.conf` files. sites-enabled
    holds only links to checked `.conf` files."""
    last = a.rsplit("/", 1)[-1]
    if a == "/etc/nginx/sites-enabled/*":
        return True
    if last.startswith(".") or a.endswith((".tmp", ".quarantined", ".presuspend")) or ".amira-" in last:
        return False
    if any(c in a for c in "*?["):
        # `.inc` too: the WAF Host guard (`amira-waf-host*.inc`, a glob so a
        # site without the WAF loads nothing).
        return last.endswith((".conf", ".inc")) and "*" in last and not any(c in a.rsplit("/", 1)[0] for c in "*?[")
    return last.endswith((".conf", ".inc", ".geo", ".types")) or a in NGX_REL_INCLUDES


MODSEC_BANNED = ("secremoterules", "secrulescript", "secguardianlog", "secruleperftime", "secunicodemapfile",
                 "secconnengine", "secwebappid")
# Logs: the panel's one audit log, or a root-only folder (never anywhere
# under /var/log/: /var/log/amira-solo is the panel user's, and root opens
# these logs).
MODSEC_LOGS = ("/var/log/modsec_audit.log", "/var/log/modsecurity/")
MODSEC_PATHS = {"secauditlog": MODSEC_LOGS, "secauditlog2": MODSEC_LOGS,
                "secauditlogstoragedir": ("/var/log/modsecurity/",), "secdebuglog": ("/var/log/modsecurity/",),
                "secdatadir": ("/tmp/", "/var/cache/modsecurity/"), "sectmpdir": ("/tmp/", "/var/cache/modsecurity/"),
                "secuploaddir": ("/tmp/", "/var/cache/modsecurity/"),
                "include": ("/etc/modsecurity/", "/usr/share/modsecurity-crs/"),
                "secrulesfile": ("/etc/modsecurity/", "/usr/share/modsecurity-crs/")}
# modsecurity.conf: an allowlist (it was a denylist: anything not banned
# passed). What render_modsec_conf and the installer write, and the CRS's
# own rule directives.
MODSEC_CONF_OK = frozenset((
    "secruleengine", "secrequestbodyaccess", "secresponsebodyaccess", "secrequestbodylimit",
    "secrequestbodynofileslimit", "secrequestbodylimitaction", "secrequestbodyinmemorylimit",
    "secrequestbodyjsondepthlimit", "secargumentslimit", "secresponsebodylimit", "secresponsebodylimitaction",
    "secresponsebodymimetype", "secauditengine", "secauditlogrelevantstatus", "secauditlogparts",
    "secauditlogtype", "secauditlogformat", "secauditlog", "secauditlog2", "secauditlogstoragedir",
    "secdebuglog", "secdebugloglevel", "sectmpdir", "secdatadir", "secuploaddir", "secuploadkeepfiles",
    "secrule", "secaction", "secmarker", "secdefaultaction", "secruleremovebyid", "secruleremovebytag",
    "secruleremovebymsg", "secruleupdatetargetbyid", "secruleupdatetargetbytag", "secruleupdatetargetbymsg",
    "secruleupdateactionbyid", "secpcrematchlimit", "secpcrematchlimitrecursion", "seccollectiontimeout",
    "secargumentseparator", "seccookieformat", "secstatusengine", "seccomponentsignature", "include",
))
# Inside a site's nginx snippet: rules only, never a file or a log.
MODSEC_INLINE_OK = ("secrule", "secruleremovebyid", "secruleremovebytag", "secruleremovebymsg",
                    "secruleupdatetargetbyid", "secruleupdatetargetbytag", "secruleupdateactionbyid",
                    "secaction", "secruleengine", "secmarker", "secdefaultaction")
# Operators that read a file as root.
MODSEC_FILE_OPS = re.compile(r"@(inspectFile|pmFromFile|pmf|ipMatchFromFile|ipMatchF|validateDTD|validateSchema|"
                             r"geoLookup|rbl)\b", re.I)


def modsec_ok(text, inline=False):
    if MODSEC_FILE_OPS.search(text) or "exec:" in text.lower():
        die("refused content: ModSecurity operators that read files or run programs are not allowed")
    for line in text.replace("\\\n", " ").splitlines():
        words = line.strip().split(None, 1)
        if not words or words[0].startswith("#"):
            continue
        key = words[0].lower()
        if inline:
            for k in re.findall(r"(?i)\b(Sec[A-Za-z0-9]+|Include)\b", line):
                if k.lower() not in MODSEC_INLINE_OK and not line.lstrip().lower().startswith("secrule "):
                    die(f"refused content: ModSecurity {k} is not allowed in a site snippet")
            if key not in MODSEC_INLINE_OK:
                die(f"refused content: ModSecurity {words[0]} is not allowed in a site snippet")
            continue
        if key in MODSEC_BANNED or "lua" in key or key not in MODSEC_CONF_OK:
            die(f"refused content: ModSecurity {words[0]} is not allowed")
        if key in MODSEC_PATHS:
            arg = (words[1] if len(words) > 1 else "").strip().strip('"')
            ok_paths = MODSEC_PATHS[key]
            if not (clean_path(arg) and any(arg == p or (p.endswith("/") and arg.startswith(p)) for p in ok_paths)):
                die(f"refused content: ModSecurity {words[0]} {arg!r} is outside its folders")


FPM_KEYS = re.compile(r"(pm|pm\.(max_children|start_servers|min_spare_servers|max_spare_servers|max_requests|"
                      r"process_idle_timeout)|catch_workers_output|decorate_workers_output|"
                      r"request_terminate_timeout|clear_env|security\.limit_extensions)")
# The php.ini settings a pool may set, each with its value grammar
# (paths: the account's own home and /tmp only).
FPM_INI = {
    "memory_limit": r"-1|[0-9]{1,6}[KMG]?", "upload_max_filesize": r"[0-9]{1,6}[KMG]?",
    "post_max_size": r"[0-9]{1,6}[KMG]?", "max_execution_time": r"[0-9]{1,6}", "max_input_time": r"-?[0-9]{1,6}",
    "max_input_vars": r"[0-9]{1,7}", "display_errors": r"(?i)on|off|0|1|stderr|stdout",
    "log_errors": r"(?i)on|off|0|1", "short_open_tag": r"(?i)on|off|0|1",
    "date.timezone": r"[A-Za-z0-9_/+-]{1,64}", "disable_functions": r"[A-Za-z0-9_,]{0,4000}",
    "session.gc_maxlifetime": r"[0-9]{1,9}", "allow_url_fopen": r"(?i)on|off|0|1",
    "expose_php": r"(?i)on|off|0|1", "error_reporting": r"[A-Z_&~| 0-9]{1,200}",
    "output_buffering": r"(?i)on|off|[0-9]{1,9}", "zlib.output_compression": r"(?i)on|off|0|1",
    "opcache.enable": r"(?i)on|off|0|1",
}
FPM_INI_PATHS = ("open_basedir", "session.save_path", "error_log", "upload_tmp_dir", "sys_temp_dir",
                 "soap.wsdl_cache_dir")


def fpm_pool_ok(text, path):
    user = re.search(r"/(" + USR + r")\.conf$", path).group(1)
    sock = re.compile(r"/run/php/php[0-9]\.[0-9]-fpm-" + re.escape(user) + r"\.sock")
    seen = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("["):
            if line != f"[{user}]" or "section" in seen:
                die("refused content: a pool file holds exactly its own user's pool")
            seen.add("section")
            continue
        key, sep, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if not sep or "\0" in val:
            die("refused content: a pool line must be key = value")
        if key in ("user", "group"):
            if val != user:
                die("refused content: a pool runs as its own hosting user")
            seen.add(key)
        elif key == "listen":
            if not sock.fullmatch(val):
                die("refused content: a pool listens on its own socket")
        elif key in ("listen.owner", "listen.group"):
            if val != "www-data":
                die("refused content: the socket belongs to www-data")
        elif key == "listen.mode":
            if val not in ("0660", "0600"):
                die("refused content: listen.mode")
        elif re.fullmatch(r"env\[(TMPDIR|TMP|TEMP)\]", key):
            # The account's own temporary folder for C libraries.
            if val != f"/home/{user}/tmp":
                die("refused content: a pool's TMPDIR is the account's own tmp folder")
        elif re.fullmatch(r"php_(admin_)?(value|flag)\[([a-z0-9_.]{1,64})\]", key):
            ini = re.fullmatch(r"php_(admin_)?(value|flag)\[([a-z0-9_.]{1,64})\]", key).group(3)
            if ini in FPM_INI_PATHS:
                for part in val.split(":"):
                    if not part:
                        continue
                    if not (clean_path(part) and (part.rstrip("/") + "/").startswith(
                            (f"/home/{user}/", "/usr/share/php/"))):  # not the shared /tmp (2nd review, 7)
                        die(f"refused content: {ini} {part!r} is outside the account's own folders")
            elif ini in FPM_INI:
                if not re.fullmatch(FPM_INI[ini], val):
                    die(f"refused content: {ini} value {val[:40]!r}")
            else:
                die(f"refused content: php setting {ini!r} is not allowed in a pool")
        elif not FPM_KEYS.fullmatch(key):
            die(f"refused content: pool setting {key!r} is not allowed")
    if not {"section", "user", "group"} <= seen:
        die("refused content: a pool must name its user and group")


def php_site_ini_ok(text, path):
    """MiraServe variant: one site's PHP settings as a per-folder section of
    PHP-FPM's php.ini (conf.d/90-amira-site-<domain>.ini, written through
    config-put with the site's account). Exactly one [PATH=...] section, in
    that account's own home; every setting passes php_value_ok, as the
    PHP_VALUE of a site's server block does on Nginx."""
    owner = CTX["account"]
    if not owner or not hosting_account(owner):
        if not DRYRUN:
            die("refused content: a site's PHP settings need its hosting account (config-put <dest> <account> ...)")
    sections = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("["):
            m = re.fullmatch(r"\[PATH=(/[^\]\"\x00-\x1f]{1,4000})\]", line)
            if not m or sections or not (owner and clean_path(m.group(1))
                                         and (m.group(1).rstrip("/") + "/").startswith(f"/home/{owner}/")):
                die("refused content: one [PATH=...] section, inside the site's own account")
            sections += 1
            continue
        if not sections:
            die("refused content: PHP settings must follow the site's [PATH=...] section")
        m = re.fullmatch(r'([a-z0-9_.]{1,64}) = "([^"\x00-\x1f]*)"', line)
        if not m:
            die(f"refused content: PHP setting {line[:60]!r}")
        php_value_ok(f"{m.group(1)}={m.group(2)}", owner)
    if sections != 1:
        die("refused content: one [PATH=...] section")


def lines_ok(text, rx, what):
    pat = re.compile(rx)
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not pat.fullmatch(line):
            die(f"refused content: not a {what} line: {line[:80]!r}")


DOVECOT_EXTRA = r"(allow_real_nets=[0-9A-Fa-f.:/,]{1,8000}|userdb_quota_rule=\*:storage=[0-9]{1,9}M)"
MASTER_POOL = re.compile(r"smtp_pool_[A-Za-z0-9_]{1,64}  unix  -  -  y  -  -  smtp")
MASTER_OPT = re.compile(r"  -o (smtp_bind_address6?=[0-9A-Fa-f.:]{2,45}|smtp_helo_name=[A-Za-z0-9.-]{1,253}|"
                        r"syslog_name=postfix/pool-[0-9A-Fa-f.:]{2,45}|default_destination_rate_delay=[0-9]{1,6}s|"
                        r"default_destination_concurrency_limit=[0-9]{1,4})")
MASTER_BEGIN, MASTER_END = "# BEGIN AMIRA IP POOL", "# END AMIRA IP POOL"


def master_cf_ok(text, path):
    """Only the panel's IP-pool block may change; everything else must be
    the file as it is."""
    try:
        with open(fs(path), encoding="utf-8", errors="replace") as f:
            current = f.read()
    except FileNotFoundError:
        die("refused: master.cf is missing")

    def split(t):
        b = t.find(MASTER_BEGIN)
        if b < 0:
            return t, ""
        e = t.find(MASTER_END, b)
        e = len(t) if e < 0 else e + len(MASTER_END)
        return t[:b] + t[e:], t[b:e]

    rest_new, block = split(text)
    rest_old, _ = split(current)
    if rest_new.rstrip("\n") != rest_old.rstrip("\n"):
        die("refused content: only the panel's IP pool block of master.cf may change")
    for line in block.splitlines():
        if line in (MASTER_BEGIN, MASTER_END) or line.startswith("# ") or not line.strip():
            continue
        if not (MASTER_POOL.fullmatch(line) or MASTER_OPT.fullmatch(line)):
            die(f"refused content: master.cf pool line {line[:80]!r}")


DOVECOT_MAIN_APPEND = ("\n# Real mail TLS certificate override (managed by Amira Solo)\n"
                       "!include_try /etc/dovecot/amira-tls.conf\n")


QUARANTINE_MAX_LINES = 20


def quarantine_text(data):
    """The content a quarantined-site marker is stored with: every line an
    Nginx comment (`# ` + the line, control characters removed), at most
    QUARANTINE_MAX_LINES lines of 1000 characters."""
    text = data.decode("utf-8", "replace")
    out = []
    for ln in text.splitlines()[:QUARANTINE_MAX_LINES]:
        ln = "".join(c for c in ln if c == "\t" or (c >= " " and c != "\x7f"))[:1000]
        out.append(ln if ln.startswith("#") else "# " + ln)
    return ("\n".join(out) + "\n").encode() if out else b""


def content_ok(kind, text, path, append=False):
    if kind == "dovecot_main":
        if not (append and text == DOVECOT_MAIN_APPEND):
            die("refused: dovecot.conf only ever gets the TLS include appended")
        return
    if append:
        die("refused: appending is only for dovecot.conf")
    if "\0" in text:
        die("refused content: NUL byte")
    if kind == "nginx":
        nginx_ok(text, path)
    elif kind == "quarantine":
        # Written content has been through quarantine_text; anything moved
        # onto this name must already be comments only.
        if any(ln.strip() and not ln.lstrip().startswith("#") for ln in text.splitlines()):
            die("refused content: a quarantined site file holds comment lines only")
    elif kind == "modsec":
        modsec_ok(text)
    elif kind == "fpm_pool":
        fpm_pool_ok(text, path)
    elif kind == "php_site_ini":
        php_site_ini_ok(text, path)
    elif kind == "master_cf":
        master_cf_ok(text, path)
    elif kind == "geo":
        lines_ok(text, r"\s*(" + IP + r"|default)\s+[01];\s*|\s*}\s*|\s*geo\s+\$[a-z_]{1,64}\s*\{\s*", "geo")
    elif kind == "htpasswd":
        lines_ok(text, r"[A-Za-z0-9._@-]{1,64}:\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}", "htpasswd")
    elif kind == "postmap":
        lines_ok(text, r"[^\s#][^\s]{0,320}\s+[^\s]{1,1000}", "lookup table")
        # No command, include file or pipe transport in a lookup value.
        for ln in text.splitlines():
            val = ln.split(None, 1)[1] if len(ln.split(None, 1)) == 2 else ""
            if re.search(r"(^|[\s,])(\||:include:)|(^|[\s,:])pipe:|\bpipe\b|^/", val):
                die("refused content: lookup values may not be commands, includes or files")
    elif kind == "dovecot_users":
        lines_ok(text, r"[^:\s]{1,320}:[^:\s]{0,512}:5000:5000::/var/mail/vhosts/[A-Za-z0-9._%+@-]{1,253}/"
                       r"[A-Za-z0-9._%+@-]{1,128}::(" + DOVECOT_EXTRA + r"( " + DOVECOT_EXTRA + r")*)?", "Dovecot user")
        if any("/.." in ln or "/./" in ln for ln in text.splitlines()):
            die("refused content: mail home with . or ..")
    elif kind == "dovecot_tls":
        lines_ok(text, r"ssl_(cert|key) = </(opt/amira-solo/ssl|etc/letsencrypt)/[A-Za-z0-9._/@-]{1,300}",
                 "Dovecot TLS")
        if "/.." in text:
            die("refused content: path with ..")
    elif kind == "ftpd_passwd":
        lines_ok(text, r"[A-Za-z0-9._@-]{1,64}:[^:\s]{1,256}:[0-9]{4,10}:[0-9]{4,10}::/home/[A-Za-z0-9._/@-]{1,400}"
                       r":/sbin/nologin", "FTP account")
        for ln in text.splitlines():
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            f = ln.split(":")
            if "/.." in ln or "/./" in ln:
                die("refused content: FTP home with . or ..")
            # The uid/gid are those of the hosting account whose home it is.
            owner = re.match(r"/home/(" + USR + r")(/|$)", f[5])
            pw = hosting_account(owner.group(1)) if owner else None
            if pw is None and not DRYRUN:
                die("refused content: an FTP home must be inside a hosting account's home")
            if pw is not None and (int(f[2]) != pw.pw_uid or int(f[3]) != pw.pw_gid):
                die("refused content: an FTP account runs as the account whose home it opens")
    elif kind == "rspamd":
        if re.search(r"\blua\b|\.include|\bload\b|\bscript\b", text):
            die("refused content: rspamd scripts and includes are not allowed")
        # Maps are the panel's own files, never another file or a URL.
        for m in re.findall(r"""(?:map|url|path|file)\s*[=:]\s*["']?([^"';,\s\]]+)""", text):
            if not (clean_path(m) and m.startswith(("/opt/amira-solo/config/rspamd/", "/etc/rspamd/local.d/",
                                                   "/etc/rspamd/amira/"))):
                die(f"refused content: rspamd map {m!r} is not one of the panel's map files")
    elif kind in ("text",):
        pass
    else:
        die(f"refused: {path} cannot be written with content")


# ---------------------------------------------------------------------------
# Path checks
# ---------------------------------------------------------------------------
def tree_of(path):
    for t in WRITABLE:
        if path == t or path.startswith(t + "/"):
            return t, True
    return None, False


def lexical_ok(path):
    if not path.startswith("/") or "\n" in path or "\0" in path or "//" in path:
        return False
    if path != "/" and path.endswith("/"):
        return False
    return all(c not in ("", ".", "..") for c in path.split("/")[1:]) or path == "/"


# Read-only probes: they report metadata and never write or read content,
# so a link inside the tree is reported, not refused; they run as the
# account whose files they look at (as_owner).
PROBES = {"test", "stat", "realpath", "du", "ls", "clamscan"}
CURRENT_PROG = [None]


def check_path(path, spec):
    if not lexical_ok(path):
        die(f"refused path {path!r}: must be absolute without . or .. components")
    if not fnmatch.fnmatchcase(path, spec.glob):
        return False
    home_class_ok(path)
    if CURRENT_PROG[0] in PROBES:
        return True
    top = spec.top()
    writable_top, writable = tree_of(path)
    if writable:
        cur = writable_top
        rest = path[len(writable_top):].strip("/")
        parts = rest.split("/") if rest else []
        for i, comp in enumerate(parts):
            cur = cur + "/" + comp
            try:
                st = os.lstat(fs(cur))
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode) and not (spec.link_ok and i == len(parts) - 1):
                die(f"refused path {path!r}: {cur} is a symbolic link")
    else:
        base = os.path.realpath(fs(top))
        real = os.path.realpath(fs(path if not spec.link_ok else os.path.dirname(path)))
        if not (real == base or real.startswith(base.rstrip("/") + "/")):
            die(f"refused path {path!r}: it resolves outside {top}")
    if spec.src:
        try:
            st = os.lstat(fs(path))
        except FileNotFoundError:
            if DRYRUN:
                return True
            die(f"refused source {path!r}: missing")
        caller = int(os.environ.get("SUDO_UID", "-1"))
        if not stat.S_ISREG(st.st_mode) or (caller >= 0 and st.st_uid != caller and not DRYRUN):
            die(f"refused source {path!r}: not a regular file of the panel")
    return True


def match_token(tok, arg, prog):
    if isinstance(tok, str):
        if tok == "--unit={unit}":
            return bool(UNIT_ARG.fullmatch(arg))
        return tok == arg
    if isinstance(tok, R):
        if not tok.rx.fullmatch(arg):
            return False
        # A path named by a regex rule (/etc/postfix/main.cf, an app unit)
        # got no check_path: it is opened with no link followed at all.
        if arg.startswith("/"):
            if not lexical_ok(arg):
                return False
            REGEX_PATHS.add(arg)
        return True
    if isinstance(tok, P):
        return check_path(arg, tok)
    raise AssertionError(tok)


def match_shape(shape, args, prog):
    """Token-by-token; a Rep must be the last token."""
    if shape and isinstance(shape[-1], Rep):
        head, rep = shape[:-1], shape[-1].inner
        if len(args) <= len(head):
            return False
        if not all(match_token(t, a, prog) for t, a in zip(head, args)):
            return False
        return all(match_token(rep, a, prog) for a in args[len(head):])
    if len(shape) != len(args):
        return False
    return all(match_token(t, a, prog) for t, a in zip(shape, args))


def shape_of(prog, args):
    for shape in SHAPES.get(prog, []):
        if match_shape(shape, args, prog):
            return shape
    return None


def postsuper_ok(args):
    if len(args) % 2 or not args:
        return False
    flags = set(args[0::2])
    return len(flags) == 1 and flags <= {"-d", "-H"} and all(
        re.fullmatch(r"[A-Za-z0-9]{6,20}", a) for a in args[1::2])


# ---------------------------------------------------------------------------
# Operations that never follow a link in a writable tree
# ---------------------------------------------------------------------------
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def parent_fd(path):
    """(fd of the parent directory, last component), every directory below
    its writable tree's top opened without following links."""
    top, writable = tree_of(path)
    if not writable or path == top:
        parent = os.path.dirname(path)
        return os.open(fs(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), os.path.basename(path)
    fd = os.open(fs(top), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    parts = path[len(top):].strip("/").split("/")
    try:
        for comp in parts[:-1]:
            nfd = os.open(comp, O_DIR, dir_fd=fd)
            os.close(fd)
            fd = nfd
    except OSError as e:
        os.close(fd)
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            die(f"refused path {path!r}: a folder on the way is a symbolic link")
        raise
    return fd, parts[-1]


def dir_fd(path):
    """The directory `path` itself, opened without following links."""
    dfd, name = parent_fd(path)
    try:
        return os.open(name, O_DIR, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            die(f"refused path {path!r}: not a plain folder")
        raise
    finally:
        os.close(dfd)


# Paths that matched a regex token (match_token): never through a link.
REGEX_PATHS = set()


def open_nofollow(path, flags, mode=0o666):
    if not tree_of(path)[1] and path not in REGEX_PATHS:
        # Root-only tree: its resolved path was checked to stay inside.
        return os.open(fs(path), flags | os.O_NONBLOCK | os.O_CLOEXEC, mode)
    dfd, name = parent_fd(path)
    try:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode, dir_fd=dfd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            die(f"refused path {path!r}: it is a symbolic link")
        raise
    finally:
        os.close(dfd)


def open_read(path):
    """A regular file for reading (B7): never blocks on a FIFO or device,
    never follows a link in a writable tree."""
    fd = open_nofollow(path, os.O_RDONLY | os.O_NONBLOCK)
    regular_or_die(fd, path)
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
    return fd


def read_nofollow(path, cap=CONTENT_CAP):
    """`read_all`, but the last component is never followed, in any tree
    (a root-only tree too): a link is refused. The `mv` of a managed file
    reads its source this way (its callers move regular temporary files)."""
    dfd, name = parent_fd(path)
    try:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                die(f"refused path {path!r}: it is a symbolic link")
            raise
    finally:
        os.close(dfd)
    try:
        regular_or_die(fd, path)
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        chunks, total = [], 0
        while True:
            c = os.read(fd, 1 << 16)
            if not c:
                break
            total += len(c)
            if total > cap:
                die(f"refused {path!r}: larger than {cap} bytes")
            chunks.append(c)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_all(path, cap=CONTENT_CAP):
    fd = open_read(path)
    try:
        if os.fstat(fd).st_size > cap:
            die(f"refused {path!r}: larger than {cap} bytes")
        # Bounded by what is read, not by the size seen first (a writer may
        # grow the file meanwhile).
        chunks, total = [], 0
        while True:
            c = os.read(fd, 1 << 16)
            if not c:
                break
            total += len(c)
            if total > cap:
                die(f"refused {path!r}: larger than {cap} bytes")
            chunks.append(c)
        return b"".join(chunks)
    finally:
        os.close(fd)


def copy_fd(src, dst):
    while True:
        chunk = os.read(src, 1 << 16)
        if not chunk:
            break
        view = memoryview(chunk)
        while view:
            n = os.write(dst, view)
            view = view[n:]


def write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def regular_or_die(fd, path):
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        die(f"refused {path!r}: not a regular file")


def owner_ids(spec):
    user, _, group = spec.partition(":")
    uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
    if not group:
        gid = -1
    else:
        gid = int(group) if group.isdigit() else grp.getgrnam(group).gr_gid
    return uid, gid


def lchown_path(path, uid, gid):
    dfd, name = parent_fd(path)
    try:
        os.chown(name, uid, gid, dir_fd=dfd, follow_symlinks=False)
    finally:
        os.close(dfd)


def chown_tree(path, uid, gid):
    lchown_path(path, uid, gid)
    dfd, name = parent_fd(path)
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            return
        for _root, dirs, files, rfd in os.fwalk(name, dir_fd=dfd, follow_symlinks=False):
            for n in dirs + files:
                os.chown(n, uid, gid, dir_fd=rfd, follow_symlinks=False)
    finally:
        os.close(dfd)


def chmod_path(path, mode):
    fd = open_nofollow(path, os.O_PATH)
    try:
        if stat.S_ISLNK(os.fstat(fd).st_mode):
            die(f"refused {path!r}: a symbolic link")
        os.chmod(f"/proc/self/fd/{fd}", mode)
    finally:
        os.close(fd)


def mkdir_p(path):
    top, writable = tree_of(path)
    if path == top:
        return
    start = top if writable else "/"
    fd = os.open(fs(start), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for comp in path[len(start):].strip("/").split("/"):
            try:
                nfd = os.open(comp, O_DIR, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(comp, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
                nfd = os.open(comp, O_DIR, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    die(f"refused path {path!r}: a symbolic link or a file is on the way")
                raise
            os.close(fd)
            fd = nfd
    finally:
        os.close(fd)


# --- recursive work, through directory handles only ---------------------
def remove_entry(dfd, name):
    """Delete `name` in the directory `dfd` (a whole folder too), never
    following a link."""
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        try:
            sub = os.open(name, O_DIR, dir_fd=dfd)
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR):
                os.unlink(name, dir_fd=dfd)  # swapped for a link meanwhile
                return
            raise
        try:
            clear_dir(sub)
        finally:
            os.close(sub)
        os.rmdir(name, dir_fd=dfd)
    else:
        os.unlink(name, dir_fd=dfd)


def clear_dir(dfd):
    """Delete everything inside the open directory `dfd`."""
    for name in os.listdir(dfd):
        remove_entry(dfd, name)


SPECIAL_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX


def copy_tree(sfd, dfd, owner=None, prune=False):
    """Copy the contents of directory `sfd` into directory `dfd`: folders,
    regular files and symbolic links (as links); setuid/setgid/sticky bits
    dropped (B2); devices and FIFOs skipped. An entry already in the
    destination is replaced (a folder is merged). `owner` (uid, gid) forces
    the owner of everything copied; otherwise the source's is kept.
    F6: a regular file already in the destination with the same size, mtime,
    mode and owner is left as it is (same inode: an incremental tar of a
    kept staging copy only archives what changed); `prune` also removes what
    the source no longer has."""
    names = os.listdir(sfd)
    if prune:
        keep = set(names)
        for extra in os.listdir(dfd):
            if extra not in keep:
                remove_entry(dfd, extra)
    for name in names:
        st = os.stat(name, dir_fd=sfd, follow_symlinks=False)
        uid, gid = owner if owner else (st.st_uid, st.st_gid)
        mode = stat.S_IMODE(st.st_mode) & ~SPECIAL_BITS
        try:
            dst = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            dst = None
        if stat.S_ISDIR(st.st_mode):
            if dst is not None and not stat.S_ISDIR(dst.st_mode):
                remove_entry(dfd, name)
                dst = None
            if dst is None:
                os.mkdir(name, 0o700, dir_fd=dfd)
            s2 = os.open(name, O_DIR, dir_fd=sfd)
            try:
                d2 = os.open(name, O_DIR, dir_fd=dfd)
            except OSError:
                os.close(s2)
                raise
            try:
                copy_tree(s2, d2, owner, prune)
                os.fchown(d2, uid, gid)
                os.fchmod(d2, mode)
                os.utime(d2, ns=(st.st_atime_ns, st.st_mtime_ns))
            finally:
                os.close(s2)
                os.close(d2)
        elif stat.S_ISREG(st.st_mode):
            if (dst is not None and stat.S_ISREG(dst.st_mode) and dst.st_size == st.st_size
                    and dst.st_mtime_ns == st.st_mtime_ns and stat.S_IMODE(dst.st_mode) == mode
                    and (HARNESS or (dst.st_uid, dst.st_gid) == (uid, gid))):
                continue
            if dst is not None:
                remove_entry(dfd, name)
            s2 = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sfd)
            try:
                if not stat.S_ISREG(os.fstat(s2).st_mode):
                    continue
                d2 = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=dfd)
                try:
                    copy_fd(s2, d2)
                    os.fchown(d2, uid, gid)
                    os.fchmod(d2, mode)
                    os.utime(d2, ns=(st.st_atime_ns, st.st_mtime_ns))
                finally:
                    os.close(d2)
            finally:
                os.close(s2)
        elif stat.S_ISLNK(st.st_mode):
            if dst is not None:
                remove_entry(dfd, name)
            os.symlink(os.readlink(name, dir_fd=sfd), name, dir_fd=dfd)
            os.chown(name, uid, gid, dir_fd=dfd, follow_symlinks=False)


def walk_files(dfd, want_dirs, fn):
    """Call fn(parent_fd, name, stat) for every file (or folder) below dfd,
    never following a link."""
    for name in os.listdir(dfd):
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            if want_dirs:
                fn(dfd, name, st)
            try:
                sub = os.open(name, O_DIR, dir_fd=dfd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    continue
                raise
            try:
                walk_files(sub, want_dirs, fn)
            finally:
                os.close(sub)
        elif stat.S_ISREG(st.st_mode) and not want_dirs:
            fn(dfd, name, st)


def fchmod_at(dfd, name, mode, want_dir):
    flags = (O_DIR if want_dir else os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT):
            return
        raise
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def owner_of_home(path):
    """(uid, gid) to run a probe of `path` as (B6): the account that owns
    the home folder it is in, vmail below /var/mail/vhosts; None for root."""
    parts = path.split("/")
    if path.startswith("/home/") and len(parts) >= 3:
        pw = hosting_account(parts[2])
        if pw:
            return pw.pw_uid, pw.pw_gid
        try:
            st = os.lstat(fs("/home/" + parts[2]))
        except FileNotFoundError:
            return None
        if stat.S_ISDIR(st.st_mode) and st.st_uid >= 1000:
            return st.st_uid, st.st_gid
        return None
    if path.startswith("/var/mail/vhosts/"):
        try:
            pw = pwd.getpwnam("vmail")
            return pw.pw_uid, pw.pw_gid
        except KeyError:
            return None
    return None


def as_user(ids):
    if not ids:
        return None

    def drop():
        os.setgroups([])
        os.setgid(ids[1])
        os.setuid(ids[0])
    return drop


def run(prog, args, pass_fds=(), env=None, cwd_fd=None, user=None):
    if DRYRUN:
        print("RUN " + " ".join([prog] + list(args)))
        sys.exit(0)
    sys.stdout.flush()
    if cwd_fd is not None:
        os.fchdir(cwd_fd)
    if TESTROOT:
        args = [fs(a) if a.startswith(("/home", "/tmp", "/opt/", "/var/", "/etc/", "/run/")) else a for a in args]
    rc = subprocess.run([BIN[prog]] + list(args), pass_fds=tuple(pass_fds), env=env,
                        preexec_fn=as_user(user)).returncode
    sys.exit(rc)


def write_target(path, data, append=False, src_mode=None, checked=False):
    """Write `data` to `path` (tee, single-file cp): content checked for a
    managed root-tree file; never a link; mode explicit (B2). `checked`: a
    copy of a file already inside /etc/nginx (suspend backup)."""
    kind, temp = writes_into(path)
    if kind == "quarantine" and not temp:
        data = quarantine_text(data)
    if kind is not None and not temp and not checked:
        content_ok(kind, data.decode("utf-8", "replace"), path, append)
    base = os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    if tree_of(path)[1]:
        dfd, name = parent_fd(path)
    else:
        dfd, name = os.open(fs(os.path.dirname(path)), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC), \
            os.path.basename(path)
    created = False
    try:
        try:
            fd = os.open(name, base | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
            created = True
        except FileExistsError:
            fd = os.open(name, base | (os.O_APPEND if append else os.O_TRUNC), dir_fd=dfd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            die(f"refused {path!r}: a symbolic link")
        raise
    finally:
        os.close(dfd)
    try:
        regular_or_die(fd, path)
        if path.startswith(ROOT_TREES):
            _k, _t, (o, g, m) = target_of(path)
            if m is not None:
                os.fchown(fd, *owner_ids(f"{o}:{g}"))
                os.fchmod(fd, m)
                write_all(fd, data)
                return
        if created:
            # The source's permission bits (a root-tree file: at least
            # owner-read), never setuid/setgid or executable.
            mode = (src_mode if src_mode is not None else 0o644) & 0o666
            if not tree_of(path)[1]:
                mode |= 0o600
        else:
            mode = stat.S_IMODE(os.fstat(fd).st_mode) & ~(SPECIAL_BITS | 0o111)
        os.fchmod(fd, mode)
        write_all(fd, data)
    finally:
        os.close(fd)


def publish_checked(dst, data):
    """Replace the managed root-tree file `dst` by exactly `data` (already
    checked): a new sibling only this helper creates (a random name no
    caller can address, O_EXCL, never through a link), the target's owner
    and mode, synced, renamed over `dst`. The sibling goes on any failure."""
    _k, _t, (o, g, m) = target_of(dst)
    ddir, dname = parent_fd(dst)
    tmp = f".amira-put-{os.urandom(8).hex()}.tmp"
    renamed = False
    try:
        d = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600,
                    dir_fd=ddir)
        try:
            regular_or_die(d, dst)
            os.fchown(d, *owner_ids(f"{o}:{g}"))
            os.fchmod(d, m if m is not None else 0o644)
            write_all(d, data)
            os.fsync(d)
        finally:
            os.close(d)
        os.rename(tmp, dname, src_dir_fd=ddir, dst_dir_fd=ddir)
        renamed = True
        os.fsync(ddir)
    finally:
        if not renamed:
            try:
                os.unlink(tmp, dir_fd=ddir)
            except FileNotFoundError:
                pass
        os.close(ddir)


def native(prog, args):
    """Single-file operations, never following a link (all trees)."""
    if DRYRUN:
        print("NATIVE " + " ".join([prog] + list(args)))
        sys.exit(0)
    out = sys.stdout.buffer
    if prog == "cat":
        fd = open_read(args[-1])
        if os.fstat(fd).st_size > READ_CAP:
            die(f"refused {args[-1]!r}: larger than {READ_CAP} bytes")
        out.flush()
        copy_fd(fd, 1)
    elif prog == "tail":
        fd = open_read(args[-1])
        size = os.fstat(fd).st_size
        if args[0] == "-c":
            os.lseek(fd, max(0, size - int(args[1])), 0)
            out.flush()
            copy_fd(fd, 1)
        else:
            want, block, data = int(args[1]), 1 << 16, b""
            pos = size
            while pos > 0 and data.count(b"\n") <= want:
                step = min(block, pos)
                pos -= step
                os.lseek(fd, pos, 0)
                data = os.read(fd, step) + data
            lines = data.splitlines(keepends=True)
            out.write(b"".join(lines[-want:] if want else []))
    elif prog == "sha256sum":
        fd = open_read(args[-1])
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            h.update(chunk)
        out.write(f"{h.hexdigest()}  {args[-1]}\n".encode())
    elif prog == "tee":
        append = args[0] == "-a"
        data = sys.stdin.buffer.read(CONTENT_CAP + 1)
        if len(data) > CONTENT_CAP:
            die("refused: content too large")
        write_target(args[-1], data, append)
        out.write(data)
    elif prog == "touch":
        writes_into(args[-1])
        fd = open_nofollow(args[-1], os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK, 0o600)
        os.utime(fd)
        apply_attrs(args[-1])
    elif prog == "chmod":
        mode = int(args[0], 8)
        for p in args[2:]:
            writes_into(p)
            if p.startswith(ROOT_TREES):
                apply_attrs(p)  # S3: never the caller's mode
            else:
                chmod_path(p, mode)
    elif prog == "chown":
        recursive = args[0] == "-R"
        rest = [a for a in args if a not in ("-R", "-h", "--")]
        uid, gid = owner_ids(rest[0])
        for p in rest[1:]:
            writes_into(p)
            if p.startswith(ROOT_TREES):
                apply_attrs(p)  # S3: never the caller's owner
                continue
            if p.startswith("/home/"):
                # Inside a home only that home's account owns files.
                pw = hosting_account(p.split("/")[2])
                if pw is None or uid != pw.pw_uid or gid not in (-1, pw.pw_gid):
                    die(f"refused: files in {'/'.join(p.split('/')[:3])} belong to its account only")
            if p.startswith("/tmp/amira-extract-") and hosting_account(rest[0].split(":")[0]) is None:
                die("refused: an extract folder belongs to a hosting account")
            (chown_tree if recursive else lchown_path)(p, uid, gid)
    elif prog == "mkdir":
        for p in args[2:]:
            writes_into(p)
            mkdir_p(p)
            apply_attrs(p)
    elif prog == "rm":
        for p in args[2:]:
            writes_into(p)
            dfd, name = parent_fd(p)
            try:
                if args[0] == "-rf":
                    remove_entry(dfd, name)
                else:
                    try:
                        if stat.S_ISDIR(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
                            die(f"refused: {p} is a folder")
                        os.unlink(name, dir_fd=dfd)
                    except FileNotFoundError:
                        pass
                    remove_app_env(p)
            finally:
                os.close(dfd)
    elif prog == "cp" and args[0] in ("-a", "-aT"):
        copy_a(args)
    elif prog == "cp":
        src, dst = args[-2], args[-1]
        sfd = open_read(src)
        smode = stat.S_IMODE(os.fstat(sfd).st_mode)
        if os.fstat(sfd).st_size > CONTENT_CAP:
            die(f"refused {src!r}: too large")
        data = b""
        while True:
            c = os.read(sfd, 1 << 16)
            if not c:
                break
            data += c
        # The destination's check ALWAYS runs, whatever the source.
        write_target(dst, data, src_mode=smode)
    elif prog == "mv":
        src, dst = args[-2], args[-1]
        kind, temp = writes_into(dst)
        writes_into(src)
        # Nothing is moved ONTO a temporary name in /etc/nginx.
        if temp and dst.startswith("/etc/nginx/"):
            die(f"refused: {dst} is a temporary name")
        # A managed root-tree file: the bytes checked for the DESTINATION's
        # kind are the bytes published — read once (never through a link),
        # checked, written into a sibling only this helper creates and names
        # (exclusive, no link followed, the target's owner and mode, synced)
        # and renamed over the destination; the source goes afterwards. The
        # caller's file is never renamed: what anyone writes into it after
        # the check is not published.
        if kind is not None and not temp and dst.startswith(ROOT_TREES):
            if norm(src) == norm(dst):
                die(f"refused: {src} is its own destination")
            data = read_nofollow(src)
            content_ok(kind, data.decode("utf-8", "replace"), dst)
            # Effect tests only: another call writing into the source right
            # after the check (scripts/solo-rootfs-harness.py).
            if HARNESS and os.environ.get("AMIRA_ROOTFS_RACE_WRITE"):
                with open(fs(src), "wb") as f:
                    f.write(os.environ["AMIRA_ROOTFS_RACE_WRITE"].encode())
            publish_checked(dst, data)
            apply_attrs(dst)
            sdir, sname = parent_fd(src)
            try:
                try:
                    os.unlink(sname, dir_fd=sdir)
                except FileNotFoundError:
                    pass
            finally:
                os.close(sdir)
            sys.exit(0)
        if kind is not None and not temp:
            content_ok(kind, read_all(src).decode("utf-8", "replace"), dst)
        sdir, sname = parent_fd(src)
        ddir, dname = parent_fd(dst)
        try:
            os.rename(sname, dname, src_dir_fd=sdir, dst_dir_fd=ddir)
            apply_attrs(dst)
        except OSError as e:
            if e.errno != errno.EXDEV:
                raise
            # Across filesystems the destination is replaced whole or not at
            # all, as by a rename: the source is copied into a new sibling
            # of the destination (created exclusively, 0600 while written),
            # which gets the source's owner and mode (what a rename keeps),
            # is synced and renamed over the destination. The sibling goes
            # on any failure; the source only once the rename is done.
            s = os.open(sname, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sdir)
            # (A bounded name: the destination's own may already be 255 bytes.)
            tmp = f".amira-mv-{os.urandom(8).hex()}.tmp"
            renamed = False
            try:
                sst = os.fstat(s)
                if not stat.S_ISREG(sst.st_mode):
                    die(f"refused: {src!r} is not a regular file and cannot cross filesystems")
                d = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                            0o600, dir_fd=ddir)
                try:
                    copy_fd(s, d)
                    os.fchown(d, sst.st_uid, sst.st_gid)
                    os.fchmod(d, stat.S_IMODE(sst.st_mode) & ~SPECIAL_BITS)
                    os.fsync(d)
                finally:
                    os.close(d)
                os.rename(tmp, dname, src_dir_fd=ddir, dst_dir_fd=ddir)
                renamed = True
            finally:
                os.close(s)
                if not renamed:
                    try:
                        os.unlink(tmp, dir_fd=ddir)
                    except FileNotFoundError:
                        pass
            os.unlink(sname, dir_fd=sdir)
            apply_attrs(dst)
    elif prog == "find":
        find_native(args)
    else:
        raise AssertionError(prog)
    sys.exit(0)


def copy_a(args):
    """`cp -a`/`cp -aT`, natively (A1/A2/A3): a folder's contents (-aT) or
    one file or folder (-a) copied through directory handles. A restore into
    a home or a mail folder gets the owner of that home / vmail."""
    src, dst = args[-2], args[-1]
    owner = None
    if dst.startswith("/home/"):
        owner = owner_of_home(dst)
        if owner is None:
            die(f"refused: {dst} is not in a hosting account's home")
    elif dst.startswith("/var/mail/vhosts/"):
        owner = owner_of_home(dst)
    sdir, sname = parent_fd(src)
    try:
        st = os.stat(sname, dir_fd=sdir, follow_symlinks=False)
    except FileNotFoundError:
        die(f"{src}: no such file or folder")
    ddir, dname = parent_fd(dst)
    try:
        if stat.S_ISDIR(st.st_mode):
            sfd = os.open(sname, O_DIR, dir_fd=sdir)
            try:
                d = None
                try:
                    d = os.stat(dname, dir_fd=ddir, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                if d is not None and not stat.S_ISDIR(d.st_mode):
                    remove_entry(ddir, dname)
                    d = None
                if d is None:
                    os.mkdir(dname, 0o700, dir_fd=ddir)
                dfd = os.open(dname, O_DIR, dir_fd=ddir)
                try:
                    copy_tree(sfd, dfd, owner, prune="--delete" in args)
                    uid, gid = owner if owner else (st.st_uid, st.st_gid)
                    if args[0] == "-a" or d is None:
                        os.fchown(dfd, uid, gid)
                        os.fchmod(dfd, stat.S_IMODE(st.st_mode) & ~SPECIAL_BITS)
                finally:
                    os.close(dfd)
            finally:
                os.close(sfd)
        elif stat.S_ISREG(st.st_mode) and args[0] == "-a":
            remove_entry(ddir, dname)
            s = os.open(sname, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sdir)
            try:
                d = os.open(dname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                            dir_fd=ddir)
                try:
                    copy_fd(s, d)
                    uid, gid = owner if owner else (st.st_uid, st.st_gid)
                    os.fchown(d, uid, gid)
                    os.fchmod(d, stat.S_IMODE(st.st_mode) & ~SPECIAL_BITS)
                    os.utime(d, ns=(st.st_atime_ns, st.st_mtime_ns))
                finally:
                    os.close(d)
            finally:
                os.close(s)
        else:
            die(f"refused: {src} is not a plain folder")
    finally:
        os.close(sdir)
        os.close(ddir)


def find_native(args):
    """The find shapes that change files (A5): done here, never following
    a link (the old pinned /proc/self/fd start made find do nothing)."""
    start = args[0]
    top = dir_fd(start)
    try:
        if args[1:] == ["-mindepth", "1", "-delete"]:
            clear_dir(top)
        elif args[1:3] == ["-type", "d"] and "-exec" in args:
            walk_files(top, True, lambda d, n, st: fchmod_at(d, n, 0o700, True))
        elif args[1:3] == ["-type", "f"] and "-exec" in args:
            walk_files(top, False, lambda d, n, st: fchmod_at(d, n, 0o600, False))
        elif start == "/var/log":  # ( -name *.gz -o -name *.old ) -type f -delete
            walk_files(top, False, lambda d, n, st: (n.endswith((".gz", ".old")) and os.unlink(n, dir_fd=d)))
        elif start == "/tmp":  # -type f -mtime +7 -delete
            import time
            limit = time.time() - 8 * 86400
            walk_files(top, False, lambda d, n, st: (st.st_mtime < limit and os.unlink(n, dir_fd=d)))
        elif start == "/var/cache/nginx":  # -mindepth 2 -type f -delete
            for name in os.listdir(top):
                st = os.stat(name, dir_fd=top, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    sub = os.open(name, O_DIR, dir_fd=top)
                    try:
                        walk_files(sub, False, lambda d, n, s: os.unlink(n, dir_fd=d))
                    finally:
                        os.close(sub)
        else:
            raise AssertionError(args)
    finally:
        os.close(top)


# ---------------------------------------------------------------------------
# Systemd units from validated fields
# ---------------------------------------------------------------------------
def sd_quote(arg):
    if re.search(r"[\x00-\x1f\x7f]", arg):
        die("refused unit: control character in a command argument")
    q = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{q}"'


ACME_WEBROOT = "/opt/amira-solo/acme-webroot"


def acme_token(verb, token):
    """`acme-token put|remove <token>`: the HTTP-01 answer MiraServe serves
    from its server-level `acme-webroot` (1a77e01). MiraServe serves a token
    only when the folder and the file are root's (or its own) and not
    group/other-writable, so the panel user cannot write them: this helper
    does, root:root 0755 folders and a 0644 file, written new and renamed,
    no link followed. The content is a key authorisation (RFC 8555 8.1:
    "<token>.<thumbprint>", the SHA-256 JWK thumbprint in base64url: 43
    characters) — written exactly so, without a line end: MiraServe
    (4561ea8) answers a token file only with that content."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", token):
        die("refused: not an ACME token")
    data = b""
    if verb == "put":
        data = sys.stdin.buffer.read(4097)
        if DRYRUN and not data:
            print(f"ACME {verb} {token}")  # shape check only (scripts/check-solo-sudo-shapes.sh)
            sys.exit(0)
        text = data.decode("ascii", "replace").strip()
        if len(data) > 4096 or not re.fullmatch(re.escape(token) + r"\.[A-Za-z0-9_-]{43}", text):
            die("refused: the content is not this token's key authorisation")
        data = text.encode()
    if DRYRUN:
        print(f"ACME {verb} {token}")
        sys.exit(0)
    fd = os.open(fs("/opt/amira-solo"), O_DIR)
    try:
        for name in ("acme-webroot", ".well-known", "acme-challenge"):
            try:
                os.mkdir(name, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            nfd = os.open(name, O_DIR, dir_fd=fd)
            os.close(fd)
            fd = nfd
            st = os.fstat(fd)
            if (st.st_uid, st.st_gid) != (0, 0):
                os.fchown(fd, 0, 0)
            if stat.S_IMODE(st.st_mode) != 0o755:
                os.fchmod(fd, 0o755)
        if verb == "remove":
            try:
                os.unlink(token, dir_fd=fd)
            except FileNotFoundError:
                pass
            sys.exit(0)
        tmp = f".{token}.amira-{os.getpid()}.tmp"
        f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=fd)
        try:
            write_all(f, data)
            os.fchown(f, 0, 0)
            os.fchmod(f, 0o644)
        finally:
            os.close(f)
        os.rename(tmp, token, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        os.close(fd)
    sys.exit(0)


APP_ENV_DIR = "/etc/amira-solo/app-env"


def write_app_env(unit, text):
    """The app's environment, root:root 0600 in a root-only folder (new file +
    rename; no link followed)."""
    for d, mode in (("/etc/amira-solo", 0o755), (APP_ENV_DIR, 0o700)):
        try:
            os.mkdir(fs(d), mode)
        except FileExistsError:
            pass
        st = os.lstat(fs(d))
        if not stat.S_ISDIR(st.st_mode) or (not TESTROOT and st.st_uid != 0):
            die(f"refused: {d} is not root's folder")
        os.chmod(fs(d), mode)
    dfd = os.open(fs(APP_ENV_DIR), O_DIR)
    try:
        tmp = f".{unit}.env.{os.urandom(8).hex()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            write_all(fd, text.encode())
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        os.rename(tmp, f"{unit}.env", src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def remove_app_env(path):
    """With an app's unit its environment file goes too."""
    m = re.fullmatch(r"/etc/systemd/system/(amira-app-[A-Za-z0-9_.-]{1,128})\.service", path)
    if not m or DRYRUN:
        return
    try:
        dfd = os.open(fs(APP_ENV_DIR), O_DIR)
    except FileNotFoundError:
        return
    try:
        os.unlink(f"{m.group(1)}.env", dir_fd=dfd)
    except FileNotFoundError:
        pass
    finally:
        os.close(dfd)


def unit_install(unit):
    """`unit-install <amira-app-NAME|pm2-usr_x>`, the fields as JSON on
    stdin: {"user", "workdir", "exec": [...], "env": [[k, v], ...], "port"}
    (pm2: {"user"}). The unit text is this helper's fixed template."""
    # 200 variables of 4096 characters, JSON-escaped: up to a few MiB.
    raw = sys.stdin.buffer.read(8 << 20)
    if DRYRUN and not raw:
        print("UNIT " + unit)  # shape check only (scripts/check-solo-sudo-shapes.sh)
        sys.exit(0)
    try:
        spec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        die("refused unit: the fields must be JSON")
    if not isinstance(spec, dict):
        die("refused unit: the fields must be a JSON object")
    user = spec.get("user")
    if not isinstance(user, str) or not re.fullmatch(USR, user):
        die("refused unit: the user must be a hosting account (usr_*)")
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        if not DRYRUN:
            die(f"refused unit: no account {user}")
        pw = None
    if pw is not None and (pw.pw_uid < 1000 or pw.pw_gid < 1000):
        die("refused unit: not a hosting account")
    home = f"/home/{user}"
    if unit.startswith("pm2-"):
        if unit != f"pm2-{user}" or set(spec) - {"user"}:
            die("refused unit: a PM2 unit takes only its own user")
        # 1.28.4 (services::pm2::unit_text, upgrade.sh pm2_unit_text; tests
        # keep the three equal): `pm2 ping` starts the daemon also with
        # nothing saved (`pm2 resurrect` failed then, and with it the unit);
        # the saved apps come back in ExecStartPost, whose failure is ignored.
        text = (f"# amira-pm2-unit 2\n[Unit]\nDescription=PM2 process manager for {user}\nAfter=network.target\n\n"
                f"[Service]\nType=forking\nUser={user}\nGroup={user}\nEnvironment=PM2_HOME={home}/.pm2\n"
                f"Environment=PATH=/usr/local/bin:/usr/bin:/bin\nPIDFile={home}/.pm2/pm2.pid\n"
                f"Restart=on-failure\nExecStart=/usr/local/bin/pm2 ping\nExecStartPost=-/usr/local/bin/pm2 resurrect\n"
                f"ExecReload=/usr/local/bin/pm2 reload all\nExecStop=/usr/local/bin/pm2 kill\n"
                f"NoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths={home}\nPrivateTmp=yes\n\n"
                f"[Install]\nWantedBy=multi-user.target\n")
    else:
        if set(spec) - {"user", "workdir", "exec", "env", "port"}:
            die("refused unit: unknown field")
        workdir, exe, env, port = spec.get("workdir"), spec.get("exec"), spec.get("env", []), spec.get("port")
        if not (isinstance(workdir, str) and re.fullmatch(r"/home/" + re.escape(user) + r"(/[A-Za-z0-9._@+-]{1,255}){1,32}",
                                                         workdir) and lexical_ok(workdir)):
            die("refused unit: the working folder must be inside the account's home")
        if not DRYRUN:
            os.close(dir_fd(workdir))  # exists, no link on the way
        if not (isinstance(exe, list) and exe and all(isinstance(a, str) and a for a in exe)
                and exe[0].startswith("/") and len(exe) <= 64):
            die("refused unit: exec must be a list starting with an absolute program path")
        if not (isinstance(port, int) and 1 <= port <= 65535):
            die("refused unit: port")
        if not (isinstance(env, list) and len(env) <= 500):
            die("refused unit: env must be a list of [key, value]")
        # The app's variables go into a root-only file systemd reads
        # (APP_ENV_DIR/<unit>.env, 0600) — never into the unit, which every
        # account can read (/etc/systemd/system is 0644, and `systemctl show`
        # prints Environment=).
        # PORT is the panel's (an app's own PORT is not taken).
        lines = [f"Environment=PORT={port}", f"EnvironmentFile={APP_ENV_DIR}/{unit}.env"]
        env_text = "# Managed by Amira Solo: the environment of " + unit + "\n"
        for pair in env:
            if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) for x in pair)):
                die("refused unit: env must be a list of [key, value]")
            k, v = pair
            # What an older release stored keeps working: a tab
            # or another control character stays inside the quotes (systemd
            # reads it back exactly); a name starting with a digit is left
            # out (systemd never set it); only a line break, a carriage
            # return or NUL is refused.
            if not re.fullmatch(r"[A-Za-z0-9_]{1,128}", k) or re.search(r"[\n\r\x00]", v):
                die(f"refused unit: environment variable {k[:64]!r}")
            if k[0].isdigit() or k == "PORT":  # only PORT is the panel's; port is the app's
                continue
            # A Unicode noncharacter: systemd ignored such a value in a unit
            # and refuses a whole environment file for it (1.28.6).
            if any(0xFDD0 <= ord(c) <= 0xFDEF or (ord(c) & 0xFFFE) == 0xFFFE for c in v):
                continue
            v = v.replace("\\", "\\\\").replace('"', '\\"')
            env_text += f'{k}="{v}"\n'
        name = unit[len("amira-app-"):]
        text = (f"[Unit]\nDescription=Amira App: {name}\nAfter=network.target\n\n"
                f"[Service]\nType=simple\nUser={user}\nGroup={user}\nWorkingDirectory={workdir}\n"
                f"ExecStart={' '.join(sd_quote(a) for a in exe)}\nRestart=on-failure\nRestartSec=5\n"
                + "\n".join(lines) + "\n"
                f"NoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths={workdir}\nPrivateTmp=yes\n\n"
                f"[Install]\nWantedBy=multi-user.target\n")
    path = f"/etc/systemd/system/{unit}.service"
    if DRYRUN:
        print("UNIT " + path)
        sys.stdout.write(text)
        sys.exit(0)
    if not unit.startswith("pm2-"):
        write_app_env(unit, env_text)
    tmp = fs(f"/etc/systemd/system/.{unit}.service.amira-{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        write_all(fd, text.encode())
        os.fchmod(fd, 0o644)
    finally:
        os.close(fd)
    os.rename(tmp, fs(path))
    sys.exit(0)


if HARNESS:
    _LOG = os.environ["AMIRA_ROOTFS_OWNLOG"]
    _USERS = json.loads(os.environ.get("AMIRA_ROOTFS_USERS", "{}"))

    def _rel(p):
        return p[len(TESTROOT):] if p.startswith(TESTROOT) else p

    def _log(line):
        with open(_LOG, "a") as f:
            f.write(line + "\n")

    def _fchown(fd, uid, gid):
        _log(f"OWN {_rel(os.readlink(f'/proc/self/fd/{fd}'))} {uid} {gid}")

    def _chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        if dir_fd is None and path.startswith("/proc/self/fd/"):
            path = os.readlink(path)
        base = os.readlink(f"/proc/self/fd/{dir_fd}") + "/" if dir_fd is not None else ""
        _log(f"OWN {_rel(base + path)} {uid} {gid}")

    os.fchown, os.chown = _fchown, _chown

    class _Pw:
        def __init__(self, name, d):
            self.pw_name, self.pw_uid, self.pw_gid, self.pw_dir = name, d[0], d[1], d[2]

    def _getpwnam(name):
        if name not in _USERS:
            raise KeyError(name)
        return _Pw(name, _USERS[name])

    def _getgrnam(name):
        if name == "amira-hosting":
            g = _Pw(name, [990, 990, "/"])
            g.gr_gid, g.gr_mem = 990, [n for n in _USERS if n.startswith("usr_")]
            return g
        if name not in _USERS:
            raise KeyError(name)
        g = _Pw(name, _USERS[name])
        g.gr_gid = g.pw_gid
        return g

    pwd.getpwnam, grp.getgrnam = _getpwnam, _getgrnam
    pwd.getpwall = lambda: [_Pw(n, d) for n, d in _USERS.items()]

    def as_user(ids):  # noqa: F811
        if ids:
            _log(f"RUNAS {CURRENT_PROG[0]} {ids[0]} {ids[1]}")
        return None


def main(argv):
    if len(argv) < 1:
        die("usage: rootfs <program> <args...>")
    prog, args = argv[0], [norm(a) for a in argv[1:]]
    if prog == "content-check" and DRYRUN and len(args) == 4:
        CTX["account"] = None if args[1] == "-" else args[1]
        CTX["ports"] = set() if args[2] == "-" else {int(x) for x in args[2].split(",")}
        CTX["siteid"] = None if args[3] == "-" else args[3]
        args = args[:1]
    if prog == "content-check" and DRYRUN and len(args) == 1:
        # Tests only (not root): does this content pass the check of the
        # managed file `args[0]`? The Rust template tests feed every snippet
        # the panel generates through it.
        kind, _temp = target_kind(args[0])
        text = sys.stdin.read()
        if kind == "quarantine":
            text = quarantine_text(text.encode()).decode()
        content_ok(kind, text, args[0])
        sys.exit(0)
    if prog not in BIN:
        die(f"program not allowed: {prog}")
    CURRENT_PROG[0] = prog
    if prog == "find" and "-delete" not in args and "-exec" not in args:
        PROBES.add("find")
    shape = shape_of(prog, args)
    if shape is None or (prog == "postsuper" and not postsuper_ok(args)):
        die(f"shape not allowed: {prog} {' '.join(args)}")
    if prog == "unit-install":
        unit_install(args[0])
    if prog == "acme-token":
        acme_token(args[0], args[1])
    if prog == "config-put":
        dest, account, ports, siteid = args
        if account != "-" and not hosting_account(account) and not DRYRUN:
            die(f"refused: {account} is not a hosting account")
        CTX["account"] = None if account == "-" else account
        CTX["ports"] = set() if ports == "-" else {int(x) for x in ports.split(",")}
        CTX["siteid"] = None if siteid == "-" else siteid
        kind, temp = writes_into(dest)
        if temp or kind in ("dir", "link", "unit"):
            die("refused: config-put writes a managed file")
        data = sys.stdin.buffer.read(CONTENT_CAP + 1)
        if len(data) > CONTENT_CAP:
            die("refused: content too large")
        if DRYRUN:
            if data and kind == "quarantine":
                data = quarantine_text(data)
            if data:  # shape-only checks (recorded calls) send no content
                content_ok(kind, data.decode("utf-8", "replace"), dest)
            print("CONFIG " + dest)
            sys.exit(0)
        write_target(dest, data)
        sys.exit(0)
    # Every path written must be one the panel manages.
    if prog in ("tee", "touch", "cp", "ln"):
        if writes_into(args[-1])[0] == "dovecot_main" and args[0] != "-a":
            die("refused: dovecot.conf only ever gets the TLS include appended")
    elif prog == "mv":
        writes_into(args[-2])
        writes_into(args[-1])
    elif prog == "htpasswd":
        writes_into(args[-2])
    elif prog in ("chmod", "chown", "mkdir", "rm"):
        for a in args:
            if a.startswith("/"):
                writes_into(a)
    if prog == "install" and not DRYRUN:
        path = args[-1]
        uid, gid = owner_ids(f"{args[2]}:{args[4]}")
        mode = int(args[6], 8)
        if path == "/run/amira-solo-terminal":
            try:
                os.mkdir(fs(path), 0o711)
            except FileExistsError:
                pass
            fd = os.open(fs(path), O_DIR)
        else:
            dfd = os.open(fs("/run/amira-solo-terminal"), O_DIR)
            try:
                try:
                    os.mkdir(os.path.basename(path), 0o700, dir_fd=dfd)
                except FileExistsError:
                    pass
                fd = os.open(os.path.basename(path), O_DIR, dir_fd=dfd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    die(f"refused path {path!r}: not a plain folder")
                raise
            finally:
                os.close(dfd)
        try:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        sys.exit(0)
    if prog == "rm" and args[-1].startswith("/home/") and args[-1].count("/") == 2:
        # An account's home folder itself is deleted with the account;
        # any other folder directly under /home may go.
        name = args[-1][len("/home/"):]
        homes = {p.pw_dir.rstrip("/") for p in pwd.getpwall()}
        if args[-1] in homes or re.fullmatch(USR, name):
            die(f"refused: {args[-1]} is an account's home folder")
    if prog in ("cat", "tail", "sha256sum", "tee", "touch", "chmod", "chown", "mkdir", "cp", "mv", "rm") or (
            prog == "find" and ("-delete" in args or "-exec" in args)):
        native(prog, args)
    if prog == "htpasswd" and not DRYRUN:
        sys.stdout.flush()
        rc = subprocess.run([BIN["htpasswd"]] + args).returncode
        apply_attrs(args[-2])
        sys.exit(rc)
    if prog in ("find", "du", "ls") and tree_of(args[0] if prog == "find" else args[-1])[1] and not DRYRUN:
        # Walk from a handle opened without following links, as the
        # account the files belong to (du stays root: sizes only, -P). Each
        # path is run from its own parent folder (du takes several).
        if prog == "find":
            opts, paths, after = [], [args[0]], args[1:]
        else:
            k = args.index("--") + 1
            opts, paths, after = args[:k], args[k:], []
        printed = (prog == "find" and "-printf" not in args) or prog == "du"
        if not printed:
            dfd, name = parent_fd(paths[0])
            run(prog, opts + [name] + after, cwd_fd=dfd, user=owner_of_home(paths[0]))
        rc, lines = 0, []
        for path in paths:
            dfd, name = parent_fd(path)
            user = None if prog == "du" else owner_of_home(path)
            os.fchdir(dfd)
            os.close(dfd)
            out = [name] + after if prog == "find" else opts + [name]
            p = subprocess.run([BIN[prog]] + out, stdout=subprocess.PIPE, preexec_fn=as_user(user))
            rc = rc or p.returncode
            base = os.path.dirname(path).rstrip("/").encode() + b"/"
            for ln in p.stdout.splitlines():
                if prog == "du":
                    size, _, rel = ln.partition(b"\t")
                    lines.append(size + b"\t" + base + rel + b"\n")
                else:
                    lines.append(base + ln + b"\n")
        sys.stdout.buffer.write(b"".join(lines))
        sys.exit(rc)
    if prog in ("stat", "test", "realpath", "clamscan") and not DRYRUN:
        run(prog, args, user=owner_of_home(args[-1]))
    if prog == "tar":
        fds, out = [], list(args)
        c = out.index("-C") + 1
        if not DRYRUN:
            cfd = dir_fd(args[c])
            out[c] = "."
        a = out.index("czf" if "czf" in out else "-czf") + 1
        if not DRYRUN:
            afd = open_nofollow(args[a], os.O_WRONLY | os.O_CREAT, 0o600)
            regular_or_die(afd, args[a])
            os.ftruncate(afd, 0)
            os.set_inheritable(afd, True)
            fds.append(afd)
            out[a] = f"/proc/self/fd/{afd}"
            if "--listed-incremental" in out:
                si = out.index("--listed-incremental") + 1
                sfd = open_nofollow(args[si], os.O_RDWR | os.O_CREAT, 0o600)
                regular_or_die(sfd, args[si])
                os.set_inheritable(sfd, True)
                fds.append(sfd)
                out[si] = f"/proc/self/fd/{sfd}"
            run("tar", out, pass_fds=fds, cwd_fd=cfd)
        run("tar", out)
    env = None
    if prog == "apt-get":
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"}
    if prog == "ufw":
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    run(prog, args, env=env)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except SystemExit:
        raise
    except (OSError, KeyError) as e:
        sys.stderr.write(f"amira-rootfs: {e}\n")
        sys.exit(1)
ROOTFS_EOF
}

solo_account_user_script() {
    cat <<'ACCOUNT_USER_EOF'
#!/usr/bin/env bash
# Amira Solo — hosting account Linux users.
# Generated by installer/solo/lib/sudoers.sh (solo_account_user_script); edit
# it there, not here. Mirrors services::system_user.
#
#   account-user.sh ensure-hosting-group
#   account-user.sh create      <user> <home>       (home must be /home/<user>)
#   account-user.sh join-hosting <user>
#   account-user.sh panel-join  <user>               (amira joins <user>'s group)
#   account-user.sh web-home    <user>               (home <user>:www-data 0750)
#   account-user.sh shell       <user> bash|nologin
#   account-user.sh quota       <user> <soft KiB> <hard KiB>
#   account-user.sh delete      <user>
#   account-user.sh domain-logs <domain>             (a deleted domain's Nginx logs)
#
# Every user it touches other than at creation must already be a hosting
# account: uid and primary gid 5001-65533 (vmail is 5000, nobody 65534) and
# home /home/<user>. Exit 64 = refused.
set -euo pipefail
export LC_ALL=C
# setquota is /usr/sbin on current Ubuntu, /usr/bin on some older layouts.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

HOSTING_GROUP=amira-hosting
PANEL_USER=amira
HOME_BASE=/home
DRYRUN=0
if [ "${AMIRA_ACCOUNT_USER_DRYRUN:-0}" = 1 ]; then
    [ "$(id -u)" -ne 0 ] || { echo "amira-account-user: dry run is not available to root" >&2; exit 64; }
    DRYRUN=1
fi

die() {
    printf 'amira-account-user: %s\n' "$*" >&2
    exit 64
}

# services::system_user::validate_username + DENIED_USERNAMES (system names).
valid_name() {
    [[ "$1" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || return 1
    case "$1" in
        root|admin|amira|amira_*|www-data|nobody|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|backup|list|irc|gnats|systemd-*|messagebus|syslog|sshd|postgres|mysql|redis|postfix|dovecot|vmail|_rspamd|rspamd|clamav|pdns|sudo|adm|docker|ubuntu|nginx|ftp|proftpd|opendkim|lxd)
            return 1 ;;
    esac
}

passwd_of() {
    if [ "$DRYRUN" = 1 ]; then
        printf '%s\n' "${AMIRA_ACCOUNT_USER_FAKE_PASSWD:-}" | awk -F: -v u="$1" '$1 == u' | head -n1
    else
        getent passwd "$1" || true
    fi
}

# The user must exist and be a hosting account.
require_hosting_user() {
    local u="$1" line uid gid home
    valid_name "$u" || die "invalid user name"
    line="$(passwd_of "$u")"
    [ -n "$line" ] || die "no such user: $u"
    IFS=: read -r _ _ uid gid _ home _ <<<"$line"
    [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]] || die "user $u has no numeric uid/gid"
    [ "$uid" -ge 5001 ] && [ "$uid" -le 65533 ] || die "user $u (uid $uid) is not a hosting account"
    [ "$gid" -ge 5001 ] && [ "$gid" -le 65533 ] || die "user $u (gid $gid) is not a hosting account"
    [ "$home" = "$HOME_BASE/$u" ] || die "user $u's home is not $HOME_BASE/$u"
}

run() {
    if [ "$DRYRUN" = 1 ]; then
        printf 'RUN'
        printf ' %q' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

[ "$#" -ge 1 ] || die "usage: account-user.sh <verb> ..."
verb="$1"
shift
case "$verb" in
    ensure-hosting-group)
        [ "$#" -eq 0 ] || die "ensure-hosting-group takes no arguments"
        run groupadd -r -f "$HOSTING_GROUP"
        ;;
    create)
        [ "$#" -eq 2 ] || die "usage: create <user> <home>"
        valid_name "$1" || die "invalid user name"
        [ "$2" = "$HOME_BASE/$1" ] || die "home must be $HOME_BASE/$1"
        [ -z "$(passwd_of "$1")" ] || die "user $1 already exists"
        run useradd -U -G "$HOSTING_GROUP" -K UID_MIN=5001 -K GID_MIN=5001 \
            -m -d "$2" -s /bin/bash -- "$1"
        ;;
    join-hosting)
        [ "$#" -eq 1 ] || die "usage: join-hosting <user>"
        require_hosting_user "$1"
        run usermod -aG "$HOSTING_GROUP" -- "$1"
        ;;
    panel-join)
        [ "$#" -eq 1 ] || die "usage: panel-join <user>"
        require_hosting_user "$1"
        # The user-private group of a hosting account (gid checked above).
        run usermod -aG "$1" -- "$PANEL_USER"
        ;;
    web-home)
        # Tenants cannot read each other's files. The home is the
        # account's, group www-data, 0750: nginx (www-data) and the panel
        # (a www-data member) enter it, other accounts do not. Through the
        # home's own handle, never by its path.
        [ "$#" -eq 1 ] || die "usage: web-home <user>"
        require_hosting_user "$1"
        if [ "$DRYRUN" = 1 ]; then echo "web-home $1"; exit 0; fi
        /usr/bin/python3 -I - "$HOME_BASE/$1" <<'PYWEB' || die "could not set the home's group and mode"
import grp, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
st = os.fstat(fd)
os.fchown(fd, st.st_uid, grp.getgrnam("www-data").gr_gid)
os.fchmod(fd, 0o750)
PYWEB
        ;;
    shell)
        [ "$#" -eq 2 ] || die "usage: shell <user> bash|nologin"
        require_hosting_user "$1"
        case "$2" in
            bash) run usermod -s /bin/bash -- "$1" ;;
            nologin) run usermod -s /usr/sbin/nologin -- "$1" ;;
            *) die "shell must be bash or nologin" ;;
        esac
        ;;
    quota)
        [ "$#" -eq 3 ] || die "usage: quota <user> <soft KiB> <hard KiB>"
        require_hosting_user "$1"
        [[ "$2" =~ ^[0-9]{1,15}$ && "$3" =~ ^[0-9]{1,15}$ ]] || die "quota limits must be numbers"
        run setquota -u "$1" "$2" "$3" 0 0 "$HOME_BASE"
        ;;
    delete)
        [ "$#" -eq 1 ] || die "usage: delete <user>"
        valid_name "$1" || die "invalid user name"
        # Idempotent: a retry after a half-finished delete (user gone, its
        # group or nothing left) succeeds.
        if [ -n "$(passwd_of "$1")" ]; then
            require_hosting_user "$1"
            uid="$(passwd_of "$1" | cut -d: -f3)"
            # userdel refuses a user with running processes ("currently used
            # by process"): the PM2 daemon the panel itself starts for the
            # account (pm2 jlist), its apps, cron jobs, shells. Stop PM2 the
            # clean way first, then end everything else of this uid.
            # Nothing may respawn the account's code while userdel
            # removes its home: first its systemd units (PM2 boot unit and
            # app units with User=<user>, both Restart=on-failure) and the
            # containers pinned to its uid (dockerd restart policies).
            run systemctl disable --now "pm2-$1.service" >/dev/null 2>&1 || true
            for u in /etc/systemd/system/amira-app-*.service; do
                [ -f "$u" ] && [ ! -L "$u" ] || continue
                grep -qx "User=$1" "$u" || continue
                run systemctl disable --now "$(basename "$u")" >/dev/null 2>&1 || true
            done
            if [ -x /usr/bin/docker ] && [ "$DRYRUN" != 1 ]; then
                for c in $(/usr/bin/docker ps -q 2>/dev/null); do
                    [ "$(/usr/bin/docker inspect --format '{{.Config.User}}' "$c" 2>/dev/null | cut -d: -f1)" = "$uid" ] \
                        || continue
                    /usr/bin/docker update --restart=no "$c" >/dev/null 2>&1 || true
                    /usr/bin/docker stop "$c" >/dev/null 2>&1 || true
                done
            fi
            if [ -x /usr/local/bin/pm2 ] && [ -d "$HOME_BASE/$1/.pm2" ]; then
                run timeout 20 runuser -u "$1" -- env HOME="$HOME_BASE/$1" PM2_HOME="$HOME_BASE/$1/.pm2" \
                    /usr/local/bin/pm2 kill >/dev/null 2>&1 || true
            fi
            run loginctl terminate-user "$1" >/dev/null 2>&1 || true
            run pkill -TERM -U "$uid" >/dev/null 2>&1 || true
            for _ in 1 2 3 4 5 6 7 8 9 10; do
                [ "$DRYRUN" = 1 ] && break
                pgrep -U "$uid" >/dev/null 2>&1 || break
                sleep 0.5
            done
            run pkill -KILL -U "$uid" >/dev/null 2>&1 || true
            [ "$DRYRUN" = 1 ] || sleep 0.5
            # userdel -r leaves /var/spool/cron/crontabs/<user>: a later account
            # with the same name would inherit the old jobs. No crontab is fine.
            run crontab -r -u "$1" 2>/dev/null || true
            run userdel -r -- "$1"
        fi
        # The PM2 boot unit the panel installed for the user
        # (services::pm2::ensure_startup): disabled and removed, so systemd
        # does not keep trying to start PM2 for a user that is gone.
        unit_dir=/etc/systemd/system
        if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_ACCOUNT_USER_UNIT_DIR:-}" ]; then
            unit_dir="$AMIRA_ACCOUNT_USER_UNIT_DIR"
        fi
        pm2_unit="$unit_dir/pm2-$1.service"
        if [ -f "$pm2_unit" ] && [ ! -L "$pm2_unit" ]; then
            run systemctl disable --now "pm2-$1.service" >/dev/null 2>&1 || true
            run rm -f -- "$pm2_unit"
            run systemctl daemon-reload || true
            run systemctl reset-failed "pm2-$1.service" >/dev/null 2>&1 || true
        fi
        # The user-private group stays when another user (the panel user,
        # panel-join) is a member of it: remove it, hosting gids only.
        gline="$(getent group "$1" || true)"
        if [ -n "$gline" ]; then
            gid="$(printf '%s\n' "$gline" | cut -d: -f3)"
            if [[ "$gid" =~ ^[0-9]+$ ]] && [ "$gid" -ge 5001 ] && [ "$gid" -le 65533 ]; then
                run groupdel -- "$1"
            fi
        fi
        ;;
    domain-logs)
        # Nginx access/error logs of a deleted domain, rotated copies too
        # (`<d>.access.log`, `<d>.access.log.1`, `<d>.access.log.2.gz`).
        # Exact shapes only: `a.com.access.log*` would also match the logs of
        # a domain called `a.com.access.log.example.com`.
        [ "$#" -eq 1 ] || die "usage: domain-logs <domain>"
        [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] \
            && [ "${#1}" -le 253 ] || die "invalid domain"
        logdir=/var/log/nginx
        if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_ACCOUNT_USER_NGINX_LOG_DIR:-}" ]; then
            logdir="$AMIRA_ACCOUNT_USER_NGINX_LOG_DIR"
        fi
        shopt -s nullglob
        # Nginx's, and the panel's own on MiraServe (/var/log/miraserve-sites).
        sitedir=/var/log/miraserve-sites
        [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_ACCOUNT_USER_NGINX_LOG_DIR:-}" ] && sitedir=/nonexistent
        for f in "$logdir/$1".access.log* "$logdir/$1".error.log* "$sitedir/$1".access.log*; do
            name="${f##*/}"
            rest="${name#"$1".}"
            [ "$name" = "$1.$rest" ] || continue
            [[ "$rest" =~ ^(access|error)\.log(\.[0-9]+(\.gz)?)?$ ]] || continue
            [ -f "$f" ] && [ ! -L "$f" ] || continue
            run rm -f -- "$f"
        done
        ;;
    *)
        die "unknown verb"
        ;;
esac
ACCOUNT_USER_EOF
}

# /usr/local/lib/amira-solo/bind-pin.py — every operation on a pinned bind
# source of a tenant (docker-compose-up.sh, docker-run.sh, docker-guard.sh,
# the boot unit).
#
#   bind-pin.py pin   <source> <home> <target> <dry 0|1>  -> "<kind> <dev:ino>"
#   bind-pin.py check <target> <dev:ino>                  -> exit 0 = verified
#   bind-pin.py expect <target>                           -> "<maj:min> <root>"
#   bind-pin.py unpin <target>
#   bind-pin.py close <target>     (nothing mounted, placeholder mode 0)
#   bind-pin.py handover <source> <home> <uid> <gid> <dev:ino> <record> <max entries> <seconds>
#                                  (the source's objects the account does not own
#                                  become its own; docker-guard.sh handover)
#
# A pin <target> (a staging path in a root-only folder) is in one state:
#
#   state            what it is                                    becomes by
#   ---------------  --------------------------------------------  -----------------
#   absent           no file                                       pin -> mounted
#   placeholder      not a mount point (mountinfo), root-owned,    pin -> mounted
#                    empty folder / empty file, on the staging     unpin -> absent
#                    folder's filesystem
#   mounted-verified exactly ONE mount at <target>, its object is  pin (same dev:ino)
#                    the walked source (dev:ino)                     -> unchanged
#                                                                  pin (other) -> unmount,
#                                                                    placeholder, mounted
#                                                                  unpin -> absent
#                                                                  boot: mounts are gone
#                                                                    -> placeholder; repin
#   anything else    stacked mounts, another object, a non-empty   pin/unpin: every layer
#                    or tenant-owned placeholder, a link           unmounted, then as
#                                                                  placeholder (a file
#                                                                  that is not one is
#                                                                  refused, never touched)
#
# Every operation holds the pin's lock (<dir>/.<name>.lock, flock) for its
# whole run, and runs in DOCKER'S mount namespace: the panel's unit has a
# private one (ProtectKernelModules/ProtectControlGroups), whose mounts
# dockerd never sees. The helper enters the namespace of the running dockerd
# (/run/docker.pid, comm "dockerd"), else PID 1's (boot, before Docker), and
# refuses unless /proc/self/ns/mnt then IS that namespace. The walk, the
# mount, mountinfo and the dev:ino comparison all happen there. Mount points
# come from /proc/self/mountinfo (os.path.ismount misses a bind mount on the
# same filesystem). chown/chmod touch only a verified, unmounted placeholder.
# Exit 3 = refused.
amira_bind_pin_py() {
    cat <<'BIND_PIN_EOF'
import fcntl, os, stat, subprocess, sys, time

# Every path is bytes underneath (a folder name may hold an invalid UTF-8
# byte, and mountinfo is read for every pin of the host): text with
# surrogateescape in and out.
sys.stdout.reconfigure(errors="surrogateescape")
sys.stderr.reconfigure(errors="surrogateescape")

def fail(m):
    print(m, file=sys.stderr)
    sys.exit(3)

CLONE_NEWNS = 0x00020000

def setns(fd):
    if hasattr(os, "setns"):
        os.setns(fd, CLONE_NEWNS)
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setns(fd, CLONE_NEWNS) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))

def docker_pid():
    try:
        pid = int(open("/run/docker.pid").read().strip())
        if open(f"/proc/{pid}/comm").read().strip() == "dockerd":
            return pid
    except (OSError, ValueError):
        pass
    return None

def enter_docker_ns():
    pid = docker_pid() or 1
    want = os.readlink(f"/proc/{pid}/ns/mnt")
    if os.readlink("/proc/self/ns/mnt") != want:
        fd = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY)
        try:
            setns(fd)
        except OSError as e:
            fail(f"cannot enter Docker's mount namespace: {e.strerror}")
        finally:
            os.close(fd)
        os.chdir("/")
    if os.readlink("/proc/self/ns/mnt") != os.readlink(f"/proc/{pid}/ns/mnt"):
        fail("not in Docker's mount namespace")

def unoctal(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and len(s[i + 1:i + 4]) == 3 and s[i + 1:i + 4].isdigit():
            out.append(chr(int(s[i + 1:i + 4], 8)))
            i += 4
        else:
            out.append(s[i])
            i += 1
    return "".join(out)

def layers(target):
    """The mounts at <target>, oldest first: (maj:min, root)."""
    found = []
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for line in f:
            p = line.split(" ")
            if len(p) > 4 and unoctal(p[4]) == target:
                found.append((p[2], unoctal(p[3])))
    return found

def unmount_all(target):
    for _ in range(64):
        if not layers(target):
            return
        if subprocess.run(["umount", "--no-canonicalize", target]).returncode != 0:
            fail(f"could not unmount {target}")
    fail(f"{target}: too many mounts")

def lock(target):
    d, name = os.path.split(target)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        fail(f"{d} is not a root-only folder")
    fd = os.open(os.path.join(d, f".{name}.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd

def placeholder(target, kind):
    """Make <target> the unmounted, verified placeholder of <kind>."""
    d = os.path.dirname(target)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        if kind == "dir":
            os.mkdir(target, 0o700)
        else:
            os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        st = os.lstat(target)
    if layers(target):
        fail(f"{target} is still mounted")
    is_dir, is_reg = stat.S_ISDIR(st.st_mode), stat.S_ISREG(st.st_mode)
    if not (is_dir or is_reg) or st.st_uid != 0 or st.st_dev != os.lstat(d).st_dev:
        fail(f"{target} is not a placeholder")
    if (is_dir and os.listdir(target)) or (is_reg and st.st_size != 0):
        fail(f"{target} is not an empty placeholder")
    if is_dir != (kind == "dir"):
        os.rmdir(target) if is_dir else os.unlink(target)
        return placeholder(target, kind)
    os.chown(target, 0, 0, follow_symlinks=False)
    os.chmod(target, 0o700 if is_dir else 0o600)

def walk(src, home):
    if not src.startswith("/") or "\n" in src or "\r" in src:
        fail("not an absolute path")
    parts = [p for p in src.split("/") if p]
    if any(p in (".", "..") for p in parts) or "/" + "/".join(parts) != src:
        fail("not a canonical path")
    if not (src == home or src.startswith(home + "/")):
        fail("outside the home")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY)
    for i, p in enumerate(parts):
        try:
            nfd = os.open(p, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
        except OSError as e:
            fail(f"{'/' + '/'.join(parts[:i + 1])}: {e.strerror}")
        os.close(fd)
        fd = nfd
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode):
            fail(f"{'/' + '/'.join(parts[:i + 1])} is a symlink")
        if i < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            fail("a path component is not a folder")
    st = os.fstat(fd)
    kind = "dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else ""
    if not kind:
        fail("neither a folder nor a regular file")
    return fd, st, kind

def close_off(target):
    """A source that does not pass any more: nothing stays mounted, and the
    placeholder is mode 0, so its container fails visibly."""
    unmount_all(target)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    if (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)) and st.st_uid == 0 and st.st_dev == os.lstat(os.path.dirname(target)).st_dev:
        os.chmod(target, 0)

def verified(target, devino):
    if len(layers(target)) != 1:
        return False
    got = os.stat(target, follow_symlinks=False)
    return f"{got.st_dev}:{got.st_ino}" == devino

def do_pin(src, home, target, dry):
    if dry:
        _, st, kind = walk(src, home)
        print(f"{kind} {st.st_dev}:{st.st_ino}")
        return
    enter_docker_ns()
    lk = lock(target)
    try:
        fd, st, kind = walk(src, home)
    except SystemExit:
        close_off(target)
        raise
    devino = f"{st.st_dev}:{st.st_ino}"
    if verified(target, devino):
        print(f"{kind} {devino}")
        return
    unmount_all(target)
    placeholder(target, kind)
    # --no-canonicalize: mount(8) would otherwise read the magic link and
    # hand mount(2) the PATH TEXT, resolved again.
    rc = subprocess.run(["mount", "--no-canonicalize", "--bind", f"/proc/self/fd/{fd}", target], pass_fds=[fd]).returncode
    if rc != 0:
        fail(f"mount failed ({rc})")
    if not verified(target, devino):
        unmount_all(target)
        os.chmod(target, 0)
        fail("the folder changed while it was pinned")
    print(f"{kind} {devino}")
    os.close(lk)

def in_user_namespace():
    """Inside a user namespace (a test harness), not the host's root."""
    try:
        return open("/proc/self/uid_map").read().split() != ["0", "0", "4294967295"]
    except OSError:
        return False

def record_line(tag, path):
    """One line of the handover record: <tag> TAB <path>, the path as bytes
    with backslash, tab, CR and newline escaped."""
    b = os.fsencode(path)
    for a, r in ((b"\\", b"\\\\"), (b"\t", b"\\t"), (b"\r", b"\\r"), (b"\n", b"\\n")):
        b = b.replace(a, r)
    return tag.encode() + b"\t" + b + b"\n"

class Stop(Exception):
    pass

def mnt_id(fd):
    """The id of the mount <fd> is on (/proc/self/fdinfo), or None."""
    try:
        with open(f"/proc/self/fdinfo/{fd}") as f:
            for line in f:
                if line.startswith("mnt_id:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None

# Limits of one handover walk.
HANDOVER_MAX_DEPTH = 256
# Changes made per synchronisation of the record.
HANDOVER_BATCH = 256
HANDOVER_MAX_PATH = 4096
HANDOVER_MAX_RECORD = 32 * 1024 * 1024

def do_handover(src, home, uid, gid, devino, listfile, cap, seconds):
    """Hand the folders and regular files under the pinned bind
    source <src> that <uid> does not own to <uid>:<gid>, and append each
    changed entry with its previous owner to <listfile> (root-only). The
    source is opened like a pin (walk: one component at a time, no link,
    inside the home) and must be the pinned object (<devino>); the home
    itself is refused. Below it every entry is opened relative to its
    folder's descriptor with O_NOFOLLOW and changed by descriptor (fchown),
    never by name: a link is never followed and never changed, and an entry
    swapped while the walk runs is the object that was opened.
    The source must be on the same mount as the home (the pin's rule for
    the path, and no mount between them), and the walk never leaves that
    mount: a folder or file whose descriptor is on another mount (a bind
    mount of any directory, also one of the same filesystem) is neither
    entered nor changed. Each change is written to the record (in full)
    and the record synchronised before the change is made (in batches of
    HANDOVER_BATCH); when the record cannot take a line, the walk stops
    there, and a record that cannot be synchronised changes nothing more. Left as they are and only counted (when another user owns
    them): regular files with more than one hard link, everything that is
    neither a folder nor a regular file (links, sockets, pipes, device
    files), entries on another filesystem or mount (not entered), entries deeper than
    HANDOVER_MAX_DEPTH or with a path longer than HANDOVER_MAX_PATH bytes,
    and entries whose change failed. The folders are read one entry at a
    time; at most <cap> entries and <seconds> seconds, and the record grows
    to HANDOVER_MAX_RECORD bytes at most. Always prints one line, also when
    it stops early:
    `done|incomplete-<cap|deadline|record|error> changed=N entries=N
    hardlinks=N otherfs=N other=N deep=N failed=N`; exit 0 = done,
    2 = incomplete, 3 = refused."""
    fd, st, kind = walk(src, home)
    if f"{st.st_dev}:{st.st_ino}" != devino:
        fail(f"{src} is not the object that is pinned")
    if src == home:
        fail(f"{src} is the account's home itself: not handed over")
    hfd, _, _ = walk(home, home)
    home_mnt, mnt = mnt_id(hfd), mnt_id(fd)
    os.close(hfd)
    if home_mnt is None or mnt is None:
        fail("the mount of the folder cannot be told: not handed over")
    if mnt != home_mnt:
        fail(f"{src} is on another mount than the account's home: not handed over")
    # The test harness (a user namespace maps one uid) cannot chown to the
    # account: there the owner stays and only the record is written, and
    # its one uid (0 there) may stand for the account.
    fake = os.environ.get("AMIRA_HANDOVER_FAKE_CHOWN") == "1" and in_user_namespace()
    # The harness's list of the changes it would have made, in order.
    fake_log = os.environ.get("AMIRA_HANDOVER_FAKE_LOG") if fake else None
    if (uid < 1 or gid < 1) and not fake:
        fail("not an account's uid and gid")
    d = os.path.dirname(listfile)
    try:
        dst = os.lstat(d)
    except OSError as e:
        fail(f"{d}: {e.strerror}")
    if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or dst.st_mode & 0o077:
        fail(f"{d} is not a root-only folder")
    try:
        rfd = os.open(listfile, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as e:
        fail(f"{listfile}: {e.strerror}")
    rst = os.fstat(rfd)
    if not stat.S_ISREG(rst.st_mode) or rst.st_uid != 0:
        fail(f"{listfile} is not a root-owned file")
    # The record's name is on disk before the first change.
    try:
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as e:
        fail(f"{d}: {e.strerror}")
    n = {"changed": 0, "entries": 0, "hardlinks": 0, "otherfs": 0, "other": 0, "deep": 0, "failed": 0}
    size = [rst.st_size]
    deadline = time.monotonic() + seconds
    dev = st.st_dev

    def note(what, est):
        # Counted only when it is not the account's already.
        if est.st_uid != uid:
            n[what] += 1

    def record(line):
        # The whole line or a stop: a short write is continued, a failed
        # or full one stops the walk.
        if size[0] + len(line) > HANDOVER_MAX_RECORD:
            raise Stop("record")
        view = memoryview(line)
        try:
            while view:
                w = os.write(rfd, view)
                if w <= 0:
                    raise OSError("short write")
                view = view[w:]
        except OSError:
            # No part of a line stays: the record ends at the last whole one.
            try:
                os.ftruncate(rfd, size[0])
            except OSError:
                pass
            raise Stop("record")
        size[0] += len(line)

    # Changes wait here until their record lines are on disk: (descriptor,
    # path) pairs, each a duplicate that outlives the walk's own descriptor.
    pending = []

    def sync_record():
        try:
            os.fsync(rfd)
        except OSError:
            raise Stop("record")

    def flush():
        # The lines of the batch are synchronised first; only then are the
        # owners changed. A record that cannot be synchronised changes
        # nothing of the batch.
        if not pending:
            return
        try:
            sync_record()
            for pfd, path in pending:
                try:
                    os.fchown(pfd, -1 if fake else uid, -1 if fake else gid)
                    if fake_log:
                        with open(fake_log, "ab") as fl:
                            fl.write(os.fsencode(path) + b"\n")
                except OSError:
                    n["failed"] += 1
                    record(record_line("unchanged", path))
                    continue
                n["changed"] += 1
        finally:
            for pfd, _ in pending:
                try:
                    os.close(pfd)
                except OSError:
                    pass
            del pending[:]

    def give(ofd, path):
        ost = os.fstat(ofd)
        if ost.st_uid == uid:
            return
        # The previous owner is recorded before the change.
        record(record_line(f"{ost.st_uid}:{ost.st_gid}", path))
        pending.append((os.dup(ofd), path))
        if len(pending) >= HANDOVER_BATCH:
            flush()

    def tick():
        n["entries"] += 1
        if n["entries"] > cap:
            raise Stop("cap")
        if time.monotonic() > deadline:
            raise Stop("deadline")

    result = "done"
    refused = False
    # Depth first, one entry at a time: each level holds its folder's
    # descriptor and an open directory iterator, never a whole listing.
    stack = []
    try:
        if kind == "file":
            tick()
            ofd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
            try:
                ost = os.fstat(ofd)
                if (ost.st_dev, ost.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(ost.st_mode):
                    fail(f"{src} changed while it was opened")
                if ost.st_nlink > 1:
                    note("hardlinks", ost)
                else:
                    give(ofd, src)
            finally:
                os.close(ofd)
        else:
            top = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
            tst = os.fstat(top)
            if (tst.st_dev, tst.st_ino) != (st.st_dev, st.st_ino):
                os.close(top)
                fail(f"{src} changed while it was opened")
            tick()
            try:
                stack.append((top, src, os.scandir(top)))
            except OSError:
                os.close(top)
                raise
            give(top, src)
            while stack:
                dfd, dpath, it = stack[-1]
                entry = next(it, None)
                if entry is None:
                    it.close()
                    os.close(dfd)
                    stack.pop()
                    continue
                name = entry.name
                path = f"{dpath}/{name}"
                tick()
                try:
                    lst = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if lst.st_dev != dev:
                    note("otherfs", lst)
                    continue
                if len(os.fsencode(path)) > HANDOVER_MAX_PATH or (stat.S_ISDIR(lst.st_mode) and len(stack) >= HANDOVER_MAX_DEPTH):
                    note("deep", lst)
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                elif stat.S_ISREG(lst.st_mode):
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
                else:
                    note("other", lst)
                    continue
                try:
                    ofd = os.open(name, flags, dir_fd=dfd)
                except OSError:
                    # Swapped for a link or removed since: not touched.
                    note("other", lst)
                    continue
                ost = os.fstat(ofd)
                if (ost.st_dev, ost.st_ino, stat.S_IFMT(ost.st_mode)) != (lst.st_dev, lst.st_ino, stat.S_IFMT(lst.st_mode)):
                    os.close(ofd)
                    note("other", ost)
                    continue
                if mnt_id(ofd) != mnt:
                    # Another mount (a bind mount, also of this filesystem):
                    # its mount point is not changed and not entered.
                    os.close(ofd)
                    note("otherfs", ost)
                    continue
                if stat.S_ISREG(ost.st_mode):
                    try:
                        if ost.st_nlink > 1:
                            note("hardlinks", ost)
                        else:
                            give(ofd, path)
                    finally:
                        os.close(ofd)
                    continue
                try:
                    give(ofd, path)
                    sub = os.scandir(ofd)
                except BaseException:
                    os.close(ofd)
                    raise
                stack.append((ofd, path, sub))
        flush()
    except Stop as why:
        result = f"incomplete-{why}"
    except OSError:
        result = "incomplete-error"
    except SystemExit:
        # A refusal (fail()): its own message is the answer.
        refused = True
        raise
    finally:
        for dfd, _, it in stack:
            try:
                it.close()
                os.close(dfd)
            except OSError:
                pass
        os.close(fd)
        # A stopped walk still makes the changes whose lines it wrote, once
        # they are synchronised (when that fails, none of them). The record
        # is synchronised once more, and a failure there is reported.
        try:
            flush()
            sync_record()
        except (Stop, OSError):
            if result == "done":
                result = "incomplete-record"
        os.close(rfd)
        if not refused:
            print(f"{result} changed={n['changed']} entries={n['entries']} hardlinks={n['hardlinks']} otherfs={n['otherfs']} other={n['other']} deep={n['deep']} failed={n['failed']}", flush=True)
    sys.exit(0 if result == "done" else 2)

def main(argv):
    verb = argv[1] if len(argv) > 1 else ""
    if verb == "pin" and len(argv) == 6:
        do_pin(argv[2], argv[3], argv[4], argv[5] == "1")
    elif verb == "check" and len(argv) == 4:
        enter_docker_ns()
        lock(argv[2])
        sys.exit(0 if verified(argv[2], argv[3]) else 1)
    elif verb == "expect" and len(argv) == 3:
        enter_docker_ns()
        lock(argv[2])
        ls = layers(argv[2])
        if len(ls) != 1:
            fail(f"{argv[2]} is not one mount")
        print(f"{ls[0][0]} {ls[0][1]}")
    elif verb == "close" and len(argv) == 3:
        enter_docker_ns()
        lock(argv[2])
        close_off(argv[2])
    elif verb == "unpin" and len(argv) == 3:
        enter_docker_ns()
        target = argv[2]
        lock(target)
        unmount_all(target)
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not os.listdir(target):
            os.rmdir(target)
        elif stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_size == 0:
            os.unlink(target)
        else:
            fail(f"{target} is not a placeholder; left as it is")
        try:
            os.unlink(os.path.join(os.path.dirname(target), f".{os.path.basename(target)}.lock"))
        except FileNotFoundError:
            pass
    elif verb == "handover" and len(argv) == 10 and all(a.isdigit() for a in (argv[4], argv[5], argv[8], argv[9])):
        do_handover(argv[2], argv[3], int(argv[4]), int(argv[5]), argv[6], argv[7], int(argv[8]), int(argv[9]))
    else:
        fail("usage: bind-pin.py pin <source> <home> <target> <dry> | check <target> <dev:ino> | expect <target> | unpin <target> | handover <source> <home> <uid> <gid> <dev:ino> <record> <max entries> <seconds>")

if __name__ == "__main__":
    main(sys.argv)
BIND_PIN_EOF
}

install_amira_bind_pin_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/bind-pin.py" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.bind-pin.XXXXXX")"
    amira_bind_pin_py > "$tmp"
    if ! python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

solo_compose_up_script() {
    cat <<'COMPOSE_UP_EOF'
#!/usr/bin/env bash
# Amira Solo — validated `docker compose up -d`.
# Generated by installer/solo/lib/sudoers.sh (solo_compose_up_script); edit it
# there, not here.
#
#   docker-compose-up.sh <project> <compose file> <project dir> <tenant>
#
# The panel (mcp::tools::deploy::deploy_compose) has already sanitized the
# compose file, but it is written by `amira` to /tmp, so nothing in it is
# trusted here:
#
#   * the file is copied into a root-only directory first;
#   * the merged model is produced by `docker compose config` run AS THE TENANT
#     with `--env-file /dev/null` (env_file entries are read with the tenant's
#     permissions and inlined; no `.env` from the project folder is read);
#   * the model is checked with jq: no privileged mode, host namespaces,
#     devices, extra capabilities beyond the run-as-root list, other
#     security_opt, secrets/configs, hooks or volumes_from; published ports
#     bind 127.0.0.1; named volumes/networks use the local/bridge driver only;
#     every service carries cap_drop ALL and no-new-privileges; a service with
#     a bind mount runs as exactly the tenant's uid:gid;
#   * bind sources and build folders must exist, be canonical (no symlink
#     anywhere) and lie inside the tenant's home; dockerd is told never to
#     create a missing bind source (it would do so as root);
#   * `up -d` then runs, as root, on that checked model only — never on the
#     tenant's files — with an empty environment.
#
# Exit status 64 means the request was refused; anything else is docker's.
set -euo pipefail
export LC_ALL=C
umask 077
exec </dev/null

DOCKER_BIN=/usr/bin/docker
JQ_BIN=/usr/bin/jq
RUNUSER_BIN=/usr/sbin/runuser
HOME_BASE=/home
TMP_BASE=/tmp
# Mirrors mcp::tools::deploy::DOCKER_ROOT_CAPS.
ROOT_CAPS='["CHOWN","SETUID","SETGID","FOWNER","DAC_OVERRIDE","NET_BIND_SERVICE","KILL"]'

die() {
    printf 'amira-compose-up: %s\n' "$*" >&2
    exit 64
}

# Dry run: self-test hook for scripts/check-solo-sudo-shapes.sh. Refused for
# root; the sudoers rule is not SETENV and sudo's env_reset strips it anyway.
DRYRUN=0
if [ "${AMIRA_COMPOSE_UP_DRYRUN:-0}" = 1 ]; then
    [ "$(id -u)" -ne 0 ] || die "dry run is not available to root"
    DRYRUN=1
    HOME_BASE="${AMIRA_COMPOSE_UP_HOME_BASE:-$HOME_BASE}"
    TMP_BASE="${AMIRA_COMPOSE_UP_TMP_BASE:-$TMP_BASE}"
    JQ_BIN="$(command -v jq || echo /usr/bin/jq)"
fi

# Path inside the tenant home ($home_real), existing, with no symlink
# anywhere in it.
in_home_canonical() {
    local p="$1" real
    case "$p" in
        *$'\n'*|*$'\r'*) return 1 ;;
    esac
    [ "$p" = "$home_real" ] || [[ "$p" == "$home_real"/* ]] || return 1
    [[ "/$p/" != */../* && "/$p/" != */./* ]] || return 1
    real="$(realpath -e -- "$p" 2>/dev/null)" || return 1
    [ "$real" = "$p" ]
}

# The containers of the project (`docker ps -aq` filters may be added): ONE
# membership for inspection and for every action. A
# container with the project's Compose label is a member unless its name is
# a standalone container's (`amira_<name>_<8 hex>`, docker-run.sh) or it
# has a host folder and does not run as the stack owner's uid:gid (another
# account's, made before 1.30 from an image carrying this stack's labels).
# An `amira.stack` label inherited from an image excludes nothing. A failed
# `docker ps` or inspect is an error, never an empty set.
project_ids() { # [--foreign|--all] [docker ps filters...]
    local mode=members list id info name cuser cbinds ours
    case "${1:-}" in --foreign) mode=foreign; shift ;; --all) mode=all; shift ;; esac
    list="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" ps -aq \
        --filter "label=com.docker.compose.project=$project" "$@")" || return 1
    for id in $list; do
        info="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect \
            -f '{{.Name}}|{{.Config.User}}|{{range .Mounts}}{{if eq .Type "bind"}}B{{end}}{{end}}' "$id")" || return 1
        IFS='|' read -r name cuser cbinds <<<"$info"
        name="${name#/}"
        ours=1
        [[ ! "$name" =~ ^amira_.*_[0-9a-f]{8}$ ]] || ours=0
        [ -z "$cbinds" ] || [ "$cuser" = "$OWN_USER" ] || ours=0
        case "$mode" in
            all) printf '%s\n' "$id" ;;
            foreign) [ "$ours" = 1 ] || printf '%s %s\n' "$id" "${cuser:-image-user}" ;;
            members) [ "$ours" = 0 ] || printf '%s\n' "$id" ;;
        esac
    done
}
# Stop the members by ID, gracefully (`docker stop`: the container's own
# stop signal and timeout), dependents first (com.docker.compose.depends_on).
members_stop() {
    local ids id svc deps left=() next=() progress d other
    ids="$(project_ids)" || return 1
    declare -A svc_of=() deps_of=()
    for id in $ids; do
        svc="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect \
            -f '{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.depends_on"}}' "$id")" || return 1
        svc_of[$id]="${svc%%|*}"
        deps_of[$id]="${svc#*|}"
        left+=("$id")
    done
    while [ "${#left[@]}" -gt 0 ]; do
        next=(); progress=0
        for id in "${left[@]}"; do
            # Held while another member still to stop depends on it.
            d=0
            for other in "${left[@]}"; do
                [ "$other" != "$id" ] || continue
                [[ ",${deps_of[$other]}," == *",${svc_of[$id]}:"* ]] && d=1
            done
            if [ "$d" = 1 ]; then next+=("$id"); continue; fi
            env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" stop -- "$id" >&2 || return 1
            progress=1
        done
        if [ "$progress" = 0 ]; then
            # A dependency cycle: the rest as they come.
            for id in "${next[@]}"; do
                env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" stop -- "$id" >&2 || return 1
            done
            next=()
        fi
        left=("${next[@]}")
    done
}
# `down` by ID: stopped gracefully first, then removed (never `rm -f` of a
# running member), then the project's networks; every failure fails it.
members_down() {
    local ids id nets net
    members_stop || return 1
    ids="$(project_ids)" || return 1
    for id in $ids; do
        env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" rm -- "$id" >&2 || return 1
    done
    nets="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" network ls -q \
        --filter "label=com.docker.compose.project=$project")" || return 1
    for net in $nets; do
        env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" network rm -- "$net" >&2 || return 1
    done
}
# The non-members carrying the project's labels, one line; fails when
# discovery fails.
stray_members() {
    local f
    f="$(project_ids --foreign)" || return 1
    printf '%s' "$f" | cut -d' ' -f1 | tr '\n' ' '
}
# A project-wide Compose command would include a non-member: refused.
refuse_foreign_members() { # <what>
    local f
    [ "$DRYRUN" != 1 ] || return 0
    f="$(stray_members)" || die "refusing to $1: the stack's containers could not be listed (is Docker running?)"
    [ -z "${f// /}" ] || die "refusing to $1: container(s) ${f% } carry this stack's labels but are not its own (another account's, or not running as the owner): an administrator must remove them first"
}
# The stack's start / stop / down: Compose's own command
# (dependency order, health conditions, graceful stop, networks) when every
# container it would act on is a member; with a stray container, start is
# refused and stop / down act on the members only, by ID, gracefully.
stack_action() { # start|stop|down
    local f
    f="$(stray_members)" || { printf 'amira-compose-up: the stack'"'"'s containers could not be listed (is Docker running?)\n' >&2; return 1; }
    if [ -z "${f// /}" ]; then
        case "$1" in
            start) timeout -k 10 "${START_SECS:-600}" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" compose -p "$project" start >&2 ;;
            stop) env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" compose -p "$project" stop >&2 ;;
            down) env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" compose -p "$project" down --remove-orphans >&2 ;;
        esac
        return
    fi
    case "$1" in
        start) printf 'amira-compose-up: refusing to start the stack: container(s) %s carry this stack'"'"'s labels but are not its own (another account'"'"'s, or not running as the owner): an administrator must remove them first\n' "${f% }" >&2; return 1 ;;
        stop) members_stop ;;
        down) members_down ;;
    esac
}

# Bind sources of the project's existing containers, one per line.
project_bind_sources() {
    if [ "$DRYRUN" = 1 ]; then
        printf '%s' "${AMIRA_COMPOSE_UP_TEST_BINDS:-}"
        return 0
    fi
    local ids
    ids="$(project_ids)" || return 1
    [ -n "$ids" ] || return 0
    # shellcheck disable=SC2086
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect \
        --format '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' $ids
}

# A container of the project with more than 128 bind mounts, as one line of
# text; nothing when there is none. Every container counts, running or not
# (an exited container counts like a running one, so a stopped stack is
# not taken for a valid one). 128, not the model's 64 per service: on a
# redeploy Compose keeps the previous container's bind at each target the
# image declares as a VOLUME, next to the model's own.
bind_cap_bad() {
    if [ "$DRYRUN" = 1 ]; then
        local n
        n="$(printf '%s' "${AMIRA_COMPOSE_UP_TEST_BINDS:-}" | grep -c . || true)"
        [ "$n" -le 128 ] || printf 'a container has %s host-folder mounts (at most 128)\n' "$n"
        return 0
    fi
    local ids
    ids="$(project_ids)" || return 1
    [ -n "$ids" ] || return 0
    # shellcheck disable=SC2086
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect $ids \
        | "$JQ_BIN" -r 'first(.[] | { i: .Id[0:12], n: ([(.Mounts // [])[] | select(.Type == "bind")] | length) }
            | select(.n > 128) | "a container (\(.i)) has \(.n) host-folder mounts (at most 128)")'
}

# What a container really has mounted. dockerd resolves a bind source when
# it creates the container, later than the path check, so the result is
# checked too: the container's own mountinfo says which filesystem
# (major:minor) and which folder of it (root) is mounted at each target;
# that must be the checked source. It is read from /proc, never through a
# path inside the container.
# Bind mounts of running containers of the project: cid, pid, target, source.
running_binds() {
    if [ "$DRYRUN" = 1 ]; then
        printf '%s' "${AMIRA_COMPOSE_UP_TEST_RUNNING:-}"
        return 0
    fi
    local ids
    ids="$(project_ids --filter status=running)" || return 1
    [ -n "$ids" ] || return 0
    # shellcheck disable=SC2086
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect $ids \
        | "$JQ_BIN" -r '.[] | .Id as $i | (.State.Pid | tostring) as $p | (.Mounts // [])[]
            | select(.Type == "bind") | [$i, $p, .Destination, .Source] | @tsv'
}
# mountinfo escapes space, tab, newline and backslash as \ooo.
unoctal() { printf '%b' "${1//\\/\\0}"; }
# "<major:minor> <root>" the checked source must show in a mountinfo.
expected_mount() { # <source>
    local line mm target fsroot rel
    line="$(findmnt -n -r -o MAJ:MIN,TARGET,FSROOT -T "$1" 2>/dev/null)" || return 1
    read -r mm target fsroot <<<"$line"
    target="$(printf '%b' "$target")"; fsroot="$(printf '%b' "$fsroot")"
    if [ "$target" = / ]; then rel="$1"; else rel="${1#"$target"}"; fi
    [ "$fsroot" = / ] && fsroot=""
    rel="${fsroot}${rel}"
    printf '%s %s\n' "$mm" "${rel:-/}"
}
# Every mount point of a mountinfo file, read once (one scan per container,
# not one per bind): MI[<mount point>]="<major:minor> <root,
# still escaped>", the topmost mount last.
load_mountinfo() { # <mountinfo file>
    local _id _parent mm root mp _rest m
    MI=()
    while read -r _id _parent mm root mp _rest; do
        printf -v m '%b' "${mp//\\/\\0}"
        [ -z "$m" ] || MI["$m"]="$mm $root"
    done < "$1"
}
proc_root() { if [ "$DRYRUN" = 1 ]; then printf '%s' "${AMIRA_COMPOSE_UP_TEST_PROC:-/nonexistent}"; else printf /proc; fi; }
# One line per bind mount of a running container whose real source is not
# its checked, canonical, in-home path.
mount_mismatches() {
    local binds cid pid dest src want got mi_pid=""
    local -A MI=()
    binds="$(running_binds)" || { echo "(the stack's containers could not be inspected)"; return 0; }
    while IFS=$'\t' read -r cid pid dest src; do
        [ -n "$cid" ] && [ "$pid" != 0 ] || continue
        if is_pin "$src"; then
            # A pin: it must still hold its recorded object (both seen in
            # Docker's mount namespace).
            if [ "$DRYRUN" = 1 ]; then pin_expect() { expected_mount "$1"; }; else pin_expect() { python3 -I "$BIND_PIN_PY" expect "$1" 2>/dev/null; }; fi
            if ! pin_valid "$src" || ! want="$(pin_expect "$src")"; then
                printf '%s from %s (a pin that no longer holds its folder)\n' "$dest" "$src"
                continue
            fi
        elif [[ "$src" == */docker.sock ]] || ! in_home_canonical "$src" || ! want="$(expected_mount "$src")"; then
            printf '%s from %s\n' "$dest" "$src"
            continue
        fi
        if [ "$pid" != "$mi_pid" ]; then
            load_mountinfo "$(proc_root)/$pid/mountinfo" 2>/dev/null || MI=()
            mi_pid="$pid"
        fi
        got="${MI["$dest"]:-}"
        [ -z "$got" ] || got="${got%% *} $(unoctal "${got#* }")"
        # Exited during the check: not a mismatch.
        if [ -z "$got" ] && [ "$DRYRUN" != 1 ] && [ "$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect -f '{{.State.Pid}}' "$cid" 2>/dev/null)" != "$pid" ]; then
            continue
        fi
        [ "$got" = "$want" ] || printf '%s from %s (mounted: %s, expected: %s)\n' "$dest" "$src" "${got:-nothing}" "$want"
    done <<<"$binds"
}

# ── Pinned bind sources ───────────────────────────────────────────────────
# dockerd resolves a bind source by its path, later than any check of that
# path. So each bind source is PINNED before tenant code runs:
# walked from / with O_PATH|O_NOFOLLOW descriptors (a link anywhere is
# refused; the path must be the canonical one inside the tenant's home; a
# folder or a regular file), and the object the last descriptor holds is
# bind-mounted (`mount --bind /proc/self/fd/N`) onto a root-owned staging
# path, /var/lib/amira-solo/compose-binds/<project>/<key>. Docker is given
# the staging paths: whatever the tenant does to its paths afterwards, the
# container gets the object that was checked. A root-owned record (tenant,
# then one line per pin: key, kind, device:inode, source) lets `start`,
# `check` and the boot unit (amira-solo-compose-binds.service, verb
# `repin`) check and re-pin them. A staging path that is not mounted is an
# empty root-only folder (or file): a container started on it fails visibly
# instead of running on an empty folder. `down` unmounts the pins.
PINS_BASE=/var/lib/amira-solo/compose-binds
CBINDS_BASE=/var/lib/amira-solo/container-binds
BIND_PIN_PY=/usr/local/lib/amira-solo/bind-pin.py
BUILD_FRONTEND=docker/dockerfile:1
BX_DOCKER="$DOCKER_BIN"
# Every build by a hosting account runs in a THROWAWAY docker-container
# buildx builder. A docker-container builder cannot see the local image
# store at all, so FROM, COPY --from and RUN --mount from= take registry
# images only (the default builder's fetched Dockerfile frontend, needed
# for custom `# syntax=` frontends, does not apply --pull to local images).
# --no-cache and a builder per build: no layer or cache-mount reuse between
# builds or accounts.
# The builder is removed on EXIT and on
# TERM, INT, HUP and PIPE, whoever got the signal (this helper, or the sudo /
# timeout above it: they pass it on), also while the build runs (it runs in
# the background and `wait` is interrupted); the removal runs in a session
# of its own (a group KILL from `timeout -k` does not reach it) under its own
# deadline, with further signals ignored. Each builder has an owner file
# (this helper's PID and start time); bx_sweep removes every builder whose
# owner is gone, at the start of every build and from the panel.
BUILDKIT_IMAGE=moby/buildkit:v0.35.0
BUILD_MEMORY=2g
BUILD_CPU_QUOTA=200000
BX_OWNERS=/run/amira-solo-builders
BX_INSTANCES=/root/.docker/buildx/instances
# Last resort only: longer than any build deadline (60 minutes) plus margin.
BX_MAX_AGE=7200
BX_BUILDERS=()
BX_BUILD_PID=""
bx() { env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" "$@"; }
# A process's start time (clock ticks after boot), "" when it is gone.
bx_proc_start() {
    local st
    st="$(cat "/proc/$1/stat" 2>/dev/null)" || return 0
    st="${st##*) }"
    # shellcheck disable=SC2086
    set -- $st
    printf '%s' "${20:-}"
}
# Whether a live helper owns the builder (its owner file names a process
# that still runs with the same start time, and is younger than the limit).
bx_owned() {
    local f="$BX_OWNERS/$1" pid st
    [ -f "$f" ] || return 1
    [ $(( $(date +%s) - $(stat -c %Y -- "$f") )) -le "$BX_MAX_AGE" ] || return 1
    read -r pid st < "$f" || return 1
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    [ -n "$st" ] && [ "$(bx_proc_start "$pid")" = "$st" ]
}
# Remove one builder, its container and its _state volume: each step in a
# session of its own, under its own deadline.
bx_remove_one() {
    local n="$1"
    setsid -w timeout -k 5 30 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx rm -f "$n" >/dev/null 2>&1 || true
    setsid -w timeout -k 5 20 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" rm -f -- "buildx_buildkit_${n}0" >/dev/null 2>&1 || true
    setsid -w timeout -k 5 20 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" volume rm -f -- "buildx_buildkit_${n}0_state" >/dev/null 2>&1 || true
    rm -f -- "$BX_OWNERS/$n"
}
bx_cleanup() {
    trap '' TERM INT HUP PIPE
    local b
    for b in "${BX_BUILDERS[@]}"; do
        bx_remove_one "$b"
    done
    BX_BUILDERS=()
}
bx_on_signal() {
    trap '' TERM INT HUP PIPE
    # The build's `timeout` passes it to the build.
    [ -z "$BX_BUILD_PID" ] || kill -TERM "$BX_BUILD_PID" 2>/dev/null || true
    bx_cleanup
    exit 143
}
# Every amira-bld-* builder, container and volume no live helper owns.
bx_sweep() {
    local f n c v
    for f in "$BX_INSTANCES"/amira-bld-*; do
        [ -f "$f" ] || continue
        n="${f##*/}"
        [[ "$n" =~ ^amira-bld-[0-9a-f]{16}$ ]] || continue
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED builder %s\n' "$n"
    done
    while IFS= read -r c; do
        [[ "$c" =~ ^buildx_buildkit_(amira-bld-[0-9a-f]{16})0$ ]] || continue
        n="${BASH_REMATCH[1]}"
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED container %s\n' "$c"
    done < <(bx ps -a --filter "name=^buildx_buildkit_amira-bld-" --format '{{.Names}}' 2>/dev/null)
    while IFS= read -r v; do
        [[ "$v" =~ ^buildx_buildkit_(amira-bld-[0-9a-f]{16})0_state$ ]] || continue
        n="${BASH_REMATCH[1]}"
        bx_owned "$n" && continue
        bx_remove_one "$n"
        printf 'REMOVED volume %s\n' "$v"
    done < <(bx volume ls --filter "name=^buildx_buildkit_amira-bld-" --format '{{.Name}}' 2>/dev/null)
    for f in "$BX_OWNERS"/amira-bld-*; do
        [ -f "$f" ] || continue
        bx_owned "${f##*/}" || rm -f -- "$f"
    done
}
# isolated_build <deadline s> <tag> <account id> <buildx build args...>
# (the context tar on stdin; the build's output on stdout). Everything from
# the builder's creation to its removal stays inside the deadline.
isolated_build() {
    local deadline="$1" tag="$2" acct="$3" b rc=0 old new log end left boot
    shift 3
    end=$(( $(date +%s) + deadline ))
    trap 'bx_on_signal' TERM INT HUP PIPE
    bx_sweep >&2
    b="amira-bld-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    install -d -o root -g root -m 0700 "$BX_OWNERS" 2>/dev/null || mkdir -p -- "$BX_OWNERS"
    # Complete before it has its name: written under a name the sweep never
    # matches, then renamed into place, before the builder exists (a sweep
    # never sees an empty owner file).
    printf '%s %s\n' "$$" "$(bx_proc_start "$$")" > "$BX_OWNERS/.$b.new"
    mv -f -- "$BX_OWNERS/.$b.new" "$BX_OWNERS/$b"
    BX_BUILDERS+=("$b")
    old="$(bx image inspect -f '{{.Id}}' -- "$tag" 2>/dev/null || true)"
    if ! timeout -k 5 30 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx create \
        --name "$b" --driver docker-container --driver-opt "image=$BUILDKIT_IMAGE" \
        --driver-opt "memory=$BUILD_MEMORY" --driver-opt "memory-swap=$BUILD_MEMORY" \
        --driver-opt "cpu-quota=$BUILD_CPU_QUOTA" --driver-opt cpu-period=100000 \
        --driver-opt restart-policy=no >/dev/null; then
        bx_cleanup
        printf 'amira: the build could not be prepared (docker buildx create failed)\n' >&2
        return 1
    fi
    # The builder starts within two minutes
    # (its image is fetched then, when the upgrade could not), or the build
    # fails with that reason instead of hanging.
    left=$(( end - $(date +%s) )); boot=120
    [ "$left" -ge "$boot" ] || boot="$left"
    [ "$boot" -gt 0 ] || boot=1
    if ! timeout -k 5 "$boot" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx inspect \
        --builder "$b" --bootstrap >/dev/null 2>&1; then
        bx_cleanup
        printf 'amira: the build container (%s) did not start within %s s: its image could not be fetched from Docker Hub, or Docker is busy; try again later\n' "$BUILDKIT_IMAGE" "$boot" >&2
        return 1
    fi
    left=$(( end - $(date +%s) ))
    [ "$left" -gt 0 ] || left=1
    log="$(mktemp)"
    # In the background, so a signal to this helper interrupts `wait` and
    # the trap runs at once; $! is the build's own `timeout` (its process
    # group is its own: a group signal from above does not reach it, the
    # trap passes it on). The context keeps coming from our stdin (fd 7);
    # the output is shown when the build has ended.
    exec 7<&0
    timeout -k 10 "$left" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$BX_DOCKER" buildx build \
        --builder "$b" --progress=plain --pull --no-cache \
        --build-arg "BUILDKIT_SYNTAX=$BUILD_FRONTEND" --build-arg "BUILDKIT_CACHE_MOUNT_NS=amira-$acct" \
        "$@" --load -t "$tag" - <&7 > "$log" 2>&1 &
    BX_BUILD_PID=$!
    exec 7<&-
    wait "$BX_BUILD_PID" || rc=$?
    BX_BUILD_PID=""
    cat -- "$log"
    if [ "$rc" != 0 ] && grep -qE 'failed to do request|dial tcp|lookup registry|i/o timeout' "$log"; then
        printf 'amira: the build could not reach the image registry: builds by hosting accounts fetch the Dockerfile frontend, the builder and every base image from a registry (Docker Hub) each time\n' >&2
    fi
    rm -f -- "$log"
    bx_cleanup
    trap 'bx_on_signal' TERM INT HUP PIPE
    # The image this build replaced, if nothing else uses or names it.
    if [ "$rc" = 0 ] && [ -n "$old" ]; then
        new="$(bx image inspect -f '{{.Id}}' -- "$tag" 2>/dev/null || true)"
        if [ -n "$new" ] && [ "$new" != "$old" ] && [ -z "$(bx image inspect -f '{{join .RepoTags ""}}' -- "$old" 2>/dev/null)" ]; then
            bx image rm -- "$old" >/dev/null 2>&1 || true
        fi
    fi
    return "$rc"
}
if [ "$DRYRUN" = 1 ]; then
    PINS_BASE="${AMIRA_COMPOSE_UP_TEST_PINS:-/nonexistent}"
    CBINDS_BASE="${AMIRA_COMPOSE_UP_TEST_CBINDS:-/nonexistent}"
    BIND_PIN_PY="${AMIRA_BIND_PIN_PY:-$BIND_PIN_PY}"
fi
pins_dir() { printf '%s/%s' "$PINS_BASE" "$project"; }
is_pin() { [[ "$1" == "$(pins_dir)"/* ]]; }

# Walk <source> with no-follow descriptors (inside <home>) and, unless a dry
# run, bind the object onto <target>. Prints "<kind> <device:inode>".
pin_one() { # <source> <home> <target>
    python3 -I "$BIND_PIN_PY" pin "$1" "$2" "$3" "$DRYRUN"
}

# Whether staging path <p> holds the object its record names (and is
# mounted there).
pin_valid() { # <staging path>
    local p="$1" key rec_kind rec_dev rec_src now
    key="${p##*/}"
    [ -f "$(pins_dir)/record" ] || return 1
    IFS=$'\t' read -r _ rec_kind rec_dev rec_src < <(awk -F'\t' -v k="$key" 'NR > 1 && $1 == k' "$(pins_dir)/record")
    [ -n "${rec_dev:-}" ] || return 1
    if [ "$DRYRUN" = 1 ]; then
        # No mounts in a dry run: the recorded source stands for the pin.
        now="$(stat -L -c '%d:%i' -- "$rec_src" 2>/dev/null)" || return 1
    else
        # One mount, holding the recorded object, in Docker's namespace.
        python3 -I "$BIND_PIN_PY" check "$p" "$rec_dev" 2>/dev/null
        return
    fi
    [ "$now" = "$rec_dev" ]
}

# Unmount and remove the staging paths of this project not in <keep keys>
# (all with no argument). Never removes anything still mounted.
unpin() { # [key...]
    local d t k keep left=0
    d="$(pins_dir)"
    [ -d "$d" ] || return 0
    for t in "$d"/*; do
        [ -e "$t" ] || continue
        k="${t##*/}"
        [ "$k" != record ] || continue
        keep=0
        for x in "$@"; do [ "$x" = "$k" ] && keep=1; done
        [ "$keep" = 0 ] || continue
        if [ "$DRYRUN" != 1 ]; then
            python3 -I "$BIND_PIN_PY" unpin "$t" >&2 || { printf 'amira-compose-up: could not remove the pin %s\n' "$t" >&2; left=1; }
        fi
    done
    if [ "$#" -eq 0 ] && [ "$left" = 0 ]; then
        rm -f -- "$d/record"
        rm -f -- "$d"/.*.lock
        rmdir -- "$d" 2>/dev/null || true
    fi
}

# ── `repin` (boot, as root: amira-solo-compose-binds.service) ─────────────
# Mounts are gone after a reboot: every recorded pin is checked again (the
# same descriptor walk, the same tenant rules) and mounted; one that fails
# stays the root-only placeholder (mode 0), so its container fails visibly.
if [ "${1:-}" = repin ]; then
    [ "$#" -eq 1 ] || die "usage: docker-compose-up.sh repin"
    [ "$DRYRUN" = 1 ] || [ "$(id -u)" -eq 0 ] || die "repin needs root"
    shopt -s nullglob
    for rec in "$PINS_BASE"/*/record; do
        project="$(basename -- "$(dirname -- "$rec")")"
        [[ "$project" =~ ^amira_[a-z0-9_-]+$ ]] || continue
        tenant="$(head -n 1 -- "$rec" | awk -F'\t' '$1 == "tenant" {print $2}')"
        [[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ && "$project" == "amira_${tenant}_"?* ]] || continue
        pwline="$(getent passwd "$tenant")" || continue
        IFS=: read -r _ _ r_uid _ _ r_home _ <<<"$pwline"
        [[ "$r_uid" =~ ^[0-9]+$ ]] && [ "$r_uid" -ge 5001 ] && [ "$r_uid" -le 65533 ] || continue
        [ "$r_home" = "$HOME_BASE/$tenant" ] && [ "$(realpath -e -- "$r_home" 2>/dev/null)" = "$r_home" ] || continue
        while IFS=$'\t' read -r key kind devino src; do
            [[ "$key" =~ ^[0-9a-f]{16}$ ]] || continue
            target="$(pins_dir)/$key"
            # A pin that still holds its recorded object is left alone (a
            # run on a live host changes nothing).
            [ "$DRYRUN" = 1 ] || ! python3 -I "$BIND_PIN_PY" check "$target" "$devino" 2>/dev/null || continue
            out="$(pin_one "$src" "$r_home" "$target" 2>&1)" && [ "$out" = "$kind $devino" ] && continue
            # Not the recorded object, or not safe any more: nothing stays
            # mounted, the placeholder is mode 0 (bind-pin.py close).
            [ "$DRYRUN" = 1 ] || python3 -I "$BIND_PIN_PY" close "$target" >&2 || true
            printf 'amira-compose-up: %s: %s not pinned again (%s); its container will not start until it is redeployed\n' "$project" "$src" "$out" >&2
        done < <(tail -n +2 -- "$rec")
    done
    # Single containers' pins (docker-run.sh): the same, by container name.
    for rec in "$CBINDS_BASE"/*/record; do
        cname="$(basename -- "$(dirname -- "$rec")")"
        [[ "$cname" =~ ^amira_[A-Za-z0-9][A-Za-z0-9_.-]{0,120}$ ]] || continue
        tenant="$(head -n 1 -- "$rec" | awk -F'\t' '$1 == "tenant" {print $2}')"
        [[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || continue
        pwline="$(getent passwd "$tenant")" || continue
        IFS=: read -r _ _ r_uid _ _ r_home _ <<<"$pwline"
        [[ "$r_uid" =~ ^[0-9]+$ ]] && [ "$r_uid" -ge 5001 ] && [ "$r_uid" -le 65533 ] || continue
        [ "$(realpath -e -- "$r_home" 2>/dev/null)" = "$r_home" ] || continue
        while IFS=$'\t' read -r key kind devino src; do
            [[ "$key" =~ ^[0-9a-f]{16}$ ]] || continue
            target="$CBINDS_BASE/$cname/$key"
            [ "$DRYRUN" = 1 ] || ! python3 -I "$BIND_PIN_PY" check "$target" "$devino" 2>/dev/null || continue
            out="$(pin_one "$src" "$r_home" "$target" 2>&1)" && continue
            printf 'amira-compose-up: container %s: %s not pinned again (%s); the panel starts it only once it passes\n' "$cname" "$src" "$out" >&2
        done < <(tail -n +2 -- "$rec")
    done
    exit 0
fi

# ── `down|stop|start|check <project> <tenant>` for a recorded stack ──────
# down: delete_app / delete_domain / docker_remove; stop/start: account
# suspension; check: the panel's periodic bind-mount sweep. No compose file
# is read: compose finds the stack's containers and networks by their
# project label. Named volumes are kept (data). Same project/tenant rules as
# `up`. `start` and `check` re-validate every bind source of the existing
# containers first: `start` refuses, `check` stops the stack.
if [ "${1:-}" = down ] || [ "${1:-}" = stop ] || [ "${1:-}" = start ] || [ "${1:-}" = check ]; then
    life_verb="$1"
    [ "$#" -eq 3 ] || die "usage: docker-compose-up.sh down|stop|start|check <project> <tenant>"
    project="$2"
    tenant="$3"
    [[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || die "invalid tenant user"
    [ "${#project}" -le 200 ] || die "project name is too long"
    [[ "$project" =~ ^amira_[a-z0-9_-]+$ ]] || die "invalid project name"
    [[ "$project" == "amira_${tenant}_"?* ]] || die "project does not belong to $tenant"
    if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_COMPOSE_UP_FAKE_PASSWD:-}" ]; then
        pwline="$AMIRA_COMPOSE_UP_FAKE_PASSWD"
    else
        pwline="$(getent passwd "$tenant")" || die "no such system user: $tenant"
    fi
    IFS=: read -r _ _ d_uid d_gid _ d_home _ <<<"$pwline"
    [[ "$d_uid" =~ ^[0-9]+$ && "$d_gid" =~ ^[0-9]+$ ]] || die "tenant has no numeric uid/gid"
    OWN_USER="${d_uid}:${d_gid}"
    [ "$d_uid" -ge 5001 ] && [ "$d_uid" -le 65533 ] || die "$tenant (uid $d_uid) is not a hosting account"
    if [ "$life_verb" = start ] || [ "$life_verb" = check ]; then
        [ "$d_home" = "$HOME_BASE/$tenant" ] || die "tenant home is not $HOME_BASE/$tenant"
        home_real="$(realpath -e -- "$d_home")" || die "tenant home does not exist"
        [ "$home_real" = "$d_home" ] || die "tenant home is not canonical"
        binds="$(project_bind_sources)" || die "cannot inspect the stack's containers"
        # First, and for stopped containers too: nothing below runs once
        # per bind of a container that is over the cap.
        bad="$(bind_cap_bad)" || die "cannot inspect the stack's containers"
        capped="$bad"
        legacy=""
        while IFS= read -r p; do
            [ -z "$bad" ] || break
            [ -n "$p" ] || continue
            # A stack deployed before pinning gives
            # dockerd tenant paths, resolved again at every start: it is
            # never STARTED again (its running containers are compared below).
            is_pin "$p" || legacy="$p"
            if is_pin "$p"; then
                pin_valid "$p" || { bad="$p (a pin that no longer holds its folder: redeploy the stack)"; break; }
            elif [[ "$p" == */docker.sock ]] || ! in_home_canonical "$p"; then
                bad="$p"
                break
            fi
        done < <(sort -u <<<"$binds")
        # `check` also compares what is really mounted: the path alone does
        # not say what a running container holds.
        if [ -z "$bad" ] && [ "$life_verb" = check ]; then
            bad="$(mount_mismatches)"; bad="${bad%%$'\n'*}"
        fi
        if [ -z "$bad" ] && [ -n "$legacy" ] && [ "$life_verb" = start ]; then
            die "refusing to start: the stack was deployed before its host folders were pinned ($legacy); redeploy it"
        fi
        if [ -n "$bad" ]; then
            if [ "$life_verb" = start ]; then
                [ -z "$capped" ] || die "refusing to start: $capped; deploy the stack again with fewer host folders"
                die "refusing to start: bind source $bad is missing, outside $home_real or passes through a symlink"
            fi
            if [ "$DRYRUN" = 1 ]; then
                printf 'STOP %s %s\n' "$project" "$bad"
                exit 0
            fi
            cd /
            stack_action stop || die "the stack could not be stopped although its bind source $bad no longer validates; try again"
            # Remember that the guard stopped the WHOLE stack, so
            # when the folder is valid again every service comes back (not
            # only the bind ones, whose restart wish the check carries out).
            # Not for a stack over the bind cap: only
            # a new deploy brings that one back, never a restart.
            [ -n "$capped" ] || { install -d -o root -g root -m 0700 /run/amira-compose-guard \
                && : > "/run/amira-compose-guard/$project"; }
            printf 'STOPPED %s %s\n' "$project" "$bad"
            exit 0
        fi
        if [ "$life_verb" = check ] && [ "$DRYRUN" != 1 ]; then
            project_ids --foreign 2>/dev/null | while read -r fid fuser; do
                printf 'FOREIGN %s %s runs as %s: ignored\n' "$project" "$fid" "$fuser"
            done
        fi
        if [ "$life_verb" = check ] && [ -n "$legacy" ]; then
            # Not restarted here: the panel converts the stack (redeploys it
            # from its files, pinned, building and pulling nothing) once a
            # container of it is not running.
            state=running
            if [ "$DRYRUN" = 1 ]; then
                state="${AMIRA_COMPOSE_UP_TEST_LEGACY_STATE:-running}"
            elif [ -n "$(project_ids --filter status=exited --filter status=created 2>/dev/null)" ]; then
                state=stopped
            fi
            printf 'REDEPLOY %s %s %s\n' "$project" "$state" "$legacy"
            printf 'OK check %s\n' "$project"
            exit 0
        fi
        if [ "$life_verb" = check ]; then
            # Services with bind mounts have no dockerd restart policy;
            # their wish (label amira.restart) is carried out here, after the
            # re-validation above.
            if [ "$DRYRUN" != 1 ] && [ -f "/run/amira-compose-guard/$project" ] && [ ! -L "/run/amira-compose-guard/$project" ]; then
                cd /
                # Its own short deadline (all accounts share this loop).
                if START_SECS=60 stack_action start; then
                    rm -f -- "/run/amira-compose-guard/$project"
                    printf 'RESTARTED %s all\n' "$project"
                fi
            fi
            if [ "$DRYRUN" != 1 ]; then
                project_ids --filter status=exited 2>/dev/null | while read -r cid; do
                    want="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect \
                        -f '{{index .Config.Labels "amira.restart"}}' "$cid" 2>/dev/null || true)"
                    # Every container left down says why (a stack without
                    # `restart:` stays down after a Docker restart: that is
                    # Docker's own rule for no restart policy).
                    case "$want" in
                        always|unless-stopped) ;;
                        on-failure*)
                            code="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect \
                                --format '{{.State.ExitCode}}' "$cid" 2>/dev/null || echo 0)"
                            [ "$code" != 0 ] || { printf 'LEFT %s %s exited 0 (restart: on-failure)\n' "$project" "$cid"; continue; } ;;
                        *) printf 'LEFT %s %s no restart policy (restart: %s)\n' "$project" "$cid" "${want:-none}"; continue ;;
                    esac
                    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" start "$cid" >/dev/null 2>&1 \
                        && printf 'RESTARTED %s %s\n' "$project" "$cid"
                done
            fi
            printf 'OK check %s\n' "$project"
            exit 0
        fi
    fi
    if [ "$DRYRUN" = 1 ]; then
        printf 'OK %s %s\n' "$life_verb" "$project"
        exit 0
    fi
    # From /, so no compose file in the caller's working directory is read.
    cd /
    # The owner's own start/stop/down replaces a guard stop.
    rm -f -- "/run/amira-compose-guard/$project"
    rc=0
    # Compose's own command when no stray container carries the labels,
    # else the members only.
    stack_action "$life_verb" || rc=$?
    if [ "$life_verb" = start ] && [ "$rc" = 0 ]; then
        bad="$(mount_mismatches)"; bad="${bad%%$'\n'*}"
        if [ -n "$bad" ]; then
            stack_action stop || true
            die "stopped again: the bind mount $bad (a folder changed while the stack started)"
        fi
    fi
    if [ "$life_verb" = down ] && [ "$rc" = 0 ]; then
        unpin
        # The images this stack built go with it: exactly those
        # labelled with this project (a name prefix would also match another
        # stack's, `a.test` vs `a.test.la`).
        env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image ls \
            --filter "label=amira.project=$project" --format '{{.ID}}' 2>/dev/null | sort -u \
        | while IFS= read -r ref; do
            env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image rm -- "$ref" >/dev/null 2>&1 || true
        done
    fi
    exit "$rc"
fi

# `convert` (5th): the panel recreating a stack deployed before pinning
# from its own files: nothing is built or
# pulled; an image that is not there any more fails the conversion.
# `account=<account id>`: its first eight characters name the account's own
# images of the other schemes (unique per account: accounts::create_account),
# the whole id namespaces its build cache mounts (docker_build_image,
# container builds, MCP builds).
CONVERT=0
ACCOUNT=""
ACCOUNT8=""
if [ "$#" -ge 4 ]; then
    extra=("${@:5}")
    set -- "$1" "$2" "$3" "$4"
    for x in "${extra[@]}"; do
        case "$x" in
            convert) CONVERT=1 ;;
            account=*) [[ "${x#account=}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] && [ -z "$ACCOUNT" ] || die "invalid account id"
                ACCOUNT="${x#account=}"; ACCOUNT8="${ACCOUNT:0:8}" ;;
            *) die "usage: docker-compose-up.sh <project> <compose file> <project dir> <tenant> [account=<account id>] [convert]" ;;
        esac
    done
fi
[ "$#" -eq 4 ] || die "usage: docker-compose-up.sh <project> <compose file> <project dir> <tenant> [account=<account id>] [convert]"
project="$1"
src="$2"
pdir="$3"
tenant="$4"

# Same shape as services::system_user::validate_username.
[[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || die "invalid tenant user"
# mcp::tools::deploy::compose_project_name: amira_<tenant>_<domain chars>.
[ "${#project}" -le 200 ] || die "project name is too long"
[[ "$project" =~ ^amira_[a-z0-9_-]+$ ]] || die "invalid project name"
[[ "$project" == "amira_${tenant}_"?* ]] || die "project does not belong to $tenant"

# ── Compose file: /tmp/amira-compose-<random>/docker-compose.yml ─────────
srcdir="${src%/docker-compose.yml}"
[ "$srcdir" != "$src" ] || die "compose file must be <staging dir>/docker-compose.yml"
[[ "$srcdir" =~ ^${TMP_BASE}/amira-compose-[A-Za-z0-9]{1,64}$ ]] || die "compose file must be under ${TMP_BASE}/amira-compose-*"
[ -d "$srcdir" ] && [ ! -L "$srcdir" ] || die "staging dir is missing or a symlink"
[ -f "$src" ] && [ ! -L "$src" ] || die "compose file is missing or a symlink"

# ── Tenant identity ──────────────────────────────────────────────────────
if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_COMPOSE_UP_FAKE_PASSWD:-}" ]; then
    pwline="$AMIRA_COMPOSE_UP_FAKE_PASSWD"
else
    pwline="$(getent passwd "$tenant")" || die "no such system user: $tenant"
fi
IFS=: read -r _pw_name _pw_x t_uid t_gid _pw_gecos t_home _pw_shell <<<"$pwline"
[[ "$t_uid" =~ ^[0-9]+$ ]] || die "tenant has no numeric uid"
OWN_USER="${t_uid}:${t_gid}"
[[ "$t_gid" =~ ^[0-9]+$ ]] || die "tenant has no numeric gid"
# A hosting account, not any user with a home under /home (e.g. the
# distribution's uid-1000 login user): same rule as account-user.sh.
[ "$t_uid" -ge 5001 ] && [ "$t_uid" -le 65533 ] || die "$tenant (uid $t_uid) is not a hosting account"
[ "$t_gid" -ge 5001 ] && [ "$t_gid" -le 65533 ] || die "$tenant (gid $t_gid) is not a hosting account"
[ "$t_home" = "$HOME_BASE/$tenant" ] || die "tenant home is not $HOME_BASE/$tenant"
home_real="$(realpath -e -- "$t_home")" || die "tenant home does not exist"
[ "$home_real" = "$t_home" ] || die "tenant home is not canonical"

# ── Project directory ────────────────────────────────────────────────────
in_home_canonical "$pdir" || die "project directory must be an existing, symlink-free folder in $home_real"
[ -d "$pdir" ] || die "project directory is not a directory"

# ── Root-only working copy ───────────────────────────────────────────────
work="$(mktemp -d)"
trap 'rm -rf -- "$work"; bx_cleanup' EXIT
trap 'exit 143' TERM INT HUP
cp -P -- "$src" "$work/input.yml"
[ -f "$work/input.yml" ] && [ ! -L "$work/input.yml" ] || die "compose file is not a regular file"
size="$(stat -c %s -- "$work/input.yml")"
[ "$size" -le 1048576 ] || die "compose file is too large"

[ -x "$JQ_BIN" ] || die "jq is required (apt-get install jq)"

# ── Merged model, built as the tenant ────────────────────────────────────
if [ "$DRYRUN" = 1 ]; then
    model_src="${AMIRA_COMPOSE_UP_TEST_MODEL:-/nonexistent}"
    cat -- "$model_src" > "$work/model.raw.json" 2>/dev/null || die "dry run: no AMIRA_COMPOSE_UP_TEST_MODEL"
else
    # A deadline (an env_file may be a FIFO that never delivers; `config`
    # can also outlive a plain SIGTERM, hence -k). Every profile is in the
    # model (`--profile '*'`), each service keeping its `profiles`: every
    # check below sees every service, and `up` (which enables no profile)
    # knows the services behind a profile, so it neither starts them nor
    # removes their containers as orphans.
    rc=0
    timeout -k 30 120 "$RUNUSER_BIN" -u "$tenant" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        HOME=/nonexistent DOCKER_CONFIG=/nonexistent LANG=C.UTF-8 \
        "$DOCKER_BIN" compose -p "$project" --profile '*' -f - --project-directory "$pdir" \
        --env-file /dev/null config --format json \
        < "$work/input.yml" > "$work/model.raw.json" 2> "$work/config.err" || rc=$?
    case "$rc" in
        0) ;;
        124|137) die "docker compose config did not finish within 120 s (an env_file that is not a regular file?)" ;;
        *) die "docker compose config failed: $(tail -c 2000 "$work/config.err")" ;;
    esac
fi

JQ_MODEL_CHECK='
def present: . != null and . != false and . != "" and . != [] and . != {};
def norm: tostring | ascii_downcase;
def nnp: [ (.security_opt // [])[] | norm | gsub("="; ":") ] | any(. == "no-new-privileges" or . == "no-new-privileges:true");
def has_bind: [ (.volumes // [])[] | select(.type == "bind") ] | length > 0;
def inside_home: (. // "") as $p | ($p == $home or ($p | startswith($home + "/"))) and (($p | test("(^|/)[.][.]?(/|$)")) | not) and (($p | test("[\n\r]")) | not);
. as $m
| ( ($m.services // {}) | to_entries[] | .key as $n | .value as $s
    | ( select(($s.privileged // false) == true) | "\($n): privileged" ),
      ( ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup") as $k
        | ($s[$k] // "" | norm) as $v
        | select($v == "host" or ($v | startswith("container:")) or ($v | startswith("service:")) or ($k == "userns_mode" and $v != ""))
        | "\($n): \($k): \($v)" ),
      ( ("devices", "device_cgroup_rules", "gpus", "cgroup_parent", "volume_driver", "volumes_from", "group_add", "sysctls", "secrets", "configs", "use_api_socket", "provider", "runtime", "isolation", "post_start", "pre_stop", "credential_spec")
        as $k | select($s[$k] | present) | "\($n): \($k) is not allowed" ),
      ( select($s.deploy.resources.reservations.devices | present) | "\($n): device reservations" ),
      ( select($s.deploy.restart_policy | present) | "\($n): deploy.restart_policy is not allowed" ),
      # Profiles are plain names (the helper and Compose must agree on which
      # services are active: an empty or unusual name could differ).
      ( select(($s.profiles // []) | type != "array") | "\($n): profiles must be a list" ),
      ( ($s.profiles // []) | if type == "array" then .[] else empty end
        | select((type != "string") or (test("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$") | not))
        | "\($n): profile name \(tojson) is not allowed" ),
      ( ($s.container_name // "") | tostring | ascii_downcase
        | select(startswith("buildx_buildkit_") or startswith("amira-bld-") or test("^amira_.*_[0-9a-f]{8}$")) | "\($n): container_name \(.) is reserved" ),
      ( ($s.labels // {}) | (if type == "object" then keys[] else (.[] | tostring | split("=")[0]) end)
        | select(startswith("com.docker.compose.") or . == "amira.stack") | "\($n): label \(.) is reserved" ),
      ( ($s.cap_add // [])[] | tostring | ascii_upcase | ltrimstr("CAP_") | . as $c
        | select($caps | any(. == $c) | not) | "\($n): cap_add \($c)" ),
      ( ($s.security_opt // [])[] | norm | gsub("="; ":")
        | select(. != "no-new-privileges" and . != "no-new-privileges:true") | "\($n): security_opt \(.)" ),
      ( select($s | nnp | not) | "\($n): missing no-new-privileges" ),
      ( select([ ($s.cap_drop // [])[] | tostring | ascii_upcase ] | any(. == "ALL") | not) | "\($n): missing cap_drop ALL" ),
      ( ($s.ports // [])[] | select((.published // "" | tostring) != "" and .host_ip != "127.0.0.1")
        | "\($n): published port \(.published) is not bound to 127.0.0.1" ),
      ( ($s.volumes // [])[] | select((.type | IN("bind", "volume", "tmpfs")) | not) | "\($n): volume type \(.type)" ),
      # The periodic mount check costs time per entry, and it reads targets
      # as tab-separated text.
      ( ($s.volumes // []) | length | select(. > 64) | "\($n): \(.) volume entries (at most 64 for one service)" ),
      ( ($s.volumes // [])[] | (.target // "" | tostring) | select(test("[\\\\\\x00-\\x1f\\x7f]"))
        | "\($n): volume target \(tojson) has a backslash or a control character" ),
      ( ($s.volumes // [])[] | select(.type == "bind") | select(.source | inside_home | not)
        | "\($n): bind source \(.source) is outside \($home)" ),
      ( select($s | has_bind) | select(($s.user // "") != $user)
        | "\($n): has a bind mount but runs as \"\($s.user // "the image user")\", not \($user)" ),
      ( select($s.build | present) | $s.build.context | select(inside_home | not)
        | "\($n): build context \(.) is outside \($home)" ),
      ( select($s.build | type == "object") | $s.build | keys[]
        | select(IN("context", "dockerfile", "args", "target", "labels") | not)
        | "\($n): build.\(.) is not allowed" ) ),
  ( ($m.volumes // {}) | to_entries[]
    | select((.value.driver_opts | present) or ((.value.driver // "local") != "local") or ((.value.external // false) == true))
    | "volume \(.key): external, driver or driver_opts" ),
  ( ($m.networks // {}) | to_entries[]
    | select((.value.driver_opts | present) or ((.value.driver // "bridge") != "bridge") or ((.value.external // false) == true))
    | "network \(.key): external, driver or driver_opts" ),
  ( ($m.volumes // {}) | to_entries[] | select((.value.name // "" | tostring | startswith($project + "_")) | not)
    | "volume \(.key): name \(.value.name // "") is outside this stack (\($project)_*)" ),
  ( ($m.networks // {}) | to_entries[] | select((.value.name // "" | tostring | startswith($project + "_")) | not)
    | "network \(.key): name \(.value.name // "") is outside this stack (\($project)_*)" ),
  ( select(($m.secrets | present) or ($m.configs | present)) | "top-level secrets/configs are not allowed" )
'

problems="$("$JQ_BIN" -r --arg user "${t_uid}:${t_gid}" --arg home "$home_real" --arg project "$project" \
    --argjson caps "$ROOT_CAPS" "$JQ_MODEL_CHECK" < "$work/model.raw.json")" \
    || die "cannot check the compose model"
if [ -n "$problems" ]; then
    die "refused: $(head -n 5 <<<"$problems" | paste -sd ';' - | sed 's/;/; /g')"
fi
# The services `up` creates and converges: those without a profile. A
# service behind a profile is checked and pinned like the others, but
# nothing is built or pulled for it, `up` does not create it, and it is
# never named to `up` (naming a service enables its profile).
JQ_ACTIVE='select(((.profiles // []) | length) == 0)'
all_svcs="$("$JQ_BIN" -r '(.services // {}) | keys[]' < "$work/model.raw.json")" || die "cannot read the compose model"
active_svcs="$("$JQ_BIN" -r "(.services // {}) | to_entries[] | select(.value | $JQ_ACTIVE) | .key" < "$work/model.raw.json")" \
    || die "cannot read the compose model"
# A service of the model that sits behind a profile no deploy enables.
svc_inactive() { # <service>
    [[ $'\n'"$all_svcs"$'\n' == *$'\n'"$1"$'\n'* && $'\n'"$active_svcs"$'\n' != *$'\n'"$1"$'\n'* ]]
}

# Bind sources must exist and be symlink-free (the lexical check above runs
# on the model; this one on the filesystem). Checked here for a quick
# refusal, and again right before `up`, after every slow step (a build or a
# pull).
check_binds() {
    local p
    in_home_canonical "$pdir" && [ -d "$pdir" ] || die "project directory must be an existing, symlink-free folder in $home_real"
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        [[ "$p" != */docker.sock ]] || die "refusing to bind-mount a docker socket"
        in_home_canonical "$p" || die "bind source $p must exist and must not be (or pass through) a symlink"
        # Before any pin is made: only these can be pinned.
        [ -d "$p" ] || [ -f "$p" ] || die "bind source $p must be a folder or a regular file"
    done < <("$JQ_BIN" -r '(.services // {})[] | (.volumes // [])[] | select(.type == "bind") | .source' < "$work/model.raw.json")
}
check_binds
# Build folders: the build reads them as the tenant (a tar stream), so this
# check is about refusing early, not about root's view.
while IFS=$'\t' read -r ctx df; do
    [ -n "$ctx" ] || continue
    in_home_canonical "$ctx" && [ -d "$ctx" ] || die "build context $ctx must be an existing, symlink-free folder in $home_real"
    # The default Dockerfile is checked like a named one (the build
    # itself reads only a tar stream made as the tenant).
    df="${df:-Dockerfile}"
    if [ -n "$df" ]; then
        case "$df" in
            /*) dfp="$df" ;;
            *) dfp="$ctx/$df" ;;
        esac
        [[ "$dfp" == "$ctx"/* ]] || die "Dockerfile must be inside the build context"
        if [ -e "$dfp" ] || [ -L "$dfp" ]; then
            in_home_canonical "$dfp" && [ -f "$dfp" ] || die "Dockerfile $dfp must be a regular file, not a symlink"
        fi
    fi
done < <("$JQ_BIN" -r '(.services // {})[] | select(.build != null) | [(.build.context // ""), (.build.dockerfile // "")] | @tsv' < "$work/model.raw.json")

# dockerd must never create a missing bind source: it would do so as root.
# A service with a bind mount gets no dockerd restart policy (dockerd would
# resolve the source path again on every respawn, after the pin check); its
# wish is kept in the `amira.restart` label and the panel's supervisor
# restarts it through `check`, which re-validates first.
# A service with `build:` is built below from a stream and runs the
# image by name; compose never reads a tenant path as root.
"$JQ_BIN" --arg project "$project" '(.services // {}) |= with_entries(
        .value.labels = ((if (.value.labels | type) == "object" then .value.labels else {} end) + {"amira.stack": $project})
        | (if (.value.volumes | type) == "array"
         then .value.volumes |= map(if .type == "bind" then .bind = {"create_host_path": false} else . end)
         else . end)
        | (if ([(.value.volumes // [])[] | select(.type == "bind")] | length) > 0
           then .value.labels = ((.value.labels // {}) + {"amira.restart": (.value.restart // "no")})
                | .value.restart = "no"
           else . end)
        | (if .value.deploy != null then del(.value.deploy.restart_policy) else . end)
        | (if .value.build != null
           then .value.image = ($project + "-" + (.key | ascii_downcase) + ":amira")
                | .value.pull_policy = "never" | del(.value.build)
           else . end))' < "$work/model.raw.json" > "$work/model.json" \
    || die "cannot rewrite the compose model"

# Overall deadlines, so a build step that never ends (or
# a stalled pull or start) cannot keep the stack's busy mark, and with it the
# reboot of a security update, waiting for ever. Defaults: 60 minutes for
# the builds and pulls together, 10 minutes for `up`; a root-owned
# /etc/amira-solo/compose-deadlines.conf (BUILD_PULL_MINUTES=, UP_MINUTES=)
# may change them. `timeout` signals its whole process group (TERM, KILL 30 s
# later): the tar, the docker client (whose build BuildKit then cancels) or
# compose. The panel clears the busy mark when this helper has returned.
DEADLINE_BUILD_PULL_MIN=60
DEADLINE_UP_MIN=10
deadline_conf=/etc/amira-solo/compose-deadlines.conf
if [ "$DRYRUN" != 1 ] && [ -f "$deadline_conf" ] && [ ! -L "$deadline_conf" ] \
    && [ "$(stat -c %u -- "$deadline_conf")" = 0 ] && [ $(( 0$(stat -c %a -- "$deadline_conf") & 022 )) = 0 ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            BUILD_PULL_MINUTES) [[ "$v" =~ ^[1-9][0-9]{0,3}$ ]] && DEADLINE_BUILD_PULL_MIN="$v" ;;
            UP_MINUTES) [[ "$v" =~ ^[1-9][0-9]{0,3}$ ]] && DEADLINE_UP_MIN="$v" ;;
        esac
    done < "$deadline_conf"
fi
build_pull_secs=$(( DEADLINE_BUILD_PULL_MIN * 60 ))
up_secs=$(( DEADLINE_UP_MIN * 60 ))
if [ "$DRYRUN" = 1 ]; then
    build_pull_secs="${AMIRA_COMPOSE_UP_TEST_BUILD_PULL_SECONDS:-$build_pull_secs}"
fi
build_pull_end=$(( $(date +%s) + build_pull_secs ))
# Seconds left of the build-and-pull deadline (at least 1).
remaining() { local r=$(( build_pull_end - $(date +%s) )); (( r > 0 )) || r=1; printf '%s' "$r"; }
timed_out() { [ "$1" = 124 ] || [ "$1" = 137 ]; }

# Build each `build:` service from a tar stream made AS THE TENANT (it
# reads only what the tenant may read); root's docker build sees the
# stream, never a path.
build_stream() { # <context> <dockerfile relative to it> <tag> <target> [build-arg...]
    local ctx="$1" rel="$2" tag="$3" target="$4"
    shift 4
    # The stack's own label, so `down` removes exactly its images.
    # --pull: bases from a registry only, the one frontend and the
    # account's own cache mounts (see docker-guard.sh build_pinned).
    [ -n "$ACCOUNT" ] || die "a build needs the account id (account=)"
    # --no-cache: no layer reuse between accounts.
    # The isolated builder adds --pull --no-cache, the frontend and the
    # account's cache namespace (isolated_build).
    local cmd=(-f "$rel" --label "amira.project=$project")
    [ -z "$target" ] || cmd+=(--target "$target")
    local a
    for a in "$@"; do cmd+=("--build-arg=$a"); done
    if [ "$DRYRUN" = 1 ]; then
        printf 'BUILD %s from %s (%s) as %s\n' "$tag" "$ctx" "$rel" "$tenant"
        # Harness only (dry run, never root): what a tenant does while the
        # build runs.
        [ -z "${AMIRA_COMPOSE_UP_TEST_DURING_BUILD:-}" ] || timeout -k 2 "$(remaining)" bash -c "$AMIRA_COMPOSE_UP_TEST_DURING_BUILD" || return $?
        return 0
    fi
    # .dockerignore (read as the tenant) becomes tar excludes. Docker's
    # `!` re-includes are not supported here (such lines are skipped).
    local -a excl=()
    local line
    while IFS= read -r line; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        case "$line" in ""|"#"*|"!"*) continue ;; esac
        line="${line#/}"
        line="${line#./}"
        line="${line%/}"
        [[ "$line" != *..* ]] || continue
        excl+=("--exclude=./$line" "--exclude=./$line/*")
    # A deadline (.dockerignore may be a FIFO that never delivers).
    done < <(timeout -k 5 10 "$RUNUSER_BIN" -u "$tenant" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
                 head -c 65536 -- "$ctx/.dockerignore" 2>/dev/null || true)
    local left
    left="$(remaining)"
    # Each build has the per-build deadline (10 minutes) as well as what is
    # left of the stack's, and runs in THIS shell (no
    # pipeline), so the EXIT trap sees its builder.
    [ "$left" -le 600 ] || left=600
    isolated_build "$left" "$tag" "$ACCOUNT" "${cmd[@]}" >&2 \
        < <(timeout -k 30 "$left" "$RUNUSER_BIN" -u "$tenant" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
                tar --anchored --wildcards "${excl[@]}" -C "$ctx" -cf - .)
}
while IFS=$'\t' read -r svc ctx df target; do
    [ -n "$svc" ] || continue
    svc_lc="${svc,,}"
    [[ "$svc_lc" =~ ^[a-z0-9][a-z0-9_.-]{0,63}$ ]] || die "service name $svc cannot name an image"
    [[ -z "$target" || "$target" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || die "invalid build target"
    rel="${df:-Dockerfile}"
    case "$rel" in "$ctx"/*) rel="${rel#"$ctx"/}" ;; /*) die "Dockerfile must be inside the build context" ;; esac
    case "/$rel/" in */../*|*/./*) die "Dockerfile path must not contain . or .." ;; esac
    bargs=()
    while IFS= read -r -d '' kv; do
        [[ "$kv" =~ ^[A-Za-z_][A-Za-z0-9_]{0,127}= ]] || die "invalid build argument"
        # BUILDKIT_* steer BuildKit itself (the frontend, the cache-mount
        # namespace); proxy
        # arguments are left out of the cache key.
        k="${kv%%=*}"
        case "${k^^}" in
            BUILDKIT_*) die "the build argument $k is not allowed (BuildKit's own settings)" ;;
            HTTP_PROXY|HTTPS_PROXY|NO_PROXY|ALL_PROXY|FTP_PROXY) die "the build argument $k is not allowed (proxy arguments are not part of the build cache key)" ;;
        esac
        bargs+=("$kv")
    done < <("$JQ_BIN" -j --arg s "$svc" '(.services[$s].build.args // {}) | to_entries[]
        | "\(.key)=\(.value // "")\u0000"' < "$work/model.raw.json")
    if [ "$CONVERT" = 1 ]; then
        [ "$DRYRUN" = 1 ] || env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image inspect -- "${project}-${svc_lc}:amira" >/dev/null 2>&1 \
            || die "the image of $svc is not there any more (a conversion builds nothing): redeploy the stack"
        printf 'KEEP %s\n' "${project}-${svc_lc}:amira"
        continue
    fi
    rc=0
    build_stream "$ctx" "$rel" "${project}-${svc_lc}:amira" "$target" "${bargs[@]}" || rc=$?
    if [ "$rc" != 0 ]; then
        timed_out "$rc" && die "the image of $svc was not built within ${DEADLINE_BUILD_PULL_MIN} minutes (builds and pulls together): stopped"
        die "the image of $svc could not be built"
    fi
done < <("$JQ_BIN" -r "(.services // {}) | to_entries[] | select(.value.build != null) | select(.value | $JQ_ACTIVE)"'
    | [.key, (.value.build.context // ""), (.value.build.dockerfile // ""), (.value.build.target // "")] | @tsv' \
    < "$work/model.raw.json")

# An image named by its ID (`sha256:…`, any hex), or
# a name or digest that resolves locally to the image of another account's
# panel build, is refused: an ID is not a permission. A local image is
# allowed when one of its tags is the caller's own (`$2`: a regex over
# repository:tag) or not a panel name (pulled from a registry: public), or
# when it has no panel tag at all. A name not in the store is pulled.
image_identity_check() { # <image> <own regex>
    local img="${1,,}" own="$2" id repo tag iid foreign=0 fine=0
    case "$img" in sha256:*) die "image $1 is an image ID: name a registry image" ;; esac
    # Docker takes any unambiguous prefix of an ID for a name it does not
    # know: an all-hex name is refused.
    [[ ! "$img" =~ ^[0-9a-f]{1,64}$ ]] || die "image $1 is an image ID: name a registry image"
    [ "$DRYRUN" != 1 ] || return 0
    id="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image inspect --format '{{.Id}}' -- "$1" 2>/dev/null)" || return 0
    while IFS='|' read -r repo tag iid; do
        [ "$iid" = "$id" ] || continue
        case "${repo,,}" in
            '<none>') ;;
            amira_*|amira-mcp-*|*/amira_*|*/amira-mcp-*)
                if [[ "${repo,,}:${tag,,}" =~ $own ]]; then fine=1; else foreign=1; fi ;;
            *) fine=1 ;;
        esac
    done < <(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image ls --no-trunc --format '{{.Repository}}|{{.Tag}}|{{.ID}}' 2>/dev/null)
    [ "$foreign" = 0 ] || [ "$fine" = 1 ] || die "image $1 is the image of another account's panel build: use a registry image"
}

# Another account's panel-built image is not this stack's to run (there is
# one image store): every service's image
# that has a panel name must be this stack's own (pull_policy aside).
own_re="^${project}-"
[ -z "$ACCOUNT8" ] || own_re="^(${project}-|amira_built_amira_[a-z0-9_.-]*_${ACCOUNT8}:|amira-mcp-${ACCOUNT8}-|amira_${ACCOUNT8}/)"
while IFS= read -r img; do
    [ -n "$img" ] || continue
    case "${img,,}" in
        amira_*|amira-mcp-*|*/amira_*|*/amira-mcp-*)
            [[ "${img,,}" =~ $own_re ]] || die "image $img is a panel image of another stack or account: use a registry image" ;;
    esac
    image_identity_check "$img" "$own_re"
done < <("$JQ_BIN" -r '(.services // {})[] | (.image // "")' < "$work/model.json")

# Images of the other services, pulled now (as `up` would: when missing, or
# always for pull_policy always), so `up` itself pulls nothing.
while IFS=$'\t' read -r img policy platform; do
    [ -n "$img" ] || continue
    [[ "$img" != -* ]] || die "invalid image name $img"
    if [ "$CONVERT" = 1 ]; then
        [ "$DRYRUN" = 1 ] || env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image inspect -- "$img" >/dev/null 2>&1 \
            || die "the image $img is not there any more (a conversion pulls nothing): redeploy the stack"
        printf 'KEEP %s\n' "$img"
        continue
    fi
    if [ "$DRYRUN" = 1 ]; then
        printf 'PULL %s\n' "$img"
        continue
    fi
    if [ "$policy" != always ] && env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
        "$DOCKER_BIN" image inspect -- "$img" >/dev/null 2>&1; then
        continue
    fi
    pull=("$DOCKER_BIN" pull)
    [ -z "$platform" ] || pull+=(--platform "$platform")
    rc=0
    timeout -k 30 "$(remaining)" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "${pull[@]}" -- "$img" >&2 || rc=$?
    if [ "$rc" != 0 ]; then
        timed_out "$rc" && die "the image $img was not pulled within ${DEADLINE_BUILD_PULL_MIN} minutes (builds and pulls together): stopped"
        die "the image $img could not be pulled"
    fi
done < <("$JQ_BIN" -r "(.services // {})[] | $JQ_ACTIVE"' | select((.pull_policy // "") != "never" and (.image // "") != "")
    | [.image, (.pull_policy // ""), (.platform // "")] | @tsv' < "$work/model.json")

# Right before `up`: the project folder and every bind source again (a
# quick refusal), then every bind source PINNED (above): Docker gets the
# staging paths.
check_binds
# Before any pin is made: a refusal here leaves nothing behind.
refuse_foreign_members "deploy the stack"
[ -z "${AMIRA_COMPOSE_UP_TEST_BEFORE_PIN:-}" ] || [ "$DRYRUN" != 1 ] || bash -c "$AMIRA_COMPOSE_UP_TEST_BEFORE_PIN"
pin_map='{}'
pin_keys=()
pins="$(pins_dir)"
if [ "$DRYRUN" = 1 ]; then mkdir -p -- "$pins"; else install -d -o root -g root -m 0711 "$PINS_BASE" && install -d -o root -g root -m 0700 "$pins"; fi
printf 'tenant\t%s\n' "$tenant" > "$work/pins.record"
# The record of the deploy before. A pin whose object
# changed since (a folder made again, a file saved by rename) gets its
# services recreated; a pin a container of the project still mounts (a
# service this deploy dropped or renamed) keeps its record line and stays.
# The clean-up of a failed pin below keeps exactly the pins
# this record names, so it is read through checked operations BEFORE any
# pin is made: from the file itself (no process substitution whose failure
# is invisible), and the lines read must be all the file's lines. A record
# that is there but cannot be read stops the deploy with nothing pinned and
# nothing unmounted.
declare -A old_dev=() old_line=()
read_old_record() { # <record>
    local f="$1" n=0 want okey okind odev osrc
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    want="$(wc -l < "$f")" || return 1
    # An unterminated last line is read too, so it counts against `want`
    # (wc -l counts newlines) and such a record is refused.
    while IFS=$'\t' read -r okey okind odev osrc || [ -n "${okey:-}" ]; do
        n=$((n + 1))
        [ "$n" -gt 1 ] || continue
        [[ "$okey" =~ ^[0-9a-f]{16}$ ]] || continue
        old_dev[$okey]="$odev"
        old_line[$okey]="$okey"$'\t'"$okind"$'\t'"$odev"$'\t'"$osrc"
    done < "$f" || return 1
    [ "$n" -ge 1 ] && [ "$n" = "$want" ]
}
if [ -e "$pins/record" ] || [ -L "$pins/record" ]; then
    read_old_record "$pins/record" || die "the pin record of the stack ($pins/record) could not be read: nothing was pinned or unmounted; deploy again"
fi
changed_srcs='[]'
changed_keys=()
while IFS= read -r p; do
    [ -n "$p" ] || continue
    key="$(printf '%s' "$p" | sha256sum | cut -c1-16)"
    if ! out="$(pin_one "$p" "$home_real" "$pins/$key" 2>&1)"; then
        # The pins this deploy made so far are in no record yet: unmount
        # everything the published record does not name.
        [ "$DRYRUN" = 1 ] || unpin "${!old_line[@]}" || true
        die "bind source $p could not be pinned: $out"
    fi
    read -r pkind pdev <<<"$out"
    if [ -n "${old_dev[$key]:-}" ] && [ "${old_dev[$key]}" != "$pdev" ]; then
        changed_srcs="$("$JQ_BIN" -c --arg s "$p" '. + [$s]' <<<"$changed_srcs")"
        changed_keys+=("$key")
    fi
    printf '%s\t%s\t%s\t%s\n' "$key" "$pkind" "$pdev" "$p" >> "$work/pins.record"
    pin_map="$("$JQ_BIN" -c --arg s "$p" --arg t "$pins/$key" '. + {($s): $t}' <<<"$pin_map")"
    pin_keys+=("$key")
    [ "$DRYRUN" != 1 ] || printf 'PIN %s %s\n' "$p" "$pins/$key"
done < <("$JQ_BIN" -r '[(.services // {})[] | (.volumes // [])[] | select(.type == "bind") | .source] | unique[]' < "$work/model.raw.json")
# When Compose recreates a service it gives the new
# container the OLD container's mount at every path that is an anonymous
# volume in the new model or a VOLUME of the image and that the new model
# does not mount itself: also when the old mount is a host folder. The
# checks of the model cannot see that mount, and a host folder is only
# ever mounted into a container that runs as its owner. So
# before `up`, every existing container of the project that has a host
# folder mounted where the new model of its service does not mount one is
# removed: Compose then has nothing to inherit it from. (Its anonymous
# volumes are not carried over either; named volumes are untouched.)
# A container of a service behind a profile is not recreated by `up`, so
# nothing is carried over from it: it stays when it runs as the account's
# user and every host folder it has is a pin of this stack that still holds
# the same object. Otherwise (another user, a path that is not a pin, a pin
# whose folder was made again) it is removed like the others.
# It runs after this deploy's pins and their
# record were published, so every refusal reconciles the pins first, as a
# failed `up` does (the pins a container still mounts stay; when the
# containers cannot be listed, nothing is touched).
drop_failed() {
    reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
    die "$@"
}
drop_inherit_sources() {
    local ids want have id svc dest cuser msrc gone=" "
    ids="$(project_ids --all)" || drop_failed "refusing to deploy: the stack's containers could not be listed (is Docker running?)"
    [ -n "$ids" ] || return 0
    want="$("$JQ_BIN" -r '(.services // {}) | to_entries[] | .key as $k | (.value.volumes // [])[]
        | select(.type == "bind") | [$k, ((.target // "") | tostring | sub("/+$"; ""))] | @tsv' < "$work/model.json")" \
        || drop_failed "cannot read the compose model"
    # shellcheck disable=SC2086
    have="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" inspect $ids | "$JQ_BIN" -r '.[] | .Id as $i
        | ((.Config.Labels // {})["com.docker.compose.service"] // "") as $s
        | ((.Config.User // "") | tostring) as $u
        | (.Mounts // [])[] | select(.Type == "bind") | [$i, $s, ((.Destination // "") | sub("/+$"; "")), $u, (.Source // "")] | @tsv')" \
        || drop_failed "refusing to deploy: the stack's containers could not be inspected"
    while IFS=$'\t' read -r id svc dest cuser msrc; do
        [ -n "$id" ] || continue
        [[ "$gone" != *" $id "* ]] || continue
        if svc_inactive "$svc"; then
            [ "$cuser" = "$OWN_USER" ] && [[ "$msrc" == "$pins/"* && "${msrc#"$pins/"}" =~ ^[0-9a-f]{16}$ ]] \
                && [[ " ${changed_keys[*]:-} " != *" ${msrc#"$pins/"} "* ]] && continue
        elif [[ $'\n'"$want"$'\n' == *$'\n'"$svc"$'\t'"$dest"$'\n'* ]]; then
            continue
        fi
        timeout -k 5 40 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" stop -t 10 -- "$id" >/dev/null 2>&1 || true
        env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" rm -f -- "$id" >/dev/null || drop_failed "refusing to deploy: the earlier container $id (service $svc), which has a host folder at $dest that this deploy does not keep, could not be removed"
        gone+="$id "
    done < <(printf '%s\n' "$have")
}
# After `up`, on every way out, so a failed redeploy leaves no pin mounted
# without a record line. Kept:
# the pins a container of the project still mounts and, after a successful
# `up`, this deploy's own. Everything else in the pins folder is unmounted,
# in the record or not, and the record is published again. `up
# --remove-orphans` has removed the containers of dropped or renamed
# services, so their old pins go here. When the containers cannot be
# listed after a failure, nothing is touched.
reconcile_pins() { # <1 after a successful up | 0>
    local ok="$1" used k line keep=()
    if ! used="$(project_bind_sources 2>/dev/null)"; then
        [ "$ok" = 1 ] || return 0
        used=""
    fi
    for k in "${pin_keys[@]}"; do
        # A line of `used`, tested in the shell (no here-string: the test
        # does not depend on a temporary file).
        if { [ "$ok" = 1 ] && [[ " ${new_keys[*]:-} " == *" $k "* ]]; } || [[ $'\n'"$used"$'\n' == *$'\n'"$pins/$k"$'\n'* ]]; then
            keep+=("$k")
        fi
    done
    if [ -f "$pins/record" ]; then
        # Nothing is unmounted unless the new record was written and
        # published: each step is checked by hand, since a caller's
        # `|| true` switches errexit off in here. The record is streamed from
        # the file itself, line by line, and every line must be read (no
        # temporary file is involved, so a full /tmp cannot shorten it);
        # every write is checked.
        local want
        want="$(wc -l < "$pins/record")" || { echo "amira-compose-up: the pin record could not be read; pins left as they are" >&2; return 1; }
        (
            n=0
            while IFS= read -r line || [ -n "$line" ]; do
                n=$((n + 1))
                if [ "$n" = 1 ]; then
                    printf '%s\n' "$line" || exit 1
                elif [ -n "$line" ] && [[ " ${keep[*]:-} " == *" ${line%%$'\t'*} "* ]]; then
                    printf '%s\n' "$line" || exit 1
                fi
            done < "$pins/record" || exit 1
            [ "$n" -ge 1 ] && [ "$n" = "$want" ] || exit 1
        ) > "$pins/.record.new" \
            && chmod 0600 -- "$pins/.record.new" \
            && mv -f -- "$pins/.record.new" "$pins/record" \
            || { rm -f -- "$pins/.record.new"; echo "amira-compose-up: the pin record could not be read or written; pins left as they are" >&2; return 1; }
    fi
    pin_keys=("${keep[@]}")
    unpin "${pin_keys[@]}"
}
# Old pins an existing container of the project still mounts (its service
# was dropped or renamed): kept, record and all, until `up --remove-orphans`
# has removed that container (checked after `up`).
new_keys=("${pin_keys[@]}")
still_used="$(project_bind_sources 2>/dev/null || true)"
for okey in "${!old_line[@]}"; do
    [[ " ${pin_keys[*]} " == *" $okey "* ]] && continue
    if [[ $'\n'"$still_used"$'\n' == *$'\n'"$pins/$okey"$'\n'* ]]; then
        printf '%s\n' "${old_line[$okey]}" >> "$work/pins.record"
        pin_keys+=("$okey")
    fi
done
# Published in one step (a check of the stack never reads half of it).
install -m 0600 -- "$work/pins.record" "$pins/.record.new" && mv -f -- "$pins/.record.new" "$pins/record"
# The services that mount a source whose object changed (by their
# original paths): recreated after `up`, so none keeps the earlier object.
recreate=()
while IFS= read -r svc; do
    [ -n "$svc" ] && recreate+=("$svc")
done < <("$JQ_BIN" -r --argjson c "$changed_srcs" "(.services // {}) | to_entries[] | select(.value | $JQ_ACTIVE)"'
    | select([(.value.volumes // [])[] | select(.type == "bind") | .source] | any(. as $s | $c | index($s)))
    | .key' < "$work/model.raw.json")
"$JQ_BIN" --argjson m "$pin_map" '(.services // {}) |= map_values(
        if (.volumes | type) == "array"
        then .volumes |= map(if .type == "bind" then .source = ($m[.source] // .source) else . end)
        else . end)' < "$work/model.json" > "$work/model.pinned.json" || die "cannot rewrite the compose model"
mv -f -- "$work/model.pinned.json" "$work/model.json"
if [ "$DRYRUN" = 1 ]; then
    "$JQ_BIN" -r '(.services // {})[] | (.volumes // [])[] | select(.type == "bind") | "BIND \(.source)"' < "$work/model.json"
    printf 'CHECKED %s\nUP %s\n' "$project" "$project"
    [ "${#recreate[@]}" = 0 ] || printf 'RECREATE %s\n' "${recreate[*]}"
else
    # Not `exec`: the EXIT trap must remove the root-only working copy.
    # `up --remove-orphans` acts on everything with the project's labels
    # (no container of another account carries them: refused above).
    drop_inherit_sources
    rc=0
    timeout -k 30 "$up_secs" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 \
        "$DOCKER_BIN" compose -p "$project" -f "$work/model.json" --project-directory "$pdir" \
        --env-file /dev/null up -d --pull never --no-build --remove-orphans || rc=$?
    if [ "$rc" = 0 ] && [ "${#recreate[@]}" -gt 0 ]; then
        timeout -k 30 "$up_secs" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 \
            "$DOCKER_BIN" compose -p "$project" -f "$work/model.json" --project-directory "$pdir" \
            --env-file /dev/null up -d --pull never --no-build --force-recreate --no-deps -- "${recreate[@]}" || rc=$?
    fi
    if timed_out "$rc"; then
        stack_action down || true
        reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
        die "the stack did not start within ${DEADLINE_UP_MIN} minutes: stopped and taken down"
    fi
fi
# And what the containers really mounted (also after a failed `up`: what it
# did start is checked): anything else takes the stack down.
# No container this deploy made may hold a
# host folder without running as the owner (none existed before `up`).
if [ "$DRYRUN" != 1 ]; then
    strays="$(stray_members)" || strays="?"
    if [ -n "${strays// /}" ]; then
        if [ "$strays" != "?" ]; then
            for id in $strays; do
                env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" rm -f -- "$id" >/dev/null 2>&1 || true
            done
        fi
        stack_action down || true
        reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
        die "taken down: after the deploy a container of the stack had a host folder mounted without running as the account's user, or its containers could not be listed"
    fi
fi
# The count, of every container (one that already exited too).
bad=""; why="Compose keeps the earlier host folder of each path the image declares as a volume, so deploy with fewer host folders"
[ "$DRYRUN" = 1 ] || bad="$(bind_cap_bad)" || { bad="its containers could not be inspected"; why="Docker did not answer; deploy again"; }
if [ -n "$bad" ]; then
    if stack_action down; then
        reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
        die "taken down: $bad; $why"
    fi
    die "$bad, and the stack could NOT be taken down; $why, or remove the stack"
fi
bad="$(mount_mismatches)"; bad="${bad%%$'\n'*}"
if [ -n "$bad" ]; then
    if [ "$DRYRUN" != 1 ]; then
        stack_action down || true
        reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
    fi
    die "taken down: the bind mount $bad (a folder changed during the deploy)"
fi
if [ "${rc:-0}" != 0 ]; then
    reconcile_pins 0 || echo "amira-compose-up: pins not reconciled after the failure" >&2
    exit "$rc"
fi
reconcile_pins 1
# A deploy replaces a guard stop, as the owner's own start does.
[ "$DRYRUN" = 1 ] || rm -f -- "/run/amira-compose-guard/$project"
printf 'OK %s\n' "$project"
exit 0
COMPOSE_UP_EOF
}

install_amira_sudoers() {
    log_step "Installing sudoers rules and root helpers for amira..."

    # The `(%amira-hosting)` Runas grant below is inert until the group exists
    # and the hosting accounts are members of it, so do that first.
    ensure_amira_hosting_group

    local sudoers_tmp
    sudoers_tmp="$(mktemp /etc/sudoers.d/.amira-solo.XXXXXX)"

    mkdir -p "$AMIRA_SUDO_HELPER_DIR"
    chown root:root "$AMIRA_SUDO_HELPER_DIR"
    chmod 755 "$AMIRA_SUDO_HELPER_DIR"

    # Legacy artefact: /opt/amira-solo/bin/bwrap-wrapper was a root-executed
    # script inside the amira-owned tree, reachable through a sudoers rule that
    # amounted to `sudo bwrap --bind / / /bin/sh` (i.e. root). Nothing calls it
    # — services::sandbox runs bwrap as the tenant via `sudo -u usr_*` — so both
    # the script and its grant are gone. Remove any copy an older install left.
    rm -f /opt/amira-solo/bin/bwrap-wrapper

    # Legacy artefact: the MySQL client credentials file used to live at
    # /opt/amira-solo/config/.my.cnf, owned by amira. The file root's
    # installer helpers read is root:root 0600 at a root-owned path (the
    # panel never reads it: it uses solo.toml). The legacy file is never
    # moved there as it is: only the [client] user/password/socket/host/port
    # values are carried over, each checked, into a file root writes itself;
    # anything else is dropped.
    local legacy=/opt/amira-solo/config/.my.cnf
    if [[ -f "$legacy" && ! -L "$legacy" ]] && [[ ! -s "${AMIRA_SUDO_HELPER_DIR}/my.cnf" ]]; then
        local kv k v out=""
        while IFS= read -r kv; do
            case "${kv#"${kv%%[![:space:]]*}"}" in "#"*|";"*) continue ;; esac
            [[ "$kv" =~ ^[[:space:]]*(user|password|socket|host|port)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$ ]] || continue
            k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
            v="${v#\"}" v="${v%\"}"
            case "$k" in
                user) [[ "$v" =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || continue ;;
                password) [[ "$v" =~ ^[^[:cntrl:]\"\\]{1,256}$ ]] || continue ;;
                socket) [[ "$v" =~ ^/(var/run|run)/mysqld/[A-Za-z0-9_.-]+\.sock$ ]] || continue ;;
                host) [[ "$v" =~ ^(localhost|127\.0\.0\.1|::1)$ ]] || continue ;;
                port) [[ "$v" =~ ^[0-9]{1,5}$ ]] || continue ;;
            esac
            out+="${k}=\"${v}\""$'\n'
        done < <(runuser -u "${AMIRA_USER:-amira}" -- timeout 5 head -c 65536 -- "$legacy" | awk '/^\[/{s=($0 ~ /^\[client\]/)} s')
        if [[ -n "$out" ]]; then
            (umask 077; printf '[client]\n%s' "$out" > "${AMIRA_SUDO_HELPER_DIR}/.my.cnf.new") \
                && mv -f "${AMIRA_SUDO_HELPER_DIR}/.my.cnf.new" "${AMIRA_SUDO_HELPER_DIR}/my.cnf"
            log_warn "Carried the [client] login of /opt/amira-solo/config/.my.cnf over to ${AMIRA_SUDO_HELPER_DIR}/my.cnf"
        fi
    fi
    rm -f -- "$legacy"
    if [[ -f "${AMIRA_SUDO_HELPER_DIR}/my.cnf" ]]; then
        chown root:root "${AMIRA_SUDO_HELPER_DIR}/my.cnf"
        chmod 0600 "${AMIRA_SUDO_HELPER_DIR}/my.cnf"
    fi

    # ── Docker create/run wrapper ────────────────────────────────────────
    #
    # `docker create` / `docker run` carry a variable-length `-e`/`-v`/
    # `--cap-add` list, and sudoers matches arguments as one space-joined
    # fnmatch(3) string: a glob rule cannot say "these options and no
    # others". So
    # `amira` gets no create/run grant at all: the panel writes the container
    # spec to a file and calls this root-owned validator instead.
    #
    # It deliberately does NOT live under ${AMIRA_HOME}/bin: create_directories()
    # runs `chown -R amira:amira /opt/amira-solo`, and a root helper is a
    # file only root can change.
    mkdir -p /usr/local/lib/amira-solo
    chown root:root /usr/local/lib/amira-solo
    chmod 755 /usr/local/lib/amira-solo
    cat > /usr/local/lib/amira-solo/docker-run.sh <<'DOCKER_RUN_EOF'
#!/usr/bin/env bash
# Amira Solo — validated `docker create` / `docker run` wrapper.
#
# `amira` gets NO sudoers grant for `docker create`/`docker run`. Those two
# verbs carry a variable-length `-e`/`-v`/`--cap-add` list, and sudoers matches
# a command's arguments as one space-joined fnmatch(3) string, so a glob rule
# cannot say "these options and no others".
#
# Instead the panel writes the complete container spec to a file and calls this
# script, which re-derives every hardening invariant from the tenant's passwd
# entry and the live filesystem before handing the argv to docker:
#
#   * only `create` and `run`, never a shell, never `exec`;
#   * every option matched against an allowlist — an unknown option is fatal,
#     so `--privileged`, `--device`, `--pid=host`, `--userns`, `--volumes-from`,
#     `--mount` and friends can never be spelled;
#   * published ports must bind 127.0.0.1;
#   * bind-mount sources must be canonical (symlink-free) paths at or under the
#     tenant's own home, never a docker socket;
#   * `--user` must pin the container to the spec's tenant uid:gid, and is
#     required unless the image is one the tenant built themselves
#     (mode=dockerfile) or the container deliberately runs as root (mode=root,
#     which is then limited to a 7-capability
#     add-back list); only uid-pinned containers may bind-mount host paths
#     (a host folder is written only as its owner's uid);
#   * `--cap-drop=ALL`, `--security-opt=no-new-privileges` and `--pids-limit`
#     must all be present.
#
# Spec file format (one item per line, LF-terminated):
#
#     amira-docker-spec 1
#     mode=pinned|dockerfile|root
#     tenant=<system user>
#     argv
#     create                       <- argv[0]: "create" or "run"
#     --name
#     amira_web_0a1b2c3d
#     ...
#     nginx:latest                 <- last line: the image reference
#
# Exit status 64 means the spec was refused; anything else comes from docker.
set -euo pipefail

DOCKER_BIN=/usr/bin/docker
HOME_BASE=/home

# Dry-run is a self-test hook for scripts/check-solo-sudo-shapes.sh: it only
# ever SKIPS the exec, never relaxes a check, and the sudoers rule for this
# script is not SETENV, so `amira` cannot reach it through sudo anyway.
CBINDS_BASE=/var/lib/amira-solo/container-binds
BIND_PIN_PY=/usr/local/lib/amira-solo/bind-pin.py
DRYRUN="${AMIRA_DOCKER_RUN_DRYRUN:-0}"
if [ "$DRYRUN" = 1 ]; then
    HOME_BASE="${AMIRA_DOCKER_RUN_HOME_BASE:-$HOME_BASE}"
    CBINDS_BASE="${AMIRA_DOCKER_RUN_TEST_CBINDS:-/nonexistent}"
    BIND_PIN_PY="${AMIRA_BIND_PIN_PY:-$BIND_PIN_PY}"
fi

die() {
    printf 'amira-docker-run: %s\n' "$*" >&2
    exit 64
}

# ── Spec file ────────────────────────────────────────────────────────────
[ "$#" -eq 1 ] || die "expected exactly one argument (the spec file)"
spec="$1"
case "$spec" in
    /tmp/amira-docker-spec-*) ;;
    *) die "spec path must be /tmp/amira-docker-spec-*" ;;
esac
case "$spec" in
    *..*) die "spec path must not contain '..'" ;;
esac
[ ! -L "$spec" ] || die "spec path is a symlink"
[ -f "$spec" ] || die "spec file not found"

mapfile -t SPEC < "$spec"
[ "${#SPEC[@]}" -ge 6 ] || die "spec is truncated"
[ "${SPEC[0]}" = "amira-docker-spec 1" ] || die "unsupported spec header"

mode=""
tenant=""
argv_start=0
idx=1
while [ "$idx" -lt "${#SPEC[@]}" ]; do
    line="${SPEC[$idx]}"
    idx=$((idx + 1))
    case "$line" in
        mode=*) mode="${line#mode=}" ;;
        tenant=*) tenant="${line#tenant=}" ;;
        argv) argv_start="$idx"; break ;;
        *) die "unknown spec directive" ;;
    esac
done
[ "$argv_start" -gt 0 ] || die "spec has no argv section"

case "$mode" in
    pinned|dockerfile|root) ;;
    *) die "invalid mode" ;;
esac

# Same shape as services::system_user::validate_username.
[[ "$tenant" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || die "invalid tenant user"

# ── Tenant identity ──────────────────────────────────────────────────────
if [ "$DRYRUN" = 1 ] && [ -n "${AMIRA_DOCKER_RUN_FAKE_PASSWD:-}" ]; then
    pwline="$AMIRA_DOCKER_RUN_FAKE_PASSWD"
else
    pwline="$(getent passwd "$tenant")" || die "no such system user: $tenant"
fi
IFS=: read -r _pw_name _pw_x t_uid t_gid _pw_gecos t_home _pw_shell <<<"$pwline"
[[ "$t_uid" =~ ^[0-9]+$ ]] || die "tenant has no numeric uid"
[[ "$t_gid" =~ ^[0-9]+$ ]] || die "tenant has no numeric gid"
# A hosting account, not any user with a home under /home (e.g. the
# distribution's uid-1000 login user, whose files and sudo rights a
# container run "as" it would reach): same rule as docker-compose-up.sh.
[ "$t_uid" -ge 5001 ] && [ "$t_uid" -le 65533 ] || die "$tenant (uid $t_uid) is not a hosting account"
[ "$t_gid" -ge 5001 ] && [ "$t_gid" -le 65533 ] || die "$tenant (gid $t_gid) is not a hosting account"
[ "$t_home" = "$HOME_BASE/$tenant" ] || die "tenant home is not $HOME_BASE/$tenant"
home_real="$(realpath -e -- "$t_home")" || die "tenant home does not exist"
[ "$home_real" = "$t_home" ] || die "tenant home is not canonical"

# ── argv ─────────────────────────────────────────────────────────────────
ARGV=("${SPEC[@]:$argv_start}")
argc="${#ARGV[@]}"
[ "$argc" -ge 3 ] || die "argv is too short"

verb="${ARGV[0]}"
[ "$verb" = create ] || [ "$verb" = run ] || die "verb must be create or run"

image_idx=$((argc - 1))
image="${ARGV[$image_idx]}"

# An image named by its ID (`sha256:…`, any hex), or
# a name or digest that resolves locally to the image of another account's
# panel build, is refused: an ID is not a permission. A local image is
# allowed when one of its tags is the caller's own (`$2`: a regex over
# repository:tag) or not a panel name (pulled from a registry: public), or
# when it has no panel tag at all. A name not in the store is pulled.
image_identity_check() { # <image> <own regex>
    local img="${1,,}" own="$2" id repo tag iid foreign=0 fine=0
    case "$img" in sha256:*) die "image $1 is an image ID: name a registry image" ;; esac
    # Docker takes any unambiguous prefix of an ID for a name it does not
    # know: an all-hex name is refused.
    [[ ! "$img" =~ ^[0-9a-f]{1,64}$ ]] || die "image $1 is an image ID: name a registry image"
    [ "$DRYRUN" != 1 ] || return 0
    id="$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image inspect --format '{{.Id}}' -- "$1" 2>/dev/null)" || return 0
    while IFS='|' read -r repo tag iid; do
        [ "$iid" = "$id" ] || continue
        case "${repo,,}" in
            '<none>') ;;
            amira_*|amira-mcp-*|*/amira_*|*/amira-mcp-*)
                if [[ "${repo,,}:${tag,,}" =~ $own ]]; then fine=1; else foreign=1; fi ;;
            *) fine=1 ;;
        esac
    done < <(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image ls --no-trunc --format '{{.Repository}}|{{.Tag}}|{{.ID}}' 2>/dev/null)
    [ "$foreign" = 0 ] || [ "$fine" = 1 ] || die "image $1 is the image of another account's panel build: use a registry image"
}

# Mirrors services::docker::ROOT_CONTAINER_CAPS / mcp::deploy::DOCKER_ROOT_CAPS.
ROOT_CAPS=" CHOWN SETUID SETGID FOWNER DAC_OVERRIDE NET_BIND_SERVICE KILL "

have_name=0
have_user=0
have_capdrop=0
have_nnp=0
have_pids=0
have_memory=0
have_cpus=0
binds=0
i=0
VAL=""

need_value() {
    i=$((i + 1))
    [ "$i" -lt "$image_idx" ] || die "$1 requires a value"
    VAL="${ARGV[$i]}"
}

check_name() {
    # Item 32: the panel's namespace only (docker-guard manages amira_* only).
    [[ "$1" =~ ^amira_[A-Za-z0-9][A-Za-z0-9_.-]{0,120}$ ]] || die "container names start with amira_"
    have_name=1
    cname="$1"
}

check_user() {
    [ "$mode" = pinned ] || die "--user is only allowed for uid-pinned containers"
    [ "$1" = "$t_uid:$t_gid" ] || die "--user must pin the container to $tenant ($t_uid:$t_gid)"
    have_user=1
}

check_restart() {
    [[ "$1" =~ ^(no|always|unless-stopped|on-failure)$ ]] || die "invalid restart policy"
}

check_port() {
    [[ "$1" =~ ^127\.0\.0\.1:[0-9]{1,5}:[0-9]{1,5}$ ]] \
        || die "published ports must bind 127.0.0.1"
}

check_env() {
    local pair="$1" key
    [[ "$pair" == *=* ]] || die "env var must be KEY=VALUE"
    key="${pair%%=*}"
    [[ "$key" =~ ^[A-Za-z0-9_]{1,128}$ ]] || die "invalid env var name"
}

check_volume() {
    local mount="$1" src rest dst vmode real
    src="${mount%%:*}"
    rest="${mount#*:}"
    [ "$src" != "$mount" ] || die "volume must be source:target"
    [ -n "$src" ] || die "volume source is empty"

    if [[ "$rest" == *:* ]]; then
        dst="${rest%:*}"
        vmode="${rest##*:}"
        [[ "$vmode" =~ ^(ro|rw|z|Z|ro,z|rw,z|ro,Z|rw,Z)$ ]] || die "invalid volume mode"
    else
        dst="$rest"
    fi
    [[ "$dst" == /* ]] || die "volume target must be absolute"
    [[ "/$dst/" != */../* ]] || die "volume target must not contain '..'"

    case "$src" in
        /*)
            [ "$mode" = pinned ] || die "only uid-pinned containers may bind-mount host paths (mode=$mode)"
            [[ "$src" != */docker.sock ]] || die "refusing to bind-mount a docker socket"
            [[ "/$src/" != */../* ]] || die "volume source must not contain '..'"
            # Rewritten as --mount below, whose fields are comma-separated.
            [[ "$src$dst" != *,* ]] || die "bind paths must not contain ','"
            real="$(realpath -e -- "$src")" || die "volume source does not exist"
            # realpath(p) == p proves no component of p is a symlink.
            [ "$real" = "$src" ] || die "volume source is not canonical"
            [ "$real" = "$home_real" ] || [[ "$real" == "$home_real"/* ]] \
                || die "volume source is outside the tenant home"
            binds=$((binds + 1))
            ;;
        .*|~*)
            die "relative volume sources are not permitted"
            ;;
        *)
            # Item 32: only this account's own volumes (services::docker::
            # volume_prefix: amira-vol-<user>-), never another account's or one
            # the panel did not make (even in mode=root, which can chown).
            # The pre-1.29 form amira_<user>_<name> still counts, decided like
            # services::docker::volume_owner: by the LONGEST matching account.
            if [[ "$src" =~ ^amira-vol-${tenant}-[A-Za-z0-9][A-Za-z0-9_.-]{0,90}$ ]]; then
                :
            elif [[ "$src" =~ ^amira_${tenant}_[A-Za-z0-9][A-Za-z0-9_.-]{0,90}$ ]]; then
                local other
                while IFS=: read -r other _; do
                    if [[ "$other" == "${tenant}_"* && "$src" == "amira_${other}_"* ]]; then
                        die "named volume $src belongs to $other"
                    fi
                done < <(getent passwd)
            else
                die "named volume $src is not one of ${tenant}'s (amira-vol-${tenant}-*)"
            fi
            ;;
    esac
}

i=1
while [ "$i" -lt "$image_idx" ]; do
    a="${ARGV[$i]}"
    if [ "$a" = "-d" ]; then
        [ "$verb" = run ] || die "-d is only valid with run"
    elif [ "$a" = "--name" ]; then
        need_value --name
        check_name "$VAL"
    elif [[ "$a" == --name=* ]]; then
        check_name "${a#--name=}"
    elif [ "$a" = "--user" ]; then
        need_value --user
        check_user "$VAL"
    elif [[ "$a" == --user=* ]]; then
        check_user "${a#--user=}"
    elif [ "$a" = "--restart" ]; then
        need_value --restart
        check_restart "$VAL"
    elif [[ "$a" == --restart=* ]]; then
        check_restart "${a#--restart=}"
    elif [ "$a" = "-p" ]; then
        need_value -p
        check_port "$VAL"
    elif [[ "$a" == -p=* ]]; then
        check_port "${a#-p=}"
    elif [ "$a" = "-e" ]; then
        need_value -e
        check_env "$VAL"
    elif [ "$a" = "-v" ]; then
        need_value -v
        check_volume "$VAL"
    elif [[ "$a" =~ ^--memory=[0-9]{1,7}m$ ]]; then
        have_memory=1
    elif [[ "$a" =~ ^--cpus=[0-9]{1,3}(\.[0-9]{1,4})?$ ]]; then
        have_cpus=1
    elif [[ "$a" =~ ^--pids-limit=[0-9]{1,6}$ ]]; then
        have_pids=1
    elif [ "$a" = "--pull=never" ]; then
        # The panel's conversion of a container created before pinning:
        # the image it ran, never a pull.
        no_pull=1
    elif [ "$a" = "--cap-drop=ALL" ]; then
        have_capdrop=1
    elif [ "$a" = "--security-opt=no-new-privileges" ] \
        || [ "$a" = "--security-opt=no-new-privileges:true" ]; then
        have_nnp=1
    elif [[ "$a" == --cap-add=* ]]; then
        [ "$mode" = root ] || die "--cap-add is only allowed for run_as_root containers"
        [[ "$ROOT_CAPS" == *" ${a#--cap-add=} "* ]] || die "capability not in the allowlist"
    else
        die "option not permitted: $a"
    fi
    i=$((i + 1))
done

# ── Required invariants ──────────────────────────────────────────────────
[ "$have_name" = 1 ] || die "spec has no --name"
# There is one image store: an image
# with a panel name must be this account's own, by its 8-hex id in every
# naming scheme the panel uses: a container's
# build (amira_built_amira_<name>_<id8>), docker_build_image
# (amira_<id8>/<name>) and MCP builds (amira-mcp-<id8>-<name>). A stack's
# build is named by the stack only (tenant names can share a prefix).
own_id8="${cname##*_}"
[[ "$own_id8" =~ ^[0-9a-f]{8}$ ]] || die "the container name has no account id"
own_re="^(amira_built_amira_[a-z0-9_.-]*_${own_id8}:|amira-mcp-${own_id8}-|amira_${own_id8}/)"
case "${image,,}" in
    amira_*|amira-mcp-*|*/amira_*|*/amira-mcp-*)
        [[ "${image,,}" =~ $own_re ]] || die "image $image is another account's or container's panel image: use a registry image" ;;
esac
image_identity_check "$image" "$own_re"
[ "$have_capdrop" = 1 ] || die "spec is missing --cap-drop=ALL"
[ "$have_nnp" = 1 ] || die "spec is missing --security-opt=no-new-privileges"
[ "$have_pids" = 1 ] || die "spec is missing --pids-limit"
# The plan's limits on every container.
[ "$have_memory" = 1 ] || die "spec is missing --memory"
[ "$have_cpus" = 1 ] || die "spec is missing --cpus"
case "$mode" in
    pinned)
        [ "$have_user" = 1 ] || die "mode=pinned requires --user=<tenant uid>:<gid>"
        ;;
    dockerfile|root)
        [ "$have_user" = 0 ] || die "mode=$mode must not set --user"
        ;;
esac
[ "$mode" = pinned ] || [ "$binds" -eq 0 ] || die "only uid-pinned containers may bind-mount"

# ── Image reference ──────────────────────────────────────────────────────
[[ "$image" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$ ]] || die "invalid image reference"
[[ "$image" != *..* ]] || die "invalid image reference"
if [ "$mode" = dockerfile ]; then
    case "$image" in
        amira_built_*|amira-mcp-*) ;;
        *) die "mode=dockerfile requires a locally built amira image" ;;
    esac
fi

# Host binds go to docker as `--mount type=bind`, never `-v`: with `-v`,
# dockerd creates a missing source as root — at create time and again on
# every --restart respawn.
# `--mount` refuses a missing source instead.
OUT=()
pin_lines=()
j=0
while [ "$j" -lt "$argc" ]; do
    a="${ARGV[$j]}"
    if [ "$a" = "-v" ] && [ $((j + 1)) -lt "$image_idx" ] && [[ "${ARGV[$((j + 1))]}" == /* ]]; then
        m="${ARGV[$((j + 1))]}"
        m_src="${m%%:*}"
        m_rest="${m#*:}"
        m_ro=""
        if [[ "$m_rest" == *:* ]]; then
            m_dst="${m_rest%:*}"
            case "${m_rest##*:}" in
                ro|ro,z|ro,Z) m_ro=",readonly" ;;
            esac
        else
            m_dst="$m_rest"
        fi
        # The source is PINNED (the
        # descriptor walk of bind-pin.py, then a bind mount of the checked
        # object onto a root-owned staging path); dockerd gets the staging
        # path, on create and on every later start (docker-guard.sh re-pins
        # first). The container's record names its pins.
        m_key="$(printf '%s' "$m_src" | sha256sum | cut -c1-16)"
        m_pin="$CBINDS_BASE/$cname/$m_key"
        if [ "$DRYRUN" != 1 ]; then
            install -d -o root -g root -m 0711 "$CBINDS_BASE" && install -d -o root -g root -m 0700 "$CBINDS_BASE/$cname"
        else
            mkdir -p -- "$CBINDS_BASE/$cname"
        fi
        m_out="$(python3 -I "$BIND_PIN_PY" pin "$m_src" "$home_real" "$m_pin" "$DRYRUN" 2>&1)" || die "volume source $m_src could not be pinned: $m_out"
        read -r m_kind m_dev <<<"$m_out"
        pin_lines+=("$m_key"$'\t'"$m_kind"$'\t'"$m_dev"$'\t'"$m_src")
        OUT+=("--mount" "type=bind,source=${m_pin},target=${m_dst}${m_ro}")
        j=$((j + 2))
        continue
    fi
    # A container with a bind mount gets no dockerd restart
    # policy: dockerd resolves the source path again on every respawn, after
    # the pin check. The panel supervises it instead (tasks::docker_mount_guard) and
    # re-validates the mounts before each start.
    if [ "$binds" -gt 0 ] && [ "$j" -lt "$image_idx" ]; then
        if [ "$a" = "--restart" ]; then
            j=$((j + 2))
            continue
        elif [[ "$a" == --restart=* ]]; then
            j=$((j + 1))
            continue
        fi
    fi
    OUT+=("$a")
    j=$((j + 1))
done
# The reserved Compose labels (and the panel's own stack
# label) of an image are overridden with empty values: a standalone
# container never counts for a stack, whatever its image says. Placed right
# before the image, after every option the spec gave.
reserved=()
for l in com.docker.compose.project com.docker.compose.service com.docker.compose.project.working_dir \
    com.docker.compose.project.config_files com.docker.compose.oneoff com.docker.compose.container-number \
    com.docker.compose.version com.docker.compose.depends_on com.docker.compose.image com.docker.compose.config-hash \
    amira.stack; do
    reserved+=("--label=$l=")
done
OUT=("${OUT[@]:0:${#OUT[@]}-1}" "${reserved[@]}" "${OUT[@]: -1}")
if [ "$binds" -gt 0 ]; then
    OUT=("${OUT[0]}" "--restart=no" "${OUT[@]:1}")
    { printf 'tenant\t%s\n' "$tenant"; printf '%s\n' "${pin_lines[@]}"; } > "$CBINDS_BASE/$cname/record.new"
    mv -f -- "$CBINDS_BASE/$cname/record.new" "$CBINDS_BASE/$cname/record"
fi

# A container with host binds gets its image here (docker never pulls in
# `run` / `create`): its sources are pinned above, so a slow pull no longer
# matters, but nothing is resolved by dockerd that this script did not see.
if [ "$binds" -gt 0 ] && [ "$DRYRUN" != 1 ] && [ "${no_pull:-0}" != 1 ]; then
    if ! env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$DOCKER_BIN" image inspect -- "$image" >/dev/null 2>&1; then
        timeout -k 30 1800 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$DOCKER_BIN" pull -- "$image" >&2 \
            || die "the image $image could not be pulled"
    fi
    OUT=("${OUT[0]}" "--pull=never" "${OUT[@]:1}")
fi

if [ "$DRYRUN" = 1 ]; then
    printf 'OK %s %s\n' "$mode" "$verb"
    if [ -n "${AMIRA_DOCKER_RUN_PRINT_ARGV:-}" ]; then
        printf '%s\n' "${OUT[@]}"
    fi
    exit 0
fi

rc=0
"$DOCKER_BIN" "${OUT[@]}" || rc=$?
# A create that failed leaves no container: its pins go again.
if [ "$rc" != 0 ] && [ "$binds" -gt 0 ] && ! "$DOCKER_BIN" inspect --type container -- "$cname" >/dev/null 2>&1; then
    left=0
    for line in "${pin_lines[@]}"; do
        python3 -I "$BIND_PIN_PY" unpin "$CBINDS_BASE/$cname/${line%%$'\t'*}" >/dev/null 2>&1 || left=1
    done
    # The record goes only with its pins (a later rm then finds them).
    if [ "$left" = 0 ]; then
        rm -f -- "$CBINDS_BASE/$cname/record" "$CBINDS_BASE/$cname"/.*.lock
        rmdir -- "$CBINDS_BASE/$cname" 2>/dev/null || true
    fi
fi
exit "$rc"
DOCKER_RUN_EOF
    chown root:root /usr/local/lib/amira-solo/docker-run.sh
    chmod 755 /usr/local/lib/amira-solo/docker-run.sh

    # ── Docker Compose `up -d` wrapper ───────────────────────────────────
    #
    # There is no direct `docker compose ... up -d` grant: `amira` writes
    # /tmp/amira-compose-*/docker-compose.yml itself. This script
    # takes the file, re-derives every invariant and runs only the model it
    # checked. Self-tested by scripts/check-solo-sudo-shapes.sh (dry run).
    install_amira_bind_pin_helper
    install_solo_compose_up_helper

    # ── Hosting account Linux users ──────────────────────────────────────
    # Replaces the bare useradd/userdel/usermod/groupadd/setquota grants.
    install_solo_account_user_helper

    # ── Docker verbs ─────────────────────────────────────────────────────
    # One helper for the docker verbs, each with its exact shape (sudoers
    # regexes need sudo >= 1.9.10).
    install_solo_docker_guard_helper || return 1

    # ── Root file operations and service commands ────────────────────────
    # One helper for the cat/tee/cp/mv/rm/chmod/chown/mkdir/… operations and
    # the systemctl/apt-get/postconf/fail2ban-client/… commands of the panel.
    install_solo_rootfs_helper || return 1
    repair_daemon_config_ownership
    # Homes are <user>:www-data 0750; the panel reads them as a
    # www-data member (the account-user web-home verb sets each home).
    usermod -aG www-data amira 2>/dev/null || true
    # An earlier release had fileop.sh (its verbs are rootfs shapes now; its grant is
    # gone): remove the script so nothing is left to call.
    rm -f -- "${AMIRA_SUDO_HELPER_DIR}/fileop.sh"

    # ── Cloudflare Tunnel / real visitor IPs root helper ─────────────────
    #
    # One script for Amira Pro and Solo: installer/cloudflare-helper.sh (it
    # tells the products apart by its install dir). Root-owned copy, replaced
    # atomically (install to a dot-name in the same dir, then rename). Source:
    # installer/cloudflare-helper.sh next to installer/lib/ in a release
    # tarball, two levels up (installer/solo/lib/../../) in a checkout. A
    # stashed sudoers.sh run from ${AMIRA_SUDO_HELPER_DIR} finds neither and
    # keeps the copy already installed.
    local cf_lib_dir cf_src="" cf_candidate
    cf_lib_dir="$(dirname "$(readlink -f "$_AMIRA_SUDOERS_LIB_SELF")")"
    for cf_candidate in "${cf_lib_dir}/../cloudflare-helper.sh" "${cf_lib_dir}/../../cloudflare-helper.sh"; do
        if [[ -f "$cf_candidate" ]]; then
            cf_src="$cf_candidate"
            break
        fi
    done
    if [[ -n "$cf_src" ]]; then
        install -o root -g root -m 0755 "$cf_src" "${AMIRA_SUDO_HELPER_DIR}/.cloudflare-helper.sh.new"
        mv -f "${AMIRA_SUDO_HELPER_DIR}/.cloudflare-helper.sh.new" "${AMIRA_SUDO_HELPER_DIR}/cloudflare-helper.sh"
    elif [[ ! -f "${AMIRA_SUDO_HELPER_DIR}/cloudflare-helper.sh" ]]; then
        log_warn "cloudflare-helper.sh not found near ${_AMIRA_SUDOERS_LIB_SELF}; Cloudflare Tunnel and real visitor IPs are unavailable"
    fi

    # ── The web server switch job (Server -> Web Server) ────────────────
    install_amira_switch_job \
        || log_warn "the web server switch job was not installed — the panel cannot switch Nginx <-> MiraServe"

    # ── Security Checkup + Outgoing + OS updates root helpers (shared with
    # Amira Pro) ── installer/security-checkup.sh, installer/outbound-monitor.sh
    # and installer/os-updates.sh, found
    # like cloudflare-helper.sh (next to installer/lib/ in a release tarball,
    # two levels up in a checkout), replaced atomically.
    local shared_name shared_src shared_candidate
    for shared_name in security-checkup.sh outbound-monitor.sh os-updates.sh; do
        shared_src=""
        for shared_candidate in "${cf_lib_dir}/../${shared_name}" "${cf_lib_dir}/../../${shared_name}"; do
            if [[ -f "$shared_candidate" ]]; then
                shared_src="$shared_candidate"
                break
            fi
        done
        if [[ -n "$shared_src" ]]; then
            install -o root -g root -m 0755 "$shared_src" "${AMIRA_SUDO_HELPER_DIR}/.${shared_name}.new"
            mv -f "${AMIRA_SUDO_HELPER_DIR}/.${shared_name}.new" "${AMIRA_SUDO_HELPER_DIR}/${shared_name}"
        elif [[ ! -f "${AMIRA_SUDO_HELPER_DIR}/${shared_name}" ]]; then
            log_warn "${shared_name} not found near ${_AMIRA_SUDOERS_LIB_SELF}; Security Checkup SSH checks / Bot Protection Outgoing / OS Updates are unavailable"
        fi
    done

    # ── AI Security Guard (Solo Full): root helper + worker ──────────────
    # installer/guard-kill.sh and installer/guard-worker-net.sh, shared with
    # Amira Pro (the helper tells the product by the folder it is installed
    # in), found like the helpers above and replaced atomically; then the
    # unprivileged worker user, its token and its unit.
    local guard_name guard_src guard_candidate guard_missing=0
    for guard_name in guard-kill.sh guard-worker-net.sh; do
        guard_src=""
        for guard_candidate in "${cf_lib_dir}/../${guard_name}" "${cf_lib_dir}/../../${guard_name}"; do
            if [[ -f "$guard_candidate" ]]; then
                guard_src="$guard_candidate"
                break
            fi
        done
        if [[ -n "$guard_src" ]]; then
            install -o root -g root -m 0755 "$guard_src" "${AMIRA_SUDO_HELPER_DIR}/.${guard_name}.new"
            mv -f "${AMIRA_SUDO_HELPER_DIR}/.${guard_name}.new" "${AMIRA_SUDO_HELPER_DIR}/${guard_name}"
        elif [[ ! -f "${AMIRA_SUDO_HELPER_DIR}/${guard_name}" ]]; then
            guard_missing=1
            log_warn "${guard_name} not found near ${_AMIRA_SUDOERS_LIB_SELF}; the AI Security Guard (Solo Full) cannot stop processes"
        fi
    done
    # A Community package has no guard helpers (and no guard): its worker
    # unit could only fail, so it is not installed.
    if [[ "$guard_missing" == 0 ]]; then
        install -d -o root -g root -m 0700 /var/lib/amira-solo/guard-evidence
        install_amira_solo_guard_worker \
            || log_warn "the AI Security Guard worker was not installed — the AI investigator stays off (rules still work)"
    fi

    # ── PostGIS per PostgreSQL database (services::pg_user_db) ───────────
    install_amira_pg_extension_helper \
        || log_warn "pg-extension.sh was not installed — PostGIS cannot be switched on"

    # ── 1.28.4's account-units.sh is gone (merge 1.29): its PM2 unit is
    # written by rootfs `unit-install pm2-<user>` (same text), its PHP pool
    # and site-ini removals are rootfs `rm -f`, its pool read is rootfs `cat`
    # and its quota is account-user.sh `quota`. The sudoers file written
    # below has no rule for it any more; the file itself goes too.
    rm -f "${AMIRA_SUDO_HELPER_DIR}/account-units.sh"

    # ── Per-domain mail certificates (SNI, services::mail_sni) ───────────
    install_amira_mail_sni_helper \
        || log_warn "mail-sni.sh was not installed — mail clients see the server's own certificate for every domain"

    cat > "$sudoers_tmp" <<'EOF'
# Amira Solo — sudoers rules for the amira service user

# Nginx management
amira ALL=(root) NOPASSWD: /usr/sbin/nginx -t

# Systemd service management (consolidated)

# Server → Reboot and the server_reboot MCP tool (services::server_reboot).
# Exact literals: graceful (a transient timer 5 s out, so the panel answers
# first) and forceful (single --force: services killed, disks still synced).
# A scheduled reboot is started by the panel itself with the graceful rule
# (services::reboot_schedule); no shutdown rules.
amira ALL=(root) NOPASSWD: /usr/bin/systemd-run --on-active=5 --timer-property=AccuracySec=1s --unit=amira-reboot --collect /usr/bin/systemctl reboot

# Server -> Web Server and the web_server_switch MCP tool
# (services::webserver_switch): start the switch Nginx <-> MiraServe. The job
# script (root:root, installed below by install_amira_switch_job) refuses
# while a switch or an upgrade runs, then hands the switch to a transient
# unit (it restarts the panel). Exactly these two lines: no other verb (its
# `run` is only started by systemd), no other argument, no variable.
amira ALL=(root) NOPASSWD: /usr/local/sbin/amira-solo-switch-webserver-job start nginx
amira ALL=(root) NOPASSWD: /usr/local/sbin/amira-solo-switch-webserver-job start miraserve

# Nginx config file operations
# nginx::sudo_write emits exactly `cp -- /tmp/amira-nginx-<rand> <dest>`;
# the old `cp /tmp/amira_nginx_*` (no --, wrong prefix) rules never matched,
# so PHP-FPM pool creation (account provisioning) and ModSecurity config
# writes were silently refused.
# nginx::suspend_server_block backs the live vhost up next to itself before
# rewriting it (`cp -- <site>.conf <site>.conf.presuspend`).

# User management: only through the root-owned helper, which validates every
# argument (hosting accounts only: uid/gid 5001-65533, home /home/<user>).
# The bare useradd/userdel/usermod/groupadd/setquota grants it replaces were
# each root on their own (usermod -o -u 0, usermod -aG sudo amira, ...).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/account-user.sh *

# SSL/Certbot

# Crontab management (per-user)
# Regex arguments (sudo >= 1.9.10): a `*` glob also matches spaces, so the
# old `crontab -u usr_* -` allowed `crontab -u usr_a -u root -` (root's crontab).

# Bubblewrap: no root grant. services::sandbox builds the bwrap argv and the
# panel runs it as the tenant (`sudo -u usr_* bwrap ...`), covered by the
# runas grant below.

# Log access

# Run commands as ANY hosting user, not just usr_admin. The panel runs
# `sudo -u <account-system-user>` for deploys, npm/composer installs, unzip,
# per-user file ops, etc. Restricting this to usr_admin silently broke every
# such operation for non-admin accounts. Targets are unprivileged hosting
# users amira manages.
#
# !!! The Runas spec is a GROUP, not a pattern. !!!
# sudoers globs/regexes only HOSTS, COMMANDS and COMMAND ARGUMENTS — never a
# Runas user name. `amira ALL=(usr_[a-zA-Z0-9_]*) …` therefore matched a
# literal account called `usr_[a-zA-Z0-9_]*`, i.e. nothing, and EVERY
# `sudo -u usr_admin …` was denied ("command not allowed"), which broke domain
# creation, run_as_user, write_file_as_user and every deploy path. The only
# way to express "any hosting user" in sudoers is a Runas group: every hosting
# account is created with `amira-hosting` as a supplementary group
# (services::system_user::create_system_user and the installer's usr_admin
# creation), and install_amira_sudoers backfills existing ones.
amira ALL=(%amira-hosting) NOPASSWD: SETENV: ALL

# Terminal & Code-Server
# `fuser PORT/tcp` only LISTS the PIDs on a terminal port; the panel then
# checks each is owned by the session user and signals it AS that user.
# There is deliberately no root `kill` and no `fuser -k`: the former
# `/usr/bin/kill *` let `amira` kill sshd, postgres or nginx as root, and
# `fuser -k 22/tcp` did the same by port. The port is spelled as exactly 4 or
# 5 digits (terminal ports are 1024-64535, config.rs) with NO `*`: a
# `fuser */tcp` rule also matched `fuser -k 22/tcp` because `*` spans the
# space-joined arguments.
amira ALL=(root) NOPASSWD: /usr/bin/fuser [0-9][0-9][0-9][0-9]/tcp
amira ALL=(root) NOPASSWD: /usr/bin/fuser [0-9][0-9][0-9][0-9][0-9]/tcp

# Killing processes. Only hosting accounts' processes are ever signalled, and
# always AS the owning account, so the kernel refuses any PID that is not
# theirs (a reused PID, root, a system service):
#   services::process_monitor::kill_process  sudo -u usr_x -- kill -9 PID
#   services::terminal::kill_as_user         sudo -u usr_x -- kill PID...
# Both are already covered by the `(%amira-hosting) ALL` grant above; the
# explicit shapes are listed so the intent survives if that grant is narrowed,
# and scripts/check-solo-sudo-shapes.sh replays them.
amira ALL=(%amira-hosting) NOPASSWD: /usr/bin/kill -9 [0-9]*
amira ALL=(%amira-hosting) NOPASSWD: /usr/bin/kill [0-9]*

# MySQL: no root grant. The panel reaches MySQL as an ordinary client — no sudo
# at all — via `mysql -u <root_user>` with the password in MYSQL_PWD
# (services::mysql_db, services::db_scanner); nothing in backend/amira-solo
# passes `--defaults-file`, so the former
# `mysql --defaults-file=/opt/amira-solo/config/.my.cnf *` grant had zero call
# sites. It is removed rather than re-anchored on a root-owned credentials file,
# because re-anchoring would NOT have made it safe: the trailing `*` admits
# `--pager='sh -c ...'` (the client popen()s the pager) and `-e '\! sh'` (the
# client's system-command escape), so ANY root `mysql` grant is a root shell no
# matter which option file it reads. The credentials file itself moved to
# /usr/local/lib/amira-solo/my.cnf (root:amira 0640) so `amira` can read it but
# not rewrite it — see the migration in install_amira_sudoers above.

# Fail2ban

# Firewall: through the rootfs helper (`rootfs ufw ...`, exact shapes:
# status, enable/disable, delete by number, the default policy and
# allow/deny rules from validated parts). The old `ufw *` let amira pass
# --rootdir/--datadir and run ufw's rule scripts from its own folder.

# DNS

# Email (Postfix/Dovecot/DKIM)
amira ALL=(root) NOPASSWD: /usr/sbin/postfix reload
# Mail queue management.
# Held mail (sending limits, services::mail_limits): release by queue ID.

# Scanning tools
# freshclam: through rootfs with no argument.
# Exactly the argv services/lynis.rs and services/rootkit_scanner.rs emit,
# and no other option. Ubuntu ships lynis/chkrootkit in /usr/sbin; the installer
# links them into /usr/bin, where config.rs looks — both paths are allowed.
amira ALL=(root) NOPASSWD: /usr/bin/lynis audit system --no-colors --quick
amira ALL=(root) NOPASSWD: /usr/sbin/lynis audit system --no-colors --quick
amira ALL=(root) NOPASSWD: /usr/bin/rkhunter --check --skip-keypress --report-warnings-only
amira ALL=(root) NOPASSWD: /usr/bin/chkrootkit -q
amira ALL=(root) NOPASSWD: /usr/sbin/chkrootkit -q

# App systemd units

# ── Cloudflare Tunnel, real visitor IPs (services::cloudflare_tunnel) ───────
# The root helper (root-owned copy of installer/cloudflare-helper.sh, shared
# with Amira Pro) installs the pinned cloudflared .deb (sha256-checked), runs
# it as amira-cloudflared, switches tunnel-only mode in ufw (80/443; the panel
# ports 3080 + 11000-11999; never SSH, mail or DNS) and writes nginx's trusted
# proxy list (/etc/nginx/conf.d/amira-real-ip.conf). The tunnel token and the
# network list arrive on stdin, never as arguments; `install --only-upgrade`
# is upgrade.sh's (root) only. One exact rule per shape.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh install
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh set-token
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh restart
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh remove
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh firewall web close
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh firewall web open
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh firewall panel close
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh firewall panel open
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/cloudflare-helper.sh real-ip

# ── PostGIS per PostgreSQL database (services::pg_user_db::set_extension) ──
# PostGIS needs a superuser to install and the panel's amira_pgadmin role
# deliberately is not one. The root-owned helper (install_amira_pg_extension_helper
# below) accepts only these three extensions and a usr_* database of the
# hosting cluster (port 5433) owned by a non-superuser usr_* role, and runs one
# fixed statement as postgres. One rule per action and extension.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh enable usr_* postgis
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh enable usr_* postgis_raster
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh enable usr_* postgis_topology
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh disable usr_* postgis
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh disable usr_* postgis_raster
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh disable usr_* postgis_topology
# The panel's repair of databases an older release set up (services::pg_repair).
# The `*` may hold more words: the helper refuses anything
# but exactly `repair <db>`, a usr_[a-z0-9_] name, owned by a non-superuser
# usr_* role.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/pg-extension.sh repair usr_*

# ── Per-domain mail certificates (services::mail_sni) ──────────────────────
# Postfix/Dovecot present mail.<domain>'s own certificate (SNI). The domain
# list arrives on stdin; the helper (install_amira_mail_sni_helper below)
# derives every path itself (/opt/amira-solo/ssl/certs/<domain>), checks each
# certificate covers the name, and writes only /etc/postfix/amira_sni_map(.db),
# tls_server_sni_maps and /etc/dovecot/amira-sni.conf. No arguments accepted.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/mail-sni.sh sync

# ── Security Checkup (services::security_checkup) ──────────────────────────
# installer/security-checkup.sh (shared with Amira Pro), root-owned copy.
# Exactly these subcommands, no other arguments: read sshd's effective
# settings and root's authorized_keys key TYPES (never the keys), and the
# owner-confirmed fixes (unattended-upgrades; sshd drop-in, validated with
# sshd -t and rolled back). Solo does not grant `fix fail2ban`: its fix uses
# fail2ban-client -t and systemctl restart (rules above).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh probe ssh
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh probe root-keys
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh fix unattended-upgrades
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh fix ssh-root-login
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh fix ssh-password-auth
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/security-checkup.sh fix ssh-hardening

# ── Automatic OS updates (services::os_updates) ───────
# installer/os-updates.sh (shared with Amira Pro), root-owned copy. Exactly
# one verb, no other argument: package names (apply) and name=version pins
# (rollback) come on stdin and are validated by the helper (installed
# package, dpkg name rules; rollback only from the local .deb caches);
# apt-get install --only-upgrade --no-remove runs in a transient systemd
# unit. probe is read-only (containers, failed units, reboot-required).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/os-updates.sh refresh
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/os-updates.sh probe
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/os-updates.sh apply
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/os-updates.sh rollback

# ── Bot Protection → Outgoing (services::outbound_monitor) ─────────────────
# installer/outbound-monitor.sh (shared with Amira Pro), root-owned copy:
# replaces its own nftables table (inet amira_outbound) with the counters and
# the throttle/block/direct-mail sets read from stdin (uids 5001-65533 only).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/outbound-monitor.sh cycle

# ── AI Security Guard (Solo Full; services::guard, tasks::guard_task) ──────
# installer/guard-kill.sh (shared with Amira Pro), root-owned copy. Every
# argument is an exact sudo >= 1.9.10 regex (a `*` glob also matches spaces),
# and the helper re-validates each one itself: probe/kill act only on UIDs
# 5001-65533 (never a protected user) and kill needs the process start time
# recorded at detection (a reused PID is refused); crontab-list takes one
# usr_* site user; mail-kick one mailbox address; persist-disable/restore one
# new SSH key, systemd unit (never package-owned or a panel/OS unit, never
# root's last key) or root cron line, kept under
# /var/lib/amira-solo/guard-evidence. The Community edition never calls it.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh probe *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh kill *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh crontab-list usr_*
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh crontab-scan
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh mail-kick *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-scan
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-disable authorized_key *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-disable systemd_unit *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-disable root_cron *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-restore authorized_key *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-restore systemd_unit *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh persist-restore root_cron *
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh integrity
# PB-17: list the running containers' settings (read-only, never their
# environment). PB-18: start / stop the panel's own kernel mitigation unit
# (installer/solo/lib/net_mitigations.sh) — that unit only, and the helper
# re-checks it (valid_mitigation) and that it is installed.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh docker-list
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh suid-scan
# guard-kill.sh checks the argument count and every value itself (pid,
# start time, hosting user, address, ids, the one mitigation unit); the
# rules name the verb only. Regex arguments (`^…$`) need sudo >= 1.9.10,
# which Ubuntu 22.04 does not have (the guard silently could not act there).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh mitigation-start amira-net-mitigations.service
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/guard-kill.sh mitigation-stop amira-net-mitigations.service

# ──────────────────────────────────────────────────────────────────────────
# Docker
#
# There is no `/usr/bin/docker *` grant. Every
# shape the panel actually emits is enumerated below, anchored on the verb and
# on the `amira_*` container-name / `/tmp/amira-*` staging-path prefixes it
# builds. The shapes are replayed against these rules by
# scripts/check-solo-sudo-shapes.sh.
#
# `create` and `run` are deliberately absent: their `-e`/`-v`/`--cap-add`
# lists are variable-length, and sudoers has no way to say "zero or more
# arguments, each matching X". Those two verbs go through the root-owned
# /usr/local/lib/amira-solo/docker-run.sh validator instead.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/docker-run.sh /tmp/amira-docker-spec-*

# Container lifecycle. Panel-managed containers are always
# `amira_<name>_<8 hex of account id>` (services::docker::docker_container_name),
# with <name> validated to [A-Za-z0-9][A-Za-z0-9_-]*.
#
# Every docker verb with a container, volume, image or build argument goes
# through the root-owned docker-guard.sh (solo_docker_guard_script), which
# takes the real argv and accepts exactly the shapes the panel emits: one
# name each, no appended argument, no option smuggled into a tag. Direct
# `docker start amira_*` rules let `docker rm -f amira_x <any>` through (sudo
# joins the arguments), and regex arguments do not work on sudo 1.9.9
# (Ubuntu 22.04).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/docker-guard.sh *
# Builds with a deadline run under a root timeout(1) (the panel cannot
# signal root processes).
amira ALL=(root) NOPASSWD: /usr/bin/timeout -k 10 600 /usr/local/lib/amira-solo/docker-guard.sh build *

# The guard's shapes (docker-guard.sh header): live limits are only
# --memory/--memory-swap/--cpus; volumes only `amira_`/`amira-vol-` names (no
# prune, no create — volumes come from `docker create -v` via docker-run.sh);
# inspect only State.Running/State.Status; build tags and contexts only the
# panel's own namespaces and staging directories; pull references start
# with an alphanumeric, so no option fits the slot.

# Housekeeping. Never `--volumes`, never `docker volume prune` and never
# `docker system prune` (it would delete stopped panel containers, which must
# still start). `-af` (every unused image / the whole build cache) is the
# Docker engine tab's explicit cleanup (services::docker_engine).
amira ALL=(root) NOPASSWD: /usr/bin/docker image prune -f
amira ALL=(root) NOPASSWD: /usr/bin/docker network prune -f
amira ALL=(root) NOPASSWD: /usr/bin/docker builder prune -f
amira ALL=(root) NOPASSWD: /usr/bin/docker image prune -af
amira ALL=(root) NOPASSWD: /usr/bin/docker builder prune -af
# Docker engine tab (services::docker_engine): version and disk usage, JSON.
amira ALL=(root) NOPASSWD: /usr/bin/docker version --format {{json .}}
amira ALL=(root) NOPASSWD: /usr/bin/docker system df --format {{json .}}

# Compose. No direct `docker compose` grant: `amira` writes the compose file
# itself, so a glob on its path is no boundary. The root-owned wrapper copies
# the file, builds the merged model as the tenant (`--env-file /dev/null`),
# checks it (privileged/namespaces/devices/caps/ports/binds/uid pin) and runs
# `up -d` on that checked model only. It validates all four arguments itself.
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/docker-compose-up.sh *

# `docker-compose` (the v1 python binary) is never invoked; the panel only uses
# the `docker compose` subcommand. The old blanket grant is gone.

# ProFTPD

# Process info. No root pgrep: the panel's only pgrep (the nginx health
# check) runs as amira; the old `pgrep *` grant had no caller.
amira ALL=(root) NOPASSWD: /usr/bin/ss -tlnp

# PHP management
# services::php::set_default_php_version (versions are KNOWN_PHP_VERSIONS).
# update-alternatives lives in /usr/bin on current Ubuntu.
amira ALL=(root) NOPASSWD: /usr/bin/update-alternatives --set php /usr/bin/php[0-9].[0-9]
amira ALL=(root) NOPASSWD: /usr/sbin/update-alternatives --set php /usr/bin/php[0-9].[0-9]

# SSH keys: services::ssh_keys runs `ssh-keygen -l -f -` as amira itself; the
# old root `ssh-keygen *` grant (root -D loads a PKCS#11 .so) was unused.

# ─────────────────────────────────────────────────────────────────────────
# File operations
#
# Every rule below is anchored to a directory prefix the panel manages, and
# to the exact flag shape the code emits. Call sites pass `--` before every
# path argument so a name beginning with `-` is never read as an option.
#
# sudoers matches arguments as ONE space-joined string with fnmatch(3)
# (POSIX-ERE argument matching needs sudo >= 1.9.10; Solo supports Ubuntu
# 22.04 / sudo 1.9.9), so a glob cannot say "one argument, no spaces". File
# operations on the panel's trees therefore go through the root-owned rootfs
# helper, which takes the real argv, checks every path and performs exactly
# one operation.
# ─────────────────────────────────────────────────────────────────────────

# --- tee: write a root-owned file, content on stdin ---

# --- cat: read a root-owned file (read-only roots) ---
# services::modsecurity::sync compares the rules file it wrote (root 0600)
# before rewriting it; without this every sync rewrote it and reloaded Nginx.
# services::php_hardening::apply reads each site's pool (root 0600) to see
# whether it already has the hardening; unreadable, hardening never reached
# existing pools. Hosting users only (usr_*).

# --- stat / realpath / test: metadata + existence probes ---
# The admin file manager's base dir is /home ITSELF (routes/files.rs
# get_user_base_dir returns "/home" for role=admin), which `/home/*` does not
# match. These exact-path rules are what make the admin root listing work —
# files::resolve_safe_path_{existing,new} resolve the BASE dir as well as the
# target, so `/home` needs its own realpath rules too.
# backups.rs resolve_directory_within / ensure_mail_restore_directory: the
# maildirs are 0700 vmail:vmail, so `amira` cannot canonicalize them in-process.
# Mail troubleshooter: maildir existence check only (exit code, no output)

# --- mkdir / touch ---

# --- mv: atomic replace of a staged file ---

# --- rm ---
# A deleted account's PHP-FPM pool (nginx.rs delete_php_fpm_pool). A regex,
# so the one argument cannot be followed by a second path.

# --- chmod: numeric modes only, so no -R/--reference can be smuggled in ---

# --- chown: explicit owner strings only ---
# panel_backup::ensure_backup_dir repairs a root-owned backup directory
# (left by a run as root or a restore) — exact path, not a glob.

# --- htpasswd: directory-privacy credential files only ---

# --- find: every expression is pinned; no bare path wildcard with -exec ---

# --- archives: file-manager (tenant tree) and backup staging only ---
# A `files` backup tars the tenant web root straight into the staging area
# (backups.rs execute_backup_job -> run_tar_incremental); only `full` stages a
# root-owned copy under backups/ first. Without this rule every `files` backup
# is denied. The archive destination stays anchored to
# the panel-private backup root, and tar never follows symlinks when creating.

# Disk usage / mailbox usage / backups: read-only size queries. Paths are
# anchored and the code always passes `--` so no option injection is possible.

# Panel self-backup: dump the panel database as the postgres superuser, and
# copy config/ssl into the staging dir.
amira ALL=(postgres) NOPASSWD: /usr/bin/pg_dump amira_solo
# Account backups (create + restore): exact `cp -aT --` shapes between the
# tenant tree / maildirs and the backup staging area, nothing else.
# WordPress helper: stage a generated file in /tmp, then install it as root.
# Malware scanner: hash quarantined tenant files.

# ── Root file operations and service commands ─────────────────────────────
# Every root cat/tee/cp/mv/rm/chmod/chown/mkdir/touch/test/stat/realpath/
# sha256sum/ls/du/find/htpasswd/ln/tar/tail/install and every systemctl,
# apt-get, postconf, postmap, postsuper, fail2ban-client, journalctl,
# clamscan, crontab and openssl call goes through the root-owned rootfs
# helper (solo_rootfs_script): exact argv shapes, every path checked (no
# `.`/`..`, inside its tree, no link in trees others can write), links never
# followed. The wildcard rules it replaced let `amira` read and write any
# root file (`cat -- /etc/nginx/../shadow`, `tee -- /home/../etc/sudoers.d/x`).
amira ALL=(root) NOPASSWD: /usr/local/lib/amira-solo/rootfs *

EOF

    chmod 0440 "$sudoers_tmp"
    chown root:root "$sudoers_tmp"

    # Validate BEFORE replacing the live file: a syntactically broken
    # /etc/sudoers.d/amira-solo makes sudo refuse every rule in the directory,
    # which would break the running panel on an upgrade.
    if ! visudo -c -f "$sudoers_tmp" >/dev/null; then
        log_error "Sudoers syntax check failed — keeping the existing /etc/sudoers.d/amira-solo"
        visudo -c -f "$sudoers_tmp" || true
        rm -f "$sudoers_tmp"
        return 1
    fi

    # rename(2) within /etc/sudoers.d is atomic, so there is no window in which
    # sudo sees a half-written file. (The temp name starts with a dot and
    # contains dots, so sudo ignores it while it exists.)
    mv -f "$sudoers_tmp" /etc/sudoers.d/amira-solo

    # Keep a root-owned copy of this library so `upgrade.sh` can refresh the
    # rules even when it runs from a release tarball with no installer tree.
    if [[ -f "$_AMIRA_SUDOERS_LIB_SELF" ]] \
        && [[ "$(readlink -f "$_AMIRA_SUDOERS_LIB_SELF")" != "${AMIRA_SUDO_HELPER_DIR}/sudoers.sh" ]]; then
        install -o root -g root -m 0644 "$_AMIRA_SUDOERS_LIB_SELF" \
            "${AMIRA_SUDO_HELPER_DIR}/sudoers.sh"
    fi

    log_success "Sudoers rules and root helpers installed"
}

# `/usr/local/sbin/amira-solo-switch-webserver-job` — what the panel runs to
# switch the web server (Nginx <-> MiraServe): installer/solo/switch-webserver-job.sh
# (next to installer/lib/ in a release tarball, installer/solo/ in a
# checkout), root:root 0755, replaced atomically; its state folder
# /var/lib/amira-solo-switch root:amira 0750 (the panel reads the job's
# status and log there; only root writes). A stashed sudoers.sh run from
# ${AMIRA_SUDO_HELPER_DIR} finds no source and keeps the installed copy.
# Sudoers names it with two exact lines (start nginx, start miraserve).
AMIRA_SWITCH_JOB="/usr/local/sbin/amira-solo-switch-webserver-job"
AMIRA_SWITCH_JOB_STATE="/var/lib/amira-solo-switch"
install_amira_switch_job() {
    local lib_dir src
    lib_dir="$(dirname "$(readlink -f "$_AMIRA_SUDOERS_LIB_SELF")")"
    src="${lib_dir}/../switch-webserver-job.sh"
    if [[ -f "$src" ]]; then
        if ! bash -n "$src"; then
            log_error "${src} does not parse — keeping the installed switch job"
            return 1
        fi
        install -d -o root -g root -m 0755 "$(dirname "$AMIRA_SWITCH_JOB")" || return 1
        install -o root -g root -m 0755 "$src" "$(dirname "$AMIRA_SWITCH_JOB")/.amira-solo-switch-webserver-job.new" || return 1
        mv -f "$(dirname "$AMIRA_SWITCH_JOB")/.amira-solo-switch-webserver-job.new" "$AMIRA_SWITCH_JOB" || return 1
    elif [[ ! -f "$AMIRA_SWITCH_JOB" ]]; then
        log_warn "switch-webserver-job.sh not found near ${_AMIRA_SUDOERS_LIB_SELF}; the panel cannot switch the web server"
    fi
    # The state folder: never a link, root's, only the panel's group reads.
    if [[ -L "$AMIRA_SWITCH_JOB_STATE" ]] || { [[ -e "$AMIRA_SWITCH_JOB_STATE" ]] && [[ ! -d "$AMIRA_SWITCH_JOB_STATE" ]]; }; then
        rm -f -- "$AMIRA_SWITCH_JOB_STATE" || return 1
    fi
    install -d -m 0750 "$AMIRA_SWITCH_JOB_STATE" || return 1
    { chown root:amira "$AMIRA_SWITCH_JOB_STATE" 2>/dev/null || chown root:root "$AMIRA_SWITCH_JOB_STATE"; } || return 1
    chmod 0750 "$AMIRA_SWITCH_JOB_STATE"
}

# `/usr/local/lib/amira-solo/pg-extension.sh` — switches PostGIS on or off in
# one PostgreSQL database of the hosting cluster (port 5433). Root-owned,
# replaced atomically; sudoers names it with an exact action/extension per
# rule. scripts/check-solo-sudo-shapes.sh runs it in dry-run mode against
# malicious inputs.
install_amira_pg_extension_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/pg-extension.sh" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.pg-extension.sh.XXXXXX")"
    amira_pg_extension_script > "$tmp"
    if ! bash -n "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

amira_pg_extension_script() {
    cat <<'AMIRA_PG_EXTENSION_EOF'
#!/bin/bash
# pg-extension.sh — the ONLY way the Amira Solo panel creates or drops a
# PostgreSQL extension as a superuser. Generated by
# installer/solo/lib/sudoers.sh (install_amira_pg_extension_helper); edit it
# there, not here.
#
#   pg-extension.sh enable  <database> <postgis|postgis_raster|postgis_topology>
#   pg-extension.sh disable <database> <postgis|postgis_raster|postgis_topology>
#   pg-extension.sh repair  <database>   (the upgrade and services::pg_repair: one JSON line)
#
# <database> must be a database of the hosting cluster created by the panel:
# a usr_* name (services::databases prefixes the owner's system user, e.g.
# usr_admin_maps) that exists and is owned by a usr_* role that is not a
# superuser. `enable` runs CREATE EXTENSION IF NOT EXISTS … CASCADE and lets
# the owner manage the extension's own tables (spatial_ref_sys, the topology
# schema); `disable` runs DROP EXTENSION IF EXISTS … (no CASCADE: it refuses
# while tables still use PostGIS types). Exit 2 = refused.
set -euo pipefail
export LC_ALL=C
umask 077
PORT=5433

refuse() { echo "pg-extension: $*" >&2; exit 2; }

# `repair <database>` (the upgrade as root, and the panel through its sudo
# rule): see the repair branch below.
case "${1:-}" in
    enable|disable) [[ $# -eq 3 ]] || refuse "usage: enable|disable <database> <extension>"; action="$1" db="$2" ext="$3" ;;
    repair) [[ $# -eq 2 ]] || refuse "usage: repair <database>"; action="$1" db="$2" ext=postgis ;;
    *) refuse "usage: enable|disable <database> <extension> | repair <database>" ;;
esac
[[ "$db" =~ ^usr_[a-z0-9_]{1,59}$ ]] || refuse "not a hosting database name"
case "$ext" in postgis|postgis_raster|postgis_topology) ;; *) refuse "extension not allowed" ;; esac

if [[ "${AMIRA_PG_EXTENSION_DRY_RUN:-}" == 1 ]]; then
    echo "$action $ext in $db"
    exit 0
fi

# Every statement runs as the superuser in a database the TENANT owns, so
# nothing of the session may come from a setting the tenant controls (a
# per-database default such as the transaction isolation would change what
# the scan and CREATE EXTENSION see). Two layers:
#  1. PINS below, given in the connection request (PGOPTIONS: it takes
#     precedence over ALTER DATABASE / ALTER ROLE ... SET defaults, PostgreSQL
#     16 docs 20.1.4) and set again inside the transaction (`pins_sql`):
#     everything that changes name resolution, snapshots, parsing, string
#     or date handling, timeouts, PL/pgSQL and the PostGIS settings read
#     while the scripts run. The transaction itself starts READ COMMITTED,
#     READ WRITE, NOT DEFERRABLE whatever the defaults say.
#  2. `settings_refusal` below: any per-database setting (also of role
#     postgres in that database) not on a short allow-list is refused.
# client_connection_check_interval: when psql dies (kill -9, a panel restart
# kills the helper's whole cgroup) the server ends this session within a
# second even mid-statement, and with it the transaction and its locks.
# Every function the helper calls is schema-qualified.
PINS=(
    'search_path=pg_catalog,pg_temp'
    'session_preload_libraries=' 'local_preload_libraries='
    'role=none' 'client_encoding=UTF8'
    'default_transaction_isolation=read committed' 'default_transaction_read_only=off' 'default_transaction_deferrable=off'
    'session_replication_role=origin' 'row_security=on' 'check_function_bodies=on'
    'standard_conforming_strings=on' 'backslash_quote=safe_encoding' 'escape_string_warning=on'
    'array_nulls=on' 'transform_null_equals=off' 'quote_all_identifiers=off'
    'default_tablespace=' 'temp_tablespaces=' 'default_table_access_method=heap' 'default_text_search_config=pg_catalog.simple'
    'statement_timeout=0' 'lock_timeout=0' 'idle_in_transaction_session_timeout=0' 'idle_session_timeout=0'
    'client_min_messages=notice' 'exit_on_error=off'
    'xmloption=content' 'xmlbinary=base64' 'bytea_output=hex' 'extra_float_digits=1'
    'DateStyle=ISO, MDY' 'IntervalStyle=postgres' 'TimeZone=UTC' 'lc_monetary=C' 'lc_numeric=C' 'lc_time=C'
    'plpgsql.variable_conflict=error' 'plpgsql.print_strict_params=off' 'plpgsql.check_asserts=on'
    'plpgsql.extra_warnings=none' 'plpgsql.extra_errors=none'
    'postgis.gdal_enabled_drivers=DISABLE_ALL' 'postgis.enable_outdb_rasters=off'
    'client_connection_check_interval=1000'
)
PINNED_OPTIONS=""
for pin in "${PINS[@]}"; do PINNED_OPTIONS+="-c ${pin// /\\ } "; done
# Inside the transaction: the same values, and settings only some PostgreSQL
# 16/17 builds know (an unknown name in PGOPTIONS would refuse the connection).
pins_sql() {
    local pin
    printf 'DO $pins$ BEGIN\n'
    for pin in "${PINS[@]}"; do
        [[ "$pin" == client_connection_check_interval=* ]] && continue
        printf "  PERFORM pg_catalog.set_config('%s', '%s', true);\n" "${pin%%=*}" "${pin#*=}"
    done
    printf "  BEGIN PERFORM pg_catalog.set_config('transaction_timeout', '0', true); EXCEPTION WHEN undefined_object THEN NULL; END;\n"
    printf "  BEGIN PERFORM pg_catalog.set_config('restrict_nonsystem_relation_kind', '', true); EXCEPTION WHEN undefined_object THEN NULL; END;\n"
    printf "  IF pg_catalog.current_setting('transaction_isolation') OPERATOR(pg_catalog.<>) 'read committed' OR pg_catalog.current_setting('transaction_read_only') OPERATOR(pg_catalog.<>) 'off' THEN\n"
    printf "    RAISE EXCEPTION 'pg-extension: refused: the session is not READ COMMITTED, READ WRITE';\n  END IF;\nEND \$pins\$;\n"
}
psql_as_postgres() { # <database> <psql args...>
    local d="$1"; shift
    runuser -u postgres -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PGOPTIONS="$PINNED_OPTIONS" PGCLIENTENCODING=UTF8 PGCONNECT_TIMEOUT=10 \
        psql -X -q -At -p "$PORT" -v ON_ERROR_STOP=1 -d "$d" "$@"
}

# The change session (SQL on stdin): a deadlock or a lock timeout that still
# reaches a statement (SQLSTATE 40P01 / 55P03) is the "busy" answer the panel
# tries again, not a raw PostgreSQL error.
session() { # <database> <psql args...>
    local errf rc=0
    errf="$(mktemp)"
    psql_as_postgres "$@" 2>"$errf" || rc=$?
    cat "$errf" >&2
    if (( rc != 0 )) && ! grep -q 'pg-extension: ' "$errf" \
        && grep -qE 'deadlock detected|canceling statement due to lock timeout|could not obtain lock' "$errf"; then
        rm -f "$errf"
        echo "pg-extension: busy: another change of this database was running at the same moment; try again" >&2
        exit 3
    fi
    rm -f "$errf"
    return "$rc"
}

# rolsuper concatenated to text prints 'false'/'true', so spell it out.
owner="$(psql_as_postgres postgres -v db="$db" <<'SQL'
SELECT r.rolname OPERATOR(pg_catalog.||) ' ' OPERATOR(pg_catalog.||) CASE WHEN r.rolsuper THEN 'super' ELSE 'tenant' END
  FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) d.datdba
 WHERE d.datname OPERATOR(pg_catalog.=) :'db';
SQL
)"
[[ -n "$owner" ]] || refuse "database $db does not exist"
owner_name="${owner%% *}" owner_super="${owner##* }"
[[ "$owner_super" == tenant && "$owner_name" =~ ^usr_[a-z0-9_]{1,59}$ ]] || refuse "database $db is not owned by a hosting role"

# Per-database settings (ALTER DATABASE ... SET, which the owner may run, and
# ALTER ROLE postgres IN DATABASE ... SET): pinned above anyway, and refused
# unless they are on this allow-list. Allowed: what only
# formats values or tunes the planner and memory (and is pinned or harmless
# to a superuser script), the timeouts (pinned; at worst they would only fail
# this run), and the search_path postgis_topology writes itself. Everything
# else, known or not (isolation, read only, replication role, string
# parsing, tablespaces, text search, PL/pgSQL, postgis.*, any placeholder),
# must be reset first. The owner's own role defaults apply only to the
# owner's sessions, never to this one (it connects as postgres and never
# switches role); those that load code or switch roles are still refused as
# a sign of tampering.
refusal="$(psql_as_postgres postgres -v db="$db" -v owner="$owner_name" <<'SQL'
WITH d AS (SELECT oid FROM pg_catalog.pg_database WHERE datname OPERATOR(pg_catalog.=) :'db'),
     c AS (SELECT s.setrole, pg_catalog.lower(pg_catalog.split_part(x, '=', 1)) AS name, x
             FROM pg_catalog.pg_db_role_setting s, pg_catalog.unnest(s.setconfig) x
            WHERE s.setdatabase OPERATOR(pg_catalog.=) (SELECT oid FROM d)
              AND s.setrole OPERATOR(pg_catalog.=) ANY (ARRAY[0::pg_catalog.oid, (SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) 'postgres')]))
SELECT CASE WHEN setrole OPERATOR(pg_catalog.=) 0 THEN 'ALTER DATABASE ' ELSE 'ALTER ROLE postgres IN DATABASE ' END OPERATOR(pg_catalog.||) :'db' OPERATOR(pg_catalog.||) ' RESET ' OPERATOR(pg_catalog.||) name
  FROM c
 WHERE NOT (name OPERATOR(pg_catalog.=) ANY (ARRAY['timezone', 'datestyle', 'intervalstyle', 'lc_monetary', 'lc_numeric', 'lc_time',
                'client_encoding', 'application_name', 'statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout',
                'idle_session_timeout', 'work_mem', 'maintenance_work_mem', 'temp_buffers', 'effective_cache_size',
                'random_page_cost', 'seq_page_cost', 'effective_io_concurrency', 'default_statistics_target', 'jit',
                'synchronous_commit'])
            OR name OPERATOR(pg_catalog.~) '^enable_[a-z_]+$'
            -- postgis_topology itself sets search_path to "$user", public, topology
            OR (name OPERATOR(pg_catalog.=) 'search_path'
                AND x OPERATOR(pg_catalog.~*) '^search_path=("?\$user"?|public|topology|pg_catalog)(, *("?\$user"?|public|topology|pg_catalog))*$'))
UNION ALL
SELECT 'ALTER ROLE ' OPERATOR(pg_catalog.||) :'owner' OPERATOR(pg_catalog.||) ' RESET ' OPERATOR(pg_catalog.||) pg_catalog.split_part(x, '=', 1)
  FROM pg_catalog.pg_db_role_setting s, pg_catalog.unnest(s.setconfig) x
 WHERE s.setrole OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) :'owner')
   AND x OPERATOR(pg_catalog.~*) '^(session_preload_libraries|local_preload_libraries|role|session_authorization)='
 LIMIT 1;
SQL
)"
if [[ -n "$refusal" ]]; then
    name="${refusal##* RESET }"
    refuse "refused: database setting ${name} must be reset first (${refusal})"
fi

# Every change below is ONE transaction that first takes the database's own
# catalog tables in SHARE ROW EXCLUSIVE mode. Creating,
# changing, renaming, moving or dropping a schema, function, type,
# operator, cast, aggregate, operator class or family, conversion,
# collation, relation, trigger or rule writes a row of one of these
# catalogs, which needs ROW EXCLUSIVE on it: every other session's such
# change WAITS until this transaction ends (it is not refused). A tenant
# transaction that already changed one of them holds ROW EXCLUSIVE until it
# ends, so the LOCK waits for it and the scan then sees what it made; after
# lock_timeout the run answers "busy" (the panel tries again). Reads and
# writes of the tenant's own tables go on meanwhile. The locks live in the
# transaction only: kill -9, a panel restart or a reboot leave nothing
# behind, and two runs simply queue.
CATALOGS='pg_catalog.pg_namespace, pg_catalog.pg_proc, pg_catalog.pg_type, pg_catalog.pg_class, pg_catalog.pg_operator, pg_catalog.pg_cast, pg_catalog.pg_aggregate, pg_catalog.pg_opclass, pg_catalog.pg_opfamily, pg_catalog.pg_amop, pg_catalog.pg_amproc, pg_catalog.pg_conversion, pg_catalog.pg_collation, pg_catalog.pg_trigger, pg_catalog.pg_rewrite, pg_catalog.pg_depend'

lock_sql() {
echo 'BEGIN ISOLATION LEVEL READ COMMITTED, READ WRITE, NOT DEFERRABLE;'
pins_sql
cat <<SQL
DO \$\$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts x WHERE x.database OPERATOR(pg_catalog.=) pg_catalog.current_database()) THEN
    RAISE EXCEPTION 'pg-extension: refused: the database has prepared transactions; commit or roll them back first';
  END IF;
END \$\$;
-- The catalog locks, and the wait for older transactions, as ATTEMPTS
-- (the multi-table LOCK takes the catalogs one by
-- one; holding pg_type while it waits for pg_class, it can meet a CREATE
-- TABLE holding pg_class and waiting for pg_type: "deadlock detected").
-- Each attempt is a subtransaction
-- (a block with an EXCEPTION clause): a lock not granted within 100 ms
-- (well under deadlock_timeout, 1 s, so no deadlock check ever runs against
-- this wait) rolls it back, which releases every lock it had taken; then a
-- short random pause and the next attempt, within 20 s overall, then busy.
--
-- After the locks: a schema change releases its catalog lock at the end of
-- its statement, not of its transaction, so a tenant transaction that
-- changed a catalog before the LOCK and has not ended yet may commit during
-- this transaction, and READ COMMITTED would then show its objects to
-- CREATE EXTENSION after the scan. Such a transaction has a transaction id:
-- every one of this database that is older than the locks is waited for (no
-- new schema change can start now) — it then commits (the scan sees it) or
-- rolls back. One that is itself waiting for these locks never ends while
-- they are held: the attempt gives them back at once instead. (This
-- session's own view of the statistics, refreshed each round; nothing of a
-- tenant's is trusted.)
DO \$\$
DECLARE
  deadline timestamptz := pg_catalog.clock_timestamp() OPERATOR(pg_catalog.+) interval '20 seconds';
  t timestamptz;
  n bigint;
  blocked bigint;
  done boolean := false;
BEGIN
  LOOP
    BEGIN
      PERFORM pg_catalog.set_config('lock_timeout', '100ms', true);
      LOCK TABLE ${CATALOGS} IN SHARE ROW EXCLUSIVE MODE;
      t := pg_catalog.clock_timestamp();
      LOOP
        PERFORM pg_catalog.pg_stat_clear_snapshot();
        SELECT pg_catalog.count(*),
               pg_catalog.count(*) FILTER (WHERE pg_catalog.pg_backend_pid() OPERATOR(pg_catalog.=) ANY (pg_catalog.pg_blocking_pids(a.pid)))
          INTO n, blocked
          FROM pg_catalog.pg_stat_activity a
         WHERE a.datname OPERATOR(pg_catalog.=) pg_catalog.current_database()
           AND a.pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()
           AND a.backend_xid IS NOT NULL AND a.xact_start OPERATOR(pg_catalog.<) t;
        EXIT WHEN n OPERATOR(pg_catalog.=) 0;
        IF blocked OPERATOR(pg_catalog.>) 0 THEN
          RAISE EXCEPTION USING ERRCODE = 'lock_not_available', MESSAGE = 'an older transaction waits for these locks';
        END IF;
        IF pg_catalog.clock_timestamp() OPERATOR(pg_catalog.>) deadline THEN
          RAISE EXCEPTION 'pg-extension: busy: an open transaction of this database did not end; try again';
        END IF;
        PERFORM pg_catalog.pg_sleep(0.1);
      END LOOP;
      done := true;
    EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
      NULL;
    END;
    EXIT WHEN done;
    IF pg_catalog.clock_timestamp() OPERATOR(pg_catalog.>) deadline THEN
      RAISE EXCEPTION 'pg-extension: busy: another change of this database is running (an open transaction or another extension change); try again';
    END IF;
    PERFORM pg_catalog.pg_sleep(0.05 OPERATOR(pg_catalog.+) pg_catalog.random() OPERATOR(pg_catalog.*) 0.25);
  END LOOP;
  -- A prepared transaction is not in pg_stat_activity: one prepared during
  -- the wait would commit its objects later (when the operator enabled
  -- max_prepared_transactions). Checked again now that no schema change can
  -- start.
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts x WHERE x.database OPERATOR(pg_catalog.=) pg_catalog.current_database()) THEN
    RAISE EXCEPTION 'pg-extension: refused: the database has prepared transactions; commit or roll them back first';
  END IF;
END \$\$;
-- Every later wait for a lock stays well under deadlock_timeout too: a
-- tenant never gets "deadlock detected" because of this session.
SET LOCAL lock_timeout = '500ms';
-- The event trigger and schema of earlier builds (1.30 test builds): gone.
DROP EVENT TRIGGER IF EXISTS amira_pgx_lock;
DO \$\$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) n.nspowner
              WHERE n.nspname OPERATOR(pg_catalog.=) 'amira_pgx_lock' AND r.rolsuper) THEN
    DROP SCHEMA amira_pgx_lock CASCADE;
  END IF;
END \$\$;
SQL
}

# The hijack scan as one SELECT (count of objects of a non-superuser in
# public or topology that an extension script could pick up instead of the
# built-in one: an operator, a type, a cast, a conversion, a collation, a
# function named like a pg_catalog function; and a `topology` schema not
# made by the superuser). `repair` prints them instead of refusing.
scan_rows_sql() {
cat <<'SQL'
WITH s AS (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname OPERATOR(pg_catalog.=) ANY (ARRAY['public', 'topology'])),
-- The names of the functions and aggregates the PostGIS install scripts
-- create in public: a tenant function in public with such a name is an
-- overload the scripts' own (schema-qualified) calls could resolve to.
     pgn AS (SELECT DISTINCT pg_catalog.lower(m[1]) AS n
               FROM pg_catalog.pg_available_extensions e,
                    pg_catalog.regexp_matches(
                      COALESCE(pg_catalog.pg_read_file((SELECT setting FROM pg_catalog.pg_config WHERE name OPERATOR(pg_catalog.=) 'SHAREDIR')
                          OPERATOR(pg_catalog.||) '/extension/' OPERATOR(pg_catalog.||) e.name OPERATOR(pg_catalog.||) '--'
                          OPERATOR(pg_catalog.||) e.default_version OPERATOR(pg_catalog.||) '.sql', true), ''),
                      'CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|AGGREGATE)\s+([A-Za-z0-9_]+)\s*\(', 'gi') m
              WHERE e.name OPERATOR(pg_catalog.=) ANY (ARRAY['postgis', 'postgis_raster']))
  SELECT 'operator ' OPERATOR(pg_catalog.||) o.oid::pg_catalog.regoperator::pg_catalog.text FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) o.oprowner
   WHERE o.oprnamespace IN (SELECT oid FROM s) AND NOT r.rolsuper
  UNION ALL
  SELECT 'type ' OPERATOR(pg_catalog.||) t.oid::pg_catalog.regtype::pg_catalog.text FROM pg_catalog.pg_type t JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) t.typowner
   WHERE t.typnamespace IN (SELECT oid FROM s) AND NOT r.rolsuper AND t.typrelid OPERATOR(pg_catalog.=) 0
     AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type e
                      WHERE e.oid OPERATOR(pg_catalog.=) t.typelem AND e.typrelid OPERATOR(pg_catalog.<>) 0)
  UNION ALL
  SELECT 'cast through ' OPERATOR(pg_catalog.||) p.oid::pg_catalog.regprocedure::pg_catalog.text FROM pg_catalog.pg_cast c JOIN pg_catalog.pg_proc p ON p.oid OPERATOR(pg_catalog.=) c.castfunc
    JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) p.proowner
   WHERE NOT r.rolsuper
  UNION ALL
  SELECT 'conversion ' OPERATOR(pg_catalog.||) v.conname::pg_catalog.text FROM pg_catalog.pg_conversion v JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) v.conowner
   WHERE v.connamespace IN (SELECT oid FROM s) AND NOT r.rolsuper
  UNION ALL
  SELECT 'collation ' OPERATOR(pg_catalog.||) l.collname::pg_catalog.text FROM pg_catalog.pg_collation l JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) l.collowner
   WHERE l.collnamespace IN (SELECT oid FROM s) AND NOT r.rolsuper
  UNION ALL
  SELECT 'function ' OPERATOR(pg_catalog.||) p.oid::pg_catalog.regprocedure::pg_catalog.text FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) p.proowner
   WHERE p.pronamespace IN (SELECT oid FROM s) AND NOT r.rolsuper
     AND (p.pronamespace OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname OPERATOR(pg_catalog.=) 'topology')
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc c
                      WHERE c.pronamespace OPERATOR(pg_catalog.=) 'pg_catalog'::pg_catalog.regnamespace
                        AND c.proname OPERATOR(pg_catalog.=) p.proname)
          OR pg_catalog.lower(p.proname::pg_catalog.text) OPERATOR(pg_catalog.=) ANY (SELECT n FROM pgn))
  UNION ALL
  -- Event triggers fire for CREATE EXTENSION as postgres; only a superuser
  -- creates one, but its function may be a tenant's.
  SELECT 'event trigger ' OPERATOR(pg_catalog.||) e.evtname::pg_catalog.text FROM pg_catalog.pg_event_trigger e
    JOIN pg_catalog.pg_proc p ON p.oid OPERATOR(pg_catalog.=) e.evtfoid JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) p.proowner
   WHERE NOT r.rolsuper
  UNION ALL
  SELECT 'schema topology (owner ' OPERATOR(pg_catalog.||) r.rolname::pg_catalog.text OPERATOR(pg_catalog.||) ')' FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) n.nspowner
   WHERE n.nspname OPERATOR(pg_catalog.=) 'topology' AND NOT r.rolsuper
  UNION ALL
  SELECT 'relation ' OPERATOR(pg_catalog.||) c.oid::pg_catalog.regclass::pg_catalog.text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) c.relowner
   WHERE c.relnamespace OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname OPERATOR(pg_catalog.=) 'topology') AND NOT r.rolsuper
SQL
}

if [[ "$action" == disable ]]; then
    { lock_sql; printf 'DROP EXTENSION IF EXISTS :"ext";\nCOMMIT;\n'; } | session "$db" -v ext="$ext"
    exit 0
fi

if [[ "$action" == repair ]]; then
    # The upgrade's repair of a database an older release set up: under the
    # same locks, the old trigger goes, the owner loses CREATE on topology
    # (an older release granted it), and every object the scan would refuse
    # is LISTED; nothing of the tenant's is dropped. Whether there is
    # anything to repair is asked HERE, in the pinned session with every
    # operator qualified and a statement deadline. The result
    # is ONE JSON line (names escaped, at most 50 listed) on stdout.
    eligible="$(psql_as_postgres "$db" <<'SQL'
SET statement_timeout = '10s';
SELECT (pg_catalog.to_regnamespace('topology') IS NOT NULL
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_extension e WHERE pg_catalog.starts_with(e.extname::pg_catalog.text, 'postgis'))
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_event_trigger t WHERE t.evtname OPERATOR(pg_catalog.=) 'amira_pgx_lock'))::pg_catalog.text;
SQL
)"
    case "$eligible" in
        false) printf '{"db":"%s","status":"nothing"}\n' "$db"; exit 0 ;;
        true) ;;
        *) refuse "could not read database $db" ;;
    esac
    {
        lock_sql
        printf "SELECT pg_catalog.set_config('amira.owner', :'owner', true) IS NULL AS amira_unused \\gset\n"
        cat <<'SQL'
DO $$ BEGIN
  IF pg_catalog.to_regnamespace('topology') IS NOT NULL THEN
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA topology FROM %I', pg_catalog.current_setting('amira.owner'));
  END IF;
END $$;
SELECT pg_catalog.json_build_object('db', pg_catalog.current_database(), 'status', 'repaired',
         'suspects_total', pg_catalog.count(*),
         'suspects', COALESCE((pg_catalog.array_agg(x ORDER BY x))[1:50], '{}'::pg_catalog.text[]))::pg_catalog.text FROM (
SQL
        scan_rows_sql
        printf ') q(x);\nCOMMIT;\n'
    } | session "$db" -v owner="$owner_name"
    exit 0
fi

topo=false
[[ "$ext" == postgis_topology ]] && topo=true

enable_sql() {
lock_sql
cat <<'SQL'
SELECT pg_catalog.set_config('amira.owner', :'owner', true);
-- The extension script runs with its own schema (public; topology for
-- postgis_topology) on the search path, after pg_catalog. An object of the
-- tenant's there that the script could pick up instead of the built-in one
-- would run tenant code as the superuser: refused (scan_rows_sql). Under
-- the locks above nothing can be added meanwhile.
SELECT pg_catalog.count(*) OPERATOR(pg_catalog.>) 0 AS hits FROM (
SQL
scan_rows_sql
cat <<'SQL'
) q \gset
\if :hits
DO $$ BEGIN
  RAISE EXCEPTION 'pg-extension: refused: the public (or topology) schema holds objects the extension could pick up (operators, types, casts, functions named like built-in ones, or a topology schema of its own); remove them first';
END $$;
\endif
-- Fixed schemas: postgis and postgis_raster in public; postgis_topology in
-- its own `topology` (its control file fixes it), after postgis in public.
\if :topo
CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS postgis_topology;
\else
CREATE EXTENSION IF NOT EXISTS :"ext" WITH SCHEMA public CASCADE;
\endif
-- Extension objects belong to postgres; the database owner may still add its
-- own coordinate systems and use the topology schema.
DO $$
DECLARE o text := pg_catalog.current_setting('amira.owner');
BEGIN
  IF pg_catalog.to_regclass('public.spatial_ref_sys') IS NOT NULL THEN
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.spatial_ref_sys TO %I', o);
  END IF;
  IF pg_catalog.to_regnamespace('topology') IS NOT NULL THEN
    -- USAGE only, never CREATE: the schema holds only the extension's own
    -- functions (later superuser calls such as an upgrade script run them
    -- as postgres). CreateTopology, AddTopoGeometry-
    -- Column and DropTopology need the rights on the tables and sequence
    -- below and CREATE on the database, not on this schema
    -- (scripts/pg-extension-toctou-test.sh checks them as the owner).
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA topology TO %I', o);
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA topology FROM %I', o);
    -- Data rights only: TRIGGER on these postgres-owned tables would run code
    -- of the database owner as whoever changes them later (a superuser upgrade).
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA topology TO %I', o);
    EXECUTE pg_catalog.format('REVOKE TRIGGER, TRUNCATE, REFERENCES ON ALL TABLES IN SCHEMA topology FROM %I', o);
    EXECUTE pg_catalog.format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA topology TO %I', o);
  END IF;
END $$;
COMMIT;
SQL
}

enable_sql | session "$db" -v owner="$owner_name" -v ext="$ext" -v topo="$topo"
AMIRA_PG_EXTENSION_EOF
}

# `/usr/local/lib/amira-solo/mail-sni.sh` — per-domain certificates on the
# mail server (Postfix tls_server_sni_maps, Dovecot local_name). Root-owned,
# replaced atomically; sudoers allows exactly `mail-sni.sh sync`.
# scripts/check-solo-sudo-shapes.sh runs it in dry-run mode.
install_amira_mail_sni_helper() {
    local target="${AMIRA_SUDO_HELPER_DIR}/mail-sni.sh" tmp
    tmp="$(mktemp "${AMIRA_SUDO_HELPER_DIR}/.mail-sni.sh.XXXXXX")"
    amira_mail_sni_script > "$tmp"
    if ! bash -n "$tmp"; then
        log_error "Generated ${target} does not parse — keeping the existing one"
        rm -f "$tmp"
        return 1
    fi
    chown root:root "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$target"
}

amira_mail_sni_script() {
    cat <<'AMIRA_MAIL_SNI_EOF'
#!/bin/bash
# mail-sni.sh — per-domain certificates for the mail server (SNI). Generated
# by installer/solo/lib/sudoers.sh (install_amira_mail_sni_helper); edit it
# there, not here.
#
#   mail-sni.sh sync   < one domain per line
#
# Mail clients (Outlook, phones) are set up with mail.<domain> or <domain> as
# their IMAP/POP3/SMTP server. Without SNI, Postfix and Dovecot present only
# the server's own certificate and the client warns or refuses to connect.
# The panel (services::mail_sni) feeds the domains that have SSL; the paths
# are derived here (/opt/amira-solo/ssl/certs/<domain>/{fullchain,privkey}.pem),
# never taken from the caller. A name is served only when the certificate is
# valid now and covers it (mail.<domain>, <domain>). The pair is COPIED
# first: every folder from / down
# opened without following a link, each file a regular file with one link,
# owned by amira or root, at most 1 MiB — into a root-only folder
# (/var/lib/amira-solo-mail-certs/<domain>/, 0700); the certificate and the
# key are checked to be one pair there, and Postfix and Dovecot read only
# the copies. Writes:
#   /var/lib/amira-solo-mail-certs/<domain>/{fullchain,privkey}.pem
#   /etc/postfix/amira_sni_map (+ .db, keys embedded with postmap -F, 0600)
#     and tls_server_sni_maps in main.cf
#   /etc/dovecot/amira-sni.conf (local_name blocks; dovecot.conf includes it)
# Nothing is touched when the result is unchanged; the Dovecot config is
# checked with doveconf before reloading and restored when it fails.
# Exit 2 = refused.
set -euo pipefail
umask 077
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

CERT_BASE=/opt/amira-solo/ssl/certs
COPY_BASE=/var/lib/amira-solo-mail-certs
MAP=/etc/postfix/amira_sni_map
DOVE=/etc/dovecot/amira-sni.conf
DOVE_MAIN=/etc/dovecot/dovecot.conf
DOVE_INCLUDE='!include_try /etc/dovecot/amira-sni.conf'
STATE=/var/lib/amira-solo/mail-sni.state
MAX_DOMAINS=2000

[[ "${1:-}" == sync && $# -eq 1 ]] || { echo "usage: $0 sync < domains" >&2; exit 2; }

re='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'

if [[ "${AMIRA_MAIL_SNI_DRY_RUN:-}" == 1 ]]; then
    n=0
    while IFS= read -r domain && (( n < MAX_DOMAINS )); do
        n=$((n + 1))
        domain=${domain,,}
        (( ${#domain} <= 253 )) && [[ "$domain" =~ $re ]] || continue
        echo "$domain"
    done
    exit 0
fi

owned_ok() { # regular file or dir, not a symlink, owned by amira or root
    [[ -e "$1" && ! -L "$1" ]] || return 1
    case "$(stat -c %U -- "$1" 2>/dev/null)" in amira|root) return 0 ;; *) return 1 ;; esac
}

owned_ok "$CERT_BASE" || { echo "$CERT_BASE is missing or not owned by amira/root" >&2; exit 2; }
install -d -o root -g root -m 0700 "$COPY_BASE"
[[ -d "$COPY_BASE" && ! -L "$COPY_BASE" && "$(stat -c '%u %a' -- "$COPY_BASE")" == "0 700" ]] || { echo "$COPY_BASE is not root's" >&2; exit 2; }

# copy_pair <domain>: the panel's pair of <domain>, read without following
# any link, into $COPY_BASE/<domain>/ (root:root 0600). Exit 1: not copied.
copy_pair() {
    /usr/bin/python3 -I - "$CERT_BASE" "$1" "$COPY_BASE" <<'PY'
import os, pwd, stat, sys
base, dom, dest = sys.argv[1:4]
allowed = {0}
try:
    allowed.add(pwd.getpwnam("amira").pw_uid)
except KeyError:
    pass
D = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
try:
    fd = os.open("/", D)
    for comp in [c for c in base.split("/") if c] + [dom]:
        nfd = os.open(comp, D, dir_fd=fd)
        os.close(fd)
        fd = nfd
    if os.fstat(fd).st_uid not in allowed:
        sys.exit(1)
    data = {}
    for name in ("fullchain.pem", "privkey.pem"):
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in allowed or st.st_size > (1 << 20):
            sys.exit(1)
        buf = b""
        while True:
            c = os.read(f, 1 << 16)
            if not c:
                break
            buf += c
            if len(buf) > (1 << 20):
                sys.exit(1)
        os.close(f)
        data[name] = buf
    dfd = os.open(dest, D)
    tmp = f".{dom}.new"
    try:
        os.mkdir(tmp, 0o700, dir_fd=dfd)
    except FileExistsError:
        t = os.open(tmp, D, dir_fd=dfd)
        for e in os.listdir(t):
            os.unlink(e, dir_fd=t)
        os.close(t)
    t = os.open(tmp, D, dir_fd=dfd)
    for name, buf in data.items():
        w = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=t)
        view = memoryview(buf)
        while view:
            view = view[os.write(w, view):]
        os.fsync(w)
        os.close(w)
    os.close(t)
    try:
        old = os.open(dom, D, dir_fd=dfd)
        for e in os.listdir(old):
            os.unlink(e, dir_fd=old)
        os.close(old)
        os.rmdir(dom, dir_fd=dfd)
    except FileNotFoundError:
        pass
    os.rename(tmp, dom, src_dir_fd=dfd, dst_dir_fd=dfd)
except OSError:
    sys.exit(1)
PY
}

map_new=$(mktemp); dove_new=$(mktemp)
trap 'rm -f "$map_new" "$dove_new"' EXIT
echo "# Written by mail-sni.sh (services::mail_sni); edits here are overwritten." >"$dove_new"
fingerprint=""
served=0
n=0
declare -A seen=() copied=()
while IFS= read -r domain && (( n < MAX_DOMAINS )); do
    n=$((n + 1))
    domain=${domain,,}
    (( ${#domain} <= 253 )) && [[ "$domain" =~ $re ]] || continue
    copy_pair "$domain" || continue
    cert="$COPY_BASE/$domain/fullchain.pem"; key="$COPY_BASE/$domain/privkey.pem"
    copied[$domain]=1
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || continue
    # One pair: the certificate's public key is the key's.
    [[ "$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null | sha256sum)" == "$(openssl pkey -in "$key" -pubout 2>/dev/null | sha256sum)" ]] || continue
    for name in "mail.$domain" "$domain"; do
        [[ -z "${seen[$name]:-}" ]] || continue
        openssl x509 -in "$cert" -noout -checkhost "$name" 2>/dev/null | grep -q "does match" || continue
        seen[$name]=1
        printf '%s %s %s\n' "$name" "$key" "$cert" >>"$map_new"
        printf 'local_name %s {\n  ssl_cert = <%s\n  ssl_key = <%s\n}\n' "$name" "$cert" "$key" >>"$dove_new"
        served=$((served + 1))
    done
    fingerprint+="$domain $(sha256sum "$cert" "$key" | cut -c1-64 | tr '\n' ' ')"$'\n'
done
touch "$map_new"
# Copies of domains no longer fed are removed.
for d in "$COPY_BASE"/*; do
    [[ -d "$d" && ! -L "$d" ]] || continue
    [[ -n "${copied[${d##*/}]:-}" ]] || rm -rf -- "$d"
done
fingerprint+="$(sha256sum "$map_new" "$dove_new" | cut -c1-64 | tr '\n' ' ')"
new_state=$(printf '%s' "$fingerprint" | sha256sum | cut -c1-64)

if [[ -f "$STATE" && "$(cat "$STATE")" == "$new_state" && -f "$MAP.db" && -f "$DOVE" ]] \
    && grep -qxF "$DOVE_INCLUDE" "$DOVE_MAIN" \
    && [[ "$(postconf -h tls_server_sni_maps)" == "hash:$MAP" ]]; then
    echo "unchanged $served"
    exit 0
fi

# Dovecot first: a config it rejects must never be left in place. Servers
# installed before this helper have no include line in dovecot.conf.
if ! grep -qxF "$DOVE_INCLUDE" "$DOVE_MAIN"; then
    printf '\n# Per-domain certificates for mail.<domain> (written by mail-sni.sh)\n%s\n' "$DOVE_INCLUDE" >>"$DOVE_MAIN"
fi
old_dove=""
if [[ -f "$DOVE" ]]; then old_dove=$(mktemp); cp -p "$DOVE" "$old_dove"; fi
install -o root -g root -m 0644 "$dove_new" "$DOVE"
if ! doveconf -n >/dev/null 2>&1; then
    if [[ -n "$old_dove" ]]; then mv -f "$old_dove" "$DOVE"; else rm -f "$DOVE"; fi
    echo "dovecot rejected the generated SNI config; left unchanged" >&2
    exit 1
fi
if [[ -n "$old_dove" ]]; then rm -f "$old_dove"; fi

install -o root -g root -m 0600 "$map_new" "$MAP.new"
postmap -F "hash:$MAP.new"
chmod 0600 "$MAP.new.db"
mv -f "$MAP.new.db" "$MAP.db"
mv -f "$MAP.new" "$MAP"
if [[ "$(postconf -h tls_server_sni_maps)" != "hash:$MAP" ]]; then
    postconf -e "tls_server_sni_maps=hash:$MAP"
fi

postfix reload >/dev/null 2>&1 || true
systemctl reload dovecot >/dev/null 2>&1 || true
install -d -m 0755 "$(dirname "$STATE")"
printf '%s' "$new_state" >"$STATE"
echo "updated $served"
AMIRA_MAIL_SNI_EOF
}

# The AI Security Guard's read-only investigator (Solo Full): the same amira-solo binary started as
# `amira-solo guard-worker` by its own unit, as the unprivileged
# `amira-guard` user (no shell, no home, no sudo, not in amira-hosting), with
# a scoped token it shares with the panel (amira:amira-guard 0640) and
# outbound traffic limited by guard-worker-net.sh (loopback, DNS, 443). It
# idles until the owner switches the AI on (and a Community binary refuses
# the subcommand, so the unit just restarts quietly there).
install_amira_solo_guard_worker() {
    if ! id -u amira-guard >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin amira-guard || return 1
    fi
    # The folder and token are root's (the panel and the worker only read
    # the token, as members of amira-guard). A folder of an older release
    # that is not root's (or a link in its place) is replaced and the token
    # made anew.
    local gdir=/opt/amira-solo/guard tok
    if [[ -L "$gdir" ]] || { [[ -e "$gdir" ]] && [[ "$(stat -c %u "$gdir")" != 0 ]]; }; then
        rm -rf --one-file-system -- "$gdir"
    fi
    install -d -o root -g amira-guard -m 0750 "$gdir"
    usermod -aG amira-guard amira 2>/dev/null || true
    tok="$gdir/worker.token"
    if [[ -L "$tok" ]] || ! [[ -f "$tok" && -s "$tok" ]]; then
        rm -f -- "$tok"
        (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$tok.new")
        mv -f -- "$tok.new" "$tok"
    fi
    chown -h root:amira-guard -- "$tok"
    chmod 0640 -- "$tok"
    # The worker runs the panel binary, so it must be able to enter /opt/amira-solo
    # even where the owner tightened the folder to 0750 (the worker would
    # fail with 203/EXEC "Permission denied").
    # One ACL entry (enter only); without ACL support, the standard 0751.
    setfacl -m u:amira-guard:--x /opt/amira-solo 2>/dev/null || chmod o+x /opt/amira-solo
    local port=3080 conf=/opt/amira-solo/config/solo.toml
    if [[ -f "$conf" && ! -L "$conf" ]]; then
        local p
        # Read as the panel user, whose file it is.
        p="$(runuser -u "${AMIRA_USER:-amira}" -- timeout 5 cat -- "$conf" 2>/dev/null \
            | awk -F= '/^\[server\]/{s=1;next} /^\[/{s=0} s && $1 ~ /^[[:space:]]*port[[:space:]]*$/ {gsub(/[^0-9]/,"",$2); print $2; exit}')"
        [[ "$p" =~ ^[0-9]{2,5}$ ]] && port="$p"
    fi
    local unit=/etc/systemd/system/amira-solo-guard-worker.service
    cat > "${unit}.tmp" <<UNIT
[Unit]
Description=Amira Solo AI Security Guard worker (read-only AI investigator, Solo Full)
After=network-online.target amira-solo.service
Wants=network-online.target

[Service]
Type=simple
User=amira-guard
Group=amira-guard
ExecStartPre=+/usr/local/lib/amira-solo/guard-worker-net.sh
ExecStart=/opt/amira-solo/bin/amira-solo guard-worker
Environment=AMIRA_GUARD_API=http://127.0.0.1:${port}
Environment=AMIRA_GUARD_TOKEN_FILE=/opt/amira-solo/guard/worker.token
Restart=always
RestartSec=30
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
InaccessiblePaths=-/opt/amira-solo/config -/var/lib/amira-solo -/var/log/amira-solo -/opt/amira-solo/backups
ReadOnlyPaths=/opt/amira-solo/guard
MemoryMax=256M
TasksMax=64
SyslogIdentifier=amira-solo-guard-worker

[Install]
WantedBy=multi-user.target
UNIT
    mv -f "${unit}.tmp" "$unit"
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
        if [[ -x /opt/amira-solo/bin/amira-solo ]]; then
            systemctl enable amira-solo-guard-worker.service >/dev/null 2>&1 || true
            systemctl restart amira-solo-guard-worker.service >/dev/null 2>&1 \
                || log_warn "amira-solo-guard-worker did not start (journalctl -u amira-solo-guard-worker)"
        fi
    fi
}
