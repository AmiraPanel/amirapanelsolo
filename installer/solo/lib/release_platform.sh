# Amira Solo — which systems a release package runs on (sourced; functions
# only, no side effects). Used by install.sh, bootstrap.sh's copy of the OS
# rule, build-release.sh and upgrade.sh; tested by
# scripts/solo-release-platform-test.sh.
#
# The release programs (bin/amira-solo, miraserve/miraserve) are built on
# Ubuntu 24.04 and need its glibc (2.39): on Ubuntu 22.04 (glibc 2.35) they
# do not start ("version `GLIBC_2.38' not found", 1.30.0 check). So the
# prebuilt package supports Ubuntu 24.04 only. (A from-source install on
# 22.04 is not known to build and run either: it is refused too.)

# The newest glibc a release program may need. build-release.sh refuses a
# package whose programs need more (a toolchain change must not raise it
# silently); install.sh and upgrade.sh compare it with the system's.
SOLO_MAX_GLIBC="2.39"

# solo_os_supported <ID> <VERSION_ID> <PRETTY_NAME>: 0 when Amira Solo may be
# installed on this system; otherwise prints why and returns 1. Pure.
solo_os_supported() {
    local id="$1" version="$2" pretty="${3:-$1 $2}"
    if [[ "$id" != "ubuntu" ]]; then
        echo "Amira Solo needs Ubuntu 24.04 LTS. Detected: ${pretty}"
        return 1
    fi
    case "$version" in
        24.04) return 0 ;;
        22.04)
            echo "Ubuntu 22.04 is not supported: this release's programs (the panel and MiraServe) need Ubuntu 24.04 LTS (glibc ${SOLO_MAX_GLIBC}). Install on Ubuntu 24.04 LTS."
            return 1
            ;;
        *)
            echo "Amira Solo needs Ubuntu 24.04 LTS. Detected: ${pretty}"
            return 1
            ;;
    esac
}

# solo_glibc_needed: the newest GLIBC_x.y symbol version in `objdump -T`
# output on stdin (empty when none). Pure.
solo_glibc_needed() {
    grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -V | tail -n 1
}

# solo_version_le <a> <b>: 0 when version a <= b. Pure.
solo_version_le() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$1" ]]
}

# solo_system_glibc: this system's glibc version (e.g. 2.39), or empty.
solo_system_glibc() {
    getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}'
}

# solo_program_runs <binary> <expected first word>: 0 when the program
# starts and answers `--version` (`version` for miraserve) with a line that
# begins with that word; otherwise prints why and returns 1. Run before a
# new program replaces a working one.
#
# Root never executes the file where it lies: <binary> may sit in a folder
# someone else can write (an install unpacked in /tmp, a --local build
# tree), and what is checked must be what runs. Its bytes are copied into a
# new root-only (0700) folder and that copy
# runs, with that folder as working directory. The test-harness fallback
# (`bash <script>`) is behind AMIRA_TEST_SCRIPT_PROGRAMS=1 and works only in
# a user namespace that is not the host's (solo_in_test_userns).
solo_program_runs() {
    local bin="$1" word="$2" out arg="--version" priv copy
    [[ "$word" == "miraserve" ]] && arg="version"
    # Readable is enough: only the copy below runs (a file on a noexec
    # mount, such as /tmp, is never executable where it lies).
    if [[ ! -f "$bin" || ! -r "$bin" ]]; then
        echo "$bin is missing or cannot be read"
        return 1
    fi
    # /root when root (/run is noexec on Ubuntu, /tmp may be); else TMPDIR.
    priv=""
    [[ $EUID -eq 0 && -d /root && ! -L /root ]] && priv="$(mktemp -d /root/.amira-probe.XXXXXX 2>/dev/null)"
    [[ -n "$priv" ]] || priv="$(mktemp -d "${TMPDIR:-/tmp}/amira-probe.XXXXXX")" || { echo "no private folder to try $bin in"; return 1; }
    chmod 0700 "$priv"
    copy="$priv/${bin##*/}"
    if ! cat -- "$bin" > "$copy" 2>/dev/null || ! chmod 0700 "$copy"; then
        rm -rf "$priv"
        echo "$bin cannot be read"
        return 1
    fi
    local rc=0
    out="$(cd "$priv" && timeout 10 "$copy" "$arg" 2>&1 < /dev/null)" || rc=$?
    # Test harnesses only: their stand-ins are scripts, and inside the user
    # namespace they run in (Ubuntu's AppArmor rule for unprivileged bwrap)
    # a script cannot be executed directly. Asked through bash instead, and
    # only when the harness switch is set AND this is not the host's own
    # user namespace, which an installed script run as root never is.
    if (( rc == 126 )) && [[ "${AMIRA_TEST_SCRIPT_PROGRAMS:-}" == 1 ]] && solo_in_test_userns \
        && [[ "$(head -c 2 "$copy" 2>/dev/null)" == "#!" ]]; then
        rc=0
        out="$(cd "$priv" && timeout 10 bash "$copy" "$arg" 2>&1 < /dev/null)" || rc=$?
    fi
    rm -rf "$priv"
    if (( rc != 0 )); then
        echo "$bin does not start on this system: $(printf '%s' "$out" | head -n 2 | tr '\n' ' ')"
        return 1
    fi
    if [[ "$(printf '%s\n' "$out" | head -n 1 | awk '{print $1}')" != "$word" ]]; then
        echo "$bin answered '$(printf '%s' "$out" | head -n 1)' to $arg, not '$word <version>'"
        return 1
    fi
    return 0
}

# solo_program_exec_as <user> <seconds> <binary> <argument...>: run a copy of
# <binary> as <user>, bounded by <seconds>, and print what it prints; its
# exit status is returned (125: it could not be started here). The copy lies
# in a new folder of the dedicated staging parent SOLO_RUN_PARENT, which
# must be root-owned, a real directory, not group/other-writable and
# traversable by everyone (no folder the panel's user can write is ever
# used: never /tmp, which may be noexec, never the panel's home); the
# folder is removed on every path, an interruption included.
SOLO_RUN_PARENT="${SOLO_RUN_PARENT:-/var/lib/amira-solo-run}"

# solo_staging_folder_safe <folder>: 0 when <folder> is a real directory (no
# link), owned by root, not writable by group or others, and traversable by
# others. The same rule for / and every folder below it: the owner's own bits
# and the sticky / setgid bits do not matter (/ is 0555 in containers and
# on hardened installs, 0751 or 0711 elsewhere). An ACL counts through the
# mask: one that lets a group or a named user write shows as group write.
solo_staging_folder_safe() {
    local d="$1" owner mode
    owner="$(stat -c '%u' -- "$d" 2>/dev/null)"; mode="$(stat -c '%a' -- "$d" 2>/dev/null)"
    if [[ -L "$d" || ! -d "$d" || "$owner" != 0 || -z "$mode" ]] || (( 8#$mode & 8#022 )) || ! (( 8#$mode & 8#001 )); then
        echo "${d} is not a safe folder for staging (owner ${owner:-?}, mode ${mode:-?})" >&2
        return 1
    fi
    return 0
}

solo_program_exec_as() {
    local user="$1" secs="$2" bin="$3"
    shift 3
    # Every folder from / down to the parent: the same rule. An existing
    # parent is checked as it is (never repaired first); a missing one is
    # created only below safe folders.
    local d="" part
    [[ "$SOLO_RUN_PARENT" == /?* ]] || { echo "${SOLO_RUN_PARENT} is not an absolute path" >&2; return 125; }
    solo_staging_folder_safe / || return 125
    for part in ${SOLO_RUN_PARENT//\// }; do
        d="$d/$part"
        [[ -e "$d" || -L "$d" ]] || break
        solo_staging_folder_safe "$d" || return 125
    done
    if [[ ! -e "$SOLO_RUN_PARENT" ]] && ! mkdir -m 0755 "$SOLO_RUN_PARENT" 2>/dev/null; then
        echo "${SOLO_RUN_PARENT} cannot be created" >&2
        return 125
    fi
    solo_staging_folder_safe "$SOLO_RUN_PARENT" || return 125
    # A subshell: its trap removes the copy whatever ends it.
    (
        priv="$(mktemp -d "$SOLO_RUN_PARENT/run.XXXXXX")" || { echo "no folder to run ${bin##*/} in" >&2; exit 125; }
        trap 'rm -rf -- "$priv"' EXIT
        trap 'exit 130' INT TERM HUP
        copy="$priv/${bin##*/}"
        if ! chmod 0755 "$priv" || ! cat -- "$bin" > "$copy" 2>/dev/null || ! chmod 0755 "$copy"; then
            echo "$bin cannot be read" >&2
            exit 125
        fi
        cd "$priv" || exit 125
        rc=0
        runuser -u "$user" -- timeout "$secs" "$copy" "$@" < /dev/null || rc=$?
        # Test harnesses only, as in solo_program_runs: a stand-in script is
        # asked through bash when the switch is set inside a test user
        # namespace (never the host's own).
        if (( rc == 126 )) && [[ "${AMIRA_TEST_SCRIPT_PROGRAMS:-}" == 1 ]] && solo_in_test_userns \
            && [[ "$(head -c 2 "$copy" 2>/dev/null)" == "#!" ]]; then
            rc=0
            runuser -u "$user" -- timeout "$secs" bash "$copy" "$@" < /dev/null || rc=$?
        fi
        exit "$rc"
    )
}

# solo_in_test_userns: 0 inside a user namespace other than the host's own
# (uid 0 there is not uid 0 of the host). Used only to gate test switches.
solo_in_test_userns() {
    local inside outside count
    read -r inside outside count < /proc/self/uid_map 2>/dev/null || return 1
    [[ "$inside $outside $count" != "0 0 4294967295" ]]
}
