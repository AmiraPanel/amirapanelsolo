#!/bin/bash -p
# Amira Solo — run the web server switch (Nginx <-> MiraServe) for the panel.
#
# Installed as /usr/local/sbin/amira-solo-switch-webserver-job (root:root
# 0755) by installer/solo/lib/sudoers.sh (install_amira_sudoers, run by the
# installer and by every upgrade). The panel (services::webserver_switch,
# the Web Server page and the web_server_switch MCP tool) may run exactly:
#
#   sudo -n /usr/local/sbin/amira-solo-switch-webserver-job start nginx
#   sudo -n /usr/local/sbin/amira-solo-switch-webserver-job start miraserve
#
# The switch (installer/solo/switch-webserver.sh, run through its launcher
# /usr/local/sbin/amira-solo-switch-webserver) RESTARTS the panel in its cut
# over, so it cannot run inside amira-solo.service. `start` checks what it
# can at once, writes the job's state and hands the switch to a transient
# systemd unit (amira-webserver-switch.service), then returns:
#
#   start <nginx|miraserve>   the only form sudo allows. Refused (exit 3, one
#                             line on standard error) while a switch, its job
#                             or a panel upgrade runs, after an interrupted
#                             upgrade, when the target already is the web
#                             server, or when the switch command (or, for
#                             MiraServe, its binary) is not installed.
#   run <nginx|miraserve>     only inside that unit (its InvocationID): runs
#                             the switch, its output into the log, and
#                             records how it ended.
#
# State, in /var/lib/amira-solo-switch (root:amira 0750; files root:amira
# 0640, always written as a new file renamed into place, never through a
# link). The panel only reads it:
#   status.json    {target, from, state, exit_code, started_at, finished_at,
#                   message}; state: running | switched | rolled_back |
#                   needs_attention | refused
#   last.log       the switch's output (colours removed, anything that looks
#                  like a password or a key redacted when the run ends)
#   previous.log   the log of the run before
#
# AMIRA_SWITCH_ACCEPT_LOSS is never passed: when the switch refuses because
# something a site uses would stop working, the refusal (with the list) is
# what the panel shows. No variable of the caller reaches the switch: sudo
# resets the environment, systemd-run starts the unit with its own.
#
# Exit codes: 0 started (start) / recorded (run); 1 the unit could not be
# started; 3 refused, nothing was changed; 64 usage.
#
# scripts/switch-webserver-job-test.sh runs this file in a root of its own
# against a stand-in switch; it reads no variable of a test.

set -u
cd / || exit 3
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset BASH_ENV ENV CDPATH GLOBIGNORE PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT \
    PERL5LIB PERL5OPT PERLLIB RUBYLIB RUBYOPT NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT \
    AMIRA_SWITCH_ACCEPT_LOSS AMIRA_MIRASERVE_BIN AMIRA_SWITCH_LIB_ONLY
IFS=$' \t\n'
umask 027

SELF="/usr/local/sbin/amira-solo-switch-webserver-job"
JOB_UNIT="amira-webserver-switch"
STATE_DIR="/var/lib/amira-solo-switch"
SWITCH_CMD="/usr/local/sbin/amira-solo-switch-webserver"
SWITCH_LIB="/usr/local/lib/amira-solo/switch/lib"
# The same paths as installer/solo/switch-webserver.sh, upgrade.sh and
# services::webserver (SWITCH_LOCK, UPGRADE_LOCK, UPGRADE_FENCE).
LOCK_DIR="/run/amira-solo-locks"
SWITCH_LOCK="${LOCK_DIR}/switch.lock"
UPGRADE_LOCK="${LOCK_DIR}/upgrade.lock"
UPGRADE_FENCE="/var/lib/amira-solo-upgrade/uncommitted"
UPGRADE_JOURNAL="/var/lib/amira-solo/upgrade.journal"
SOLO_TOML="/opt/amira-solo/config/solo.toml"
MIRASERVE_BIN="/usr/local/bin/miraserve"

usage() { echo "usage: amira-solo-switch-webserver-job start nginx|miraserve" >&2; exit 64; }
refuse() { echo "REFUSED: $*" >&2; exit 3; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
panel_group() { getent group amira >/dev/null 2>&1 && echo amira || echo root; }

# The file operations, in Python: every file in the state folder is written
# as a new file (O_EXCL, no link followed) and renamed into place; the log is
# cleaned (colours, secrets) the same way services::webserver_switch cleans
# what it reads.
read -r -d '' JOB_PY <<'PY'
import grp, json, os, re, stat, sys

verb, state_dir, group = sys.argv[1], sys.argv[2], sys.argv[3]
args = sys.argv[4:]
try:
    gid = grp.getgrnam(group).gr_gid
except KeyError:
    gid = 0

def dir_fd():
    fd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if st.st_uid != 0 or (st.st_mode & 0o022):
        sys.exit(f"{state_dir} is not root's or is writable by others")
    return fd

def own(fd):
    try:
        os.fchown(fd, 0, gid)
    except OSError:
        os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o640)

def replace(dfd, name, data):
    tmp = f".{name}.{os.getpid()}.tmp"
    try:
        os.unlink(tmp, dir_fd=dfd)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        own(fd)
        # The whole of it (one os.write may write less).
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)

def read(dfd, name, limit=8 << 20, tail=False):
    # tail: the LAST `limit` bytes, from a line start (the end of a long
    # log is where the result is).
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except (FileNotFoundError, OSError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        cut = tail and st.st_size > limit
        if cut:
            os.lseek(fd, st.st_size - limit, os.SEEK_SET)
        out = b""
        while len(out) < limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            out += chunk
        if cut:
            out = b"[the start of this log was cut]\n" + out[out.find(b"\n") + 1:]
        return out
    finally:
        os.close(fd)

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
SECRET = re.compile(r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|authorization)\b(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
TAG = re.compile(r"^\[(INFO|WARN|ERROR|STEP|OK)\]\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+)?")

def clean(text):
    out, in_key = [], False
    for line in text.split("\n"):
        line = CTRL.sub("", ANSI.sub("", line))
        if in_key:
            if PEM_END.search(line):
                in_key = False
            continue
        if PEM_BEGIN.search(line):
            out.append("[a private key was removed from the log]")
            in_key = not PEM_END.search(line)
            continue
        out.append(SECRET.sub(lambda m: m.group(1) + m.group(2) + "[redacted]", line))
    return "\n".join(out)

dfd = dir_fd()
if verb == "status":
    # status <target> <from> <state> <exit_code|-> <started_at|-> <finished_at|-> <message>
    target, frm, state, code, started, finished, message = args
    doc = {
        "target": target,
        "from": frm or None,
        "state": state,
        "exit_code": None if code == "-" else int(code),
        "started_at": None if started == "-" else started,
        "finished_at": None if finished == "-" else finished,
        "message": message[:2000] or None,
    }
    replace(dfd, "status.json", (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode())
elif verb == "field":
    # field <name>: one value of status.json ("" when there is none)
    raw = read(dfd, "status.json")
    try:
        value = json.loads(raw)[args[0]] if raw else ""
    except (ValueError, KeyError, TypeError):
        value = ""
    print("" if value is None else value)
elif verb == "new-log":
    # The last log becomes the previous one; a new, empty log.
    if read(dfd, "last.log", 1) is not None:
        os.rename("last.log", "previous.log", src_dir_fd=dfd, dst_dir_fd=dfd)
        fd = os.open("previous.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
        try:
            own(fd)
        finally:
            os.close(fd)
    else:
        try:
            os.unlink("last.log", dir_fd=dfd)
        except FileNotFoundError:
            pass
    replace(dfd, "last.log", (" ".join(args) + "\n").encode() if args else b"")
elif verb == "append":
    raw = read(dfd, "last.log", tail=True) or b""
    replace(dfd, "last.log", raw + (" ".join(args) + "\n").encode())
elif verb == "finish-log":
    # The log cleaned in place; prints the run's last line (its summary).
    raw = read(dfd, "last.log", tail=True) or b""
    text = clean(raw.decode("utf-8", "replace"))
    replace(dfd, "last.log", text.encode())
    last = ""
    for line in text.split("\n"):
        if line.strip():
            last = line.strip()
    print(TAG.sub("", last)[:2000])
else:
    sys.exit(f"unknown verb {verb}")
PY

jobpy() { /usr/bin/python3 -I -c "$JOB_PY" "$1" "$STATE_DIR" "$(panel_group)" "${@:2}"; }

# unsafe <path>: why a file root would run could be changed by another user
# (the same test as the switch's launcher); nothing when it is safe.
unsafe() {
    local p="$1" owner mode
    if [[ -L "$p" ]]; then echo "$p: a symbolic link"; return 0; fi
    while :; do
        read -r owner mode < <(stat -c '%u %a' -- "$p" 2>/dev/null) || { echo "$p: missing"; return 0; }
        if [[ "$owner" != 0 ]]; then echo "$p: owned by uid $owner, not root"; return 0; fi
        if (( (8#$mode & 8#022) != 0 )); then echo "$p: writable by group or others (mode $mode)"; return 0; fi
        [[ "$p" == "/" ]] && return 1
        p="$(dirname -- "$p")"
    done
}

# The state folder: root:amira 0750, never a link.
state_dir() {
    if [[ -L "$STATE_DIR" ]] || { [[ -e "$STATE_DIR" ]] && [[ ! -d "$STATE_DIR" ]]; }; then
        rm -f -- "$STATE_DIR" || return 1
    fi
    install -d -m 0750 "$STATE_DIR" || return 1
    { chown root:"$(panel_group)" "$STATE_DIR" 2>/dev/null || chown root:root "$STATE_DIR"; } && chmod 0750 "$STATE_DIR"
}

# lock_held <file>: somebody holds the flock (a file nobody holds does not count).
lock_held() {
    [[ -e "$1" ]] || return 1
    [[ -f "$1" && ! -L "$1" ]] || return 0
    flock -n -s -E 75 "$1" true 2>/dev/null
    [[ $? -ne 0 ]]
}

unit_busy() {
    case "$(systemctl is-active "${JOB_UNIT}.service" 2>/dev/null | head -n 1)" in
        active | activating | deactivating | reloading | refreshing) return 0 ;;
        *) return 1 ;;
    esac
}

# The web server solo.toml names: [web] server = "miraserve", else Nginx.
# Read with the switch's own safe-fs.py (no link followed, no FIFO opened).
current_server() {
    local why
    if why="$(unsafe "${SWITCH_LIB}/safe-fs.py")"; then
        echo "the switch's file helper is not safe to run ($why)" >&2
        return 1
    fi
    /usr/bin/python3 -I "${SWITCH_LIB}/safe-fs.py" read "$SOLO_TOML" - - 2>/dev/null | /usr/bin/python3 -I -c '
import re, sys
section, server = "", "nginx"
for line in sys.stdin.read().splitlines():
    head = re.match(r"^\s*\[([^\]]+)\]", line)
    if head:
        section = head.group(1).strip()
    elif section == "web" and re.match(r"^\s*server\s*=\s*\"miraserve\"", line):
        server = "miraserve"
print(server)
'
    [[ "${PIPESTATUS[0]}" -eq 0 ]]
}

cmd_start() {
    local target="$1" from why
    [[ "$(id -u)" -eq 0 ]] || refuse "this command must run as root"
    state_dir || refuse "the state folder ${STATE_DIR} could not be made"
    # One start at a time: the lock is held until this command returns.
    exec 8>>"${STATE_DIR}/.start.lock" || refuse "the start lock could not be opened"
    flock -n 8 || refuse "another switch is being started"
    unit_busy && refuse "a web server switch is already running"
    lock_held "$SWITCH_LOCK" && refuse "a web server switch is already running (it holds ${SWITCH_LOCK})"
    lock_held "$UPGRADE_LOCK" && refuse "a panel upgrade is running; switch when it has finished"
    [[ -e "$UPGRADE_FENCE" ]] && refuse "a panel upgrade is running or was interrupted; it must finish first (sudo amira-solo-upgrade)"
    [[ -e "$UPGRADE_JOURNAL" ]] && refuse "an interrupted panel upgrade must be recovered first (sudo amira-solo-upgrade)"
    if why="$(unsafe "$SWITCH_CMD")"; then
        refuse "the switch command is not installed or not safe to run (${why}). Run the Amira Solo upgrade once over SSH: sudo amira-solo-upgrade"
    fi
    if [[ "$target" == "miraserve" ]] && ! [[ -f "$MIRASERVE_BIN" && -x "$MIRASERVE_BIN" && ! -L "$MIRASERVE_BIN" ]]; then
        refuse "this server has no MiraServe program (${MIRASERVE_BIN}): the Amira Solo release it was installed or upgraded from was built without MiraServe. Switching to MiraServe needs a release that includes it"
    fi
    # Root starts it: the same test as for the switch command.
    if [[ "$target" == "miraserve" ]] && why="$(unsafe "$MIRASERVE_BIN")"; then
        refuse "the MiraServe program is not safe to run (${why}). Run the Amira Solo upgrade once over SSH: sudo amira-solo-upgrade"
    fi
    from="$(current_server)" || refuse "the panel's configuration (${SOLO_TOML}) could not be read"
    [[ "$from" == "$target" ]] && refuse "the web server already is ${target}; nothing to do"

    local started
    started="$(now)"
    jobpy new-log "== Web server switch ${from} -> ${target}, started from the panel at ${started} ==" \
        || refuse "the log in ${STATE_DIR} could not be written"
    jobpy status "$target" "$from" running - "$started" - "Starting the switch to ${target}" \
        || refuse "the state in ${STATE_DIR} could not be written"
    systemctl reset-failed "${JOB_UNIT}.service" >/dev/null 2>&1 || true
    local out
    if ! out="$(systemd-run --unit="$JOB_UNIT" --collect --quiet --service-type=exec \
        --description="Amira Solo: switch the web server to ${target}" \
        --property=KillMode=mixed --property=TimeoutStopSec=30min \
        --setenv=HOME=/root --working-directory=/ \
        "$SELF" run "$target" 2>&1)"; then
        jobpy append "The switch job could not be started: ${out}" || true
        jobpy status "$target" "$from" refused - "$started" "$(now)" "The switch job could not be started: ${out}" || true
        echo "the switch job could not be started: ${out}" >&2
        exit 1
    fi
    echo "started: ${from} -> ${target} (unit ${JOB_UNIT}.service, state in ${STATE_DIR})"
    exit 0
}

cmd_run() {
    local target="$1" from started rc r2 child message state why
    [[ "$(id -u)" -eq 0 ]] || refuse "this command must run as root"
    # Only systemd starts this, in the unit `start` made: its InvocationID.
    [[ -n "${INVOCATION_ID:-}" && "$(systemctl show --property=InvocationID --value "${JOB_UNIT}.service" 2>/dev/null)" == "$INVOCATION_ID" ]] \
        || refuse "'run' is only started by '$SELF start' (inside ${JOB_UNIT}.service)"
    [[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]] || refuse "no state folder ${STATE_DIR}"
    [[ "$(jobpy field state)" == "running" && "$(jobpy field target)" == "$target" ]] \
        || refuse "the job's state does not say a switch to ${target} was started"
    from="$(jobpy field from)"; started="$(jobpy field started_at)"
    if why="$(unsafe "$SWITCH_CMD")"; then
        jobpy append "REFUSED: the switch command is not safe to run (${why})"
        jobpy status "$target" "$from" refused 3 "$started" "$(now)" "The switch command is not safe to run (${why})"
        exit 0
    fi
    if [[ "$target" == "miraserve" ]] && why="$(unsafe "$MIRASERVE_BIN")"; then
        jobpy append "REFUSED: the MiraServe program is not safe to run (${why})"
        jobpy status "$target" "$from" refused 3 "$started" "$(now)" "The MiraServe program is not safe to run (${why})"
        exit 0
    fi
    # The log was made by `start` (a plain root file in root's folder).
    [[ -f "${STATE_DIR}/last.log" && ! -L "${STATE_DIR}/last.log" ]] || jobpy new-log "== Web server switch ${from} -> ${target} =="
    # A stop of the unit (KillMode=mixed: only this shell is signalled) is
    # passed to the switch, which rolls back; its result is still recorded.
    "$SWITCH_CMD" "$target" >> "${STATE_DIR}/last.log" 2>&1 < /dev/null &
    child=$!
    trap 'kill -TERM "$child" 2>/dev/null' TERM INT HUP
    # `wait` returns early (above 128) when a trapped signal arrives: wait
    # again while the switch still runs; a status that came in meanwhile is
    # still there for one more `wait`.
    while :; do
        wait "$child"; rc=$?
        kill -0 "$child" 2>/dev/null || break
    done
    if (( rc > 128 )); then
        wait "$child"; r2=$?
        [[ "$r2" -ne 127 ]] && rc="$r2"
    fi
    trap - TERM INT HUP
    # The switch writes through a tee of its own: let it drain.
    sleep 2
    case "$rc" in
        0) state=switched ;;
        1) state=rolled_back ;;
        3 | 64) state=refused ;;
        *) state=needs_attention ;;
    esac
    message="$(jobpy finish-log)" || message=""
    [[ -n "$message" ]] || message="The switch ended with exit code ${rc}."
    jobpy status "$target" "$from" "$state" "$rc" "$started" "$(now)" "$message"
    exit 0
}

[[ $# -eq 2 ]] || usage
case "$2" in nginx | miraserve) ;; *) usage ;; esac
case "$1" in
    start) cmd_start "$2" ;;
    run) cmd_run "$2" ;;
    *) usage ;;
esac
