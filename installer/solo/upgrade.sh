#!/usr/bin/env bash
# Amira Solo — Upgrade Script
# Downloads and installs a newer version of Amira Solo.
#
# Usage:
#   ./upgrade.sh                     # Upgrade to latest version
#   ./upgrade.sh --version 1.2.0     # Upgrade to a specific version
#   ./upgrade.sh --check-only        # Only check for updates, don't install
#   ./upgrade.sh --local             # Upgrade from local project build (dev mode)
#
# The script:
#   1. Queries the release API for the target version (or builds locally)
#   2. Downloads the release archive (or uses local build)
#   3. Verifies SHA-256 checksum (remote only)
#   4. Stops the panel service
#   5. Backs up current binary and frontend
#   6. Extracts/deploys new files
#   6b. Regenerates /etc/sudoers.d/amira-solo + /usr/local/lib/amira-solo helpers
#   6b2. Repairs hotlink snippets Nginx refused (1.28.4); PHP temporary files
#       private per account (pools: no /tmp, own tmp folder; php-fpm -t + reload)
#   6c. Removes phpMyAdmin (replaced by the built-in database client)
#   6d. Cloudflare Tunnel: cloudflared to the pinned version (only where installed)
#   6e. Security tooling: ModSecurity WAF + OWASP CRS, Lynis, rkhunter, chkrootkit
#   6f. Amira Webmail, mail side: solo.toml [webmail], Dovecot master user,
#       trusted login source, fail2ban jail
#   6g. PostgreSQL user cluster: Docker apps reach it at 172.17.0.1:5433; PostGIS packages
#   6h. Mail abuse protection: fail2ban jails on the real mail logs (started
#       and checked), Unbound for spam blocklists, Dovecot log rotation, spam → Junk
#   7. Runs database migrations
#   8. Restarts service
#   9. Verifies health check
#   9b. Amira Webmail: webmail.<apex> server block → the panel; Roundcube's
#       address books imported, Roundcube backed up and removed
#   10. Rolls back on failure

set -euo pipefail

# ─── Configuration ──────────────────────────────────────────────────────

AMIRA_HOME="/opt/amira-solo"
SERVICE_NAME="amira-solo"

# The AI Security Guard worker (Solo Full) is the same binary run as
# `amira-solo guard-worker` by its own unit (refreshed with the sudoers step):
# restart it with the panel so it runs the new binary.
restart_guard_worker() {
    if [[ -f /etc/systemd/system/amira-solo-guard-worker.service ]]; then
        systemctl enable amira-solo-guard-worker >/dev/null 2>&1 || true
        systemctl restart amira-solo-guard-worker >/dev/null 2>&1 \
            || warn "amira-solo-guard-worker did not start (non-fatal; journalctl -u amira-solo-guard-worker)"
    fi
}
# The panel's own HTTP port (127.0.0.1, [server] port in solo.toml). 3080 is
# nginx's TLS listener in front of it, so a plain-HTTP health check there
# fails.
# Root's file operations in the panel user's folders (config, data, ssl)
# never follow a link:
# lib/safe-fs.py of this release, or of the installed switch command.
# Piped to bash (`curl ... | sudo bash`) there is no script file: BASH_SOURCE
# is unset and no folder of "this script" exists. Nothing is sourced from
# the caller's working directory; CDPATH is never consulted.
UPGRADE_SELF="${BASH_SOURCE[0]:-}"
if [[ -n "$UPGRADE_SELF" && -f "$UPGRADE_SELF" ]]; then
    UPGRADE_DIR="$(CDPATH='' cd -- "$(dirname -- "$UPGRADE_SELF")" && pwd)" || UPGRADE_DIR=/nonexistent
else
    UPGRADE_DIR=/nonexistent
fi
safe_fs() {
    local f
    for f in "${UPGRADE_DIR}/lib/safe-fs.py" "${EXTRACT_DIR:-/nonexistent}/installer/lib/safe-fs.py" \
        /usr/local/lib/amira-solo/switch/lib/safe-fs.py; do
        if [[ -f "$f" && ! -L "$f" && "$(stat -c %u -- "$f")" == 0 ]]; then
            /usr/bin/python3 -I "$f" "$@"
            return
        fi
    done
    echo "safe-fs.py not found" >&2
    return 1
}
safe_mkdirs() {
    local owner="$1" mode="$2" d; shift 2
    for d in "$@"; do safe_fs mkdir "$d" "$owner" "$mode" || return 1; done
}
# solo.toml, read without following a link (a FIFO there must not hang root).
read_solo_toml() {
    safe_fs read /opt/amira-solo/config/solo.toml - - 2>/dev/null && return 0
    # Without safe-fs (a 1.28.x server handing over before the release is
    # unpacked) never root's own read: the panel user's, whose file it is,
    # so the read has exactly that user's access.
    id amira >/dev/null 2>&1 || return 1
    (cd / && runuser -u amira -- timeout 5 cat -- /opt/amira-solo/config/solo.toml 2>/dev/null)
}
PANEL_PORT=$(read_solo_toml | awk '/^\[server\]/{f=1;next} /^\[/{f=0} f && /^port[[:space:]]*=/{gsub(/[^0-9]/,"",$0); print; exit}')
PANEL_PORT="${PANEL_PORT:-3090}"
# Releases are static files published by scripts/publish-solo-release.sh:
#   <base>/latest/VERSION, <base>/v<X.Y.Z>/amira-solo-release.tar.gz(.sha256)
# (releases.amirapanel.com, used before 1.7.0, never existed.)
DOWNLOADS_BASE="${AMIRA_SOLO_DOWNLOADS:-https://amirapanel.com/downloads/solo}"
# Everything root keeps, runs or rolls back from is in root-owned places.
# The panel user owns /opt/amira-solo's data folders, so release archives,
# rollback copies and this script's log are not kept there.
UPGRADE_STORE="/var/lib/amira-solo/upgrades"
BACKUP_DIR="$UPGRADE_STORE"
LOG_FILE="/var/log/amira-solo-upgrade.log"
UPGRADE_STARTED_AT="$(date +%s)"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# ─── Helpers ────────────────────────────────────────────────────────────

log()      { echo -e "${GREEN}[INFO]${NC}  $*" | tee -a "$LOG_FILE"; }
warn()     { echo -e "${YELLOW}[WARN]${NC}  $*" | tee -a "$LOG_FILE"; }
error()    { echo -e "${RED}[ERROR]${NC} $*" | tee -a "$LOG_FILE"; }
step()     { echo -e "${CYAN}[STEP]${NC}  $*" | tee -a "$LOG_FILE"; }

die() {
    error "$@"
    exit 1
}

# ─── Sudoers / root helper refresh ──────────────────────────────────────
#
# The sudoers rules and the root-owned helper scripts they name (currently
# /usr/local/lib/amira-solo/docker-run.sh) are part of the release, not part of
# the install-time state: a new binary emits new argv shapes, and a box that
# only ever swapped the binary would run this release's panel against last
# release's rules. So every upgrade regenerates both from the same source of
# truth install uses — installer/solo/lib/sudoers.sh — which validates with
# `visudo -cf` before it replaces the live file and is safe to re-run.
#
# Candidate locations, in order of freshness:
#   1. the installer tree next to this script (git checkout / --local mode)
#   2. a copy shipped inside the release tarball (passed in as $1)
#   3. the root-owned copy stashed by the last install/upgrade
# The panel's database as the panel's role: a login of that role with its
# own password, never a postgres session that switches role (a superuser
# session keeps its rights under any role it takes). Everything that runs
# inside the panel's database runs this way (migrations, the ledger, the
# link's functions, every lookup); postgres only makes the role and the
# database (lib/postgresql.sh) and hands the panel's objects to the panel's
# role (panel_db_take_ownership).
#
# panel_db_run <user|-> <program> [args...]: <program> started by
# lib/panel-db.py, which reads solo.toml's [database] url as the panel reads
# it (sqlx), without following a link, and passes it on in the environment
# only (PGHOST ... PGPASSWORD, DATABASE_URL), as <user>. Nothing of it is on
# a command line. panel_db_super <program> [args...]: as postgres, always
# amira_solo in the local main cluster (the ownership hand-over); refused
# when the address names any other database.
#
# The helper is THIS script's own copy (panel_db_helper_source, below),
# written to the root-only upgrade store before anything uses the database
# (panel_db_helper_install): an older release's upgrader hands over only
# this script (no lib/ beside it), the installed upgrader has none either,
# a roll back puts the previous release's files back, and the release
# folder is removed before the last steps. The copy is the same file as
# lib/panel-db.py (scripts/panel-db-url-test.sh; scripts/embed-panel-db.sh
# writes it).
PANEL_DB_HELPER="${UPGRADE_STORE}/panel-db.py"
panel_db_helper_install() {
    local tmp
    tmp="$(mktemp "${UPGRADE_STORE}/.panel-db.XXXXXX")" || return 1
    if panel_db_helper_source > "$tmp" && chmod 0600 -- "$tmp" && mv -f -- "$tmp" "$PANEL_DB_HELPER"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}
panel_db_run() {
    /usr/bin/python3 -I "$PANEL_DB_HELPER" run "$1" --toml "${AMIRA_HOME}/config/solo.toml" -- "${@:2}"
}
panel_db_super() {
    /usr/bin/python3 -I "$PANEL_DB_HELPER" super --toml "${AMIRA_HOME}/config/solo.toml" -- "$@"
}
# BEGIN PANEL-DB HELPER (scripts/embed-panel-db.sh writes this block)
panel_db_helper_source() { cat <<'AMIRA_PANEL_DB_PY'
#!/usr/bin/python3 -I
"""Amira Solo — a program connected to the panel's database.

    panel-db run <user|-> <source>... -- <program> [args...]
        <program> runs as <user> (`-`: as the caller), connected to the
        panel's database as the panel's role: PGHOST, PGPORT, PGUSER,
        PGDATABASE, PGPASSWORD ... and DATABASE_URL (for sqlx) in its
        environment, nowhere on a command line. Started by root, the address
        must name amira_solo in the main cluster (port 5432; its socket
        folder only /var/run/postgresql, then served by the account
        postgres): only the role and the password are the file's. As anyone
        but the panel user (amira): no password file, no home folder.
    panel-db super <source>... -- <program> [args...]
        <program> runs as the system user postgres, connected as the role
        postgres over the local socket to amira_solo in the main cluster
        (port 5432): fixed here, never taken from the address, which must
        name that same database or nothing runs. PGOPTIONS of the caller
        is kept.
    panel-db view
        (tests) the address on standard input, as this helper reads it, as
        JSON on standard output.

<source> is tried in the order given, the first usable address wins:
    --toml <solo.toml>             [database] url
    --cred <.credentials>          the DATABASE_URL= line
    --toml-tar <tar> <member>      [database] url of solo.toml inside a tar

The address is the local database's, in the forms Solo writes:
postgres[ql]://user[:password]@host[:port]/dbname with host localhost,
127.0.0.1, [::1] or a percent-encoded socket folder, and only the settings
sslmode (disable, allow, prefer, require), application_name and
statement-cache-capacity. Anything else is refused with one message that
repeats no part of the address. What is taken is read as the panel reads it
(sqlx 0.8.6: percent-decoding, form-encoded settings). The libpq environment
is built here from the parsed parts only, so nothing of it is ever read as a
connection string or names a service, password or TLS file. Files are
opened without following a link.

backend/amira-solo/testdata/panel_db_urls.json holds the addresses the tests
compare with sqlx itself. Run with `/usr/bin/python3 -I`; Python 3.11 or
newer (tomllib).
"""
import ipaddress
import json
import os
import pwd
import re
import stat
import sys
import unicodedata

PANEL_USER = "amira"
MAX_FILE = 1 << 20
# The switch and upgrade harnesses (a user namespace that maps only root)
# create this root-owned file; a real install never does. Here it means: no
# change of user (the namespace has only root).
TEST_MARKER = "/etc/amira-solo-safe-fs.test"
LOCAL_SOCKET_DIR = "/var/run/postgresql"
LOCAL_SOCKET_ALIASES = ("/var/run/postgresql", "/run/postgresql")
# The superuser session's only target: the database every installer made,
# in the main cluster as the installer created it (16/userdata is 5433).
MAIN_CLUSTER_PORT = 5432
PANEL_DB_NAME = "amira_solo"
TARGET_REFUSED = ("the [database] url in solo.toml does not name the panel's own database "
                  "(amira_solo in the local main PostgreSQL cluster, port 5432); nothing "
                  "was run against any other database: correct the url, then try again")


class Refused(Exception):
    """A reason that never contains any part of the address."""


def die(msg, code=1):
    sys.stderr.write(f"panel-db: {msg}\n")
    sys.exit(code)


def test_mode():
    try:
        st = os.lstat(TEST_MARKER)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


# ── files, opened without following a link ──────────────────────────────

def open_plain(path):
    if not path.startswith("/") or "\0" in path:
        raise Refused("not an absolute path")
    parts = path.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise Refused("not a plain path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts[:-1]:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
        last = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    except OSError as e:
        raise Refused(f"cannot be opened or a folder on the way is a link ({e.strerror})") from None
    finally:
        os.close(fd)
    if not stat.S_ISREG(os.fstat(last).st_mode):
        os.close(last)
        raise Refused("not a plain file")
    return last


def read_text(f):
    data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise Refused("larger than 1 MiB")
    if not data.strip():
        raise Refused("empty")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("not UTF-8") from None


def toml_url(text):
    try:
        import tomllib
    except ImportError:
        die("Python 3.11 or newer is needed (Ubuntu 24.04)")
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError, OverflowError, UnicodeError, MemoryError):
        # (Also a 4300-digit number or brackets nested a thousand deep.)
        raise Refused("not valid TOML") from None
    db = data.get("database")
    url = db.get("url") if isinstance(db, dict) else None
    if not isinstance(url, str):
        raise Refused("no [database] url")
    return url


def source_url(kind, args):
    if kind == "--toml":
        with os.fdopen(open_plain(args[0]), "rb") as f:
            return toml_url(read_text(f))
    if kind == "--cred":
        with os.fdopen(open_plain(args[0]), "rb") as f:
            text = read_text(f)
        for line in text.splitlines():
            if line.startswith("DATABASE_URL="):
                return line[len("DATABASE_URL="):]
        raise Refused("no DATABASE_URL line")
    if kind == "--toml-tar":
        import tarfile
        # Read from the descriptor (seekable, opened without a link): only the
        # headers on the way and the member itself, never the whole archive.
        with os.fdopen(open_plain(args[0]), "rb") as f:
            try:
                with tarfile.open(fileobj=f, mode="r:") as tar:
                    info = tar.getmember(args[1])
                    if not info.isreg() or info.size > MAX_FILE:
                        raise Refused("the member is not a plain file")
                    return toml_url(read_text(tar.extractfile(info)))
            except (tarfile.TarError, KeyError, OSError):
                raise Refused("the member cannot be read") from None
    raise Refused("unknown source")


# ── the address: the local database's, in the forms Solo writes ──────────

# The one answer to an address outside them (it repeats no part of it).
UNSUPPORTED = ("the [database] url in solo.toml is not a form the upgrade supports; "
               "Solo expects the local database, e.g. postgres://amira_solo:…@localhost/amira_solo")
SSLMODES = ("disable", "allow", "prefer", "require")
HEX = "0123456789abcdefABCDEF"


def pct_decode(text):
    """percent_encoding::percent_decode (as sqlx): `%` and two hex digits is
    a byte, any other `%` stays."""
    b = text.encode("utf-8")
    out = bytearray()
    i = 0
    while i < len(b):
        if b[i] == 0x25 and i + 2 < len(b) and chr(b[i + 1]) in HEX and chr(b[i + 2]) in HEX:
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return bytes(out)


def text(b):
    """UTF-8 without control characters, or Refused."""
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(UNSUPPORTED) from None
    if any(unicodedata.category(c) == "Cc" for c in s):
        raise Refused(UNSUPPORTED)
    return s


def form_pairs(query):
    """form_urlencoded::parse (as sqlx): `&`-separated, empty parts skipped,
    the first `=` splits, `+` is a space, then percent-decoding."""
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        yield text(pct_decode(k.replace("+", " "))), text(pct_decode(v.replace("+", " ")))


def parse_url(url):
    """postgres[ql]://user[:password]@host[:port]/dbname[?settings] where
    host is localhost (any case, a trailing dot allowed), 127.0.0.1, [::1]
    or a percent-encoded socket folder, and the settings are sslmode /
    ssl-mode (disable, allow, prefer, require), application_name and
    statement-cache-capacity. Anything else: Refused(UNSUPPORTED). The view
    is what sqlx 0.8.6 makes of the same address (the host as sqlx gives it,
    [::1] written out in full)."""
    def need(cond):
        if not cond:
            raise Refused(UNSUPPORTED)

    # Nothing sqlx's URL parser would trim, cut or encode differently.
    need(url and all(unicodedata.category(c) not in ("Cc", "Zs") for c in url) and "#" not in url and "\\" not in url)
    scheme, sep, rest = url.partition("://")
    need(sep and scheme.lower() in ("postgres", "postgresql"))
    slash = rest.find("/")
    q = rest.find("?")
    need(slash > 0 and (q < 0 or slash < q))
    authority, path_query = rest[:slash], rest[slash:]
    path, _, query = path_query.partition("?")
    userinfo, at, hostport = authority.rpartition("@")
    need(at and userinfo)
    user_raw, colon, pass_raw = userinfo.partition(":")
    need(user_raw and "[" not in userinfo and "]" not in userinfo)
    user = text(pct_decode(user_raw))
    password = text(pct_decode(pass_raw)) if colon else ""
    # host[:port]
    if hostport.startswith("["):
        end = hostport.find("]")
        need(end > 0)
        try:
            need(ipaddress.IPv6Address(hostport[1:end]) == ipaddress.IPv6Address("::1") and "%" not in hostport[1:end])
        except ValueError:
            raise Refused(UNSUPPORTED) from None
        host, port_part = hostport[:end + 1], hostport[end + 1:]
        need(port_part == "" or port_part.startswith(":"))
        port_raw = port_part[1:]
        host_view = ipaddress.IPv6Address("::1").exploded
    else:
        host, _, port_raw = hostport.partition(":")
        need(":" not in port_raw)
        decoded = text(pct_decode(host))
        if decoded.startswith("/"):
            # A socket folder: written percent-encoded, an absolute path.
            need(re.fullmatch(r"[A-Za-z0-9%._~-]+", host) is not None and re.fullmatch(r"[A-Za-z0-9/._~ -]+", decoded) is not None
                 and ".." not in decoded.split("/"))
            host_view = decoded
        else:
            need(host.lower().rstrip(".") == "localhost" and host.count(".") <= 1 or host == "127.0.0.1")
            host_view = host
    need(port_raw == "" or (len(port_raw) <= 5 and port_raw.isascii() and port_raw.isdigit() and 0 < int(port_raw) <= 65535))
    port = int(port_raw) if port_raw else 5432
    # /dbname: one non-empty segment, not a dot segment.
    seg = path[1:]
    need(seg and "/" not in seg and seg.lower() not in (".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"))
    dbname = text(pct_decode(seg))
    sslmode, appname = "prefer", None
    for k, val in form_pairs(query):
        if k in ("sslmode", "ssl-mode"):
            need(val.lower() in SSLMODES)
            sslmode = val.lower()
        elif k == "application_name":
            appname = val
        elif k == "statement-cache-capacity":
            need(re.fullmatch(r"\+?[0-9]{1,20}", val) is not None and int(val) < 2 ** 64)
        else:
            raise Refused(UNSUPPORTED)
    return {"host": host_view, "port": port, "user": user, "password": password or None,
            "dbname": dbname, "sslmode": sslmode, "appname": appname}


# ── the environment of the program ──────────────────────────────────────

def pct_encode(text):
    return "".join(c if (c.isascii() and (c.isalnum() or c in "-_~")) else "".join(f"%{x:02X}" for x in c.encode("utf-8")) for c in text)


def rebuilt_url(v):
    """The address for sqlx, in the form Solo writes, from the parsed parts."""
    host = v["host"]
    if host.startswith("/"):
        host = pct_encode(host)
    elif ":" in host:
        host = "[::1]"
    auth = pct_encode(v["user"]) + (":" + pct_encode(v["password"]) if v["password"] is not None else "")
    url = f"postgres://{auth}@{host}:{v['port']}/{pct_encode(v['dbname'])}?sslmode={v['sslmode']}"
    if v["appname"] is not None:
        url += "&application_name=" + pct_encode(v["appname"])
    return url


BASE_ENV = {
    "PGCONNECT_TIMEOUT": "10",
    "PGSERVICEFILE": "/nonexistent/pg_service.conf",
    "PGSYSCONFDIR": "/nonexistent",
    "PGGSSENCMODE": "disable",
}


def clean_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("PG") and k != "DATABASE_URL"}


def run_env(v, isolated, pinned):
    env = clean_env()
    env.update(BASE_ENV)
    host = v["host"]
    if pinned and host.startswith("/"):
        # The system's socket folder (pinned): and the server behind it
        # must be PostgreSQL's own account.
        host = pinned[0]
        if host == LOCAL_SOCKET_DIR:
            env["PGREQUIREPEER"] = "postgres"
    env.update({"PGHOST": host, "PGPORT": str(v["port"]), "PGUSER": v["user"],
                "PGDATABASE": v["dbname"], "PGSSLMODE": v["sslmode"]})
    if v["password"] is not None:
        env["PGPASSWORD"] = v["password"]
    if v["appname"] is not None:
        env["PGAPPNAME"] = v["appname"]
    if isolated:
        # No password file and no home folder of anyone but the panel
        # user's own (libpq and sqlx would read ~/.pgpass).
        env["PGPASSFILE"] = "/nonexistent/pgpass"
        env["HOME"] = "/nonexistent"
    env["DATABASE_URL"] = rebuilt_url(v)
    return env


def local_target():
    """The one database a session started by root goes to (super always,
    run whenever this helper runs as root): the panel's database in the
    local main cluster, as the installer made it. Never taken from the
    address (a file the panel user writes). Tests, not as root, may name a
    scratch cluster."""
    sockdir, port = LOCAL_SOCKET_DIR, MAIN_CLUSTER_PORT
    if os.geteuid() != 0:
        sockdir = os.environ.get("AMIRA_PANEL_DB_TEST_SOCKET", sockdir)
        port = int(os.environ.get("AMIRA_PANEL_DB_TEST_PORT", port))
    return sockdir, port, PANEL_DB_NAME


def check_target(v):
    """The address must name local_target()'s database (its socket folder,
    or localhost, 127.0.0.1 or ::1 on its port): only the role and the
    password are the file's."""
    sockdir, port, dbname = target = local_target()
    folders = {sockdir.rstrip("/")}
    if sockdir == LOCAL_SOCKET_DIR:
        folders.update(LOCAL_SOCKET_ALIASES)
    same_host = not v["host"].startswith("/") or v["host"].rstrip("/") in folders
    if not (same_host and v["port"] == port and v["dbname"] == dbname):
        die(TARGET_REFUSED)
    return target


def super_env(v):
    sockdir, port, dbname = check_target(v)
    env = clean_env()
    if "PGOPTIONS" in os.environ:
        env["PGOPTIONS"] = os.environ["PGOPTIONS"]
    env.update(BASE_ENV)
    su = "postgres"
    if os.geteuid() != 0:
        su = os.environ.get("AMIRA_PANEL_DB_TEST_SUPERUSER", su)
    env.update({"PGHOST": sockdir, "PGPORT": str(port), "PGUSER": su,
                "PGDATABASE": dbname,
                "PGSSLMODE": "disable", "PGPASSFILE": "/nonexistent/pgpass"})
    return env


def caller_name():
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return None


def become(name, env):
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        # (Only where no user is changed: a caller that is not root, the
        # harnesses' namespace.)
        if test_mode() or os.geteuid() != 0:
            return
        die(f"no system user {name}")
    env.update({"USER": pw.pw_name, "LOGNAME": pw.pw_name})
    if "HOME" not in env or env["HOME"] != "/nonexistent":
        env["HOME"] = pw.pw_dir
    # Only root changes user (a caller that is not root runs it as itself);
    # the test harnesses' namespace has only root.
    if test_mode() or os.geteuid() != 0:
        return
    os.initgroups(pw.pw_name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def address(sources):
    reasons = []
    for kind, args in sources:
        label = args[0] if kind != "--toml-tar" else f"{args[1]} in {args[0]}"
        try:
            return parse_url(source_url(kind, args))
        except Refused as e:
            reasons.append(f"{label}: {e}")
        except (ValueError, RecursionError, OverflowError, UnicodeError, MemoryError):
            # Whatever else a damaged file makes of this: refused, the next
            # source is tried (the snapshot's copy).
            reasons.append(f"{label}: cannot be read")
    die("the panel database's address cannot be used (" + "; ".join(reasons) + ")")


def parse_sources(argv):
    sources, i = [], 0
    while i < len(argv) and argv[i] != "--":
        kind = argv[i]
        n = {"--toml": 1, "--cred": 1, "--toml-tar": 2}.get(kind)
        if n is None or i + n >= len(argv):
            die("usage: panel-db run <user|-> <source>... -- <program> [args...]")
        sources.append((kind, argv[i + 1:i + 1 + n]))
        i += 1 + n
    prog = argv[i + 1:]
    if not sources or not prog:
        die("usage: panel-db run <user|-> <source>... -- <program> [args...]")
    return sources, prog


def execute(prog, env):
    os.chdir("/")
    try:
        os.execvpe(prog[0], prog, env)
    except OSError as e:
        die(f"{prog[0]}: {e.strerror}")


def main():
    argv = sys.argv[1:]
    if argv[:1] == ["view"]:
        try:
            v = parse_url(sys.stdin.read().rstrip("\n"))
            print(json.dumps({"view": v, "rebuilt": rebuilt_url(v)}, sort_keys=True))
        except Refused as e:
            print(json.dumps({"refused": str(e)}))
        except (ValueError, RecursionError, OverflowError, UnicodeError, MemoryError):
            print(json.dumps({"refused": "cannot be read"}))
        return 0
    if argv[:1] == ["run"] and len(argv) >= 2:
        user = argv[1]
        sources, prog = parse_sources(argv[2:])
        v = address(sources)
        # Started by root: only the panel's own database. Run as anyone but
        # the panel user (root, the build user, the switch's account): no
        # password file, no home folder.
        pinned = check_target(v) if os.geteuid() == 0 else None
        name = user if user != "-" else caller_name()
        env = run_env(v, name != PANEL_USER, pinned)
        if user != "-":
            become(user, env)
        return execute(prog, env)
    if argv[:1] == ["super"]:
        sources, prog = parse_sources(argv[1:])
        v = address(sources)
        env = super_env(v)
        become("postgres", env)
        return execute(prog, env)
    die("usage: panel-db run <user|-> <source>... -- <program> | super <source>... -- <program> | view")


if __name__ == "__main__":
    sys.exit(main())
AMIRA_PANEL_DB_PY
}
# END PANEL-DB HELPER
# psql as the panel user (whose files the URL comes from), connected as the
# panel's role. Options of psql in "$@"; the database is the panel's.
panel_psql() { panel_db_run "${AMIRA_USER:-amira}" psql -X -w "$@"; }
# build_user_sqlx <user>: the absolute path of sqlx-cli as <user> finds it
# (PATH and ~/.cargo/env of that user's own, no database settings in its
# environment). It then runs by that path, with no home folder (panel-db.py
# run).
build_user_sqlx() {
    local p
    p="$(cd / && runuser -u "$1" -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$(getent passwd "$1" | cut -d: -f6)" \
        /bin/bash -c 'source "$HOME/.cargo/env" 2>/dev/null; command -v sqlx' 2>/dev/null)" || return 1
    [[ "$p" == /* && -f "$p" && -x "$p" ]] || return 1
    printf '%s\n' "$p"
}

# Objects of the panel's database that a superuser made (every migration
# of earlier panels ran as postgres) go to the database's owner, the panel's
# role, so that everything later runs as that role: schemas (public to
# pg_database_owner, as PostgreSQL 15 makes it), tables, views, sequences
# not tied to a column, partitions, types and domains, functions,
# aggregates and procedures, operators, collations, conversions, text
# search dictionaries and configurations, extended statistics. Default
# privileges a superuser set for its own future objects (1.32 and earlier:
# ALTER DEFAULT PRIVILEGES ... GRANT ... TO amira_solo) are revoked: no
# superuser makes objects there any more, and a dump with them does not
# restore as the panel's role. Catalog changes only (ALTER ... OWNER, ALTER
# DEFAULT PRIVILEGES): no code of the database runs, only pg_catalog is
# searched, the session's settings are fixed here (the database's owner
# may set defaults for its database), extension members stay with their
# extension. Idempotent; nothing to do once done.
panel_db_take_ownership() {
    # As postgres on the local socket, to amira_solo in the main cluster
    # (panel-db.py super: fixed there, never from the panel's files). The
    # database must be owned by the panel's role, named here, not read.
    local panel_role="amira_solo"
    PGOPTIONS="-c search_path=pg_catalog -c role=none -c default_transaction_read_only=off -c standard_conforming_strings=on -c lock_timeout=30s -c statement_timeout=0 -c idle_in_transaction_session_timeout=0" \
        panel_db_super psql -X -w -q -v ON_ERROR_STOP=1 -v panel_role="$panel_role" <<'SQL'
SELECT pg_catalog.set_config('amira.panel_role', :'panel_role', false) \gset amira_
DO $$
DECLARE
    expected_owner TEXT := pg_catalog.current_setting('amira.panel_role');
    owner_name TEXT;
    owner_super BOOLEAN;
    r RECORD;
BEGIN
    BEGIN
        PERFORM set_config('transaction_timeout', '0', true);
    EXCEPTION WHEN undefined_object THEN NULL;
    END;
    IF current_database() = ANY (ARRAY['postgres', 'template0', 'template1']) THEN
        RAISE EXCEPTION 'refused: % is a system database, not the panel''s', current_database();
    END IF;
    SELECT o.rolname, o.rolsuper INTO owner_name, owner_super
      FROM pg_database d JOIN pg_roles o ON o.oid = d.datdba
     WHERE d.datname = current_database();
    IF owner_super OR owner_name IS DISTINCT FROM expected_owner THEN
        RAISE EXCEPTION 'refused: the database % is owned by % (a superuser: %), not by the panel''s role %', current_database(), owner_name, coalesce(owner_super, false), expected_owner
            USING HINT = format('Give it to the panel''s role (as postgres: ALTER DATABASE %I OWNER TO %I), then run this again.', current_database(), expected_owner);
    END IF;
    -- Schemas.
    FOR r IN
        SELECT n.nspname
          FROM pg_namespace n JOIN pg_roles o ON o.oid = n.nspowner
         WHERE o.rolsuper
           AND n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema', 'pg_toast'])
           AND n.nspname !~ '^pg_(toast_)?temp_'
           AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_namespace'::regclass AND e.objid = n.oid AND e.deptype = 'e')
    LOOP
        IF r.nspname = 'public' THEN
            EXECUTE 'ALTER SCHEMA public OWNER TO pg_database_owner';
        ELSE
            EXECUTE format('ALTER SCHEMA %I OWNER TO %I', r.nspname, owner_name);
        END IF;
    END LOOP;
    -- Default privileges of superusers: every grant to another role
    -- (in a schema), every grant to another named role (database-wide).
    FOR r IN
        SELECT DISTINCT pg_get_userbyid(d.defaclrole) AS rname, n.nspname, d.defaclobjtype AS t, a.grantee
          FROM pg_default_acl d
          JOIN pg_roles o ON o.oid = d.defaclrole
          LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
          CROSS JOIN LATERAL aclexplode(d.defaclacl) a
         WHERE o.rolsuper AND a.grantee <> d.defaclrole
           AND (d.defaclnamespace <> 0 OR a.grantee <> 0)
    LOOP
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I%s REVOKE ALL ON %s FROM %s',
            r.rname,
            CASE WHEN r.nspname IS NULL THEN '' ELSE format(' IN SCHEMA %I', r.nspname) END,
            CASE r.t WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS' WHEN 'T' THEN 'TYPES' ELSE 'SCHEMAS' END,
            CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(r.grantee)) END);
    END LOOP;
    -- Relations (a sequence that belongs to a column follows its table).
    FOR r IN
        SELECT c.oid::regclass::text AS name
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_roles o ON o.oid = c.relowner
         WHERE o.rolsuper
           AND n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema', 'pg_toast'])
           AND n.nspname !~ '^pg_(toast_)?temp_'
           AND c.relkind = ANY (ARRAY['r', 'p', 'v', 'm', 'f', 'S']::"char"[])
           AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_class'::regclass AND e.objid = c.oid AND e.deptype = 'e')
           AND NOT (c.relkind = 'S' AND EXISTS (
                    SELECT 1 FROM pg_depend e
                     WHERE e.classid = 'pg_class'::regclass AND e.objid = c.oid
                       AND e.refclassid = 'pg_class'::regclass AND e.deptype = ANY (ARRAY['a', 'i']::"char"[])))
    LOOP
        EXECUTE format('ALTER TABLE %s OWNER TO %I', r.name, owner_name);
    END LOOP;
    -- Types, domains and ranges (an array type follows its element type; a
    -- table's row type follows the table). Here and for multiranges and
    -- functions, "an extension's" also covers what PostgreSQL made for an
    -- extension's object (internal dependencies: a range's multirange and
    -- constructor functions), which stays with the extension.
    FOR r IN
        WITH RECURSIVE ext(classid, objid) AS (
            SELECT d.classid, d.objid FROM pg_depend d WHERE d.deptype = 'e'
            UNION
            SELECT d.classid, d.objid FROM pg_depend d JOIN ext x ON d.refclassid = x.classid AND d.refobjid = x.objid WHERE d.deptype = 'i'
        )
        SELECT t.oid::regtype::text AS name, t.typtype
          FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
          JOIN pg_roles o ON o.oid = t.typowner
         WHERE o.rolsuper
           AND n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema', 'pg_toast'])
           AND n.nspname !~ '^pg_(toast_)?temp_'
           AND t.typtype = ANY (ARRAY['c', 'd', 'e', 'r']::"char"[])
           AND (t.typtype <> 'c' OR EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind = 'c'))
           AND NOT EXISTS (SELECT 1 FROM ext x WHERE x.classid = 'pg_type'::regclass AND x.objid = t.oid)
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I', CASE WHEN r.typtype = 'd' THEN 'DOMAIN' ELSE 'TYPE' END, r.name, owner_name);
    END LOOP;
    -- Multiranges still a superuser's after their ranges moved (PostgreSQL
    -- 17 and later move them with the range and refuse them on their own;
    -- 14 to 16 leave them behind).
    FOR r IN
        WITH RECURSIVE ext(classid, objid) AS (
            SELECT d.classid, d.objid FROM pg_depend d WHERE d.deptype = 'e'
            UNION
            SELECT d.classid, d.objid FROM pg_depend d JOIN ext x ON d.refclassid = x.classid AND d.refobjid = x.objid WHERE d.deptype = 'i'
        )
        SELECT t.oid::regtype::text AS name
          FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
          JOIN pg_roles o ON o.oid = t.typowner
         WHERE o.rolsuper
           AND t.typtype = 'm'
           AND n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema', 'pg_toast'])
           AND n.nspname !~ '^pg_(toast_)?temp_'
           AND NOT EXISTS (SELECT 1 FROM ext x WHERE x.classid = 'pg_type'::regclass AND x.objid = t.oid)
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO %I', r.name, owner_name);
    END LOOP;
    -- Functions, procedures, aggregates (one without arguments is f(*)).
    FOR r IN
        WITH RECURSIVE ext(classid, objid) AS (
            SELECT d.classid, d.objid FROM pg_depend d WHERE d.deptype = 'e'
            UNION
            SELECT d.classid, d.objid FROM pg_depend d JOIN ext x ON d.refclassid = x.classid AND d.refobjid = x.objid WHERE d.deptype = 'i'
        )
        SELECT CASE p.prokind WHEN 'p' THEN 'PROCEDURE' WHEN 'a' THEN 'AGGREGATE' ELSE 'FUNCTION' END AS kind,
               CASE WHEN p.prokind = 'a'
                    THEN format('%I.%I(%s)', n.nspname, p.proname,
                                CASE WHEN p.pronargs = 0 THEN '*' ELSE pg_get_function_identity_arguments(p.oid) END)
                    ELSE p.oid::regprocedure::text END AS name
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_roles o ON o.oid = p.proowner
         WHERE o.rolsuper
           AND n.nspname <> ALL (ARRAY['pg_catalog', 'information_schema'])
           AND n.nspname !~ '^pg_(toast_)?temp_'
           AND NOT EXISTS (SELECT 1 FROM ext x WHERE x.classid = 'pg_proc'::regclass AND x.objid = p.oid)
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I', r.kind, r.name, owner_name);
    END LOOP;
    -- Operators, collations, conversions, text search, statistics.
    FOR r IN
        SELECT 'OPERATOR' AS kind, x.oid::regoperator::text AS name, x.oid, 'pg_operator'::regclass AS cls, x.oprowner AS own, x.oprnamespace AS nsp FROM pg_operator x
        UNION ALL
        SELECT 'COLLATION', format('%I.%I', n.nspname, x.collname), x.oid, 'pg_collation'::regclass, x.collowner, x.collnamespace FROM pg_collation x JOIN pg_namespace n ON n.oid = x.collnamespace
        UNION ALL
        SELECT 'CONVERSION', format('%I.%I', n.nspname, x.conname), x.oid, 'pg_conversion'::regclass, x.conowner, x.connamespace FROM pg_conversion x JOIN pg_namespace n ON n.oid = x.connamespace
        UNION ALL
        SELECT 'TEXT SEARCH DICTIONARY', x.oid::regdictionary::text, x.oid, 'pg_ts_dict'::regclass, x.dictowner, x.dictnamespace FROM pg_ts_dict x
        UNION ALL
        SELECT 'TEXT SEARCH CONFIGURATION', x.oid::regconfig::text, x.oid, 'pg_ts_config'::regclass, x.cfgowner, x.cfgnamespace FROM pg_ts_config x
        UNION ALL
        SELECT 'STATISTICS', format('%I.%I', n.nspname, x.stxname), x.oid, 'pg_statistic_ext'::regclass, x.stxowner, x.stxnamespace FROM pg_statistic_ext x JOIN pg_namespace n ON n.oid = x.stxnamespace
    LOOP
        CONTINUE WHEN NOT (SELECT o.rolsuper FROM pg_roles o WHERE o.oid = r.own);
        CONTINUE WHEN (SELECT n.nspname FROM pg_namespace n WHERE n.oid = r.nsp) = ANY (ARRAY['pg_catalog', 'information_schema', 'pg_toast']);
        CONTINUE WHEN (SELECT n.nspname FROM pg_namespace n WHERE n.oid = r.nsp) ~ '^pg_(toast_)?temp_';
        CONTINUE WHEN EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = r.cls AND e.objid = r.oid AND e.deptype = 'e');
        EXECUTE format('ALTER %s %s OWNER TO %I', r.kind, r.name, owner_name);
    END LOOP;
END
$$;
SQL
}

AMIRA_SUDO_HELPER_DIR="/usr/local/lib/amira-solo"

refresh_sudoers() {
    local from_release="${1:-}"
    local lib=""

    if [[ -f "${SCRIPT_DIR}/lib/sudoers.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/sudoers.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    elif [[ -f "${AMIRA_SUDO_HELPER_DIR}/sudoers.sh" ]]; then
        lib="${AMIRA_SUDO_HELPER_DIR}/sudoers.sh"
    fi

    if [[ -z "$lib" ]]; then
        warn "No lib/sudoers.sh found — sudoers rules and root helpers NOT refreshed."
        warn "Re-run installer/solo/lib/sudoers.sh::install_amira_sudoers from a checkout."
        return 0
    fi

    step "Refreshing sudoers rules and root helpers from ${lib}..."
    # shellcheck source=installer/solo/lib/sudoers.sh
    # shellcheck disable=SC1090
    source "$lib"
    if install_amira_sudoers; then
        log "Sudoers rules and root helpers are current"
    else
        # install_amira_sudoers leaves the previous (working) sudoers file in
        # place on a validation failure, so this is loud but not fatal.
        error "Failed to refresh sudoers rules — the previous file is still active."
        error "The panel may refuse privileged operations this release needs."
        return 1
    fi
}

# ─── phpMyAdmin removal ─────────────────────────────────────────────────
#
# The panel's built-in database manager replaced phpMyAdmin. Every upgrade
# runs the (idempotent) removal from lib/db_client.sh: the nginx include is
# switched to db-client.conf (long-running imports, Deploy page uploads of up
# to 256 MB that build on the server, /phpmyadmin → /databases redirect) with
# `nginx -t` + restore on failure, then the phpMyAdmin files,
# its old nginx snippet and its optional MySQL storage database go.
# Candidate locations as for refresh_sudoers().

# ─── Automatic PHP security updates ──────────────────────────────────────
# PHP fixes ship in the ondrej/php PPA, which unattended-upgrades skipped
# (installer/solo/lib/php.sh::enable_php_security_updates). Candidate
# locations as for refresh_sudoers().

php_updates_step() {
    local from_release="${1:-}"
    local lib=""
    if [[ -f "${SCRIPT_DIR}/lib/php.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/php.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi
    if [[ -z "$lib" ]]; then
        warn "No lib/php.sh found — automatic PHP security updates NOT turned on."
        return 0
    fi
    step "Turning on automatic PHP security updates..."
    # shellcheck source=installer/solo/lib/php.sh
    # shellcheck disable=SC1090
    source "$lib"
    enable_php_security_updates && log "Automatic updates now include PHP" \
        || warn "Could not turn on automatic PHP security updates"
}

retire_phpmyadmin_step() {
    local from_release="${1:-}"
    local lib=""

    if [[ -f "${SCRIPT_DIR}/lib/db_client.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/db_client.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi

    if [[ -z "$lib" ]]; then
        warn "No lib/db_client.sh found — phpMyAdmin NOT removed and the database client's nginx snippet NOT installed."
        warn "Run installer/solo/lib/db_client.sh::retire_phpmyadmin from a checkout."
        return 0
    fi

    step "Removing phpMyAdmin (replaced by the built-in database client)..."
    # shellcheck source=installer/solo/lib/db_client.sh
    # shellcheck disable=SC1090
    source "$lib"
    if retire_phpmyadmin "$AMIRA_HOME" 2>&1 | tee -a "$LOG_FILE"; then
        log "phpMyAdmin removed; database client nginx snippet is current"
    else
        warn "phpMyAdmin removal needs attention (see messages above) — the panel itself is unaffected."
    fi
}

# ─── Amira Webmail (replaces Roundcube) ─────────────────────────────────
#
# lib/webmail.sh is sourced once (candidate locations as for
# refresh_sudoers()); its functions run in two phases:
#   - webmail_mail_step, before the panel starts (it reads [webmail] at
#     start): solo.toml [webmail], the Dovecot master user and trusted login
#     source (doveconf -n before dovecot.conf is replaced), firewall,
#     fail2ban, directories;
#   - webmail_switch_step, after the health check (so a rolled-back upgrade
#     never leaves a server block pointing at an API the old binary lacks):
#     the webmail.<apex> server block is re-rendered for the new build
#     (nginx -t, the previous file is put back on failure), then Roundcube's
#     address books are imported, Roundcube is backed up to
#     backups/roundcube-removed and deleted. Every part is idempotent.
WEBMAIL_LIB_LOADED=0
# The libraries the INSTALLED upgrader (/usr/local/sbin/amira-solo-upgrade)
# needs later, root's: its retry of the steps after a commit point loads
# webmail.sh from here.
UPGRADE_LIB_DIR="/usr/local/lib/amira-solo/upgrade-lib"
install_upgrade_libs() { # <lib dir of the release>
    [[ -f "$1/webmail.sh" && ! -L "$1/webmail.sh" ]] || return 0
    [[ ! -L "$UPGRADE_LIB_DIR" ]] || rm -f -- "$UPGRADE_LIB_DIR"
    install -d -o root -g root -m 0755 "$UPGRADE_LIB_DIR" \
        && install -o root -g root -m 0644 "$1/webmail.sh" "${UPGRADE_LIB_DIR}/webmail.sh" \
        || warn "lib/webmail.sh could not be kept for the installed upgrader (${UPGRADE_LIB_DIR})"
    # The mail server's base too: a retry at the same version runs both.
    if [[ -f "$1/mail_base.sh" && ! -L "$1/mail_base.sh" ]]; then
        install -o root -g root -m 0644 "$1/mail_base.sh" "${UPGRADE_LIB_DIR}/mail_base.sh" \
            || warn "lib/mail_base.sh could not be kept for the installed upgrader (${UPGRADE_LIB_DIR})"
    fi
}

webmail_load_lib() {
    local from_release="${1:-}" lib=""
    if [[ -f "${SCRIPT_DIR}/lib/webmail.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/webmail.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi
    if [[ -z "$lib" ]]; then
        warn "No lib/webmail.sh found — Amira Webmail NOT configured, Roundcube NOT removed."
        return 0
    fi
    # shellcheck source=installer/solo/lib/webmail.sh
    # shellcheck disable=SC1090
    source "$lib"
    WEBMAIL_LIB_LOADED=1
}

# An alert on the panel's Alerts page (not only this log), once per upgrade
# and kind: <kind> <message>.
# The ids are kept (UPGRADE_ALERT_IDS, and while a roll back is possible in
# UPGRADE_ALERTS_FILE beside the journal, for the recovery of an interrupted
# run): a roll back takes back what this upgrade said about a version that
# is no longer there. The commit point drops the file (the alerts stand).
UPGRADE_ALERT_IDS=""
UPGRADE_ALERTS_FILE="/var/lib/amira-solo/upgrade.alerts"
upgrade_alert() {
    local id
    id="$(panel_psql -q -At -v ON_ERROR_STOP=1 -v kind="$1" -v msg="$2" 2>/dev/null <<'SQL' || true
INSERT INTO alerts (alert_type, severity, message) SELECT :'kind', 'warning', :'msg'
WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alert_type = :'kind' AND message = :'msg' AND NOT COALESCE(acknowledged, FALSE))
RETURNING id;
SQL
)"
    [[ "$id" =~ ^[0-9]+$ ]] || return 0
    UPGRADE_ALERT_IDS+="${UPGRADE_ALERT_IDS:+,}${id}"
    if [[ -f "$UPGRADE_JOURNAL" && ! -L "$UPGRADE_ALERTS_FILE" ]]; then
        ( umask 077; echo "$id" >> "$UPGRADE_ALERTS_FILE" ) 2>/dev/null || true
    fi
    return 0
}
# upgrade_alerts_take_back: the alerts this run raised, and those an
# interrupted run noted in UPGRADE_ALERTS_FILE, are removed.
upgrade_alerts_take_back() {
    local id ids="$UPGRADE_ALERT_IDS"
    if [[ -f "$UPGRADE_ALERTS_FILE" && ! -L "$UPGRADE_ALERTS_FILE" ]]; then
        while IFS= read -r id || [[ -n "$id" ]]; do
            [[ "$id" =~ ^[0-9]+$ ]] && ids+="${ids:+,}${id}"
        done < "$UPGRADE_ALERTS_FILE"
    fi
    if [[ -n "$ids" ]]; then
        panel_psql -q -c "DELETE FROM alerts WHERE id IN (${ids})" >/dev/null 2>&1 || true
    fi
    UPGRADE_ALERT_IDS=""
    rm -f -- "$UPGRADE_ALERTS_FILE"
}

# The mark has one meaning: a mail step (the mail base step or the
# webmail's Dovecot step) did not complete. Every upgrade runs both steps
# (a newer version, --local, and an upgrade at the same version, which
# runs them only for this mark: "run amira-solo-upgrade again"); a run in
# which both complete removes it. (A refused step leaves dovecot.conf as it
# was, a failed reload puts it back: nothing else is carried over.)
MAIL_SETUP_PENDING="/var/lib/amira-solo/mail-setup-pending"
MAIL_SETUP_OWED=0
# Due once this run turned the saved quotas on (reported with the panel up).
MAIL_QUOTA_REPORT_DUE=0
mail_setup_finish() {
    if [[ "$MAIL_SETUP_OWED" == 0 ]]; then
        rm -f -- "$MAIL_SETUP_PENDING"
    else
        # (/var/lib/amira-solo stays as it is, 0700: never widened.)
        [[ -d /var/lib/amira-solo ]] || install -d -m 0700 /var/lib/amira-solo 2>/dev/null || true
        { ( umask 077; echo owed > "$MAIL_SETUP_PENDING" ); } \
            || warn "the mark ${MAIL_SETUP_PENDING} could not be written"
        log "The mail server's setup is owed (see above): fix it, then run amira-solo-upgrade again — it retries at this version"
    fi
}

webmail_mail_step() {
    if [[ "$WEBMAIL_LIB_LOADED" != 1 ]]; then
        MAIL_SETUP_OWED=1
        warn "lib/webmail.sh was not found — the webmail's mail setup stays owed (${MAIL_SETUP_PENDING})"
        return 0
    fi
    step "Amira Webmail: Dovecot master user, trusted login source, fail2ban..."
    local why
    WEBMAIL_REFUSAL_FILE="$(mktemp)"
    export WEBMAIL_REFUSAL_FILE
    if ! install_amira_webmail_mail 2>&1 | tee -a "$LOG_FILE"; then
        warn "Amira Webmail's mail-side setup needs attention (see messages above) — mail delivery is unaffected."
        why="$(head -c 400 "$WEBMAIL_REFUSAL_FILE" 2>/dev/null || true)"
        if [[ -n "$why" ]]; then
            MAIL_SETUP_OWED=1
            # The webmail cannot sign in to Dovecot without this.
            upgrade_alert webmail "Webmail sign-in does not work: the upgrade could not set up the webmail's login in Dovecot. ${why} Fix /etc/dovecot/dovecot.conf (a backup is kept next to it), then run amira-solo-upgrade again. Upgrade log: ${LOG_FILE}"
        fi
    fi
    rm -f "$WEBMAIL_REFUSAL_FILE"; unset WEBMAIL_REFUSAL_FILE
    if command -v doveconf >/dev/null 2>&1 && ! doveconf -n >/dev/null 2>&1; then
        error "doveconf -n fails — check /etc/dovecot/dovecot.conf (backups next to it)"
    fi
}

webmail_switch_step() {
    [[ "$WEBMAIL_LIB_LOADED" == 1 ]] || return 0
    step "Amira Webmail: webmail server block → the panel; removing Roundcube..."
    if webmail_write_vhost 2>&1 | tee -a "$LOG_FILE"; then
        webmail_retire_roundcube 2>&1 | tee -a "$LOG_FILE" \
            || { warn "Roundcube was kept (see messages above); Amira Webmail works regardless. Rerun amira-solo-upgrade to retry."; return 1; }
    else
        warn "The webmail server block was not switched (see messages above); Roundcube was kept."
        return 1
    fi
}


# ─── Step 6d: Cloudflare Tunnel and real visitor IPs ───────────────────
#
# The Cloudflare Zero Trust page can serve sites, the panel and webmail
# through a Cloudflare Tunnel (cloudflared, installed only when the admin
# creates a tunnel — by the root helper installer/cloudflare-helper.sh, which
# refresh_sudoers() just installed to /usr/local/lib/amira-solo) and protect
# hostnames with Cloudflare Access. Nothing is installed here. On a server
# where cloudflared is already installed it moves to the pinned version
# (sha256-checked); everywhere else `install --only-upgrade` is not even run.
# Real visitor IPs need no step: the panel writes Cloudflare's address ranges
# (plus 127.0.0.1/::1 while a tunnel is set up) to
# /etc/nginx/conf.d/amira-real-ip.conf through the helper about 20 seconds
# after it starts (tasks::cloudflare_task), so nginx logs, limit_req,
# fail2ban and the panel see visitors behind Cloudflare. Idempotent.

cloudflare_tunnel_step() {
    local cf_helper="${AMIRA_SUDO_HELPER_DIR}/cloudflare-helper.sh"
    [[ -x "$cf_helper" ]] || return 0
    dpkg-query -W -f='${Status}' cloudflared 2>/dev/null | grep -q "install ok installed" || return 0
    step "Cloudflare Tunnel: cloudflared at the pinned version..."
    if bash "$cf_helper" install --only-upgrade >>"$LOG_FILE" 2>&1; then
        log "cloudflared $(dpkg-query -W -f='${Version}' cloudflared 2>/dev/null) (pinned)"
    else
        warn "cloudflared could not be moved to the pinned version (see ${LOG_FILE}); the tunnel keeps running on the installed one"
    fi
}

# ─── fail2ban: no private subnet in ignoreip ────────────────────────────
#
# The default ignoreip line of /etc/fail2ban/jail.d/amira.local exempts the
# loopback addresses only. An older default line that also named a private
# /24 is replaced (recognised by its SHA-256); an ignoreip line the admin
# changed is left alone. Idempotent.

F2B_OLD_IGNOREIP_SHA256=f7ccd6803f47d4d7878bb69753a9b12e6893045207f33063be6fb828c2af736b

fail2ban_ignoreip_step() {
    local jail=/etc/fail2ban/jail.d/amira.local line n=0 found=0
    [[ -f "$jail" ]] || return 0
    while IFS= read -r line; do
        n=$((n + 1))
        if [[ "$line" == ignoreip* ]] \
            && [[ "$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)" == "$F2B_OLD_IGNOREIP_SHA256" ]]; then
            found=$n
        fi
    done < "$jail"
    (( found )) || return 0
    step "fail2ban: removing the old private subnet from ignoreip..."
    sed -i "${found}s|.*|ignoreip = 127.0.0.1/8 ::1|" "$jail"
    systemctl reload fail2ban >>"$LOG_FILE" 2>&1 \
        || warn "fail2ban reload failed (see ${LOG_FILE}); the change applies at its next restart"
}

# ─── nginx: the visitor's scheme behind Cloudflare ──────────────────────
#
# Sites behind Cloudflare (proxied DNS, or the Tunnel before a site has a
# certificate) are reached over plain HTTP, so PHP saw HTTPS unset:
# WordPress built http:// links and wp-login.php/wp-admin redirected to
# themselves forever. 1.7.2 templates pass HTTPS/REQUEST_SCHEME (and
# X-Forwarded-Proto to apps) from maps that believe X-Forwarded-Proto only
# from trusted proxies. This writes the maps (same text as
# services/nginx.rs FORWARDED_PROTO_CONF; a unit test keeps them equal) and
# adds the parameters to existing site configs. Checked with nginx -t;
# everything is put back if nginx refuses it. Idempotent.

# Postfix refuses to start with an empty myhostname ("bad string length 0 < 1:
# myhostname ="). Found 2026-11-17 on a server installed with 1.1.0: mail had
# been down since its last reboot and nothing listened on 25/465/587. Give it
# the panel host name (which is what the server's reverse DNS should say) and
# start it. Does nothing when a name is set.
postfix_identity_step() {
    command -v postconf >/dev/null 2>&1 || return 0
    [[ -f /etc/postfix/main.cf ]] || return 0
    [[ -z "$(postconf -h myhostname 2>/dev/null | tr -d '[:space:]')" ]] || return 0
    local host
    host="$(panel_psql -Atc "SELECT value FROM panel_settings WHERE key = 'hostname'" 2>/dev/null | head -1 | tr -d '[:space:]')"
    [[ "$host" == *.* && "$host" != "localhost" ]] || host="$(hostname -f 2>/dev/null || true)"
    [[ "$host" == *.* ]] || { warn "Postfix has no host name and the panel host name is not a full name; set myhostname in /etc/postfix/main.cf"; return 0; }
    local domain="$host"
    # a.b.example.com -> b.example.com; example.com stays.
    [[ "$host" == *.*.* ]] && domain="${host#*.}"
    step "Postfix: setting the missing host name (${host})..."
    cp -a /etc/postfix/main.cf "/etc/postfix/main.cf.bak.$(date +%s)"
    postconf -e "myhostname = ${host}" "mydomain = ${domain}"
    if postfix check >>"$LOG_FILE" 2>&1; then
        systemctl restart postfix 2>/dev/null || true
        systemctl restart 'postfix@-' 2>/dev/null || true
    else
        warn "postfix check failed after setting myhostname — see ${LOG_FILE}"
    fi
}

# SMTPS on 465 (implicit TLS). Installs before 1.9.1 only had submission on
# 587, so mail clients set to 465 could not connect although the firewall
# allowed it. Same rules as 587 (lib/postfix.sh). The certificate is the one
# the panel deploys to Postfix (services/mail_tls.rs). Idempotent.
postfix_submissions_step() {
    command -v postconf >/dev/null 2>&1 || return 0
    [[ -f /etc/postfix/master.cf ]] || return 0
    if ! grep -q "^submissions" /etc/postfix/master.cf; then
        step "Postfix: enabling SMTPS (port 465)..."
        cp -a /etc/postfix/master.cf "/etc/postfix/master.cf.bak.$(date +%s)"
        cat >> /etc/postfix/master.cf <<'AMIRA_SMTPS_EOF'

submissions inet n      -       y       -       -       smtpd
  -o syslog_name=postfix/submissions
  -o smtpd_tls_wrappermode=yes
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_reject_unlisted_recipient=no
  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject
  -o milter_macro_daemon_name=ORIGINATING
AMIRA_SMTPS_EOF
        if postfix check >>"$LOG_FILE" 2>&1; then
            systemctl reload postfix 2>/dev/null || systemctl restart postfix || true
        else
            warn "postfix check failed after adding SMTPS — see ${LOG_FILE}"
        fi
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw allow 465/tcp comment "SMTPS" >/dev/null 2>&1 || true
    fi
    # (Loopback 465 and 587 stay open to hosting users: sites log in there
    # to send mail — lib/sandbox_firewall.sh.)
}

# ─── Postfix: senders on 587/465 must own the address ───────────────────
#
# lib/postfix.sh::amira_sender_login_setup — identity + forwarder owners in
# smtpd_sender_login_maps, reject_sender_login_mismatch on the submission
# services only (port 25 and local sendmail are unaffected). It checks with
# `postfix check` and restores main.cf/master.cf on failure. Warn-only.
postfix_sender_login_step() {
    local from_release="${1:-}" lib=""
    command -v postconf >/dev/null 2>&1 || return 0
    [[ -f /etc/postfix/master.cf ]] || return 0
    if [[ -f "${SCRIPT_DIR}/lib/postfix.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/postfix.sh"
    elif [[ -n "$from_release" && -f "$from_release/postfix.sh" ]]; then
        lib="$from_release/postfix.sh"
    fi
    if [[ -z "$lib" ]]; then
        warn "lib/postfix.sh not found — mail sender ownership not enforced on 587/465"
        return 0
    fi
    # shellcheck disable=SC1090
    source "$lib"
    step "Postfix: mailboxes may only send as themselves on 587/465..."
    if amira_sender_login_setup >>"$LOG_FILE" 2>&1; then
        log "Mail apps and webmail can send only as their own address (or a forwarder they receive)"
    else
        warn "Postfix sender ownership could not be enabled (postfix check failed; previous config kept) — see ${LOG_FILE}"
    fi
}

# ─── ProFTPD: no chroot through symlinks ────────────────────────────────
# `DefaultRoot ~` follows a symlinked home (or a link inside its path); the
# FTP jail must be the account's real home. Same line lib/proftpd.sh writes;
# the panel also leaves such homes out of the passwd file. Idempotent;
# checked with proftpd -t, restored on failure.
proftpd_chroot_symlinks_step() {
    local conf=/etc/proftpd/proftpd.conf backup
    [[ -f "$conf" ]] || return 0
    command -v proftpd >/dev/null 2>&1 || return 0
    grep -qE '^[[:space:]]*AllowChrootSymlinks[[:space:]]+off' "$conf" && return 0
    grep -qE '^[[:space:]]*DefaultRoot[[:space:]]' "$conf" || return 0
    step "ProFTPD: the FTP jail never follows a symlink..."
    backup="$(mktemp)"
    cp -p "$conf" "$backup"
    sed -i -E '/^[[:space:]]*AllowChrootSymlinks[[:space:]]/d' "$conf"
    sed -i -E '/^[[:space:]]*DefaultRoot[[:space:]]/a AllowChrootSymlinks             off' "$conf"
    if proftpd -t >>"$LOG_FILE" 2>&1; then
        systemctl reload proftpd >>"$LOG_FILE" 2>&1 || systemctl restart proftpd >>"$LOG_FILE" 2>&1 || true
        log "ProFTPD: AllowChrootSymlinks off"
    else
        cp -p "$backup" "$conf"
        warn "ProFTPD config test failed with AllowChrootSymlinks off; previous config kept — see ${LOG_FILE}"
    fi
    rm -f "$backup"
}

# ─── nginx: sites follow only their own symlinks; www-data leaves amira ─
# disable_symlinks if_not_owner in every site server block (lib + panel
# template): a site serves a link only when the link's owner also owns its
# target. www-data does not need group amira (frontend, ACME, branding are
# world-readable); it is removed, checked as www-data, and re-added if
# nginx then cannot read the panel. Each part is idempotent; nginx -t with
# restore on failure.
nginx_symlinks_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    local f backup changed=0
    backup="$(mktemp -d)"
    # Checked from the account's home (`from=/home/<user>`), not from
    # `$document_root`, so the document root itself is checked as well.
    # Suspended sites' `.conf.presuspend` copies come back on unsuspend, so
    # they are fixed too.
    local user guard
    for f in /etc/nginx/sites-available/*.conf /etc/nginx/sites-available/*.conf.presuspend; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        grep -q '^# Managed by Amira Solo' "$f" || continue
        user="$(sed -nE 's|^    root /home/([a-z][a-z0-9_]{2,31})/[^;]*;$|\1|p' "$f" | head -n1)"
        [[ -n "$user" ]] || continue
        guard="disable_symlinks if_not_owner from=/home/${user};"
        if grep -q 'disable_symlinks' "$f"; then
            grep -q 'disable_symlinks if_not_owner from=\$document_root;' "$f" || continue
            cp -p "$f" "$backup/$(basename "$f")"
            sed -i "s|disable_symlinks if_not_owner from=\\\$document_root;|${guard}|" "$f"
        else
            cp -p "$f" "$backup/$(basename "$f")"
            sed -i -E "s|^(    root /home/${user}/[^;]*;)\$|\\1\\n    ${guard}|" "$f"
        fi
        changed=1
    done
    if [[ $changed -eq 1 ]]; then
        step "nginx: sites follow only symlinks of their own files..."
        if nginx -t >>"$LOG_FILE" 2>&1; then
            systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
            log "nginx: disable_symlinks if_not_owner on every site"
        else
            for f in "$backup"/*; do
                [[ -f "$f" ]] && cp -p "$f" "/etc/nginx/sites-available/$(basename "$f")"
            done
            warn "nginx refused disable_symlinks; site configs restored — see ${LOG_FILE}"
        fi
    fi
    rm -rf "$backup"

    if id -nG www-data 2>/dev/null | tr ' ' '\n' | grep -qx amira; then
        step "nginx: www-data leaves group amira..."
        gpasswd -d www-data amira >>"$LOG_FILE" 2>&1 || return 0
        if sudo -u www-data test -x "${AMIRA_HOME}" \
            && { [[ ! -f "${AMIRA_HOME}/frontend/index.html" ]] || sudo -u www-data test -r "${AMIRA_HOME}/frontend/index.html"; } \
            && { [[ ! -d "${AMIRA_HOME}/acme-challenges" ]] || sudo -u www-data test -x "${AMIRA_HOME}/acme-challenges"; }; then
            systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
            log "www-data is no longer in group amira"
        else
            usermod -aG amira www-data >>"$LOG_FILE" 2>&1 || true
            warn "nginx could not read the panel without group amira; www-data kept in it — see ${LOG_FILE}"
        fi
    fi
}

# ─── nginx: live monitoring WebSocket ───────────────────────────────────
# The panel's `location /api/` clears Connection, so the monitoring socket
# reached the panel without the upgrade request (400, page "Offline").
# Older panel configs get the same block lib/nginx.sh now writes, before the
# terminal one. Checked with nginx -t; restored on failure. Idempotent.
nginx_monitoring_ws_step() {
    local conf=/etc/nginx/sites-available/amira-solo-panel.conf backup
    [[ -f "$conf" ]] || return 0
    grep -q 'location /api/v1/admin/monitoring/ws' "$conf" && return 0
    grep -q 'location /api/v1/terminal/' "$conf" || return 0
    step "nginx: live monitoring WebSocket..."
    backup="$(mktemp)"
    cp -a "$conf" "$backup"
    /usr/bin/python3 -I - "$conf" <<'PY'
import sys
path = sys.argv[1]
block = """    # WebSocket for live monitoring (the /api/ block above drops Upgrade)
    location /api/v1/admin/monitoring/ws {
        proxy_pass http://amira_solo_api;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

"""
text = open(path).read()
marker = "    # WebSocket proxy for terminal sessions\n"
if marker not in text:
    marker = "    location /api/v1/terminal/ {"
open(path, "w").write(text.replace(marker, block + marker, 1))
PY
    if nginx -t >>"$LOG_FILE" 2>&1; then
        systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
        log "nginx: live monitoring connects"
    else
        cp -a "$backup" "$conf"
        warn "nginx refused the monitoring WebSocket block (see ${LOG_FILE}); previous configuration restored"
    fi
    rm -f "$backup"
}

# " http2" for "listen … ssl" lines when the installed Nginx has the HTTP/2
# fixes of CVE-2026-123007 / CVE-2026-123633 ("NGINX2Shell": 1.30.7+, 1.31.9+,
# or a distribution package whose changelog names the CVE); empty otherwise,
# so the server answers HTTP/1.1 only. Unknown means off.
nginx_http2_flag() {
    local v maj min pat
    v="$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')"
    IFS=. read -r maj min pat <<<"${v:-0.0.0}"
    maj=${maj:-0}; min=${min:-0}; pat=${pat:-0}
    if (( maj >= 2 )) || (( maj == 1 && min >= 32 )) \
        || (( maj == 1 && min == 31 && pat >= 9 )) || (( maj == 1 && min == 30 && pat >= 7 )); then
        echo " http2"; return 0
    fi
    if zgrep -qs "CVE-2026-123007" /usr/share/doc/nginx/changelog.Debian.gz /usr/share/doc/nginx-common/changelog.Debian.gz 2>/dev/null; then
        echo " http2"; return 0
    fi
    echo ""
}

# NGINX2Shell (2026-11-18): unauthenticated remote code execution through
# HTTP/2 in every Nginx before 1.30.7 / 1.31.9. While the installed package
# has no fix, HTTP/2 is turned off on every listener (sites keep working over
# HTTP/1.1; the panel writes new sites the same way). Once a fixed package is
# installed, HTTP/2 is put back on the listeners this step changed.
nginx_http2_guard_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    # The list of files root edits lives in a root-only folder. A list an
    # older upgrade left in the panel's config folder is moved once; every
    # line must name a file in /etc/nginx/sites-available or conf.d (no link).
    local mark=/var/lib/amira-solo/nginx-http2-off old_mark=/opt/amira-solo/config/.nginx-http2-off backup f changed=0
    install -d -o root -g root -m 0700 /var/lib/amira-solo
    if [[ ! -e "$mark" && -f "$old_mark" && ! -L "$old_mark" ]]; then
        safe_fs read "$old_mark" - - 2>/dev/null > "${mark}.tmp" && mv -f "${mark}.tmp" "$mark"
    fi
    rm -f -- "$old_mark" 2>/dev/null || true
    if [[ -n "$(nginx_http2_flag)" ]]; then
        [[ -f "$mark" ]] || return 0
        step "nginx: this Nginx has the HTTP/2 fixes — turning HTTP/2 back on..."
        backup="$(mktemp -d)"; cp -a /etc/nginx/. "$backup/"
        while IFS= read -r f; do
            [[ "$f" =~ ^/etc/nginx/(sites-available|conf\.d)/[A-Za-z0-9._-]+\.conf$ && -f "$f" && ! -L "$f" ]] || continue
            sed -i -E '/^\s*listen\s[^;#]*\bssl\b/ { /\bhttp2\b/! s/\bssl\b/ssl http2/ }' "$f"
        done < "$mark"
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx 2>/dev/null || true; rm -f "$mark"
        else
            cp -a "$backup/." /etc/nginx/; warn "nginx: could not turn HTTP/2 back on (config test failed) — left off."
        fi
        rm -rf "$backup"
        return 0
    fi
    step "nginx: HTTP/2 off until Nginx is patched (CVE-2026-123007)..."
    backup="$(mktemp -d)"; cp -a /etc/nginx/. "$backup/"
    while IFS= read -r f; do
        f="$(readlink -f "$f")"
        sed -i -E '/^\s*listen\s/ s/\s+http2\b//' "$f"
        grep -qxF "$f" "$mark" 2>/dev/null || echo "$f" >> "$mark"
        changed=1
    done < <(grep -rlsE '^\s*listen\s[^;#]*\bhttp2\b' /etc/nginx)
    # servers mitigated by hand before this release: remember their TLS vhosts
    if [[ ! -f "$mark" ]]; then
        grep -rlsE '^\s*listen\s+(\[::\]:)?443\s+ssl\b' /etc/nginx/sites-available 2>/dev/null > "$mark" || true
    fi
    if (( changed )); then
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx 2>/dev/null || true
            log "nginx: HTTP/2 is off; sites answer over HTTP/1.1"
        else
            cp -a "$backup/." /etc/nginx/
            warn "nginx: could not turn HTTP/2 off (config test failed) — this server stays exposed to CVE-2026-123007. Remove 'http2' from the listen lines by hand."
        fi
    fi
    rm -rf "$backup"
    return 0
}

nginx_forwarded_proto_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    local conf=/etc/nginx/conf.d/amira-forwarded-proto.conf backup
    backup="$(mktemp -d /tmp/amira-nginx-fwd.XXXXXX)"
    cp -a /etc/nginx/sites-available "$backup/" 2>/dev/null || true
    [[ -d /etc/nginx/amira.d ]] && cp -a /etc/nginx/amira.d "$backup/"
    [[ -f "$conf" ]] && cp -a "$conf" "$backup/"
    step "nginx: passing the visitor's scheme (HTTPS) behind Cloudflare to sites..."
    cat > "$conf" <<'AMIRA_FWD_EOF'
# Amira Solo — the scheme visitors used, behind Cloudflare (proxied DNS and Tunnel).
# Managed by Amira Solo (services/nginx.rs, installer/solo/upgrade.sh); rewritten at every panel start.
# X-Forwarded-Proto is believed only when real_ip replaced the address, i.e. the
# request came from a network amira-real-ip.conf trusts.
map "$remote_addr|$realip_remote_addr" $amira_via_trusted_proxy {
    default 1;
    "~^([^|]*)\|\1$" 0;
}
map "$amira_via_trusted_proxy:$http_x_forwarded_proto" $amira_https {
    default $https;
    "1:https" on;
}
map "$amira_via_trusted_proxy:$http_x_forwarded_proto" $amira_scheme {
    default $scheme;
    "1:https" https;
}
AMIRA_FWD_EOF
    chmod 0644 "$conf"
    /usr/bin/python3 -I - <<'PY' >>"$LOG_FILE" 2>&1
import glob, re
files = [f for f in glob.glob("/etc/nginx/sites-available/*.conf")
         if not f.rsplit("/", 1)[-1].startswith("amira-solo-panel")]
files += glob.glob("/etc/nginx/amira.d/*/php-fastcgi.inc")
inc = re.compile(r"^(\s*)include fastcgi_params;[ \t]*$", re.M)
for f in files:
    src = open(f, encoding="utf-8").read()
    new = src
    if "$amira_https" not in new:
        new = inc.sub(lambda m: m.group(0) + "\n" + m.group(1) + "fastcgi_param HTTPS $amira_https if_not_empty;\n"
                      + m.group(1) + "fastcgi_param REQUEST_SCHEME $amira_scheme;", new)
    new = new.replace("proxy_set_header X-Forwarded-Proto $scheme;", "proxy_set_header X-Forwarded-Proto $amira_scheme;")
    if new != src:
        open(f, "w", encoding="utf-8").write(new)
        print("forwarded-proto:", f)
PY
    if nginx -t >>"$LOG_FILE" 2>&1; then
        systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
        log "nginx: sites behind Cloudflare now see HTTPS"
    else
        rm -rf /etc/nginx/sites-available && cp -a "$backup/sites-available" /etc/nginx/
        [[ -d "$backup/amira.d" ]] && rm -rf /etc/nginx/amira.d && cp -a "$backup/amira.d" /etc/nginx/
        if [[ -f "$backup/$(basename "$conf")" ]]; then cp -a "$backup/$(basename "$conf")" "$conf"; else rm -f "$conf"; fi
        warn "nginx refused the forwarded-proto change (see ${LOG_FILE}); previous configuration restored"
    fi
    rm -rf "$backup"
}

# ─── nginx: a 404 is not an error line (1.29) ──────────────────────────
# Nginx wrote one "open() ... failed (2: No such file or directory)" line to
# the site's error log for every request of a file that does not exist: a
# scanner filled 4.3 GB in two minutes. `log_not_found off` at http level (in
# the panel's conf.d/amira-log-format.conf, the same text services/nginx.rs
# LOG_FORMAT_CONF and lib/nginx.sh write — a unit test keeps them equal)
# reaches every server block, the panel's too. Idempotent; the configuration
# is tested before a reload and put back when the test fails; never a restart.
nginx_log_not_found_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    [[ -d /etc/nginx/conf.d && ! -L /etc/nginx/conf.d ]] || return 0
    local conf=/etc/nginx/conf.d/amira-log-format.conf tmp backup=""
    tmp="$(mktemp /etc/nginx/conf.d/.amira-log-format.XXXXXX)" || { warn "nginx: 404 logging not changed (no temporary file)"; return 0; }
    cat > "$tmp" <<'AMIRA_LOG_EOF'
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
    if [[ -f "$conf" && ! -L "$conf" ]] && cmp -s "$tmp" "$conf"; then
        rm -f -- "$tmp"
        return 0
    fi
    # A configuration that fails already is not touched (its error is not ours).
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
        rm -f -- "$tmp"
        warn "nginx: the configuration test fails before any change — 404 logging not changed (run the upgrade again once 'nginx -t' passes)"
        return 0
    fi
    step "nginx: requests for missing files no longer write an error line each..."
    if [[ -e "$conf" || -L "$conf" ]]; then
        backup="$(mktemp -d /var/lib/amira-solo/nginx-logfmt.XXXXXX 2>/dev/null || mktemp -d)"
        cp -aP -- "$conf" "$backup/" || { rm -f -- "$tmp"; rm -rf -- "$backup"; warn "nginx: no backup of ${conf} — 404 logging not changed"; return 0; }
    fi
    put_back() {
        if [[ -n "$backup" ]]; then
            cp -aP -- "$backup/$(basename "$conf")" "$conf.amira-restore" && mv -fT -- "$conf.amira-restore" "$conf"
        else
            rm -f -- "$conf"
        fi
    }
    chown root:root "$tmp" && chmod 0644 "$tmp" && mv -fT -- "$tmp" "$conf" \
        || { rm -f -- "$tmp"; [[ -n "$backup" ]] && rm -rf -- "$backup"; warn "nginx: ${conf} could not be replaced — 404 logging not changed"; return 0; }
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
        # The server sets log_not_found in its http context itself (nginx:
        # "directive is duplicate"): the panel's file without it (the panel
        # writes the same at its start), else the previous file again.
        sed '/^# A request for a file that does not exist/,$d' "$conf" > "$conf.amira-base" \
            && chmod 0644 "$conf.amira-base" && mv -fT -- "$conf.amira-base" "$conf"
        if ! nginx -t >>"$LOG_FILE" 2>&1; then
            put_back
            [[ -n "$backup" ]] && rm -rf -- "$backup"
            warn "nginx refused the 404 logging change (see ${LOG_FILE}); previous configuration kept"
            return 0
        fi
        log "nginx: log_not_found is already set in this server's http context; the panel's file leaves it out"
    fi
    # Nothing to reload when the file ended up as it was.
    if [[ -n "$backup" ]] && cmp -s "$backup/$(basename "$conf")" "$conf"; then
        rm -rf -- "$backup"
        return 0
    fi
    [[ -n "$backup" ]] && rm -rf -- "$backup"
    # A stopped (or masked: MiraServe) Nginx reads the file when it starts.
    if systemctl is-active --quiet nginx 2>/dev/null; then
        systemctl reload nginx >>"$LOG_FILE" 2>&1 \
            || { warn "nginx: the reload failed — missing files keep writing error lines until Nginx reloads"; return 0; }
    fi
    log "nginx: a request for a missing file is a 404 in the access log only (no error line each)"
    return 0
}

# ─── nginx: a default server on port 80 (1.29) ─────────────────────────
# A request for a name no site has — and the panel's address over plain
# HTTP — is answered by this server, never by the first site of the list.
# The same text as lib/nginx.sh
# write_default_http_server (scripts/nginx-default-server-step-test.sh
# compares). Skipped when a port-80 default server exists already (the
# package's own `default` site, an admin's); nginx -t before the reload,
# the change undone when it fails; never a restart.
nginx_default_server_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]] || return 0
    local f=/etc/nginx/sites-available/amira-solo-default.conf l=/etc/nginx/sites-enabled/amira-solo-default.conf tmp had=0
    [[ -e "$l" ]] && had=1
    if [[ $had -eq 0 ]] && grep -rlsE '^[[:space:]]*listen[[:space:]]+(\[::\]:|0\.0\.0\.0:)?80([[:space:]][^;]*)?[[:space:]]default_server' /etc/nginx/sites-enabled /etc/nginx/conf.d >/dev/null 2>&1; then
        return 0
    fi
    tmp="$(mktemp /etc/nginx/sites-available/.amira-solo-default.XXXXXX)" || return 0
    cat > "$tmp" <<'AMIRA_DEFAULT_EOF'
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
    if [[ $had -eq 1 && -f "$f" && ! -L "$f" ]] && cmp -s "$tmp" "$f"; then
        rm -f -- "$tmp"
        return 0
    fi
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
        rm -f -- "$tmp"
        warn "nginx: the configuration test fails before any change — no default server added (run the upgrade again once 'nginx -t' passes)"
        return 0
    fi
    chmod 0644 "$tmp" && mv -fT -- "$tmp" "$f" && ln -sfn -- "$f" "$l" \
        || { rm -f -- "$tmp"; warn "nginx: the default server could not be written"; return 0; }
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
        rm -f -- "$l" "$f"
        warn "nginx refused the default server (see ${LOG_FILE}); not added"
        return 0
    fi
    if systemctl is-active --quiet nginx 2>/dev/null; then
        systemctl reload nginx >>"$LOG_FILE" 2>&1 || warn "nginx: the reload failed — unknown names keep reaching a site until Nginx reloads"
    fi
    log "nginx: names no site has are closed on port 80 (default server)"
    return 0
}

# ─── GoAccess for the "Detailed report" of website analytics ────────────
#
# The domain Analytics tab's "Detailed report" runs GoAccess on the site's
# access log, but no Solo install ever installed it, so the report always
# failed. Installs the Ubuntu package when missing. Warn-only, idempotent.

goaccess_step() {
    command -v goaccess >/dev/null 2>&1 && return 0
    step "GoAccess for detailed website reports..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq goaccess >>"$LOG_FILE" 2>&1 \
        && log "GoAccess $(goaccess --version 2>/dev/null | head -1)" \
        || warn "GoAccess could not be installed (see ${LOG_FILE}); the Detailed report button will not work until it is"
}

# Panel containers with a host folder have no Docker restart policy of their
# own (dockerd would start them itself, before the pins are checked). The
# panel starts them; one created before pinning is refused with "rebuild
# it". Never fails the upgrade.
# The image of the hosting accounts' one-time
# build container (installer/solo/lib/sudoers.sh BUILDKIT_IMAGE), fetched
# now so a build does not wait for it. A failure is a warning: the first
# build fetches it then, under its own two-minute limit.
docker_buildkit_image_step() {
    local image=moby/buildkit:v0.35.0
    [[ -x /usr/bin/docker ]] || return 0
    systemctl is-active --quiet docker 2>/dev/null || return 0
    if timeout -k 10 300 /usr/bin/docker pull -q "$image" >>"$LOG_FILE" 2>&1; then
        log "Docker: the build container image ${image} is ready"
    else
        warn "Docker: the build container image ${image} could not be fetched (see ${LOG_FILE}); the first build fetches it"
    fi
    return 0
}

docker_norestart_step() {
    local helper=/usr/local/lib/amira-solo/docker-guard.sh out
    [[ -x "$helper" && -x /usr/bin/docker ]] || return 0
    systemctl is-active --quiet docker 2>/dev/null || return 0
    if out="$(timeout 120 "$helper" legacy-norestart 2>>"$LOG_FILE")"; then
        local n
        n="$(grep -c '^NORESTART ' <<<"$out" || true)"
        (( n == 0 )) || log "Docker: ${n} container(s) with host folders were stopped and lost Docker's own restart policy; the panel recreates them pinned when it starts (restarted once)"
    else
        warn "Docker: the restart policies of containers with host folders could not be checked (see ${LOG_FILE}); the panel does it at its start"
    fi
    return 0
}

# ─── amira out of the docker group ───────────────────────────────────────
#
# The panel runs all docker commands through sudo and its wrappers, so the
# panel user needs no membership of group docker. It is removed; the panel
# restart later in this upgrade drops it from the running process.
docker_group_step() {
    if id -nG amira 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        if gpasswd -d amira docker >>"$LOG_FILE" 2>&1; then
            log "Removed the panel user from the docker group (docker runs only through the checked sudo wrappers)"
        else
            warn "Could not remove amira from the docker group — run: gpasswd -d amira docker"
        fi
    fi
}

# ─── jq for the Docker Compose checker ──────────────────────────────────
#
# /usr/local/lib/amira-solo/docker-compose-up.sh (installed by
# refresh_sudoers) checks the merged compose model with jq and refuses to run
# without it. install.sh has always installed jq; this covers boxes where it
# was removed. Warn-only, idempotent.
compose_checker_deps_step() {
    command -v jq >/dev/null 2>&1 && return 0
    step "jq for the Docker Compose checker..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq jq >>"$LOG_FILE" 2>&1 \
        && log "jq installed" \
        || warn "jq could not be installed (see ${LOG_FILE}); Docker Compose deploys are refused until it is"
}

# ─── GeoIP folder for the countries of website analytics ────────────────
#
# Website analytics count page views by country from DB-IP's free country
# database, which the panel downloads into data/geoip (services::geoip). The
# panel creates the folder itself when it can; this makes sure it exists and
# belongs to the panel user. data/wordfence holds the WordPress vulnerability
# list (services::wp_vulns, Solo Full). Idempotent.
geoip_dir_step() {
    # (In the panel user's folder: made without following a link.)
    safe_mkdirs amira:amira 0755 "${AMIRA_HOME}/data" "${AMIRA_HOME}/data/geoip" "${AMIRA_HOME}/data/wordfence" 2>>"$LOG_FILE" \
        || warn "Could not create ${AMIRA_HOME}/data/geoip or data/wordfence; countries and the WordPress vulnerability list stay unavailable until they exist"
}

# ─── PostgreSQL user cluster: Docker apps and PostGIS ────────────────────
#
# lib/postgresql_user.sh (candidate locations as for refresh_sudoers()):
#   - postgresql_user_containers: Docker apps connect to 172.17.0.1:5433 with
#     the database user's password (listen address via ip_nonlocal_bind,
#     pg_hba md5 for 172.16.0.0/12, one ufw rule). Restarts the userdata
#     cluster only when its configuration changed (a few seconds).
#   - postgresql_user_postgis: the PostGIS packages only; the owner switches
#     it on per database (helper from the sudoers refresh).
# Only where the 16/userdata cluster exists. Warn-only, idempotent.

postgres_user_step() {
    local from_release="${1:-}" lib=""
    if [[ -f "${SCRIPT_DIR}/lib/postgresql_user.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/postgresql_user.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi
    [[ -n "$lib" ]] || { warn "No lib/postgresql_user.sh found — Docker access to PostgreSQL and PostGIS skipped"; return 0; }
    pg_lsclusters -h 2>/dev/null | grep -q "16.*userdata" || return 0
    # shellcheck source=installer/solo/lib/postgresql_user.sh
    # shellcheck disable=SC1090
    source "$lib"
    step "PostgreSQL: Docker apps access and PostGIS packages..."
    if postgresql_user_containers >>"$LOG_FILE" 2>&1; then
        if [[ "${PG_CONTAINERS_CHANGED:-0}" == 1 ]]; then log "Docker apps can reach PostgreSQL at 172.17.0.1:5433"; fi
    else
        warn "Docker apps cannot reach PostgreSQL at 172.17.0.1:5433 (see ${LOG_FILE})"
    fi
    if postgresql_user_postgis >>"$LOG_FILE" 2>&1; then
        # `if`, not `[[ ]] && log`: as the function's last command a false
        # test made the whole step fail under set -e (every second upgrade).
        if [[ "${PG_POSTGIS_INSTALLED:-0}" == 1 ]]; then log "PostGIS installed — it can be switched on per database"; fi
    else
        warn "PostGIS could not be installed (see ${LOG_FILE})"
    fi
}

# ─── PostgreSQL survives an OOM kill; swap on small servers ─────────────
#
# lib/postgresql.sh: a systemd drop-in for every cluster (OOMPolicy=continue,
# Restart=on-failure) and, with <= 16 GB RAM and no swap, a swap file. One
# OOM kill otherwise stopped the customer database cluster for an hour (a Pro
# server, 2026-11-08). Idempotent; restarts nothing.
postgres_resilience_step() {
    local from_release="${1:-}" lib=""
    if [[ -f "${SCRIPT_DIR}/lib/postgresql.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/postgresql.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi
    [[ -n "$lib" ]] || { warn "No lib/postgresql.sh found — PostgreSQL restart policy and swap skipped"; return 0; }
    # shellcheck source=installer/solo/lib/postgresql.sh
    # shellcheck disable=SC1090
    source "$lib"
    if ! postgresql_resilience >>"$LOG_FILE" 2>&1; then warn "Could not add the PostgreSQL restart policy (see ${LOG_FILE})"; fi
    if ! ensure_swap >>"$LOG_FILE" 2>&1; then warn "Could not add a swap file (see ${LOG_FILE})"; fi
}

# ─── Node.js + PM2 for Node.js apps, Composer for Laravel ────────────────
#
# Installs from the release package never got Node.js (it was treated as a
# build tool) nor Composer, so Node.js apps could not start and Laravel
# installs failed ("system command failed"). Installs the pinned Node.js
# LTS, PM2 and Composer (installer/lib/pinned_tools.sh); a node/pm2 in
# /usr/local/bin that Amira does not manage is left alone. Idempotent.

node_runtime_step() {
    local pinned="$1"
    [[ -f "$pinned" ]] || { warn "pinned_tools.sh not in this release — Node.js runtime step skipped"; return 0; }
    # shellcheck disable=SC1090
    source "$pinned"
    declare -F install_pinned_nodejs >/dev/null || return 0
    step "Node.js runtime for Node.js apps (pinned Node.js + PM2)..."
    local node_before node_after unit user_of_unit
    node_before="$(/usr/local/bin/node --version 2>/dev/null || true)"
    install_pinned_nodejs >>"$LOG_FILE" 2>&1 \
        && log "Node.js $(/usr/local/bin/node --version 2>/dev/null), PM2 $(cat /opt/amira-node/current/lib/node_modules/pm2/package.json 2>/dev/null | grep -m1 '"version"' | cut -d'"' -f4)" \
        || warn "Node.js/PM2 could not be installed (see ${LOG_FILE}); Node.js apps will not start until they are"
    # Running apps keep the old Node.js until their PM2 daemon restarts:
    # restart each pm2-<user> unit (pm2 kill + resurrect), one at a time.
    # Never `pm2 update`: it kills the daemon outside systemd and the apps
    # stay down.
    node_after="$(/usr/local/bin/node --version 2>/dev/null || true)"
    if [[ -n "$node_before" && "$node_after" != "$node_before" ]]; then
        for unit in $(systemctl list-units --type=service --state=active --no-legend --plain 'pm2-*' 2>/dev/null | awk '{print $1}'); do
            user_of_unit="${unit%.service}"; user_of_unit="${user_of_unit#pm2-}"
        if systemctl restart "$unit" && sleep 2 && systemctl is-active --quiet "$unit"; then
                log "Node.js apps of ${user_of_unit} restarted on ${node_after}"
            else
                warn "${unit} did not come back after the Node.js update — check: systemctl status ${unit}"
            fi
        done
    fi
    if declare -F install_pinned_composer >/dev/null; then
        install_pinned_composer >>"$LOG_FILE" 2>&1 \
            && log "Composer ${AMIRA_COMPOSER_VERSION:-}" \
            || warn "Composer could not be installed (see ${LOG_FILE}); Laravel installs will fail until it is"
    fi
    # AWS CLI for S3/R2 backup destinations (never installed before 1.18.5).
    if declare -F install_pinned_awscli >/dev/null; then
        install_pinned_awscli >>"$LOG_FILE" 2>&1 \
            && log "AWS CLI ${AMIRA_AWSCLI_VERSION:-}" \
            || warn "AWS CLI could not be installed (see ${LOG_FILE}); S3/R2 backup destinations will not work"
    fi
    # code-server (Open in VS Code) at the pinned release, with its bundled
    # Node.js replaced by the pinned fixed one. Upgrades used to leave the
    # version the installer first put there. Not installed stays not installed.
    if declare -F install_pinned_code_server >/dev/null; then
        install_pinned_code_server --only-upgrade >>"$LOG_FILE" 2>&1 \
            && log "code-server $(dpkg-query -W -f='${Version}' code-server 2>/dev/null || echo 'not installed') (Node.js $(/usr/lib/code-server/lib/node --version 2>/dev/null || echo -))" \
            || warn "code-server was not updated (see ${LOG_FILE}); the installed version keeps working"
    fi
}

# ─── Node.js apps: PM2 in the account's own service ─────────────────────
#
# Up to 1.28.3 the PM2 daemon that runs an account's Node.js apps was a
# child of the panel (`pm2` starts its daemon under whoever calls it): it
# lived in amira-solo.service's control group, so stopping the panel — this
# upgrade, any restart, a reboot — killed every app, and nothing started
# them again. From 1.28.4 the daemon runs in pm2-<user>.service.
#
# This step runs BEFORE the panel is stopped: each daemon found outside its
# unit is saved (`pm2 save --force`, so apps that were never saved — MCP
# deploys — are kept, with their environment), stopped, and started again by
# the unit. One restart of that account's apps, a few seconds; after that
# the panel's stop no longer touches them. A suspended account's list is
# saved but its apps are not moved (they stop with the panel and come back
# when the account is unsuspended). Idempotent: a daemon already in its
# unit is left alone.
#
# The unit text is the one services/pm2.rs writes (unit_text); a test there
# compares the two.

pm2_unit_text() { # <user>
    local user="$1"
    cat <<EOF
# amira-pm2-unit 2
[Unit]
Description=PM2 process manager for ${user}
After=network.target

[Service]
Type=forking
User=${user}
Group=${user}
Environment=PM2_HOME=/home/${user}/.pm2
Environment=PATH=/usr/local/bin:/usr/bin:/bin
PIDFile=/home/${user}/.pm2/pm2.pid
Restart=on-failure
ExecStart=/usr/local/bin/pm2 ping
ExecStartPost=-/usr/local/bin/pm2 resurrect
ExecReload=/usr/local/bin/pm2 reload all
ExecStop=/usr/local/bin/pm2 kill
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/home/${user}
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
}

pm2_as() { # <user> <pm2 args...>
    local user="$1"; shift
    (cd "/home/${user}" && timeout 60 runuser -u "$user" -- env -i HOME="/home/${user}" \
        PM2_HOME="/home/${user}/.pm2" PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/pm2 "$@")
}

pm2_units_step() {
    [[ -x /usr/local/bin/pm2 ]] || return 0
    local pid user unit unit_file tries
    for pid in $(pgrep -f '^PM2 v[0-9.]+: God Daemon' 2>/dev/null || true); do
        user="$(stat -c %U "/proc/${pid}" 2>/dev/null)" || continue
        [[ "$user" =~ ^[a-z][a-z0-9_]{2,31}$ ]] || continue
        # Only the panel's hosting accounts, with PM2 in its usual place.
        id -nG "$user" 2>/dev/null | tr ' ' '\n' | grep -qx amira-hosting || continue
        [[ "$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null)" == *"(/home/${user}/.pm2)"* ]] || continue
        unit="pm2-${user}.service"
        unit_file="/etc/systemd/system/${unit}"
        if grep -q "/${unit}\$" "/proc/${pid}/cgroup" 2>/dev/null; then
            continue
        fi
        step "Node.js apps of ${user}: moving PM2 into ${unit}..."
        pm2_as "$user" save --force >>"$LOG_FILE" 2>&1 \
            || { warn "pm2 save failed for ${user} — its apps are left as they are (they stop with the panel; redeploy them)"; continue; }
        # A daemon with nothing in it (the account's last app was deleted):
        # no service for an account without apps.
        # Read as the account (its file: a link or a FIFO there must not
        # make root read or hang).
        if ! runuser -u "$user" -- timeout 10 grep -q '"pm_exec_path"' "/home/${user}/.pm2/dump.pm2" 2>/dev/null; then
            pm2_as "$user" kill >>"$LOG_FILE" 2>&1 || true
            log "${user} has no app under PM2: its idle PM2 daemon was stopped, no service made"
            continue
        fi
        if [[ "$(getent passwd "$user" | cut -d: -f7)" == */nologin ]]; then
            log "${user} is suspended: its apps are saved, not moved (they start when the account is unsuspended)"
            continue
        fi
        if ! head -1 "$unit_file" 2>/dev/null | grep -qx '# amira-pm2-unit 2'; then
            pm2_unit_text "$user" > "${unit_file}.new" && chmod 644 "${unit_file}.new" && mv -f "${unit_file}.new" "$unit_file"
            systemctl daemon-reload
        fi
        pm2_as "$user" kill >>"$LOG_FILE" 2>&1 || true
        tries=0
        while [[ -d "/proc/${pid}" && $tries -lt 20 ]]; do sleep 0.5; tries=$((tries + 1)); done
        # Only that account's own PM2 daemon, never a process that took its
        # number since.
        [[ -d "/proc/${pid}" ]] && pkill -KILL -u "$user" -f '^PM2 v' 2>/dev/null
        systemctl enable "$unit" >>"$LOG_FILE" 2>&1 || true
        if systemctl start "$unit" >>"$LOG_FILE" 2>&1 && systemctl is-active --quiet "$unit"; then
            log "Node.js apps of ${user} now run in ${unit} (restarted once); the panel no longer stops them"
        else
            warn "${unit} did not start — the panel starts it when it comes back; check: systemctl status ${unit}"
        fi
    done
    return 0
}

# ─── Hotlink protection that Nginx accepts (1.28.5) ─────────────────────
# Up to 1.28.4 the hotlink snippet said `valid_referers [none] server_names
# <domain> www.<domain> …`. `server_names` already holds the server block's
# names, so Nginx refused its whole configuration ([emerg] conflicting
# parameter "<domain>"): every later reload failed and the next restart left
# the server without sites. The site's own names are taken out of every
# hotlink snippet — the same line the panel writes now (`server_names` plus
# the extra allowed domains). Runs before any step that reloads Nginx.
# ─── App variables out of the unit files (1.28.6) ──────────────────────
# An app's variables (passwords, keys) are kept in a root-only file, not in
# its unit (a unit's text is readable by every local account).
# The panel's own command does the move, with the same code that writes a
# unit at a Start: a unit is migrated only when it is byte for byte what
# 1.28.5 wrote for that app, no drop-in or alias changes its variables — then systemd gets exactly the same environment. Every
# other unit (hand-edited, drop-ins, unusual) is left EXACTLY as it is and
# named here; the panel keeps writing such a unit the 1.28.5 way (arbitrary
# unit syntax is not parsed).
app_env_files_step() {
    compgen -G "/etc/systemd/system/amira-app-*.service" >/dev/null || return 0
    local out rc=0 moved
    systemctl daemon-reload 2>/dev/null || true
    out="$(cd / && runuser -u amira -- "${AMIRA_HOME}/bin/amira-solo" migrate-app-env 2>&1)" || rc=$?
    [[ $rc -eq 0 ]] || warn "App units: the move stopped ($(grep -vE '^(MIGRATED|LEFT|FAILED) ' <<<"${out:-error}" | tail -2)); units not named below as moved are as they were"
    moved="$(grep -c '^MIGRATED ' <<<"$out" || true)"
    # Always: also after a run that stopped without saying what it did.
    systemctl daemon-reload 2>/dev/null || warn "App units: systemd could not reload its units — run: systemctl daemon-reload"
    if [[ "${moved:-0}" != 0 ]]; then
        log "App units: the variables of ${moved} app(s) are in root-only files now (/etc/amira-solo/app-env)"
    fi
    if grep -q '^LEFT \|^FAILED ' <<<"$out"; then
        warn "App units not migrated — left exactly as they were unless FAILED says otherwise (hand-edited / drop-ins / unusual):"
        grep '^LEFT \|^FAILED ' <<<"$out" | sed 's/^LEFT /  /; s/^FAILED /  FAILED: /' | tee -a "$LOG_FILE" >&2
    fi
    # A unit LEFT as it was is the step's answer; a run that stopped or a
    # unit that FAILED is not done, and the post-upgrade mark is not set.
    [[ $rc -eq 0 ]] && ! grep -q '^FAILED ' <<<"$out"
}

# ─── Apps left running by a deleted domain (1.28.5) ────────────────────
# Up to 1.28.5 a domain delete removed the apps' rows but not their
# processes: a unit or PM2 process kept its port, and the panel later gave
# that port to a new app. They are customer processes, so the
# upgrade only LISTS them — the admin decides (systemctl disable --now
# <unit>, or `pm2 delete <name>` as the account). The list is kept in
# /var/lib/amira-solo/orphan-apps.txt; the panel no longer gives their ports
# to new apps.
orphan_apps_step() {
    local rows out
    rows="$(panel_psql -Atc "SELECT ac.system_username || ' ' || ap.name FROM apps ap JOIN accounts ac ON ac.id = ap.account_id WHERE ap.status IS DISTINCT FROM 'deleted' AND ac.system_username IS NOT NULL" 2>/dev/null)" || {
        warn "Apps left by deleted domains: the app list could not be read; not checked"
        return 0
    }
    out="$(ORPHAN_ROWS="$rows" /usr/bin/python3 -I - <<'PY'
import json, os, re, stat, subprocess
SAFE = re.compile(r"[A-Za-z0-9_.-]{1,128}")

def show(x):
    """A tenant's text, for root's terminal: a plain name or a placeholder."""
    x = str(x)
    return x if SAFE.fullmatch(x) else "<unusual name>"

def run(args, **kw):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=20, cwd="/", **kw)
    except (subprocess.TimeoutExpired, OSError):
        return None

# Popped: the tenants' PM2 below never sees other accounts' names.
rows = [l.split(" ", 1) for l in os.environ.pop("ORPHAN_ROWS", "").splitlines() if " " in l]
known_units = {f"amira-app-{u}-{a}" for u, a in rows}
by_user = {}
for u, a in rows:
    by_user.setdefault(u, set()).update({f"{u}-{a}", a})
out = []
UNITS = "/etc/systemd/system"
for name in sorted(os.listdir(UNITS)):
    m = re.fullmatch(r"(amira-app-[A-Za-z0-9_.-]{1,128})\.service", name)
    if not m or m.group(1) in known_units:
        continue
    port = ""
    try:
        fd = os.open(os.path.join(UNITS, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            if stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                ports = re.findall(r'^Environment="?PORT=([0-9]{1,5})', fh.read(1 << 20).decode("utf-8", "replace"), re.M)
                port = ports[-1] if ports else ""
    except OSError:
        pass
    r = run(["systemctl", "is-active", m.group(1)])
    state = show(r.stdout.strip()) if r and r.stdout.strip() else "unknown"
    out.append(f"unit {m.group(1)}: {state}{', port ' + port if port else ''}")
pm2_users = []
for name in sorted(os.listdir(UNITS)):
    m = re.fullmatch(r"pm2-(usr_[a-z0-9_]{1,28})\.service", name)
    if not m:
        continue
    user = m.group(1)
    # Only a running PM2 is asked (`pm2 jlist` would start a daemon).
    r = run(["systemctl", "is-active", "--quiet", f"pm2-{user}.service"])
    if not r or r.returncode != 0:
        continue
    r = run(["runuser", "-u", user, "--", "/usr/bin/env", "-i", f"HOME=/home/{user}", f"PM2_HOME=/home/{user}/.pm2", "PATH=/usr/local/bin:/usr/bin:/bin", "/usr/local/bin/pm2", "jlist"])
    procs = None
    if r:
        # The list is the JSON line; PM2 may print notices ("[PM2] …") before it.
        for line in reversed(r.stdout.splitlines()[-50:]):
            if line.lstrip().startswith("["):
                try:
                    procs = json.loads(line)
                    break
                except ValueError:
                    continue
        if procs is None and r.returncode == 0 and not r.stdout.strip():
            procs = []
    if not isinstance(procs, list):
        out.append(f"pm2 of {user}: its process list could not be read")
        pm2_users.append(user)
        continue
    for p in procs:
        if not isinstance(p, dict):
            continue
        n = str(p.get("name") or "")
        if n in by_user.get(user, set()):
            continue
        env = p.get("pm2_env") if isinstance(p.get("pm2_env"), dict) else {}
        inner = env.get("env") if isinstance(env.get("env"), dict) else {}
        port = env.get("PORT") or inner.get("PORT") or ""
        port = str(port) if re.fullmatch(r"[0-9]{1,5}", str(port)) else ""
        out.append(f"pm2 process {show(n)} of {user}: {show(env.get('status', 'unknown'))}{', port ' + port if port else ''}")
        if user not in pm2_users:
            pm2_users.append(user)
print("\n".join(out))
PY
)" || { warn "Apps left by deleted domains: not checked (${out:-error})"; return 0; }
    [[ -d /var/lib/amira-solo ]] || install -d -m 0700 /var/lib/amira-solo 2>/dev/null || true
    if [[ -z "$out" ]]; then
        rm -f /var/lib/amira-solo/orphan-apps.txt
        return 0
    fi
    # Root's only: it names other accounts' processes.
    rm -f /var/lib/amira-solo/orphan-apps.txt
    ( umask 077; printf '%s\n' "$out" > /var/lib/amira-solo/orphan-apps.txt )
    chmod 0600 /var/lib/amira-solo/orphan-apps.txt
    warn "App processes with no app in the panel (left by a domain deleted on 1.28.5 or earlier)."
    warn "They were NOT stopped: they may be yours. A port they listen on is not given to new apps."
    warn "Look at them with 'systemctl status <unit>' or, for PM2, 'pm2 ls' run as that user"
    warn "(runuser -u <user> -- pm2 ls). The list is kept in /var/lib/amira-solo/orphan-apps.txt:"
    while IFS= read -r l; do warn "  ${l}"; done <<<"$out"
    return 0
}

# ─── The panel's unit: no ProtectKernelTunables ─────────────────────────
# ProtectKernelTunables in amira-solo.service made bubblewrap's /proc mount
# fail: every sandboxed terminal answered "system command failed".
# The line goes; the unit is otherwise the admin's. Restored with the unit on
# a roll back (SYSTEM_PATHS).
panel_unit_sandbox_step() {
    local unit=/etc/systemd/system/amira-solo.service
    [[ -f "$unit" && ! -L "$unit" ]] || return 0
    grep -q '^ProtectKernelTunables=yes' "$unit" || return 0
    sed -i '/^ProtectKernelTunables=yes$/d' "$unit" || return 1
    systemctl daemon-reload 2>/dev/null || true
    log "amira-solo.service: ProtectKernelTunables removed (the terminal sandbox needs its own /proc)"
}

# suspend_marks_only_added <before> <after>: <after> is <before> plus only
# the suspension marker and its `return 503` line (white space aside).
suspend_marks_only_added() {
    # Strict, line by line (white space is never squashed across lines, so
    # a `#` comment cannot take in a directive): every line of <before> is
    # in <after>,
    # unchanged and in order; the only lines added are pairs of exactly
    # "    # AMIRA ACCOUNT SUSPENDED" followed by its `return 503` line; and
    # the one change to an old line is the panel's split right after a
    # server block's `{` (a directive on the same line goes after the pair).
    /usr/bin/python3 -I - "$1" "$2" <<'PY'
import sys
# Bytes, split on \n only: nginx ends a `#` comment only at \n, and text
# mode would also break lines at a lone \r.
MARK = b"    # AMIRA ACCOUNT SUSPENDED"
RET = b'    return 503 "This hosting account has been suspended.\\n";'
def opener(head):
    """The part before a split: a server block's opener, never a comment."""
    h = head.strip()
    if not h.endswith(b"{") or b"#" in h or b"\r" in head:
        return False
    word = h[:-1].strip().strip(b"'\"")
    return word in (b"server", b"")
try:
    with open(sys.argv[1], "rb") as fh:
        before = fh.read().split(b"\n")
    with open(sys.argv[2], "rb") as fh:
        after = fh.read().split(b"\n")
except OSError:
    sys.exit(1)
i = j = 0
while i < len(before):
    if j < len(after) and after[j] == before[i]:
        i += 1; j += 1
        continue
    if j + 1 < len(after) and after[j] == MARK and after[j + 1] == RET:
        j += 2
        continue
    # `server {<directive>` split: "<head>{" / MARK / RET / "<rest>".
    line = before[i]
    if (j + 3 < len(after) and opener(after[j]) and after[j + 1] == MARK and after[j + 2] == RET
            and after[j] + after[j + 3] == line and after[j + 3].strip()):
        i += 1; j += 4
        continue
    sys.exit(1)
while j + 1 < len(after) and after[j] == MARK and after[j + 1] == RET:
    j += 2
sys.exit(0 if j == len(after) else 1)
PY
}

# ─── Suspended accounts: every server block answers 503 ────────────────
# Every server block of a site's Nginx file that carries the suspension
# marker gets it — the port-80 block and the HTTPS block alike; nginx -t,
# reload, files put back when the test fails.
suspended_sites_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    local marker='# AMIRA ACCOUNT SUSPENDED' f backup="" n=0
    local pending=/var/lib/amira-solo/suspend-reload-pending was_pending=0
    [[ ! -e "$pending" ]] || was_pending=1
    for f in /etc/nginx/sites-available/*.conf; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        grep -qxF "    $marker" "$f" || continue
        # The panel's own code finds the server blocks (nginx's syntax).
        if ! (cd / && runuser -u amira -- "${AMIRA_HOME}/bin/amira-solo" suspend-marks) < "$f" > "${f}.amira-susp.tmp"; then
            rm -f "${f}.amira-susp.tmp"
            warn "nginx: $(basename "$f") of a suspended account could not be completed — check it"
            continue
        fi
        if cmp -s "$f" "${f}.amira-susp.tmp"; then rm -f "${f}.amira-susp.tmp"; continue; fi
        # The command runs as the panel user: its answer may only ADD the
        # suspension lines — the rest, white space aside, must be the file as
        # it was.
        if ! suspend_marks_only_added "$f" "${f}.amira-susp.tmp"; then
            rm -f "${f}.amira-susp.tmp"
            warn "nginx: $(basename "$f"): the completed file changes more than the suspension lines — not changed, check it"
            continue
        fi
        if [[ -z "$backup" ]]; then
            step "nginx: suspended accounts answer 503 on HTTPS too..."
            install -d -m 0700 /var/lib/amira-solo && backup=$(mktemp -d /var/lib/amira-solo/suspend-backup.XXXXXX) \
                || { rm -f "${f}.amira-susp.tmp"; warn "nginx: no place for a backup — ${f##*/} not changed"; return 1; }
            # Before the first change: a run that stops here is taken up by
            # the next one.
            : > "$pending" && sync -- "$pending" || { rm -f "${f}.amira-susp.tmp"; rm -rf "$backup"; warn "nginx: no reload mark — ${f##*/} not changed"; return 1; }
        fi
        # Never without a backup; one that cannot be written is put back.
        cp -a "$f" "${backup}/.part" && mv -fT "${backup}/.part" "${backup}/${f##*/}" || { rm -f "${f}.amira-susp.tmp" "${backup}/.part"; warn "nginx: no backup of ${f##*/} — not changed"; continue; }
        chmod --reference="$f" "${f}.amira-susp.tmp" && chown --reference="$f" "${f}.amira-susp.tmp" && mv -fT "${f}.amira-susp.tmp" "$f" \
            || { rm -f "${f}.amira-susp.tmp"; warn "nginx: ${f##*/} could not be replaced — as it was"; continue; }
        n=$((n + 1))
    done
    # A reload that failed in an earlier run is tried again, also when the
    # files already match.
    [[ -n "$backup" || -e "$pending" ]] || return 0
    if ! nginx -t >/dev/null 2>&1; then
        if [[ -n "$backup" ]]; then
            local b back=1
            for b in "${backup}"/*.conf; do
                [[ -f "$b" ]] || continue
                cp -a "$b" "/etc/nginx/sites-available/${b##*/}.amira-susp.tmp" && mv -fT "/etc/nginx/sites-available/${b##*/}.amira-susp.tmp" "/etc/nginx/sites-available/${b##*/}" \
                    || { back=0; rm -f "/etc/nginx/sites-available/${b##*/}.amira-susp.tmp"; }
            done
            if [[ $back -eq 0 ]]; then
                warn "nginx: the configuration test failed and a suspended site's file could not be put back — the originals are in ${backup}"
                return 1
            fi
            rm -rf "$backup"
            # The running configuration is the files' again; only an earlier
            # run's mark stays.
            [[ $was_pending -eq 1 ]] || rm -f "$pending"
            warn "nginx: suspended sites could not be completed (configuration test failed) — left as they were"
            [[ $was_pending -eq 0 ]] || return 1
        else
            warn "nginx: the configuration test fails, the suspension reload stays pending (next run)"
            return 1
        fi
        return 0
    fi
    # Nginx that does not run loads the files when it starts.
    if ! systemctl is-active --quiet nginx 2>/dev/null || systemctl reload nginx 2>/dev/null; then
        rm -f "$pending"
        rm -rf /var/lib/amira-solo/suspend-backup.*
        log "nginx: ${n} suspended site(s) answer 503 on every server block"
        return 0
    fi
    warn "nginx: the reload FAILED — a suspended site's HTTPS block may still serve until Nginx reloads. Backup: ${backup:-none}; the next upgrade run tries the reload again."
    return 1
}

hotlink_repair_step() {
    command -v nginx >/dev/null 2>&1 || return 0
    local dir=/etc/nginx/amira.d f d backup="" pre_ok=0 n=0
    [[ -d "$dir" ]] || return 0
    nginx -t >/dev/null 2>&1 && pre_ok=1
    for f in "$dir"/*/hotlink.conf; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        d=$(basename "$(dirname "$f")")
        awk -v d="$d" '/^[ \t]*valid_referers[ \t]/ { for (i = 2; i <= NF; i++) { w = $i; sub(/;$/, "", w); if (w == d || w == "www." d) found = 1 } }
            END { exit !found }' "$f" || continue
        if [[ -z "$backup" ]]; then
            step "nginx: repairing hotlink protection (it stopped Nginx from loading its configuration)..."
            backup=$(mktemp -d /tmp/amira-hotlink.XXXXXX)
        fi
        mkdir -p "${backup}/${d}" && cp -a "$f" "${backup}/${d}/hotlink.conf"
        awk -v d="$d" '/^[ \t]*valid_referers[ \t]/ {
                indent = $0; sub(/[^ \t].*$/, "", indent); out = indent "valid_referers"
                for (i = 2; i <= NF; i++) { w = $i; sub(/;$/, "", w); if (w == "" || w == d || w == "www." d) continue; out = out " " w }
                print out ";"; next
            }
            { print }' "${backup}/${d}/hotlink.conf" > "$f"
        log "nginx: hotlink protection of ${d} repaired"
        n=$((n + 1))
    done
    [[ -n "$backup" ]] || return 0
    if nginx -t >/dev/null 2>&1; then
        systemctl reload nginx 2>/dev/null || warn "nginx: reload failed after the hotlink repair"
        log "nginx: ${n} hotlink snippet(s) repaired; configuration test OK"
    elif (( pre_ok )); then
        for f in "$backup"/*/hotlink.conf; do
            d=$(basename "$(dirname "$f")")
            cp -a "$f" "${dir}/${d}/hotlink.conf"
        done
        warn "nginx: the hotlink repair did not pass the configuration test — the previous snippets are back"
    else
        warn "nginx: hotlink snippets repaired, but the configuration test still fails for another reason:"
        nginx -t 2>&1 | tail -n 5 | tee -a "$LOG_FILE" || true
    fi
    rm -rf "$backup"
    return 0
}

# wp-xmlrpc*.conf of releases up to 1.28.x: root:root 0600. The panel's own
# writers fix the mode of every other snippet at their next write (the panel's
# start rewrites most); this one has no start-up writer and stayed 0600 (VM
# 134). Only a file holding EXACTLY the panel's block gets 0644: anything else
# may hold a hand-written secret and is left alone (rewrite-snippets lists it).
# The mode only: no reload needed.
xmlrpc_mode_step() {
    local f n=0
    for f in /etc/nginx/amira.d/*/wp-xmlrpc*.conf; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        [[ "$(stat -c '%a %u' -- "$f")" == "644 0" ]] && continue
        [[ "$(stat -c %u -- "$f")" == 0 ]] || continue
        xmlrpc_block_text "$f" || continue
        chmod 0644 -- "$f" && n=$((n + 1))
    done
    (( n == 0 )) || log "nginx: ${n} WordPress xmlrpc.php block(s) given the panel's mode 0644"
    return 0
}

# xmlrpc_block_text <file>: the file is exactly the panel's xmlrpc.php block
# (wp_toolkit::xmlrpc_snippet).
xmlrpc_block_text() {
    /usr/bin/python3 -I - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="strict").read()
pat = (r"# Managed by Amira Solo \u2014 WordPress Security: block xmlrpc\.php \(brute-force target\)\n"
       r"location = /(?:[A-Za-z0-9._-]+/)*xmlrpc\.php \{\n    deny all;\n\}\n")
sys.exit(0 if re.fullmatch(pat, text) else 1)
PY
}

# ─── PHP: each account's temporary files stay private (1.28.5) ──────────
# Each pool the panel manages gets the lines the panel writes now
# (open_basedir without the shared /tmp; upload_tmp_dir, sys_temp_dir,
# soap.wsdl_cache_dir = /home/<user>/tmp), the account's tmp
# folder is made owner-only AS the account (never follows the account's
# symlinks as root), then each PHP-FPM version is tested and reloaded. A
# version whose test or reload fails gets its previous pools back.
php_tmp_private_check() { # <pool file> <user>
    local f=$1 u=$2 k
    grep -E '^php_admin_value\[open_basedir\]' "$f" | grep -qE '[=:][ ]*/tmp/?[ ]*(:|$)' && return 1
    grep -qE '^php_admin_value\[open_basedir\]' "$f" || return 1
    for k in session.save_path upload_tmp_dir sys_temp_dir soap.wsdl_cache_dir; do
        grep -qxF "php_admin_value[${k}] = /home/${u}/tmp" "$f" || return 1
    done
    # 1.29: TMPDIR/TMP/TEMP for the C libraries of extensions too.
    for k in TMPDIR TMP TEMP; do
        grep -qxF "env[${k}] = /home/${u}/tmp" "$f" || return 1
    done
    return 0
}

php_tmp_private_step() {
    local pooldir ver f u fpm backup changed ok users=() seen=" "
    compgen -G "/etc/php/*/fpm/pool.d/usr_*.conf" >/dev/null || return 0
    for pooldir in /etc/php/*/fpm/pool.d; do
        ver=$(basename "$(dirname "$(dirname "$pooldir")")")
        [[ "$ver" =~ ^[0-9]+\.[0-9]+$ ]] || continue
        backup=""; changed=()
        for f in "$pooldir"/usr_*.conf; do
            [[ -f "$f" && ! -L "$f" ]] || continue
            u=$(basename "$f" .conf)
            [[ "$u" =~ ^usr_[a-z0-9_]+$ ]] && id -u "$u" >/dev/null 2>&1 || continue
            head -n 1 "$f" | grep -q '^; Managed by Amira Solo' || continue
            [[ "$seen" == *" $u "* ]] || { seen+="$u "; users+=("$u"); }
            php_tmp_private_check "$f" "$u" && continue
            if [[ -z "$backup" ]]; then
                step "PHP ${ver}: keeping each account's temporary files private..."
                backup=$(mktemp -d /tmp/amira-php-pools.XXXXXX)
            fi
            cp -a "$f" "${backup}/"
            awk -v t="/home/${u}/tmp" -v ssp="$(grep -c '^php_admin_value\[session\.save_path\]' "${backup}/$(basename "$f")")" '
                function tmp_lines(with_ssp) {
                    if (with_ssp) print "php_admin_value[session.save_path] = " t
                    print "php_admin_value[upload_tmp_dir] = " t
                    print "php_admin_value[sys_temp_dir] = " t
                    print "php_admin_value[soap.wsdl_cache_dir] = " t
                    print "env[TMPDIR] = " t
                    print "env[TMP] = " t
                    print "env[TEMP] = " t
                }
                /^php_admin_value\[(upload_tmp_dir|sys_temp_dir|soap\.wsdl_cache_dir)\]/ { next }
                /^env\[(TMPDIR|TMP|TEMP)\]/ { next }
                /^php_admin_value\[open_basedir\]/ {
                    v = $0; sub(/^[^=]*=[ \t]*/, "", v); n = split(v, p, ":"); out = ""
                    for (i = 1; i <= n; i++) { q = p[i]; gsub(/[ \t]/, "", q); r = q; sub(/\/+$/, "", r); if (r == "/tmp" || q == "") continue; out = (out == "" ? q : out ":" q) }
                    print "php_admin_value[open_basedir] = " out
                    if (ssp == 0) tmp_lines(1)
                    next
                }
                /^php_admin_value\[session\.save_path\]/ { if (!done) tmp_lines(1); done = 1; next }
                { print }' "${backup}/$(basename "$f")" > "$f"
            if php_tmp_private_check "$f" "$u"; then
                changed+=("$u")
            else
                cp -a "${backup}/$(basename "$f")" "$f"
                warn "PHP ${ver}: the pool of ${u} has an unexpected form — left as it was (check ${f} by hand)"
            fi
        done
        [[ ${#changed[@]} -gt 0 ]] || { [[ -n "$backup" ]] && rm -rf "$backup"; continue; }
        for u in "${changed[@]}"; do
            runuser -u "$u" -- mkdir -p -m 0700 -- "/home/${u}/tmp" 2>/dev/null \
                || warn "PHP: could not make /home/${u}/tmp as ${u}"
        done
        fpm=$(command -v "php-fpm${ver}" || echo "/usr/sbin/php-fpm${ver}")
        ok=0
        if "$fpm" -t >/dev/null 2>&1; then
            if ! systemctl is-active --quiet "php${ver}-fpm" 2>/dev/null \
                || { systemctl reload "php${ver}-fpm" 2>/dev/null && sleep 1 && systemctl is-active --quiet "php${ver}-fpm"; }; then
                ok=1
            fi
        fi
        if (( ok )); then
            log "PHP ${ver}: temporary files private for ${#changed[@]} account(s): ${changed[*]}"
        else
            cp -a "${backup}/." "${pooldir}/"
            systemctl is-active --quiet "php${ver}-fpm" 2>/dev/null || systemctl restart "php${ver}-fpm" 2>/dev/null || true
            warn "PHP ${ver}: the new pools did not pass php-fpm${ver} -t / reload — the previous pools are back"
            "$fpm" -t 2>&1 | tail -n 5 | tee -a "$LOG_FILE" || true
        fi
        rm -rf "$backup"
    done
    # Owner-only tmp folders for every account (session file names are the
    # session ids). Made as the account: root follows nothing in its home.
    for u in "${users[@]}"; do
        [[ -d "/home/${u}" ]] || continue
        runuser -u "$u" -- mkdir -p -m 0700 -- "/home/${u}/tmp" 2>/dev/null || true
        runuser -u "$u" -- chmod 0700 -- "/home/${u}/tmp" 2>/dev/null || true
    done
    return 0
}

# ─── WAF: one copy of the rules, not one per website ────────────────────
# Up to 1.24 every website with the WAF on had "modsecurity_rules_file" in
# its own snippet, so nginx held a full copy of the OWASP CRS per server
# block (about 40 MB each; 500 MB with eight websites). A graceful reload or
# stop then makes the master and every old worker free its copies, which
# un-shares them: several times that memory for a moment, and on a small
# server the kernel killed nginx and MySQL. Convert before anything in this
# upgrade reloads nginx: the snippets keep only "modsecurity on;", the rules
# are loaded once at http level (only while the WAF switch is on — the panel
# keeps that file from then on), and nginx is replaced by kill + start
# instead of a reload: about a second without the web server, once, and no
# memory peak. If nginx refuses the result, the files are put back.
waf_rules_once_step() {
    local dir=/etc/nginx/amira.d conf=/etc/modsecurity/modsecurity.conf
    local http=/etc/nginx/conf.d/amira-modsecurity.conf
    local d f bak n=0
    command -v nginx >/dev/null 2>&1 || return 0
    d="$(read_solo_toml | awk -F'"' '/^[[:space:]]*nginx_snippets_dir[[:space:]]*=/{v=$2} END{print v}')" || d=""
    # Only a folder in /etc/nginx (root's tree): the panel user writes
    # solo.toml, and root writes into this folder.
    if [[ -n "$d" && "$d" =~ ^/etc/nginx/[A-Za-z0-9._/-]+$ && "$d" != *..* && -d "$d" && ! -L "$d" ]]; then dir="$d"; fi
    local -a legacy=()
    local guards=0
    for f in "$dir"/*/modsecurity.conf; do
        [[ -f "$f" ]] || continue
        if grep -Eq '^[[:space:]]*modsecurity_rules_file' "$f"; then legacy+=("$f"); fi
        # Every WAF site gets the Host guard.
        # The panel's text, services::modsecurity::HOST_GUARD_SNIPPET; its
        # site files include it by name (added at the panel's start).
        printf '%s\n' '# Managed by Amira Solo — WAF Host guard: the Host header must name this site.' \
            'set $amira_waf_host "$host|$http_host";' \
            'if ($amira_waf_host !~* "^([^|]*)\|\1\.?(?::.*)?$") { return 400; }' > "$(dirname -- "$f")/amira-waf-host.inc"
        chmod 644 "$(dirname -- "$f")/amira-waf-host.inc"
        guards=$((guards + 1))
    done
    # The name of a 1.30 test build (refused by the panel's own helper).
    rm -f -- "$dir"/*/-amira-waf-host.conf
    (( guards == 0 )) || log "WAF: the Host guard written for ${guards} website(s)"
    (( ${#legacy[@]} > 0 )) || return 0

    step "WAF: loading the rules once instead of once per website (${#legacy[@]} website snippet(s))..."
    bak="$(mktemp -d /root/amira-waf-snippets.XXXXXX)"
    for f in "${legacy[@]}"; do
        cp -a "$f" "${bak}/${n}.conf"
        printf '# Managed by Amira Solo — ModSecurity\nmodsecurity on;\n' > "$f"
        n=$((n + 1))
    done
    local had_http=0
    if [[ -f "$http" ]]; then had_http=1; cp -a "$http" "${bak}/http.conf"; fi
    if grep -Eq '^[[:space:]]*SecRuleEngine[[:space:]]+On' "$conf" 2>/dev/null; then
        printf '%s\n' \
            '# Managed by Amira Solo — do not edit.' \
            '# The WAF rules, loaded once for every website. A website switches the' \
            '# WAF on with `modsecurity on;` in its own snippet.' \
            "modsecurity_rules_file ${conf};" > "$http"
        chmod 644 "$http"
    else
        rm -f "$http"
    fi
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
        n=0
        for f in "${legacy[@]}"; do cp -a "${bak}/${n}.conf" "$f"; n=$((n + 1)); done
        if (( had_http )); then cp -a "${bak}/http.conf" "$http"; else rm -f "$http"; fi
        rm -rf "$bak"
        warn "nginx refused the single-copy WAF layout (see ${LOG_FILE}); the previous files were put back"
        return 0
    fi
    rm -rf "$bak"
    if systemctl is-active --quiet nginx; then
        systemctl kill -s KILL nginx >>"$LOG_FILE" 2>&1 || true
        sleep 1
        systemctl reset-failed nginx >>"$LOG_FILE" 2>&1 || true
        if systemctl start nginx >>"$LOG_FILE" 2>&1; then
            log "WAF rules are now loaded once for every website; nginx was restarted"
        else
            warn "nginx did not start after the WAF layout change — check 'systemctl status nginx'"
        fi
    else
        log "WAF rules are now loaded once for every website (nginx was not running)"
    fi
}

# ─── Security tooling: WAF, Lynis, rkhunter, chkrootkit ─────────────────
#
# Installs up to 1.8.2 never installed what the Security pages and MCP tools
# drive: the ModSecurity nginx connector + OWASP CRS (per-domain WAF toggle)
# and the Lynis / rkhunter / chkrootkit scanners, so scans failed with "not
# installed". lib/security_tools.sh installs whatever is missing (apt + the
# sha256-pinned CRS), never enables the WAF on a site, keeps a modsecurity.conf
# the panel already rendered, and backs the nginx module out again if
# `nginx -t` refuses it. Warn-only and idempotent. Candidate locations as for
# retire_phpmyadmin_step().

# ─── Panel API on loopback + host firewall ──────────────────────────────
# Servers installed before the current installer kept `[server] host =
# "0.0.0.0"`: the panel API (port 3090) answered straight from the internet,
# past Nginx, its WAF and rate limits. Nginx always proxies to 127.0.0.1, so
# bind it there. Those servers also never got ufw (the installer adds it), so
# every port was open; install and enable it with the installer's rules.
panel_api_local_step() {
    local conf=/opt/amira-solo/config/solo.toml text
    [[ -f "$conf" ]] || return 0
    # Read and written without following a link.
    text="$(safe_fs read "$conf" - -)" || return 0
    if awk '/^\[server\]/{s=1;next} /^\[/{s=0} s && /^host[[:space:]]*=[[:space:]]*"0\.0\.0\.0"/{f=1} END{exit !f}' <<< "$text"; then
        printf '%s\n' "$text" | safe_fs write "${conf}.bak-api-bind-$(date +%Y%m%d%H%M%S)" amira:amira 0600 || true
        awk '/^\[server\]/{s=1} /^\[/&&!/^\[server\]/{s=0} s && /^host[[:space:]]*=/{print "host = \"127.0.0.1\""; next} {print}' <<< "$text" \
            | safe_fs write "$conf" amira:amira 0600 || { warn "solo.toml could not be rewritten"; return 0; }
        log "Panel API now listens on 127.0.0.1 only (was 0.0.0.0)"
    fi
}

host_firewall_step() {
    if ! command -v ufw >/dev/null 2>&1; then
        log "Installing ufw (host firewall was missing)..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw >>"$LOG_FILE" 2>&1 \
            || { warn "ufw could not be installed — host firewall stays off"; return 0; }
    fi
    if ufw status 2>/dev/null | grep -q "Status: active"; then
        return 0
    fi
    local r
    ufw default deny incoming >/dev/null 2>&1 || true
    ufw default allow outgoing >/dev/null 2>&1 || true
    for r in "22/tcp SSH" "80/tcp HTTP" "443/tcp HTTPS" "3080/tcp Amira-Solo-Panel" \
             "21/tcp FTP" "990/tcp FTPS" "49152:50175/tcp FTP-passive" \
             "25/tcp SMTP" "465/tcp SMTPS" "587/tcp Submission" "110/tcp POP3" "143/tcp IMAP" \
             "993/tcp IMAPS" "995/tcp POP3S" "53/tcp DNS-TCP" "53/udp DNS-UDP" \
             "11000:11999/tcp Code-Server-Sessions"; do
        # shellcheck disable=SC2086
        set -- $r
        ufw allow "$1" comment "$2" >/dev/null 2>&1 || true
    done
    # sshd on a non-standard port: allow that one too before enabling.
    local sshp
    # awk reads to the end (no `exit`): an early exit made sshd die of SIGPIPE,
    # pipefail turned that into 141 and `set -e` aborted the upgrade on every
    # server whose ufw was off.
    sshp="$(sshd -T 2>/dev/null | awk '/^port / && !f {print $2; f=1}')" || sshp=""
    [[ -n "$sshp" && "$sshp" != 22 ]] && ufw allow "${sshp}/tcp" comment "SSH" >/dev/null 2>&1 || true
    ufw allow from 172.16.0.0/12 to 172.17.0.1 port 5433 proto tcp comment "Docker apps to PostgreSQL" >/dev/null 2>&1 || true
    if ufw --force enable >>"$LOG_FILE" 2>&1; then
        log "Host firewall (ufw) enabled: incoming denied except the panel's service ports"
    else
        warn "ufw enable failed — check 'ufw status'"
    fi
}

# ─── MiraServe: the binary, its certificate helper, the switch command ───
# Since 1.29.0 MiraServe, our own memory-safe web server, is the default of a
# NEW install. An upgraded server keeps the web server it has: a server on
# Nginx stays on Nginx with every site as it was — nothing of MiraServe runs
# there. What this step does, from a release that carries MiraServe
# (<release>/miraserve/miraserve; build-release.sh --with-miraserve):
#   - every server: the switch command (amira-solo-switch-webserver, with the
#     script and the libraries it sources in /usr/local/lib/amira-solo/switch,
#     root's only — the launcher refuses anything else) and the binary in
#     /usr/local/bin/miraserve, after it passed the panel's checks — inert
#     until the owner switches, and what the switch then installs;
#   - a server on MiraServe (/etc/miraserve/active): the same binary check,
#     the new binary, MiraServe restarted at once when it was running and its
#     binary changed (a new `miraserve reload` does not signal a server an
#     older MiraServe started), and the certificate helper refreshed.
# Runs while the panel is stopped, after the root helpers were refreshed.
# Never fails the upgrade: a binary that does not fit is not installed (the
# running one stays) and that is said.
miraserve_step() { # <release dir: holds installer/ and maybe miraserve/>
    local release="${1:-}" src="" lib=""
    if [[ -n "$release" && -f "$release/miraserve/miraserve" ]]; then
        src="$release/miraserve/miraserve"
    elif [[ -n "${AMIRA_MIRASERVE_BIN:-}" && -x "${AMIRA_MIRASERVE_BIN}" ]]; then
        src="$AMIRA_MIRASERVE_BIN"
    fi
    if [[ -n "$release" && -f "$release/installer/lib/miraserve.sh" ]]; then
        lib="$release/installer/lib/miraserve.sh"
    elif [[ -f "${SCRIPT_DIR}/lib/miraserve.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/miraserve.sh"
    fi
    if [[ -z "$lib" ]]; then
        warn "lib/miraserve.sh not found — MiraServe and the switch command not refreshed"
        return 0
    fi
    local on_miraserve=0
    [[ -e /etc/miraserve/active ]] && on_miraserve=1
    if [[ -z "$src" ]]; then
        if (( on_miraserve )); then
            warn "This server runs MiraServe, but the release carries no MiraServe binary (built --nginx-only): MiraServe was not updated"
        fi
    fi
    step "MiraServe: switch command$( [[ -n "$src" ]] && echo ", binary")$( (( on_miraserve )) && echo " (MiraServe serves the sites here)")..."
    (
        log_info()    { log "$@"; }
        log_step()    { log "$@"; }
        log_success() { log "$@"; }
        log_warn()    { warn "$@"; }
        log_error()   { error "$@"; }
        print_header() { log "$@"; }
        AMIRA_USER="${AMIRA_USER:-amira}"
        AMIRA_GROUP="${AMIRA_GROUP:-amira}"
        # shellcheck source=installer/solo/lib/miraserve.sh
        # shellcheck disable=SC1090
        source "$lib"
        miraserve_keep_ready "$src" "$on_miraserve" || exit 1
        miraserve_restart_for_new_frontend "$on_miraserve" "${FRONTEND_REPLACED:-0}" || exit 1
        exit 0
    ) && return 0
    # On a MiraServe server the upgrade fails (and is rolled back, retried
    # by the next run); on Nginx MiraServe is only kept ready.
    [[ -e /etc/miraserve/active ]] && return 1
    warn "The MiraServe step did not finish — MiraServe (not in use here) was left as it was."
    return 0
}

# ─── What the new panel switched off at its first start ─────────────────
# Load balancer backends of hosting accounts that the backend policy refuses
# (another account's port, an internal address) are switched off by the
# panel at its first start; each becomes an alert in the panel, with a log
# line. Listed here as well, so the
# person running the upgrade sees them. Waits a little for the panel's
# start-up check; never fails the upgrade.
# ─── PostGIS: databases an older release set up (1.30.0) ───────────────
# For every hosting database with PostGIS, a topology schema or the event
# trigger a test build could leave, the pg-extension helper's `repair` runs
# (as postgres, under the same catalog locks as an install): that trigger
# goes, the owner's CREATE on the postgres-owned `topology` schema is
# revoked, and every object an extension install would refuse is LISTED
# (nothing of the tenant's is dropped). Warn-only: a failure does not stop
# the upgrade.
PGX_SUSPECTS=""
# No SQL of the upgrade's own runs inside a hosting
# database (the helper asks, in its pinned session, whether there is
# anything to repair); only the list of databases is read, from the
# `postgres` database. A database the helper could not repair (busy, a
# refused connection, a refused setting) is never counted as repaired: it is
# listed here, again at the end, and as an alert in the panel (Alerts page),
# and the next upgrade tries it again.
pgx_alert() { # <severity> <message> <metadata json>
    panel_psql -q -v ON_ERROR_STOP=1 -v sev="$1" -v msg="$2" -v meta="$3" >/dev/null 2>&1 <<'SQL' || true
INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('postgis_repair', :'sev', :'msg', CAST(:'meta' AS jsonb));
SQL
}
pg_extension_repair_step() {
    local helper=/usr/local/lib/amira-solo/pg-extension.sh db out line n=0 status total
    [[ -x "$helper" ]] || return 0
    pg_lsclusters -h 2>/dev/null | grep -q "16.*userdata" || return 0
    command -v jq >/dev/null 2>&1 || { warn "PostGIS repair skipped: jq is not installed (apt-get install jq, then upgrade again)"; return 0; }
    local dbs
    dbs="$(timeout 30 runuser -u postgres -- env PGOPTIONS="-c search_path=pg_catalog,pg_temp -c statement_timeout=10s" PGCONNECT_TIMEOUT=10 \
        psql -X -w -q -At -p 5433 -d postgres -c "SELECT datname FROM pg_catalog.pg_database WHERE datname OPERATOR(pg_catalog.~) '^usr_[a-z0-9_]+\$' ORDER BY 1" 2>>"$LOG_FILE")" \
        || { warn "PostGIS repair: the hosting PostgreSQL could not be read (see ${LOG_FILE}); it runs again at the next upgrade"; return 0; }
    local errf err ok
    for db in $dbs; do
        # This database's own messages (never the shared log, which may
        # hold another database's or none).
        errf="$(mktemp)"; ok=0
        if out="$(timeout 120 "$helper" repair "$db" 2>"$errf")" && status="$(jq -r '.status' <<< "$out" 2>/dev/null)" && [[ "$status" == repaired || "$status" == nothing ]]; then
            ok=1
        fi
        cat -- "$errf" >> "$LOG_FILE" 2>/dev/null || true
        err="$(grep -o 'pg-extension: [a-z]*: .*' "$errf" | tail -1 || true)"
        [[ -n "$err" ]] || err="pg-extension: error: $(tail -n 1 -- "$errf" | LC_ALL=C tr -cd '[:print:]' | cut -c1-300 || true)"
        rm -f -- "$errf"
        if (( ok )); then
            [[ "$status" == repaired ]] || continue
            n=$((n + 1))
            total="$(jq -r '.suspects_total' <<< "$out")"
            while IFS= read -r line; do
                [[ -n "$line" ]] || continue
                warn "PostGIS: database ${db}: suspect: ${line} — not created by the panel's install; check it (it may have been planted to run as the superuser)"
                PGX_SUSPECTS+="${db}: ${line}"$'\n'
            done < <(jq -r '.suspects[] | [explode[] | if . < 32 or . == 127 then 63 else . end] | implode' <<< "$out")
            if [[ "$total" =~ ^[0-9]+$ ]] && (( total > 0 )); then
                (( total <= 50 )) || PGX_SUSPECTS+="${db}: … and $((total - 50)) more"$'\n'
                pgx_alert warning "PostGIS: database ${db} has ${total} object(s) the PostGIS install would refuse; check them (listed in the upgrade log)" "$(jq -c '{db, suspects_total, suspects}' <<< "$out")"
            fi
        else
            # Refused (a database setting, say), busy or unreachable: shown,
            # never counted as repaired.
            # Never aborts the upgrade: a grep without a match under
            # pipefail must not end it.
            line="$err"
            warn "PostGIS: database ${db} could not be checked or repaired (${line:-see ${LOG_FILE}}); it runs again at the next upgrade"
            PGX_SUSPECTS+="${db}: NOT REPAIRED: ${line#pg-extension: }"$'\n'
            pgx_alert warning "PostGIS: database ${db} could not be checked or repaired during the upgrade (${line#pg-extension: }); the next upgrade tries again" "$(jq -nc --arg db "$db" --arg reason "${line#pg-extension: }" '{db: $db, reason: $reason}')"
        fi
    done
    (( n == 0 )) || log "PostGIS: ${n} database(s) checked and repaired"
    return 0
}

# What the PostGIS repair listed, again after the upgrade's last line.
pg_extension_repair_summary() {
    [[ -n "$PGX_SUSPECTS" ]] || return 0
    echo -e "${YELLOW}PostGIS: objects to check and databases not repaired (listed above, nothing removed):${NC}"
    printf '%s' "$PGX_SUSPECTS" | sed 's/^/  /'
    echo ""
}

upgrade_notices_step() { # <epoch seconds the upgrade started>
    local since="$1" lines tries=0
    command -v psql >/dev/null 2>&1 || return 0
    while :; do
        lines="$(panel_psql -At -c "SELECT message FROM alerts WHERE alert_type = 'load_balancer' AND created_at >= to_timestamp(${since}) ORDER BY id" 2>/dev/null || true)"
        [[ -n "$lines" || $tries -ge 5 ]] && break
        tries=$((tries + 1)); sleep 2
    done
    [[ -n "$lines" ]] || return 0
    warn "Load balancer backends switched off by the backend policy (also shown as alerts in the panel):"
    while IFS= read -r line; do
        [[ -n "$line" ]] && warn "  ${line}"
    done <<< "$lines"
    return 0
}

# ─── Website code vs. the panel's internal services ─────────────────────
#
# 1. Loopback sandbox and the firewall's boot flag: the DROP rules for
#    hosting users belong in /etc/ufw/before*.rules (in after*.rules they
#    name a chain ufw creates later, loading them fails, and every
#    `ufw reload` then leaves ENABLED=no in ufw.conf).
#    lib/sandbox_firewall.sh repair_sandbox_firewall moves them into
#    before*.rules (adds the Rspamd controller, 11334), removes the old
#    block, enables + reloads a firewall that is on — or that the old block
#    switched off (ENABLED=no with the old block; sshd's port allowed first)
#    — and checks status, boot flag and the live rules for IPv4 and IPv6. A
#    firewall that is off for another reason is left to host_firewall_step
#    (which runs first and enables an inactive ufw).
# 2. Redis: requirepass takes effect at a restart. Restarted when it answers
#    without a password.
# 3. /etc/rspamd/local.d/redis.conf (Redis password) is not world-readable.
# 4. /usr/local/lib/amira-solo/my.cnf is root:root 0600 (refresh_sudoers).
# Warn-only, idempotent.
internal_services_step() {
    local from_release="${1:-}" lib=""
    if [[ -f "${SCRIPT_DIR}/lib/sandbox_firewall.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/sandbox_firewall.sh"
    elif [[ -n "$from_release" && -f "$from_release/sandbox_firewall.sh" ]]; then
        lib="$from_release/sandbox_firewall.sh"
    fi
    if [[ -n "$lib" ]]; then
        step "Firewall: loopback sandbox for website code, on at boot..."
        # In a subshell: the lib's log_* names stay out of the upgrader, and
        # nothing in it can end the upgrade.
        (
            log_info()    { log "$@"; }
            log_success() { log "$@"; }
            log_warn()    { warn "$@"; }
            log_error()   { error "$@"; }
            # shellcheck source=installer/solo/lib/sandbox_firewall.sh
            # shellcheck disable=SC1090
            source "$lib"
            repair_sandbox_firewall
        ) || warn "The firewall check did not finish — run 'ufw status' and 'ufw reload' to check it by hand."
    else
        warn "lib/sandbox_firewall.sh not found — loopback sandbox not refreshed"
    fi

    # Redis: requirepass set in the file but not loaded.
    if [[ -f /etc/redis/redis.conf ]] && grep -q '^requirepass ' /etc/redis/redis.conf \
        && command -v redis-cli >/dev/null 2>&1 \
        && redis-cli -h 127.0.0.1 ping 2>/dev/null | grep -q PONG; then
        if systemctl restart redis-server >>"$LOG_FILE" 2>&1; then
            log "Redis restarted: its password is now required"
        else
            warn "Redis restart failed — it still answers without a password (systemctl status redis-server)"
        fi
    fi

    if [[ -n "$from_release" && -f "$from_release/rspamd.sh" ]]; then
        # shellcheck disable=SC1090,SC1091
        source "$from_release/rspamd.sh"
    elif [[ -f "${SCRIPT_DIR}/lib/rspamd.sh" ]]; then
        # shellcheck disable=SC1091
        source "${SCRIPT_DIR}/lib/rspamd.sh"
    fi
    if declare -F secure_rspamd_redis_conf >/dev/null 2>&1; then
        secure_rspamd_redis_conf || warn "Could not restrict /etc/rspamd/local.d/redis.conf"
    fi
}

# ─── Terminal / code editor proxies ─────────────────────────────────────
#
# The panel writes one Nginx file per terminal (ttyd_<port>.conf, a location
# in the panel vhost) or code editor session (cs_<port>.conf, its own server
# on port+1000). Whatever answers on a session port runs as the site user.
# The files (services::terminal) pass no panel cookie on, and serve the
# terminal sandboxed (CSP sandbox, opaque origin, no Set-Cookie); this
# patches the files of sessions that are open during the upgrade.
# Idempotent; a failed `nginx -t` restores the previous files.
# ─── nginx: panel vhost /terminal/ fallback and branding location ────────
# A /terminal/<port>/ URL whose session location is not live (yet) answers
# 404, never the SPA fallback: a `location ^~ /terminal/ { return 404; }`
# after the session include. Uploaded branding 404'd because the static
# asset regex beat `location /static/branding/`: it becomes `^~`. Same lines
# lib/nginx.sh writes; nginx -t, restored on failure. Idempotent.
panel_vhost_locations_step() {
    local conf=/etc/nginx/sites-available/amira-solo-panel.conf backup changed=0 ind
    [[ -f "$conf" && ! -L "$conf" ]] || return 0
    command -v nginx >/dev/null 2>&1 || return 0
    backup="$(mktemp)"
    cp -p "$conf" "$backup"
    if grep -qE '^[[:space:]]*location /static/branding/ \{' "$conf"; then
        sed -i -E 's|^([[:space:]]*)location /static/branding/ \{|\1location ^~ /static/branding/ {|' "$conf"
        changed=1
    fi
    if ! grep -qE '^[[:space:]]*location \^~ /terminal/ \{' "$conf" \
        && grep -qE '^[[:space:]]*include /etc/nginx/amira.d/terminal/ttyd_\*\.conf;' "$conf"; then
        ind="$(grep -m1 -oE '^[[:space:]]*include /etc/nginx/amira.d/terminal/ttyd_' "$conf" | sed 's|include.*||')"
        sed -i -E "s|^([[:space:]]*include /etc/nginx/amira.d/terminal/ttyd_\*\.conf;)$|\1\n${ind}location ^~ /terminal/ {\n${ind}    return 404;\n${ind}}|" "$conf"
        changed=1
    fi
    if (( changed )); then
        step "nginx: panel /terminal/ fallback 404 and branding images..."
        if nginx -t >>"$LOG_FILE" 2>&1; then
            systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
            log "Panel vhost: unknown /terminal/ URLs answer 404; uploaded branding is served"
        else
            cp -p "$backup" "$conf"
            warn "nginx -t failed after patching the panel vhost; previous config kept — see ${LOG_FILE}"
        fi
    fi
    rm -f "$backup"
}

terminal_proxy_cookie_step() {
    local dir=/etc/nginx/amira.d/terminal f backup changed=0 ind
    [[ -d "$dir" ]] || return 0
    backup="$(mktemp -d)"
    for f in "$dir"/ttyd_*.conf "$dir"/cs_*.conf; do
        [[ -f "$f" ]] || continue
        case "$(basename "$f")" in
            ttyd_*)
                grep -q 'sandbox allow-scripts' "$f" && continue
                cp -a "$f" "$backup/"
                ind="$(grep -m1 -o '^[[:space:]]*proxy_http_version' "$f" | sed 's/proxy_http_version//')"
                sed -i '/^[[:space:]]*proxy_set_header Cookie /d' "$f"
                sed -i "s|^\([[:space:]]*\)proxy_http_version 1.1;|&\n${ind}proxy_set_header Cookie \"\";\n${ind}proxy_hide_header Set-Cookie;\n${ind}proxy_hide_header Content-Security-Policy;\n${ind}proxy_hide_header Access-Control-Allow-Origin;\n${ind}proxy_hide_header Access-Control-Allow-Credentials;\n${ind}add_header Content-Security-Policy \"sandbox allow-scripts allow-forms allow-modals allow-downloads\" always;\n${ind}add_header X-Content-Type-Options nosniff always;\n${ind}add_header X-Frame-Options DENY always;\n${ind}add_header Access-Control-Allow-Origin \"null\" always;\n${ind}add_header Referrer-Policy no-referrer always;|" "$f"
                ;;
            cs_*)
                # Only code-server's own cookie may go on (an allowlist). An
                # open editor session of an older
                # version is closed: it is opened again from the panel.
                grep -q 'amira_cs_req_cookie_' "$f" && continue
                cp -a "$f" "$backup/"
                rm -f -- "$f"
                ;;
        esac
        changed=1
    done
    if (( changed )); then
        if nginx -t >>"$LOG_FILE" 2>&1; then
            systemctl reload nginx >>"$LOG_FILE" 2>&1 || true
            log "Open terminal/code editor sessions: no panel cookie passed on, terminal sandboxed"
        else
            cp -a "$backup"/. "$dir"/
            warn "nginx -t failed after patching terminal proxies — restored them; they are fixed when the sessions are reopened"
        fi
    fi
    rm -rf "$backup"
}

security_tools_step() {
    local from_release="${1:-}"
    local lib=""

    if [[ -f "${SCRIPT_DIR}/lib/security_tools.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/security_tools.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi

    if [[ -z "$lib" ]]; then
        warn "No lib/security_tools.sh found — WAF and security scanners NOT checked."
        return 0
    fi

    step "Security tooling: ModSecurity WAF + OWASP CRS, Lynis, rkhunter, chkrootkit..."
    # shellcheck source=installer/solo/lib/security_tools.sh
    # shellcheck disable=SC1090
    source "$lib"
    install_security_tools 2>&1 | tee -a "$LOG_FILE" \
        || warn "Security tooling needs attention (see messages above) — the panel itself is unaffected."
}

# ─── Mail abuse protection: fail2ban, local resolver, spam → Junk ───────
#
# The stock fail2ban mail jails do not work on Ubuntu as they are: its
# defaults-debian.conf sets `backend = systemd`, which ignores logpath, and
# Postfix (postfix@-.service) and Dovecot (its own log files) never reach the
# units those jails watch in the journal; the dovecot jail also pointed at
# mail.log. On a fresh Ubuntu 24.04 fail2ban often did not run at all, because
# a jail's log file was missing. lib/mail_protection.sh (also run by the
# installer) creates the logs, rewrites the jails (backend = auto, the real
# files, a ProFTPD jail), starts fail2ban when it is not running and checks
# that every jail watches a file. It also sets up Unbound on 127.0.0.1 for
# Spamhaus lookups (Rspamd + the RBL monitor), rotates the Dovecot logs and
# files spam into Junk, and installs the sending-limits Rspamd plugin (the
# panel writes the limits). Warn-only and idempotent; candidate locations as for
# security_tools_step().

mail_protection_step() {
    local from_release="${1:-}"
    local lib=""

    if [[ -f "${SCRIPT_DIR}/lib/mail_protection.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/mail_protection.sh"
    elif [[ -n "$from_release" && -f "$from_release" ]]; then
        lib="$from_release"
    fi

    if [[ -z "$lib" ]]; then
        warn "No lib/mail_protection.sh found — fail2ban mail jails, spam blocklist resolver and spam → Junk NOT checked."
        return 0
    fi

    # shellcheck source=installer/solo/lib/mail_protection.sh
    # shellcheck disable=SC1090
    source "$lib"

    step "fail2ban: jails for SSH, mail (Postfix, Dovecot), FTP logins and relay probers..."
    if mail_protection_fail2ban 2>&1 | tee -a "$LOG_FILE"; then
        log "fail2ban protects SSH, mail and FTP logins and bans relay probers"
    else
        warn "fail2ban needs attention (see messages above) — mail logins may not be protected. Check: fail2ban-client status dovecot"
    fi

    if [[ -d /etc/rspamd ]]; then
        step "Local DNS resolver (Unbound) for spam blocklists, Dovecot log rotation, spam → Junk, sending limits..."
        install_mail_protection 2>&1 | tee -a "$LOG_FILE" || true
    fi
}

# ─── Per-domain mail certificates (SNI) ─────────────────────────────────
#
# Outlook and phones are set up with mail.<domain>; up to 1.12 Postfix and
# Dovecot presented only the server's own certificate (mail.<apex> or the
# panel host name) for every domain, so clients warned or refused. The root
# helper /usr/local/lib/amira-solo/mail-sni.sh (installed by
# refresh_sudoers() above) writes tls_server_sni_maps and Dovecot local_name
# blocks from each domain's certificate; the panel runs it after every
# certificate change and hourly (the first run a minute after it starts).
# Here: make sure Dovecot includes the generated file (fresh installs ship
# the line), checked with doveconf before it stays. Warn-only, idempotent.

# An older dovecot.conf brought up to what the webmail's Dovecot step needs
# (lib/mail_base.sh): the quota plugin line and the default quota rule, as a
# fresh install has them. Checked with doveconf on a copy, a backup kept,
# reloaded only on change (a failed reload puts the file back); a current server
# is left as it is. What cannot be done is said here and on the Alerts page,
# and stays owed (${MAIL_SETUP_PENDING}).
mail_base_step() { # <lib of the release>
    local lib=""
    if [[ -f "${SCRIPT_DIR}/lib/mail_base.sh" ]]; then
        lib="${SCRIPT_DIR}/lib/mail_base.sh"
    elif [[ -n "${1:-}" && -f "$1" ]]; then
        lib="$1"
    fi
    if [[ -z "$lib" ]]; then
        MAIL_SETUP_OWED=1
        warn "No lib/mail_base.sh found — dovecot.conf was not checked; the mail setup stays owed (${MAIL_SETUP_PENDING})"
        return 0
    fi
    # shellcheck source=installer/solo/lib/mail_base.sh
    # shellcheck disable=SC1090
    source "$lib"
    command -v doveconf >/dev/null 2>&1 && [[ -f "$MAIL_BASE_DOVECOT_CONF" ]] || return 0
    step "Mail server: what the webmail needs in dovecot.conf (quota plugin, default rule)..."
    local out rc=0
    out="$(mktemp)"
    # In this shell (its MAIL_BASE_* variables are the answer), its output
    # kept for the log.
    mail_base_step_run > "$out" 2>&1 || rc=$?
    tee -a "$LOG_FILE" < "$out"
    rm -f "$out"
    if [[ "$rc" != 0 ]]; then
        MAIL_SETUP_OWED=1
        upgrade_alert mail_base "The upgrade could not set up dovecot.conf for the webmail: ${MAIL_BASE_REASON:-see the upgrade log}. Fix it, then run amira-solo-upgrade again (it retries at this version). Upgrade log: ${LOG_FILE}"
    fi
    [[ "$MAIL_BASE_ENFORCED" != 1 ]] || MAIL_QUOTA_REPORT_DUE=1
    return 0
}

# With the panel up again: the mailboxes Dovecot reports at or over their
# saved quota now that the quotas apply (lib/mail_base.sh asks doveadm,
# bounded; a mailbox it does not answer for is counted, never guessed).
mail_quota_report_step() {
    [[ "$MAIL_QUOTA_REPORT_DUE" == 1 ]] && declare -F mail_base_quota_report >/dev/null || return 0
    MAIL_QUOTA_REPORT_DUE=0
    mail_base_quota_report
    if [[ ${#MAIL_BASE_FULL[@]} -gt 0 ]]; then
        warn "Mail server: over their saved quota (Dovecot): ${MAIL_BASE_FULL[*]} — new mail for them bounces until the quota is raised or mail is removed"
        upgrade_alert mail_quota "These mailboxes are over their saved quota; new mail for them bounces until the quota is raised or mail is removed: ${MAIL_BASE_FULL[*]}."
    fi
    [[ "$MAIL_BASE_UNKNOWN" == 0 ]] || warn "Mail server: Dovecot did not report the quota of ${MAIL_BASE_UNKNOWN} mailbox(es) in time (doveadm quota get)"
    return 0
}

mail_sni_step() {
    local conf=/etc/dovecot/dovecot.conf include='!include_try /etc/dovecot/amira-sni.conf' tmp
    if [[ ! -x /usr/local/lib/amira-solo/mail-sni.sh ]]; then
        warn "mail-sni.sh is not installed — mail clients keep seeing the server's own certificate for every domain."
        return 0
    fi
    if [[ ! -f "$conf" ]] || ! command -v doveconf >/dev/null 2>&1; then
        return 0
    fi
    if grep -qxF "$include" "$conf"; then
        log "Mail server: per-domain certificates (SNI) are enabled"
        return 0
    fi
    step "Mail server: per-domain certificates for mail.<domain> (SNI)..."
    tmp="$(mktemp "${conf}.XXXXXX")"
    cp -a "$conf" "$tmp"
    printf '\n# Per-domain certificates for mail.<domain> (written by mail-sni.sh)\n%s\n' "$include" >> "$tmp"
    if doveconf -n -c "$tmp" >/dev/null 2>&1; then
        mv -f "$tmp" "$conf"
        log "Dovecot includes /etc/dovecot/amira-sni.conf (the panel fills it from the domains' certificates)"
    else
        rm -f "$tmp"
        warn "Dovecot rejects the SNI include — left unchanged (the panel's helper retries)"
    fi
    return 0
}

# ─── Database migrations ────────────────────────────────────────────────
#
# Applies every migration in $1 whose version is not yet in _sqlx_migrations,
# each in its own transaction (psql -1, ON_ERROR_STOP), as the panel's
# role (panel_psql) — the same ledger installer/solo/lib/setup.sh::run_migrations
# writes in release mode. Works whether the box was installed from a release
# (psql ledger) or from source (`sqlx migrate run` ledger): only the version
# column is consulted. The checksum is recorded as SHA-384 of the file, which
# is what sqlx itself stores, so a later `sqlx migrate run` accepts the row.
#
# Returns non-zero on the first failing migration (later ones are not tried).
run_pending_migrations() {
    local dir="$1"
    local db="amira_solo"
    local applied=0

    [[ -d "$dir" ]] || { warn "No migrations directory at ${dir}"; return 0; }

    panel_db_take_ownership >>"$LOG_FILE" 2>&1 \
        || { error "Could not hand the panel database's objects to its role — see ${LOG_FILE}"; return 1; }
    panel_psql -q -v ON_ERROR_STOP=1 <<'SQL' >>"$LOG_FILE" 2>&1 || { error "Cannot use the panel database (${db}) — see ${LOG_FILE}"; return 1; }
        CREATE TABLE IF NOT EXISTS public._sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            success BOOLEAN NOT NULL,
            checksum BYTEA NOT NULL,
            execution_time BIGINT NOT NULL DEFAULT 0
        );
SQL

    local f name version description checksum
    while IFS= read -r f; do
        name="$(basename "$f")"
        version="$(grep -oP '^\d+' <<<"$name" || true)"
        [[ -n "$version" ]] || continue
        if panel_psql -q -t -A -c "SELECT 1 FROM public._sqlx_migrations WHERE version = ${version};" 2>/dev/null | grep -q 1; then
            continue
        fi
        log "Applying migration: ${name}"
        if ! panel_psql -q -v ON_ERROR_STOP=1 -1 < "$f" >>"$LOG_FILE" 2>&1; then
            error "Migration ${name} failed — see ${LOG_FILE}"
            return 1
        fi
        description="${name%.sql}"
        description="${description#*_}"
        description="${description//_/ }"
        checksum="$(sha384sum "$f" | awk '{print $1}')"
        # execution_time explicitly: a ledger created by `sqlx migrate run`
        # (source installs) has no default for it, and every row was refused.
        panel_psql -q -v ON_ERROR_STOP=1 <<<"
            INSERT INTO public._sqlx_migrations (version, description, success, checksum, execution_time)
            VALUES (${version}, '${description//\'/\'\'}', true, decode('${checksum}', 'hex'), 0)
            ON CONFLICT (version) DO NOTHING;" >>"$LOG_FILE" 2>&1 \
            || warn "Applied ${name} but could not record it in _sqlx_migrations"
        applied=$((applied + 1))
    done < <(find "$dir" -maxdepth 1 -name '*.sql' -type f | sort)

    log "Migrations complete (${applied} applied)"
}

get_current_version() {
    local version=""
    # Written by install.sh / upgrade.sh since 1.7.0.
    # A plain file only, at most 64 bytes, never blocking: no link, regular,
    # read with a bound and a timeout.
    if [[ -f "${AMIRA_HOME}/VERSION" && ! -L "${AMIRA_HOME}/VERSION" ]]; then
        version=$(timeout 5 head -c 64 -- "${AMIRA_HOME}/VERSION" 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -1) || true
    fi
    if [[ -z "$version" ]]; then
        # Only trust a real version line: before 1.7.0 `--version` started a
        # second panel, whose log ("127.0.0.1:3090") was read as v127.0.0.
        # As the panel user, never root.
        version=$(runuser -u amira -- timeout 5 "${AMIRA_HOME}/bin/amira-solo" --version 2>/dev/null \
            | grep -oE '^amira-solo [0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}' | head -1) || true
    fi
    echo "${version:-unknown}"
}

prune_upgrade_store() {
    # Root-only store: keep the newest 5 rollback copies and 2 archives.
    find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'rollback_*' -printf '%T@ %p\0' 2>/dev/null \
        | sort -z -rn | tail -z -n +6 | cut -z -d' ' -f2- | xargs -0 -r rm -rf -- 2>/dev/null || true
    find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type f -name 'amira-solo-*.tar.gz' -printf '%T@ %p\0' 2>/dev/null \
        | sort -z -rn | tail -z -n +3 | cut -z -d' ' -f2- | xargs -0 -r rm -f -- 2>/dev/null || true
}

# /opt/amira-solo is root's (root:amira 0755): the panel cannot
# rename or replace bin/, frontend/ or migrations/ (root's, read and run by
# the panel), and owns only its data folders, which are made here (never
# through a link) so the panel never needs to create a top-level folder.
# Before the new helper writes any site file, check every
# existing one against it (dry run, as nobody) with the context the panel
# will pass (account, owned ports, site id from the database), and REPORT
# the ones it would refuse — the next rewrite of those sites (a PHP change,
# SSL, a snippet) would fail. Nothing is changed or broken here.
preflight_site_configs() {
    local helper=/usr/local/lib/amira-solo/rootfs row d user id ports f bad=0 err local_proxy=""
    [[ -x "$helper" ]] || return 0
    command -v runuser >/dev/null || return 0
    # MiraServe serves the sites: the Nginx files are leftovers that a switch
    # back writes again from the database, so a report here would mislead.
    if [[ -e /etc/miraserve/active ]]; then
        log "Site configuration check: skipped (MiraServe serves the sites; the Nginx files are not in use)"
        return 0
    fi
    # A site sent to a local app (1.30.0) owns that port too. The table is
    # new: an upgrade from an older version does not have it yet.
    if [[ "$(panel_psql -At -c "SELECT to_regclass('public.domain_local_proxies') IS NOT NULL" 2>/dev/null)" == t ]]; then
        local_proxy="UNION SELECT port FROM domain_local_proxies WHERE domain_id = d.id"
        # During a port change (1.30.0): the port before it too.
        if [[ "$(panel_psql -At -c "SELECT count(*) FROM information_schema.columns WHERE table_name = 'domain_local_proxies' AND column_name = 'previous_port'" 2>/dev/null)" == 1 ]]; then
            local_proxy="${local_proxy} UNION SELECT previous_port FROM domain_local_proxies WHERE domain_id = d.id AND previous_port IS NOT NULL"
        fi
    fi
    err="$(mktemp)"
    while IFS='|' read -r d user id ports; do
        [[ "$d" =~ ^[a-z0-9.-]+$ && "$user" =~ ^usr_[a-z0-9_]+$ && "$id" =~ ^[0-9a-f]{32}$ ]] || continue
        [[ "$ports" =~ ^[0-9,]+$ ]] || ports=-
        for f in "/etc/nginx/sites-available/${d}.conf" /etc/nginx/amira.d/"${d}"/*; do
            [[ -f "$f" && ! -L "$f" ]] || continue
            if ! runuser -u nobody -- env -i AMIRA_ROOTFS_DRYRUN=1 PATH=/usr/bin:/bin \
                /usr/bin/python3 -I "$helper" content-check "$f" "$user" "$ports" "$id" < "$f" >/dev/null 2>"$err"; then
                bad=$((bad + 1))
                warn "site configuration check: ${f}: $(tail -1 "$err" | sed 's/^amira-rootfs: //')"
            fi
        done
    done < <(panel_psql -At -F'|' -c "
        SELECT d.domain, a.system_username, replace(d.id::text, '-', ''),
               COALESCE((SELECT string_agg(DISTINCT p::text, ',') FROM (
                   SELECT port AS p FROM apps WHERE account_id = a.id AND port IS NOT NULL AND status IS DISTINCT FROM 'deleted'
                   UNION SELECT port FROM docker_containers WHERE account_id = a.id AND port IS NOT NULL AND status IS DISTINCT FROM 'deleted'
                   UNION SELECT unnest(host_ports) FROM compose_stacks WHERE account_id = a.id
                   ${local_proxy}) q), '-')
          FROM domains d JOIN accounts a ON a.id = d.account_id" 2>/dev/null)
    rm -f "$err"
    if (( bad > 0 )); then
        warn "${bad} site configuration file(s) would be refused by the new checks; their next change will fail until fixed (repair the site or edit its snippet)"
    else
        log "Site configuration check: every site file passes the new checks"
    fi
    return 0
}

harden_install_tree() {
    local d
    [[ ! -L "$AMIRA_HOME" ]] || die "$AMIRA_HOME is a symbolic link"
    chown root:amira "$AMIRA_HOME" && chmod 0755 "$AMIRA_HOME"
    # Fixed temporary names of older installs: removed, never written through.
    rm -f -- "${AMIRA_HOME}/.VERSION.new" "${AMIRA_HOME}/bin/.amira-solo.new" "${AMIRA_HOME}/bin/.amira-daemon.new"
    for d in bin frontend migrations installer; do
        [[ -e "${AMIRA_HOME}/$d" || "$d" == bin ]] || continue
        if [[ -L "${AMIRA_HOME}/$d" ]]; then rm -f -- "${AMIRA_HOME}/$d"; fi
        install -d -o root -g root -m 0755 "${AMIRA_HOME}/$d"
        # No link inside the folders root copies into (binaries,
        # migrations). After `install -d`: the folder exists (a removed
        # link left none, and find failing under set -e stopped the upgrade).
        if [[ "$d" == bin || "$d" == migrations ]]; then
            find -P "${AMIRA_HOME}/$d" -mindepth 1 -type l -delete || die "links in ${AMIRA_HOME}/$d could not be removed"
        fi
        chown -R -h root:root -- "${AMIRA_HOME}/$d"
        chmod -R go-w -- "${AMIRA_HOME}/$d"
    done
    for d in config data data/geoip data/wordfence ssl ssl/certs backups tmp acme-challenges quarantine static \
        code-server; do
        # On MiraServe acme-challenges is the panel's link into the root-owned
        # ACME webroot (lib/miraserve.sh): kept.
        if [[ "$d" == acme-challenges && -L "${AMIRA_HOME}/$d" \
            && "$(readlink -- "${AMIRA_HOME}/$d")" == "${AMIRA_HOME}/acme-webroot/.well-known/acme-challenge" ]]; then
            continue
        fi
        if [[ -L "${AMIRA_HOME}/$d" ]]; then rm -f -- "${AMIRA_HOME}/$d"; fi
        # Made without following a link in the panel user's folders.
        [[ -d "${AMIRA_HOME}/$d" ]] || safe_mkdirs amira:amira 0750 "${AMIRA_HOME}/$d" || return 1
    done
}

version_gt() {
    local v1="$1" v2="$2"
    if [[ ! "$v1" =~ ^[0-9.]+$ ]] || [[ ! "$v2" =~ ^[0-9.]+$ ]]; then
        return 1
    fi
    /usr/bin/python3 -I -c "
import sys
def parse_ver(s):
    return tuple(int(x) for x in s.split('.'))
sys.exit(0 if parse_ver(sys.argv[1]) > parse_ver(sys.argv[2]) else 1)
" "$v1" "$v2" 2>/dev/null
}

# ─── Parse arguments ────────────────────────────────────────────────────

TARGET_VERSION=""
CHECK_ONLY=false
ASSUME_YES=false
LOCAL_MODE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            TARGET_VERSION="$2"
            shift 2
            ;;
        --check-only)
            CHECK_ONLY=true
            shift
            ;;
        -y|--yes)
            ASSUME_YES=true
            shift
            ;;
        --local)
            LOCAL_MODE=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --version VERSION   Upgrade to a specific version (default: latest)"
            echo "  --check-only        Only check for updates, don't install"
            echo "  -y, --yes           Don't ask for confirmation (needed with curl | bash)"
            echo "  --local             Build and deploy from local project directory"
            echo "  -h, --help          Show this help message"
            exit 0
            ;;
        *)
            die "Unknown option: $1"
            ;;
    esac
done

# ─── Pre-flight checks ─────────────────────────────────────────────────

[[ $EUID -eq 0 ]] || die "This script must be run as root"
[[ -d "$AMIRA_HOME" ]] || die "Amira Solo not found at $AMIRA_HOME"
command -v curl &>/dev/null || die "curl is required"

# Root-owned, 0700, never a link (refuse rather than follow one).
for d in /var/lib/amira-solo "$UPGRADE_STORE"; do
    [[ ! -L "$d" ]] || die "$d is a symbolic link; refusing to upgrade"
    install -d -o root -g root -m 0700 "$d"
done
[[ ! -L "$LOG_FILE" ]] || rm -f -- "$LOG_FILE"
touch "$LOG_FILE" && chown root:root "$LOG_FILE" && chmod 0600 "$LOG_FILE"
echo "=== Upgrade started at $(date -u +%Y-%m-%dT%H:%M:%SZ) ===" >> "$LOG_FILE"

# ═══ Transaction functions — defined before the main flow uses them
# (scripts/solo-upgrade-entry-test.sh runs the real entry point). ═══
# system_backup <dir> / system_restore <dir>: the root helpers, the sudoers
# files of the panel, the panel's units and drop-ins, and MiraServe's
# binary, helper and sudoers file — what a version runs with besides its
# own binary. A file that was not there is noted
# and removed again on restore.
SYSTEM_PATHS=(
    /usr/local/lib/amira-solo
    /etc/sudoers.d/amira-solo
    /etc/sudoers.d/amira-solo-miraserve
    /etc/systemd/system/amira-solo.service
    /etc/systemd/system/amira-solo.service.d
    /etc/systemd/system/amira-solo-guard-worker.service
    /usr/local/bin/miraserve
    /usr/local/sbin/amira-solo-switch-webserver
    /usr/local/sbin/amira-solo-switch-webserver-job
    # MiraServe's configuration, users files and certificate copies: the new
    # panel rewrites them at its start.
    /etc/miraserve
    /var/lib/amira-solo-certs
    # What the panel regenerates them FROM, its settings and the version it
    # says it is: a roll back puts the old binary back with the old records
    # and settings.
    /opt/amira-solo/miraserve
    /opt/amira-solo/config
    /opt/amira-solo/VERSION
    # What the upgrade's steps and the new panel's start change on the host:
    # Nginx's whole configuration (sites, conf.d, snippets), the PHP-FPM
    # pools, the app units and their environment files.
    /etc/nginx
    /etc/amira-solo/app-env
    # What the upgrade installs beside them (the upgrader, the `amira-solo`
    # command, the protected-links sysctl file): the previous upgrader back
    # (its handoff
    # brings the new one again at the next run), the others removed when
    # the previous version did not have them. The sysctl values themselves
    # stay until a reboot (1 for both is Ubuntu's own default: harmless).
    /usr/local/sbin/amira-solo-upgrade
    /usr/local/sbin/amira-solo
    /etc/sysctl.d/60-amira-protected-links.conf
    # dovecot.conf, which the upgrade's mail steps change (the quota plugin
    # and rule, the webmail's login): back as it was, reloaded, after a roll
    # back; and the mark of a mail setup still owed, as before the upgrade.
    /etc/dovecot/dovecot.conf
    /var/lib/amira-solo/mail-setup-pending
    # The MiraMail grants passdb's include and wrapper (rewritten by the
    # upgrade where dovecot.conf names them): back with the dovecot.conf
    # and the checker (in /usr/local/lib/amira-solo) they go with, so the
    # restored Dovecot never runs a wrapper of one version against the
    # checker of another. Absent ones (never paired: no dovecot.conf names
    # them) stay absent.
    /etc/dovecot/miramail-grants.conf
    /etc/dovecot/miramail-grants-check
)
# Globs, as they are when this upgrade starts (an absent one is not listed).
for _p in /etc/php/[0-9].[0-9]/fpm/pool.d /etc/systemd/system/amira-app-*.service; do
    [[ -e "$_p" || -L "$_p" ]] && SYSTEM_PATHS+=("$_p")
done
unset _p
system_backup() {
    local dir="$1" p
    mkdir -p "$dir" && chmod 700 "$dir" || return 1
    : > "$dir/present"; : > "$dir/absent"
    # The panel user's folders in the set: no symbolic link anywhere in them
    # (none belongs there, and root would put it back on a roll back), and
    # /opt/amira-solo itself is no link.
    [[ ! -L /opt/amira-solo ]] || { error "/opt/amira-solo is a symbolic link"; return 1; }
    # (Also MiraServe's conf folder, amira:miraserve 2750, and VERSION.)
    [[ ! -L /opt/amira-solo/VERSION ]] || { error "/opt/amira-solo/VERSION is a symbolic link — remove it, then run the upgrade again"; return 1; }
    for p in /opt/amira-solo/config /opt/amira-solo/miraserve /etc/miraserve/conf; do
        [[ -e "$p" || -L "$p" ]] || continue
        if [[ -L "$p" ]] || [[ -n "$(find -P "$p" -type l -print -quit 2>/dev/null)" ]]; then
            error "a symbolic link in ${p} (it does not belong there): $(find -P "$p" -type l -print 2>/dev/null | head -3 | tr '\n' ' ')— remove it, then run the upgrade again"
            return 1
        fi
    done
    for p in "${SYSTEM_PATHS[@]}"; do
        if [[ -e "$p" || -L "$p" ]]; then echo "${p#/}" >> "$dir/present"; else echo "$p" >> "$dir/absent"; fi
    done
    tar --acls --xattrs -cpf "$dir/system.tar" -C / -T "$dir/present"
}
system_restore() {
    local dir="$1" p rc=0
    [[ -f "$dir/system.tar" ]] || return 1
    while read -r p; do
        [[ -n "$p" ]] && rm -rf -- "/$p"
    done < "$dir/present"
    tar --acls --xattrs -xpf "$dir/system.tar" -C / || rc=1
    while read -r p; do
        [[ -n "$p" ]] && rm -rf -- "$p"
    done < "$dir/absent"
    # A sudoers file that does not parse would disable every rule: checked.
    visudo -c >/dev/null 2>&1 || { error "the restored sudoers files do not parse"; rc=1; }
    # The restored Nginx configuration and PHP-FPM pools in effect (a reload,
    # never a restart; a stopped or masked one reads them when it starts).
    if systemctl is-active --quiet nginx 2>/dev/null; then
        { nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null; } || { error "nginx did not take the restored configuration: nginx -t"; rc=1; }
    fi
    # The restored dovecot.conf in effect: checked first, then a reload
    # (never a restart; a stopped one reads it when it starts).
    if [[ -f /etc/dovecot/dovecot.conf ]] && systemctl is-active --quiet dovecot 2>/dev/null; then
        { doveconf -n >/dev/null 2>&1 && systemctl reload dovecot 2>/dev/null; } || { error "Dovecot did not take the restored configuration: doveconf -n"; rc=1; }
    fi
    local fpm
    for fpm in /etc/php/[0-9].[0-9]/fpm; do
        fpm="${fpm#/etc/php/}"; fpm="php${fpm%/fpm}-fpm"
        systemctl is-active --quiet "$fpm" 2>/dev/null && { systemctl reload "$fpm" 2>/dev/null || warn "${fpm} did not reload after the roll back"; }
    done
    return "$rc"
}

# ─── The upgrade as one transaction ─────────────────────────────────────
# One upgrade at a time, never during a web server switch: the switch's
# lock (flock), held for the whole run. A journal names the backup of the
# version being replaced; an upgrade that was interrupted is rolled back to
# it by the next run BEFORE anything else.
# The upgrade's OWN lock, so the new panel can tell an upgrade from a
# switch. The switch takes this lock too: never both at once.
# The locks are in a folder of root's that only the panel's group may enter
# (root:amira 0750, files 0640), so only root and the panel can open a lock
# file and hold it. Not /run/amira-solo: a RuntimeDirectory= of the
# panel's unit would make that the panel user's and remove it at a stop.
AMIRA_LOCK_DIR="/run/amira-solo-locks"
UPGRADE_LOCK="${AMIRA_LOCK_DIR}/upgrade.lock"
SWITCH_LOCK="${AMIRA_LOCK_DIR}/switch.lock"
# The group that may read the locks and the fence (the panel's); without it
# (not installed yet) root's alone.
amira_group() { getent group amira >/dev/null 2>&1 && echo amira || echo root; }
# root_private_dir <dir>: root:<group> 0750, never a link.
# (The group is set apart from the mode: when it cannot be — a user
# namespace without that group — the folder stays root's only, with a
# warning: the locks still work, the panel just does not see the fence.)
root_owner() { # <path>
    chown root:"$(amira_group)" "$1" 2>/dev/null && return 0
    chown root:root "$1" || return 1
    warn "${1}: group $(amira_group) could not be set; root's only"
}
root_private_dir() {
    local d="$1"
    if [[ -L "$d" ]] || { [[ -e "$d" ]] && [[ ! -d "$d" ]]; }; then rm -f -- "$d"; fi
    install -d -m 0750 "$d" && root_owner "$d" && chmod 0750 "$d"
}
# root_lock_file <file>: an existing root:<group> 0640 file (made if missing).
root_lock_file() {
    root_private_dir "$(dirname "$1")" || return 1
    [[ ! -L "$1" ]] || rm -f -- "$1"
    ( umask 027; : >> "$1" ) && root_owner "$1" && chmod 0640 "$1"
}
SWITCH_JOURNAL="/var/lib/amira-solo-switch.journal"
UPGRADE_JOURNAL="/var/lib/amira-solo/upgrade.journal"
# While it exists a roll back is possible: the panel refuses changes, 423
# (services::webserver::upgrade_in_progress). Created with the journal,
# removed with it: at the commit point or
# when a roll back / recovery is complete. It is a file of its own, not the
# lock, so it survives a killed upgrader and a reboot; the next
# `amira-solo-upgrade` recovers and removes it.
UPGRADE_FENCE_DIR="/var/lib/amira-solo-upgrade"
UPGRADE_FENCE="${UPGRADE_FENCE_DIR}/uncommitted"
# Written at the commit point (the new version is healthy; the journal goes
# and a roll back is no longer possible), removed when the steps after it
# (app variables out of the units, webmail) have run; a later run that finds
# the version current runs them again.
POST_UPGRADE_PENDING="/var/lib/amira-solo/post-upgrade-pending"

# upgrade_commit [<version to record>]: the commit point.
upgrade_commit() {
    if [[ -n "${1:-}" ]]; then
        local vtmp
        vtmp="$(mktemp)" && printf '%s\n' "$1" > "$vtmp" \
            && [[ ! -L "$AMIRA_HOME" ]] \
            && rm -f -- "${AMIRA_HOME}/.VERSION.new" \
            && ( umask 022; f="$(mktemp "${AMIRA_HOME}/.VERSION.XXXXXX")" || exit 1
                 { cat -- "$vtmp" > "$f" && chown root:root "$f" && chmod 0644 "$f" && mv -fT -- "$f" "${AMIRA_HOME}/VERSION"; } \
                     || { rm -f -- "$f"; exit 1; } ) \
            || { rm -f -- "$vtmp"; error "VERSION could not be written"; return 1; }
        rm -f -- "$vtmp"
    fi
    [[ -d /var/lib/amira-solo ]] || install -d -m 0700 /var/lib/amira-solo 2>/dev/null || true
    # The mark must be on disk BEFORE the journal goes: else neither a roll
    # back nor a retry would be left.
    if ! { : > "$POST_UPGRADE_PENDING" && sync -- "$POST_UPGRADE_PENDING" && [[ -f "$POST_UPGRADE_PENDING" ]]; }; then
        error "the mark ${POST_UPGRADE_PENDING} could not be written: the upgrade is NOT committed (the next run rolls it back)"
        return 1
    fi
    rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE" "$UPGRADE_ALERTS_FILE"
    sync -- "$(dirname "$UPGRADE_JOURNAL")" 2>/dev/null || true
}

# App variables MCP deploys stored as [[name, value], ...] become the object
# the panel writes. Only after the commit point: released 1.28.x read only
# the pair form, so a roll back must never meet converted rows. 1.29 reads
# both.
app_env_object_step() {
    command -v psql >/dev/null 2>&1 || return 0
    local n
    n="$(panel_psql -At -c "
        WITH c AS (
          UPDATE apps SET env_vars = COALESCE((
                 SELECT jsonb_object_agg(e.pair->>0, e.pair->1 ORDER BY e.ord)
                   FROM jsonb_array_elements(apps.env_vars) WITH ORDINALITY AS e(pair, ord)
                  WHERE jsonb_typeof(e.pair) = 'array' AND jsonb_array_length(e.pair) = 2
                    AND jsonb_typeof(e.pair->0) = 'string'), '{}'::jsonb)
           WHERE jsonb_typeof(env_vars) = 'array' RETURNING 1)
        SELECT count(*) FROM c" 2>>"$LOG_FILE")" || { warn "App variables of MCP deploys: not converted (database); retried by the next run"; return 1; }
    [[ "${n:-0}" == 0 ]] || log "App variables of ${n} MCP-deployed app(s) stored in the panel's form"
    return 0
}

# The steps after the commit point; the mark goes once they have run.
post_upgrade_steps() {
    local ok=0
    # App variables out of the unit files: only once the new version is
    # healthy, so a roll back never meets a migrated unit.
    app_env_files_step || ok=1
    app_env_object_step || ok=1
    # Amira Webmail: webmail.<apex> → the panel, Roundcube removed. Never
    # rolls the upgrade back: a failure keeps the previous server block.
    if [[ "$WEBMAIL_LIB_LOADED" == 1 ]]; then
        webmail_switch_step || ok=1
    else
        warn "Amira Webmail step not run (lib/webmail.sh not loaded); retried by the next run"
        ok=1
    fi
    # The mark goes only when every step did its work; else the next run at
    # this version tries again.
    if (( ok == 0 )); then
        rm -f -- "$POST_UPGRADE_PENDING"
    else
        warn "Some steps after the upgrade's commit point did not finish; run the upgrade again to retry them (${POST_UPGRADE_PENDING})."
    fi
    return 0
}

upgrade_lock() {
    root_lock_file "$UPGRADE_LOCK" || die "the lock ${UPGRADE_LOCK} cannot be made"
    { exec 8<"$UPGRADE_LOCK"; } 2>/dev/null || die "the lock ${UPGRADE_LOCK} cannot be opened"
    flock -n 8 || die "Another upgrade or a web server switch is running (it holds ${UPGRADE_LOCK}); run this again when it has ended."
    # A switch that runs right now holds both locks; one that is only
    # starting may hold the switch's alone for a moment: checked too.
    if root_lock_file "$SWITCH_LOCK" && { exec 6<"$SWITCH_LOCK"; } 2>/dev/null; then
        flock -n 6 || die "A web server switch is running (it holds ${SWITCH_LOCK}); run this again when it has ended."
        exec 6>&-
    fi
    # The lock files earlier candidates kept in /run itself: gone. Nothing
    # reads them any more.
    rm -f -- /run/amira-solo-upgrade.lock /run/amira-solo-switch.lock /run/amira-solo-upgrade-uncommitted
    # A fence without a journal (a run that died between the two): nothing
    # can be rolled back, so changes are allowed again.
    if [[ -e "$UPGRADE_FENCE" && ! -f "$UPGRADE_JOURNAL" ]]; then
        rm -f -- "$UPGRADE_FENCE"
        log "A leftover upgrade fence without a journal was removed; the panel takes changes again"
    fi
    # A ledger of alert ids without a journal belongs to a committed run
    # (interrupted after the journal went): never taken back by a later one.
    [[ -f "$UPGRADE_JOURNAL" ]] || rm -f -- "$UPGRADE_ALERTS_FILE"
    # An interrupted switch is recovered by the switch command, before
    # anything is upgraded underneath it.
    [[ -f "$SWITCH_JOURNAL" ]] && die "An interrupted web server switch must be recovered first (${SWITCH_JOURNAL}): run amira-solo-switch-webserver <nginx|miraserve> again, then upgrade."
    return 0
}

upgrade_journal() { # <stage>
    local tmp="${UPGRADE_JOURNAL}.tmp"
    # A new journal starts with an empty ledger of alert ids.
    [[ -f "$UPGRADE_JOURNAL" ]] || rm -f -- "$UPGRADE_ALERTS_FILE"
    # The fence first: the panel takes no change from now until the commit.
    { root_private_dir "$UPGRADE_FENCE_DIR" && ( umask 027; : > "$UPGRADE_FENCE" ) \
        && root_owner "$UPGRADE_FENCE" && chmod 0640 "$UPGRADE_FENCE" && sync -- "$UPGRADE_FENCE"; } \
        || die "the upgrade fence ${UPGRADE_FENCE} could not be written"
    printf 'rollback=%s\nfrom=%s\nstage=%s\n' "$ROLLBACK_DIR" "$CURRENT_VERSION" "$1" > "$tmp" \
        && sync -- "$tmp" 2>/dev/null && mv -f -- "$tmp" "$UPGRADE_JOURNAL" && sync -- "$(dirname "$UPGRADE_JOURNAL")" 2>/dev/null \
        || die "the upgrade journal could not be written"
}

upgrade_journal_get() { sed -n "s/^$1=//p" "$UPGRADE_JOURNAL" 2>/dev/null | head -n 1; }

# restore_from <rollback dir>: stop the new processes, put the previous
# version back (binaries, frontend, helpers, sudoers, units, MiraServe's
# binary, configuration and copies), start it and check that it answers and
# that MiraServe serves. Returns 1 when not everything is as before.
restore_from() {
    local dir="$1" ok=0 i healthy=1 on_ms=0
    [[ -e /etc/miraserve/active ]] && on_ms=1
    systemctl stop amira-solo-guard-worker 2>/dev/null || true
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    # MiraServe too: the new binary must not go on with the new configuration
    # while the old ones are put back.
    (( on_ms )) && systemctl stop miraserve 2>/dev/null
    if [[ -d "${dir}/bin" ]]; then
        replace_binaries "${dir}/bin" "${AMIRA_HOME}/bin" || { error "could not restore every binary"; ok=1; }
    fi
    if [[ -d "${dir}/frontend" ]]; then
        rm -rf "${AMIRA_HOME}/frontend"
        cp -a "${dir}/frontend" "${AMIRA_HOME}/frontend" || ok=1
    fi
    if [[ -d "${dir}/system" ]]; then
        system_restore "${dir}/system" || { error "could not restore every helper, sudoers file, unit or MiraServe file"; ok=1; }
    fi
    systemctl daemon-reload 2>/dev/null || true
    if (( on_ms )); then
        systemctl start miraserve 2>/dev/null && systemctl is-active --quiet miraserve \
            || { error "MiraServe does not run after the roll back: journalctl -u miraserve -n 30"; ok=1; }
    fi
    systemctl start "$SERVICE_NAME" 2>/dev/null || ok=1
    systemctl start amira-solo-guard-worker 2>/dev/null || true
    healthy=0
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if curl -sf -m 5 "http://127.0.0.1:${PANEL_PORT}/api/v1/health" >/dev/null 2>&1; then healthy=1; break; fi
        sleep 2
    done
    (( healthy )) || { error "the restored panel does not answer"; ok=1; }
    # The sites as before the upgrade: a roll back is recovered only when
    # the sites answer as they did, not merely the panel.
    if (( ok == 0 )) && [[ -s "${dir}/sites-before.tsv" ]]; then
        local after out="" same=0
        upgrade_probe_identity_load "$dir"
        after="$(mktemp)"
        for i in 1 2 3; do
            sleep 3
            upgrade_probe_sites > "$after" || { out="  the sites could not be listed"; continue; }
            if out="$(upgrade_compare_sites "${dir}/sites-before.tsv" "$after")"; then same=1; break; fi
        done
        if (( ! same )); then
            error "after the roll back some sites answer differently than before the upgrade:"
            printf '%s\n' "$out" >&2
            ok=1
        fi
        rm -f -- "$after"
    fi
    return "$ok"
}

# An upgrade killed before it ended: back to the version it replaced.
upgrade_recover() {
    [[ -f "$UPGRADE_JOURNAL" ]] || return 0
    local dir from stage
    dir="$(upgrade_journal_get rollback)"; from="$(upgrade_journal_get from)"; stage="$(upgrade_journal_get stage)"
    warn "An interrupted upgrade (from v${from:-?}, stopped at '${stage:-?}') was found: rolling it back first..."
    if [[ -z "$dir" || ! -d "$dir/bin" ]]; then
        die "the interrupted upgrade's backup (${dir:-none}) is not there — nothing was changed; look at ${UPGRADE_JOURNAL}"
    fi
    if restore_from "$dir"; then
        upgrade_alerts_take_back
        rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE"
        error "RECOVERED: the interrupted upgrade was rolled back to v${from:-?}; it answers. Run the upgrade again."
    else
        error "The interrupted upgrade could NOT be fully rolled back (see above); ${UPGRADE_JOURNAL} stays and the next run tries again."
    fi
    exit 1
}

# Every site's answer and certificate, to compare after the upgrade: a site
# that lost its certificate or answers 503 is not upgraded.
# upgrade_probe_sites > file: "domain<TAB>status<TAB>sha256 of the certificate"
# Every domain (no cap), over the scheme it is served with: HTTPS when it has
# a certificate, plain HTTP otherwise (over HTTPS an HTTP-only site would
# meet the panel's default block). A list that cannot be read is a
# failure, never "no sites".
# The probe identity (docs/MIRASERVE.md, "The probe address"),
# decided by the NEW version's panel binary (`amira-solo webserver
# probe-identity`, the rule the panel and switch-webserver.sh use): on a
# server where MiraServe serves the sites, while a Cloudflare Tunnel is set
# up and sites refuse unknown visitors, the address the checks claim
# (X-Forwarded-For). Nothing otherwise — never on Nginx. Chosen ONCE before
# anything stops (upgrade_probe_identity_decide <binary>), kept in the
# roll back folder (probe-id, also when empty) and read back for the
# "after", the roll back and a recovery.
UPGRADE_PROBE_ID=""
UPGRADE_PROBE_ID_SET=""
upgrade_probe_identity_decide() { # <the new amira-solo binary>
    local err rc=0 why
    err="$(mktemp)"
    # A copy, as the panel's user, bounded (solo_program_exec_as): never
    # from /tmp, never as root. Nginx answers at once (no database).
    UPGRADE_PROBE_ID="$(solo_program_exec_as "${AMIRA_USER:-amira}" 60 "$1" webserver probe-identity 2>"$err")" || rc=$?
    why="$(awk 'NR <= 3 { sub(/^amira-solo: /, ""); print }' "$err")"
    rm -f -- "$err"
    if (( rc == 3 )); then
        UPGRADE_PROBE_ID_ERR="${why}. Nothing was changed."
        return 3
    elif (( rc != 0 )); then
        UPGRADE_PROBE_ID_ERR="the visitor address of the site checks could not be decided (${why:-exit ${rc}}): nothing was changed"
        return 1
    fi
    if [[ ! "$UPGRADE_PROBE_ID" =~ ^[0-9.]*$ ]]; then
        UPGRADE_PROBE_ID_ERR="the visitor address of the site checks is not an address (${UPGRADE_PROBE_ID}): nothing was changed"
        return 1
    fi
    UPGRADE_PROBE_ID_SET=1
}
# upgrade_probe_identity_keep <dir>: into the roll back folder.
upgrade_probe_identity_keep() {
    printf '%s\n' "$UPGRADE_PROBE_ID" > "$1/probe-id"
}
# upgrade_probe_identity_load <dir>: from the roll back folder (a recovery
# in a new run). A folder without a readable probe-id asks the installed
# binary again, with a warning; only when that fails too is nothing sent.
upgrade_probe_identity_load() {
    [[ -n "$UPGRADE_PROBE_ID_SET" ]] && return 0
    if [[ -r "$1/probe-id" ]]; then
        UPGRADE_PROBE_ID="$(head -n 1 "$1/probe-id")"
    else
        warn "${1}/probe-id is missing or cannot be read: the visitor of the site checks is asked again"
        # The installed (root-owned) binary, as the panel's user, bounded:
        # what the panel runs every day; no library needed at this point.
        UPGRADE_PROBE_ID="$(cd / && runuser -u "${AMIRA_USER:-amira}" -- timeout 60 "${AMIRA_HOME}/bin/amira-solo" webserver probe-identity 2>/dev/null < /dev/null)" || {
            warn "the visitor of the site checks could not be asked again: none is sent"
            UPGRADE_PROBE_ID=""
        }
    fi
    [[ "$UPGRADE_PROBE_ID" =~ ^[0-9.]*$ ]] || UPGRADE_PROBE_ID=""
    UPGRADE_PROBE_ID_SET=1
}

upgrade_probe_sites() {
    local list d ssl code fp id idh=()
    id="$UPGRADE_PROBE_ID"
    if [[ -n "$id" ]]; then
        idh=(-H "X-Forwarded-For: ${id}")
        echo "the site checks ask as the visitor ${id} (a Cloudflare Tunnel is set up and sites refuse unknown visitors)" >&2
    fi
    command -v psql >/dev/null 2>&1 || { echo "psql is missing: the sites cannot be listed" >&2; return 1; }
    list="$(panel_psql -At -F $'\t' -c "SELECT domain, CASE WHEN ssl_enabled THEN 't' ELSE 'f' END FROM domains ORDER BY domain" 2>/dev/null)" \
        || { echo "the sites could not be listed from the database" >&2; return 1; }
    while IFS=$'\t' read -r d ssl; do
        [[ "$d" =~ ^[a-z0-9.-]+$ ]] || continue
        if [[ "$ssl" == t ]]; then
            code="$(curl -sk -o /dev/null -m 10 -w '%{http_code}' "${idh[@]}" --resolve "${d}:443:127.0.0.1" "https://${d}/" 2>/dev/null || true)"
            fp="$( { timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$d" < /dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed -n 's/^.*Fingerprint=//p'; } || true)"
        else
            code="$(curl -s -o /dev/null -m 10 -w '%{http_code}' "${idh[@]}" --resolve "${d}:80:127.0.0.1" "http://${d}/" 2>/dev/null || true)"
            fp=""
        fi
        printf '%s\t%s\t%s\n' "$d" "${code:-000}" "$fp"
    done <<< "$list"
}

# upgrade_compare_sites <before> <after>: prints what broke; fails on any.
upgrade_compare_sites() {
    local d b_code b_fp a_code a_fp bad=0
    while IFS=$'\t' read -r d b_code b_fp; do
        [[ -n "$d" ]] || continue
        IFS=$'\t' read -r a_code a_fp < <(awk -F'\t' -v d="$d" '$1 == d { print $2 "\t" $3 }' "$2") || true
        a_code="${a_code:-000}"
        if [[ "$b_code" =~ ^[23] && ! "$a_code" =~ ^[23] ]]; then
            echo "  ${d}: answered ${b_code} before the upgrade, ${a_code} now"; bad=1
        elif [[ "$b_code" =~ ^(401|403|503)$ && "$a_code" != "$b_code" ]]; then
            # A password, a refusal or a suspension that is gone
            # (401/403/503 before, another answer now).
            echo "  ${d}: answered ${b_code} before the upgrade (protected or suspended), ${a_code} now"; bad=1
        elif [[ -n "$b_fp" && "$a_fp" != "$b_fp" ]]; then
            echo "  ${d}: presents another certificate than before the upgrade"; bad=1
        fi
    done < "$1"
    (( bad == 0 ))
}

# After the new panel started and applied its configuration: every site as
# before, or the upgrade is rolled back.
upgrade_verify_sites() { # <before file> <rollback function>
    [[ -f "$1" ]] || { error "no record of the sites before the upgrade"; "$2"; }
    [[ -s "$1" ]] || { log "No sites to compare"; return 0; }
    local after i out
    after="$(mktemp)"
    # The panel applies the web configuration at its start; give it time.
    for i in 1 2 3; do
        sleep 5
        upgrade_probe_sites > "$after" || { out="  the sites could not be listed"; continue; }
        out="$(upgrade_compare_sites "$1" "$after")" && { rm -f "$after"; log "Every site answers as before the upgrade (status and certificate)"; return 0; }
    done
    error "Sites answer differently after the upgrade:"
    printf '%s\n' "$out" | tee -a "$LOG_FILE"
    rm -f "$after"
    "$2"
}

# root_place <source file> <dest dir> <name> <mode>: put a file in place as
# root's, never through a link and never through a fixed temporary name.
# The folder is made root's and not writable by others first, so nobody
# else can add a name in it; the temporary file is a NEW one (mktemp,
# O_EXCL), renamed over the target.
root_place() {
    local src="$1" dir="$2" name="$3" mode="$4" tmp
    [[ -d "$dir" && ! -L "$dir" ]] || { error "${dir} is not a folder (or is a link)"; return 1; }
    chown root:root "$dir" 2>/dev/null || [[ "$dir" == "$AMIRA_HOME" ]] || return 1
    chmod go-w "$dir" || return 1
    rm -f -- "${dir}/.${name}.new"
    tmp="$(mktemp "${dir}/.${name}.XXXXXX")" || return 1
    if cat -- "$src" > "$tmp" && chown root:root "$tmp" && chmod "$mode" "$tmp" && mv -fT -- "$tmp" "${dir}/${name}"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# release_programs_run <archive>: the release's bin/amira-solo (and
# miraserve/miraserve when it carries one) start here and answer their
# version (solo_program_runs), and the glibc the package records (GLIBC) is
# not newer than this system's. Everything it needs comes from the verified
# archive itself, never from beside this script: an older upgrader hands
# over by extracting ONLY installer/upgrade.sh (1.29.0 does). Fails closed:
# no library, no panel program, or an archive that
# cannot be read stops the upgrade. Prints why.
release_programs_run() {
    local archive="$1" dir="" rc=0 why need have
    # Root's own folder (/tmp may be mounted noexec; nothing runs from here,
    # solo_program_runs runs a copy, but nothing else should write here).
    [[ -d /root && ! -L /root ]] && dir="$(mktemp -d /root/.amira-release.XXXXXX 2>/dev/null)"
    [[ -n "$dir" ]] || dir="$(mktemp -d)"
    chmod 0700 "$dir"
    if ! tar -xzf "$archive" --no-same-owner -C "$dir" ./installer/lib/release_platform.sh ./bin/amira-solo 2>/dev/null \
        || [[ ! -f "$dir/installer/lib/release_platform.sh" || ! -f "$dir/bin/amira-solo" ]]; then
        error "The new release does not carry installer/lib/release_platform.sh and bin/amira-solo (or ${archive} cannot be read): its programs cannot be tried"
        rm -rf "$dir"
        return 1
    fi
    tar -xzf "$archive" --no-same-owner -C "$dir" ./GLIBC 2>/dev/null || true
    tar -xzf "$archive" --no-same-owner -C "$dir" ./miraserve/miraserve 2>/dev/null || true
    # shellcheck source=installer/solo/lib/release_platform.sh
    source "$dir/installer/lib/release_platform.sh"
    if [[ -f "$dir/GLIBC" ]]; then
        need="$(head -n 1 "$dir/GLIBC")"
        have="$(solo_system_glibc)"
        if [[ -n "$need" && -n "$have" ]] && ! solo_version_le "$need" "$have"; then
            error "The new version's programs need glibc ${need}; this system has ${have} (Ubuntu 24.04 LTS is needed)"
            rc=1
        fi
    fi
    if (( rc == 0 )) && ! why="$(solo_program_runs "$dir/bin/amira-solo" amira-solo)"; then
        error "$why"
        rc=1
    fi
    if (( rc == 0 )) && [[ -f "$dir/miraserve/miraserve" ]] && ! why="$(solo_program_runs "$dir/miraserve/miraserve" miraserve)"; then
        error "$why"
        rc=1
    fi
    rm -rf "$dir"
    return "$rc"
}

replace_binaries() { # <source dir> <dest dir>
    local src=$1 dst=$2 f name
    for f in "$src"/*; do
        [[ -f $f && ! -L $f ]] || continue
        name=$(basename "$f")
        root_place "$f" "$dst" "$name" 0755 || return 1
    done
}

rollback() {
    ROLLED_BACK=1
    trap - ERR
    error "Upgrade failed! Rolling back..."
    upgrade_alerts_take_back
    rm -rf "$EXTRACT_DIR" 2>/dev/null || true
    # The NEW processes first, MiraServe included.
    if restore_from "$ROLLBACK_DIR"; then
        rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE"
        error "Rolled back to v${CURRENT_VERSION}; it answers. Database migrations this upgrade applied stay (they are additive). Please investigate the failure."
    else
        error "Rolled back to v${CURRENT_VERSION}, but NOT everything is as before (see above). The copies are in ${ROLLBACK_DIR}; ${UPGRADE_JOURNAL} stays and the next run tries again."
    fi
    exit 1
}

# One upgrade at a time, never during a switch; an interrupted one first.
upgrade_lock
# This script's own database helper, once no other upgrade runs and before
# anything uses the database (an interrupted upgrade's roll back below
# included).
panel_db_helper_install || die "the panel database helper could not be written to ${UPGRADE_STORE}"
CURRENT_VERSION=$(get_current_version)
upgrade_recover
log "Current version: ${CURRENT_VERSION}"

# ─── Detect project directory (for local mode) ─────────────────────────

SCRIPT_DIR="$UPGRADE_DIR"
if [[ "$SCRIPT_DIR" == /nonexistent ]]; then
    $LOCAL_MODE && die "--local needs the script file inside a checkout (it was piped to bash)"
    PROJECT_DIR=/nonexistent
else
    PROJECT_DIR="$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)"
fi

# Detect build user
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    BUILD_USER="$SUDO_USER"
else
    BUILD_USER=$(getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 { print $1; exit }')
fi
BUILD_HOME=$(eval echo "~${BUILD_USER}")

# ─── Local upgrade mode ────────────────────────────────────────────────

if $LOCAL_MODE; then
    step "Local upgrade mode — building from ${PROJECT_DIR}..."

    if $CHECK_ONLY; then
        log "Local mode does not support --check-only. Build will proceed."
    fi

    # Confirmation
    echo ""
    echo -e "${YELLOW}This will rebuild and redeploy Amira Solo from the local project.${NC}"
    echo -e "${YELLOW}The service will be briefly stopped during the upgrade.${NC}"
    read -rp "Continue? [y/N] " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { log "Upgrade cancelled by user."; exit 0; }

    # Build backend
    step "Building backend..."
    sudo -u "$BUILD_USER" bash -c "
        source \"\$HOME/.cargo/env\" 2>/dev/null
        # Every build must succeed: a failed panel build is never hidden
        # by a later one that works.
        set -e
        cd '${PROJECT_DIR}/backend'
        cargo build --release --bin amira-solo
    " || die "the backend did not build (nothing was changed)"

    # Build frontend
    step "Building frontend..."
    NVM_DIR="${BUILD_HOME}/.nvm"
    sudo -u "$BUILD_USER" bash -c "
        source '${NVM_DIR}/nvm.sh' 2>/dev/null
        cd '${PROJECT_DIR}/frontends/solo'
        npm install
        npm run build
    " || die "the frontend did not build (nothing was changed)"

    # The program just built must start, before anything stops.
    if [[ -f "${SCRIPT_DIR}/lib/release_platform.sh" ]]; then
        # shellcheck source=installer/solo/lib/release_platform.sh
        source "${SCRIPT_DIR}/lib/release_platform.sh"
        why="$(solo_program_runs "${PROJECT_DIR}/backend/target/release/amira-solo" amira-solo)" || die "${why}: nothing was changed"
    fi
    upgrade_probe_identity_decide "${PROJECT_DIR}/backend/target/release/amira-solo" || die "$UPGRADE_PROBE_ID_ERR"

    # Node.js apps out of the panel's service, before it stops
    pm2_units_step || true

    # Stop service (the AI guard worker runs the same binary: stopped too)
    # A failure until the backup is complete starts the old panel again
    # (installed before the stop).
    trap 'rc=$?; if [[ $rc -ne 0 ]]; then trap - EXIT; error "the backup did not complete (exit ${rc}): nothing was changed, the previous panel is started again"; systemctl start "$SERVICE_NAME" 2>/dev/null || true; systemctl start amira-solo-guard-worker 2>/dev/null || true; rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE"; fi' EXIT
    step "Stopping Amira Solo service..."
    systemctl stop amira-solo-guard-worker 2>/dev/null || true
    systemctl stop "$SERVICE_NAME" 2>/dev/null || warn "Service was not running"

    # Backup, with the panel stopped, so nothing changes what is copied.

    # Backup current installation
    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    ROLLBACK_DIR="${BACKUP_DIR}/rollback_${TIMESTAMP}"

    step "Backing up current installation..."
    mkdir -p "$ROLLBACK_DIR"
    cp -a "${AMIRA_HOME}/bin" "${ROLLBACK_DIR}/bin"
    if [[ -d "${AMIRA_HOME}/frontend" ]]; then
        cp -a "${AMIRA_HOME}/frontend" "${ROLLBACK_DIR}/frontend"
    fi
    cp -a "${AMIRA_HOME}/config" "${ROLLBACK_DIR}/config"
    # The same transaction as a release upgrade:
    # helpers, sudoers, units and MiraServe backed up, a journal, the sites
    # probed.
    system_backup "${ROLLBACK_DIR}/system" || exit 1
    upgrade_journal backup
    upgrade_probe_identity_keep "$ROLLBACK_DIR"
    upgrade_probe_sites > "${ROLLBACK_DIR}/sites-before.tsv" \
        || { error "the sites could not be listed before the upgrade (nothing was changed)"; exit 1; }
    log "Backup saved to ${ROLLBACK_DIR}"

    # Rollback: the shared core (new processes stopped first, everything back).
    rollback_local() {
        trap - EXIT
        error "Upgrade failed! Rolling back..."
        upgrade_alerts_take_back
        if restore_from "$ROLLBACK_DIR"; then
            rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE"
            error "Rolled back to the previous version; it answers. Please investigate the failure."
        else
            error "Rolled back, but NOT everything is as before (see above); ${UPGRADE_JOURNAL} stays and the next run tries again."
        fi
        exit 1
    }
    trap 'rc=$?; if [[ $rc -ne 0 ]]; then rollback_local; fi' EXIT

    # Program folders root's BEFORE root writes into them (on an older
    # install bin/ and frontend/ were the panel user's).
    harden_install_tree

    # Deploy binary
    step "Deploying new binary..."
    # By rename, never in place ("Text file busy" while anything still runs it).
    root_place "${PROJECT_DIR}/backend/target/release/amira-solo" "${AMIRA_HOME}/bin" amira-solo 0755 || rollback_local

    # Deploy frontend
    step "Deploying new frontend..."
    rm -rf "${AMIRA_HOME}/frontend"
    cp -r "${PROJECT_DIR}/frontends/solo/build" "${AMIRA_HOME}/frontend"
    # A new folder: a running MiraServe takes it only at a restart (miraserve_step).
    FRONTEND_REPLACED=1
    # Root's, like a release upgrade (the panel only reads it); -R does not
    # follow links (it was `chown -R amira:amira`, root in the panel's tree).
    chown -R root:root "${AMIRA_HOME}/frontend"
    chmod -R go-w,a+rX "${AMIRA_HOME}/frontend"

    # Refresh sudoers + root helpers (they ship with the release, not the box).
    # The new binary runs its root work through the new helpers (rootfs,
    # docker-guard.sh): when they cannot be installed, roll back instead of
    # starting a panel whose every root file operation would be refused.
    refresh_sudoers || rollback_local
    # MiraServe: switch command and binary; a MiraServe server gets the new one
    miraserve_step "" || rollback_local
    compose_checker_deps_step
    docker_group_step
    docker_norestart_step || true
    docker_buildkit_image_step

    # Hotlink snippets Nginx refused (1.28.4), before anything reloads nginx
    hotlink_repair_step
    xmlrpc_mode_step
    suspended_sites_step || warn "nginx: suspended sites — see above; retried by the next run"
    # Apps left by domains deleted on 1.28.5: listed, never stopped
    orphan_apps_step
    panel_unit_sandbox_step
    # PHP temporary files private per account (1.28.5)
    php_tmp_private_step

    # WAF rules loaded once, before anything below reloads nginx
    waf_rules_once_step

    # phpMyAdmin → built-in database client (idempotent)
    retire_phpmyadmin_step

    # PHP updates through unattended-upgrades (idempotent)
    php_updates_step

    # Cloudflare Tunnel: cloudflared to the pinned version where installed
    cloudflare_tunnel_step

    # fail2ban: drop the internal subnet older installs exempted
    fail2ban_ignoreip_step

    # nginx: HTTPS for sites behind Cloudflare
    nginx_forwarded_proto_step
    # nginx: no error line per 404 (1.29)
    nginx_log_not_found_step
    # nginx: a default server on port 80 (1.29)
    nginx_default_server_step
    nginx_monitoring_ws_step
    nginx_symlinks_step
    panel_vhost_locations_step
    terminal_proxy_cookie_step
    postfix_identity_step
    postfix_submissions_step
    postfix_sender_login_step
    proftpd_chroot_symlinks_step

    # GoAccess (Detailed report on the Analytics tab)
    goaccess_step
    # GeoIP folder (countries in the analytics)
    geoip_dir_step

    # PostgreSQL user cluster: Docker apps access, PostGIS packages
    postgres_user_step
    pg_extension_repair_step || warn "PostGIS repair step did not finish (see ${LOG_FILE}); it runs again at the next upgrade"

    # PostgreSQL: survive an OOM kill; swap on small servers
    postgres_resilience_step "${PROJECT_DIR}/installer/lib/postgresql.sh"

    # Node.js + PM2 (release installs never had them)
    node_runtime_step "${PROJECT_DIR}/installer/lib/pinned_tools.sh"

    # Panel API on loopback + host firewall (servers installed before ufw)
    panel_api_local_step
    host_firewall_step
    # Loopback sandbox in before.rules, Redis password live, rspamd redis.conf
    internal_services_step

    # WAF (ModSecurity + CRS) and Lynis/rkhunter/chkrootkit (idempotent)
    security_tools_step

    # The installed upgrader's copies (a retry at the same version uses them).
    install_upgrade_libs "${SCRIPT_DIR}/lib"
    # dovecot.conf brought up to what the webmail needs first
    # (lib/mail_base.sh): its Dovecot step refuses next to an older file.
    mail_base_step

    # Amira Webmail, mail side (idempotent; server block + Roundcube below)
    webmail_load_lib
    webmail_mail_step
    mail_setup_finish

    # fail2ban jails that watch the real mail logs, Unbound for blocklists,
    # Dovecot log rotation, spam → Junk (idempotent)
    mail_protection_step

    # Per-domain mail certificates (SNI): Dovecot include (idempotent)
    mail_sni_step


    # Run migrations
    step "Running database migrations..."
    mkdir -p "${AMIRA_HOME}/migrations"
    cp "${PROJECT_DIR}/backend/amira-solo/migrations/"*.sql "${AMIRA_HOME}/migrations/" 2>/dev/null || true
    # sqlx runs as the panel's role too: objects a superuser made go to it
    # first; a refusal stops the upgrade, as in a release upgrade.
    if ! panel_db_take_ownership >>"$LOG_FILE" 2>&1; then
        error "Could not hand the panel database's objects to its role (see ${LOG_FILE})"
        rollback_local
    fi
    # sqlx-cli by its path, found as the build user; it runs with the URL in
    # the environment only (panel-db.py run), the folder as an argument, no
    # password on a command line, no home folder of the build user's.
    if sqlx_bin="$(build_user_sqlx "$BUILD_USER")" \
        && panel_db_run "$BUILD_USER" "$sqlx_bin" migrate run --source "${PROJECT_DIR}/backend/amira-solo/migrations" >>"$LOG_FILE" 2>&1; then
        log "Migrations complete (sqlx)"
    else
        # No sqlx-cli, or a release-installed box whose ledger sqlx rejects:
        # apply what is missing by version.
        warn "sqlx migrate run unavailable or refused — applying pending migrations with psql"
        # A failed migration fails the upgrade, as in a release upgrade.
        run_pending_migrations "${PROJECT_DIR}/backend/amira-solo/migrations" || rollback_local
    fi

    # Restart service
    step "Restarting Amira Solo service..."
    harden_install_tree
    systemctl start "$SERVICE_NAME" || rollback_local
    restart_guard_worker

    # Health check
    step "Verifying health..."
    sleep 3
    health_response=$(curl -sf -m 10 "http://127.0.0.1:3090/api/v1/health" 2>/dev/null) || {
        warn "Health check failed — waiting 5 more seconds..."
        sleep 5
        health_response=$(curl -sf -m 10 "http://127.0.0.1:3090/api/v1/health" 2>/dev/null) || rollback_local
    }

    health_status=$(echo "$health_response" | /usr/bin/python3 -I -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null)
    if [[ "$health_status" != "ok" ]]; then
        error "Health check returned status: ${health_status}"
        rollback_local
    fi
    if [[ -e /etc/miraserve/active ]]; then
        systemctl is-active --quiet miraserve || { error "MiraServe does not run after the upgrade"; rollback_local; }
    fi
    upgrade_verify_sites "${ROLLBACK_DIR}/sites-before.tsv" rollback_local
    trap - EXIT
    # The commit point: no roll back after it; what follows is retried.
    upgrade_commit || exit 1
    post_upgrade_steps
    mail_quota_report_step

    NEW_VERSION=$(get_current_version)
    upgrade_notices_step "$UPGRADE_STARTED_AT"
    # rkhunter's baseline after everything the upgrade added.
    if declare -F refresh_rkhunter_baseline >/dev/null; then refresh_rkhunter_baseline >>"$LOG_FILE" 2>&1 || true; fi

    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  Local upgrade complete!${NC}"
    echo -e "${GREEN}  v${CURRENT_VERSION} -> v${NEW_VERSION}${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    pg_extension_repair_summary
    log "Local upgrade successful: v${CURRENT_VERSION} -> v${NEW_VERSION}"

    prune_upgrade_store
    exit 0
fi

# ─── Remote upgrade mode (download release) ────────────────────────────

command -v sha256sum &>/dev/null || die "sha256sum is required"
command -v tar &>/dev/null || die "tar is required"

# Step 1: Check for updates
step "Checking for available updates..."

if [[ -n "$TARGET_VERSION" ]]; then
    REMOTE_VERSION="$TARGET_VERSION"
else
    REMOTE_VERSION=$(curl -sfL --connect-timeout 15 --max-time 30 --retry 3 "${DOWNLOADS_BASE}/latest/VERSION" 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -1) \
        || die "Failed to fetch ${DOWNLOADS_BASE}/latest/VERSION"
fi
[[ "$REMOTE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid version: ${REMOTE_VERSION}"
DOWNLOAD_URL="${DOWNLOADS_BASE}/v${REMOTE_VERSION}/amira-solo-release.tar.gz"
CHECKSUM=$(curl -sfL --connect-timeout 15 --max-time 30 --retry 3 "${DOWNLOAD_URL}.sha256" 2>/dev/null | awk '{print $1}' | grep -oE '^[0-9a-f]{64}$') \
    || die "Failed to fetch the checksum ${DOWNLOAD_URL}.sha256"
RELEASE_NOTES="https://amirapanel.com/changelog"

[[ -n "$REMOTE_VERSION" ]] || die "Could not determine remote version"
[[ -n "$DOWNLOAD_URL" ]] || die "No download URL in release info"

log "Available version: ${REMOTE_VERSION}"

if [[ "$CURRENT_VERSION" != "unknown" ]]; then
    if ! version_gt "$REMOTE_VERSION" "$CURRENT_VERSION"; then
        # A suspension reload that failed in the upgrade to this version is
        # tried again here: the advice was "run the upgrade again", and
        # that run stops at this check.
        if ! $CHECK_ONLY && [[ -e /var/lib/amira-solo/suspend-reload-pending ]]; then
            step "nginx: the reload for suspended sites is still pending — trying again..."
            suspended_sites_step || die "nginx: the reload for suspended sites is still pending — a suspended site's HTTPS block may still serve. Check 'nginx -t', then run the upgrade again."
        fi
        # The mail server's setup owed by the upgrade to this version (a
        # step that did not complete): the alerts say "run
        # amira-solo-upgrade again", and that run stops at this check.
        if ! $CHECK_ONLY && [[ -e "$MAIL_SETUP_PENDING" ]]; then
            step "The mail server's setup is still owed — trying again..."
            mail_base_step "${UPGRADE_LIB_DIR}/mail_base.sh"
            webmail_load_lib "${UPGRADE_LIB_DIR}/webmail.sh"
            webmail_mail_step
            mail_setup_finish
            mail_quota_report_step
        fi
        # The steps after an interrupted upgrade's commit point.
        if ! $CHECK_ONLY && [[ -e "$POST_UPGRADE_PENDING" ]]; then
            step "The last upgrade stopped after its commit point — running its remaining steps..."
            # The installed version's own copy.
            webmail_load_lib "${UPGRADE_LIB_DIR}/webmail.sh"
            post_upgrade_steps
        fi
        log "Already running version ${CURRENT_VERSION} (>= ${REMOTE_VERSION}). Nothing to do."
        exit 0
    fi
fi

echo ""
echo "  Release: v${REMOTE_VERSION}"
echo "  Notes:   ${RELEASE_NOTES}"
echo ""

if $CHECK_ONLY; then
    log "Update available: v${CURRENT_VERSION} -> v${REMOTE_VERSION}"
    exit 0
fi

# Confirmation
echo -e "${YELLOW}This will upgrade Amira Solo from v${CURRENT_VERSION} to v${REMOTE_VERSION}.${NC}"
echo -e "${YELLOW}The service will be briefly stopped during the upgrade.${NC}"
if ! $ASSUME_YES; then
    # With `curl … | bash` stdin is the script itself; `read` would eat it.
    [[ -t 0 ]] || die "Not running in a terminal: re-run with --yes to confirm"
    read -rp "Continue? [y/N] " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { log "Upgrade cancelled by user."; exit 0; }
fi

# Step 2: Download release
ARCHIVE_FILE="${BACKUP_DIR}/amira-solo-${REMOTE_VERSION}.tar.gz"

if [[ -n "${AMIRA_SOLO_UPGRADE_HANDOFF:-}" && -f "${AMIRA_SOLO_UPGRADE_HANDOFF}" ]]; then
    # Handed over by an older upgrader (below): same archive, checked again.
    # Only root's own file in the root-only store (an older upgrader that
    # still downloaded into /opt/amira-solo is re-downloaded instead).
    case "$AMIRA_SOLO_UPGRADE_HANDOFF" in
        "$UPGRADE_STORE"/amira-solo-*.tar.gz) ;;
        *) AMIRA_SOLO_UPGRADE_HANDOFF="" ;;
    esac
fi
if [[ -n "${AMIRA_SOLO_UPGRADE_HANDOFF:-}" && -f "${AMIRA_SOLO_UPGRADE_HANDOFF}" && ! -L "${AMIRA_SOLO_UPGRADE_HANDOFF}" ]] \
    && [[ "$(stat -c %u "$AMIRA_SOLO_UPGRADE_HANDOFF")" == 0 ]]; then
    ARCHIVE_FILE="$AMIRA_SOLO_UPGRADE_HANDOFF"
    log "Using the archive downloaded by the previous upgrader: ${ARCHIVE_FILE}"
else
    step "Downloading v${REMOTE_VERSION}..."
    curl -fL --connect-timeout 15 --max-time 1800 --retry 3 -o "$ARCHIVE_FILE" "$DOWNLOAD_URL" || die "Download failed"
    log "Downloaded to ${ARCHIVE_FILE} ($(du -h "$ARCHIVE_FILE" | cut -f1))"
fi

# Step 3: Verify checksum
if [[ -n "$CHECKSUM" ]]; then
    step "Verifying SHA-256 checksum..."
    ACTUAL_CHECKSUM=$(sha256sum "$ARCHIVE_FILE" | awk '{print $1}')
    if [[ "$ACTUAL_CHECKSUM" != "$CHECKSUM" ]]; then
        rm -f "$ARCHIVE_FILE"
        die "Checksum mismatch! Expected: ${CHECKSUM}, Got: ${ACTUAL_CHECKSUM}"
    fi
    log "Checksum verified"
else
    warn "No checksum provided — skipping verification"
fi

# Step 3b: continue with the release's own upgrader. The steps that bring a
# server up to date live in this script, and the copy running now may be
# older than the release (amira-solo-upgrade is the previous upgrade's
# script), so its new steps would never run. The release's script gets the
# archive already downloaded (and verifies it again); it does not hand over
# a second time.
if [[ -z "${AMIRA_SOLO_UPGRADE_HANDOFF:-}" ]]; then
    HANDOFF_DIR=$(mktemp -d)
    if tar -xzf "$ARCHIVE_FILE" --no-same-owner -C "$HANDOFF_DIR" ./installer/upgrade.sh 2>/dev/null \
        && [[ -s "${HANDOFF_DIR}/installer/upgrade.sh" ]] \
        && ! cmp -s "${HANDOFF_DIR}/installer/upgrade.sh" "${BASH_SOURCE[0]:-/dev/null}"; then
        log "Continuing with the upgrader of v${REMOTE_VERSION}"
        exec env AMIRA_SOLO_UPGRADE_HANDOFF="$ARCHIVE_FILE" AMIRA_SOLO_DOWNLOADS="$DOWNLOADS_BASE" \
            bash "${HANDOFF_DIR}/installer/upgrade.sh" --yes --version "$REMOTE_VERSION"
    fi
    rm -rf "$HANDOFF_DIR"
fi


# Step 3c: the release's programs must start on this system BEFORE anything
# stops or is replaced (1.30.0: built for glibc 2.39, they do not start on
# Ubuntu 22.04). Nothing was changed when they do not.
release_programs_run "$ARCHIVE_FILE" || die "The new version's programs do not start on this system (see above): nothing was changed, the installed version keeps running."
# The visitor the site checks claim, decided by the new version's binary
# (unpacked into a root-only folder; solo_program_exec_as runs a copy).
PROBE_BIN_DIR=""
[[ -d /root && ! -L /root ]] && PROBE_BIN_DIR="$(mktemp -d /root/.amira-probe-id.XXXXXX 2>/dev/null)"
[[ -n "$PROBE_BIN_DIR" ]] || PROBE_BIN_DIR="$(mktemp -d)"
chmod 0700 "$PROBE_BIN_DIR"
if ! tar -xzf "$ARCHIVE_FILE" --no-same-owner -C "$PROBE_BIN_DIR" ./bin/amira-solo 2>/dev/null; then
    rm -rf -- "$PROBE_BIN_DIR"
    die "the new version's program could not be read from ${ARCHIVE_FILE}: nothing was changed"
fi
PROBE_RC=0
upgrade_probe_identity_decide "$PROBE_BIN_DIR/bin/amira-solo" || PROBE_RC=$?
rm -rf -- "$PROBE_BIN_DIR"
(( PROBE_RC == 0 )) || die "$UPGRADE_PROBE_ID_ERR"

# Step 4: Node.js apps out of the panel's service, before it stops
pm2_units_step || true

# Nothing changed yet: a failure until the backup is complete starts the
# old panel again — any failure, also a `cp` that dies of a full disk under
# set -e. Installed BEFORE the services stop.
backup_restart_old() {
    systemctl start "$SERVICE_NAME" 2>/dev/null || true
    systemctl start amira-solo-guard-worker 2>/dev/null || true
    rm -f -- "$UPGRADE_JOURNAL" "$UPGRADE_FENCE"
}
backup_failed() {
    trap - EXIT
    backup_restart_old
    die "$1"
}
trap 'rc=$?; if [[ $rc -ne 0 ]]; then trap - EXIT; error "the backup did not complete (exit ${rc}): nothing was changed, the previous panel is started again"; backup_restart_old; fi' EXIT

# Step 5: Stop service — BEFORE the backup, so the panel user's process
# cannot change what is being copied.
step "Stopping Amira Solo service..."
# The AI guard worker runs amira-solo too: stop it with the panel.
systemctl stop amira-solo-guard-worker 2>/dev/null || true
systemctl stop "$SERVICE_NAME" 2>/dev/null || warn "Service was not running"
log "Service stopped"

# Step 5b: Backup current installation
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
ROLLBACK_DIR="${BACKUP_DIR}/rollback_${TIMESTAMP}"

step "Backing up current installation to ${ROLLBACK_DIR}..."
mkdir -p "$ROLLBACK_DIR"

# Back up binary
cp -a "${AMIRA_HOME}/bin" "${ROLLBACK_DIR}/bin" || backup_failed "the binaries could not be backed up (nothing was changed)"
# Back up frontend
if [[ -d "${AMIRA_HOME}/frontend" ]]; then
    cp -a "${AMIRA_HOME}/frontend" "${ROLLBACK_DIR}/frontend" || backup_failed "the frontend could not be backed up (nothing was changed)"
fi
# Back up config (for reference, won't be overwritten)
if [[ -d "${AMIRA_HOME}/config" ]]; then
    cp -a "${AMIRA_HOME}/config" "${ROLLBACK_DIR}/config" || backup_failed "the configuration could not be backed up (nothing was changed)"
fi
# What the running version needs besides its binary:
# the root helpers and their sudoers files, the panel's units, and on a
# MiraServe server its binary, helper and sudoers file. A failed upgrade puts
# them back with the binary — the restored binary of 1.28.x calls helpers
# (account-units.sh …) and rules this upgrade replaces.
system_backup "${ROLLBACK_DIR}/system" || backup_failed "the helpers, sudoers files and units could not be backed up (nothing was changed)"
upgrade_journal backup
# What every site answers now (compared after the upgrade).
upgrade_probe_identity_keep "$ROLLBACK_DIR"
upgrade_probe_sites > "${ROLLBACK_DIR}/sites-before.tsv" \
    || backup_failed "the sites could not be listed before the upgrade (nothing was changed)"

log "Backup complete ($(du -sh "$ROLLBACK_DIR" | cut -f1))"


# Step 6: Extract new files
EXTRACT_DIR=""

# Replace program files by rename, not in place: a running program (the AI
# guard worker runs amira-daemon / amira-solo) cannot be overwritten ("Text
# file busy"), but it can be renamed over — the old process keeps its copy.

# Safety net: from here on the service is stopped, so ANY unexpected failure
# (set -e) restores the previous binary/frontend and starts the panel again
# instead of leaving it down — a step returning non-zero once stopped the
# panel mid-upgrade with no rollback.
trap 'trap - ERR; rollback' ERR
# The ERR trap does not fire for a failure inside a function (no `set -E`),
# and every step is a function. The EXIT trap catches any non-zero exit
# until the new version is healthy.
trap 'rc=$?; if [[ $rc -ne 0 && -z "${ROLLED_BACK:-}" ]]; then rollback; fi' EXIT

step "Extracting new files..."
# Root's own folder, not /tmp: /tmp may be mounted noexec, and the release's
# programs (the MiraServe binary's checks) run from here.
EXTRACT_DIR=""
[[ -d /root && ! -L /root ]] && EXTRACT_DIR="$(mktemp -d /root/.amira-upgrade.XXXXXX 2>/dev/null)"
[[ -n "$EXTRACT_DIR" ]] || EXTRACT_DIR=$(mktemp -d)
chmod 0700 "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_FILE" --no-same-owner -C "$EXTRACT_DIR" || { rm -rf "$EXTRACT_DIR"; rollback; }
# Never the archive's owners: everything in it root's and not writable for
# group or others before any helper of it is used (safe-fs.py is used only
# when it is root's).
chown -R -h root:root "$EXTRACT_DIR" && chmod -R go-w "$EXTRACT_DIR" || { rm -rf "$EXTRACT_DIR"; rollback; }

# Program folders root's BEFORE root writes into them (on an older install
# bin/ and frontend/ were the panel user's).
harden_install_tree

# Copy new binary
if [[ -f "${EXTRACT_DIR}/bin/amira-solo" ]]; then
    root_place "${EXTRACT_DIR}/bin/amira-solo" "${AMIRA_HOME}/bin" amira-solo 0755 || rollback
    chown root:root "${AMIRA_HOME}/bin/amira-solo"
    chmod 755 "${AMIRA_HOME}/bin/amira-solo"
    log "Binary updated"
elif [[ -f "${EXTRACT_DIR}/amira-solo" ]]; then
    root_place "${EXTRACT_DIR}/amira-solo" "${AMIRA_HOME}/bin" amira-solo 0755 || rollback
    chown root:root "${AMIRA_HOME}/bin/amira-solo"
    chmod 755 "${AMIRA_HOME}/bin/amira-solo"
    log "Binary updated"
fi

# Copy new frontend
if [[ -d "${EXTRACT_DIR}/frontend" ]]; then
    rm -rf "${AMIRA_HOME}/frontend"
    cp -a "${EXTRACT_DIR}/frontend" "${AMIRA_HOME}/frontend"
    # A new folder: a running MiraServe takes it only at a restart (miraserve_step).
    FRONTEND_REPLACED=1
    chown -R root:root "${AMIRA_HOME}/frontend"
    chmod -R go-w "${AMIRA_HOME}/frontend"
    log "Frontend updated"
fi

# New migrations run straight from ${EXTRACT_DIR}/migrations (step 7). That
# directory is root's own `mktemp -d`, so only root chooses the SQL that runs
# as the postgres superuser.
if [[ -d "${EXTRACT_DIR}/migrations" ]]; then
    log "New migrations found"
fi

# Refresh sudoers + root helpers before the new binary is started: a release
# tarball may carry its own installer/lib/sudoers.sh, otherwise fall back.
# The new binary needs the new helpers (rootfs, docker-guard.sh): a failed
# refresh (visudo -cf refused it, a helper did not parse) rolls back.
refresh_sudoers "${EXTRACT_DIR}/installer/lib/sudoers.sh" || rollback
# MiraServe: switch command and binary; a MiraServe server gets the new one
miraserve_step "${EXTRACT_DIR}" || rollback
compose_checker_deps_step
docker_group_step
docker_norestart_step || true
docker_buildkit_image_step

# Hotlink snippets Nginx refused (1.28.4), before any step reloads Nginx
hotlink_repair_step
xmlrpc_mode_step
suspended_sites_step || warn "nginx: suspended sites — see above; retried by the next run"
# Apps left by domains deleted on 1.28.5: listed, never stopped
orphan_apps_step
panel_unit_sandbox_step
# PHP temporary files private per account (1.28.5)
php_tmp_private_step

# phpMyAdmin → built-in database client (idempotent)
waf_rules_once_step
retire_phpmyadmin_step "${EXTRACT_DIR}/installer/lib/db_client.sh"

# PHP updates through unattended-upgrades (idempotent)
php_updates_step "${EXTRACT_DIR}/installer/lib/php.sh"

# Cloudflare Tunnel: cloudflared to the pinned version where installed
cloudflare_tunnel_step

# fail2ban: drop the internal subnet older installs exempted
fail2ban_ignoreip_step

# nginx: HTTPS for sites behind Cloudflare
nginx_forwarded_proto_step
# nginx: no error line per 404 (1.29)
nginx_log_not_found_step
# nginx: a default server on port 80 (1.29)
nginx_default_server_step
nginx_monitoring_ws_step
nginx_symlinks_step
panel_vhost_locations_step
terminal_proxy_cookie_step
nginx_http2_guard_step
postfix_identity_step
postfix_submissions_step
postfix_sender_login_step "${EXTRACT_DIR}/installer/lib"
proftpd_chroot_symlinks_step

# GoAccess (Detailed report on the Analytics tab)
goaccess_step
# GeoIP folder (countries in the analytics)
geoip_dir_step

# PostgreSQL user cluster: Docker apps access, PostGIS packages
postgres_user_step "${EXTRACT_DIR}/installer/lib/postgresql_user.sh"
pg_extension_repair_step || warn "PostGIS repair step did not finish (see ${LOG_FILE}); it runs again at the next upgrade"

# Node.js + PM2 (release installs never had them)
node_runtime_step "${EXTRACT_DIR}/installer/lib/pinned_tools.sh"

# Panel API on loopback + host firewall (servers installed before ufw)
panel_api_local_step
host_firewall_step
# Loopback sandbox in before.rules, Redis password live, rspamd redis.conf 0640
internal_services_step "${EXTRACT_DIR}/installer/lib"

# WAF (ModSecurity + CRS) and Lynis/rkhunter/chkrootkit (idempotent)
security_tools_step "${EXTRACT_DIR}/installer/lib/security_tools.sh"

# Kernel network mitigations: CVE-2026-98432 IP-options drop (idempotent)
if [[ -f "${EXTRACT_DIR}/installer/lib/net_mitigations.sh" ]]; then
    step "Kernel network mitigations..."
    # shellcheck source=installer/solo/lib/net_mitigations.sh
    source "${EXTRACT_DIR}/installer/lib/net_mitigations.sh"
    install_net_mitigations 2>&1 | tee -a "$LOG_FILE" || true
fi

# A dovecot.conf from before the mailbox quota is brought up to the base
# first: the webmail step refuses next to it (lib/mail_base.sh).
mail_base_step "${EXTRACT_DIR}/installer/lib/mail_base.sh"

# Amira Webmail, mail side (before the panel starts; idempotent). The
# server block switch and Roundcube's removal follow the health check.
webmail_load_lib "${EXTRACT_DIR}/installer/lib/webmail.sh"
webmail_mail_step
mail_setup_finish

# fail2ban jails that watch the real mail logs, Unbound for blocklists,
# Dovecot log rotation, spam → Junk (idempotent)
mail_protection_step "${EXTRACT_DIR}/installer/lib/mail_protection.sh"

# Per-domain mail certificates (SNI): Dovecot include (idempotent)
mail_sni_step


# Keep the new upgrader before the extracted tree goes away — with the
# library its retry of the post-commit steps needs (lib/webmail.sh).
if [[ -f "${EXTRACT_DIR}/installer/upgrade.sh" ]]; then
    install -m 755 "${EXTRACT_DIR}/installer/upgrade.sh" /usr/local/sbin/amira-solo-upgrade
fi
install_upgrade_libs "${EXTRACT_DIR}/installer/lib"

# Step 7: Run database migrations
step "Running database migrations..."

# The amira-solo binary has no `migrate` subcommand (it would start the
# panel in the foreground and hang the upgrade), and replaying every .sql
# file blindly re-runs migrations that are already applied. Apply only the
# versions missing from the ledger, like the release-mode installer does.
# They run from the root-only extract dir, never from a fixed /tmp path.
if [[ -d "${EXTRACT_DIR}/migrations" ]]; then
    mkdir -p "${AMIRA_HOME}/migrations"
    cp "${EXTRACT_DIR}/migrations/"*.sql "${AMIRA_HOME}/migrations/" 2>/dev/null || true
    run_pending_migrations "${EXTRACT_DIR}/migrations" || rollback
else
    warn "The release carries no migrations directory — skipping migrations"
fi

rm -rf "$EXTRACT_DIR"

# Step 8: Restart service
step "Restarting Amira Solo service..."
harden_install_tree
preflight_site_configs
systemctl start "$SERVICE_NAME" || rollback
restart_guard_worker
log "Service restarted"

# Step 9: Health check
step "Verifying health..."
sleep 3
# The web server that serves the sites is part of the upgrade:
# on a MiraServe server it must run and answer before the upgrade counts.
if [[ -e /etc/miraserve/active ]]; then
    systemctl is-active --quiet miraserve || { error "MiraServe does not run after the upgrade"; rollback; }
fi

HEALTH_RESPONSE=$(curl -sf -m 10 "http://127.0.0.1:${PANEL_PORT}/api/v1/health" 2>/dev/null) || {
    warn "Health check failed — waiting 5 more seconds..."
    sleep 5
    HEALTH_RESPONSE=$(curl -sf -m 10 "http://127.0.0.1:${PANEL_PORT}/api/v1/health" 2>/dev/null) || rollback
}

HEALTH_STATUS=$(echo "$HEALTH_RESPONSE" | /usr/bin/python3 -I -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null)

if [[ "$HEALTH_STATUS" != "ok" ]]; then
    error "Health check returned status: ${HEALTH_STATUS}"
    rollback
fi

# Every site as before (status, certificate), after the panel applied its
# configuration.
upgrade_verify_sites "${ROLLBACK_DIR}/sites-before.tsv" rollback

# The new version is up and healthy: later steps never roll it back.
trap - ERR
trap - EXIT
# The commit point: the version recorded,
# the journal gone, a mark that the next steps are still to run.
upgrade_commit "${REMOTE_VERSION:-}" || exit 1

# Step 9: app variables out of the unit files (only now, so a roll back to
# 1.28.x never meets a migrated unit), then Amira Webmail; retried by the
# next run when interrupted.
post_upgrade_steps
mail_quota_report_step

# The unpacked release is no longer needed. Earlier upgrades left theirs in
# /tmp (chkrootkit reports the scripts there as Linux.Xor.DDoS); remove
# those too, recognised by their layout: a whole release, or the lone
# installer/upgrade.sh of a handoff (exec'd, so it never removed itself;
# this one may be running from such a folder, which is safe to unlink).
rm -rf "$EXTRACT_DIR" 2>/dev/null || true
for d in /tmp/tmp.*; do
    [[ -f "$d/installer/upgrade.sh" ]] || continue
    if [[ -f "$d/bin/amira-solo" || "$(ls -A "$d")" == "installer" ]]; then
        rm -rf "$d"
    fi
done

# (The version was recorded at the commit point, a new root-owned file —
# an older install's VERSION may be a link the panel user put there.)
NEW_VERSION=$(get_current_version)
upgrade_notices_step "$UPGRADE_STARTED_AT"
# rkhunter's baseline after everything the upgrade added.
if declare -F refresh_rkhunter_baseline >/dev/null; then refresh_rkhunter_baseline >>"$LOG_FILE" 2>&1 || true; fi

# Done
echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}  Upgrade complete!${NC}"
echo -e "${GREEN}  v${CURRENT_VERSION} -> v${NEW_VERSION}${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
pg_extension_repair_summary
log "Upgrade successful: v${CURRENT_VERSION} -> v${NEW_VERSION}"

# Clean up old rollback dirs (keep last 5)
prune_upgrade_store
# Downloaded release archives were never removed (one per upgrade); keep the newest two.
ls -1 "${BACKUP_DIR}"/amira-solo-*.tar.gz 2>/dev/null | sort -V | head -n -2 | xargs -r rm -f 2>/dev/null || true
