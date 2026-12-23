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
