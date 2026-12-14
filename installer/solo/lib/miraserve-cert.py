#!/usr/bin/env python3
"""Amira Solo, MiraServe variant — root helper for certificates.

    miraserve-cert install <site>      (the panel's files of <site>: ssl/certs/<site>/,
                                        or ssl/panel.crt + panel.key for _default)
    miraserve-cert remove  <site>
    miraserve-cert auth-copy     (standard input: "site <site>" / "from <file>")
    miraserve-cert auth-remove   (standard input: "site <site>")
    miraserve-cert list-write    (standard input: "kind <kind>", then the list)
    miraserve-cert list-prune    (no input)

auth-copy: the users file of a password-
protected site. MiraServe reads it from /etc/miraserve/auth/<site>.htpasswd,
root:miraserve 0640, in a folder root:miraserve 0750 — the panel user cannot
write there. The helper copies the panel's users file of the site (written
by htpasswd -B under /etc/nginx/amira-auth, opened without following any
link) after checking every line: `user:hash`, bcrypt only, one cost for all
users (4 to 12), each user once, at most 1000 users and 256 KiB. The sudo
rule names the verb exactly, with no further arguments: the site and the
source come on standard input, so no sudo wildcard is needed.

MiraServe does not start as root, so it cannot read the private keys the
panel keeps 0600 under /opt/amira-solo/ssl. This helper COPIES a certificate
and its key into a root-owned folder the MiraServe user can read:

    /var/lib/amira-solo-certs/<site>/g<time>/fullchain.pem   root:miraserve 0640
    /var/lib/amira-solo-certs/<site>/g<time>/privkey.pem     root:miraserve 0640

(one folder per generation, published complete by one rename; the paths are
printed as `cert=…` and `key=…` and the configuration names them).

and the web server configuration names only those copies.

It is run through sudo by the panel user, so everything the panel user can
write is hostile input:

- The source files are never chmod-ed, chown-ed or given an ACL, and no path
  the panel user controls is passed to another program. (The first version
  ran `setfacl` on a path it had just checked; swapping the file for a
  symbolic link between check and use gave the web server user read access
  to any root file.)
- A source is opened one path component at a time, from the filesystem root,
  with O_NOFOLLOW at every step, so no symbolic link is ever followed. The
  checks (plain file, one hard link, owned by root or the panel user, small)
  are made with fstat on the SAME open file that is then read.
- The content must be a PEM certificate and the private key that belongs to
  it (checked with openssl, fed through standard input). Nothing else is
  ever copied, so the helper cannot be used to expose an arbitrary file.
- The destination is root-owned; `<site>` is a plain name.

Exit 0: installed / removed. Exit 1: refused, one line on standard error
says why (the panel shows it to the user).
"""
import fcntl
import os
import re
import stat
import subprocess
import sys
import time

SOURCE_BASE = "/opt/amira-solo/ssl"
DEST_BASE = "/var/lib/amira-solo-certs"
AUTH_SOURCE_BASE = "/etc/nginx/amira-auth"
AUTH_DIR = "/etc/miraserve/auth"
# MiraServe's configuration folder: the running file, its `.prev` (what an
# apply that fails puts back) and any candidate name generations of copies.
CONF_DIR = "/etc/miraserve/conf"
AUTH_MAX_BYTES = 256 * 1024
AUTH_MAX_USERS = 1000
AUTH_USER_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,100}$")
AUTH_HASH_RE = re.compile(r"^\$2[aby]\$(0[4-9]|1[0-2])\$[./A-Za-z0-9]{53}$")
PANEL_USER = "amira"
SERVER_GROUP = "miraserve"
MAX_BYTES = 512 * 1024
# A host name (labels of letters, digits and inner '-', joined by single
# dots: '..' and '/' cannot occur), or `_default` (the panel's placeholder).
SITE_RE = re.compile(r"^(_default|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*)$")


def sources_of(site):
    """The panel's own files for a site (the helper takes ONLY the
    site name and finds the files itself — no path comes from the caller)."""
    if site == "_default":
        return f"{SOURCE_BASE}/panel.crt", f"{SOURCE_BASE}/panel.key"
    return f"{SOURCE_BASE}/certs/{site}/fullchain.pem", f"{SOURCE_BASE}/certs/{site}/privkey.pem"


def refuse(why):
    sys.stderr.write("refused: " + why + "\n")
    sys.exit(1)


def write_all(fd, data):
    """os.write until every byte is written (a short write is not an error)."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def read_nofollow(path, allowed_uids, base=None, max_bytes=None, allow_empty=False):
    """Read `path` (under `base`, SOURCE_BASE by default) without following
    any symbolic link."""
    base = base or SOURCE_BASE
    limit = max_bytes or MAX_BYTES
    if not path.startswith(base + "/"):
        refuse(f"{path} is not under {base}/")
    parts = path.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts) or "\0" in path:
        refuse(f"{path} is not a plain path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts[:-1]:
            try:
                nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except OSError as e:
                refuse(f"{path}: folder '{name}' cannot be opened or is a symbolic link ({e.strerror})")
            os.close(fd)
            fd = nxt
        try:
            f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        except OSError as e:
            refuse(f"{path} cannot be opened or is a symbolic link ({e.strerror})")
    finally:
        os.close(fd)
    try:
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode):
            refuse(f"{path} is not a plain file")
        if st.st_nlink != 1:
            refuse(f"{path} has more than one name (hard link)")
        if st.st_uid not in allowed_uids:
            refuse(f"{path} is not owned by root or the panel user")
        if (st.st_size == 0 and not allow_empty) or st.st_size > limit:
            refuse(f"{path} is empty or larger than {limit // 1024} KB")
        data = b""
        while len(data) <= limit:
            chunk = os.read(f, 65536)
            if not chunk:
                break
            data += chunk
        if (len(data) == 0 and not allow_empty) or len(data) > limit:
            refuse(f"{path} changed while it was read")
        return data
    finally:
        os.close(f)


def openssl(args, data):
    try:
        p = subprocess.run(["/usr/bin/openssl"] + args, input=data, capture_output=True, timeout=20, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError) as e:
        refuse(f"openssl could not be run ({e})")
    return p.returncode, p.stdout


def check_pair(cert, key):
    if b"-----BEGIN CERTIFICATE-----" not in cert:
        refuse("the certificate file holds no PEM certificate")
    if b"PRIVATE KEY-----" not in key:
        refuse("the key file holds no PEM private key")
    if b"PRIVATE KEY-----" in cert:
        refuse("the certificate file holds a private key")
    rc, cert_pub = openssl(["x509", "-noout", "-pubkey"], cert)
    if rc != 0 or not cert_pub.strip():
        refuse("the certificate cannot be read")
    rc, key_pub = openssl(["pkey", "-pubout"], key)
    if rc != 0 or not key_pub.strip():
        refuse("the private key cannot be read (is it encrypted?)")
    if cert_pub.strip() != key_pub.strip():
        refuse("the private key does not belong to the certificate")


def write_atomic(folder_fd, name, data, gid, chown):
    """Write `name` through a temporary file in the same folder.

    The temporary file holds key material: it never stays behind, on any
    way out — a failed write, a rename that is refused (the VM test: a copy
    that could not be replaced left `.privkey.pem.<pid>.tmp` files), a
    refusal further down."""
    tmp = f".{name}.{os.urandom(8).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640, dir_fd=folder_fd)
    try:
        try:
            if chown:
                os.fchown(fd, 0, gid)
            os.fchmod(fd, 0o640)
            write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=folder_fd)
        except OSError:
            pass
        raise


def remove_stale_tmp(folder_fd):
    """Temporary copies an earlier run left behind (it was killed, or it is
    the helper of an older build): gone before anything new is written."""
    for entry in os.listdir(folder_fd):
        if entry.startswith(".") and entry.endswith(".tmp") and (entry.startswith(".privkey.pem.") or entry.startswith(".fullchain.pem.")):
            try:
                os.unlink(entry, dir_fd=folder_fd)
            except OSError:
                pass


GEN_RE = re.compile(r"^g[0-9]{20}$")
KEEP = 3


def referenced_generations(site):
    """The generations of `site` a file in MiraServe's configuration folder
    names: the RUNNING configuration, or the one a roll back puts back, may
    name a generation older than the newest KEEP, and it must stay. Read
    without following links; a
    folder that cannot be read keeps every generation (returns None)."""
    pattern = re.compile(re.escape(f"{DEST_BASE}/{site}/") + r"(g[0-9]{20})/")
    found = set()
    try:
        conf = os.open(CONF_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return found
    except OSError:
        return None
    try:
        for entry in os.listdir(conf):
            try:
                fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=conf)
            except OSError:
                continue
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    continue
                if os.fstat(fd).st_size > CONF_MAX_BYTES:
                    return None
                with os.fdopen(os.dup(fd), "rb") as f:
                    text = f.read(CONF_MAX_BYTES).decode("utf-8", "replace")
                found.update(pattern.findall(text))
            finally:
                os.close(fd)
    except OSError:
        return None
    finally:
        os.close(conf)
    return found


def print_pair(site, gen):
    print(f"cert={DEST_BASE}/{site}/{gen}/fullchain.pem")
    print(f"key={DEST_BASE}/{site}/{gen}/privkey.pem")


def same_pair(folder, gen, cert, key):
    try:
        g = os.open(gen, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    except OSError:
        return False
    try:
        for name, want in (("fullchain.pem", cert), ("privkey.pem", key)):
            try:
                f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=g)
            except OSError:
                return False
            try:
                if os.read(f, len(want) + 1) != want:
                    return False
            finally:
                os.close(f)
        return True
    finally:
        os.close(g)


def remove_tree(base_fd, name):
    """Remove `name` (a folder of copies this helper made) under base_fd."""
    try:
        folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=base_fd)
    except FileNotFoundError:
        return
    try:
        for entry in os.listdir(folder):
            st = os.stat(entry, dir_fd=folder, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                remove_tree(folder, entry)
            else:
                os.unlink(entry, dir_fd=folder)
    finally:
        os.close(folder)
    try:
        os.rmdir(name, dir_fd=base_fd)
    except OSError:
        pass


def check_users(data):
    """The users file MiraServe takes, or a refusal saying which line is not."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        refuse("the users file is not plain ASCII")
    users, costs, out = set(), set(), []
    for n, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line or line.startswith("#"):
            continue
        user, sep, digest = line.partition(":")
        if not sep or not AUTH_USER_RE.match(user) or not AUTH_HASH_RE.match(digest):
            refuse(f"users file line {n}: not 'user:bcrypt-hash' (cost 4 to 12)")
        if user in users:
            refuse(f"users file line {n}: user '{user}' is there twice")
        users.add(user)
        costs.add(digest[4:6])
        out.append(f"{user}:{digest}")
    if not out:
        refuse("the users file has no user")
    if len(out) > AUTH_MAX_USERS:
        refuse(f"more than {AUTH_MAX_USERS} users")
    if len(costs) != 1:
        refuse("the users have different bcrypt costs; MiraServe takes one cost per file — set the passwords again")
    return ("\n".join(out) + "\n").encode("ascii")


def auth_dir_fd(gid, is_root):
    """/etc/miraserve/auth, opened without following links; root-owned, not
    writable by group or others (made so when it is missing)."""
    parent = os.path.dirname(AUTH_DIR)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            os.mkdir(os.path.basename(AUTH_DIR), 0o750, dir_fd=pfd)
        except FileExistsError:
            pass
        fd = os.open(os.path.basename(AUTH_DIR), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
    except OSError as e:
        refuse(f"{AUTH_DIR} cannot be opened or is a symbolic link ({e.strerror})")
    finally:
        os.close(pfd)
    if is_root:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o750)
    st = os.fstat(fd)
    if (is_root and st.st_uid != 0) or st.st_mode & 0o022:
        os.close(fd)
        refuse(f"{AUTH_DIR} is not root's or is writable by others")
    return fd


def read_stdin_fields(names):
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096:
        refuse("standard input is too long")
    fields = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        key, _, value = line.partition(" ")
        if key in names and key not in fields:
            fields[key] = value
    missing = [n for n in names if n not in fields]
    if missing:
        refuse(f"standard input lacks: {', '.join(missing)}")
    return fields


def auth_main(verb, args, is_root):
    if args:
        refuse(f"usage: miraserve-cert {verb} (the site comes on standard input)")
    fields = read_stdin_fields(["site"] + (["from"] if verb == "auth-copy" else []))
    site = fields["site"]
    if not SITE_RE.match(site) or ".." in site:
        refuse("the site name is not a plain name")
    gid = 0
    allowed = {os.geteuid()}
    if is_root:
        import grp
        try:
            gid = grp.getgrnam(SERVER_GROUP).gr_gid
        except KeyError as e:
            refuse(f"missing group: {e}")
        allowed = {0}
    fd = auth_dir_fd(gid, is_root)
    name = f"{site}.htpasswd"
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if verb == "auth-remove":
            try:
                os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                pass
            return 0
        # An empty users file (the last user removed) is read and then
        # refused as "has no user", which the panel answers with its locked
        # file.
        data = check_users(read_nofollow(fields["from"], allowed, AUTH_SOURCE_BASE, AUTH_MAX_BYTES, allow_empty=True))
        try:
            write_atomic(fd, name, data, gid, is_root)
        except OSError as e:
            refuse(f"the users file could not be written: {type(e).__name__}: {e}")
        return 0
    finally:
        os.close(fd)


# ── address lists (MiraServe 0.1.11 `deny-list` / `deny-list-exempt`) ──────
# MiraServe reads lists from ONE folder, /etc/miraserve/lists, root:miraserve
# 0750 with files root:miraserve 0640 under root-owned parents nobody else
# can write (E321 otherwise) — the panel user cannot write there. The panel
# renders a list from its database and hands it over on standard input; the
# folder, the name and every line are fixed here. A file is named after its
# content (`<kind>-<16 hex of SHA-256>.list`) and never changed, so the
# configuration that names a file says exactly what is enforced, its
# roll-back included. `list-prune` removes what no file in MiraServe's
# configuration folder names any more.

LISTS_DIR = "/etc/miraserve/lists"
LIST_KIND_RE = re.compile(r"^(exempt|feeds|blocks|site-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")
LIST_FILE_RE = re.compile(r"(?:exempt|feeds|blocks|site-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})-[0-9a-f]{16}\.list")
LIST_MAX = 1_000_000
EXEMPT_MAX = 4096
LIST_BYTES = 64 << 20
LIST_COMMENT_RE = re.compile(r"^#[\x20-\x7e]{0,500}$")
# A file written (or reused) this recently stays even when no configuration
# names it yet (written just before the apply that names it).
LIST_GRACE_SECONDS = 15 * 60
# The folder holds at most this much (several generations of the largest
# lists); a write beyond is refused.
LISTS_MAX_FILES = 512
LISTS_MAX_TOTAL = 768 << 20
# The configuration files that can name a list: the running one, its
# roll-back copy, the checked candidate, and the applier's temporary file
# just before it becomes the running one. Nothing else is read, and each
# only up to its cap.
CONF_NAMES = ("miraserve.kdl", "miraserve.kdl.prev", "candidate.kdl")
CONF_TMP_RE = re.compile(r"^\.amira-new-[0-9]{1,10}-[0-9]{1,20}\.kdl$")
CONF_MAX_FILES = 12
CONF_MAX_BYTES = 16 << 20


def list_entries(text, limit):
    """Every line empty, a `#` comment or ONE address or network in canonical
    form (host bits clear, lower case, a single address without /32 or /128),
    no prefix shorter than /8 (IPv4) or /16 (IPv6). Refuses the whole file on
    the first bad line; returns the number of entries."""
    import ipaddress
    if text and not text.endswith("\n"):
        refuse("the list does not end with a newline")
    count = 0
    for n, line in enumerate(text.split("\n")[:-1] if text else [], 1):
        if line == "":
            continue
        if line.startswith("#"):
            if not LIST_COMMENT_RE.match(line):
                refuse(f"line {n}: a comment holds a control character or is too long")
            continue
        if len(line) > 64 or not re.fullmatch(r"[0-9a-f.:/]+", line):
            refuse(f"line {n}: not an address or network")
        try:
            net = ipaddress.ip_network(line, strict=True)
        except ValueError:
            refuse(f"line {n}: not an address or network (or host bits set)")
        canon = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if line != canon:
            refuse(f"line {n}: not in canonical form (expected {canon})")
        if net.prefixlen < (8 if net.version == 4 else 16):
            refuse(f"line {n}: a prefix shorter than /{8 if net.version == 4 else 16}")
        count += 1
        if count > limit:
            refuse(f"more than {limit} entries")
    return count


def lists_dir_fd(gid, is_root):
    """/etc/miraserve/lists, opened without following links; created or
    repaired root:miraserve 0750. /etc/miraserve must be root's and writable
    by nobody else (MiraServe refuses lists below such a folder: E321)."""
    parent = os.path.dirname(LISTS_DIR)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(pfd)
        if st.st_mode & 0o022 or (is_root and st.st_uid != 0):
            refuse(f"{parent} is not root's alone: re-run the installer")
        try:
            os.mkdir(os.path.basename(LISTS_DIR), 0o750, dir_fd=pfd)
        except FileExistsError:
            pass
        fd = os.open(os.path.basename(LISTS_DIR), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=pfd)
    except OSError as e:
        refuse(f"{LISTS_DIR} cannot be opened or is a symbolic link ({e.strerror})")
    finally:
        os.close(pfd)
    st = os.fstat(fd)
    if is_root and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, gid, 0o750):
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o750)
        st = os.fstat(fd)
    if (is_root and st.st_uid != 0) or st.st_mode & 0o022:
        os.close(fd)
        refuse(f"{LISTS_DIR} is not root's or is writable by others")
    return fd


def list_is_current(dirfd, fname, data, gid, is_root):
    """Whether `fname` is a regular single-link root:miraserve 0640 file
    holding exactly `data` (anything else at the name is replaced)."""
    try:
        st = os.stat(fname, dir_fd=dirfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if stat.S_ISDIR(st.st_mode):
        refuse(f"{LISTS_DIR}/{fname} is a folder")
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o640:
        return False
    if is_root and (st.st_uid, st.st_gid) != (0, gid):
        return False
    fd = os.open(fname, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
    try:
        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read(LIST_BYTES + 1) == data
    finally:
        os.close(fd)


def list_write(gid, is_root):
    raw = sys.stdin.buffer.read(LIST_BYTES + 4097)
    head, sep, data = raw.partition(b"\n")
    if not sep or not head.startswith(b"kind "):
        refuse("standard input must start with a line \"kind <kind>\"")
    kind = head[5:].decode("ascii", "replace")
    if not LIST_KIND_RE.match(kind):
        refuse(f"not an address list kind: {kind!r}")
    if len(data) > LIST_BYTES:
        refuse("the list is too large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        refuse("the list is not ASCII")
    list_entries(text, EXEMPT_MAX if kind == "exempt" else LIST_MAX)
    import hashlib
    fname = f"{kind}-{hashlib.sha256(data).hexdigest()[:16]}.list"
    fd = lists_dir_fd(gid, is_root)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if not list_is_current(fd, fname, data, gid, is_root):
            files, total = 0, 0
            for entry in os.listdir(fd):
                try:
                    st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                files += 1
                total += st.st_size
            if files + 1 > LISTS_MAX_FILES or total + len(data) > LISTS_MAX_TOTAL:
                refuse(f"{LISTS_DIR} holds {files} files of {total} bytes: no more lists until old ones are pruned")
            try:
                write_atomic(fd, fname, data, gid, is_root)
            except OSError as e:
                refuse(f"the list could not be written: {type(e).__name__}: {e}")
        else:
            # Kept: the grace period counts from now.
            os.utime(fname, dir_fd=fd, follow_symlinks=False)
        os.fsync(fd)
    finally:
        os.close(fd)
    print(fname)
    return 0


def lists_named():
    """List file names some file in MiraServe's configuration folder names
    (the running file, its `.prev`, a candidate being checked). None when
    the folder cannot be read (then nothing is removed)."""
    found = set()
    try:
        conf = os.open(CONF_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return found
    except OSError:
        return None
    # The configuration names the real folder (also under --test-root).
    pattern = re.compile(re.escape("/etc/miraserve/lists/") + "(" + LIST_FILE_RE.pattern + ")")
    try:
        # Candidates first, then the running file, its `.prev` last: a
        # candidate renamed into place while this reads is read as the
        # running file, and a running file moved to `.prev` meanwhile is
        # read as the `.prev`.
        last = {"miraserve.kdl": 1, "miraserve.kdl.prev": 2}
        names = sorted((e for e in os.listdir(conf) if e in CONF_NAMES or CONF_TMP_RE.match(e)), key=lambda e: (last.get(e, 0), e))
        if len(names) > CONF_MAX_FILES:
            return None
        for entry in names:
            # Fail closed: only a file that is gone (a candidate already
            # renamed) is skipped; anything that cannot be read whole —
            # a link, another kind of file, one over the cap — keeps every list.
            try:
                fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=conf)
            except FileNotFoundError:
                continue
            except OSError:
                return None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > CONF_MAX_BYTES:
                    return None
                with os.fdopen(os.dup(fd), "rb") as f:
                    data = f.read(CONF_MAX_BYTES + 1)
                if len(data) > CONF_MAX_BYTES:
                    return None
                found.update(pattern.findall(data.decode("utf-8", "replace")))
            finally:
                os.close(fd)
    except OSError:
        return None
    finally:
        os.close(conf)
    return found


def list_prune(gid, is_root):
    fd = lists_dir_fd(gid, is_root)
    removed = []
    try:
        # Under the folder's lock, as every write: what is named is read
        # after any write in progress.
        fcntl.flock(fd, fcntl.LOCK_EX)
        keep = lists_named()
        if keep is None:
            refuse("MiraServe's configuration folder cannot be read (or holds unexpected files): the lists are kept")
        now = time.time()
        for name in sorted(os.listdir(fd)):
            if name in keep:
                continue
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(st.st_mode):
                continue
            stale_tmp = name.startswith(".") and name.endswith(".tmp")
            if not (LIST_FILE_RE.fullmatch(name) or stale_tmp):
                continue
            if now - st.st_mtime < LIST_GRACE_SECONDS:
                continue
            try:
                os.unlink(name, dir_fd=fd)
                removed.append(name)
            except FileNotFoundError:
                pass
        os.fsync(fd)
    finally:
        os.close(fd)
    for name in removed:
        print(name)
    return 0


def lists_main(verb, args, is_root):
    if args:
        refuse(f"usage: miraserve-cert {verb} (no arguments)")
    gid = 0
    if is_root:
        import grp
        try:
            gid = grp.getgrnam(SERVER_GROUP).gr_gid
        except KeyError as e:
            refuse(f"missing group: {e}")
    return list_write(gid, is_root) if verb == "list-write" else list_prune(gid, is_root)


def main():
    global SOURCE_BASE, DEST_BASE, AUTH_SOURCE_BASE, AUTH_DIR, CONF_DIR, LISTS_DIR
    args = sys.argv[1:]
    is_root = os.geteuid() == 0
    # Tests only, and never as root: `--test-root DIR` moves both trees under DIR.
    if len(args) >= 2 and args[0] == "--test-root":
        if is_root:
            refuse("--test-root is not allowed as root")
        SOURCE_BASE = os.path.realpath(args[1]) + SOURCE_BASE
        DEST_BASE = os.path.realpath(args[1]) + DEST_BASE
        AUTH_SOURCE_BASE = os.path.realpath(args[1]) + AUTH_SOURCE_BASE
        AUTH_DIR = os.path.realpath(args[1]) + AUTH_DIR
        CONF_DIR = os.path.realpath(args[1]) + CONF_DIR
        LISTS_DIR = os.path.realpath(args[1]) + LISTS_DIR
        args = args[2:]
    elif not is_root:
        refuse("must be run as root")
    if args and args[0] in ("auth-copy", "auth-remove"):
        return auth_main(args[0], args[1:], is_root)
    if args and args[0] in ("list-write", "list-prune"):
        return lists_main(args[0], args[1:], is_root)

    if len(args) != 2 or args[0] not in ("install", "remove") or len(args[1]) > 253 or not SITE_RE.match(args[1]):
        refuse("usage: miraserve-cert install <site> | remove <site>")
    site = args[1]

    gid = 0
    allowed = {os.geteuid()}
    if is_root:
        import grp
        import pwd
        try:
            gid = grp.getgrnam(SERVER_GROUP).gr_gid
            allowed = {0, pwd.getpwnam(PANEL_USER).pw_uid}
        except KeyError as e:
            refuse(f"missing account or group: {e}")

    os.makedirs(DEST_BASE, mode=0o750, exist_ok=True)
    if is_root:
        os.chown(DEST_BASE, 0, gid)
        os.chmod(DEST_BASE, 0o750)
    base_fd = os.open(DEST_BASE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    # One helper at a time: two installs of one site
    # at once could otherwise mix one's key with the other's certificate.
    fcntl.flock(base_fd, fcntl.LOCK_EX)

    if args[0] == "remove":
        remove_tree(base_fd, f".{site}.new")
        keep = referenced_generations(site)
        if keep is None:
            refuse("MiraServe's configuration folder cannot be read: the copies are kept")
        if not keep:
            remove_tree(base_fd, site)
            return 0
        # A generation the running (or the previous) configuration still
        # names stays until a later remove, after the next apply.
        try:
            folder = os.open(site, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=base_fd)
        except FileNotFoundError:
            return 0
        try:
            for entry in os.listdir(folder):
                if entry not in keep:
                    remove_tree(folder, entry) if stat.S_ISDIR(os.stat(entry, dir_fd=folder, follow_symlinks=False).st_mode) else os.unlink(entry, dir_fd=folder)
        finally:
            os.close(folder)
        return 0

    cert_path, key_path = sources_of(site)
    cert = read_nofollow(cert_path, allowed)
    key = read_nofollow(key_path, allowed)
    check_pair(cert, key)

    # Every install is a GENERATION of its own,
    # <site>/g<time>/{fullchain.pem,privkey.pem}, written complete in a
    # hidden folder and published by one rename. The configuration names the
    # generation (printed on standard output), so a reader pins one pair;
    # nothing it uses is replaced or removed under it. The last KEEP
    # generations stay (a reload still reading an older one); older ones go.
    # A generation identical to the newest is not written again.
    try:
        try:
            os.mkdir(site, 0o750, dir_fd=base_fd)
        except FileExistsError:
            pass
        folder = os.open(site, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=base_fd)
    except OSError as e:
        refuse(f"the site folder cannot be used: {e.strerror}")
    try:
        if is_root:
            os.fchown(folder, 0, gid)
            os.fchmod(folder, 0o750)
        gens = sorted(e for e in os.listdir(folder) if GEN_RE.match(e))
        if gens and same_pair(folder, gens[-1], cert, key):
            print_pair(site, gens[-1])
            return 0
        name = f"g{time.time_ns():020d}"
        tmp = f".{name}.tmp"
        remove_tree(folder, tmp)
        try:
            os.mkdir(tmp, 0o750, dir_fd=folder)
            staged = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
            try:
                if is_root:
                    os.fchown(staged, 0, gid)
                    os.fchmod(staged, 0o750)
                write_atomic(staged, "privkey.pem", key, gid, is_root)
                write_atomic(staged, "fullchain.pem", cert, gid, is_root)
                os.fsync(staged)
            finally:
                os.close(staged)
            os.rename(tmp, name, src_dir_fd=folder, dst_dir_fd=folder)
            os.fsync(folder)
        except OSError as e:
            remove_tree(folder, tmp)
            refuse(f"the copy could not be written: {type(e).__name__}: {e}")
        # Old generations — never one a configuration file names — and the
        # leftovers of killed runs.
        keep = referenced_generations(site)
        if keep is not None:
            for old in sorted(e for e in os.listdir(folder) if GEN_RE.match(e))[:-KEEP]:
                if old not in keep:
                    remove_tree(folder, old)
        for entry in os.listdir(folder):
            if entry.startswith(".g") and entry.endswith(".tmp"):
                remove_tree(folder, entry)
        print_pair(site, name)
    finally:
        os.close(folder)
    return 0


if __name__ == "__main__":
    sys.exit(main())
