#!/usr/bin/python3 -I
"""Amira Solo — file operations root makes in folders the panel user can write.

    safe-fs meta  <path> <owner:group|-> <mode|->     change owner / mode
    safe-fs mkdir <path> <owner:group> <mode>         make (or fix) a folder
    safe-fs write <path> <owner:group> <mode>         replace a file with stdin
    safe-fs append <path> <owner:group> <mode>        stdin appended (new file)
    safe-fs read  <path> - -                          the file to stdout
    safe-fs acl-restore <getfacl dump> - -            ACLs back, no link followed

Root runs these on paths inside /opt/amira-solo, /etc/miraserve/conf,
/var/log/nginx … — folders the panel user `amira` owns. A plain `chown`,
`chmod`, `install -d` or `cat >` follows a symbolic link, and root must
change only the file inside that folder. Here
every component of the path is opened from `/` with O_NOFOLLOW, the last one
too; owner and mode are changed on that open descriptor (fchown, fchmod);
a file is written as a new file next to the old one and renamed over it.
A link anywhere on the way, or a file that is neither a plain file nor a
folder, is refused (exit 1, one line on standard error).

Run it with `/usr/bin/python3 -I` (no module from the working folder, no
PYTHON* variables).
"""
import grp
import os
import pwd
import stat
import subprocess
import sys


def die(msg):
    sys.stderr.write(f"safe-fs: {msg}\n")
    sys.exit(1)


def ids(spec):
    """The owner as given (checked to exist), or None for '-'."""
    if spec == "-":
        return None
    user, _, group = spec.partition(":")
    try:
        if not user.isdigit():
            pwd.getpwnam(user)
        if group and not group.isdigit():
            grp.getgrnam(group)
    except KeyError as e:
        die(f"unknown user or group {e}")
    return spec


def parts_of(path):
    if not path.startswith("/") or "\0" in path:
        die(f"{path}: not an absolute path")
    parts = path.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        die(f"{path}: not a plain path")
    return parts


def open_parent(path):
    """The folder that holds `path`, every component opened without
    following a link. Returns (fd, last name)."""
    parts = parts_of(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for name in parts[:-1]:
        try:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except OSError as e:
            os.close(fd)
            die(f"{path}: folder '{name}' cannot be opened or is a symbolic link ({e.strerror})")
        os.close(fd)
        fd = nxt
    return fd, parts[-1]


def open_last(parent, name, path):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    except OSError as e:
        die(f"{path} cannot be opened or is a symbolic link ({e.strerror})")
    st = os.fstat(fd)
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        os.close(fd)
        die(f"{path} is neither a plain file nor a folder")
    return fd


def apply_meta(fd, owner, mode):
    # The owner through chown on /proc/self/fd/N: that names the file this
    # descriptor holds (opened without following a link), never a path the
    # panel user could change meanwhile.
    if owner is not None:
        user, _, group = owner.partition(":")
        if test_mode():
            # The switch harness (a user namespace that maps only root) keeps
            # an owner ledger in its stand-in for /usr/bin/chown.
            os.set_inheritable(fd, True)
            r = subprocess.run(["/usr/bin/chown", "--", owner, f"/proc/self/fd/{fd}"], pass_fds=(fd,), capture_output=True, text=True)
            if r.returncode != 0:
                die(f"chown {owner}: {r.stderr.strip()}")
        else:
            # On the descriptor itself, with the names resolved here: no
            # program from PATH.
            try:
                uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
                gid = (int(group) if group.isdigit() else grp.getgrnam(group).gr_gid) if group else -1
            except KeyError as e:
                die(f"chown {owner}: no such user or group ({e})")
            os.fchown(fd, uid, gid)
    if mode is not None:
        os.fchmod(fd, mode)


# Test mode: only the switch harness creates this root-owned file (a real
# install never does). It changes nothing but HOW an owner is set: the same
# descriptor, through /usr/bin/chown (the harness's stand-in records it).
TEST_MARKER = "/etc/amira-solo-safe-fs.test"


def test_mode():
    try:
        st = os.lstat(TEST_MARKER)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


def mode_of(spec):
    if spec == "-":
        return None
    try:
        return int(spec, 8)
    except ValueError:
        die(f"{spec}: not an octal mode")


def write_new(parent, name, data, owner, mode, path):
    tmp = f".{name}.safe-fs.{os.urandom(8).hex()}"
    try:
        f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
    except OSError as e:
        die(f"{path}: the new file cannot be made ({e.strerror})")
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(f, view):]
            apply_meta(f, owner, mode)
            os.fsync(f)
        finally:
            os.close(f)
        os.rename(tmp, name, src_dir_fd=parent, dst_dir_fd=parent)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=parent)
        except OSError:
            pass
        raise


def acl_restore(dump):
    """ACLs from a `getfacl -R -P` dump, each set on the entry opened without
    following a link (`setfacl --set-file` on /proc/self/fd/N of the open
    descriptor). Owner comments are ignored (owners are restored elsewhere,
    never through a path). A missing entry is skipped; a link is refused."""
    try:
        text = open(dump, encoding="utf-8", errors="surrogateescape").read()
    except OSError as e:
        die(f"{dump}: {e.strerror}")
    bad = 0
    for block in text.split("\n\n"):
        lines = [l for l in block.splitlines() if l.strip()]
        path = next((l[len("# file: "):] for l in lines if l.startswith("# file: ")), None)
        entries = [l for l in lines if not l.startswith("#")]
        if not path or not entries:
            continue
        path = path.replace("\\040", " ").replace("\\134", "\\")
        if not path.startswith("/"):
            path = "/" + path  # getfacl without --absolute-names
        try:
            parent, name = open_parent(path)
        except SystemExit:
            bad += 1
            continue
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError:
            os.close(parent)
            continue
        except OSError as e:
            sys.stderr.write(f"safe-fs: {path}: {e.strerror} (a symbolic link?) — its ACL is not restored\n")
            os.close(parent)
            bad += 1
            continue
        os.close(parent)
        try:
            os.set_inheritable(fd, True)
            r = subprocess.run(["/usr/bin/setfacl", "--set-file=-", f"/proc/self/fd/{fd}"], input="\n".join(entries) + "\n", text=True, pass_fds=(fd,), capture_output=True)
            if r.returncode != 0:
                sys.stderr.write(f"safe-fs: {path}: {r.stderr.strip()}\n")
                bad += 1
        finally:
            os.close(fd)
    return 1 if bad else 0


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "acl-restore":
        return acl_restore(sys.argv[2])
    if len(sys.argv) != 5 or sys.argv[1] not in ("meta", "mkdir", "write", "append", "read"):
        die("usage: safe-fs meta|mkdir|write|append|read <path> <owner:group|-> <mode|->")
    verb, path, owner_spec, mode_spec = sys.argv[1:]
    owner, mode = ids(owner_spec), mode_of(mode_spec)
    parent, name = open_parent(path)
    try:
        if verb == "read":
            fd = open_last(parent, name, path)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    die(f"{path} is not a plain file")
                while True:
                    b = os.read(fd, 65536)
                    if not b:
                        break
                    sys.stdout.buffer.write(b)
                sys.stdout.buffer.flush()
            finally:
                os.close(fd)
        elif verb == "meta":
            fd = open_last(parent, name, path)
            try:
                apply_meta(fd, owner, mode)
            finally:
                os.close(fd)
        elif verb == "mkdir":
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            except OSError as e:
                die(f"{path} is not a folder or is a symbolic link ({e.strerror})")
            try:
                apply_meta(fd, owner, mode)
            finally:
                os.close(fd)
        else:
            data = sys.stdin.buffer.read()
            if not data:
                die(f"{path}: nothing to write (refused: it would empty the file)")
            if verb == "append":
                try:
                    old = open_last(parent, name, path)
                except SystemExit:
                    raise
                try:
                    if not stat.S_ISREG(os.fstat(old).st_mode):
                        die(f"{path} is not a plain file")
                    chunks = []
                    while True:
                        b = os.read(old, 65536)
                        if not b:
                            break
                        chunks.append(b)
                    data = b"".join(chunks) + data
                finally:
                    os.close(old)
            write_new(parent, name, data, owner, mode, path)
    except OSError as e:
        die(f"{path}: {e.strerror or e}")
    finally:
        os.close(parent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
