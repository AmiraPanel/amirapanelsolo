//! Bubblewrap (bwrap) filesystem sandbox for terminal and code-server sessions.
//!
//! Creates a restricted mount namespace so users can only see:
//! - Their own home directory (read-write)
//! - System binaries and libraries in `/usr` (read-only)
//! - Safe `/etc` files needed by common tools (read-only)
//! - `/proc`, `/dev`, `/tmp`
//!
//! Hidden from users:
//! - Other users' home directories
//! - `/opt/amira/` (panel internals)
//! - Sensitive `/etc` files (sudoers, ssh keys, dovecot, postfix, etc.)
//! - `/var`, `/root`, `/srv`, `/boot`

/// Safe `/etc` files and directories that common development tools need.
///
/// These are bind-mounted read-only inside the sandbox. Everything else in
/// `/etc` is hidden.
const SAFE_ETC_ENTRIES: &[&str] = &[
    // Name resolution and networking
    "resolv.conf",
    "hosts",
    "hostname",
    "host.conf",
    "gai.conf",
    "protocols",
    "services",
    // User/group lookups (needed by many tools; no secrets — passwords are in /etc/shadow)
    "passwd",
    "group",
    "nsswitch.conf",
    "login.defs",
    // TLS / CA certificates
    "ssl",
    "ca-certificates",
    // Shell environment
    "bash.bashrc",
    "profile",
    "profile.d",
    "environment",
    "shells",
    "inputrc",
    "skel",
    "default",
    // Locale and time
    "localtime",
    "timezone",
    "locale.gen",
    "locale.conf",
    // Dynamic linker
    "ld.so.conf",
    "ld.so.conf.d",
    "ld.so.cache",
    // Debian/Ubuntu package alternatives
    "alternatives",
    // MIME types
    "mime.types",
    "mailcap",
    // PHP configuration: only the CLI's (below, per version) — never
    // fpm/pool.d and fpm/conf.d, which name every other account and its
    // sites.
    // MySQL client defaults (only my.cnf, not the full /etc/mysql/ which has debian.cnf)
    "mysql/my.cnf",
    // Git system config
    "gitconfig",
    // Terminfo (needed by terminal apps)
    "terminfo",
];

/// `/etc/php/<version>/cli` and `/etc/php/<version>/mods-available` (the
/// CLI's conf.d links point there) of every installed version.
fn php_cli_dirs() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/etc/php") else { return out };
    let mut versions: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|v| v.len() <= 5 && v.chars().all(|c| c.is_ascii_digit() || c == '.'))
        .collect();
    versions.sort();
    for v in versions {
        for sub in ["cli", "mods-available"] {
            let p = format!("/etc/php/{v}/{sub}");
            if std::path::Path::new(&p).is_dir() {
                out.push(p);
            }
        }
    }
    out
}

/// Build the bwrap argument list for a sandboxed session.
///
/// Bwrap is run as the target user via `sudo -u {user} bwrap ...`, with an
/// AppArmor profile (`/etc/apparmor.d/bwrap`) that permits unprivileged user
/// namespace creation.  Running as the real user (not root) ensures:
/// - File ownership is correct (uid inside = uid outside = target user)
/// - iptables `--uid-owner` rules can match the process
/// - `--die-with-parent` works reliably without the sudo indirection problem
///
/// # Arguments
///
/// * `bwrap_path` — Path to the bwrap binary (e.g. `/usr/bin/bwrap`)
/// * `home_dir` — The user's home directory (mounted read-write)
/// * `extra_rw` — Additional read-write mounts as `(host_path, sandbox_path)` tuples.
///   Use different sandbox_path to remap (hide) the real host location.
/// * `extra_ro` — Additional read-only mounts as `(host_path, sandbox_path)` tuples.
pub fn build_bwrap_args(
    bwrap_path: &str,
    home_dir: &str,
    extra_rw: &[(&str, &str)],
    extra_ro: &[(&str, &str)],
) -> Vec<String> {
    let mut args: Vec<String> = Vec::with_capacity(80);

    // The bwrap binary itself
    args.push(bwrap_path.to_owned());

    // User namespace — required for mount namespace creation on AppArmor-restricted systems.
    // PID namespace — /proc only shows the sandbox's own processes, preventing
    // cross-user session token theft and host process enumeration.
    // IPC namespace — isolates System V IPC and POSIX message queues.
    // No --uid/--gid needed: bwrap runs as the target user (via sudo -u), so
    // the uid inside the namespace naturally matches the target user's uid.
    args.extend([
        "--unshare-user".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
    ]);

    // ── System binaries and libraries (read-only) ──
    // On Ubuntu 24.04 (merged-usr), /bin→/usr/bin, /lib→/usr/lib, etc.
    args.extend(ro_bind("/usr", "/usr"));
    args.extend(symlink("usr/bin", "/bin"));
    args.extend(symlink("usr/sbin", "/sbin"));
    args.extend(symlink("usr/lib", "/lib"));
    args.extend(symlink("usr/lib64", "/lib64"));
    args.extend(symlink("usr/lib32", "/lib32"));

    // ── /etc — create empty dir, then selectively bind safe entries ──
    args.extend(["--dir".to_owned(), "/etc".to_owned()]);
    for entry in SAFE_ETC_ENTRIES {
        let path = format!("/etc/{entry}");
        // Only bind if the source exists on the host (avoid bwrap errors)
        if std::path::Path::new(&path).exists() {
            args.extend(ro_bind(&path, &path));
        }
    }
    for path in php_cli_dirs() {
        args.extend(ro_bind(&path, &path));
    }

    // ── User's home directory (read-write) ──
    args.extend(rw_bind(home_dir, home_dir));

    // ── /proc, /dev, /tmp, /run, /var ──
    // These MUST come before extra mounts so that bind mounts under /tmp or
    // /run overlay on top of the tmpfs (not get overwritten by it).
    args.extend(["--proc".to_owned(), "/proc".to_owned()]);
    // Use --dev-bind to mount the real /dev instead of bwrap's synthetic --dev.
    // bwrap's --dev creates a minimal /dev (null, zero, urandom, etc.) but
    // does NOT mount devpts, so openpty() fails inside the sandbox with
    // EACCES — breaking ttyd/code-server terminal sessions entirely.
    // --dev-bind preserves devpts permissions and PTY allocation.
    args.extend([
        "--dev-bind".to_owned(),
        "/dev".to_owned(),
        "/dev".to_owned(),
    ]);
    // The host's /dev/shm (1777, shared by every account) is not the
    // session's: a private one.
    args.extend(["--tmpfs".to_owned(), "/dev/shm".to_owned()]);
    args.extend(["--tmpfs".to_owned(), "/tmp".to_owned()]);
    args.extend(["--tmpfs".to_owned(), "/run".to_owned()]);
    args.extend(["--dir".to_owned(), "/var".to_owned()]);
    args.extend(["--tmpfs".to_owned(), "/var/tmp".to_owned()]);

    // ── Extra read-write mounts (host_path → sandbox_path) ──
    // Placed after tmpfs so mounts under /tmp or /run overlay correctly.
    for &(host, sandbox) in extra_rw {
        if std::path::Path::new(host).exists() {
            args.extend(rw_bind(host, sandbox));
        }
    }

    // ── Extra read-only mounts (host_path → sandbox_path) ──
    for &(host, sandbox) in extra_ro {
        if std::path::Path::new(host).exists() {
            args.extend(ro_bind(host, sandbox));
        }
    }

    // ── Sandbox settings ──
    // NOTE: --die-with-parent is intentionally omitted.  When sudo spawns
    // bwrap, sudo exits as soon as bwrap's --new-session causes a setsid
    // fork.  --die-with-parent would then kill the sandbox ~9 s later
    // because the parent (sudo) is already gone.  Session cleanup is
    // handled explicitly by the API: the session user's processes on the
    // session port are signalled AS that user (terminal::stop_owned_listener).
    args.extend([
        "--chdir".to_owned(),
        home_dir.to_owned(),
        "--new-session".to_owned(),
    ]);

    // ── Separator between bwrap args and the actual command ──
    args.push("--".to_owned());

    args
}

fn ro_bind(src: &str, dest: &str) -> [String; 3] {
    ["--ro-bind".to_owned(), src.to_owned(), dest.to_owned()]
}

fn rw_bind(src: &str, dest: &str) -> [String; 3] {
    ["--bind".to_owned(), src.to_owned(), dest.to_owned()]
}

fn symlink(target: &str, link_path: &str) -> [String; 3] {
    [
        "--symlink".to_owned(),
        target.to_owned(),
        link_path.to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_args_contain_home_dir() {
        let args = build_bwrap_args("/usr/bin/bwrap", "/home/testuser", &[], &[]);
        let joined = args.join(" ");
        assert!(joined.contains("--bind /home/testuser /home/testuser"));
        assert!(joined.contains("--ro-bind /usr /usr"));
        assert!(joined.contains("--unshare-user"));
        assert!(joined.contains("--unshare-pid"));
        assert!(joined.contains("--unshare-ipc"));
        // No --uid/--gid: bwrap runs as the target user via sudo -u
        assert!(!joined.contains("--uid"));
        assert!(!joined.contains("--gid"));
        assert!(joined.contains("--chdir /home/testuser"));
        assert!(!joined.contains("--die-with-parent"));
        assert!(joined.ends_with("--"));
        // A private /dev/shm after the /dev bind, and
        // only the CLI's PHP settings.
        assert!(joined.find("--tmpfs /dev/shm").unwrap() > joined.find("--dev-bind /dev /dev").unwrap());
        assert!(!joined.contains("/etc/php ") && !joined.contains("fpm/pool.d") && !joined.contains("fpm/conf.d"));
    }

    #[test]
    fn bwrap_args_include_extra_paths() {
        // Sources are only bound when they exist, so the extensions dir is a
        // temp dir here (it exists on panel servers, not on CI runners).
        let ext = std::env::temp_dir().join(format!("amira-sandbox-ext-{}", std::process::id()));
        std::fs::create_dir_all(&ext).unwrap();
        let ext = ext.to_str().unwrap();
        let args = build_bwrap_args(
            "/usr/bin/bwrap",
            "/home/testuser",
            &[("/tmp/code-server-testuser", "/tmp/code-server-testuser")],
            &[(ext, "/usr/lib/code-server/extensions")],
        );
        let joined = args.join(" ");
        let _ = std::fs::remove_dir(ext);
        assert!(joined.contains("/usr/bin/bwrap"));
        // Extensions remapped — the host path should NOT appear as destination
        assert!(joined.contains(&format!("--ro-bind {ext} /usr/lib/code-server/extensions")));
        assert!(!joined.contains(&format!("--ro-bind {ext} {ext}")));
        assert!(joined.ends_with("--"));
    }

    #[test]
    fn bwrap_args_remap_paths() {
        // Use paths that exist on the host so the exists() check passes
        let args = build_bwrap_args(
            "/usr/bin/bwrap",
            "/home/testuser",
            &[("/tmp", "/sandbox/tmp")],
            &[("/usr/bin", "/sandbox/bin")],
        );
        let joined = args.join(" ");
        assert!(joined.contains("--bind /tmp /sandbox/tmp"));
        assert!(joined.contains("--ro-bind /usr/bin /sandbox/bin"));
    }

    #[test]
    fn no_sensitive_etc_in_safe_list() {
        // Ensure we haven't accidentally included sensitive paths
        let sensitive = [
            "shadow",
            "gshadow",
            "sudoers",
            "sudoers.d",
            "ssh",
            "dovecot",
            "postfix",
            "letsencrypt",
        ];
        for entry in SAFE_ETC_ENTRIES {
            for s in &sensitive {
                assert_ne!(
                    *entry, *s,
                    "Sensitive path {s} should not be in SAFE_ETC_ENTRIES"
                );
            }
        }
    }
}
