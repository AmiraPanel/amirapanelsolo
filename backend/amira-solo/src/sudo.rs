//! Every `sudo` the panel runs goes through here.
//!
//! Root invocations of the file programs (`cat`, `tee`, `cp`, …) and of the
//! service tools (`systemctl`, `apt-get`, `postconf`, …) are routed through
//! the root-owned [`ROOTFS`] helper (installer/solo/lib/sudoers.sh,
//! `solo_rootfs_script`): `sudo rootfs <program> <args…>`. The helper
//! receives the real argv and accepts exactly the shapes the panel emits,
//! with every path checked (no `.`/`..`, inside its allowed tree, no
//! symbolic link on the way in trees others can write), then performs the
//! operation without following links. A sudoers rule cannot express these
//! checks (sudo >= 1.9.10 regexes do not exist on Ubuntu 22.04).
//!
//! Invocations as another user (`sudo -u usr_x …`) and programs not in
//! [`VIA_ROOTFS`] are left unchanged.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The root helper's path.
pub const ROOTFS: &str = "/usr/local/lib/amira-solo/rootfs";

/// Programs whose root invocations go through [`ROOTFS`].
pub const VIA_ROOTFS: &[&str] = &[
    "cat", "tee", "cp", "mv", "rm", "chmod", "chown", "mkdir", "touch", "test", "stat", "realpath",
    "sha256sum", "ls", "du", "find", "htpasswd", "ln", "tar", "tail", "install", "openssl", "postmap",
    "postconf", "postsuper", "apt-get", "systemctl", "fail2ban-client", "journalctl", "clamscan",
    "crontab", "ufw", "unit-install", "freshclam", "config-put", "acme-token",
];

pub const VIA_ROOTFS_FULL: &[&str] = &[];

/// A path argument in one canonical spelling: repeated `/` collapsed, `.`
/// components and a trailing `/` dropped (`/home/usr_a/` and
/// `/home/usr_a/public_html/./` are the folders a file manager or a
/// WordPress path of "/" name). `..` stays: the helper refuses it.
#[must_use]
pub fn normalize_path(arg: &str) -> String {
    if !arg.starts_with('/') {
        return arg.to_owned();
    }
    let parts: Vec<&str> = arg.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    if parts.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(arg.len());
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    out
}

/// The argv after `sudo` with a root invocation of a [`VIA_ROOTFS`]
/// program routed through [`ROOTFS`] (its program given by name).
#[must_use]
pub fn rewrite(args: Vec<OsString>) -> Vec<OsString> {
    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("-n" | "--non-interactive" | "-E" | "--preserve-env" | "-H" | "--set-home") => i += 1,
            Some("--") => {
                i += 1;
                break;
            }
            // `-u`, `-g`, `--user=…`: runs as someone else, not root.
            Some(s) if s.starts_with('-') => return args,
            _ => break,
        }
    }
    let Some(program) = args.get(i).and_then(|p| p.to_str()) else { return args };
    let name = Path::new(program).file_name().and_then(OsStr::to_str).unwrap_or(program);
    if !VIA_ROOTFS.contains(&name) && !VIA_ROOTFS_FULL.contains(&name) {
        return args;
    }
    let name = OsString::from(name);
    let mut out = Vec::with_capacity(args.len() + 1);
    out.extend_from_slice(&args[..i]);
    out.push(OsString::from(ROOTFS));
    out.push(name);
    // One place for every caller: paths ending in `/`, `//` or `/.`.
    out.extend(args[i + 1..].iter().map(|a| match a.to_str() {
        Some(s) if s.starts_with('/') => OsString::from(normalize_path(s)),
        _ => a.clone(),
    }));
    out
}

/// [`rewrite`] for string slices.
#[must_use]
pub fn rewrite_strs<S: AsRef<OsStr>>(args: &[S]) -> Vec<OsString> {
    rewrite(args.iter().map(|a| a.as_ref().to_owned()).collect())
}

/// `(program, args)` for helpers that take the program as a parameter:
/// `sudo` invocations rewritten, anything else unchanged.
#[must_use]
pub fn route<S: AsRef<OsStr>>(program: &str, args: &[S]) -> Vec<OsString> {
    if program == "sudo" {
        let out = rewrite_strs(args);
        #[cfg(test)]
        record(&out);
        out
    } else {
        args.iter().map(|a| a.as_ref().to_owned()).collect()
    }
}

/// The command for a `run_cmd(program, args)` helper: `program` itself, or
/// in a recording test a harmless stand-in that reads stdin.
#[must_use]
pub fn command(program: &str) -> tokio::process::Command {
    #[cfg(test)]
    if program == "sudo" && recording() {
        return stand_in();
    }
    tokio::process::Command::new(program)
}

// ── Recording (tests only) ───────────────────────────────────────────────
// The callers' real code runs; every sudo argv it builds is recorded instead
// of executed, and the test feeds the recorded argv to the root helper, so
// the helper is checked against the shapes the panel really emits and not
// against a hand-written sample list.
#[cfg(test)]
static RECORDED: std::sync::Mutex<Option<Vec<Vec<String>>>> = std::sync::Mutex::new(None);
#[cfg(test)]
pub(crate) static RECORD_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
fn recording() -> bool {
    RECORDED.lock().unwrap().is_some()
}

#[cfg(test)]
fn record(args: &[OsString]) {
    if let Some(v) = RECORDED.lock().unwrap().as_mut() {
        v.push(args.iter().map(|a| a.to_string_lossy().into_owned()).collect());
    }
}

#[cfg(test)]
static FAIL_WHEN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(test)]
fn stand_in() -> tokio::process::Command {
    let mut c = tokio::process::Command::new("sh");
    // A recorded call whose arguments hold the words of [`record_sudo_failing`]
    // exits 1 (the rest succeed).
    let script = match FAIL_WHEN.lock().unwrap().as_deref() {
        Some(words) => format!("cat >/dev/null; case \" $* \" in *\" {words} \"*) exit 1 ;; esac"),
        None => "cat >/dev/null".to_owned(),
    };
    c.args(["-c", &script, "recorded-sudo"]);
    c
}

/// [`record_sudo`] where every call whose arguments contain `words` (space
/// separated, e.g. `"reload nginx"`) fails with exit 1.
#[cfg(test)]
pub(crate) async fn record_sudo_failing<F: std::future::Future>(words: &str, f: F) -> (F::Output, Vec<Vec<String>>) {
    *FAIL_WHEN.lock().unwrap() = Some(words.to_owned());
    let out = record_sudo(f).await;
    *FAIL_WHEN.lock().unwrap() = None;
    out
}

/// Run `f` with sudo recorded instead of executed; returns every argv.
#[cfg(test)]
pub(crate) async fn record_sudo<F: std::future::Future>(f: F) -> (F::Output, Vec<Vec<String>>) {
    *RECORDED.lock().unwrap() = Some(Vec::new());
    let out = f.await;
    let calls = RECORDED.lock().unwrap().take().unwrap_or_default();
    (out, calls)
}

/// Tests only: every recorded rootfs call is accepted by the root helper.
#[cfg(test)]
pub(crate) fn assert_helper_accepts_all(calls: &[Vec<String>]) {
    assert!(calls.iter().any(|c| c.iter().any(|a| a == ROOTFS)), "no rootfs call recorded: {calls:?}");
    for c in calls.iter().filter(|c| c.iter().any(|a| a == ROOTFS)) {
        if let Err(e) = helper_accepts_argv(c) {
            panic!("the root helper refuses a call the panel makes: {e}");
        }
    }
}

/// Tests only: the unit text the root helper's `unit-install <unit>` writes
/// for these JSON fields (its dry run prints `UNIT <path>` and the text).
#[cfg(test)]
pub(crate) fn helper_unit_text(unit: &str, fields: &str) -> Result<String, String> {
    use std::io::Write;
    let (script, prefix) = helper_paths();
    let mut child = std::process::Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(["unit-install", unit])
        .env("AMIRA_ROOTFS_DRYRUN", "1")
        .env("AMIRA_ROOTFS_PREFIX", prefix)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child.stdin.take().unwrap().write_all(fields.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (_, unit_text) = text.split_once('\n').ok_or_else(|| format!("no unit text: {text}"))?;
    Ok(unit_text.to_owned())
}

/// Tests only: does the root helper (dry run, as this non-root user) accept
/// this recorded `sudo` argv? Only rootfs calls are checked here.
#[cfg(test)]
pub(crate) fn helper_accepts_argv(argv: &[String]) -> Result<(), String> {
    let pos = argv.iter().position(|a| a == ROOTFS).ok_or_else(|| format!("not a rootfs call: {argv:?}"))?;
    let (script, prefix) = helper_paths();
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(&argv[pos + 1..])
        .env("AMIRA_ROOTFS_DRYRUN", "1")
        .env("AMIRA_ROOTFS_PREFIX", prefix)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{argv:?}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

#[cfg(test)]
pub(crate) fn helper_paths() -> &'static (std::path::PathBuf, std::path::PathBuf) {
    static HELPER: std::sync::OnceLock<(std::path::PathBuf, std::path::PathBuf)> = std::sync::OnceLock::new();
    HELPER.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("amira-rootfs-check-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("prefix/etc/nginx/sites-available")).unwrap();
        let sudoers = concat!(env!("CARGO_MANIFEST_DIR"), "/../../installer/solo/lib/sudoers.sh");
        let out = std::process::Command::new("bash")
            .args(["-c", "source \"$1\" >/dev/null 2>&1; solo_rootfs_script", "_", sudoers])
            .output()
            .unwrap();
        assert!(out.status.success() && !out.stdout.is_empty(), "cannot extract the rootfs helper");
        let script = dir.join("rootfs");
        std::fs::write(&script, &out.stdout).unwrap();
        (script, dir.join("prefix"))
    })
}

/// A `sudo` command builder (tokio) that applies [`rewrite`] when it runs.
///
/// Only the builder methods the panel uses are offered; anything else is a
/// compile error rather than a silent bypass.
pub struct Sudo {
    args: Vec<OsString>,
    cmd: tokio::process::Command,
    built: bool,
}

impl Default for Sudo {
    fn default() -> Self {
        Self::new()
    }
}

impl Sudo {
    #[must_use]
    pub fn new() -> Self {
        #[cfg(test)]
        if recording() {
            return Self { args: Vec::new(), cmd: stand_in(), built: false };
        }
        Self { args: Vec::new(), cmd: tokio::process::Command::new("sudo"), built: false }
    }

    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args.extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    pub fn env<K: AsRef<OsStr>, V: AsRef<OsStr>>(&mut self, key: K, val: V) -> &mut Self {
        self.cmd.env(key, val);
        self
    }

    pub fn env_remove<K: AsRef<OsStr>>(&mut self, key: K) -> &mut Self {
        self.cmd.env_remove(key);
        self
    }

    pub fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.cmd.current_dir(dir);
        self
    }

    pub fn stdin<T: Into<std::process::Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.cmd.stdin(cfg);
        self
    }

    pub fn stdout<T: Into<std::process::Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.cmd.stdout(cfg);
        self
    }

    pub fn stderr<T: Into<std::process::Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.cmd.stderr(cfg);
        self
    }

    pub fn kill_on_drop(&mut self, kill: bool) -> &mut Self {
        self.cmd.kill_on_drop(kill);
        self
    }

    pub fn process_group(&mut self, pgroup: i32) -> &mut Self {
        self.cmd.process_group(pgroup);
        self
    }

    fn build(&mut self) -> &mut tokio::process::Command {
        if !self.built {
            self.built = true;
            let args = rewrite(std::mem::take(&mut self.args));
            #[cfg(test)]
            record(&args);
            self.cmd.args(args);
        }
        &mut self.cmd
    }

    pub fn output(&mut self) -> impl std::future::Future<Output = std::io::Result<std::process::Output>> {
        self.build().output()
    }

    pub fn status(&mut self) -> impl std::future::Future<Output = std::io::Result<std::process::ExitStatus>> {
        self.build().status()
    }

    pub fn spawn(&mut self) -> std::io::Result<tokio::process::Child> {
        self.build().spawn()
    }

    /// The finished tokio command (for APIs that take one).
    #[must_use]
    pub fn into_command(mut self) -> tokio::process::Command {
        self.build();
        self.cmd
    }
}

/// Tests only: does the root helper (generated from
/// installer/solo/lib/sudoers.sh) accept `content` for the managed file
/// `path`? Every nginx snippet, pool and map the panel generates goes
/// through it in the template tests, so an allow-list that is too tight
/// fails here, not on a server. A sites-available block that passes is kept
/// in the test prefix, where the helper looks up a site's account.
#[cfg(test)]
/// The site id the template tests use (amira-auth/<site id>/).
#[cfg(test)]
pub(crate) const TEST_SITE_ID: &str = "000000000000000000000000000000a1";

#[cfg(test)]
pub(crate) fn helper_accepts(path: &str, content: &str) -> Result<(), String> {
    use std::io::Write;
    let (script, prefix) = helper_paths();
    let mut child = std::process::Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(["content-check", path, "usr_admin", "3000,3001", TEST_SITE_ID])
        .env("AMIRA_ROOTFS_DRYRUN", "1")
        .env("AMIRA_ROOTFS_PREFIX", prefix)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(content.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    if let Some(name) = path.strip_prefix("/etc/nginx/sites-available/") {
        std::fs::write(prefix.join("etc/nginx/sites-available").join(name), content).unwrap();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(v: &[&str]) -> Vec<String> {
        rewrite_strs(v).into_iter().map(|s| s.into_string().unwrap()).collect()
    }

    #[test]
    fn root_file_and_service_programs_go_through_the_helper() {
        assert_eq!(r(&["cat", "--", "/etc/nginx/x.conf"]), [ROOTFS, "cat", "--", "/etc/nginx/x.conf"]);
        assert_eq!(r(&["-n", "/usr/bin/systemctl", "reload", "nginx"]), ["-n", ROOTFS, "systemctl", "reload", "nginx"]);
        assert_eq!(r(&["/usr/sbin/postmap", "/etc/postfix/x"]), [ROOTFS, "postmap", "/etc/postfix/x"]);
        assert_eq!(r(&["/usr/bin/clamscan", "-r", "/home/usr_a"])[..2], [ROOTFS, "clamscan"]);
        // As another user, or other programs: unchanged.
        assert_eq!(r(&["-u", "usr_a", "--", "cat", "x"]), ["-u", "usr_a", "--", "cat", "x"]);
        assert_eq!(r(&["--non-interactive", "-u", "usr_a", "--", "tee", "x"])[..2], ["--non-interactive", "-u"]);
        assert_eq!(r(&["/usr/local/lib/amira-solo/docker-guard.sh", "start", "amira_x"]),
                   ["/usr/local/lib/amira-solo/docker-guard.sh", "start", "amira_x"]);
        assert_eq!(r(&["nginx", "-t"]), ["nginx", "-t"]);
        assert_eq!(route("ls", &["-l"]), vec![OsString::from("-l")]);
        assert_eq!(r(&["/usr/sbin/ufw", "status", "verbose"]), [ROOTFS, "ufw", "status", "verbose"]);
        assert_eq!(r(&["unit-install", "pm2-usr_a"]), [ROOTFS, "unit-install", "pm2-usr_a"]);
    }

    #[test]
    fn paths_are_normalised_for_the_helper() {
        assert_eq!(r(&["realpath", "-e", "--", "/home/usr_a/"]), [ROOTFS, "realpath", "-e", "--", "/home/usr_a"]);
        assert_eq!(r(&["test", "-d", "/home/usr_a/public_html//"])[3], "/home/usr_a/public_html");
        assert_eq!(r(&["test", "-d", "/home/usr_a/public_html/./"])[3], "/home/usr_a/public_html");
        assert_eq!(r(&["test", "-d", "/home//usr_a"])[3], "/home/usr_a");
        assert_eq!(r(&["find", "/home", "-printf", "%f\\n"])[4], "%f\\n");
        // `..` is kept for the helper to refuse; find's `-perm /077` is unchanged.
        assert_eq!(r(&["cat", "--", "/home/usr_a/../x/"])[3], "/home/usr_a/../x");
        assert_eq!(r(&["find", "/var/mail/vhosts", "-perm", "/077"])[4], "/077");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("//"), "/");
        // Another user's invocation is left alone.
        assert_eq!(r(&["-u", "usr_a", "--", "ls", "/home/usr_a/"])[4], "/home/usr_a/");
    }
}
