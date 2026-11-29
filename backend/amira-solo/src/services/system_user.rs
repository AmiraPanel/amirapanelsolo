//! Linux system user lifecycle management.
//!
//! All commands run via `sudo` and use argument arrays (never shell strings)
//! to prevent command injection.

use crate::error::AppError;
use tokio::process::Command;

/// Supplementary group every hosting account joins.
///
/// This is the Runas target of the sudoers grant
/// `amira ALL=(%amira-hosting) NOPASSWD: SETENV: ALL`. sudoers globs hosts,
/// commands and command arguments — never Runas user names — so "any hosting
/// user" is only expressible as a group. Kept in sync with
/// `installer/solo/lib/sudoers.sh` (`AMIRA_HOSTING_GROUP`).
pub const HOSTING_GROUP: &str = "amira-hosting";

/// Usernames that must never be created/modified by the panel.
const DENIED_USERNAMES: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "messagebus",
    "syslog",
    "amira",
    "mysql",
    "postgres",
    "nginx",
    "sshd",
    "postfix",
    "dovecot",
    "clamav",
    "rspamd",
    "redis",
    "pdns",
];

/// Root-owned helper for hosting users' Linux accounts (useradd, userdel,
/// usermod, groupadd, setquota). sudoers grants only this program for them;
/// it re-checks every argument (installer/solo/lib/sudoers.sh).
const ACCOUNT_USER_HELPER: &str = "/usr/local/lib/amira-solo/account-user.sh";

/// Validate a system username.
pub fn validate_username(username: &str) -> Result<(), AppError> {
    let re = regex_lite::Regex::new(r"^[a-z][a-z0-9_]{2,31}$").unwrap();
    if !re.is_match(username) {
        return Err(AppError::Validation(
            "Username must start with a letter, contain only lowercase letters/digits/underscores, and be 3-32 chars".to_owned(),
        ));
    }
    if DENIED_USERNAMES.contains(&username) {
        return Err(AppError::Validation(format!(
            "Username '{username}' is reserved and cannot be used"
        )));
    }
    Ok(())
}

/// Run a command and return its stdout on success or an error with stderr.
async fn run_cmd(program: &str, args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::command(program)
        .args(crate::sudo::route(program, args))
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute {program}: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "{program} exited with {}: {stderr}",
            output.status
        )))
    }
}

/// What a hosting home needs so Nginx (www-data, "others") can reach the
/// sites: `o+x` on the home and `o+rx` on `public_html`. Returns the
/// `chmod` modes to apply (home, public_html), `None` where nothing is
/// needed. Pure.
///
/// `useradd -m` on Ubuntu 22.04+ creates homes 0750 (HOME_MODE), so a home
/// made outside [`create_system_user`] — the installer's `usr_admin` until
/// 1.6.1 — made every site of that account answer 403.
///
/// Modes are numeric because the sudoers rules only allow numeric `chmod`.
pub fn web_access_fixes(home_mode: u32, public_html_mode: Option<u32>) -> (Option<String>, Option<String>) {
    let m = home_mode & 0o777;
    let home = (m & 0o001 == 0).then(|| if m == 0o750 || m == 0o700 { "751".to_owned() } else { format!("{:o}", m | 0o001) });
    let public_html = public_html_mode.and_then(|m| (m & 0o005 != 0o005).then(|| "755".to_owned()));
    (home, public_html)
}

async fn mode_of(path: &str) -> Option<u32> {
    let out = run_cmd("stat", &["-c", "%a", "--", path]).await.ok()?;
    u32::from_str_radix(out.trim(), 8).ok()
}

/// Give the panel and Nginx what they need to reach an account's sites:
/// the panel user `amira` in the account's group (file manager), the home
/// traversable by others (751) and `public_html` readable (755). Changes
/// only what is missing and logs each change. Shared by account creation
/// and the boot-time self-heal; the installer applies the same rule to
/// `usr_admin` (installer/solo/lib/setup.sh).
pub async fn ensure_web_access(username: &str, home_dir: &str) -> Result<(), AppError> {
    validate_username(username)?;
    let _ = run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "panel-join", username]).await;
    let public_html = format!("{home_dir}/public_html");
    // The home is <user>:www-data 0750 — nginx and the panel (a
    // www-data member) enter it, other hosting accounts do not.
    // Idempotent; also the boot-time
    // self-heal, which converts existing accounts.
    if let Err(e) = run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "web-home", username]).await {
        tracing::warn!(username, error = %e, "could not set the home's group and mode");
    }
    // Only now can this process (as "others") see into the home.
    let (_, public_fix) = web_access_fixes(0o751, mode_of(&public_html).await);
    if let Some(mode) = public_fix.as_deref() {
        run_cmd("sudo", &["chmod", mode, "--", &public_html]).await?;
        tracing::info!(username, path = %public_html, to = mode, "public_html made readable by the web server");
    }
    Ok(())
}

/// Boot-time self-heal: every active account's home and `public_html`
/// reachable by the web server (installs before 1.6.1 created the admin's
/// home 0750, so its sites returned 403). Best-effort, logged.
pub async fn heal_web_access(db: sqlx::PgPool, home_base: String) {
    let accounts: Vec<(String, Option<String>)> = match sqlx::query_as(
        "SELECT system_username, home_directory FROM accounts \
         WHERE status = 'active' AND system_username IS NOT NULL",
    )
    .fetch_all(&db)
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "web access self-heal: cannot list accounts");
            return;
        }
    };
    for (username, home) in accounts {
        if validate_username(&username).is_err() {
            continue;
        }
        let home = home.filter(|h| h.starts_with('/')).unwrap_or_else(|| format!("{home_base}/{username}"));
        if let Err(e) = ensure_web_access(&username, &home).await {
            tracing::warn!(error = %e, username, "web access self-heal failed for this account");
        }
    }
}

/// Create a Linux system user with standard hosting directories.
///
/// Directory structure:
/// ```text
/// /home/{username}/
/// ├── public_html/   (755)
/// ├── logs/          (750)
/// ├── tmp/           (750)
/// ├── ssl/           (750)
/// └── backups/       (750)
/// ```
pub async fn create_system_user(username: &str, home_base: &str) -> Result<String, AppError> {
    validate_username(username)?;

    let home_dir = format!("{home_base}/{username}");

    // The panel reaches every hosting account through the sudoers Runas GROUP
    // grant `amira ALL=(%amira-hosting) NOPASSWD: SETENV: ALL`. sudoers does
    // not pattern-match Runas user names, so group membership — not the
    // `usr_` prefix — is what makes `sudo -u <account> …` work at all.
    // `groupadd -r -f` is a no-op when the group already exists.
    run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "ensure-hosting-group"]).await?;

    if let Some((uid, existing_home)) = lookup_system_user(username).await? {
        if !(5001..=65533).contains(&uid) || existing_home != home_dir {
            return Err(AppError::Conflict(format!(
                "existing operating-system user '{username}' does not match the managed hosting account"
            )));
        }
        // An account created before the Runas group existed still needs it.
        run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "join-hosting", username]).await?;
    } else {
        // -U creates a user-private group. UID 5000 is reserved for vmail.
        // useradd -U -G amira-hosting -K UID_MIN=5001 -K GID_MIN=5001 -m
        // -d <home> -s /bin/bash, run by the root helper (which also checks
        // that <home> is /home/<user>).
        run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "create", username, &home_dir]).await?;
    }

    // Create standard hosting subdirectories (via sudo since home is owned by the new user).
    let subdirs = ["public_html", "logs", "tmp", "ssl", "backups"];
    for subdir in &subdirs {
        let dir_path = format!("{home_dir}/{subdir}");
        run_cmd("sudo", &["mkdir", "-p", "--", &dir_path]).await?;
    }

    // Set ownership: all dirs owned by the user and their primary group.
    // We use just the username (not user:user) because the primary group may
    // not match the username depending on USERGROUPS_ENAB in login.defs.
    run_cmd("sudo", &["chown", "-R", username, "--", &home_dir]).await?;

    // The panel user in the account's group; home 751, public_html 755.
    ensure_web_access(username, &home_dir).await?;

    // Default index.html, written BY the account (like every other file of
    // its site): `<user>:<user>` 0644. It used to be a 0600 temp file of the
    // panel moved in by root and chowned to the user only, which left it
    // `<user>:amira` 0600 — unreadable by the web server (www-data) had a
    // site ever pointed at public_html itself (domains default to
    // public_html/<domain>, whose own placeholder is written as the user).
    let index_path = format!("{home_dir}/public_html/index.html");
    if run_as_user(username, &["test", "-e", &index_path]).await.is_err() {
        let html = format!(
            "<!DOCTYPE html>\n<html>\n<head><title>Welcome</title></head>\n<body>\n<h1>Welcome to {username}'s website</h1>\n<p>This page is served by Amira Panel.</p>\n</body>\n</html>\n"
        );
        write_new_file_as_user(username, &index_path, html.as_bytes()).await?;
    }

    Ok(home_dir)
}

async fn lookup_system_user(username: &str) -> Result<Option<(u32, String)>, AppError> {
    let output = Command::new("getent")
        .args(["passwd", username])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute getent: {e}")))?;
    if !output.status.success() {
        return match output.status.code() {
            Some(2) => Ok(None),
            _ => Err(AppError::SystemCommand(format!(
                "getent passwd exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ))),
        };
    }

    let record = String::from_utf8(output.stdout)
        .map_err(|_| AppError::SystemCommand("getent returned non-UTF-8 data".to_owned()))?;
    let fields: Vec<&str> = record.trim_end().split(':').collect();
    if fields.len() != 7 || fields[0] != username {
        return Err(AppError::SystemCommand(
            "getent returned an invalid passwd record".to_owned(),
        ));
    }
    let uid = fields[2]
        .parse::<u32>()
        .map_err(|_| AppError::SystemCommand("getent returned an invalid UID".to_owned()))?;
    Ok(Some((uid, fields[5].to_owned())))
}

/// Delete a Linux system user and their home directory.
///
/// The helper stops the user's PM2 daemon and every other process of the
/// user first (userdel refused "user is currently used by process" and the
/// account stayed in `deleting`), removes the leftover user-private group,
/// and is idempotent, so it also runs when the user is already gone (a retry
/// of a half-finished delete still removes the group).
pub async fn delete_system_user(username: &str) -> Result<(), AppError> {
    validate_username(username)?;
    run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "delete", username]).await?;
    Ok(())
}

/// Suspend a user by setting their shell to nologin.
pub async fn suspend_user(username: &str) -> Result<(), AppError> {
    validate_username(username)?;
    run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "shell", username, "nologin"]).await?;
    Ok(())
}

/// Unsuspend a user by restoring their shell to bash.
pub async fn unsuspend_user(username: &str) -> Result<(), AppError> {
    validate_username(username)?;
    run_cmd("sudo", &["-n", ACCOUNT_USER_HELPER, "shell", username, "bash"]).await?;
    Ok(())
}

/// The helper call that sets an account's disk quota (account-user.sh, the
/// only user-management grant; merge 1.29: the variant's account-units.sh
/// `quota` did the same and is gone).
fn quota_command(username: &str, soft_kb: i64, hard_kb: i64) -> Vec<String> {
    vec!["-n".to_owned(), ACCOUNT_USER_HELPER.to_owned(), "quota".to_owned(), username.to_owned(), soft_kb.to_string(), hard_kb.to_string()]
}

/// Set disk quota for a user (requires filesystem quota support).
pub async fn set_disk_quota(username: &str, soft_mb: i64, hard_mb: i64) -> Result<(), AppError> {
    validate_username(username)?;

    // Convert MB to KB (setquota uses blocks, typically 1KB each).
    let soft_kb = soft_mb * 1024;
    let hard_kb = hard_mb * 1024;

    if soft_kb < 0 || hard_kb < 0 {
        return Err(AppError::Validation("A disk quota cannot be negative".to_owned()));
    }
    // setquota -u user block-softlimit block-hardlimit 0 0 /home, run by the
    // root helper (numbers only, hosting accounts only).
    run_cmd("sudo", &quota_command(username, soft_kb, hard_kb).iter().map(String::as_str).collect::<Vec<_>>()).await?;
    Ok(())
}


/// Write `content` to `path` AS the tenant user via `sudo -u <user> tee`.
///
/// The path is under the tenant's control, so root does not `cp`, `chown`
/// or `chmod` it: writing as the tenant means the kernel enforces the
/// tenant's own permissions. Bounded like every tenant write
/// ([`run_writer_as_user`]): a path that never accepts the data (a FIFO)
/// ends the write after 60 s.
pub async fn write_file_as_user(
    system_user: &str,
    path: &str,
    content: &[u8],
) -> Result<(), crate::error::AppError> {
    let out = run_writer_as_user(system_user, &["tee", "--", path], content, path, false).await?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(124 | 137) => Err(AppError::SystemCommand(format!("writing {path} as {system_user} did not finish within {TENANT_WRITE_SECS} s"))),
        _ => Err(AppError::SystemCommand(format!(
            "write {path} as {system_user} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

/// How long a tenant-side writer may run (`timeout -k 5` as the tenant,
/// which ends it and everything it started).
pub(crate) const TENANT_WRITE_SECS: u64 = 60;

/// Run a writer AS the tenant (`sudo -u <user> timeout -k 5 60 <argv>`) with
/// `content` on its standard input, and wait at most
/// [`TENANT_COMMAND_DEADLINE_SECS`] for it. The tenant-side `timeout` ends
/// the writer itself (the panel cannot signal the `sudo` it started), so a
/// target that blocks never keeps a child, a lock or a connection of the
/// caller for longer than that.
pub(crate) async fn run_writer_as_user(
    system_user: &str,
    argv: &[&str],
    content: &[u8],
    what: &str,
    keep_stdout: bool,
) -> Result<std::process::Output, AppError> {
    use tokio::io::AsyncWriteExt;
    validate_username(system_user)?;
    let secs = TENANT_WRITE_SECS.to_string();
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", system_user, "timeout", "-k", "5", secs.as_str()])
        .args(argv)
        .stdin(std::process::Stdio::piped())
        // A `tee` repeats the content there: kept only for a writer whose
        // answer is read.
        .stdout(if keep_stdout { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("spawn the writer as {system_user}: {e}")))?;
    let finished = tokio::time::timeout(std::time::Duration::from_secs(TENANT_COMMAND_DEADLINE_SECS), async {
        if let Some(mut stdin) = child.stdin.take() {
            // A writer that ended early (refused) closes the pipe: its own
            // message says why.
            let _ = stdin.write_all(content).await;
        }
        child.wait_with_output().await
    })
    .await;
    finished
        .map_err(|_| AppError::SystemCommand(format!("writing {what} as {system_user} did not finish")))?
        .map_err(|e| AppError::SystemCommand(format!("write {what}: {e}")))
}

/// The tenant side of [`swap_file_as_user`] (`python3 -I -c`, as the
/// tenant), for publishing a staged file as one step:
/// - `promote <staged> <final> <prev>`: the current file at <final> (a
///   regular file) is kept as a hard link at <prev>, then <staged> is
///   renamed over <final>; prints `prev` or `none`. A folder at <final>, or
///   a staged file that is not a regular file, is refused (exit 3).
/// - `settle <staged> <final> <prev> <prev|none|unknown>`: undoes a
///   `promote`, given its answer. A kept <prev> goes back to <final> (when
///   the rename never happened it is only removed). Without one: after
///   `none` (the upload was published where no file was) the upload is
///   removed; after `unknown`, a <staged> still there means nothing was
///   published; everything else is not clear and nothing is removed
///   (exit 4).
/// - `drop <path>`: <path> is removed when it is there (never a folder).
const SWAP_AS_USER_PY: &str = r#"import os, stat, sys
op = sys.argv[1]
def kind(p):
    try:
        return stat.S_IFMT(os.lstat(p).st_mode)
    except FileNotFoundError:
        return None
if op == "promote":
    staged, final, prev = sys.argv[2:5]
    if kind(staged) != stat.S_IFREG or kind(final) == stat.S_IFDIR:
        sys.exit(3)
    had = kind(final) == stat.S_IFREG
    if had:
        os.link(final, prev, follow_symlinks=False)
    os.rename(staged, final)
    print("prev" if had else "none")
elif op == "settle":
    staged, final, prev, answer = sys.argv[2:6]
    if kind(prev) == stat.S_IFREG:
        if kind(final) == stat.S_IFREG and os.path.samestat(os.lstat(prev), os.lstat(final)):
            os.unlink(prev)
        else:
            os.rename(prev, final)
    elif answer == "none":
        if kind(staged) is None and kind(final) == stat.S_IFREG:
            os.unlink(final)
    elif answer == "unknown" and kind(staged) == stat.S_IFREG:
        pass
    else:
        sys.exit(4)
elif op == "drop":
    if kind(sys.argv[2]) not in (None, stat.S_IFDIR):
        os.unlink(sys.argv[2])
else:
    sys.exit(2)
"#;

/// One step of publishing a staged file AS the tenant ([`SWAP_AS_USER_PY`]),
/// bounded by [`run_writer_as_user`]; returns what it printed.
pub async fn swap_file_as_user(system_user: &str, args: &[&str]) -> Result<String, AppError> {
    let mut argv = vec!["python3", "-I", "-c", SWAP_AS_USER_PY];
    argv.extend_from_slice(args);
    let what = args.get(2).or(args.get(1)).copied().unwrap_or_default();
    let out = run_writer_as_user(system_user, &argv, b"", what, true).await?;
    match out.status.code() {
        Some(0) => Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned()),
        Some(4) => Err(AppError::SystemCommand(format!("what is at {what} after the failed deploy is not clear: nothing was removed"))),
        Some(3) => Err(AppError::Validation(format!("{what} is a folder, or the uploaded file is gone; remove it and deploy again"))),
        _ => Err(AppError::SystemCommand(format!("{} {what} as {system_user} failed: {}", args.first().copied().unwrap_or_default(), String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

/// Publish a staged file ([`swap_file_as_user`] `promote`): whether a
/// previous file was kept at `prev`. Any other answer than the two the
/// script prints is an error (nothing is assumed).
pub async fn promote_file_as_user(system_user: &str, staged: &str, target: &str, prev: &str) -> Result<bool, AppError> {
    promote_answer(&swap_file_as_user(system_user, &["promote", staged, target, prev]).await?)
}

/// The answer of a `promote`, read. Pure.
fn promote_answer(answer: &str) -> Result<bool, AppError> {
    match answer {
        "prev" => Ok(true),
        "none" => Ok(false),
        other => Err(AppError::SystemCommand(format!("publishing the file gave no clear answer ({other:?})"))),
    }
}

/// The tenant side of [`install_file_as_user`] (`python3 -I -c`, as the
/// tenant): the data goes into a NEW file next to the target, created with
/// O_CREAT|O_EXCL|O_NOFOLLOW (only a new regular file can be opened, never
/// a link, a FIFO or a device), gets its mode, and is renamed over the
/// target. The target's old inode (a running program) is left as it is. A
/// folder at the target is refused (exit 3).
const INSTALL_AS_USER_PY: &str = r#"import os, stat, sys
p, mode = sys.argv[1], int(sys.argv[2], 8)
d = os.path.dirname(p) or "."
data = sys.stdin.buffer.read()
try:
    if stat.S_ISDIR(os.lstat(p).st_mode):
        print("a folder is in the way: " + p, file=sys.stderr)
        sys.exit(3)
except FileNotFoundError:
    pass
for _ in range(20):
    tmp = os.path.join(d, ".amira-install-" + os.urandom(8).hex())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        break
    except FileExistsError:
        continue
else:
    print("no temporary name in " + d, file=sys.stderr)
    sys.exit(1)
try:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        sys.exit(3)
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    os.fchmod(fd, mode)
    os.fsync(fd)
    os.close(fd)
    fd = -1
    os.rename(tmp, p)
except BaseException:
    if fd >= 0:
        os.close(fd)
    os.unlink(tmp)
    raise
"#;

/// Put `content` at `path` AS the tenant, with `mode`: a new file written
/// next to it and renamed into place ([`INSTALL_AS_USER_PY`]), bounded by
/// [`run_writer_as_user`]. For a program file: a running copy keeps its own
/// inode, and nothing the tenant placed at `path` is opened.
pub async fn install_file_as_user(system_user: &str, path: &str, content: &[u8], mode: u32) -> Result<(), AppError> {
    let mode = format!("{mode:o}");
    let out = run_writer_as_user(system_user, &["python3", "-I", "-c", INSTALL_AS_USER_PY, path, mode.as_str()], content, path, false).await?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(3) => Err(AppError::Validation(format!("{path} is a folder; remove it and deploy again"))),
        Some(124 | 137) => Err(AppError::SystemCommand(format!("writing {path} as {system_user} did not finish within {TENANT_WRITE_SECS} s"))),
        _ => Err(AppError::SystemCommand(format!("write {path} as {system_user} failed: {}", String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

/// The panel's own deadline on a command it runs as a tenant, above the
/// tenant-side `timeout`s (60 s at most), which run under the tenant's uid.
const TENANT_COMMAND_DEADLINE_SECS: u64 = 90;

/// The tenant side of [`replace_file_as_user`] (`python3 -I -c`, as the
/// tenant): an existing regular file is written into (opened non-blocking,
/// no link followed, checked to be the file seen: its inode and mode stay);
/// a missing one is created as a temporary file renamed into place. A target
/// that is not a regular file is refused (exit 3) before it is opened, so a
/// FIFO cannot block it.
const REPLACE_AS_USER_PY: &str = r#"import os, stat, sys, tempfile
p = sys.argv[1]
d = os.path.dirname(p) or "."
try:
    st = os.lstat(p)
except FileNotFoundError:
    st = None
if st is not None and not stat.S_ISREG(st.st_mode):
    print("not a regular file: " + p, file=sys.stderr)
    sys.exit(3)
data = sys.stdin.buffer.read()
def write_all(fd):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
if st is not None:
    # An existing file is written INTO (the same inode: a container that
    # bind-mounts it keeps seeing it): opened
    # non-blocking, never through a link, and checked to be that file.
    fd = os.open(p, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            print("not a regular file: " + p, file=sys.stderr)
            sys.exit(3)
        os.ftruncate(fd, 0)
        write_all(fd)
    finally:
        os.close(fd)
    sys.exit(0)
fd, tmp = tempfile.mkstemp(dir=d, prefix=".amira-write-")
try:
    write_all(fd)
    os.fchmod(fd, 0o644)
    os.close(fd)
    os.rename(tmp, p)
except BaseException:
    os.unlink(tmp)
    raise
"#;

/// Replace `path` AS the tenant with `content`, atomically and with a
/// deadline (a write into a FIFO would otherwise wait for ever). See
/// [`REPLACE_AS_USER_PY`].
pub async fn replace_file_as_user(system_user: &str, path: &str, content: &[u8]) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;
    validate_username(system_user)?;
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", system_user, "timeout", "-k", "5", "60", "python3", "-I", "-c", REPLACE_AS_USER_PY, path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("spawn the writer as {system_user}: {e}")))?;
    let finished = tokio::time::timeout(std::time::Duration::from_secs(TENANT_COMMAND_DEADLINE_SECS), async {
        if let Some(mut stdin) = child.stdin.take() {
            // A writer that ended early (refused) closes the pipe: its own
            // message below says why.
            let _ = stdin.write_all(content).await;
        }
        child.wait_with_output().await
    })
    .await;
    let out = finished
        .map_err(|_| AppError::SystemCommand(format!("writing {path} as {system_user} did not finish")))?
        .map_err(|e| AppError::SystemCommand(format!("write {path}: {e}")))?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(3) => Err(AppError::Validation(format!("{path} is not a regular file (a folder, a link or a pipe); remove it and deploy again"))),
        Some(124 | 137) => Err(AppError::SystemCommand(format!("writing {path} as {system_user} did not finish within 60 s"))),
        _ => Err(AppError::SystemCommand(format!("write {path} as {system_user} failed: {}", String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

/// Create `path` (which must not exist yet) AS the tenant with `content`,
/// mode 0644: `<user>:<user>`, like the files the account uploads itself.
pub(crate) async fn write_new_file_as_user(
    system_user: &str,
    path: &str,
    content: &[u8],
) -> Result<(), AppError> {
    // `tee` runs as the tenant: a link at `path` reaches only the tenant's
    // own files; bounded by [`run_writer_as_user`].
    let out = run_writer_as_user(system_user, &["tee", "--", path], content, path, false).await?;
    if !out.status.success() {
        return Err(AppError::Io(format!(
            "failed to write {path}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    run_as_user(system_user, &["chmod", "0644", "--", path]).await
}

/// [`run_as_user`] with a deadline of the panel's own, for short steps a
/// deploy waits for (the `timeout` runs under the tenant's own uid, so it
/// is not the panel's deadline). The tenant's stopped process is
/// left to the tenant; the panel goes on.
pub async fn run_as_user_within(system_user: &str, args: &[&str], secs: u64) -> Result<(), crate::error::AppError> {
    tokio::time::timeout(std::time::Duration::from_secs(secs), run_as_user(system_user, args))
        .await
        .map_err(|_| crate::error::AppError::SystemCommand(format!("{} as {system_user} did not finish within {secs} s", args.join(" "))))?
}

/// Run a simple command AS the tenant user (mkdir/chmod on their own tree).
pub async fn run_as_user(system_user: &str, args: &[&str]) -> Result<(), crate::error::AppError> {
    validate_username(system_user)?;
    let out = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", system_user])
        .args(args)
        .output()
        .await
        .map_err(|e| crate::error::AppError::SystemCommand(format!("run as {system_user}: {e}")))?;
    if !out.status.success() {
        // `timeout`'s own exit codes: the command did not finish.
        if args.first() == Some(&"timeout") && matches!(out.status.code(), Some(124 | 137)) {
            return Err(crate::error::AppError::SystemCommand(format!("{} as {system_user} did not finish", args.join(" "))));
        }
        return Err(crate::error::AppError::SystemCommand(format!(
            "{} as {system_user} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod web_access_tests {
    use super::*;

    #[test]
    fn web_access_rules() {
        // Ubuntu 24.04 useradd -m: 0750 home → 751; public_html 0750 → 755.
        let s = |x: &str| Some(x.to_owned());
        assert_eq!(web_access_fixes(0o750, Some(0o750)), (s("751"), s("755")));
        assert_eq!(web_access_fixes(0o700, Some(0o755)), (s("751"), None));
        // Already right: nothing to do.
        assert_eq!(web_access_fixes(0o751, Some(0o755)), (None, None));
        assert_eq!(web_access_fixes(0o711, Some(0o755)), (None, None));
        // Unusual modes only get the missing bit (numeric for sudoers).
        assert_eq!(web_access_fixes(0o770, None), (s("771"), None));
        assert_eq!(web_access_fixes(0o40750, None), (s("751"), None));
        assert_eq!(web_access_fixes(0o751, Some(0o751)), (None, s("755")));
    }
}

#[cfg(test)]
mod tenant_writer_tests {
    use super::{INSTALL_AS_USER_PY, TENANT_COMMAND_DEADLINE_SECS, TENANT_WRITE_SECS};
    use std::io::Write;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// The tenant side of `install_file_as_user`, run as this user: exit
    /// code within 10 s (a blocked open would never finish).
    fn install(path: &std::path::Path, data: &[u8]) -> i32 {
        let mut child = Command::new("python3")
            .args(["-I", "-c", INSTALL_AS_USER_PY])
            .arg(path)
            .arg("700")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("python3");
        child.stdin.take().unwrap().write_all(data).unwrap();
        let start = Instant::now();
        loop {
            if let Some(st) = child.try_wait().unwrap() {
                return st.code().unwrap_or(-1);
            }
            if start.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                panic!("the installer blocked on {}", path.display());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_fifo_link_or_old_file_at_the_target_is_replaced_without_being_opened() {
        let dir = tempfile::tempdir().unwrap();
        // A FIFO: never opened (an open for writing would wait for a reader).
        let fifo = dir.path().join("app");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert_eq!(install(&fifo, b"\x7fELF new"), 0);
        let meta = std::fs::symlink_metadata(&fifo).unwrap();
        assert!(meta.file_type().is_file() && !meta.file_type().is_fifo());
        assert_eq!(std::fs::read(&fifo).unwrap(), b"\x7fELF new");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        // A link: replaced itself; what it pointed at is untouched.
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        let link = dir.path().join("linked");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert_eq!(install(&link, b"bin"), 0);
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_file());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        // An existing (running) program keeps its inode; the name gets a new one.
        let old = std::fs::File::open(&fifo).unwrap();
        let old_ino = old.metadata().unwrap().ino();
        assert_eq!(install(&fifo, b"v2"), 0);
        assert_ne!(std::fs::metadata(&fifo).unwrap().ino(), old_ino);
        // A folder in the way is refused, and no temporary file stays.
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(install(&folder, b"x"), 3);
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with(".amira-install-")).collect();
        assert!(left.is_empty(), "{left:?}");
    }

    fn swap(args: &[&str]) -> (i32, String) {
        let out = Command::new("python3").args(["-I", "-c", super::SWAP_AS_USER_PY]).args(args).output().expect("python3");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Publishing is one rename, and a failed activation puts the previous
    /// file back exactly (the same inode a running program has open).
    #[test]
    fn a_staged_file_is_promoted_and_the_previous_one_restored() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
        std::fs::write(p("app"), b"v1").unwrap();
        let v1_ino = std::fs::metadata(p("app")).unwrap().ino();
        std::fs::write(p(".app.staged"), b"v2").unwrap();
        assert_eq!(swap(&["promote", &p(".app.staged"), &p("app"), &p(".app.prev")]), (0, "prev".to_owned()));
        assert_eq!(std::fs::read(p("app")).unwrap(), b"v2");
        assert!(!std::path::Path::new(&p(".app.staged")).exists());
        assert_eq!(swap(&["settle", &p(".app.staged"), &p("app"), &p(".app.prev"), "prev"]).0, 0);
        assert!(!std::path::Path::new(&p(".app.prev")).exists());
        assert_eq!(std::fs::read(p("app")).unwrap(), b"v1");
        assert_eq!(std::fs::metadata(p("app")).unwrap().ino(), v1_ino, "the previous inode itself");
        // A first deploy that fails leaves nothing behind.
        std::fs::write(p(".new.staged"), b"n").unwrap();
        assert_eq!(swap(&["promote", &p(".new.staged"), &p("new"), &p(".new.prev")]), (0, "none".to_owned()));
        assert_eq!(swap(&["settle", &p(".new.staged"), &p("new"), &p(".new.prev"), "none"]).0, 0);
        assert!(!std::path::Path::new(&p("new")).exists());
        // A promote that stopped after keeping the previous file and before
        // the rename: the file is untouched, the kept name goes.
        std::fs::write(p(".app.staged2"), b"v3").unwrap();
        std::fs::hard_link(p("app"), p(".app.prev2x")).unwrap();
        assert_eq!(swap(&["settle", &p(".app.staged2"), &p("app"), &p(".app.prev2x"), "unknown"]).0, 0);
        assert_eq!(std::fs::read(p("app")).unwrap(), b"v1");
        assert_eq!(std::fs::metadata(p("app")).unwrap().ino(), v1_ino);
        assert!(!std::path::Path::new(&p(".app.prev2x")).exists());
        // Nothing published at all (the staged file is still there): untouched.
        assert_eq!(swap(&["settle", &p(".app.staged2"), &p("app"), &p(".app.nope"), "unknown"]).0, 0);
        assert_eq!(std::fs::read(p("app")).unwrap(), b"v1");
        std::fs::remove_file(p(".app.staged2")).unwrap();
        // No kept file and no staged file, and no clear answer (the account
        // removed its staged upload, or the publish gave none): the binary
        // is never removed on a guess.
        for answer in ["unknown", "prev"] {
            assert_eq!(swap(&["settle", &p(".app.staged2"), &p("app"), &p(".app.nope"), answer]).0, 4);
            assert_eq!(std::fs::read(p("app")).unwrap(), b"v1");
        }
        // A folder in the way, or a staged file that is gone: refused, nothing changed.
        std::fs::create_dir(p("dir")).unwrap();
        std::fs::write(p(".dir.staged"), b"x").unwrap();
        assert_eq!(swap(&["promote", &p(".dir.staged"), &p("dir"), &p(".dir.prev")]).0, 3);
        assert_eq!(swap(&["promote", &p(".gone"), &p("app"), &p(".app.prev2")]).0, 3);
        assert_eq!(std::fs::read(p("app")).unwrap(), b"v1");
        assert_eq!(swap(&["drop", &p(".dir.staged")]).0, 0);
        assert!(!std::path::Path::new(&p(".dir.staged")).exists());
    }

    /// The answer of a promote is read from the writer's output, and only
    /// its two answers are taken.
    #[test]
    fn a_promote_answer_is_read_and_nothing_else_is_taken() {
        assert!(super::promote_answer("prev").unwrap());
        assert!(!super::promote_answer("none").unwrap());
        assert!(super::promote_answer("").is_err());
        assert!(super::promote_answer("prev\nnone").is_err());
        let src = include_str!("system_user.rs");
        let swap = &src[src.find("pub async fn swap_file_as_user(").unwrap()..src.find("pub async fn promote_file_as_user(").unwrap()];
        assert!(swap.contains(r#"run_writer_as_user(system_user, &argv, b"", what, true)"#), "the answer is kept");
    }

    #[test]
    fn tenant_writes_end_before_the_panel_stops_waiting() {
        assert!(TENANT_WRITE_SECS + 5 < TENANT_COMMAND_DEADLINE_SECS);
        let all = include_str!("system_user.rs");
        let src = &all[..all.find("#[cfg(test)]").unwrap()];
        let runner = &src[src.find("pub(crate) async fn run_writer_as_user(").unwrap()..];
        let runner = &runner[..runner.find("\n}\n").unwrap()];
        assert!(runner.contains(r#""timeout", "-k", "5", secs.as_str()"#), "{runner}");
        // Every tenant `tee` of this file goes through the bounded runner.
        assert_eq!(src.matches(r#""tee", "--", path])"#).count(), 0, "a tenant tee without the deadline");
        assert_eq!(src.matches(r#"run_writer_as_user(system_user, &["tee", "--", path]"#).count(), 2);
    }
}
