//! Panel self-backup service.
//!
//! Creates a compressed archive of the panel's critical configuration,
//! database, SSL certificates, and mail credentials. Used by both the
//! daemon (scheduled daily at 03:00) and the CLI (`backup-panel`).

use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

/// Directory where panel backup archives are stored.
const BACKUP_DIR: &str = "/opt/amira-solo/backups/panel";

/// Maximum number of backup archives to retain.
const RETENTION_COUNT: usize = 7;

/// Lock file path to prevent concurrent backup runs.
const LOCK_FILE: &str = "/opt/amira-solo/backups/panel/.backup.lock";

/// System user the panel runs as (owner of the backup tree).
const SERVICE_USER: &str = "amira";

/// Where and as whom `pg_dump` connects: the panel's own database, the local
/// PostgreSQL the installer made, in the forms Solo writes:
/// `postgres[ql]://user[:password]@host[:port]/dbname` with host `localhost`
/// (any case, a trailing dot), `127.0.0.1`, `[::1]` or a percent-encoded
/// socket folder, and only the settings `sslmode` / `ssl-mode` (disable,
/// allow, prefer, require), `application_name` and
/// `statement-cache-capacity`. Anything else is refused with one message
/// that repeats no part of the address. What is taken is read as sqlx 0.8.6
/// reads it (percent-decoding, form-encoded settings) but not by sqlx, which
/// would fill what the address leaves out from the panel's own `PG*`
/// environment. `installer/solo/lib/panel-db.py` reads it the same way;
/// `testdata/panel_db_urls.json` holds the addresses both are compared with
/// sqlx on. It is handed to `pg_dump` in the environment only (`PGHOST` ...
/// `PGPASSWORD`): no password on a command line, nothing read as a
/// connection string, no service file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PgDumpTarget {
    /// A socket folder or `localhost` / `127.0.0.1` as written, or `::1`
    /// written out in full.
    host: String,
    port: u16,
    user: String,
    password: Option<String>,
    dbname: Option<String>,
    sslmode: String,
    appname: Option<String>,
}

const DB_URL_REFUSED: &str = "the [database] url in solo.toml is not a form the panel backup supports; \
     Solo expects the local database, e.g. postgres://amira_solo:…@localhost/amira_solo";

/// `percent_encoding::percent_decode` (as sqlx): `%` and two hex digits is
/// a byte, any other `%` stays; then UTF-8 without control characters.
fn lenient_pct_decode(text: &str) -> Result<String, String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                #[allow(clippy::cast_possible_truncation)]
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    clean_text(String::from_utf8(out).map_err(|_| DB_URL_REFUSED.to_string())?)
}

fn clean_text(s: String) -> Result<String, String> {
    if s.chars().any(char::is_control) {
        return Err(DB_URL_REFUSED.into());
    }
    Ok(s)
}

/// The host as sqlx gives it, `[::1]` (any spelling) as the full address.
fn libpq_host(host: &str) -> String {
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    match bare.parse::<std::net::Ipv6Addr>() {
        Ok(a) => a.segments().iter().map(|s| format!("{s:04x}")).collect::<Vec<_>>().join(":"),
        Err(_) => host.to_string(),
    }
}

impl PgDumpTarget {
    fn from_url(url: &str) -> Result<Self, String> {
        fn need(cond: bool) -> Result<(), String> {
            if cond { Ok(()) } else { Err(DB_URL_REFUSED.into()) }
        }
        // Nothing a URL parser would trim, cut or encode differently.
        need(!url.is_empty() && !url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '#' || c == '\\'))?;
        let (scheme, rest) = url.split_once("://").ok_or(DB_URL_REFUSED)?;
        need(scheme.eq_ignore_ascii_case("postgres") || scheme.eq_ignore_ascii_case("postgresql"))?;
        let slash = rest.find('/').ok_or(DB_URL_REFUSED)?;
        need(slash > 0 && rest.find('?').is_none_or(|q| slash < q))?;
        let (authority, path_query) = rest.split_at(slash);
        let (path, query) = path_query.split_once('?').unwrap_or((path_query, ""));
        let (userinfo, hostport) = authority.rsplit_once('@').ok_or(DB_URL_REFUSED)?;
        need(!userinfo.is_empty() && !userinfo.contains(['[', ']']))?;
        let (user_raw, pass_raw) = match userinfo.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (userinfo, None),
        };
        need(!user_raw.is_empty())?;
        let user = lenient_pct_decode(user_raw)?;
        let password = pass_raw.map(lenient_pct_decode).transpose()?.filter(|p| !p.is_empty());
        let (host, port_raw) = if let Some(inner) = hostport.strip_prefix('[') {
            let (addr, after) = inner.split_once(']').ok_or(DB_URL_REFUSED)?;
            need(addr.parse::<std::net::Ipv6Addr>().ok() == Some(std::net::Ipv6Addr::LOCALHOST))?;
            let port_raw = match after {
                "" => "",
                p => p.strip_prefix(':').ok_or(DB_URL_REFUSED)?,
            };
            (libpq_host("::1"), port_raw)
        } else {
            let (host, port_raw) = hostport.split_once(':').unwrap_or((hostport, ""));
            need(!port_raw.contains(':'))?;
            let decoded = lenient_pct_decode(host)?;
            if decoded.starts_with('/') {
                // A socket folder: written percent-encoded, an absolute path.
                need(
                    host.bytes().all(|b| b.is_ascii_alphanumeric() || b"%._~-".contains(&b))
                        && decoded.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._~ -".contains(&b))
                        && !decoded.split('/').any(|s| s == ".."),
                )?;
                (decoded, port_raw)
            } else {
                let lower = host.to_ascii_lowercase();
                need((lower.trim_end_matches('.') == "localhost" && host.matches('.').count() <= 1) || host == "127.0.0.1")?;
                (host.to_string(), port_raw)
            }
        };
        let port = if port_raw.is_empty() {
            5432
        } else {
            need(port_raw.bytes().all(|b| b.is_ascii_digit()))?;
            port_raw.parse::<u16>().ok().filter(|p| *p > 0).ok_or(DB_URL_REFUSED)?
        };
        // /dbname: one non-empty segment, not a dot segment.
        let seg = &path[1..];
        need(!seg.is_empty() && !seg.contains('/') && !matches!(seg.to_ascii_lowercase().as_str(), "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"))?;
        let dbname = lenient_pct_decode(seg)?;
        let (mut sslmode, mut appname) = ("prefer".to_string(), None);
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let v = clean_text(v.into_owned())?;
            match &*clean_text(k.into_owned())? {
                "sslmode" | "ssl-mode" => {
                    let mode = v.to_ascii_lowercase();
                    need(matches!(mode.as_str(), "disable" | "allow" | "prefer" | "require"))?;
                    sslmode = mode;
                }
                "application_name" => appname = Some(v),
                "statement-cache-capacity" => need(v.parse::<usize>().is_ok())?,
                _ => return Err(DB_URL_REFUSED.into()),
            }
        }
        Ok(Self { host, port, user, password, dbname: Some(dbname), sslmode, appname })
    }

    /// The connection, as environment variables only (the caller removes
    /// every other `PG*` variable). `pg_dump` runs as the panel's user, so
    /// its password file is the panel's own, as sqlx's.
    fn env(&self) -> Vec<(&'static str, String)> {
        let mut env = vec![
            ("PGHOST", self.host.clone()),
            ("PGPORT", self.port.to_string()),
            ("PGUSER", self.user.clone()),
            ("PGSSLMODE", self.sslmode.clone()),
            ("PGCONNECT_TIMEOUT", "10".into()),
            ("PGSERVICEFILE", "/nonexistent/pg_service.conf".into()),
            ("PGSYSCONFDIR", "/nonexistent".into()),
            ("PGGSSENCMODE", "disable".into()),
        ];
        for (var, value) in [("PGDATABASE", &self.dbname), ("PGPASSWORD", &self.password), ("PGAPPNAME", &self.appname)] {
            if let Some(v) = value {
                env.push((var, v.clone()));
            }
        }
        env
    }
}

/// Execute a full panel self-backup.
///
/// Creates a tar.gz archive containing:
/// - PostgreSQL dump of the panel database (name read from the live connection)
/// - `/opt/amira-solo/config/solo.toml`
/// - `/opt/amira-solo/config/.credentials`
/// - `/opt/amira-solo/ssl/` directory
/// - `/etc/dovecot/users`
///
/// The archive is stored in [`BACKUP_DIR`] and logged to the `panel_backups`
/// table. Old archives beyond [`RETENTION_COUNT`] are automatically removed.
///
/// Uses a file lock to prevent concurrent backup runs (CLI + daemon overlap).
///
/// Returns the absolute path to the created archive on success.
#[allow(clippy::module_name_repetitions)]
/// Make sure the panel's backup directory exists and the service user can
/// write into it, repairing a root-owned directory once.
///
/// Same root cause as [`open_run_lock`]: a run as root (or a restore) leaves
/// `backups/panel` owned by `root`, and every later scheduled run then fails
/// with a bare "Permission denied" that names no path.
async fn ensure_backup_dir() -> Result<(), String> {
    if tokio::fs::create_dir_all(BACKUP_DIR).await.is_ok() {
        let probe = std::path::Path::new(BACKUP_DIR).join(".amira-write-probe");
        match tokio::fs::write(&probe, b"").await {
            Ok(()) => {
                let _ = tokio::fs::remove_file(&probe).await;
                return Ok(());
            }
            Err(e) if e.kind() != std::io::ErrorKind::PermissionDenied => {
                return Err(format!("backup directory {BACKUP_DIR} is not usable: {e}"))
            }
            Err(_) => {}
        }
    }
    let owner = format!("{SERVICE_USER}:{SERVICE_USER}");
    let ok = crate::sudo::Sudo::new()
        .args(["-n", "chown", "-R", &owner, "--", BACKUP_DIR])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(format!(
            "backup directory {BACKUP_DIR} is not writable by {SERVICE_USER} \
             (run `chown -R {owner} {BACKUP_DIR}`)"
        ));
    }
    tracing::warn!(dir = BACKUP_DIR, "panel backup directory was not owned by {SERVICE_USER}; ownership repaired");
    Ok(())
}

/// Open (creating if needed) the run lock, repairing its ownership once.
///
/// A lock file left behind by a run as `root` — an early manual
/// `amira-cli`/daemon invocation, or a restore — is `root:root 0644`, and the
/// panel runs as `amira`: every later scheduled run then dies with
/// "failed to open lock file: Permission denied" forever. The dev box silently
/// had no panel backup for seven months because of exactly this. Repair it
/// through the anchored `sudo chown amira:amira -- /opt/amira*/backups/*` rule
/// and retry once; only then give up, with the fix in the message.
fn open_run_lock() -> Result<std::fs::File, String> {
    fn open() -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(LOCK_FILE)
    }
    match open() {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let owner = format!("{SERVICE_USER}:{SERVICE_USER}");
            let repaired = std::process::Command::new("sudo")
                .args(crate::sudo::rewrite_strs(&["-n", "chown", &owner, "--", LOCK_FILE]))
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if repaired {
                tracing::warn!(
                    lock = LOCK_FILE,
                    "panel backup lock file was not owned by {SERVICE_USER}; ownership repaired"
                );
            }
            open().map_err(|e2| {
                format!(
                    "failed to open lock file: {e2} (it is not writable by {SERVICE_USER}; \
                     run `chown {owner} {LOCK_FILE}`)"
                )
            })
        }
        Err(e) => Err(format!("failed to open lock file: {e}")),
    }
}

pub async fn execute_panel_backup(
    db: &PgPool,
    database_url: &str,
    _encryption_key: Option<&[u8; 32]>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // Ensure the backup output directory exists before acquiring the lock.
    ensure_backup_dir().await?;

    // Acquire an exclusive file lock to prevent concurrent backup runs.
    let lock_file = open_run_lock()?;

    use std::os::unix::io::AsRawFd;
    let fd = lock_file.as_raw_fd();
    let lock_result = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if lock_result != 0 {
        return Err("another panel backup is already in progress".into());
    }

    // The lock is held until `lock_file` is dropped at the end of this function.
    let result = execute_backup_inner(db, database_url).await;

    // Explicitly drop the lock file to release the flock.
    drop(lock_file);

    result
}

/// Inner backup logic, called while holding the file lock.
async fn execute_backup_inner(
    db: &PgPool,
    database_url: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // Dumped through the panel's own login (its configured URL): the
    // database and everything in it is the panel role's, so no superuser
    // session is needed or used.
    let dump = PgDumpTarget::from_url(database_url)?;

    let started_at = Utc::now();
    let timestamp = started_at.format("%Y%m%d_%H%M%S");
    let archive_name = format!("panel_backup_{timestamp}.tar.gz");
    let archive_path = format!("{BACKUP_DIR}/{archive_name}");

    // Insert an in-progress record so we can update it on success or failure.
    let record_id: (Uuid,) = sqlx::query_as(
        "INSERT INTO panel_backups (file_path, status, started_at) \
         VALUES ($1, 'in_progress', $2) \
         RETURNING id",
    )
    .bind(&archive_path)
    .bind(started_at)
    .fetch_one(db)
    .await?;
    let record_id = record_id.0;

    match do_backup(&archive_path, &timestamp.to_string(), &dump).await {
        Ok(size_bytes) => {
            sqlx::query(
                "UPDATE panel_backups \
                 SET status = 'completed', size_bytes = $2, completed_at = NOW() \
                 WHERE id = $1",
            )
            .bind(record_id)
            .bind(size_bytes)
            .execute(db)
            .await?;

            tracing::info!(
                path = %archive_path,
                size_bytes,
                "Panel self-backup completed"
            );

            // Remove archives beyond the retention limit (files + DB records).
            enforce_retention(BACKUP_DIR, db).await;

            Ok(archive_path)
        }
        Err(e) => {
            let msg = format!("{e}");
            let _ = sqlx::query(
                "UPDATE panel_backups \
                 SET status = 'failed', error_message = $2, completed_at = NOW() \
                 WHERE id = $1",
            )
            .bind(record_id)
            .bind(&msg)
            .execute(db)
            .await;

            Err(e)
        }
    }
}

/// Check whether a panel backup archive already exists for today's date (UTC).
///
/// This is used by the daemon to avoid creating duplicate daily backups.
pub async fn backup_exists_for_today() -> bool {
    let today = Utc::now().format("%Y%m%d").to_string();
    let prefix = format!("panel_backup_{today}");

    let Ok(mut entries) = tokio::fs::read_dir(BACKUP_DIR).await else {
        return false;
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(&prefix) && name.ends_with(".tar.gz") {
                return true;
            }
        }
    }

    false
}

/// Perform the actual backup work: dump database, copy config files, create
/// the tar.gz archive, and clean up the staging directory.
///
/// Returns the archive size in bytes on success.
async fn do_backup(
    archive_path: &str,
    timestamp: &str,
    dump: &PgDumpTarget,
) -> Result<i64, Box<dyn std::error::Error + Send + Sync>> {
    // Ensure the backup output directory exists.
    tokio::fs::create_dir_all(BACKUP_DIR).await?;

    // Create a temporary staging directory.
    let staging_dir = format!("{BACKUP_DIR}/.staging_{timestamp}");
    tokio::fs::create_dir_all(&staging_dir).await?;

    // Ensure cleanup happens even on early errors.
    let result = stage_files(&staging_dir, archive_path, dump).await;
    // The staging tree contains root-owned copies (ssl/, dovecot users) made
    // by `sudo cp -a`, so an unprivileged remove_dir_all leaves it behind.
    if tokio::fs::remove_dir_all(&staging_dir).await.is_err()
        || tokio::fs::metadata(&staging_dir).await.is_ok()
    {
        let out = crate::sudo::Sudo::new()
            .args(["rm", "-rf", "--", &staging_dir])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {}
            _ => tracing::warn!(path = %staging_dir, "failed to remove backup staging directory"),
        }
    }
    result
}

/// Stage all files into the temporary directory and create the archive.
async fn stage_files(
    staging_dir: &str,
    archive_path: &str,
    dump: &PgDumpTarget,
) -> Result<i64, Box<dyn std::error::Error + Send + Sync>> {
    // 1. PostgreSQL database dump, without the MiraMail link row (its
    // encrypted key would sit next to the key that opens it, amira.toml): a
    // restored panel is unlinked and pairs again with a new key.
    tracing::debug!("Dumping PostgreSQL database...");
    let mut cmd = tokio::process::Command::new("pg_dump");
    // No libpq setting of the panel's own environment applies.
    for (var, _) in std::env::vars_os() {
        if var.to_str().is_some_and(|v| v.starts_with("PG")) {
            cmd.env_remove(var);
        }
    }
    let pg_output = cmd
        .args(["--no-password", "--exclude-table-data=miramail_link"])
        .envs(dump.env())
        .stdin(std::process::Stdio::null())
        .output()
        .await?;

    if !pg_output.status.success() {
        let stderr = String::from_utf8_lossy(&pg_output.stderr);
        return Err(format!("pg_dump failed: {stderr}").into());
    }
    tokio::fs::write(
        format!("{staging_dir}/amira_database.sql"),
        &pg_output.stdout,
    )
    .await?;

    // 2. Copy configuration files
    tracing::debug!("Copying configuration files...");
    copy_if_exists(
        "/opt/amira-solo/config/solo.toml",
        &format!("{staging_dir}/amira.toml"),
    )
    .await;
    copy_if_exists(
        "/opt/amira-solo/config/.credentials",
        &format!("{staging_dir}/.credentials"),
    )
    .await;

    // 3. Copy SSL directory
    tracing::debug!("Copying SSL certificates...");
    let ssl_dest = format!("{staging_dir}/ssl");
    if tokio::fs::metadata("/opt/amira-solo/ssl").await.is_ok() {
        let output = crate::sudo::Sudo::new()
            .args(["cp", "-a", "--", "/opt/amira-solo/ssl", &ssl_dest])
            .output()
            .await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(stderr = %stderr, "Failed to copy SSL directory");
        }
    }

    // 4. Copy Dovecot users file
    tracing::debug!("Copying Dovecot users file...");
    copy_if_exists(
        "/etc/dovecot/users",
        &format!("{staging_dir}/dovecot_users"),
    )
    .await;

    // 5. Create tar.gz archive from the staging directory
    tracing::debug!("Creating archive...");
    let tar_output = crate::sudo::Sudo::new()
        .args(["tar", "czf", archive_path, "-C", staging_dir, "."])
        .output()
        .await?;

    if !tar_output.status.success() {
        let stderr = String::from_utf8_lossy(&tar_output.stderr);
        return Err(format!("tar failed: {stderr}").into());
    }

    // 6. Hand ownership to the panel user and set restrictive permissions.
    // The archive is created by `sudo tar` as root:root; without this chown the
    // panel process (running as `amira`) cannot open it for off-site upload,
    // which then silently fails while reporting success.
    let chown_output = crate::sudo::Sudo::new()
        .args(["chown", "amira:amira", "--", archive_path])
        .output()
        .await?;
    if !chown_output.status.success() {
        tracing::warn!("Failed to chown backup archive to amira:amira (off-site upload may fail)");
    }
    // 0600 keeps the archive (credentials + DB dump) readable only by `amira`.
    let chmod_output = crate::sudo::Sudo::new()
        .args(["chmod", "0600", "--", archive_path])
        .output()
        .await?;
    if !chmod_output.status.success() {
        tracing::warn!("Failed to chmod backup archive to 0600");
    }

    // 7. Get archive size
    let meta = tokio::fs::metadata(archive_path).await?;
    #[allow(clippy::cast_possible_wrap)]
    let size_bytes = meta.len() as i64;

    Ok(size_bytes)
}

/// Copy a single file via `sudo cp`, logging a warning on failure.
async fn copy_if_exists(src: &str, dest: &str) {
    if tokio::fs::metadata(src).await.is_err() {
        tracing::warn!(path = src, "Source file not found, skipping");
        return;
    }

    let result = crate::sudo::Sudo::new()
        .args(["cp", "-a", "--", src, dest])
        .output()
        .await;

    match result {
        Ok(output) if !output.status.success() => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(src, stderr = %stderr, "Failed to copy file");
        }
        Err(e) => {
            tracing::warn!(src, error = %e, "Failed to run cp command");
        }
        _ => {}
    }
}

/// Remove the oldest `.tar.gz` files in `dir` so that at most
/// [`RETENTION_COUNT`] archives remain. Also marks the corresponding
/// `panel_backups` DB rows as `'pruned'`.
async fn enforce_retention(dir: &str, db: &PgPool) {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return;
    };

    let mut archives: Vec<(String, std::time::SystemTime)> = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".tar.gz") {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            if let Ok(modified) = meta.modified() {
                archives.push((format!("{dir}/{name_str}"), modified));
            }
        }
    }

    if archives.len() <= RETENTION_COUNT {
        return;
    }

    // Sort newest-first so we can remove the tail.
    archives.sort_by(|a, b| b.1.cmp(&a.1));

    for (path, _) in &archives[RETENTION_COUNT..] {
        if let Err(e) = tokio::fs::remove_file(path).await {
            tracing::warn!(path, error = %e, "Failed to remove old panel backup");
        } else {
            tracing::info!(path, "Removed old panel backup (retention enforcement)");

            // Mark the corresponding DB record as pruned.
            let _ = sqlx::query("UPDATE panel_backups SET status = 'pruned' WHERE file_path = $1")
                .bind(path)
                .execute(db)
                .await;
        }
    }
}

#[cfg(test)]
mod dump_target_tests {
    use super::PgDumpTarget;
    use std::collections::HashMap;

    /// One address of `testdata/panel_db_urls.json`: what sqlx makes of it
    /// (kept for the forms taken only) and whether this reader (and
    /// installer/solo/lib/panel-db.py) gives the same (`same`) or refuses it
    /// on purpose (`refused`: not a form Solo writes).
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Case {
        url: String,
        sqlx: Option<PgDumpTarget>,
        ours: String,
    }

    const CASES: &str = include_str!("../../testdata/panel_db_urls.json");

    /// A Rust `{:?}` string literal back to its text.
    fn undebug(s: &str) -> String {
        let mut out = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match it.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('0') => out.push('\0'),
                Some('u') => {
                    let hex: String = it.by_ref().skip(1).take_while(|c| *c != '}').collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                }
                Some(o) => out.push(o),
                None => {}
            }
        }
        out
    }

    /// What sqlx itself makes of the address (its Debug output for the
    /// password, which has no getter), with no `PG*` of the test's own.
    fn sqlx_view(url: &str) -> Option<PgDumpTarget> {
        let o = url.parse::<sqlx::postgres::PgConnectOptions>().ok()?;
        let dbg = format!("{o:?}");
        let password = regex_lite::Regex::new(r#"password: Some\("((?:[^"\\]|\\.)*)"\)"#)
            .unwrap()
            .captures(&dbg)
            .map(|c| undebug(&c[1]));
        Some(PgDumpTarget {
            host: match o.get_socket() {
                Some(p) => p.to_string_lossy().into_owned(),
                None => super::libpq_host(o.get_host()),
            },
            port: o.get_port(),
            user: o.get_username().to_string(),
            password: password.filter(|p| !p.is_empty()),
            dbname: o.get_database().map(str::to_string),
            sslmode: ssl_mode_name(o.get_ssl_mode()).to_string(),
            appname: o.get_application_name().map(str::to_string),
        })
    }

    fn ssl_mode_name(mode: sqlx::postgres::PgSslMode) -> &'static str {
        use sqlx::postgres::PgSslMode;
        match mode {
            PgSslMode::Disable => "disable",
            PgSslMode::Allow => "allow",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require => "require",
            PgSslMode::VerifyCa => "verify-ca",
            PgSslMode::VerifyFull => "verify-full",
        }
    }

    /// The addresses compared with sqlx itself. `PANEL_DB_URLS_WRITE=1`
    /// writes sqlx's answers into the file (the `ours` column is kept).
    #[test]
    fn the_address_is_read_as_sqlx_reads_it() {
        // (A password file of whoever runs the tests must not fill a missing
        // password in sqlx's answer.)
        std::env::set_var("PGPASSFILE", "/nonexistent");
        for (var, _) in std::env::vars_os().filter(|(k, _)| k.to_str().is_some_and(|k| k.starts_with("PG") && k != "PGPASSFILE")) {
            std::env::remove_var(var);
        }
        let mut cases: Vec<Case> = serde_json::from_str(CASES).unwrap();
        if std::env::var_os("PANEL_DB_URLS_WRITE").is_some() {
            // (Only for the forms taken: what sqlx makes of a refused one can
            // depend on the machine, its user name for a missing user.)
            for c in &mut cases {
                c.sqlx = if c.ours == "same" { sqlx_view(&c.url) } else { None };
            }
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/panel_db_urls.json");
            std::fs::write(path, serde_json::to_string_pretty(&cases).unwrap() + "\n").unwrap();
            return;
        }
        for c in &cases {
            if c.ours == "same" {
                assert_eq!(sqlx_view(&c.url), c.sqlx, "sqlx's answer changed: {:?}", c.url);
            }
            let ours = PgDumpTarget::from_url(&c.url);
            match c.ours.as_str() {
                "same" => assert_eq!(ours.as_ref().ok(), c.sqlx.as_ref(), "{:?}", c.url),
                "refused" => assert!(ours.is_err(), "{:?} must be refused", c.url),
                o => panic!("unknown ours {o}"),
            }
            if let Err(e) = ours {
                assert_eq!(e, super::DB_URL_REFUSED, "a refusal names no part of the address");
            }
        }
    }

    #[test]
    fn the_dump_connects_through_the_environment_only() {
        let env: HashMap<_, _> = PgDumpTarget::from_url("postgres://amira_solo:p%40ss%2Fw%25@localhost/amira_solo")
            .unwrap()
            .env()
            .into_iter()
            .collect();
        assert_eq!(env["PGUSER"], "amira_solo");
        assert_eq!(env["PGPASSWORD"], "p@ss/w%");
        assert_eq!(env["PGDATABASE"], "amira_solo");
        assert_eq!(env["PGHOST"], "localhost");
        assert_eq!(env["PGPORT"], "5432");
        assert_eq!(env["PGSSLMODE"], "prefer");
        assert!(!env.contains_key("PGPASSFILE"), "pg_dump runs as the panel's user: its own password file, as sqlx");
        assert!(!env.keys().any(|k| k.starts_with("PGSSL") && *k != "PGSSLMODE"), "no TLS file settings");
    }
}
