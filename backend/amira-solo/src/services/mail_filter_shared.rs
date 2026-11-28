//! Race-safe synchronization of Amira-managed Rspamd maps and config.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use fs2::FileExt;
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::web_rules;

const MAP_DIR: &str = "/opt/amira-solo/config/rspamd";
const DOMAIN_BLOCKLIST_MAP: &str = "/opt/amira-solo/config/rspamd/domain_blocklist.map";
const DOMAIN_ALLOWLIST_MAP: &str = "/opt/amira-solo/config/rspamd/domain_allowlist.map";
const COUNTRY_BLOCKLIST_MAP: &str = "/opt/amira-solo/config/rspamd/country_blocklist.map";
const MULTIMAP_CONF: &str = "/etc/rspamd/local.d/multimap.conf";
const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
static FILTER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Regenerate all managed maps and the shared config from one DB snapshot.
pub async fn rebuild_multimap_and_reload(db: &PgPool) -> Result<(), AppError> {
    let _process_guard = FILTER_LOCK.lock().await;
    ensure_map_dir().await?;
    let _file_guard = acquire_file_lock().await?;

    let domain_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT domain, filter_type FROM email_domain_filters ORDER BY domain, filter_type",
    )
    .fetch_all(db)
    .await?;
    let country_rows = sqlx::query_as::<_, (String,)>(
        "SELECT country_code FROM email_country_filters WHERE filter_type = 'block' ORDER BY country_code",
    )
    .fetch_all(db)
    .await?;

    let mut domain_blocklist = String::new();
    let mut domain_allowlist = String::new();
    for (domain, filter_type) in domain_rows {
        let domain = web_rules::normalize_hostname(&domain)?;
        let target = match filter_type.as_str() {
            "block" => &mut domain_blocklist,
            "allow" => &mut domain_allowlist,
            _ => {
                return Err(AppError::Validation(
                    "Stored email domain filter type is invalid".to_owned(),
                ));
            }
        };
        target.push_str(&domain);
        target.push('\n');
    }

    let mut country_blocklist = String::new();
    for (country_code,) in country_rows {
        if country_code.len() != 2 || !country_code.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(AppError::Validation(
                "Stored email country filter is invalid".to_owned(),
            ));
        }
        country_blocklist.push_str(&country_code);
        country_blocklist.push('\n');
    }

    let existing = sudo_read_optional(MULTIMAP_CONF).await?.unwrap_or_default();
    let multimap = render_multimap(&existing);

    write_file_atomic(DOMAIN_BLOCKLIST_MAP, &domain_blocklist).await?;
    write_file_atomic(DOMAIN_ALLOWLIST_MAP, &domain_allowlist).await?;
    write_file_atomic(COUNTRY_BLOCKLIST_MAP, &country_blocklist).await?;
    sudo_write_atomic(MULTIMAP_CONF, &multimap).await?;
    sudo_checked("/usr/bin/systemctl", &["reload", "rspamd"]).await
}

fn render_multimap(existing: &str) -> String {
    let mut retained = Vec::new();
    let mut in_amira_block = false;
    for line in existing.lines() {
        if line.contains("# AMIRA_DOMAIN_BLOCKLIST")
            || line.contains("# AMIRA_DOMAIN_ALLOWLIST")
            || line.contains("# AMIRA_COUNTRY_BLOCKLIST")
        {
            in_amira_block = true;
            continue;
        }
        if in_amira_block && line.trim() == "}" {
            in_amira_block = false;
            continue;
        }
        if !in_amira_block {
            retained.push(line);
        }
    }

    let mut output = retained.join("\n").trim_end().to_owned();
    if !output.is_empty() {
        output.push_str("\n\n");
    }
    output.push_str(&format!(
        r#"# AMIRA_DOMAIN_BLOCKLIST
AMIRA_DOMAIN_BLOCKLIST {{
    type = "from";
    filter = "email:domain";
    map = "{DOMAIN_BLOCKLIST_MAP}";
    symbol = "AMIRA_DOMAIN_BLOCKED";
    action = "reject";
    description = "Amira Panel domain blocklist";
}}

# AMIRA_DOMAIN_ALLOWLIST
AMIRA_DOMAIN_ALLOWLIST {{
    type = "from";
    filter = "email:domain";
    map = "{DOMAIN_ALLOWLIST_MAP}";
    prefilter = true;
    symbol = "AMIRA_DOMAIN_ALLOWED";
    action = "accept";
    description = "Amira Panel domain allowlist";
}}

# AMIRA_COUNTRY_BLOCKLIST
AMIRA_COUNTRY_BLOCKLIST {{
    type = "selector";
    selector = "country";
    map = "{COUNTRY_BLOCKLIST_MAP}";
    symbol = "AMIRA_COUNTRY_BLOCKED";
    action = "reject";
    description = "Amira Panel country blocklist";
}}
"#
    ));
    output
}

async fn ensure_map_dir() -> Result<(), AppError> {
    tokio::fs::create_dir_all(MAP_DIR)
        .await
        .map_err(|e| AppError::Io(format!("Create Rspamd map directory: {e}")))?;
    tokio::fs::set_permissions(MAP_DIR, std::fs::Permissions::from_mode(0o755))
        .await
        .map_err(|e| AppError::Io(format!("Set Rspamd map directory permissions: {e}")))
}

async fn acquire_file_lock() -> Result<std::fs::File, AppError> {
    let lock_path = format!("{MAP_DIR}/.filter-sync.lock");
    tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| AppError::Io(format!("Open mail filter lock: {e}")))?;
        file.lock_exclusive()
            .map_err(|e| AppError::Io(format!("Lock mail filters: {e}")))?;
        Ok(file)
    })
    .await
    .map_err(|e| AppError::Internal(format!("Mail filter lock task failed: {e}")))?
}

async fn write_file_atomic(path: &str, content: &str) -> Result<(), AppError> {
    if content.len() as u64 > MAX_CONFIG_BYTES {
        return Err(AppError::Validation(
            "Generated Rspamd map exceeds the safety limit".to_owned(),
        ));
    }
    let path = Path::new(path);
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Io("Rspamd map path has no parent".to_owned()))?;
    let filename = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| AppError::Io("Rspamd map filename is invalid".to_owned()))?;
    let temp = parent.join(format!(".{filename}.amira-{}.tmp", Uuid::new_v4().simple()));
    let operation = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temp)
            .await
            .map_err(|e| AppError::Io(format!("Create Rspamd map: {e}")))?;
        file.write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::Io(format!("Write Rspamd map: {e}")))?;
        file.sync_all()
            .await
            .map_err(|e| AppError::Io(format!("Sync Rspamd map: {e}")))?;
        drop(file);
        tokio::fs::rename(&temp, path)
            .await
            .map_err(|e| AppError::Io(format!("Replace Rspamd map: {e}")))
    }
    .await;
    if operation.is_err() {
        let _ = tokio::fs::remove_file(&temp).await;
    }
    operation
}

async fn sudo_read_optional(path: &str) -> Result<Option<String>, AppError> {
    let stat = sudo_output("/usr/bin/stat", &["-c", "%s", "--", path]).await?;
    if !stat.status.success() {
        let missing = sudo_output("/usr/bin/test", &["!", "-e", path]).await?;
        if missing.status.success() {
            return Ok(None);
        }
        return Err(AppError::SystemCommand(format!(
            "Inspect Rspamd config failed: {}",
            String::from_utf8_lossy(&stat.stderr).trim()
        )));
    }
    let size: u64 = String::from_utf8_lossy(&stat.stdout)
        .trim()
        .parse()
        .map_err(|_| AppError::SystemCommand("Rspamd config size is invalid".to_owned()))?;
    if size > MAX_CONFIG_BYTES {
        return Err(AppError::Validation(
            "Rspamd config exceeds the safety limit".to_owned(),
        ));
    }
    let output = sudo_output("/usr/bin/cat", &["--", path]).await?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Read Rspamd config failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map(Some)
        .map_err(|_| AppError::SystemCommand("Rspamd config is not UTF-8".to_owned()))
}

async fn sudo_write_atomic(path: &str, content: &str) -> Result<(), AppError> {
    if content.len() as u64 > MAX_CONFIG_BYTES {
        return Err(AppError::Validation(
            "Generated Rspamd config exceeds the safety limit".to_owned(),
        ));
    }
    let temp = format!(
        "/etc/rspamd/local.d/.multimap.conf.amira-{}.tmp",
        Uuid::new_v4().simple()
    );
    let operation = async {
        sudo_tee(&temp, "").await?;
        sudo_checked("/usr/bin/chown", &["root:root", "--", &temp]).await?;
        sudo_checked("/usr/bin/chmod", &["0644", "--", &temp]).await?;
        sudo_tee(&temp, content).await?;
        sudo_checked("/usr/bin/mv", &["-f", "--", &temp, path]).await
    }
    .await;
    if operation.is_err() {
        let _ = sudo_checked("/usr/bin/rm", &["-f", "--", &temp]).await;
    }
    operation
}

async fn sudo_tee(path: &str, content: &str) -> Result<(), AppError> {
    let operation =
        async {
            let mut child = crate::sudo::Sudo::new()
                .args(["--non-interactive", "--", "/usr/bin/tee", "--", path])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| AppError::SystemCommand(format!("Start Rspamd config writer: {e}")))?;
            let mut stdin = child.stdin.take().ok_or_else(|| {
                AppError::SystemCommand("Open Rspamd config writer stdin".to_owned())
            })?;
            stdin
                .write_all(content.as_bytes())
                .await
                .map_err(|e| AppError::SystemCommand(format!("Write Rspamd config: {e}")))?;
            drop(stdin);
            let output = child.wait_with_output().await.map_err(|e| {
                AppError::SystemCommand(format!("Wait for Rspamd config writer: {e}"))
            })?;
            if !output.status.success() {
                return Err(AppError::SystemCommand(format!(
                    "Rspamd config writer failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            Ok(())
        };
    tokio::time::timeout(Duration::from_secs(30), operation)
        .await
        .map_err(|_| AppError::SystemCommand("Rspamd config writer timed out".to_owned()))?
}

async fn sudo_output(program: &str, args: &[&str]) -> Result<std::process::Output, AppError> {
    tokio::time::timeout(
        Duration::from_secs(30),
        crate::sudo::Sudo::new()
            .args(["--non-interactive", "--", program])
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::SystemCommand(format!("{program} timed out")))?
    .map_err(|e| AppError::SystemCommand(format!("Failed to run {program}: {e}")))
}

async fn sudo_checked(program: &str, args: &[&str]) -> Result<(), AppError> {
    let output = sudo_output(program, args).await?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_managed_sections() {
        let existing = "external {\n  enabled = true;\n}\n\n# AMIRA_DOMAIN_BLOCKLIST\nAMIRA_DOMAIN_BLOCKLIST {\n old = true;\n}\n";
        let rendered = render_multimap(existing);
        assert!(rendered.contains("external {"));
        assert!(!rendered.contains("old = true"));
        assert_eq!(rendered.matches("# AMIRA_DOMAIN_BLOCKLIST").count(), 1);
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it builds
    //! must be one the root helper accepts.
    #[tokio::test]
    async fn multimap_write() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::sudo_write_atomic(super::MULTIMAP_CONF, "x { type = \"from\"; }\n").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
