//! Disk usage analysis service.
//!
//! Provides server-wide disk overview for admins and account-level breakdown
//! for hosting users, with directory browsing and cleanup actions.

use std::path::Path;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::disk_usage::{
    AccountDiskUsage, CleanupResult, DirectoryEntry, DiskCategory, DiskOverview,
};

/// Timeout for individual `du` / `df` subprocess calls (60 seconds: a cold
/// cache on hundreds of GB of mail can take a while).
const CMD_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Category definitions (admin)
// ---------------------------------------------------------------------------

struct CategoryDef {
    name: &'static str,
    path: &'static str,
    cleanable: bool,
}

const CATEGORIES: &[CategoryDef] = &[
    CategoryDef {
        name: "User Accounts",
        path: "/home",
        cleanable: false,
    },
    CategoryDef {
        name: "Email",
        path: "/var/mail/vhosts",
        cleanable: false,
    },
    CategoryDef {
        name: "System Logs",
        path: "/var/log",
        cleanable: true,
    },
    CategoryDef {
        name: "Temp Files",
        path: "/tmp",
        cleanable: true,
    },
    CategoryDef {
        name: "Nginx Cache",
        path: "/var/cache/nginx",
        cleanable: true,
    },
    CategoryDef {
        name: "Backups",
        path: "/opt/amira-solo/backups",
        cleanable: true,
    },
    CategoryDef {
        name: "MySQL Data",
        path: "/var/lib/mysql",
        cleanable: false,
    },
    CategoryDef {
        name: "PostgreSQL Data",
        path: "/var/lib/postgresql",
        cleanable: false,
    },
    CategoryDef {
        name: "Panel",
        path: "/opt/amira-solo",
        cleanable: false,
    },
    CategoryDef {
        name: "Docker",
        path: "/var/lib/docker",
        cleanable: false,
    },
    CategoryDef {
        name: "Containers",
        path: "/var/lib/containerd",
        cleanable: false,
    },
    CategoryDef {
        name: "System Files",
        path: "/usr",
        cleanable: false,
    },
    CategoryDef {
        name: "Administrator Home",
        path: "/root",
        cleanable: false,
    },
];

/// Name of the row that holds what no category covers, so the rows add up
/// to the disk's used space (the system itself, swap, snaps, other folders).
const OTHER_CATEGORY: &str = "Other";

/// Allowed root paths for admin directory browsing.
const ALLOWED_ROOTS: &[&str] = &[
    "/home",
    "/var/log",
    "/tmp",
    "/var/cache/nginx",
    "/opt/amira-solo/backups",
    "/var/lib/mysql",
    "/var/lib/postgresql",
    "/opt/amira-solo",    "/var/mail/vhosts",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/usr",
];

// ---------------------------------------------------------------------------
// Admin: server-wide overview
// ---------------------------------------------------------------------------

/// Get server-wide disk overview with category breakdown.
pub async fn get_disk_overview() -> Result<DiskOverview, AppError> {
    // Parse df output for total/used/available (df doesn't need sudo)
    let df_output = tokio::process::Command::new("df")
        .args(["-B1", "/"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run df: {e}")))?;

    let (total_bytes, used_bytes, available_bytes) = if df_output.status.success() {
        parse_df_output(&String::from_utf8_lossy(&df_output.stdout))
    } else {
        (0, 0, 0)
    };

    let usage_pct = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };

    // Parallel du on all categories
    let mut set = tokio::task::JoinSet::new();
    for (i, cat) in CATEGORIES.iter().enumerate() {
        let path = cat.path.to_string();
        set.spawn(async move {
            let size = get_dir_size(&path).await;
            (i, size)
        });
    }

    let mut sizes = vec![0u64; CATEGORIES.len()];
    while let Some(result) = set.join_next().await {
        if let Ok((i, size)) = result {
            sizes[i] = size;
        }
    }

    // Nested categories are shown without the folders listed on their own
    // (/opt/amira-solo/backups inside the panel, the web cache inside /usr), so
    // no space is counted twice.
    let size_of = |path: &str| {
        CATEGORIES
            .iter()
            .position(|c| c.path == path)
            .map_or(0, |i| sizes[i])
    };
    let nested = |path: &str| -> u64 {
        CATEGORIES
            .iter()
            .zip(sizes.iter())
            .filter(|(c, _)| c.path != path && c.path.starts_with(&format!("{path}/")))
            .map(|(_, &s)| s)
            .sum()
    };
    let mut categories: Vec<DiskCategory> = CATEGORIES
        .iter()
        .map(|cat| DiskCategory {
            name: cat.name.to_string(),
            path: cat.path.to_string(),
            size_bytes: size_of(cat.path).saturating_sub(nested(cat.path)),
            cleanable: cat.cleanable,
            browsable: true,
        })
        .filter(|c| c.size_bytes > 0 || c.path != "/var/lib/docker" && c.path != "/var/lib/containerd")
        .collect();
    let listed: u64 = categories.iter().map(|c| c.size_bytes).sum();
    categories.push(DiskCategory {
        name: OTHER_CATEGORY.to_string(),
        path: String::new(),
        size_bytes: used_bytes.saturating_sub(listed),
        cleanable: false,
        browsable: false,
    });

    Ok(DiskOverview {
        total_bytes,
        used_bytes,
        available_bytes,
        usage_pct,
        categories,
    })
}

// ---------------------------------------------------------------------------
// Admin: directory browsing
// ---------------------------------------------------------------------------

/// Browse a directory and return entries sorted by size descending.
/// Validates the path is under one of the allowed roots.
pub async fn browse_directory(path: &str) -> Result<Vec<DirectoryEntry>, AppError> {
    validate_allowed_path(path, ALLOWED_ROOTS)?;

    let entries = du_directory(path).await?;
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Admin: cleanup
// ---------------------------------------------------------------------------

/// Run a pre-defined cleanup action for a category.
pub async fn cleanup_category(category: &str, db: &PgPool) -> Result<CleanupResult, AppError> {
    match category {
        "logs" => cleanup_logs().await,
        "tmp" => cleanup_tmp().await,
        "nginx-cache" => cleanup_nginx_cache().await,
        "backups" => cleanup_backups(db).await,
        _ => Err(AppError::BadRequest(format!(
            "Unknown cleanup category: {category}"
        ))),
    }
}

async fn cleanup_logs() -> Result<CleanupResult, AppError> {
    let before = get_dir_size("/var/log").await;

    // Only delete compressed and old rotated logs; keep *.[0-9] (most recent rotation)
    let output = crate::sudo::Sudo::new()
        .args([
            "find", "/var/log", "(", "-name", "*.gz", "-o", "-name", "*.old", ")", "-type", "f",
            "-delete",
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to clean logs: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(stderr = %stderr, "log cleanup had warnings");
    }

    let after = get_dir_size("/var/log").await;
    let freed = before.saturating_sub(after);

    Ok(CleanupResult {
        category: "logs".to_string(),
        freed_bytes: freed,
    })
}

async fn cleanup_tmp() -> Result<CleanupResult, AppError> {
    let before = get_dir_size("/tmp").await;

    let output = crate::sudo::Sudo::new()
        .args(["find", "/tmp", "-type", "f", "-mtime", "+7", "-delete"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to clean tmp: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(stderr = %stderr, "tmp cleanup had warnings");
    }

    let after = get_dir_size("/tmp").await;
    let freed = before.saturating_sub(after);

    Ok(CleanupResult {
        category: "tmp".to_string(),
        freed_bytes: freed,
    })
}

async fn cleanup_nginx_cache() -> Result<CleanupResult, AppError> {
    let before = get_dir_size("/var/cache/nginx").await;

    crate::services::cache::purge_all_cache().await?;

    let after = get_dir_size("/var/cache/nginx").await;
    let freed = before.saturating_sub(after);

    Ok(CleanupResult {
        category: "nginx-cache".to_string(),
        freed_bytes: freed,
    })
}

async fn cleanup_backups(db: &PgPool) -> Result<CleanupResult, AppError> {
    let before = get_dir_size("/opt/amira-solo/backups").await;

    // Delete completed backups older than 30 days: remove files and DB records.
    let old_backups = sqlx::query_as::<_, BackupFileRow>(
        r#"
        SELECT id, file_path FROM backups
        WHERE status = 'completed'
          AND completed_at < NOW() - INTERVAL '30 days'
          AND file_path IS NOT NULL
        "#,
    )
    .fetch_all(db)
    .await?;

    for backup in &old_backups {
        if let Some(ref path) = backup.file_path {
            // Safety: only delete files under the backups directory
            if path.starts_with("/opt/amira-solo/backups/") {
                let _ = crate::sudo::Sudo::new()
                    .args(["rm", "-f", "--", path])
                    .output()
                    .await;
            }
        }
    }

    // Remove the DB records for deleted backups
    if !old_backups.is_empty() {
        let ids: Vec<Uuid> = old_backups.iter().map(|b| b.id).collect();
        sqlx::query("DELETE FROM backups WHERE id = ANY($1)")
            .bind(&ids)
            .execute(db)
            .await?;
    }

    let after = get_dir_size("/opt/amira-solo/backups").await;
    let freed = before.saturating_sub(after);

    Ok(CleanupResult {
        category: "backups".to_string(),
        freed_bytes: freed,
    })
}

// ---------------------------------------------------------------------------
// User: account-level disk usage
// ---------------------------------------------------------------------------

/// Get disk usage breakdown for a specific account.
pub async fn get_account_disk_usage(
    db: &PgPool,
    account_id: Uuid,
) -> Result<AccountDiskUsage, AppError> {
    // Fetch account's home_directory and plan disk_mb
    let row = sqlx::query_as::<_, AccountPlanRow>(
        r#"
        SELECT a.home_directory, COALESCE(p.disk_mb, 0) AS disk_mb
        FROM accounts a
        LEFT JOIN plans p ON p.id = a.plan_id
        WHERE a.id = $1
        "#,
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let home_dir = row
        .home_directory
        .ok_or_else(|| AppError::Internal("Account has no home directory".to_string()))?;

    let quota_bytes = (row.disk_mb.max(0) as u64) * 1024 * 1024;

    // Subdirectories to measure
    let subdirs = [
        ("Website Files", "public_html"),
        ("User Backups", "backups"),
        ("Access/Error Logs", "logs"),
    ];

    // Parallel du on subdirectories
    let mut set = tokio::task::JoinSet::new();
    for (i, (_, subdir)) in subdirs.iter().enumerate() {
        let full_path = format!("{}/{}", home_dir, subdir);
        set.spawn(async move {
            let size = get_dir_size(&full_path).await;
            (i, size)
        });
    }
    // Also get total home dir size
    let home_for_total = home_dir.clone();
    set.spawn(async move {
        let size = get_dir_size(&home_for_total).await;
        (subdirs.len(), size) // index = len means total
    });

    let mut sizes = vec![0u64; subdirs.len() + 1];
    while let Some(result) = set.join_next().await {
        if let Ok((i, size)) = result {
            sizes[i] = size;
        }
    }

    // Mail is not in the home folder: every mailbox of the server (one
    // owner) lives under /var/mail/vhosts.
    let mail_bytes = get_dir_size("/var/mail/vhosts").await;
    let home_used = sizes[subdirs.len()];
    let total_used = home_used + mail_bytes;
    let known_sum: u64 = sizes[..subdirs.len()].iter().sum();
    let other = home_used.saturating_sub(known_sum);

    let mut breakdown: Vec<DiskCategory> = subdirs
        .iter()
        .zip(sizes.iter())
        .map(|((name, subdir), &size)| DiskCategory {
            name: name.to_string(),
            path: format!("{}/{}", home_dir, subdir),
            size_bytes: size,
            cleanable: false,
            browsable: true,
        })
        .collect();

    breakdown.push(DiskCategory {
        name: "Email".to_string(),
        path: String::new(),
        size_bytes: mail_bytes,
        cleanable: false,
        browsable: false,
    });
    breakdown.push(DiskCategory {
        name: "Other Files".to_string(),
        path: home_dir.clone(),
        size_bytes: other,
        cleanable: false,
        browsable: true,
    });

    let usage_pct = if quota_bytes > 0 {
        (total_used as f64 / quota_bytes as f64) * 100.0
    } else {
        0.0
    };

    Ok(AccountDiskUsage {
        quota_bytes,
        used_bytes: total_used,
        usage_pct,
        breakdown,
    })
}

/// Browse a directory restricted to the user's home directory.
pub async fn browse_account_directory(
    db: &PgPool,
    account_id: Uuid,
    path: &str,
) -> Result<Vec<DirectoryEntry>, AppError> {
    let home_dir: Option<String> =
        sqlx::query_scalar("SELECT home_directory FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_one(db)
            .await?;

    let home_dir =
        home_dir.ok_or_else(|| AppError::Internal("Account has no home directory".to_string()))?;

    validate_allowed_path(path, &[&home_dir])?;

    let entries = du_directory(path).await?;
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, sqlx::FromRow)]
struct AccountPlanRow {
    home_directory: Option<String>,
    disk_mb: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct BackupFileRow {
    id: Uuid,
    file_path: Option<String>,
}

/// Validate that a path is under one of the allowed root directories.
/// Uses canonicalize to resolve symlinks and prevent traversal.
/// Adds trailing `/` to roots to prevent prefix collisions (e.g. `/home` vs `/home_evil`).
fn validate_allowed_path(path: &str, allowed_roots: &[&str]) -> Result<(), AppError> {
    // Basic checks
    if path.is_empty() || !path.starts_with('/') {
        return Err(AppError::BadRequest("Path must be absolute".to_string()));
    }

    if path.contains("..") {
        return Err(AppError::BadRequest(
            "Path must not contain '..'".to_string(),
        ));
    }

    // Canonicalize the path
    let canonical = Path::new(path)
        .canonicalize()
        .map_err(|_| AppError::NotFound)?;

    let canonical_str = canonical.to_string_lossy().to_string();

    for root in allowed_roots {
        let canonical_root = Path::new(root)
            .canonicalize()
            .unwrap_or_else(|_| Path::new(root).to_path_buf());
        let root_str = canonical_root.to_string_lossy().to_string();

        // Exact match (browsing the root itself) or starts with root + "/"
        if canonical_str == root_str || canonical_str.starts_with(&format!("{}/", root_str)) {
            return Ok(());
        }
    }

    Err(AppError::BadRequest(
        "Path is not within an allowed directory".to_string(),
    ))
}

/// Parse `df -B1 /` output to extract total, used, available bytes.
fn parse_df_output(output: &str) -> (u64, u64, u64) {
    // df -B1 output: Filesystem 1B-blocks Used Available Use% Mounted
    // Second line has the data
    if let Some(line) = output.lines().nth(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 {
            let total = parts[1].parse::<u64>().unwrap_or(0);
            let used = parts[2].parse::<u64>().unwrap_or(0);
            let available = parts[3].parse::<u64>().unwrap_or(0);
            return (total, used, available);
        }
    }
    (0, 0, 0)
}

/// Check whether an upload of `upload_bytes` would exceed the account's disk quota.
///
/// Performs a single `du -sb` on the home directory and compares against the
/// plan's `disk_mb` limit. Returns `Ok(())` if the upload is allowed, or
/// `Err(AppError::Validation(...))` if it would exceed the quota.
///
/// A quota of 0 means unlimited (no enforcement).
pub async fn check_upload_quota(
    db: &PgPool,
    account_id: Uuid,
    upload_bytes: u64,
) -> Result<(), AppError> {
    let row = sqlx::query_as::<_, AccountPlanRow>(
        r#"
        SELECT a.home_directory, COALESCE(p.disk_mb, 0) AS disk_mb
        FROM accounts a
        LEFT JOIN plans p ON p.id = a.plan_id
        WHERE a.id = $1
        "#,
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let quota_bytes = (row.disk_mb.max(0) as u64) * 1024 * 1024;

    // A quota of 0 means unlimited — skip the check.
    if quota_bytes == 0 {
        return Ok(());
    }

    let home_dir = row
        .home_directory
        .ok_or_else(|| AppError::Internal("Account has no home directory".to_owned()))?;

    let used_bytes = get_dir_size(&home_dir).await;

    if used_bytes.saturating_add(upload_bytes) > quota_bytes {
        let remaining_mb = quota_bytes.saturating_sub(used_bytes) / (1024 * 1024);
        let upload_mb = upload_bytes / (1024 * 1024);
        return Err(AppError::Validation(format!(
            "Upload ({upload_mb} MB) would exceed disk quota. \
             {remaining_mb} MB remaining of {} MB total.",
            row.disk_mb,
        )));
    }

    Ok(())
}

/// Get the total size of a directory in bytes via `sudo du -sb`.
/// Returns 0 on error or timeout.
async fn get_dir_size(path: &str) -> u64 {
    let fut = crate::sudo::Sudo::new()
        .args(["du", "-sb", "--", path])
        .output();

    let output = match tokio::time::timeout(CMD_TIMEOUT, fut).await {
        Ok(Ok(o)) if o.status.success() => o,
        _ => return 0,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Run `sudo du -b --max-depth=1` on a directory and parse entries.
/// All entries from `du --max-depth=1` are directories.
async fn du_directory(path: &str) -> Result<Vec<DirectoryEntry>, AppError> {
    let fut = crate::sudo::Sudo::new()
        .args(["du", "-b", "--max-depth=1", "--", path])
        .output();

    let output = tokio::time::timeout(CMD_TIMEOUT, fut)
        .await
        .map_err(|_| AppError::SystemCommand(format!("du timed out for {path}")))?
        .map_err(|e| AppError::SystemCommand(format!("failed to run du: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.stdout.is_empty() {
            return Err(AppError::SystemCommand(format!(
                "du failed for {path}: {stderr}"
            )));
        }
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries: Vec<DirectoryEntry> = Vec::new();

    // Normalize the parent path once (strip trailing slash for consistent comparison)
    let normalized_parent = path.trim_end_matches('/');

    for line in stdout.lines() {
        let mut parts = line.splitn(2, '\t');
        let size_str = parts.next().unwrap_or("0");
        let entry_path = parts.next().unwrap_or("").to_string();

        if entry_path.is_empty() {
            continue;
        }

        // Skip the directory itself (du includes a summary line for the parent)
        let normalized_entry = entry_path.trim_end_matches('/');
        if normalized_entry == normalized_parent {
            continue;
        }

        let size_bytes = size_str.parse::<u64>().unwrap_or(0);

        let name = Path::new(&entry_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| entry_path.clone());

        // du --max-depth=1 only outputs directories
        entries.push(DirectoryEntry {
            name,
            path: entry_path,
            size_bytes,
            is_dir: true,
        });
    }

    // Sort by size descending
    entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    Ok(entries)
}
