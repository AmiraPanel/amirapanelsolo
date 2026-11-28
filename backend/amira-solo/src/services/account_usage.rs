//! Per-account disk and bandwidth usage (`accounts.disk_usage_mb`,
//! `accounts.bandwidth_usage_mb`) — what the dashboard's Disk Space and
//! Bandwidth meters show, and what the backup disk guard
//! (`services::backups`) sizes a backup from. Nothing wrote these columns
//! before, so the meters always read 0 (ported from Amira Pro).
//!
//! Disk = the account's home (`du -sb`) + the maildirs of its domains (owned
//! by vmail, outside the home). Bandwidth = this month's web traffic from the
//! access-log aggregates (`domain_analytics_daily`).
//!
//! Both `du` shapes already have sudoers rules (`du -sb -- /home*`,
//! `du -sm -- /var/mail/vhosts/*`).

use std::collections::HashMap;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;

/// A `du` of a large home can take minutes; never let one hang the task.
const DU_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(sqlx::FromRow)]
struct AccountRow {
    id: Uuid,
    home_directory: Option<String>,
}

/// Refresh every account's usage; returns how many accounts were updated.
pub async fn refresh_all(db: &PgPool, mail_base_dir: &str) -> Result<usize, AppError> {
    let accounts = sqlx::query_as::<_, AccountRow>("SELECT id, home_directory FROM accounts")
        .fetch_all(db)
        .await?;
    if accounts.is_empty() {
        return Ok(0);
    }

    let mail_base = mail_base_dir.trim_end_matches('/');
    let mut domains: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (account_id, domain) in
        sqlx::query_as::<_, (Uuid, String)>("SELECT account_id, domain FROM domains")
            .fetch_all(db)
            .await?
    {
        if is_plain_domain(&domain) {
            domains.entry(account_id).or_default().push(domain);
        }
    }
    let all_mail: Vec<String> = domains
        .values()
        .flatten()
        .map(|d| format!("{mail_base}/{d}"))
        .collect();
    // Domains without mail have no maildir; du leaves those out.
    let mail_mb = du_mb(&all_mail).await;

    let mut updated = 0;
    for a in &accounts {
        let files_mb = match a.home_directory.as_deref().filter(|h| h.starts_with("/home/")) {
            Some(home) => home_bytes(home).await / (1024 * 1024),
            None => 0,
        };
        let mail: u64 = domains
            .get(&a.id)
            .map(|ds| ds.iter().filter_map(|d| mail_mb.get(&format!("{mail_base}/{d}"))).sum())
            .unwrap_or(0);
        let disk_mb = i64::try_from(files_mb + mail).unwrap_or(i64::MAX);
        sqlx::query(
            "UPDATE accounts SET disk_usage_mb = $2, bandwidth_usage_mb = COALESCE(( \
                 SELECT SUM(s.total_bandwidth) / 1048576 FROM domain_analytics_daily s \
                 JOIN domains d ON d.id = s.domain_id \
                 WHERE d.account_id = $1 AND s.stat_date >= date_trunc('month', CURRENT_DATE)::date \
             ), 0) WHERE id = $1",
        )
        .bind(a.id)
        .bind(disk_mb)
        .execute(db)
        .await?;
        updated += 1;
    }
    Ok(updated)
}

/// A domain name safe to put in a path (no `/`, no `..`, no leading `-`).
fn is_plain_domain(d: &str) -> bool {
    !d.is_empty()
        && !d.starts_with('-')
        && !d.contains("..")
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// `du -sm` of several maildirs in one call; missing ones are left out.
async fn du_mb(paths: &[String]) -> HashMap<String, u64> {
    let mut sizes = HashMap::new();
    for chunk in paths.chunks(200) {
        let fut = crate::sudo::Sudo::new()
            .args(["-n", "du", "-sm", "--"])
            .args(chunk)
            .output();
        // du exits non-zero when one path is missing but still prints the rest.
        if let Ok(Ok(o)) = tokio::time::timeout(DU_TIMEOUT, fut).await {
            sizes.extend(parse_du(&String::from_utf8_lossy(&o.stdout)));
        }
    }
    sizes
}

/// Parse `du` output: `<size>\t<path>` per line.
#[must_use]
pub fn parse_du(out: &str) -> HashMap<String, u64> {
    out.lines()
        .filter_map(|l| {
            let (size, path) = l.split_once('\t')?;
            Some((path.to_owned(), size.trim().parse().ok()?))
        })
        .collect()
}

async fn home_bytes(home: &str) -> u64 {
    let fut = crate::sudo::Sudo::new()
        .args(["-n", "du", "-sb", "--", home])
        .output();
    match tokio::time::timeout(DU_TIMEOUT, fut).await {
        // du exits 1 when a file vanished or one subdirectory was unreadable;
        // the total it printed is still the best figure there is.
        Ok(Ok(o)) => parse_du(&String::from_utf8_lossy(&o.stdout))
            .get(home)
            .copied()
            .unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn du_lines() {
        let m = parse_du("12\t/var/mail/vhosts/a.la\n0\t/var/mail/vhosts/b.la\ndu: cannot access 'x'\n");
        assert_eq!(m["/var/mail/vhosts/a.la"], 12);
        assert_eq!(m.len(), 2);
        let h = parse_du("5368709120\t/home/usr_admin\n");
        assert_eq!(h["/home/usr_admin"], 5_368_709_120);
    }

    #[test]
    fn only_plain_domain_names_reach_du() {
        assert!(is_plain_domain("shop.example.la"));
        assert!(is_plain_domain("xn--80ak6aa92e.com"));
        assert!(!is_plain_domain("../etc"));
        assert!(!is_plain_domain("a/b"));
        assert!(!is_plain_domain("-rf"));
        assert!(!is_plain_domain(""));
    }
}
