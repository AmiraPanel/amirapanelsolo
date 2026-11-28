//! Fail2ban never-ban list ("Fail2ban Whitelist" on the Firewall page; port
//! of Pro's whitelist card).
//!
//! Pro writes `ignoreip` into `/etc/fail2ban/jail.local`. On Solo that file
//! would lose: the installer's `/etc/fail2ban/jail.d/amira.local` sets its
//! own `[DEFAULT] ignoreip` and is read after `jail.local`. So the panel
//! keeps the list itself (`panel_settings` key `fail2ban_whitelist`, a JSON
//! array) and applies it to every running jail with
//! `fail2ban-client set <jail> addignoreip <ip>` — the existing
//! `fail2ban-client *` sudo rule, no new rule and no root-owned file to
//! rewrite. A fail2ban restart forgets runtime entries, so [`spawn`]
//! re-applies the list at start-up and every few minutes.
//!
//! Loopback (`127.0.0.1/8`, `::1`) is always ignored by the installer's
//! jail file and is shown as a fixed "system" entry.

use std::time::Duration;

use sqlx::PgPool;

use crate::error::AppError;
use crate::services::fail2ban;

const KEY: &str = "fail2ban_whitelist";
/// Not `security`: Settings → Security saves every key of that category
/// back, which would race with this list.
const CATEGORY: &str = "fail2ban";
/// Entries the installer's jail file always ignores.
pub const SYSTEM_ENTRIES: &[&str] = &["127.0.0.1/8", "::1"];
/// Most entries kept.
const MAX_ENTRIES: usize = 200;
/// How often the list is re-applied (fail2ban restarts forget it).
const REAPPLY_EVERY: Duration = Duration::from_secs(300);

/// The canonical form of a never-ban entry (`192.0.2.7`, `2001:db8::/32`),
/// or a validation error. Loopback entries are refused: they are always there.
pub fn normalize(ip: &str) -> Result<String, AppError> {
    let ip = ip.trim();
    fail2ban::check_ip(ip)?;
    let canonical = match ip.split_once('/') {
        Some((addr, prefix)) => {
            let addr: std::net::IpAddr = addr
                .parse()
                .map_err(|_| AppError::Validation(format!("'{ip}' is not a valid address")))?;
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| AppError::Validation(format!("'{ip}' has an invalid prefix")))?;
            let full = if addr.is_ipv4() { 32 } else { 128 };
            if prefix == full {
                addr.to_string()
            } else {
                format!("{addr}/{prefix}")
            }
        }
        None => ip
            .parse::<std::net::IpAddr>()
            .map_err(|_| AppError::Validation(format!("'{ip}' is not a valid address")))?
            .to_string(),
    };
    if canonical.ends_with("/0") {
        return Err(AppError::Validation(
            "A /0 range would turn fail2ban off for everyone".to_owned(),
        ));
    }
    let is_loopback = canonical
        .split('/')
        .next()
        .and_then(|a| a.parse::<std::net::IpAddr>().ok())
        .is_some_and(|a| a.is_loopback());
    if is_loopback || SYSTEM_ENTRIES.contains(&canonical.as_str()) {
        return Err(AppError::Validation(
            "Loopback is always on the never-ban list".to_owned(),
        ));
    }
    Ok(canonical)
}

/// The list as stored (without the system entries).
pub async fn list(db: &PgPool) -> Result<Vec<String>, AppError> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
        .bind(KEY)
        .fetch_optional(db)
        .await?;
    Ok(parse_stored(raw.as_deref()))
}

/// Stored JSON → entries (bad values dropped, so a hand-edited row cannot
/// break the page).
#[must_use]
pub fn parse_stored(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|r| serde_json::from_str::<Vec<String>>(r).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| normalize(&e).ok())
        .collect()
}

async fn save(db: &PgPool, entries: &[String]) -> Result<(), AppError> {
    let value = serde_json::to_string(entries)
        .map_err(|e| AppError::Internal(format!("whitelist serialisation failed: {e}")))?;
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category) VALUES ($1, $2, $3) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(KEY)
    .bind(value)
    .bind(CATEGORY)
    .execute(db)
    .await?;
    Ok(())
}

/// Add an entry, apply it to every jail and lift any current ban of it.
pub async fn add(db: &PgPool, ip: &str) -> Result<Vec<String>, AppError> {
    let entry = normalize(ip)?;
    let mut entries = list(db).await?;
    if !entries.contains(&entry) {
        if entries.len() >= MAX_ENTRIES {
            return Err(AppError::Validation(format!(
                "The never-ban list holds at most {MAX_ENTRIES} entries"
            )));
        }
        entries.push(entry.clone());
        save(db, &entries).await?;
    }
    for jail in fail2ban::jail_names().await? {
        if let Err(e) = fail2ban::set_ignored(&jail, &entry, true).await {
            tracing::warn!(jail = %jail, ip = %entry, error = %e, "could not add a never-ban entry");
        }
        // A single address that is banned right now is let in at once.
        if !entry.contains('/') {
            let _ = fail2ban::unban_ip(&jail, &entry).await;
        }
    }
    Ok(entries)
}

/// Remove an entry and drop it from every jail.
pub async fn remove(db: &PgPool, ip: &str) -> Result<Vec<String>, AppError> {
    let entry = normalize(ip)?;
    let mut entries = list(db).await?;
    entries.retain(|e| e != &entry);
    save(db, &entries).await?;
    for jail in fail2ban::jail_names().await.unwrap_or_default() {
        if let Err(e) = fail2ban::set_ignored(&jail, &entry, false).await {
            tracing::debug!(jail = %jail, ip = %entry, error = %e, "never-ban entry was not set in this jail");
        }
    }
    Ok(entries)
}

/// The entries `jail` still misses.
#[must_use]
pub fn missing<'a>(wanted: &'a [String], present: &[String]) -> Vec<&'a String> {
    wanted.iter().filter(|w| !present.iter().any(|p| p == *w)).collect()
}

/// Make every running jail ignore every listed entry.
pub async fn apply(db: &PgPool) -> Result<(), AppError> {
    let entries = list(db).await?;
    if entries.is_empty() {
        return Ok(());
    }
    for jail in fail2ban::jail_names().await? {
        let present = fail2ban::ignored_ips(&jail).await.unwrap_or_default();
        for entry in missing(&entries, &present) {
            if let Err(e) = fail2ban::set_ignored(&jail, entry, true).await {
                tracing::warn!(jail = %jail, ip = %entry, error = %e, "could not re-apply a never-ban entry");
            }
        }
    }
    Ok(())
}

/// Re-apply the list at start-up and every [`REAPPLY_EVERY`].
pub fn spawn(db: PgPool) {
    tokio::spawn(async move {
        // Give fail2ban time to come up on a boot.
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            if let Err(e) = apply(&db).await {
                tracing::debug!(error = %e, "fail2ban never-ban list not applied (fail2ban down?)");
            }
            tokio::time::sleep(REAPPLY_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_normalized() {
        assert_eq!(normalize(" 192.0.2.7 ").unwrap(), "192.0.2.7");
        assert_eq!(normalize("192.0.2.0/24").unwrap(), "192.0.2.0/24");
        assert_eq!(normalize("192.0.2.7/32").unwrap(), "192.0.2.7");
        assert_eq!(normalize("2001:DB8::1").unwrap(), "2001:db8::1");
        assert_eq!(normalize("2001:db8::/32").unwrap(), "2001:db8::/32");
    }

    #[test]
    fn bad_and_dangerous_entries_are_refused() {
        for bad in ["", "example.com", "1.2.3", "1.2.3.4/33", "0.0.0.0/0", "::/0", "127.0.0.1", "127.0.0.1/8", "::1", "1.2.3.4; rm"] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stored_values_survive_bad_rows() {
        assert!(parse_stored(None).is_empty());
        assert!(parse_stored(Some("not json")).is_empty());
        assert_eq!(
            parse_stored(Some(r#"["192.0.2.7","nonsense","10.0.0.0/8"]"#)),
            vec!["192.0.2.7".to_owned(), "10.0.0.0/8".to_owned()]
        );
    }

    #[test]
    fn only_missing_entries_are_re_applied() {
        let wanted = vec!["192.0.2.7".to_owned(), "10.0.0.0/8".to_owned()];
        let present = vec!["127.0.0.0/8".to_owned(), "10.0.0.0/8".to_owned()];
        assert_eq!(missing(&wanted, &present), vec![&"192.0.2.7".to_owned()]);
    }

    #[test]
    fn fail2ban_ignoreip_output_is_parsed() {
        let out = "These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n|- ::1\n`- 192.0.2.7\n";
        assert_eq!(
            fail2ban::parse_ignoreip_list(out),
            vec!["127.0.0.0/8".to_owned(), "::1".to_owned(), "192.0.2.7".to_owned()]
        );
        assert!(fail2ban::parse_ignoreip_list("No IP address/network is ignored\n").is_empty());
    }
}
