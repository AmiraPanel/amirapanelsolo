//! Per-mailbox webmail settings (`webmail_settings.settings` JSONB).
//!
//! The JSON object holds the user-visible settings plus `_recent`, the
//! recent recipients used for autocomplete (never returned by the API).

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::WmError;

/// Settings as the API returns them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub display_name: String,
    pub signature_html: String,
    pub page_size: u32,
    pub remote_images: String,
    pub reply_quote: String,
    pub theme: String,
    pub mark_read_delay_s: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            signature_html: String::new(),
            page_size: 50,
            // New mailboxes see remote images through the image proxy. Rows
            // saved by `update` always hold an explicit value, so existing
            // choices are kept; only `_recent`-only rows take this default.
            remote_images: "proxy".to_owned(),
            reply_quote: "top".to_owned(),
            theme: "system".to_owned(),
            mark_read_delay_s: 0,
        }
    }
}

/// PUT body: every field optional, merged over the stored settings.
#[derive(Debug, Default, Deserialize)]
pub struct SettingsUpdate {
    pub display_name: Option<String>,
    pub signature_html: Option<String>,
    pub page_size: Option<u32>,
    pub remote_images: Option<String>,
    pub reply_quote: Option<String>,
    pub theme: Option<String>,
    pub mark_read_delay_s: Option<u32>,
}

/// A recent recipient.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recent {
    pub name: String,
    pub email: String,
}

const MAX_RECENT: usize = 100;
const MAX_SIGNATURE_CHARS: usize = 20_000;

async fn load_raw(db: &PgPool, mailbox: &str) -> Result<serde_json::Value, sqlx::Error> {
    let row: Option<(serde_json::Value,)> = sqlx::query_as("SELECT settings FROM webmail_settings WHERE mailbox = $1")
        .bind(mailbox)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.0).filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({})))
}

async fn store_raw(db: &PgPool, mailbox: &str, value: &serde_json::Value) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webmail_settings (mailbox, settings, updated_at) VALUES ($1, $2, NOW()) \
         ON CONFLICT (mailbox) DO UPDATE SET settings = EXCLUDED.settings, updated_at = NOW()",
    )
    .bind(mailbox)
    .bind(value)
    .execute(db)
    .await?;
    Ok(())
}

fn from_raw(raw: &serde_json::Value) -> Settings {
    let mut v = raw.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("_recent");
    }
    serde_json::from_value(v).unwrap_or_default()
}

/// The mailbox's settings (defaults when none are stored).
pub async fn get(db: &PgPool, mailbox: &str) -> Result<Settings, sqlx::Error> {
    Ok(from_raw(&load_raw(db, mailbox).await?))
}

/// Validate and merge an update.
pub fn apply(mut s: Settings, u: SettingsUpdate) -> Result<Settings, WmError> {
    if let Some(name) = u.display_name {
        let name = name.trim().to_owned();
        if name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(WmError::bad_request("Display name must be at most 100 characters on one line"));
        }
        s.display_name = name;
    }
    if let Some(sig) = u.signature_html {
        if sig.chars().count() > MAX_SIGNATURE_CHARS {
            return Err(WmError::bad_request("Signature is too long"));
        }
        s.signature_html = super::sanitize::sanitize_outgoing(&sig);
    }
    if let Some(p) = u.page_size {
        if !(10..=200).contains(&p) {
            return Err(WmError::bad_request("page_size must be between 10 and 200"));
        }
        s.page_size = p;
    }
    if let Some(r) = u.remote_images {
        if !matches!(r.as_str(), "never" | "contacts" | "proxy" | "always") {
            return Err(WmError::bad_request("remote_images must be never, contacts, proxy or always"));
        }
        s.remote_images = r;
    }
    if let Some(r) = u.reply_quote {
        if !matches!(r.as_str(), "top" | "bottom") {
            return Err(WmError::bad_request("reply_quote must be top or bottom"));
        }
        s.reply_quote = r;
    }
    if let Some(t) = u.theme {
        if !matches!(t.as_str(), "system" | "light" | "dark") {
            return Err(WmError::bad_request("theme must be system, light or dark"));
        }
        s.theme = t;
    }
    if let Some(d) = u.mark_read_delay_s {
        if d > 120 {
            return Err(WmError::bad_request("mark_read_delay_s must be at most 120"));
        }
        s.mark_read_delay_s = d;
    }
    Ok(s)
}

/// Apply an update and store it.
pub async fn update(db: &PgPool, mailbox: &str, u: SettingsUpdate) -> Result<Settings, WmError> {
    let mut raw = load_raw(db, mailbox).await?;
    let merged = apply(from_raw(&raw), u)?;
    let recent = raw.get("_recent").cloned();
    raw = serde_json::to_value(&merged).map_err(WmError::internal)?;
    if let (Some(o), Some(r)) = (raw.as_object_mut(), recent) {
        o.insert("_recent".to_owned(), r);
    }
    store_raw(db, mailbox, &raw).await?;
    Ok(merged)
}

/// Recent recipients, newest first.
pub async fn recent(db: &PgPool, mailbox: &str) -> Result<Vec<Recent>, sqlx::Error> {
    let raw = load_raw(db, mailbox).await?;
    Ok(raw.get("_recent").cloned().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default())
}

/// Put recipients at the front of the recent list.
pub async fn remember_recipients(db: &PgPool, mailbox: &str, people: &[Recent]) -> Result<(), sqlx::Error> {
    let mut raw = load_raw(db, mailbox).await?;
    let mut list: Vec<Recent> = raw.get("_recent").cloned().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    for p in people.iter().rev() {
        let email = p.email.trim().to_lowercase();
        if email.is_empty() {
            continue;
        }
        list.retain(|r| r.email != email);
        list.insert(0, Recent { name: p.name.trim().to_owned(), email });
    }
    list.truncate(MAX_RECENT);
    if let Some(o) = raw.as_object_mut() {
        o.insert("_recent".to_owned(), serde_json::to_value(list).unwrap_or_default());
    }
    store_raw(db, mailbox, &raw).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_validates_and_merges() {
        let s = apply(Settings::default(), SettingsUpdate { page_size: Some(100), theme: Some("dark".into()), ..Default::default() }).unwrap();
        assert_eq!(s.page_size, 100);
        assert_eq!(s.theme, "dark");
        assert_eq!(s.remote_images, "proxy");
        assert_eq!(from_raw(&serde_json::json!({"remote_images": "never"})).remote_images, "never", "stored choice kept");
        assert_eq!(from_raw(&serde_json::json!({"_recent": []})).remote_images, "proxy");
        for v in ["never", "contacts", "proxy", "always"] {
            assert!(apply(Settings::default(), SettingsUpdate { remote_images: Some(v.into()), ..Default::default() }).is_ok(), "{v}");
        }
        assert!(apply(Settings::default(), SettingsUpdate { page_size: Some(500), ..Default::default() }).is_err());
        assert!(apply(Settings::default(), SettingsUpdate { remote_images: Some("sometimes".into()), ..Default::default() }).is_err());
        assert!(apply(Settings::default(), SettingsUpdate { display_name: Some("a\r\nBcc: x".into()), ..Default::default() }).is_err());
        let sig = apply(Settings::default(), SettingsUpdate { signature_html: Some("<b>Me</b><script>x()</script>".into()), ..Default::default() }).unwrap();
        assert_eq!(sig.signature_html, "<b>Me</b>");
    }

    #[test]
    fn stored_json_hides_recent() {
        let raw = serde_json::json!({"theme": "light", "_recent": [{"name": "A", "email": "a@x.com"}]});
        let s = from_raw(&raw);
        assert_eq!(s.theme, "light");
        assert_eq!(s.page_size, 50);
        let out = serde_json::to_value(&s).unwrap();
        assert!(out.get("_recent").is_none());
    }
}
