//! One-time import of Roundcube's address books and identities into Amira
//! Webmail (Solo 1.11 removes Roundcube; ported from Amira Pro 1.14).
//!
//! Roundcube (installer/solo/lib/roundcube.sh up to Solo 1.10) kept
//! everything in the SQLite file `/opt/amira-solo/webmail/db/roundcube.db`.
//! The upgrade step (`installer/solo/lib/webmail.sh::webmail_retire_roundcube`)
//! runs `amira-solo webmail-import-roundcube` as `amira` on a copy of that
//! file BEFORE it deletes Roundcube, and only deletes it when the import
//! succeeded.
//!
//! - Contacts: every non-deleted contact of every Roundcube user whose
//!   mailbox still exists becomes an Amira contact (its vCard is parsed with
//!   [`super::vcard`], else the name/email columns are used). Existing Amira
//!   contacts are merged, never replaced (fill a missing name, add notes), so
//!   a second run changes nothing.
//! - Identities: the mailbox's own identity gives the webmail display name
//!   and signature when the Amira settings have none yet.
//! - Mailboxes that no longer exist are skipped and listed.
//!
//! The SQLite file is read with the `sqlite3` command-line tool in read-only
//! JSON mode (Roundcube's installer needed it, so it is there wherever the
//! database is); the panel itself has no SQLite driver.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::contacts::{self, ContactInput, Duplicates};
use super::settings::{self, SettingsUpdate};

/// Default location of Roundcube's database on a Solo server.
pub const DEFAULT_DB: &str = "/opt/amira-solo/webmail/db/roundcube.db";
/// `panel_settings` key set after a successful import.
pub const DONE_FLAG: &str = "webmail_roundcube_imported_at";

/// What the import did (or would do, with `dry_run`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub dry_run: bool,
    /// Roundcube users (mailboxes that ever logged in).
    pub roundcube_users: usize,
    pub mailboxes_imported: usize,
    /// Roundcube users without a mailbox on this server any more.
    pub missing_mailboxes: Vec<String>,
    pub contacts_read: usize,
    pub contacts_created: usize,
    pub contacts_updated: usize,
    pub contacts_unchanged: usize,
    /// Entries without a usable address.
    pub contacts_invalid: usize,
    pub identities_applied: usize,
}

#[derive(Debug, Deserialize)]
struct RcContact {
    username: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    firstname: Option<String>,
    #[serde(default)]
    surname: Option<String>,
    #[serde(default)]
    vcard: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RcIdentity {
    username: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    html_signature: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RcUser {
    username: String,
}

const SQL_USERS: &str = "SELECT username FROM users ORDER BY user_id";
const SQL_CONTACTS: &str = "SELECT u.username AS username, c.name AS name, c.email AS email, \
     c.firstname AS firstname, c.surname AS surname, c.vcard AS vcard \
     FROM contacts c JOIN users u ON u.user_id = c.user_id WHERE c.del = 0 ORDER BY c.contact_id";
const SQL_IDENTITIES: &str = "SELECT u.username AS username, i.name AS name, i.email AS email, \
     i.signature AS signature, i.html_signature AS html_signature \
     FROM identities i JOIN users u ON u.user_id = i.user_id WHERE i.del = 0 \
     ORDER BY i.standard DESC, i.identity_id";

/// Run one query against the SQLite file, read-only, as JSON rows.
async fn sqlite_rows<T: serde::de::DeserializeOwned>(db: &Path, sql: &str) -> Result<Vec<T>, String> {
    let out = tokio::process::Command::new("sqlite3")
        .arg("-readonly")
        .arg("-bail")
        .arg("-json")
        .arg(db)
        .arg(sql)
        .output()
        .await
        .map_err(|e| format!("cannot run sqlite3 (apt-get install sqlite3): {e}"))?;
    if !out.status.success() {
        return Err(format!("sqlite3 failed on {}: {}", db.display(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // No rows → no output at all (not `[]`).
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&text).map_err(|e| format!("unexpected sqlite3 output: {e}"))
}

/// Entries of one Roundcube contact: its vCard when it has one, else the
/// columns (`email` may list several addresses, comma-separated).
fn contact_entries(c: &RcContact) -> Vec<ContactInput> {
    if let Some(v) = c.vcard.as_deref().filter(|v| !v.trim().is_empty()) {
        if let Ok(p) = super::vcard::parse(v, Some("roundcube.vcf")) {
            if !p.entries.is_empty() {
                return p.entries.into_iter().map(|e| ContactInput { name: e.name, email: e.email, notes: Some(e.notes) }).collect();
            }
        }
    }
    let name = match c.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => n.to_owned(),
        None => [c.firstname.as_deref(), c.surname.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
    };
    c.email
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| ContactInput { name: name.clone(), email: e.to_owned(), notes: None })
        .collect()
}

/// Plain-text signature as HTML.
fn text_signature_html(s: &str) -> String {
    let escaped = s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    escaped.replace("\r\n", "\n").trim_end().replace('\n', "<br>")
}

/// When the import already ran (the flag's value), if it did.
pub async fn already_imported(db: &PgPool) -> Result<Option<String>, sqlx::Error> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM panel_settings WHERE key = $1")
        .bind(DONE_FLAG)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.0))
}

async fn mailbox_exists(db: &PgPool, mailbox: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM email_accounts WHERE lower(email) = $1 LIMIT 1")
        .bind(mailbox)
        .fetch_optional(db)
        .await?;
    Ok(row.is_some())
}

/// Import Roundcube's address books and identities from `sqlite_db`.
///
/// Errors are readable sentences (the upgrade prints them).
pub async fn import(db: &PgPool, sqlite_db: &Path, dry_run: bool) -> Result<Report, String> {
    let dbe = |e: sqlx::Error| format!("panel database: {e}");
    if !sqlite_db.is_file() {
        return Err(format!("{} not found", sqlite_db.display()));
    }
    let (ready,): (bool,) = sqlx::query_as(
        "SELECT to_regclass('public.webmail_contacts') IS NOT NULL AND to_regclass('public.webmail_settings') IS NOT NULL",
    )
    .fetch_one(db)
    .await
    .map_err(dbe)?;
    if !ready {
        return Err("the panel database has no webmail tables yet (migration 20261021000010) — run the database migrations first".to_owned());
    }
    let users: Vec<RcUser> = sqlite_rows(sqlite_db, SQL_USERS).await?;
    let rc_contacts: Vec<RcContact> = sqlite_rows(sqlite_db, SQL_CONTACTS).await?;
    let identities: Vec<RcIdentity> = sqlite_rows(sqlite_db, SQL_IDENTITIES).await?;

    let mut report = Report { dry_run, roundcube_users: users.len(), ..Default::default() };
    // mailbox → contact entries, in Roundcube's order.
    let mut books: BTreeMap<String, Vec<ContactInput>> = BTreeMap::new();
    for c in &rc_contacts {
        report.contacts_read += 1;
        let Some(mailbox) = super::normalize_mailbox(&c.username) else { continue };
        let entries = contact_entries(c);
        if entries.is_empty() {
            report.contacts_invalid += 1;
        }
        books.entry(mailbox).or_default().extend(entries);
    }
    let mut mailboxes: Vec<String> = users.iter().filter_map(|u| super::normalize_mailbox(&u.username)).collect();
    mailboxes.sort();
    mailboxes.dedup();

    for mailbox in &mailboxes {
        if !mailbox_exists(db, mailbox).await.map_err(dbe)? {
            tracing::info!(mailbox, "Roundcube user has no mailbox any more, skipped");
            report.missing_mailboxes.push(mailbox.clone());
            continue;
        }
        let mut touched = false;
        if let Some(entries) = books.get(mailbox).filter(|e| !e.is_empty()) {
            touched = true;
            if dry_run {
                let mut seen = std::collections::HashSet::new();
                for e in entries {
                    let Ok((_, email, _)) = contacts::validate(e) else {
                        report.contacts_invalid += 1;
                        continue;
                    };
                    if !seen.insert(email.clone()) {
                        continue;
                    }
                    if contacts::is_contact(db, mailbox, &email).await.map_err(dbe)? {
                        report.contacts_unchanged += 1;
                    } else {
                        report.contacts_created += 1;
                    }
                }
            } else {
                let r = contacts::import(db, mailbox, entries, Duplicates::Merge)
                    .await
                    .map_err(|e| format!("{mailbox}: {}", e.message))?;
                report.contacts_created += r.created;
                report.contacts_updated += r.updated;
                report.contacts_unchanged += r.skipped;
                report.contacts_invalid += r.errors.len();
                for e in &r.errors {
                    tracing::warn!(mailbox, email = %e.email, error = %e.error, "Roundcube contact not imported");
                }
            }
        }
        // The mailbox's own identity, else its default one.
        let own = identities
            .iter()
            .filter(|i| super::normalize_mailbox(&i.username).as_deref() == Some(mailbox.as_str()))
            .max_by_key(|i| i.email.as_deref().map(str::trim).is_some_and(|e| e.eq_ignore_ascii_case(mailbox)));
        if let Some(id) = own {
            let current = settings::get(db, mailbox).await.map_err(dbe)?;
            let name = id.name.as_deref().map(str::trim).unwrap_or("");
            let sig = id.signature.as_deref().map(str::trim).unwrap_or("");
            let mut update = SettingsUpdate::default();
            if current.display_name.is_empty() && !name.is_empty() {
                update.display_name = Some(name.to_owned());
            }
            if current.signature_html.is_empty() && !sig.is_empty() {
                update.signature_html = Some(if id.html_signature == Some(1) { sig.to_owned() } else { text_signature_html(sig) });
            }
            if update.display_name.is_some() || update.signature_html.is_some() {
                touched = true;
                if dry_run {
                    report.identities_applied += 1;
                } else {
                    match settings::update(db, mailbox, update).await {
                        Ok(_) => report.identities_applied += 1,
                        Err(e) => tracing::warn!(mailbox, error = %e.message, "Roundcube identity not imported"),
                    }
                }
            }
        }
        if touched {
            report.mailboxes_imported += 1;
        }
    }
    // Contacts of Roundcube users that are not in `users` cannot exist (FK);
    // contacts of skipped mailboxes are simply not imported.

    if !dry_run {
        let value = serde_json::json!({
            "at": chrono::Utc::now().to_rfc3339(),
            "mailboxes": report.mailboxes_imported,
            "contacts_created": report.contacts_created,
            "contacts_updated": report.contacts_updated,
            "identities": report.identities_applied,
        });
        sqlx::query(
            "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'webmail', NOW()) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(DONE_FLAG)
        .bind(value.to_string())
        .execute(db)
        .await
        .map_err(dbe)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rc(name: &str, email: &str, vcard: &str) -> RcContact {
        RcContact {
            username: "alice@example.com".into(),
            name: Some(name.into()),
            email: Some(email.into()),
            firstname: Some("Ali".into()),
            surname: Some("Ce".into()),
            vcard: Some(vcard.into()),
        }
    }

    #[test]
    fn contact_from_vcard_or_columns() {
        let v = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:ແກ້ວ;ສົມ;;;\r\nFN:ສົມ ແກ້ວ\r\nEMAIL;TYPE=home:som@example.la\r\nEMAIL;TYPE=work:som@work.la\r\nEND:VCARD";
        let e = contact_entries(&rc("ignored", "ignored@example.com", v));
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].name, "ສົມ ແກ້ວ");
        assert_eq!(e[1].email, "som@work.la");
        // No vCard: columns, comma-separated addresses.
        let e = contact_entries(&rc("Bob", "bob@example.com, bob2@example.com", ""));
        assert_eq!(e.iter().map(|c| c.email.as_str()).collect::<Vec<_>>(), ["bob@example.com", "bob2@example.com"]);
        assert_eq!(e[0].name, "Bob");
        let e = contact_entries(&rc("", "x@example.com", ""));
        assert_eq!(e[0].name, "Ali Ce");
        assert!(contact_entries(&rc("No mail", "", "")).is_empty());
    }

    #[test]
    fn sqlite_json_rows_shape() {
        let rows: Vec<RcIdentity> = serde_json::from_str(
            r#"[{"username":"a@b.co","name":"A","email":"a@b.co","signature":"--\nA","html_signature":0},
                {"username":"a@b.co","name":null,"email":null,"signature":null,"html_signature":null}]"#,
        )
        .unwrap();
        assert_eq!(rows[0].html_signature, Some(0));
        assert!(rows[1].name.is_none());
    }

    #[test]
    fn text_signature_is_escaped() {
        assert_eq!(text_signature_html("Me <me@x.y>\r\nCEO & co\n"), "Me &lt;me@x.y&gt;<br>CEO &amp; co");
    }
}
