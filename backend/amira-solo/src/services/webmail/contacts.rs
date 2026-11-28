//! Per-mailbox address book (`webmail_contacts`).

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::WmError;

/// Most contacts one mailbox may keep.
pub const MAX_CONTACTS: i64 = 5000;

/// A contact; recent recipients in autocomplete results have `id: null`.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Contact {
    pub id: Option<Uuid>,
    pub name: String,
    pub email: String,
    pub notes: String,
}

/// POST / PUT body.
#[derive(Debug, Deserialize)]
pub struct ContactInput {
    #[serde(default)]
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Validate a contact; returns `(name, email, notes)`.
pub fn validate(input: &ContactInput) -> Result<(String, String, String), WmError> {
    let email = input.email.trim().to_lowercase();
    if !super::compose::is_plain_address(&email) {
        return Err(WmError::bad_request("Invalid email address"));
    }
    let name = input.name.trim().to_owned();
    if name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(WmError::bad_request("Name must be at most 200 characters on one line"));
    }
    let notes = input.notes.clone().unwrap_or_default();
    if notes.chars().count() > 2000 {
        return Err(WmError::bad_request("Notes must be at most 2000 characters"));
    }
    Ok((name, email, notes))
}

fn like_pattern(q: &str) -> String {
    let escaped: String = q
        .chars()
        .flat_map(|c| match c {
            '%' | '_' | '\\' => vec!['\\', c],
            c => vec![c],
        })
        .collect();
    format!("%{escaped}%")
}

/// Contacts of a mailbox, filtered by `q`; with `q`, matching recent
/// recipients that are not contacts follow.
pub async fn list(db: &PgPool, mailbox: &str, q: Option<&str>) -> Result<Vec<Contact>, sqlx::Error> {
    let q = q.map(str::trim).filter(|q| !q.is_empty());
    let mut out: Vec<Contact> = match q {
        Some(q) => {
            sqlx::query_as(
                "SELECT id, name, email, notes FROM webmail_contacts \
                 WHERE mailbox = $1 AND (name ILIKE $2 OR email ILIKE $2) \
                 ORDER BY lower(name), lower(email) LIMIT 50",
            )
            .bind(mailbox)
            .bind(like_pattern(q))
            .fetch_all(db)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT id, name, email, notes FROM webmail_contacts WHERE mailbox = $1 \
                 ORDER BY lower(name), lower(email) LIMIT 5000",
            )
            .bind(mailbox)
            .fetch_all(db)
            .await?
        }
    };
    if let Some(q) = q {
        let ql = q.to_lowercase();
        for r in super::settings::recent(db, mailbox).await? {
            if out.len() >= 60 {
                break;
            }
            if (r.email.contains(&ql) || r.name.to_lowercase().contains(&ql)) && !out.iter().any(|c| c.email.eq_ignore_ascii_case(&r.email)) {
                out.push(Contact { id: None, name: r.name, email: r.email, notes: String::new() });
            }
        }
    }
    Ok(out)
}

fn conflict_or(e: sqlx::Error) -> WmError {
    match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => WmError::conflict("A contact with this address already exists"),
        _ => WmError::from(e),
    }
}

/// Add a contact.
pub async fn create(db: &PgPool, mailbox: &str, input: &ContactInput) -> Result<Contact, WmError> {
    let (name, email, notes) = validate(input)?;
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM webmail_contacts WHERE mailbox = $1")
        .bind(mailbox)
        .fetch_one(db)
        .await?;
    if count.0 >= MAX_CONTACTS {
        return Err(WmError::conflict(format!("At most {MAX_CONTACTS} contacts")));
    }
    sqlx::query_as(
        "INSERT INTO webmail_contacts (mailbox, name, email, notes) VALUES ($1, $2, $3, $4) \
         RETURNING id, name, email, notes",
    )
    .bind(mailbox)
    .bind(name)
    .bind(email)
    .bind(notes)
    .fetch_one(db)
    .await
    .map_err(conflict_or)
}

/// Replace a contact.
pub async fn update(db: &PgPool, mailbox: &str, id: Uuid, input: &ContactInput) -> Result<Contact, WmError> {
    let (name, email, notes) = validate(input)?;
    sqlx::query_as(
        "UPDATE webmail_contacts SET name = $3, email = $4, notes = $5 WHERE id = $1 AND mailbox = $2 \
         RETURNING id, name, email, notes",
    )
    .bind(id)
    .bind(mailbox)
    .bind(name)
    .bind(email)
    .bind(notes)
    .fetch_optional(db)
    .await
    .map_err(conflict_or)?
    .ok_or_else(|| WmError::not_found("Contact not found"))
}

/// Delete a contact.
pub async fn delete(db: &PgPool, mailbox: &str, id: Uuid) -> Result<(), WmError> {
    let r = sqlx::query("DELETE FROM webmail_contacts WHERE id = $1 AND mailbox = $2")
        .bind(id)
        .bind(mailbox)
        .execute(db)
        .await?;
    if r.rows_affected() == 0 {
        return Err(WmError::not_found("Contact not found"));
    }
    Ok(())
}

// ── Import / export ────────────────────────────────────────────────────

/// How an import treats an address that is already a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Duplicates {
    /// Keep the existing contact untouched.
    #[default]
    Skip,
    /// Fill in a missing name, add notes that are not there yet.
    Merge,
    /// Replace name and notes with the imported ones.
    Overwrite,
}

/// An existing contact, as shown next to an import entry.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Existing {
    pub id: Uuid,
    pub name: String,
    pub notes: String,
}

/// An import entry with the matching existing contact, if any.
#[derive(Debug, Clone, Serialize)]
pub struct PreviewEntry {
    pub name: String,
    pub email: String,
    pub notes: String,
    pub existing: Option<Existing>,
}

/// `POST /contacts/import/parse` response.
#[derive(Debug, Clone, Serialize)]
pub struct Preview {
    pub format: super::vcard::Format,
    pub entries: Vec<PreviewEntry>,
    pub skipped: Vec<super::vcard::Skipped>,
    pub total: usize,
}

/// Parse an import file and mark the addresses that already exist.
pub async fn preview(db: &PgPool, mailbox: &str, data: &str, filename: Option<&str>) -> Result<Preview, WmError> {
    let parsed = super::vcard::parse(data, filename).map_err(WmError::bad_request)?;
    let emails: Vec<String> = parsed.entries.iter().map(|e| e.email.clone()).collect();
    let rows: Vec<(String, Uuid, String, String)> = sqlx::query_as(
        "SELECT lower(email), id, name, notes FROM webmail_contacts WHERE mailbox = $1 AND lower(email) = ANY($2)",
    )
    .bind(mailbox)
    .bind(&emails)
    .fetch_all(db)
    .await?;
    let existing: std::collections::HashMap<String, Existing> =
        rows.into_iter().map(|(e, id, name, notes)| (e, Existing { id, name, notes })).collect();
    Ok(Preview {
        format: parsed.format,
        entries: parsed
            .entries
            .into_iter()
            .map(|e| PreviewEntry { existing: existing.get(&e.email).cloned(), name: e.name, email: e.email, notes: e.notes })
            .collect(),
        skipped: parsed.skipped,
        total: parsed.total,
    })
}

/// `POST /contacts/import` result.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ImportResult {
    pub created: usize,
    pub updated: usize,
    pub skipped: usize,
    pub errors: Vec<ImportError>,
}

/// One refused import entry.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ImportError {
    pub email: String,
    pub error: String,
}

/// Notes after a merge: the imported notes are added when they are not
/// already part of the existing ones.
fn merged_notes(existing: &str, imported: &str) -> String {
    let (e, i) = (existing.trim(), imported.trim());
    let out = if i.is_empty() || e.contains(i) {
        e.to_owned()
    } else if e.is_empty() {
        i.to_owned()
    } else {
        format!("{e}\n{i}")
    };
    out.chars().take(2000).collect()
}

/// Import contacts (one transaction). Each entry is validated like a typed
/// contact; the mailbox keeps at most [`MAX_CONTACTS`].
pub async fn import(db: &PgPool, mailbox: &str, entries: &[ContactInput], duplicates: Duplicates) -> Result<ImportResult, WmError> {
    if entries.len() > super::vcard::MAX_IMPORT_ENTRIES {
        return Err(WmError::bad_request(format!("At most {} contacts per import", super::vcard::MAX_IMPORT_ENTRIES)));
    }
    let mut result = ImportResult::default();
    let mut tx = db.begin().await?;
    // One import at a time per mailbox, so the count check holds.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('webmail_contacts:' || $1))")
        .bind(mailbox)
        .execute(&mut *tx)
        .await?;
    let (mut count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM webmail_contacts WHERE mailbox = $1")
        .bind(mailbox)
        .fetch_one(&mut *tx)
        .await?;
    let mut seen = std::collections::HashSet::new();
    for input in entries {
        let (name, email, notes) = match validate(input) {
            Ok(v) => v,
            Err(e) => {
                result.errors.push(ImportError { email: input.email.trim().chars().take(254).collect(), error: e.message });
                continue;
            }
        };
        if !seen.insert(email.clone()) {
            result.skipped += 1;
            continue;
        }
        let existing: Option<(Uuid, String, String)> =
            sqlx::query_as("SELECT id, name, notes FROM webmail_contacts WHERE mailbox = $1 AND lower(email) = $2")
                .bind(mailbox)
                .bind(&email)
                .fetch_optional(&mut *tx)
                .await?;
        match (existing, duplicates) {
            (Some(_), Duplicates::Skip) => result.skipped += 1,
            (Some((id, old_name, old_notes)), mode) => {
                let (new_name, new_notes) = if mode == Duplicates::Overwrite {
                    (if name.is_empty() { old_name.clone() } else { name }, notes)
                } else {
                    (if old_name.trim().is_empty() { name } else { old_name.clone() }, merged_notes(&old_notes, &notes))
                };
                if new_name == old_name && new_notes == old_notes {
                    result.skipped += 1;
                    continue;
                }
                sqlx::query("UPDATE webmail_contacts SET name = $2, notes = $3 WHERE id = $1")
                    .bind(id)
                    .bind(new_name)
                    .bind(new_notes)
                    .execute(&mut *tx)
                    .await?;
                result.updated += 1;
            }
            (None, _) => {
                if count >= MAX_CONTACTS {
                    result.errors.push(ImportError { email, error: format!("At most {MAX_CONTACTS} contacts") });
                    continue;
                }
                sqlx::query("INSERT INTO webmail_contacts (mailbox, name, email, notes) VALUES ($1, $2, $3, $4)")
                    .bind(mailbox)
                    .bind(name)
                    .bind(email)
                    .bind(notes)
                    .execute(&mut *tx)
                    .await?;
                count += 1;
                result.created += 1;
            }
        }
    }
    tx.commit().await?;
    Ok(result)
}

/// Every contact of a mailbox as vCard 3.0.
pub async fn export_vcard(db: &PgPool, mailbox: &str) -> Result<String, sqlx::Error> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT name, email, notes FROM webmail_contacts WHERE mailbox = $1 ORDER BY lower(name), lower(email)",
    )
    .bind(mailbox)
    .fetch_all(db)
    .await?;
    Ok(super::vcard::export(&rows))
}

/// Whether `email` is in the mailbox's address book.
pub async fn is_contact(db: &PgPool, mailbox: &str, email: &str) -> Result<bool, sqlx::Error> {
    let row: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM webmail_contacts WHERE mailbox = $1 AND lower(email) = lower($2) LIMIT 1")
        .bind(mailbox)
        .bind(email)
        .fetch_optional(db)
        .await?;
    Ok(row.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_validation() {
        let ok = validate(&ContactInput { name: " Bob ".into(), email: " Bob@Example.com ".into(), notes: None }).unwrap();
        assert_eq!(ok, ("Bob".to_owned(), "bob@example.com".to_owned(), String::new()));
        assert!(validate(&ContactInput { name: "x".into(), email: "not-an-address".into(), notes: None }).is_err());
        assert!(validate(&ContactInput { name: "a\nb".into(), email: "a@b.co".into(), notes: None }).is_err());
        assert!(validate(&ContactInput { name: "a".into(), email: "a@b.co\r\nBcc: x@y.z".into(), notes: None }).is_err());
    }

    #[test]
    fn merging_notes() {
        assert_eq!(merged_notes("", "b"), "b");
        assert_eq!(merged_notes("a", ""), "a");
        assert_eq!(merged_notes("a\nPhone: 1", "Phone: 1"), "a\nPhone: 1");
        assert_eq!(merged_notes("a", "b"), "a\nb");
        assert_eq!(merged_notes(&"x".repeat(1999), "yy").chars().count(), 2000);
        let d: Duplicates = serde_json::from_str("\"overwrite\"").unwrap();
        assert_eq!(d, Duplicates::Overwrite);
    }

    #[test]
    fn like_escaping() {
        assert_eq!(like_pattern("a%b_c"), "%a\\%b\\_c%");
    }
}
