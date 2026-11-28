//! Gmail-style search queries → IMAP SEARCH criteria.
//!
//! `q` on `GET /messages` is a list of terms separated by spaces:
//!
//! | term | IMAP |
//! |------|------|
//! | `word`, `"exact phrase"` | `TEXT` (headers and body) |
//! | `from:` `to:` `cc:` `bcc:` `subject:` | `FROM` `TO` `CC` `BCC` `SUBJECT` (substring) |
//! | `has:attachment` | `HEADER Content-Type "multipart/mixed"` (heuristic) |
//! | `has:star`, `is:starred` / `is:unread` / `is:read` / `is:answered` / `is:draft` | `FLAGGED` / `UNSEEN` / `SEEN` / `ANSWERED` / `DRAFT` |
//! | `before:` `after:` `on:` (`YYYY-MM-DD` or `YYYY/MM/DD`) | `SENTBEFORE` `SENTSINCE` `SENTON` |
//! | `older_than:` `newer_than:` (`N` + `d` `w` `m` `y`) | `SENTBEFORE` / `SENTSINCE` today minus N |
//! | `larger:` `smaller:` (`N`, `Nk`, `Nm`) | `LARGER` / `SMALLER` (bytes) |
//! | `filename:` | `TEXT` of the name (Dovecot searches MIME part headers with TEXT; matches the name anywhere in the mail too, and misses names only present RFC 2231-encoded) |
//! | `in:<folder>`, `in:anywhere` / `in:all` | folder scope (not an IMAP key) |
//!
//! A leading `-` negates a term (`NOT`); `a OR b` joins two terms (`OR`).
//! Parentheses are ignored. Keys are case-insensitive; values may be
//! `"quoted"` (`\"` and `\\` escape inside quotes). Every value reaches
//! IMAP through [`imap::quote`] (quoted string, or a literal for non-ASCII),
//! never concatenated raw. Unknown `key:` prefixes are plain words.

use chrono::{Months, NaiveDate};
use serde::Serialize;

use super::imap::{self, ImapError, ListFilter};

/// Longest query accepted.
pub const MAX_QUERY_CHARS: usize = 500;
/// Most terms in one query.
pub const MAX_TERMS: usize = 30;

/// Folder scope given by `in:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One folder by name or role (`in:sent`, `in:Projects/2026`).
    Folder(String),
    /// Every folder except Trash and Junk.
    Anywhere,
}

/// A parsed term, as returned to the UI for search chips.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TermInfo {
    pub op: String,
    pub value: String,
    pub negated: bool,
    /// Joined to the previous term with OR.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub or: bool,
}

/// A parsed query.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// IMAP search keys, one per (possibly OR-joined) term.
    pub keys: Vec<String>,
    pub scope: Option<Scope>,
    pub terms: Vec<TermInfo>,
}

/// Query error: names the offending token (422 `invalid`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SearchError(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    negated: bool,
    /// Lowercased key when the token was `key:value` with a known key.
    key: Option<String>,
    value: String,
    quoted: bool,
    /// The token as typed (for error messages).
    raw: String,
}

const KEYS: &[&str] = &[
    "from", "to", "cc", "bcc", "subject", "has", "is", "before", "after", "on", "older_than", "newer_than", "older",
    "newer", "larger", "smaller", "size", "filename", "in",
];

/// Split a query into tokens; `OR` comes back as a token with key `None`,
/// value `OR`, not quoted.
fn tokenize(q: &str) -> Result<Vec<Token>, SearchError> {
    let chars: Vec<char> = q.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == '(' || c == ')' {
            i += 1;
            continue;
        }
        let start = i;
        let mut negated = false;
        if c == '-' && chars.get(i + 1).is_some_and(|n| !n.is_whitespace()) {
            negated = true;
            i += 1;
        }
        // key:
        let mut key = None;
        let mut j = i;
        while j < chars.len() && (chars[j].is_ascii_alphabetic() || chars[j] == '_') {
            j += 1;
        }
        if j > i && chars.get(j) == Some(&':') {
            let k: String = chars[i..j].iter().collect::<String>().to_ascii_lowercase();
            if KEYS.contains(&k.as_str()) {
                key = Some(k);
                i = j + 1;
            }
        }
        let (value, quoted) = if let Some(&q @ ('"' | '\'')) = chars.get(i) {
            i += 1;
            let mut v = String::new();
            let mut closed = false;
            while i < chars.len() {
                match chars[i] {
                    '\\' if chars.get(i + 1).is_some_and(|n| *n == q || *n == '\\') => {
                        v.push(chars[i + 1]);
                        i += 2;
                    }
                    ch if ch == q => {
                        closed = true;
                        i += 1;
                        break;
                    }
                    ch => {
                        v.push(ch);
                        i += 1;
                    }
                }
            }
            let _ = closed; // an unclosed quote runs to the end of the query
            (v, true)
        } else {
            let mut v = String::new();
            while i < chars.len() && !chars[i].is_whitespace() {
                v.push(chars[i]);
                i += 1;
            }
            // `from:bob)` inside optional parentheses.
            while v.ends_with(')') {
                v.pop();
            }
            (v, false)
        };
        let raw: String = chars[start..i.min(chars.len())].iter().collect();
        if key.is_some() && value.is_empty() {
            return Err(SearchError(format!("\"{raw}\" needs a value")));
        }
        if key.is_none() && value.is_empty() {
            continue;
        }
        out.push(Token { negated, key, value, quoted, raw });
    }
    Ok(out)
}

fn imap_date(d: NaiveDate) -> String {
    d.format("%-d-%b-%Y").to_string()
}

fn parse_date(v: &str, raw: &str) -> Result<NaiveDate, SearchError> {
    NaiveDate::parse_from_str(v, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(v, "%Y/%m/%d"))
        .map_err(|_| SearchError(format!("\"{raw}\": use a date like 2026-03-31")))
}

fn parse_relative(v: &str, raw: &str, today: NaiveDate) -> Result<NaiveDate, SearchError> {
    let bad = || SearchError(format!("\"{raw}\": use a number and d, w, m or y (like 7d)"));
    let v = v.to_ascii_lowercase();
    let (at, unit) = v.char_indices().last().ok_or_else(bad)?;
    let n: u32 = v[..at].parse().map_err(|_| bad())?;
    if n > 100 * 366 {
        return Err(bad());
    }
    let d = match unit {
        'd' => today.checked_sub_days(chrono::Days::new(u64::from(n))),
        'w' => today.checked_sub_days(chrono::Days::new(u64::from(n) * 7)),
        'm' => today.checked_sub_months(Months::new(n)),
        'y' => n.checked_mul(12).and_then(|m| today.checked_sub_months(Months::new(m))),
        _ => return Err(bad()),
    };
    d.ok_or_else(bad)
}

/// `N`, `Nk`, `Nkb`, `Nm`, `Nmb` → bytes.
fn parse_size(v: &str, raw: &str) -> Result<u64, SearchError> {
    let bad = || SearchError(format!("\"{raw}\": use a size like 500k or 2m"));
    let v = v.to_ascii_lowercase();
    let (num, mult) = if let Some(n) = v.strip_suffix("kb").or_else(|| v.strip_suffix('k')) {
        (n, 1024)
    } else if let Some(n) = v.strip_suffix("mb").or_else(|| v.strip_suffix('m')) {
        (n, 1024 * 1024)
    } else if let Some(n) = v.strip_suffix('b') {
        (n, 1)
    } else {
        (v.as_str(), 1)
    };
    let n: u64 = num.parse().map_err(|_| bad())?;
    let bytes = n.checked_mul(mult).filter(|b| *b <= u64::from(u32::MAX)).ok_or_else(bad)?;
    Ok(bytes)
}

fn q(v: &str, raw: &str) -> Result<String, SearchError> {
    if v.chars().count() > 200 {
        return Err(SearchError(format!("\"{raw}\" is too long")));
    }
    imap::quote(v).map_err(|_| SearchError(format!("\"{raw}\" contains a line break")))
}

/// IMAP key for one token (without negation), plus its chip.
fn token_key(t: &Token, today: NaiveDate) -> Result<(String, &'static str), SearchError> {
    let raw = t.raw.as_str();
    let v = t.value.as_str();
    let invalid = |what: &str| SearchError(format!("\"{raw}\": {what}"));
    Ok(match t.key.as_deref() {
        None => (format!("TEXT {}", q(v, raw)?), "text"),
        Some("from") => (format!("FROM {}", q(v, raw)?), "from"),
        Some("to") => (format!("TO {}", q(v, raw)?), "to"),
        Some("cc") => (format!("CC {}", q(v, raw)?), "cc"),
        Some("bcc") => (format!("BCC {}", q(v, raw)?), "bcc"),
        Some("subject") => (format!("SUBJECT {}", q(v, raw)?), "subject"),
        Some("filename") => (format!("TEXT {}", q(v, raw)?), "filename"),
        Some("has") => match v.to_ascii_lowercase().as_str() {
            "attachment" | "attachments" => ("HEADER Content-Type \"multipart/mixed\"".to_owned(), "has"),
            "star" | "stars" | "flag" => ("FLAGGED".to_owned(), "has"),
            _ => return Err(invalid("use has:attachment or has:star")),
        },
        Some("is") => match v.to_ascii_lowercase().as_str() {
            "unread" => ("UNSEEN".to_owned(), "is"),
            "read" => ("SEEN".to_owned(), "is"),
            "starred" | "flagged" | "important" => ("FLAGGED".to_owned(), "is"),
            "answered" | "replied" => ("ANSWERED".to_owned(), "is"),
            "draft" => ("DRAFT".to_owned(), "is"),
            _ => return Err(invalid("use is:unread, is:read, is:starred, is:answered or is:draft")),
        },
        Some("before") => (format!("SENTBEFORE {}", imap_date(parse_date(v, raw)?)), "before"),
        Some("after") => (format!("SENTSINCE {}", imap_date(parse_date(v, raw)?)), "after"),
        Some("on") => (format!("SENTON {}", imap_date(parse_date(v, raw)?)), "on"),
        Some("older_than" | "older") => (format!("SENTBEFORE {}", imap_date(parse_relative(v, raw, today)?)), "older_than"),
        Some("newer_than" | "newer") => (format!("SENTSINCE {}", imap_date(parse_relative(v, raw, today)?)), "newer_than"),
        Some("larger" | "size") => (format!("LARGER {}", parse_size(v, raw)?), "larger"),
        Some("smaller") => (format!("SMALLER {}", parse_size(v, raw)?), "smaller"),
        Some(other) => return Err(SearchError(format!("\"{raw}\": {other}: cannot be used here"))),
    })
}

/// Parse `q`. `today` anchors `older_than:` / `newer_than:`.
pub fn parse(input: &str, today: NaiveDate) -> Result<Query, SearchError> {
    let input = input.trim();
    if input.chars().count() > MAX_QUERY_CHARS {
        return Err(SearchError("The search is too long".to_owned()));
    }
    if input.contains(['\r', '\n', '\0']) {
        return Err(SearchError("The search contains a line break".to_owned()));
    }
    let tokens = tokenize(input)?;
    let mut query = Query::default();
    let mut pending_or = false;
    let mut count = 0;
    for (idx, t) in tokens.iter().enumerate() {
        if t.key.is_none() && !t.quoted && !t.negated && t.value == "OR" {
            if query.keys.is_empty() || pending_or || idx + 1 == tokens.len() {
                return Err(SearchError("OR needs a search term on both sides".to_owned()));
            }
            pending_or = true;
            continue;
        }
        if t.key.as_deref() == Some("in") {
            if t.negated || pending_or {
                return Err(SearchError(format!("\"{}\": in: cannot be negated or joined with OR", t.raw)));
            }
            if query.scope.is_some() {
                return Err(SearchError(format!("\"{}\": only one in: per search", t.raw)));
            }
            let v = t.value.trim();
            imap::validate_folder_path(v).map_err(|_| SearchError(format!("\"{}\": invalid folder", t.raw)))?;
            query.scope = Some(if v.eq_ignore_ascii_case("anywhere") || v.eq_ignore_ascii_case("all") {
                Scope::Anywhere
            } else {
                Scope::Folder(v.to_owned())
            });
            query.terms.push(TermInfo { op: "in".into(), value: v.to_owned(), negated: false, or: false });
            continue;
        }
        count += 1;
        if count > MAX_TERMS {
            return Err(SearchError(format!("At most {MAX_TERMS} search terms")));
        }
        let (key, op) = token_key(t, today)?;
        let key = if t.negated { format!("NOT ({key})") } else { key };
        if pending_or {
            let prev = query.keys.pop().unwrap_or_default();
            query.keys.push(format!("OR ({prev}) ({key})"));
        } else {
            query.keys.push(key);
        }
        query.terms.push(TermInfo { op: op.to_owned(), value: t.value.clone(), negated: t.negated, or: pending_or });
        pending_or = false;
    }
    Ok(query)
}

impl Query {
    /// Full IMAP criteria: not deleted, the list filter, then every key.
    #[must_use]
    pub fn criteria(&self, filter: Option<ListFilter>) -> String {
        let mut parts = vec!["NOT DELETED".to_owned()];
        match filter {
            Some(ListFilter::Unread) => parts.push("UNSEEN".to_owned()),
            Some(ListFilter::Flagged) => parts.push("FLAGGED".to_owned()),
            // Dovecot has no attachment search key without attachment
            // detection; multipart/mixed catches the usual case.
            Some(ListFilter::Attachments) => parts.push("HEADER Content-Type \"multipart/mixed\"".to_owned()),
            None => {}
        }
        parts.extend(self.keys.iter().cloned());
        parts.join(" ")
    }
}

/// Criteria for `q` + `filter` (folder scope ignored).
pub fn criteria_for(q: Option<&str>, filter: Option<ListFilter>) -> Result<String, ImapError> {
    let query = match q {
        Some(q) => parse(q, chrono::Utc::now().date_naive()).map_err(|e| ImapError::Bad(e.0))?,
        None => Query::default(),
    };
    Ok(query.criteria(filter))
}

/// Role named by `in:` (`in:sent`, `in:spam`), if any.
#[must_use]
pub fn scope_role(name: &str) -> Option<imap::Role> {
    match name.to_ascii_lowercase().as_str() {
        "inbox" => Some("inbox"),
        "sent" => Some("sent"),
        "drafts" | "draft" => Some("drafts"),
        "trash" | "bin" => Some("trash"),
        "spam" | "junk" => Some("junk"),
        "archive" => Some("archive"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 10, 9).unwrap()
    }

    fn keys(q: &str) -> Vec<String> {
        parse(q, today()).unwrap_or_else(|e| panic!("{q}: {e}")).keys
    }

    fn err(q: &str) -> String {
        parse(q, today()).expect_err(q).0
    }

    #[test]
    fn plain_words_and_phrases_search_text() {
        assert_eq!(keys("invoice"), vec!["TEXT \"invoice\""]);
        assert_eq!(keys("  invoice   march "), vec!["TEXT \"invoice\"", "TEXT \"march\""]);
        assert_eq!(keys("\"exact phrase here\""), vec!["TEXT \"exact phrase here\""]);
        assert!(keys("").is_empty());
        // Unknown keys and URLs are plain words.
        assert_eq!(keys("foo:bar"), vec!["TEXT \"foo:bar\""]);
        assert_eq!(keys("https://x.example/a"), vec!["TEXT \"https://x.example/a\""]);
    }

    #[test]
    fn header_operators_and_quoting() {
        assert_eq!(keys("from:bob"), vec!["FROM \"bob\""]);
        assert_eq!(keys("FROM:Bob To:alice cc:c BCC:d Subject:hi"), vec![
            "FROM \"Bob\"", "TO \"alice\"", "CC \"c\"", "BCC \"d\"", "SUBJECT \"hi\""
        ]);
        assert_eq!(keys("subject:\"quarterly report\""), vec!["SUBJECT \"quarterly report\""]);
        assert_eq!(keys("from:\"Ann \\\"The\\\" Lee\""), vec!["FROM \"Ann \\\"The\\\" Lee\""]);
        // Unclosed quote runs to the end.
        assert_eq!(keys("subject:\"half open"), vec!["SUBJECT \"half open\""]);
        assert!(err("from:").contains("from:"));
        assert!(err("subject:\"\"").contains("needs a value"));
    }

    #[test]
    fn injection_attempts_stay_inside_one_quoted_string() {
        // `from:"a\") ALL ("` → the value is `a") ALL (` and is escaped.
        let k = keys(r#"from:"a\") ALL (""#);
        assert_eq!(k, vec![r#"FROM "a\") ALL (""#]);
        let k = keys(r#"from:a") ALL ("#);
        assert_eq!(k, vec![r#"FROM "a\"""#, r#"TEXT "ALL""#]);
        for key in &k {
            // Every quote inside a value is escaped.
            let inner = key.split_once(' ').unwrap().1;
            assert!(inner.starts_with('"') && inner.ends_with('"'), "{key}");
            let body = &inner[1..inner.len() - 1];
            assert!(!body.replace("\\\"", "").contains('"'), "{key}");
        }
        assert!(parse("a\r\nA LOGOUT", today()).is_err());
        assert!(parse("from:x\0", today()).is_err());
        assert!(parse(&"x".repeat(600), today()).is_err());
        assert!(parse(&format!("from:{}", "x".repeat(201)), today()).is_err());
    }

    #[test]
    fn unicode_values_become_literals() {
        assert_eq!(keys("subject:Grüße"), vec!["SUBJECT {7+}\r\nGrüße"]);
        assert_eq!(keys("ສະບາຍດີ"), vec![format!("TEXT {{{}+}}\r\nສະບາຍດີ", "ສະບາຍດີ".len())]);
    }

    #[test]
    fn flags_and_has() {
        assert_eq!(keys("is:unread is:READ is:starred has:star is:answered is:draft"), vec![
            "UNSEEN", "SEEN", "FLAGGED", "FLAGGED", "ANSWERED", "DRAFT"
        ]);
        assert_eq!(keys("has:attachment"), vec!["HEADER Content-Type \"multipart/mixed\""]);
        assert!(err("is:bogus").contains("is:bogus"));
        assert!(err("has:pdf").contains("has:pdf"));
    }

    #[test]
    fn dates_absolute_and_relative() {
        assert_eq!(keys("before:2026-03-31"), vec!["SENTBEFORE 31-Mar-2026"]);
        assert_eq!(keys("after:2026/01/05"), vec!["SENTSINCE 5-Jan-2026"]);
        assert_eq!(keys("on:2025-12-25"), vec!["SENTON 25-Dec-2025"]);
        assert_eq!(keys("older_than:7d"), vec!["SENTBEFORE 2-Oct-2026"]);
        assert_eq!(keys("newer_than:2w"), vec!["SENTSINCE 25-Sep-2026"]);
        assert_eq!(keys("newer_than:1m"), vec!["SENTSINCE 9-Sep-2026"]);
        assert_eq!(keys("older_than:1Y"), vec!["SENTBEFORE 9-Oct-2025"]);
        assert!(err("before:yesterday").contains("before:yesterday"));
        assert!(err("before:2026-13-01").contains("before:2026-13-01"));
        assert!(err("older_than:7x").contains("older_than:7x"));
        assert!(err("older_than:d").contains("older_than:d"));
        assert!(err("older_than:7ສ").contains("older_than:7ສ"), "multibyte unit must not panic");
    }

    #[test]
    fn sizes() {
        assert_eq!(keys("larger:500k"), vec!["LARGER 512000"]);
        assert_eq!(keys("smaller:2M"), vec!["SMALLER 2097152"]);
        assert_eq!(keys("larger:1000"), vec!["LARGER 1000"]);
        assert_eq!(keys("larger:3mb"), vec!["LARGER 3145728"]);
        assert!(err("larger:big").contains("larger:big"));
        assert!(err("larger:99999999m").contains("larger:"));
        assert!(err("smaller:-5").contains("smaller:-5"));
    }

    #[test]
    fn negation_and_or() {
        assert_eq!(keys("-from:spam"), vec!["NOT (FROM \"spam\")"]);
        assert_eq!(keys("-newsletter"), vec!["NOT (TEXT \"newsletter\")"]);
        assert_eq!(keys("-is:unread"), vec!["NOT (UNSEEN)"]);
        assert_eq!(keys("from:a OR from:b"), vec!["OR (FROM \"a\") (FROM \"b\")"]);
        assert_eq!(keys("(from:a OR from:b) is:unread"), vec!["OR (FROM \"a\") (FROM \"b\")", "UNSEEN"]);
        assert_eq!(keys("x OR y OR z"), vec!["OR (OR (TEXT \"x\") (TEXT \"y\")) (TEXT \"z\")"]);
        assert_eq!(keys("from:a OR -is:read"), vec!["OR (FROM \"a\") (NOT (SEEN))"]);
        // Lowercase "or" and a lone "-" are words.
        assert_eq!(keys("this or that"), vec!["TEXT \"this\"", "TEXT \"or\"", "TEXT \"that\""]);
        assert_eq!(keys("a - b"), vec!["TEXT \"a\"", "TEXT \"-\"", "TEXT \"b\""]);
        assert!(err("OR from:a").contains("OR"));
        assert!(err("from:a OR").contains("OR"));
        assert!(err("a OR OR b").contains("OR"));
    }

    #[test]
    fn folder_scope() {
        let p = parse("in:sent from:bob", today()).unwrap();
        assert_eq!(p.scope, Some(Scope::Folder("sent".into())));
        assert_eq!(p.keys, vec!["FROM \"bob\""]);
        assert_eq!(parse("in:anywhere x", today()).unwrap().scope, Some(Scope::Anywhere));
        assert_eq!(parse("IN:All x", today()).unwrap().scope, Some(Scope::Anywhere));
        assert_eq!(parse("in:\"Work Stuff\"", today()).unwrap().scope, Some(Scope::Folder("Work Stuff".into())));
        assert_eq!(parse("in:'My Folder' x", today()).unwrap().scope, Some(Scope::Folder("My Folder".into())));
        assert_eq!(parse("in:Projects/2026 x", today()).unwrap().scope, Some(Scope::Folder("Projects/2026".into())));
        assert_eq!(parse("in:Projects.2026", today()).unwrap().scope, Some(Scope::Folder("Projects.2026".into())));
        assert_eq!(keys("subject:'it''s'"), vec!["SUBJECT \"it\"", "TEXT \"s\""], "single quotes close on the next quote");
        assert_eq!(keys("don't"), vec!["TEXT \"don't\""]);
        assert!(err("-in:sent").contains("in:"));
        assert!(err("in:a in:b").contains("only one"));
        assert!(err("x OR in:sent").contains("in:"));
        assert_eq!(scope_role("Spam"), Some("junk"));
        assert_eq!(scope_role("Projects"), None);
    }

    #[test]
    fn terms_for_chips_and_full_criteria() {
        let p = parse("from:a OR from:b -is:unread \"big deal\" in:inbox", today()).unwrap();
        let ops: Vec<(&str, &str, bool, bool)> = p.terms.iter().map(|t| (t.op.as_str(), t.value.as_str(), t.negated, t.or)).collect();
        assert_eq!(ops, vec![
            ("from", "a", false, false),
            ("from", "b", false, true),
            ("is", "unread", true, false),
            ("text", "big deal", false, false),
            ("in", "inbox", false, false),
        ]);
        assert_eq!(
            p.criteria(Some(ListFilter::Flagged)),
            "NOT DELETED FLAGGED OR (FROM \"a\") (FROM \"b\") NOT (UNSEEN) TEXT \"big deal\""
        );
        assert_eq!(criteria_for(None, None).unwrap(), "NOT DELETED");
        assert_eq!(serde_json::to_value(&p.terms[0]).unwrap(), serde_json::json!({"op": "from", "value": "a", "negated": false}));
        assert_eq!(serde_json::to_value(&p.terms[1]).unwrap()["or"], true);
    }

    #[test]
    fn filename_is_a_text_search() {
        assert_eq!(keys("filename:report.pdf"), vec!["TEXT \"report.pdf\""]);
        assert_eq!(parse("filename:x", today()).unwrap().terms[0].op, "filename");
    }
}
