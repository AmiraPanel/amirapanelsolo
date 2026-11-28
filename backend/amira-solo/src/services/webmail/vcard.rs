//! Contacts import (vCard 2.1/3.0/4.0, CSV from Google / Outlook /
//! Thunderbird / plain `name,email`) and vCard 3.0 export.
//!
//! Parsing is pure and bounded: at most [`MAX_IMPORT_BYTES`] of text and
//! [`MAX_IMPORT_ENTRIES`] cards or rows. The address book stores one address
//! per contact, so a card with several addresses becomes one entry per
//! address (same name and notes); phone numbers, organisation and title go
//! into the notes. Entries are validated with the same rules as a contact
//! typed in the UI ([`super::contacts::validate`]).

use serde::Serialize;

use super::contacts::{self, ContactInput};

/// Largest import text.
pub const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;
/// Most cards / rows in one import.
pub const MAX_IMPORT_ENTRIES: usize = 5000;
const MAX_NOTES_CHARS: usize = 2000;

/// File format of an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Vcard,
    Csv,
}

/// One contact read from a file (validated, email lowercased).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Parsed {
    pub name: String,
    pub email: String,
    pub notes: String,
}

/// A card or row that produced no contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// 1-based card / data-row number.
    pub entry: usize,
    pub reason: String,
}

/// Result of [`parse`].
#[derive(Debug, Clone, Serialize)]
pub struct ParseResult {
    pub format: Format,
    pub entries: Vec<Parsed>,
    pub skipped: Vec<Skipped>,
    /// Cards or data rows seen.
    pub total: usize,
}

/// A raw person before it is split per address.
#[derive(Debug, Default)]
struct Person {
    name: String,
    emails: Vec<String>,
    phones: Vec<String>,
    org: String,
    title: String,
    note: String,
}

impl Person {
    fn notes(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.note.trim().is_empty() {
            parts.push(self.note.trim().to_owned());
        }
        if !self.phones.is_empty() {
            parts.push(format!("Phone: {}", self.phones.join(", ")));
        }
        if !self.org.trim().is_empty() {
            parts.push(format!("Organization: {}", self.org.trim()));
        }
        if !self.title.trim().is_empty() {
            parts.push(format!("Title: {}", self.title.trim()));
        }
        let s = parts.join("\n");
        if s.chars().count() > MAX_NOTES_CHARS { s.chars().take(MAX_NOTES_CHARS).collect() } else { s }
    }
}

/// Parse an import. The format comes from the file name, else the content.
pub fn parse(data: &str, filename: Option<&str>) -> Result<ParseResult, String> {
    if data.len() > MAX_IMPORT_BYTES {
        return Err(format!("The file is larger than {} MB", MAX_IMPORT_BYTES / (1024 * 1024)));
    }
    let data = data.strip_prefix('\u{feff}').unwrap_or(data);
    let ext = filename.and_then(|f| f.rsplit_once('.')).map(|(_, e)| e.to_ascii_lowercase());
    let looks_vcard = data.trim_start().get(..11).is_some_and(|p| p.eq_ignore_ascii_case("BEGIN:VCARD"));
    let format = match ext.as_deref() {
        Some("vcf" | "vcard") => Format::Vcard,
        Some("csv" | "txt") if !looks_vcard => Format::Csv,
        _ if looks_vcard => Format::Vcard,
        _ => Format::Csv,
    };
    let people = match format {
        Format::Vcard => parse_vcards(data)?,
        Format::Csv => parse_csv(data)?,
    };
    let total = people.len();
    let mut entries: Vec<Parsed> = Vec::new();
    let mut skipped = Vec::new();
    for (i, p) in people.into_iter().enumerate() {
        let n = i + 1;
        let p = match p {
            Ok(p) => p,
            Err(reason) => {
                skipped.push(Skipped { entry: n, reason });
                continue;
            }
        };
        if p.emails.is_empty() {
            let who = if p.name.trim().is_empty() { String::new() } else { format!(" ({})", p.name.trim()) };
            skipped.push(Skipped { entry: n, reason: format!("no email address{who}") });
            continue;
        }
        let notes = p.notes();
        for email in &p.emails {
            let input = ContactInput { name: p.name.clone(), email: email.clone(), notes: Some(notes.clone()) };
            match contacts::validate(&input) {
                Ok((name, email, notes)) => {
                    // The same address twice in one file: keep the first,
                    // fill its gaps from the later one.
                    if let Some(e) = entries.iter_mut().find(|e| e.email == email) {
                        if e.name.is_empty() {
                            e.name = name;
                        }
                        if e.notes.is_empty() {
                            e.notes = notes;
                        }
                        continue;
                    }
                    entries.push(Parsed { name, email, notes });
                }
                Err(e) => skipped.push(Skipped { entry: n, reason: format!("{}: {}", email.trim(), e.message) }),
            }
        }
    }
    Ok(ParseResult { format, entries, skipped, total })
}

// ── vCard ───────────────────────────────────────────────────────────────

/// Unfold content lines (RFC 6350 §3.2) and vCard 2.1 quoted-printable soft
/// breaks (a QP line ending in `=` continues on the next line).
fn unfold(data: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut qp_continues = false;
    for raw in data.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if qp_continues {
            if let Some(last) = lines.last_mut() {
                last.pop(); // the soft-break '='
                last.push_str(line);
                qp_continues = line.ends_with('=');
                continue;
            }
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut() {
                last.push_str(&line[1..]);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let head = line.split(':').next().unwrap_or("").to_ascii_uppercase();
        qp_continues = head.contains("QUOTED-PRINTABLE") && line.ends_with('=');
        lines.push(line.to_owned());
    }
    lines
}

/// `(group-less upper-case name, params, value)` of a content line. The
/// value starts at the first `:` outside a quoted parameter value.
fn split_property(line: &str) -> Option<(String, Vec<(String, String)>, String)> {
    let mut in_quotes = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let (head, value) = (&line[..colon], &line[colon + 1..]);
    let mut parts = head.split(';');
    let name = parts.next()?.rsplit('.').next()?.trim().to_ascii_uppercase();
    let params = parts
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_uppercase(), v.trim().trim_matches('"').to_owned()),
            // vCard 2.1 bare types: `TEL;CELL:` / `EMAIL;PREF;INTERNET:`
            None => ("TYPE".to_owned(), p.trim().to_owned()),
        })
        .collect();
    Some((name, params, value.to_owned()))
}

fn decode_qp(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'=' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Text value escapes (`\n`, `\,`, `\;`, `\\`).
fn unescape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Split a structured value (`N`, `ORG`) on unescaped `;`.
fn components(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push('\\');
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ';' => out.push(unescape(&std::mem::take(&mut cur))),
            c => cur.push(c),
        }
    }
    out.push(unescape(&cur));
    out
}

fn one_line(s: &str) -> String {
    s.split(['\r', '\n']).map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ")
}

fn parse_vcards(data: &str) -> Result<Vec<Result<Person, String>>, String> {
    let mut out = Vec::new();
    let mut cur: Option<(Person, Vec<(u32, String)>, String)> = None; // person, (pref, email), N-derived name
    let mut depth = 0usize;
    for line in unfold(data) {
        let Some((name, params, raw)) = split_property(&line) else { continue };
        if name == "BEGIN" && raw.trim().eq_ignore_ascii_case("VCARD") {
            depth += 1;
            if depth == 1 {
                if out.len() >= MAX_IMPORT_ENTRIES {
                    return Err(format!("The file has more than {MAX_IMPORT_ENTRIES} contacts"));
                }
                cur = Some((Person::default(), Vec::new(), String::new()));
            }
            continue;
        }
        if name == "END" && raw.trim().eq_ignore_ascii_case("VCARD") {
            if depth == 1 {
                if let Some((mut p, mut emails, n_name)) = cur.take() {
                    if p.name.trim().is_empty() {
                        p.name = n_name;
                    }
                    emails.sort_by_key(|(pref, _)| *pref);
                    for (_, e) in emails {
                        if !p.emails.iter().any(|x: &String| x.eq_ignore_ascii_case(&e)) {
                            p.emails.push(e);
                        }
                    }
                    p.name = one_line(&p.name);
                    out.push(Ok(p));
                }
            }
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth != 1 {
            continue; // outside a card, or a nested AGENT card
        }
        let Some((p, emails, n_name)) = cur.as_mut() else { continue };
        let qp = params.iter().any(|(k, v)| k == "ENCODING" && v.eq_ignore_ascii_case("QUOTED-PRINTABLE"))
            || params.iter().any(|(k, v)| k == "TYPE" && v.eq_ignore_ascii_case("QUOTED-PRINTABLE"));
        let value = if qp { decode_qp(&raw) } else { raw };
        let has_type = |t: &str| params.iter().any(|(k, v)| (k == "TYPE" && v.split(',').any(|x| x.trim().eq_ignore_ascii_case(t))) || (k == "PREF" && t == "PREF"));
        match name.as_str() {
            "FN" => p.name = unescape(&value),
            "N" => {
                // Family;Given;Additional;Prefix;Suffix → "Prefix Given Additional Family Suffix"
                let c = components(&value);
                let get = |i: usize| c.get(i).map(|s| s.trim()).unwrap_or("");
                *n_name = [get(3), get(1), get(2), get(0), get(4)].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
            }
            "EMAIL" => {
                let v = unescape(&value);
                let v = v.trim();
                let v = v.strip_prefix("mailto:").or_else(|| v.strip_prefix("MAILTO:")).unwrap_or(v).trim();
                if !v.is_empty() {
                    let pref = params
                        .iter()
                        .find(|(k, _)| k == "PREF")
                        .and_then(|(_, v)| v.parse::<u32>().ok())
                        .unwrap_or(if has_type("PREF") { 1 } else { 100 });
                    emails.push((pref, v.to_owned()));
                }
            }
            "TEL" => {
                let v = one_line(&unescape(&value));
                let v = v.strip_prefix("tel:").unwrap_or(&v).trim().to_owned();
                if !v.is_empty() && p.phones.len() < 10 {
                    p.phones.push(v);
                }
            }
            "ORG" => p.org = components(&value).iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "),
            "TITLE" => p.title = one_line(&unescape(&value)),
            "NOTE" => p.note = unescape(&value),
            _ => {}
        }
    }
    if out.is_empty() && depth == 0 && !data.to_ascii_uppercase().contains("BEGIN:VCARD") {
        return Err("This is not a vCard file".to_owned());
    }
    Ok(out)
}

// ── CSV ─────────────────────────────────────────────────────────────────

/// RFC 4180 records with the given delimiter (quotes, `""`, line breaks
/// inside quotes).
fn csv_records(data: &str, delim: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = data.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => in_quotes = true,
            c if c == delim => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            c => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn norm_header(h: &str) -> String {
    h.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Col {
    Name,
    First,
    Middle,
    Last,
    Email,
    Phone,
    Org,
    Title,
    Notes,
    Ignore,
}

fn classify(h: &str) -> Col {
    let n = norm_header(h);
    match n.as_str() {
        "name" | "displayname" | "fullname" | "contactname" => return Col::Name,
        "firstname" | "givenname" => return Col::First,
        "middlename" | "additionalname" => return Col::Middle,
        "lastname" | "familyname" | "surname" => return Col::Last,
        "notes" | "note" | "comments" => return Col::Notes,
        "company" | "organization" | "organisation" | "organizationname" | "organization1name" => return Col::Org,
        "jobtitle" | "organizationtitle" | "organization1title" => return Col::Title,
        _ => {}
    }
    if h.trim() == "ຊື່" {
        return Col::Name;
    }
    let is_label = n.contains("type") || n.contains("label") || n.contains("display") || n.contains("kind");
    if (n.contains("email") || n == "mail") && !is_label {
        return Col::Email;
    }
    if (n.contains("phone") || n.contains("mobile") || n == "tel") && !is_label {
        return Col::Phone;
    }
    Col::Ignore
}

fn parse_csv(data: &str) -> Result<Vec<Result<Person, String>>, String> {
    let first_line = data.lines().next().unwrap_or("");
    let delim = [',', ';', '\t']
        .into_iter()
        .max_by_key(|d| first_line.matches(*d).count())
        .filter(|d| first_line.contains(*d))
        .unwrap_or(',');
    let mut records = csv_records(data, delim).into_iter();
    let Some(header) = records.next() else {
        return Err("The file is empty".to_owned());
    };
    let cols: Vec<Col> = header.iter().map(|h| classify(h)).collect();
    if !cols.contains(&Col::Email) {
        // No header row: `name,email[,notes]` or a bare address list.
        let looks_data = header.iter().any(|f| f.contains('@'));
        if !looks_data {
            return Err("No email column found (expected a header such as “E-mail Address” or “Email”)".to_owned());
        }
        return headerless(std::iter::once(header).chain(records));
    }
    rows_to_people(&cols, records)
}

/// Rows without a header: fields with an `@` are addresses, the first
/// other field is the name, the rest are notes.
fn headerless(rows: impl Iterator<Item = Vec<String>>) -> Result<Vec<Result<Person, String>>, String> {
    let mut out = Vec::new();
    for row in rows {
        if row.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        if out.len() >= MAX_IMPORT_ENTRIES {
            return Err(format!("The file has more than {MAX_IMPORT_ENTRIES} contacts"));
        }
        let mut p = Person::default();
        let mut notes = Vec::new();
        for f in row.iter().map(|f| f.trim()).filter(|f| !f.is_empty()) {
            if f.contains('@') && !f.contains(' ') {
                p.emails.push(f.to_owned());
            } else if p.name.is_empty() {
                p.name = one_line(f);
            } else {
                notes.push(f.to_owned());
            }
        }
        p.note = notes.join("\n");
        out.push(Ok(p));
    }
    Ok(out)
}

fn rows_to_people(cols: &[Col], rows: impl Iterator<Item = Vec<String>>) -> Result<Vec<Result<Person, String>>, String> {
    let mut out = Vec::new();
    for row in rows {
        if row.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        if out.len() >= MAX_IMPORT_ENTRIES {
            return Err(format!("The file has more than {MAX_IMPORT_ENTRIES} contacts"));
        }
        let mut p = Person::default();
        let (mut first, mut middle, mut last) = (String::new(), String::new(), String::new());
        for (i, value) in row.iter().enumerate() {
            let v = value.trim();
            if v.is_empty() {
                continue;
            }
            match cols.get(i).copied().unwrap_or(Col::Ignore) {
                Col::Name => p.name = one_line(v),
                Col::First => first = one_line(v),
                Col::Middle => middle = one_line(v),
                Col::Last => last = one_line(v),
                // Google packs several addresses as "a ::: b".
                Col::Email => {
                    for e in v.split(":::").flat_map(|e| e.split(['\n', ';'])) {
                        let e = e.trim();
                        if !e.is_empty() && !p.emails.iter().any(|x| x.eq_ignore_ascii_case(e)) {
                            p.emails.push(e.to_owned());
                        }
                    }
                }
                Col::Phone => {
                    for t in v.split(":::") {
                        let t = one_line(t);
                        if !t.is_empty() && p.phones.len() < 10 {
                            p.phones.push(t);
                        }
                    }
                }
                Col::Org => p.org = one_line(v),
                Col::Title => p.title = one_line(v),
                Col::Notes => {
                    if !p.note.is_empty() {
                        p.note.push('\n');
                    }
                    p.note.push_str(v);
                }
                Col::Ignore => {}
            }
        }
        if p.name.is_empty() {
            p.name = [first, middle, last].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" ");
        }
        out.push(Ok(p));
    }
    Ok(out)
}

// ── Export ──────────────────────────────────────────────────────────────

fn escape_text(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// Fold a content line at 75 octets without splitting a UTF-8 character.
fn fold(line: &str, out: &mut String) {
    let mut width = 0usize;
    for c in line.chars() {
        let len = c.len_utf8();
        if width + len > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += len;
    }
    out.push_str("\r\n");
}

/// vCard 3.0 of `(name, email, notes)` contacts.
#[must_use]
pub fn export(list: &[(String, String, String)]) -> String {
    let mut out = String::new();
    for (name, email, notes) in list {
        out.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
        let display = if name.trim().is_empty() { email.as_str() } else { name.as_str() };
        fold(&format!("FN:{}", escape_text(display)), &mut out);
        fold(&format!("N:;{};;;", escape_text(name)), &mut out);
        fold(&format!("EMAIL;TYPE=INTERNET:{}", escape_text(email)), &mut out);
        if !notes.trim().is_empty() {
            fold(&format!("NOTE:{}", escape_text(notes)), &mut out);
        }
        out.push_str("END:VCARD\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcard_3_and_4_multiple_per_file_with_lao() {
        let data = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:ສົມພອນ ແກ້ວມະນີ\r\nN:ແກ້ວມະນີ;ສົມພອນ;;;\r\nEMAIL;TYPE=INTERNET,HOME:Somphone@Example.LA\r\nTEL;TYPE=CELL:+856 20 5555 1234\r\nORG:ບໍລິສັດ ລາວ;IT\r\nNOTE:line one\\nline two\\, with comma\r\nEND:VCARD\r\n\
BEGIN:VCARD\r\nVERSION:4.0\r\nN:Doe;Jane;Q.;Dr.;\r\nEMAIL;PREF=2:jane@work.example\r\nEMAIL;PREF=1:jane@home.example\r\nTEL;VALUE=uri:tel:+1-555-0100\r\nEND:VCARD\r\n";
        let r = parse(data, Some("contacts.vcf")).unwrap();
        assert_eq!(r.format, Format::Vcard);
        assert_eq!(r.total, 2);
        assert_eq!(r.entries.len(), 3, "{:?}", r.entries);
        assert_eq!(r.entries[0].name, "ສົມພອນ ແກ້ວມະນີ");
        assert_eq!(r.entries[0].email, "somphone@example.la");
        assert_eq!(r.entries[0].notes, "line one\nline two, with comma\nPhone: +856 20 5555 1234\nOrganization: ບໍລິສັດ ລາວ, IT");
        // N only, PREF ordering, tel: URI
        assert_eq!(r.entries[1].name, "Dr. Jane Q. Doe");
        assert_eq!(r.entries[1].email, "jane@home.example");
        assert_eq!(r.entries[2].email, "jane@work.example");
        assert!(r.entries[1].notes.contains("Phone: +1-555-0100"));
    }

    #[test]
    fn vcard_folding_qp_groups_and_skips() {
        let data = "BEGIN:VCARD\nVERSION:2.1\nN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=E0=BA=AA=E0=BA=BB=E0=BA=A1;=\n=E0=BA=9E=E0=BA=AD=E0=BA=99\nitem1.EMAIL;PREF;INTERNET:a@b.example\nNOTE:folded\n  note\nEND:VCARD\nBEGIN:VCARD\nVERSION:3.0\nFN:No Mail\nTEL:123\nEND:VCARD\nBEGIN:VCARD\nFN:Bad\nEMAIL:not-an-address\nEND:VCARD\n";
        let r = parse(data, None).unwrap();
        assert_eq!(r.total, 3);
        assert_eq!(r.entries.len(), 1, "{:?}", r);
        assert_eq!(r.entries[0].name, "ພອນ ສົມ");
        assert_eq!(r.entries[0].email, "a@b.example");
        assert_eq!(r.entries[0].notes, "folded note");
        assert_eq!(r.skipped.len(), 2);
        assert_eq!(r.skipped[0].entry, 2);
        assert!(r.skipped[0].reason.contains("no email address (No Mail)"));
        assert!(r.skipped[1].reason.contains("not-an-address"));
    }

    #[test]
    fn hostile_values_stay_data() {
        // CR/LF smuggling into a name is refused by contact validation; a
        // header-injection address is not an address.
        let data = "BEGIN:VCARD\nFN:Eve\\nBcc: x@y.z\nEMAIL:eve@example.com\nEND:VCARD\nBEGIN:VCARD\nFN:Mallory\nEMAIL:m@example.com\\r\\nBcc: v@x.y\nEND:VCARD\n";
        let r = parse(data, Some("x.vcf")).unwrap();
        // The name is kept as one line of data (headers are built by the
        // mail builder, never from raw text); the bad address is skipped.
        assert_eq!(r.entries.len(), 1, "{:?}", r.entries);
        assert_eq!(r.entries[0].name, "Eve Bcc: x@y.z");
        assert_eq!(r.entries[0].email, "eve@example.com");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].reason.contains("m@example.comr"), "{:?}", r.skipped);
    }

    #[test]
    fn google_csv() {
        let data = "First Name,Middle Name,Last Name,Nickname,E-mail 1 - Label,E-mail 1 - Value,E-mail 2 - Label,E-mail 2 - Value,Phone 1 - Label,Phone 1 - Value,Organization Name,Organization Title,Notes\n\
ສົມ,,ພອນ,,* Home,som@example.la ::: som2@example.la,Work,som@work.la,Mobile,020 1234,Lao Co,CTO,\"multi\nline, \"\"quoted\"\"\"\n\
Ann,,,,,,,,,,,,\n";
        let r = parse(data, Some("google.csv")).unwrap();
        assert_eq!(r.format, Format::Csv);
        assert_eq!(r.total, 2);
        let emails: Vec<&str> = r.entries.iter().map(|e| e.email.as_str()).collect();
        assert_eq!(emails, ["som@example.la", "som2@example.la", "som@work.la"]);
        assert_eq!(r.entries[0].name, "ສົມ ພອນ");
        assert_eq!(r.entries[0].notes, "multi\nline, \"quoted\"\nPhone: 020 1234\nOrganization: Lao Co\nTitle: CTO");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].reason.contains("Ann"));
    }

    #[test]
    fn outlook_csv_semicolons_and_thunderbird() {
        let outlook = "\"First Name\";\"Last Name\";\"E-mail Address\";\"E-mail Display Name\";\"Business Phone\";\"Company\"\r\n\"Bob\";\"Smith\";\"bob@corp.example\";\"Bob Smith (bob@corp.example)\";\"+1 555\";\"Corp\"\r\n";
        let r = parse(outlook, Some("outlook.CSV")).unwrap();
        assert_eq!(r.entries, vec![Parsed { name: "Bob Smith".into(), email: "bob@corp.example".into(), notes: "Phone: +1 555\nOrganization: Corp".into() }]);
        let tb = "First Name,Last Name,Display Name,Nickname,Primary Email,Secondary Email,Work Phone\nC,D,Cee Dee,,c@d.example,,\n";
        let r = parse(tb, Some("tb.csv")).unwrap();
        assert_eq!(r.entries[0].name, "Cee Dee");
        assert_eq!(r.entries[0].email, "c@d.example");
    }

    #[test]
    fn headerless_csv_and_errors() {
        let r = parse("Alice,alice@example.com\nbob@example.com\n", Some("list.csv")).unwrap();
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].name, "Alice");
        assert_eq!(r.entries[1].email, "bob@example.com");
        assert!(parse("Name,Phone\nA,1\n", Some("x.csv")).is_err());
        assert!(parse("", Some("x.csv")).is_err());
        let big = "x".repeat(MAX_IMPORT_BYTES + 1);
        assert!(parse(&big, None).is_err());
        let many: String = (0..=MAX_IMPORT_ENTRIES).map(|i| format!("u{i}@example.com\n")).collect();
        assert!(parse(&many, Some("x.csv")).is_err());
    }

    #[test]
    fn duplicates_in_one_file_are_merged() {
        let r = parse("Name,Email,Notes\n,a@x.example,\nAlpha,A@X.example,n\n", None).unwrap();
        assert_eq!(r.entries, vec![Parsed { name: "Alpha".into(), email: "a@x.example".into(), notes: "n".into() }]);
    }

    #[test]
    fn export_round_trips_and_folds_on_char_boundaries() {
        let long_lao = "ສົມພອນ ".repeat(20);
        let list = vec![
            ("Doe, John; Jr.".to_owned(), "john@example.com".to_owned(), "a\\b\nsecond".to_owned()),
            (long_lao.trim().to_owned(), "lao@example.la".to_owned(), String::new()),
            (String::new(), "noname@example.com".to_owned(), String::new()),
        ];
        let v = export(&list);
        assert!(v.contains("FN:Doe\\, John\\; Jr.\r\n"), "{v}");
        assert!(v.contains("NOTE:a\\\\b\\nsecond\r\n"), "{v}");
        for l in v.split("\r\n") {
            assert!(l.len() <= 75, "{l}");
        }
        let r = parse(&v, Some("out.vcf")).unwrap();
        assert_eq!(r.entries.len(), 3);
        assert_eq!(r.entries[0].name, "Doe, John; Jr.");
        assert_eq!(r.entries[0].notes, "a\\b\nsecond");
        assert_eq!(r.entries[1].name, long_lao.trim());
        assert_eq!(r.entries[2].name, "noname@example.com");
    }
}
