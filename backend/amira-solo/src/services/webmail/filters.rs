//! Mail filters (phase 2): structured rules → the Sieve script `amira-filters`.
//!
//! The API never accepts Sieve text. Rules arrive as JSON, are validated
//! field by field, and the script is generated from the validated values
//! only: every user string goes through [`sieve_string`] (quoted string,
//! `\` and `"` escaped), line breaks are refused (a reject reason is the one
//! multi-line value; its breaks become CRLF inside the quoted string), and
//! numbers are matched against a strict pattern before they are written
//! unquoted. The script does not `require` the `variables` or
//! `encoded-character` extensions, so `${...}` in a value is plain text.
//!
//! The rules themselves are kept as JSON on one `# amira-meta:` comment line
//! of the script (serde_json escapes CR/LF), so the UI round-trips exactly
//! what it saved and the script on the server stays the single source of
//! truth. Folder names are written in UTF-8, as RFC 5228 §4.1 defines for
//! `fileinto` (Pigeonhole converts to the storage name itself; IMAP's
//! modified UTF-7 is only the IMAP wire form, see `utf7.rs`).

use serde::{Deserialize, Serialize};

use super::sieve::sieve_string;
use super::WmError;

/// Name of the filters script.
pub const SCRIPT_NAME: &str = "amira-filters";
/// Most filters per mailbox.
pub const MAX_FILTERS: usize = 100;
/// Most conditions per filter.
pub const MAX_CONDITIONS: usize = 20;
/// Most actions per filter.
pub const MAX_ACTIONS: usize = 10;
/// Most redirect actions over all enabled filters. Pigeonhole's default
/// `sieve_max_redirects` is 4 per message; more could never all run.
pub const MAX_FORWARDS: usize = 4;
/// Longest condition value / folder / reason.
pub const MAX_VALUE_CHARS: usize = 500;
/// Longest generated script (Dovecot `sieve_max_script_size` is 1M).
const MAX_SCRIPT_BYTES: usize = 900 * 1024;
const META_PREFIX: &str = "# amira-meta: ";

/// What a condition looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    From,
    ToCc,
    Subject,
    Header,
    Size,
}

/// How a condition compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Contains,
    NotContains,
    Is,
    NotIs,
    Matches,
    NotMatches,
    Over,
    Under,
}

/// One condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: Field,
    pub op: Op,
    #[serde(default)]
    pub value: String,
    /// Header name, for `field: header` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

/// What an action does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    Move,
    Copy,
    MarkRead,
    Flag,
    Forward,
    ForwardCopy,
    Reject,
    Discard,
    Stop,
}

/// One action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    #[serde(rename = "type")]
    pub kind: ActionType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// `all` = every condition must match, `any` = one is enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    #[default]
    All,
    Any,
}

/// One filter (API shape and stored shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, rename = "match")]
    pub match_: Match,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub actions: Vec<Action>,
}

fn yes() -> bool {
    true
}

/// Limits the UI mirrors.
#[derive(Debug, Clone, Serialize)]
pub struct Limits {
    pub max_filters: usize,
    pub max_conditions: usize,
    pub max_actions: usize,
    pub max_forwards: usize,
    pub max_value_chars: usize,
}

/// The limits above.
#[must_use]
pub fn limits() -> Limits {
    Limits {
        max_filters: MAX_FILTERS,
        max_conditions: MAX_CONDITIONS,
        max_actions: MAX_ACTIONS,
        max_forwards: MAX_FORWARDS,
        max_value_chars: MAX_VALUE_CHARS,
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Meta {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    filters: Vec<Filter>,
}

fn bad(filter: &str, msg: impl std::fmt::Display) -> WmError {
    if filter.is_empty() {
        WmError::bad_request(msg.to_string())
    } else {
        WmError::bad_request(format!("Filter “{filter}”: {msg}"))
    }
}

fn one_line(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn new_id() -> String {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

/// Header name: letters, digits, `-`, `_` and `.` (every real header; RFC
/// 5322 allows more printable ASCII, which nobody uses).
fn valid_header_name(h: &str) -> bool {
    !h.is_empty() && h.len() <= 76 && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Sieve number: digits with an optional K/M/G quantifier.
fn normalize_size(v: &str) -> Option<String> {
    let v = v.trim().to_ascii_uppercase();
    let (digits, unit) = match v.strip_suffix(['K', 'M', 'G']) {
        Some(d) => (d.trim_end(), &v[v.len() - 1..]),
        None => (v.as_str(), ""),
    };
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(format!("{n}{unit}"))
}

/// Validate and normalize the whole list. `mailbox` is the owner (it may
/// not forward to itself).
pub fn validate(filters: &[Filter], mailbox: &str) -> Result<Vec<Filter>, WmError> {
    if filters.len() > MAX_FILTERS {
        return Err(WmError::bad_request(format!("At most {MAX_FILTERS} filters")));
    }
    let mut out = Vec::with_capacity(filters.len());
    let mut forwards = 0usize;
    let mut ids = std::collections::HashSet::new();
    for f in filters {
        let name = f.name.trim().to_owned();
        if name.is_empty() {
            return Err(WmError::bad_request("Give every filter a name"));
        }
        if name.chars().count() > 100 || !one_line(&name) {
            return Err(bad("", "A filter name must be at most 100 characters on one line"));
        }
        let id = match f.id.as_deref().map(str::trim) {
            Some(id) if valid_id(id) && !ids.contains(id) => id.to_owned(),
            _ => new_id(),
        };
        ids.insert(id.clone());
        if f.conditions.len() > MAX_CONDITIONS {
            return Err(bad(&name, format!("at most {MAX_CONDITIONS} conditions")));
        }
        let mut conditions = Vec::with_capacity(f.conditions.len());
        for c in &f.conditions {
            conditions.push(validate_condition(c, &name)?);
        }
        if f.actions.is_empty() {
            return Err(bad(&name, "add at least one action"));
        }
        if f.actions.len() > MAX_ACTIONS {
            return Err(bad(&name, format!("at most {MAX_ACTIONS} actions")));
        }
        let mut actions = Vec::with_capacity(f.actions.len());
        for a in &f.actions {
            actions.push(validate_action(a, &name, mailbox)?);
        }
        let count = |k: ActionType| actions.iter().filter(|a| a.kind == k).count();
        if count(ActionType::Move) > 1 {
            return Err(bad(&name, "a message can be moved to one folder only (use “Copy to folder” for more)"));
        }
        let delivers = count(ActionType::Move) + count(ActionType::Copy) + count(ActionType::Forward) + count(ActionType::ForwardCopy);
        let (rejects, discards) = (count(ActionType::Reject), count(ActionType::Discard));
        if rejects > 1 || discards > 1 || (rejects > 0 && discards > 0) {
            return Err(bad(&name, "use either “Reject” or “Delete”, once"));
        }
        if (rejects > 0 || discards > 0) && delivers > 0 {
            return Err(bad(&name, "“Reject” and “Delete” cannot be combined with moving, copying or forwarding"));
        }
        if f.enabled {
            forwards += count(ActionType::Forward) + count(ActionType::ForwardCopy);
        }
        out.push(Filter { id: Some(id), name, enabled: f.enabled, match_: f.match_, conditions, actions });
    }
    if forwards > MAX_FORWARDS {
        return Err(WmError::bad_request(format!(
            "At most {MAX_FORWARDS} forwarding actions in all enabled filters (mail server limit)"
        )));
    }
    Ok(out)
}

fn validate_condition(c: &Condition, name: &str) -> Result<Condition, WmError> {
    let value = c.value.trim().to_owned();
    if c.field == Field::Size {
        if !matches!(c.op, Op::Over | Op::Under) {
            return Err(bad(name, "size can only be compared with “larger than” or “smaller than”"));
        }
        let Some(v) = normalize_size(&value) else {
            return Err(bad(name, "write the size as a number with an optional K, M or G (for example 500K)"));
        };
        return Ok(Condition { field: Field::Size, op: c.op, value: v, header: None });
    }
    if matches!(c.op, Op::Over | Op::Under) {
        return Err(bad(name, "“larger than” and “smaller than” are for the size only"));
    }
    if value.is_empty() {
        return Err(bad(name, "fill in the value of every condition"));
    }
    if value.chars().count() > MAX_VALUE_CHARS || !one_line(&value) {
        return Err(bad(name, format!("a condition value must be at most {MAX_VALUE_CHARS} characters on one line")));
    }
    let header = if c.field == Field::Header {
        let h = c.header.as_deref().unwrap_or("").trim().trim_end_matches(':').to_owned();
        if !valid_header_name(&h) {
            return Err(bad(name, "enter a header name such as List-Id (letters, digits and dashes)"));
        }
        Some(h)
    } else {
        None
    };
    Ok(Condition { field: c.field, op: c.op, value, header })
}

fn validate_action(a: &Action, name: &str, mailbox: &str) -> Result<Action, WmError> {
    let raw = a.value.as_deref().unwrap_or("");
    let value = match a.kind {
        ActionType::Move | ActionType::Copy => {
            let folder = raw.trim();
            if folder.is_empty() {
                return Err(bad(name, "choose the folder"));
            }
            if folder.chars().count() > MAX_VALUE_CHARS || !one_line(folder) {
                return Err(bad(name, "the folder name is not valid"));
            }
            Some(folder.to_owned())
        }
        ActionType::Forward | ActionType::ForwardCopy => {
            let Some(addr) = super::compose::ascii_address(raw) else {
                return Err(bad(name, "enter a valid address to forward to"));
            };
            if addr.eq_ignore_ascii_case(mailbox) {
                return Err(bad(name, "a mailbox cannot forward to itself"));
            }
            Some(addr)
        }
        ActionType::Reject => {
            let reason = raw.replace("\r\n", "\n").replace('\r', "\n");
            let reason = reason.trim();
            if reason.chars().count() > MAX_VALUE_CHARS || reason.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err(bad(name, format!("the reject message must be at most {MAX_VALUE_CHARS} characters")));
            }
            Some(if reason.is_empty() { "This message was rejected by the recipient.".to_owned() } else { reason.to_owned() })
        }
        ActionType::MarkRead | ActionType::Flag | ActionType::Discard | ActionType::Stop => None,
    };
    Ok(Action { kind: a.kind, value })
}

/// Escape a user value for `:matches`: `*` and `?` stay wildcards, a
/// backslash is a literal backslash (match-level escape, before the string
/// escaping of [`sieve_string`]).
fn matches_pattern(v: &str) -> String {
    v.replace('\\', "\\\\")
}

fn test_for(c: &Condition) -> String {
    let (negate, kind) = match c.op {
        Op::Contains => (false, ":contains"),
        Op::NotContains => (true, ":contains"),
        Op::Is => (false, ":is"),
        Op::NotIs => (true, ":is"),
        Op::Matches => (false, ":matches"),
        Op::NotMatches => (true, ":matches"),
        Op::Over => (false, ":over"),
        Op::Under => (false, ":under"),
    };
    let value = if kind == ":matches" { matches_pattern(&c.value) } else { c.value.clone() };
    let headers = |names: &[&str]| -> String {
        if names.len() == 1 {
            sieve_string(names[0])
        } else {
            format!("[{}]", names.iter().map(|h| sieve_string(h)).collect::<Vec<_>>().join(", "))
        }
    };
    let test = match c.field {
        Field::Size => format!("size {kind} {}", c.value),
        // `is` on From/To/Cc compares the bare address; contains/matches
        // look at the whole header (display name too).
        Field::From | Field::ToCc if kind == ":is" => {
            let names: &[&str] = if c.field == Field::From { &["from"] } else { &["to", "cc"] };
            format!("address :all :is {} {}", headers(names), sieve_string(&value))
        }
        Field::From => format!("header {kind} \"from\" {}", sieve_string(&value)),
        Field::ToCc => format!("header {kind} [\"to\", \"cc\"] {}", sieve_string(&value)),
        Field::Subject => format!("header {kind} \"subject\" {}", sieve_string(&value)),
        Field::Header => format!("header {kind} {} {}", sieve_string(c.header.as_deref().unwrap_or("x-none")), sieve_string(&value)),
    };
    if negate { format!("not {test}") } else { test }
}

fn push_req(requires: &mut Vec<&'static str>, r: &'static str) {
    if !requires.contains(&r) {
        requires.push(r);
    }
}

/// Sieve lines for one filter's actions, in a safe order: flags first (they
/// apply to the deliveries that follow), then deliveries, then
/// reject/discard, then stop.
fn action_lines(actions: &[Action], requires: &mut Vec<&'static str>) -> Vec<String> {
    let rank = |k: ActionType| match k {
        ActionType::MarkRead | ActionType::Flag => 0,
        ActionType::Move | ActionType::Copy => 1,
        ActionType::Forward | ActionType::ForwardCopy => 2,
        ActionType::Reject | ActionType::Discard => 3,
        ActionType::Stop => 4,
    };
    let mut sorted: Vec<&Action> = actions.iter().collect();
    sorted.sort_by_key(|a| rank(a.kind));
    let mut lines = Vec::new();
    for a in sorted {
        let v = a.value.as_deref().unwrap_or("");
        let line = match a.kind {
            ActionType::MarkRead => {
                push_req(requires, "imap4flags");
                "addflag \"\\\\Seen\";".to_owned()
            }
            ActionType::Flag => {
                push_req(requires, "imap4flags");
                "addflag \"\\\\Flagged\";".to_owned()
            }
            ActionType::Move => {
                push_req(requires, "fileinto");
                push_req(requires, "mailbox");
                format!("fileinto :create {};", sieve_string(v))
            }
            ActionType::Copy => {
                push_req(requires, "fileinto");
                push_req(requires, "mailbox");
                push_req(requires, "copy");
                format!("fileinto :copy :create {};", sieve_string(v))
            }
            ActionType::Forward => format!("redirect {};", sieve_string(v)),
            ActionType::ForwardCopy => {
                push_req(requires, "copy");
                format!("redirect :copy {};", sieve_string(v))
            }
            ActionType::Reject => {
                push_req(requires, "reject");
                format!("reject {};", sieve_string(&v.replace('\n', "\r\n")))
            }
            ActionType::Discard => "discard;".to_owned(),
            ActionType::Stop => "stop;".to_owned(),
        };
        lines.push(line);
    }
    lines
}

/// The Sieve script for validated filters.
pub fn render_script(filters: &[Filter]) -> Result<String, WmError> {
    let meta = Meta { version: 1, filters: filters.to_vec() };
    let meta_json = serde_json::to_string(&meta).map_err(WmError::internal)?;
    let mut requires: Vec<&'static str> = Vec::new();
    let mut body = String::new();
    for (i, f) in filters.iter().enumerate() {
        if !f.enabled {
            continue;
        }
        let tests: Vec<String> = f.conditions.iter().map(test_for).collect();
        let cond = match tests.len() {
            0 => "true".to_owned(),
            1 => tests[0].clone(),
            _ => {
                let joiner = if f.match_ == Match::All { "allof" } else { "anyof" };
                format!("{joiner} ({})", tests.join(",\r\n        "))
            }
        };
        let lines = action_lines(&f.actions, &mut requires);
        // The rule number only, never the user's name: comments end at a
        // line break, and nothing user-typed goes outside a quoted string.
        body.push_str(&format!("# rule {}\r\nif {cond} {{\r\n", i + 1));
        for l in lines {
            body.push_str("    ");
            body.push_str(&l);
            body.push_str("\r\n");
        }
        body.push_str("}\r\n");
    }
    let mut s = String::new();
    s.push_str("# Amira Webmail filters. Managed by the panel; edits are overwritten.\r\n");
    s.push_str(META_PREFIX);
    s.push_str(&meta_json);
    s.push_str("\r\n");
    if !requires.is_empty() {
        let list: Vec<String> = requires.iter().map(|r| format!("\"{r}\"")).collect();
        s.push_str(&format!("require [{}];\r\n", list.join(", ")));
    }
    s.push_str(&body);
    if s.len() > MAX_SCRIPT_BYTES {
        return Err(WmError::bad_request("The filters are too large for the mail server; shorten or remove some"));
    }
    Ok(s)
}

/// The filters stored in a script (empty when the script carries no meta).
#[must_use]
pub fn parse_script(script: &str) -> Vec<Filter> {
    script
        .lines()
        .find_map(|l| l.trim_end_matches('\r').strip_prefix(META_PREFIX))
        .and_then(|j| serde_json::from_str::<Meta>(j).ok())
        .map(|m| m.filters)
        .unwrap_or_default()
}

/// Whether any filter would run.
#[must_use]
pub fn any_enabled(filters: &[Filter]) -> bool {
    filters.iter().any(|f| f.enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(field: Field, op: Op, value: &str) -> Condition {
        Condition { field, op, value: value.into(), header: None }
    }
    fn act(kind: ActionType, value: Option<&str>) -> Action {
        Action { kind, value: value.map(Into::into) }
    }
    fn filter(name: &str, conditions: Vec<Condition>, actions: Vec<Action>) -> Filter {
        Filter { id: None, name: name.into(), enabled: true, match_: Match::All, conditions, actions }
    }

    /// The script with quoted strings and `#` comments removed (a tiny
    /// Sieve lexer: what is left is what the interpreter executes).
    fn code_only(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    out.push_str("STR");
                    while let Some(c) = chars.next() {
                        match c {
                            '\\' => {
                                chars.next();
                            }
                            '"' => break,
                            _ => {}
                        }
                    }
                }
                '#' => {
                    for c in chars.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                    out.push('\n');
                }
                c => out.push(c),
            }
        }
        out
    }

    fn render(fs: &[Filter]) -> String {
        render_script(&validate(fs, "me@example.com").unwrap()).unwrap()
    }

    #[test]
    fn subject_contains_move_and_mark_read() {
        let s = render(&[filter(
            "Invoices",
            vec![cond(Field::Subject, Op::Contains, "invoice")],
            vec![act(ActionType::Move, Some("Finance")), act(ActionType::MarkRead, None)],
        )]);
        assert!(s.contains("require [\"fileinto\", \"mailbox\", \"imap4flags\"];") || s.contains("require [\"imap4flags\", \"fileinto\", \"mailbox\"];"), "{s}");
        assert!(s.contains("if header :contains \"subject\" \"invoice\" {\r\n"), "{s}");
        // flags before the delivery they apply to
        let flag = s.find("addflag \"\\\\Seen\";").unwrap();
        let file = s.find("fileinto :create \"Finance\";").unwrap();
        assert!(flag < file, "{s}");
        assert!(s.ends_with("}\r\n"));
    }

    #[test]
    fn quotes_backslashes_and_line_breaks_cannot_escape_the_string() {
        let evil = "a\" ; discard; # \\";
        let s = render(&[filter("x", vec![cond(Field::Subject, Op::Is, evil)], vec![act(ActionType::Flag, None)])]);
        assert!(s.contains(r#"header :is "subject" "a\" ; discard; # \\" {"#), "{s}");
        // Outside quoted strings and comments nothing of the value is left:
        // no injected statement.
        let code = code_only(&s);
        assert!(!code.contains("discard"), "{code}");
        assert_eq!(code.matches("if ").count(), 1, "{code}");
        // CR/LF in a condition value is refused
        for v in ["a\r\nstop;", "a\nb", "a\rb", "a\u{0}b"] {
            assert!(validate(&[filter("x", vec![cond(Field::Subject, Op::Is, v)], vec![act(ActionType::Stop, None)])], "me@example.com").is_err(), "{v:?}");
        }
        // and in a filter name
        assert!(validate(&[filter("a\nb", vec![], vec![act(ActionType::Stop, None)])], "me@example.com").is_err());
    }

    #[test]
    fn matches_keeps_wildcards_and_escapes_backslash_twice() {
        let s = render(&[filter("w", vec![cond(Field::From, Op::Matches, r"*@lists.*\x?")], vec![act(ActionType::Stop, None)])]);
        // user `\` → match-level `\\` → string-level `\\\\`
        assert!(s.contains(r#"header :matches "from" "*@lists.*\\\\x?""#), "{s}");
    }

    #[test]
    fn negation_any_and_address_is() {
        let mut f = filter(
            "n",
            vec![cond(Field::From, Op::NotIs, "Boss@Example.com"), cond(Field::ToCc, Op::NotContains, "team")],
            vec![act(ActionType::Flag, None)],
        );
        f.match_ = Match::Any;
        let s = render(&[f]);
        assert!(s.contains("if anyof (not address :all :is \"from\" \"Boss@Example.com\",\r\n        not header :contains [\"to\", \"cc\"] \"team\") {"), "{s}");
    }

    #[test]
    fn size_and_custom_header() {
        let mut c = cond(Field::Header, Op::Contains, "announce");
        c.header = Some("List-Id:".into());
        let s = render(&[filter("big", vec![cond(Field::Size, Op::Over, " 10m "), c], vec![act(ActionType::Discard, None)])]);
        assert!(s.contains("size :over 10M"), "{s}");
        assert!(s.contains("header :contains \"List-Id\" \"announce\""), "{s}");
        assert!(s.contains("discard;"));
        // sizes are written unquoted, so they must be strict
        assert_eq!(normalize_size("10 m").as_deref(), Some("10M"));
        assert_eq!(normalize_size("007").as_deref(), Some("7"));
        for bad in ["1e9", "10K; discard", "", "9999999999", "-5", "10MB", "K"] {
            assert!(validate(&[filter("x", vec![cond(Field::Size, Op::Under, bad)], vec![act(ActionType::Stop, None)])], "me@example.com").is_err(), "{bad}");
        }
        // header names: no colon inside, no spaces, no quotes smuggling
        for h in ["X Bad", "X\"y", "", "a:b"] {
            let mut c = cond(Field::Header, Op::Contains, "v");
            c.header = Some(h.into());
            assert!(validate(&[filter("x", vec![c], vec![act(ActionType::Stop, None)])], "me@example.com").is_err(), "{h}");
        }
    }

    #[test]
    fn unicode_and_lao_folder_names_are_utf8() {
        let s = render(&[filter(
            "ລາວ",
            vec![cond(Field::Subject, Op::Contains, "ໃບແຈ້ງໜີ້")],
            vec![act(ActionType::Copy, Some("ເອກະສານ.ໃບບິນ")), act(ActionType::Move, Some("Entwürfe/日本語"))],
        )]);
        assert!(s.contains("header :contains \"subject\" \"ໃບແຈ້ງໜີ້\""), "{s}");
        assert!(s.contains("fileinto :copy :create \"ເອກະສານ.ໃບບິນ\";"), "{s}");
        assert!(s.contains("fileinto :create \"Entwürfe/日本語\";"), "{s}");
        // the folder is not the IMAP wire form
        assert!(!s.contains("&-"));
        let back = parse_script(&s);
        assert_eq!(back[0].name, "ລາວ");
        assert_eq!(back[0].actions[0].value.as_deref(), Some("ເອກະສານ.ໃບບິນ"));
    }

    #[test]
    fn reject_reason_keeps_lines_as_crlf_inside_the_string() {
        let s = render(&[filter("r", vec![cond(Field::From, Op::Contains, "spam")], vec![act(ActionType::Reject, Some("Go away.\nReally \"now\"."))])]);
        assert!(s.contains("reject \"Go away.\r\nReally \\\"now\\\".\";"), "{s}");
        let s = render(&[filter("r", vec![], vec![act(ActionType::Reject, None)])]);
        assert!(s.contains("if true {"), "{s}");
        assert!(s.contains("reject \"This message was rejected by the recipient.\";"));
    }

    #[test]
    fn forwards_are_validated_and_limited() {
        let fwd = |a: &str| filter("f", vec![], vec![act(ActionType::Forward, Some(a))]);
        assert!(validate(&[fwd("x@y.z\r\nBcc: a@b.c")], "me@example.com").is_err());
        assert!(validate(&[fwd("ME@example.com")], "me@example.com").is_err(), "no forwarding to self");
        assert!(validate(&[fwd("not an address")], "me@example.com").is_err());
        let s = render(&[filter("f", vec![], vec![act(ActionType::ForwardCopy, Some("You@Ünicode.example"))])]);
        assert!(s.contains("redirect :copy \"You@xn--nicode-2ya.example\";"), "{s}");
        let five: Vec<Filter> = (0..5).map(|i| fwd(&format!("a{i}@example.org"))).collect();
        assert!(validate(&five, "me@example.com").is_err());
        let mut four = five.clone();
        four[4].enabled = false;
        assert!(validate(&four, "me@example.com").is_ok(), "disabled filters do not count");
    }

    #[test]
    fn incompatible_actions_are_refused() {
        let v = |acts: Vec<Action>| validate(&[filter("x", vec![], acts)], "me@example.com");
        assert!(v(vec![]).is_err());
        assert!(v(vec![act(ActionType::Reject, None), act(ActionType::Move, Some("A"))]).is_err());
        assert!(v(vec![act(ActionType::Discard, None), act(ActionType::Forward, Some("a@b.co"))]).is_err());
        assert!(v(vec![act(ActionType::Discard, None), act(ActionType::Reject, None)]).is_err());
        assert!(v(vec![act(ActionType::Move, Some("A")), act(ActionType::Move, Some("B"))]).is_err());
        assert!(v(vec![act(ActionType::Move, Some(""))]).is_err());
        assert!(v(vec![act(ActionType::Discard, None), act(ActionType::Stop, None)]).is_ok());
        assert!(validate(&[filter("x", vec![cond(Field::Subject, Op::Over, "5")], vec![act(ActionType::Stop, None)])], "me@example.com").is_err());
    }

    #[test]
    fn disabled_filters_are_kept_in_meta_only_and_ids_round_trip() {
        let mut a = filter("a", vec![cond(Field::Subject, Op::Contains, "x")], vec![act(ActionType::Flag, None)]);
        a.enabled = false;
        a.id = Some("keep-me_1".into());
        let b = filter("b", vec![], vec![act(ActionType::Stop, None)]);
        let v = validate(&[a, b], "me@example.com").unwrap();
        assert_eq!(v[0].id.as_deref(), Some("keep-me_1"));
        assert!(v[1].id.as_deref().is_some_and(valid_id));
        let s = render_script(&v).unwrap();
        assert!(!s.contains("addflag"), "disabled rule not rendered: {s}");
        assert!(s.contains("# rule 2\r\nif true {\r\n    stop;\r\n}"), "{s}");
        assert_eq!(parse_script(&s), v);
        // one meta line, even with line breaks in values (reject)
        assert_eq!(s.lines().filter(|l| l.starts_with(META_PREFIX)).count(), 1);
        assert!(any_enabled(&v));
        assert!(parse_script("require [\"fileinto\"];\r\n").is_empty());
        assert!(parse_script("# amira-meta: {not json").is_empty());
    }

    #[test]
    fn no_rules_means_no_require_and_duplicate_ids_are_replaced() {
        let s = render_script(&[]).unwrap();
        assert!(!s.contains("require"));
        let mut a = filter("a", vec![], vec![act(ActionType::Stop, None)]);
        a.id = Some("same".into());
        let v = validate(&[a.clone(), a], "me@example.com").unwrap();
        assert_ne!(v[0].id, v[1].id);
    }

    #[test]
    fn api_json_shape() {
        let j = serde_json::json!([{
            "name": "N", "enabled": true, "match": "any",
            "conditions": [{"field": "to_cc", "op": "not_matches", "value": "*x*"}, {"field": "header", "header": "X-Spam", "op": "is", "value": "yes"}],
            "actions": [{"type": "forward_copy", "value": "a@b.co"}, {"type": "mark_read"}]
        }]);
        let fs: Vec<Filter> = serde_json::from_value(j).unwrap();
        assert_eq!(fs[0].match_, Match::Any);
        assert_eq!(fs[0].conditions[1].header.as_deref(), Some("X-Spam"));
        let out = serde_json::to_value(&validate(&fs, "me@example.com").unwrap()).unwrap();
        assert_eq!(out[0]["actions"][1], serde_json::json!({"type": "mark_read"}));
        assert_eq!(out[0]["match"], "any");
        assert!(serde_json::from_value::<Vec<Filter>>(serde_json::json!([{"name": "x", "actions": [{"type": "execute"}]}])).is_err());
    }
}
