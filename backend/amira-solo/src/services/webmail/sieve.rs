//! ManageSieve (RFC 5804) client, the vacation script and the active script.
//!
//! The panel had no Sieve mechanism of its own (the mailbox autoresponder
//! columns were stored but never applied), so vacation lives in the script
//! `amira-vacation` and the filters (see `filters.rs`) in `amira-filters`,
//! written over ManageSieve with the Dovecot master user (SASL PLAIN,
//! authzid = mailbox, authcid = master user). Only one script can be active:
//! `amira-main`, which includes both and the script that was active before
//! (e.g. Roundcube's filters) — see [`ROOT_SCRIPT`]. The settings are kept
//! as JSON in a comment of each script, so the scripts themselves are the
//! single source of truth.

use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use super::stream::{self, MailStream};
use super::{WmError, LOG_TARGET};
use crate::config::WebmailConfig;

/// Name of the vacation script.
pub const SCRIPT_NAME: &str = "amira-vacation";
const META_PREFIX: &str = "# amira-meta: ";
const MAX_LINE: usize = 64 * 1024;
const MAX_LITERAL: usize = 1024 * 1024;

/// Vacation settings (API shape).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vacation {
    pub enabled: bool,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Meta {
    #[serde(flatten)]
    vacation: Vacation,
    /// Script that was active before vacation took over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    No,
    Bye,
}

struct Reply {
    status: Status,
    text: String,
    /// Data lines before the status line; literals are inlined as items.
    items: Vec<Vec<String>>,
}

/// A logged-in ManageSieve connection.
pub struct SieveConn {
    io: BufReader<MailStream>,
}

impl SieveConn {
    /// Connect, STARTTLS when offered, and log in as the mailbox via the
    /// master user.
    pub async fn connect(cfg: &WebmailConfig, mailbox: &str) -> Result<Self, WmError> {
        let unavailable = |e: String| {
            tracing::warn!(target: LOG_TARGET, error = %e, "ManageSieve unavailable");
            WmError::mail_unavailable("The filter service (ManageSieve) is not reachable")
        };
        let host = cfg.sieve_host.as_str();
        // From 127.0.0.2 like IMAP (unless an old master-users entry refused
        // that). ManageSieve has no ID command; this is a master login only.
        let tcp = stream::connect_from(host, cfg.sieve_port, super::imap::master_from_trusted_source()).await.map_err(|e| unavailable(e.to_string()))?;
        let mut conn = Self { io: BufReader::new(MailStream::Plain(tcp)) };
        let greeting = conn.read_reply().await.map_err(unavailable)?;
        let caps = capability_names(&greeting.items);
        if caps.iter().any(|c| c == "STARTTLS") {
            conn.send("STARTTLS\r\n").await.map_err(unavailable)?;
            let r = conn.read_reply().await.map_err(unavailable)?;
            if r.status != Status::Ok {
                return Err(unavailable(format!("STARTTLS refused: {}", r.text)));
            }
            let MailStream::Plain(tcp) = conn.io.into_inner() else {
                return Err(unavailable("unexpected stream state".to_owned()));
            };
            let tls = stream::upgrade(tcp, host).await.map_err(|e| unavailable(e.to_string()))?;
            conn = Self { io: BufReader::new(tls) };
            // RFC 5804: the server sends its capabilities again after TLS.
            let _ = conn.read_reply().await.map_err(unavailable)?;
        } else if !stream::is_loopback(host) {
            return Err(unavailable(format!("{host} does not offer STARTTLS")));
        }

        // authzid = mailbox, authcid = master user; then the `*` separator form.
        let attempts = [
            format!("{mailbox}\0{}\0{}", cfg.master_user, cfg.master_password),
            format!("\0{mailbox}*{}\0{}", cfg.master_user, cfg.master_password),
        ];
        for (i, sasl) in attempts.iter().enumerate() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(sasl.as_bytes());
            conn.send(&format!("AUTHENTICATE \"PLAIN\" \"{b64}\"\r\n")).await.map_err(unavailable)?;
            let r = conn.read_reply().await.map_err(unavailable)?;
            match r.status {
                Status::Ok => return Ok(conn),
                Status::No if i == 0 => continue,
                _ => {
                    tracing::error!(target: LOG_TARGET, reply = %r.text, "ManageSieve refused the webmail master login");
                    return Err(WmError::mail_unavailable("The filter service refused the webmail service login"));
                }
            }
        }
        Err(WmError::mail_unavailable("The filter service refused the webmail service login"))
    }

    async fn send(&mut self, s: &str) -> Result<(), String> {
        self.io.get_mut().write_all(s.as_bytes()).await.map_err(|e| e.to_string())?;
        self.io.get_mut().flush().await.map_err(|e| e.to_string())
    }

    async fn read_line(&mut self) -> Result<String, String> {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), (&mut self.io).take(MAX_LINE as u64).read_until(b'\n', &mut buf))
            .await
            .map_err(|_| "timeout".to_owned())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed".to_owned());
        }
        while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            buf.pop();
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn read_reply(&mut self) -> Result<Reply, String> {
        let mut items = Vec::new();
        loop {
            let line = self.read_line().await?;
            let upper = line.to_ascii_uppercase();
            let status = if upper == "OK" || upper.starts_with("OK ") {
                Some(Status::Ok)
            } else if upper == "NO" || upper.starts_with("NO ") {
                Some(Status::No)
            } else if upper == "BYE" || upper.starts_with("BYE ") {
                Some(Status::Bye)
            } else {
                None
            };
            if let Some(status) = status {
                let mut text = line.split_once(' ').map(|x| x.1).unwrap_or("").to_owned();
                // `NO (CODE) {N}` — the human text follows as a literal
                // (Pigeonhole sends multi-line compile errors this way).
                if let Some(n) = literal_len(&text) {
                    if n > MAX_LITERAL {
                        return Err("literal too large".to_owned());
                    }
                    let mut data = vec![0u8; n];
                    tokio::time::timeout(std::time::Duration::from_secs(30), self.io.read_exact(&mut data))
                        .await
                        .map_err(|_| "timeout".to_owned())?
                        .map_err(|e| e.to_string())?;
                    let _ = self.read_line().await?;
                    let code = text.rsplit_once('{').map(|(c, _)| c.trim()).unwrap_or("");
                    text = format!("{code} {}", String::from_utf8_lossy(&data)).trim().to_owned();
                }
                return Ok(Reply { status, text, items });
            }
            let mut parts = tokenize(&line);
            // A trailing literal marker `{N}` / `{N+}` means N raw bytes follow.
            if let Some(n) = literal_len(&line) {
                if n > MAX_LITERAL {
                    return Err("literal too large".to_owned());
                }
                parts.retain(|p| !p.starts_with('{'));
                let mut data = vec![0u8; n];
                tokio::time::timeout(std::time::Duration::from_secs(30), self.io.read_exact(&mut data))
                    .await
                    .map_err(|_| "timeout".to_owned())?
                    .map_err(|e| e.to_string())?;
                parts.push(String::from_utf8_lossy(&data).into_owned());
                // The rest of the line after the literal (usually empty).
                let rest = self.read_line().await?;
                parts.extend(tokenize(&rest));
            }
            items.push(parts);
        }
    }

    async fn command(&mut self, cmd: &str) -> Result<Reply, WmError> {
        self.send(cmd).await.map_err(|e| WmError::mail_unavailable(format!("ManageSieve: {e}")))?;
        self.read_reply().await.map_err(|e| WmError::mail_unavailable(format!("ManageSieve: {e}")))
    }

    /// `(name, active)` of every script.
    async fn list_scripts(&mut self) -> Result<Vec<(String, bool)>, WmError> {
        let r = self.command("LISTSCRIPTS\r\n").await?;
        if r.status != Status::Ok {
            return Err(WmError::mail_unavailable(format!("LISTSCRIPTS failed: {}", r.text)));
        }
        Ok(r.items
            .into_iter()
            .filter_map(|mut it| {
                if it.is_empty() {
                    return None;
                }
                let name = it.remove(0);
                let active = it.iter().any(|t| t.eq_ignore_ascii_case("ACTIVE"));
                Some((name, active))
            })
            .collect())
    }

    async fn get_script(&mut self, name: &str) -> Result<Option<String>, WmError> {
        let r = self.command(&format!("GETSCRIPT {}\r\n", sieve_string(name))).await?;
        match r.status {
            Status::Ok => Ok(r.items.into_iter().flatten().next()),
            _ => Ok(None),
        }
    }

    /// Upload (and so compile-check) a script. `what` names it in the error
    /// shown to the user, e.g. "vacation reply".
    async fn put_script(&mut self, name: &str, script: &str, what: &str) -> Result<(), WmError> {
        let r = self
            .command(&format!("PUTSCRIPT {} {{{}+}}\r\n{script}\r\n", sieve_string(name), script.len()))
            .await?;
        if r.status != Status::Ok {
            tracing::warn!(target: LOG_TARGET, script = name, reply = %r.text, "ManageSieve refused a generated script");
            return Err(WmError::bad_request(format!("The mail server refused the {what}: {}", readable_refusal(&r.text))));
        }
        Ok(())
    }

    async fn set_active(&mut self, name: &str) -> Result<(), WmError> {
        let r = self.command(&format!("SETACTIVE {}\r\n", sieve_string(name))).await?;
        if r.status != Status::Ok {
            return Err(WmError::mail_unavailable(format!("SETACTIVE failed: {}", r.text)));
        }
        Ok(())
    }

    /// Log out (best effort).
    pub async fn logout(mut self) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), self.send("LOGOUT\r\n")).await;
    }
}

/// `N` of a trailing literal marker `{N}` / `{N+}`.
fn literal_len(line: &str) -> Option<usize> {
    line.trim_end().strip_suffix('}').and_then(|l| l.rsplit_once('{')).and_then(|(_, n)| n.trim_end_matches('+').parse::<usize>().ok())
}

/// Readable text of a ManageSieve `NO`: response code and quotes removed,
/// one line, bounded.
fn readable_refusal(text: &str) -> String {
    let mut t = text.trim();
    if t.starts_with('(') {
        if let Some(end) = t.find(')') {
            t = t[end + 1..].trim();
        }
    }
    let unquoted = if t.starts_with('"') { tokenize(t).into_iter().next().unwrap_or_default() } else { t.to_owned() };
    let one: String = unquoted
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(400)
        .collect();
    if one.is_empty() { "no reason given".to_owned() } else { one }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut s = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(n) = chars.next() {
                            s.push(n);
                        }
                    }
                    '"' => break,
                    c => s.push(c),
                }
            }
            out.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                s.push(c);
                chars.next();
            }
            out.push(s);
        }
    }
    out
}

fn capability_names(items: &[Vec<String>]) -> Vec<String> {
    items.iter().filter_map(|i| i.first()).map(|s| s.to_ascii_uppercase()).collect()
}

/// A quoted string for ManageSieve / Sieve.
#[must_use]
pub fn sieve_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `YYYY-MM-DD` dates only.
fn valid_date(d: &str) -> bool {
    chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok()
}

/// Validate vacation settings from the API.
pub fn validate(v: &Vacation) -> Result<Vacation, WmError> {
    let subject = v.subject.trim().to_owned();
    if subject.contains(['\r', '\n']) || subject.chars().count() > 200 {
        return Err(WmError::bad_request("Subject must be at most 200 characters on one line"));
    }
    let body = v.body.replace("\r\n", "\n").replace('\r', "\n");
    if body.chars().count() > 10_000 || body.contains('\0') {
        return Err(WmError::bad_request("Message must be at most 10000 characters"));
    }
    if v.enabled && body.trim().is_empty() {
        return Err(WmError::bad_request("Write the message to send"));
    }
    let norm = |d: &Option<String>| -> Result<Option<String>, WmError> {
        match d.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(d) if valid_date(d) => Ok(Some(d.to_owned())),
            Some(_) => Err(WmError::bad_request("Dates must look like 2026-10-31")),
        }
    };
    let start_date = norm(&v.start_date)?;
    let end_date = norm(&v.end_date)?;
    if let (Some(s), Some(e)) = (&start_date, &end_date) {
        if e < s {
            return Err(WmError::bad_request("The end date is before the start date"));
        }
    }
    Ok(Vacation { enabled: v.enabled, subject, body, start_date, end_date })
}

/// The Sieve script for `v` (sent from `mailbox`), including `include` when
/// another script was active before.
#[must_use]
pub fn render_script(v: &Vacation, mailbox: &str, include: Option<&str>) -> String {
    let meta = Meta { vacation: v.clone(), include: include.map(str::to_owned) };
    let meta_json = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_owned());
    let mut requires = vec!["\"vacation\""];
    let mut conds = Vec::new();
    if let Some(s) = &v.start_date {
        conds.push(format!("currentdate :value \"ge\" \"date\" {}", sieve_string(s)));
    }
    if let Some(e) = &v.end_date {
        conds.push(format!("currentdate :value \"le\" \"date\" {}", sieve_string(e)));
    }
    if !conds.is_empty() {
        requires.extend(["\"date\"", "\"relational\""]);
    }
    if include.is_some() {
        requires.push("\"include\"");
    }
    let subject = if v.subject.is_empty() { String::new() } else { format!(":subject {} ", sieve_string(&v.subject)) };
    let action = format!(
        "vacation :days 1 {subject}:from {} {};",
        sieve_string(mailbox),
        sieve_string(&v.body.replace('\n', "\r\n"))
    );
    let mut s = String::new();
    s.push_str("# Amira Webmail vacation reply. Managed by the panel; edits are overwritten.\r\n");
    s.push_str(META_PREFIX);
    s.push_str(&meta_json);
    s.push_str("\r\n");
    s.push_str(&format!("require [{}];\r\n", requires.join(", ")));
    if v.enabled {
        if conds.is_empty() {
            s.push_str(&action);
            s.push_str("\r\n");
        } else {
            s.push_str(&format!("if allof ({}) {{\r\n    {action}\r\n}}\r\n", conds.join(", ")));
        }
    }
    if let Some(inc) = include {
        s.push_str(&format!("include :personal {};\r\n", sieve_string(inc)));
    }
    s
}

fn parse_meta(script: &str) -> Option<Meta> {
    parse_meta_line(script)
}

fn parse_meta_line<T: serde::de::DeserializeOwned>(script: &str) -> Option<T> {
    script.lines().find_map(|l| l.trim_end().strip_prefix(META_PREFIX)).and_then(|j| serde_json::from_str(j).ok())
}

// ── The active script: vacation + filters + the previous webmail's rules ──
//
// Only one Sieve script can be active. Since phase 2 the panel keeps that
// slot for `amira-main`, which only includes the others, in this order:
//   1. `amira-vacation` (when the reply is on),
//   2. `amira-filters` (when a filter is enabled),
//   3. the script that was active before the panel took over — Roundcube's
//      `roundcube` filter set on upgraded servers ("legacy"), unless the
//      user turned it off.
// Each part is uploaded (and compile-checked) on its own; `:optional` keeps
// the root valid if a part is missing. A `stop` in the filters also skips
// the legacy rules, as it would in one script. The 1.13 layout (the
// vacation script active and including the legacy script itself) is
// converted on the next save.

/// Name of the active (root) script.
pub const ROOT_SCRIPT: &str = "amira-main";
/// Longest legacy script text returned to the UI.
const MAX_LEGACY_TEXT: usize = 64 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RootMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy: Option<String>,
    #[serde(default = "default_true")]
    legacy_enabled: bool,
}

fn default_true() -> bool {
    true
}

fn is_ours(name: &str) -> bool {
    name == ROOT_SCRIPT || name == SCRIPT_NAME || name == super::filters::SCRIPT_NAME
}

/// What the mail server holds for one mailbox.
#[derive(Debug, Default)]
struct SieveState {
    scripts: Vec<(String, bool)>,
    root: Option<RootMeta>,
    vacation: Option<Meta>,
    filters: Vec<super::filters::Filter>,
}

impl SieveState {
    fn active(&self) -> Option<&str> {
        self.scripts.iter().find(|(_, a)| *a).map(|(n, _)| n.as_str())
    }

    fn exists(&self, name: &str) -> bool {
        self.scripts.iter().any(|(n, _)| n == name)
    }

    /// Whether the vacation reply runs now.
    fn vacation_on(&self) -> bool {
        self.vacation.as_ref().is_some_and(|m| m.vacation.enabled) && matches!(self.active(), Some(ROOT_SCRIPT | SCRIPT_NAME))
    }

    /// The previous webmail's script and whether it should keep running:
    /// a non-panel script that is active now (it was activated after us),
    /// else the one recorded in the root, else the one the 1.13 vacation
    /// script included.
    fn legacy(&self) -> Option<(String, bool)> {
        if let Some(n) = self.active().filter(|n| !is_ours(n)) {
            return Some((n.to_owned(), true));
        }
        if let Some(r) = &self.root {
            if let Some(l) = r.legacy.as_deref().filter(|l| self.exists(l) && !is_ours(l)) {
                return Some((l.to_owned(), r.legacy_enabled));
            }
        }
        self.vacation
            .as_ref()
            .and_then(|m| m.include.clone())
            .filter(|l| self.exists(l) && !is_ours(l))
            .map(|l| (l, true))
    }

    /// Whether the legacy script runs now.
    fn legacy_applied(&self, name: &str) -> bool {
        match self.active() {
            Some(a) if a == name => true,
            Some(ROOT_SCRIPT) => self.root.as_ref().is_some_and(|r| r.legacy.as_deref() == Some(name) && r.legacy_enabled),
            Some(SCRIPT_NAME) => self.vacation.as_ref().and_then(|m| m.include.as_deref()) == Some(name),
            _ => false,
        }
    }
}

/// The root script.
#[must_use]
fn render_root(vacation: bool, filters: bool, legacy: Option<(&str, bool)>) -> String {
    let meta = RootMeta { legacy: legacy.map(|(n, _)| n.to_owned()), legacy_enabled: legacy.is_none_or(|(_, e)| e) };
    let meta_json = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_owned());
    let mut s = String::new();
    s.push_str("# Amira Webmail: the active Sieve script. Managed by the panel; edits are overwritten.\r\n");
    s.push_str(META_PREFIX);
    s.push_str(&meta_json);
    s.push_str("\r\n");
    s.push_str("require [\"include\"];\r\n");
    if vacation {
        s.push_str(&format!("include :personal :optional {};\r\n", sieve_string(SCRIPT_NAME)));
    }
    if filters {
        s.push_str(&format!("include :personal :optional {};\r\n", sieve_string(super::filters::SCRIPT_NAME)));
    }
    if let Some((name, true)) = legacy {
        s.push_str(&format!("include :personal :optional {};\r\n", sieve_string(name)));
    }
    s
}

impl SieveConn {
    async fn load_state(&mut self) -> Result<SieveState, WmError> {
        let scripts = self.list_scripts().await?;
        let mut st = SieveState { scripts, ..Default::default() };
        if st.exists(ROOT_SCRIPT) {
            st.root = self.get_script(ROOT_SCRIPT).await?.as_deref().map(|s| parse_meta_line(s).unwrap_or_default());
        }
        if st.exists(SCRIPT_NAME) {
            st.vacation = self.get_script(SCRIPT_NAME).await?.as_deref().and_then(parse_meta);
        }
        if st.exists(super::filters::SCRIPT_NAME) {
            st.filters = self.get_script(super::filters::SCRIPT_NAME).await?.as_deref().map(super::filters::parse_script).unwrap_or_default();
        }
        Ok(st)
    }

    /// 1.13 vacation scripts included the legacy script themselves; the
    /// root does that now, so rewrite them without it.
    async fn drop_vacation_include(&mut self, st: &SieveState, mailbox: &str) -> Result<(), WmError> {
        if let Some(m) = st.vacation.as_ref().filter(|m| m.include.is_some()) {
            self.put_script(SCRIPT_NAME, &render_script(&m.vacation, mailbox, None), "vacation reply").await?;
        }
        Ok(())
    }

    /// Write the root and make it active — or deactivate every script when
    /// nothing is left to run (the root stays, remembering the legacy name).
    async fn sync_root(&mut self, vacation: bool, filters: bool, legacy: Option<(&str, bool)>) -> Result<(), WmError> {
        self.put_script(ROOT_SCRIPT, &render_root(vacation, filters, legacy), "filter set-up").await?;
        let anything = vacation || filters || legacy.is_some_and(|(_, e)| e);
        self.set_active(if anything { ROOT_SCRIPT } else { "" }).await
    }
}

/// Current vacation settings of a mailbox.
pub async fn get_vacation(cfg: &WebmailConfig, mailbox: &str) -> Result<Vacation, WmError> {
    let mut c = SieveConn::connect(cfg, mailbox).await?;
    let st = c.load_state().await?;
    c.logout().await;
    let mut v = st.vacation.as_ref().map(|m| m.vacation.clone()).unwrap_or_default();
    v.enabled = st.vacation_on();
    Ok(v)
}

/// Save vacation settings and (de)activate the reply.
pub async fn set_vacation(cfg: &WebmailConfig, mailbox: &str, v: &Vacation) -> Result<Vacation, WmError> {
    let v = validate(v)?;
    let mut c = SieveConn::connect(cfg, mailbox).await?;
    let st = c.load_state().await?;
    let legacy = st.legacy();
    c.put_script(SCRIPT_NAME, &render_script(&v, mailbox, None), "vacation reply").await?;
    let filters_on = super::filters::any_enabled(&st.filters);
    c.sync_root(v.enabled, filters_on, legacy.as_ref().map(|(n, e)| (n.as_str(), *e))).await?;
    c.logout().await;
    Ok(v)
}

/// Rules of the previous webmail (API shape).
#[derive(Debug, Clone, Serialize)]
pub struct LegacyRules {
    pub name: String,
    /// Whether they run now (after the panel's filters).
    pub enabled: bool,
    /// The script text, read-only (cut at 64 KiB).
    pub script: String,
}

/// `GET /filters` response.
#[derive(Debug, Clone, Serialize)]
pub struct FiltersView {
    pub filters: Vec<super::filters::Filter>,
    pub legacy: Option<LegacyRules>,
    pub limits: super::filters::Limits,
}

async fn filters_view(c: &mut SieveConn, st: &SieveState) -> Result<FiltersView, WmError> {
    let legacy = match st.legacy() {
        Some((name, _)) => {
            let mut script = c.get_script(&name).await?.unwrap_or_default();
            if script.len() > MAX_LEGACY_TEXT {
                let mut cut = MAX_LEGACY_TEXT;
                while !script.is_char_boundary(cut) {
                    cut -= 1;
                }
                script.truncate(cut);
                script.push_str("\n…");
            }
            Some(LegacyRules { enabled: st.legacy_applied(&name), name, script })
        }
        None => None,
    };
    Ok(FiltersView { filters: st.filters.clone(), legacy, limits: super::filters::limits() })
}

/// The mailbox's filters, and the previous webmail's rules if any.
pub async fn get_filters(cfg: &WebmailConfig, mailbox: &str) -> Result<FiltersView, WmError> {
    let mut c = SieveConn::connect(cfg, mailbox).await?;
    let st = c.load_state().await?;
    let view = filters_view(&mut c, &st).await;
    c.logout().await;
    view
}

/// Replace the filters (the whole ordered list).
pub async fn set_filters(cfg: &WebmailConfig, mailbox: &str, list: &[super::filters::Filter]) -> Result<FiltersView, WmError> {
    let list = super::filters::validate(list, mailbox)?;
    let script = super::filters::render_script(&list)?;
    let mut c = SieveConn::connect(cfg, mailbox).await?;
    let mut st = c.load_state().await?;
    let legacy = st.legacy();
    c.put_script(super::filters::SCRIPT_NAME, &script, "filters").await?;
    c.drop_vacation_include(&st, mailbox).await?;
    c.sync_root(st.vacation_on(), super::filters::any_enabled(&list), legacy.as_ref().map(|(n, e)| (n.as_str(), *e))).await?;
    // Report what is on the server now.
    st = c.load_state().await?;
    let view = filters_view(&mut c, &st).await;
    c.logout().await;
    view
}

/// Turn the previous webmail's rules on or off.
pub async fn set_legacy_enabled(cfg: &WebmailConfig, mailbox: &str, enabled: bool) -> Result<FiltersView, WmError> {
    let mut c = SieveConn::connect(cfg, mailbox).await?;
    let mut st = c.load_state().await?;
    let Some((name, _)) = st.legacy() else {
        c.logout().await;
        return Err(WmError::not_found("There are no rules from a previous webmail"));
    };
    c.drop_vacation_include(&st, mailbox).await?;
    c.sync_root(st.vacation_on(), super::filters::any_enabled(&st.filters), Some((&name, enabled))).await?;
    st = c.load_state().await?;
    let view = filters_view(&mut c, &st).await;
    c.logout().await;
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_rendering_and_meta_round_trip() {
        let v = Vacation {
            enabled: true,
            subject: "Away \"until\" Monday".into(),
            body: "Hi,\nI'm away.\\o/".into(),
            start_date: Some("2026-10-01".into()),
            end_date: Some("2026-10-31".into()),
        };
        let s = render_script(&v, "me@example.com", Some("roundcube"));
        assert!(s.contains("require [\"vacation\", \"date\", \"relational\", \"include\"];"), "{s}");
        assert!(s.contains("currentdate :value \"ge\" \"date\" \"2026-10-01\""), "{s}");
        assert!(s.contains(":subject \"Away \\\"until\\\" Monday\""), "{s}");
        assert!(s.contains(":from \"me@example.com\""), "{s}");
        assert!(s.contains("I'm away.\\\\o/"), "{s}");
        assert!(s.contains("include :personal \"roundcube\";"), "{s}");
        let meta = parse_meta(&s).unwrap();
        assert_eq!(meta.vacation, v);
        assert_eq!(meta.include.as_deref(), Some("roundcube"));
        // The meta comment is one line even when the body has newlines.
        assert_eq!(s.lines().filter(|l| l.starts_with(META_PREFIX)).count(), 1);
    }

    #[test]
    fn disabled_script_has_no_action() {
        let v = Vacation { enabled: false, subject: "x".into(), body: "y".into(), ..Default::default() };
        let s = render_script(&v, "me@example.com", None);
        assert!(!s.contains("vacation :days"), "{s}");
        assert_eq!(parse_meta(&s).unwrap().vacation, v);
    }

    #[test]
    fn vacation_validation() {
        let ok = validate(&Vacation { enabled: true, subject: "s".into(), body: "b\r\nc".into(), start_date: Some(" 2026-01-02 ".into()), end_date: None }).unwrap();
        assert_eq!(ok.body, "b\nc");
        assert_eq!(ok.start_date.as_deref(), Some("2026-01-02"));
        assert!(validate(&Vacation { enabled: true, subject: "a\nb".into(), body: "x".into(), ..Default::default() }).is_err());
        assert!(validate(&Vacation { enabled: true, subject: "a".into(), body: "".into(), ..Default::default() }).is_err());
        assert!(validate(&Vacation { enabled: false, body: "x".into(), start_date: Some("01/02/2026".into()), ..Default::default() }).is_err());
        assert!(validate(&Vacation { enabled: false, body: "x".into(), start_date: Some("2026-02-02".into()), end_date: Some("2026-01-01".into()), ..Default::default() }).is_err());
    }

    fn st(scripts: &[(&str, bool)]) -> SieveState {
        SieveState { scripts: scripts.iter().map(|(n, a)| ((*n).to_owned(), *a)).collect(), ..Default::default() }
    }

    #[test]
    fn root_includes_parts_in_order() {
        let s = render_root(true, true, Some(("roundcube", true)));
        let v = s.find("include :personal :optional \"amira-vacation\";").unwrap();
        let f = s.find("include :personal :optional \"amira-filters\";").unwrap();
        let l = s.find("include :personal :optional \"roundcube\";").unwrap();
        assert!(v < f && f < l, "{s}");
        assert!(s.contains("require [\"include\"];"));
        let meta: RootMeta = parse_meta_line(&s).unwrap();
        assert_eq!(meta.legacy.as_deref(), Some("roundcube"));
        assert!(meta.legacy_enabled);
        // legacy turned off: remembered, not included
        let s = render_root(false, true, Some(("my \"rules\"", false)));
        assert!(!s.lines().any(|l| l.starts_with("include") && l.contains("rules")), "{s}");
        let meta: RootMeta = parse_meta_line(&s).unwrap();
        assert_eq!(meta.legacy.as_deref(), Some("my \"rules\""));
        assert!(!meta.legacy_enabled);
        assert!(!render_root(false, false, None).contains("include :personal"));
    }

    #[test]
    fn legacy_detection() {
        // Roundcube's set active, nothing of ours yet.
        let s = st(&[("roundcube", true)]);
        assert_eq!(s.legacy(), Some(("roundcube".to_owned(), true)));
        assert!(s.legacy_applied("roundcube"));
        // 1.13 layout: vacation active, including roundcube.
        let mut s = st(&[("roundcube", false), (SCRIPT_NAME, true)]);
        s.vacation = Some(Meta { vacation: Vacation { enabled: true, body: "x".into(), ..Default::default() }, include: Some("roundcube".into()) });
        assert_eq!(s.legacy(), Some(("roundcube".to_owned(), true)));
        assert!(s.legacy_applied("roundcube"));
        assert!(s.vacation_on());
        // Phase 2 root, legacy switched off.
        let mut s = st(&[("roundcube", false), (ROOT_SCRIPT, true), (SCRIPT_NAME, false)]);
        s.root = Some(RootMeta { legacy: Some("roundcube".into()), legacy_enabled: false });
        assert_eq!(s.legacy(), Some(("roundcube".to_owned(), false)));
        assert!(!s.legacy_applied("roundcube"));
        assert!(!s.vacation_on(), "no vacation meta");
        // The legacy script was deleted meanwhile.
        let mut s = st(&[(ROOT_SCRIPT, true)]);
        s.root = Some(RootMeta { legacy: Some("roundcube".into()), legacy_enabled: true });
        assert_eq!(s.legacy(), None);
        // Our own scripts are never legacy.
        assert_eq!(st(&[(super::super::filters::SCRIPT_NAME, true)]).legacy(), None);
        assert_eq!(st(&[]).legacy(), None);
    }

    #[test]
    fn refusal_text_is_readable() {
        assert_eq!(readable_refusal("\"line 3: unknown command 'x'\""), "line 3: unknown command 'x'");
        assert_eq!(readable_refusal("(QUOTA/MAXSIZE) \"Script is too large\""), "Script is too large");
        assert_eq!(readable_refusal("(NONEXISTENT) line 1: a\r\nline 2: b"), "line 1: a line 2: b");
        assert_eq!(readable_refusal(""), "no reason given");
        assert_eq!(literal_len("NO {12}"), Some(12));
        assert_eq!(literal_len("\"x\" {5+}"), Some(5));
        assert_eq!(literal_len("NO \"x\""), None);
    }

    #[test]
    fn tokenizer() {
        assert_eq!(tokenize("\"amira-vacation\" ACTIVE"), vec!["amira-vacation", "ACTIVE"]);
        assert_eq!(tokenize("\"SIEVE\" \"fileinto vacation\""), vec!["SIEVE", "fileinto vacation"]);
        assert_eq!(tokenize("\"a\\\"b\""), vec!["a\"b"]);
    }
}
