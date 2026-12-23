//! IMAP side of webmail: connections, the per-session pool, and every
//! mailbox operation the API needs.
//!
//! Connections log in as `<mailbox>*<master_user>` (Dovecot master user).
//! Each webmail session gets at most [`PER_SESSION_CONNECTIONS`] pooled
//! connections, closed after [`IDLE_CLOSE`] without use; the server-wide
//! number is capped by `[webmail] max_imap_connections`. A connection is put
//! back only after an operation finished cleanly (OK, or a tagged NO/BAD); a
//! dropped request (client gone mid-command) or a protocol error closes it,
//! so a half-read response can never leak into the next request.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_imap::imap_proto::types::{
    AttributeValue, BodyStructure, MailboxDatum, NameAttribute, Response, ResponseCode, SectionPath,
    MessageSection, StatusAttribute, Status,
};
use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::mime::{self, Leaf};
use super::stream::{self, MailStream};
use super::utf7;
use super::LOG_TARGET;
use crate::config::WebmailConfig;

/// An authenticated IMAP session over a plain or STARTTLS stream.
pub type ImapSession = async_imap::Session<MailStream>;

/// Pooled connections per webmail session.
pub const PER_SESSION_CONNECTIONS: usize = 2;
/// A pooled connection unused for this long is logged out.
pub const IDLE_CLOSE: Duration = Duration::from_secs(300);
/// A pooled connection unused for this long is checked with NOOP first.
const RECHECK_AFTER: Duration = Duration::from_secs(60);
/// Longest single IMAP operation.
pub const OP_TIMEOUT: Duration = Duration::from_secs(120);
/// Most UIDs accepted in one bulk request.
pub const MAX_UIDS: usize = 1000;

/// IMAP failure, split by whether the connection is still usable.
#[derive(Debug, thiserror::Error)]
pub enum ImapError {
    /// Tagged NO: the command was refused; the connection is fine.
    #[error("NO {0}")]
    No(String),
    /// Tagged BAD or a refused argument; the connection is fine.
    #[error("BAD {0}")]
    Bad(String),
    /// No connection slot free.
    #[error("too many IMAP connections")]
    Busy,
    /// Dovecot refused the master-user login.
    #[error("master login refused: {0}")]
    MasterLogin(String),
    /// TCP / TLS / greeting failure.
    #[error("connect: {0}")]
    Connect(String),
    /// Dovecot answered the LOGIN with a temporary or internal failure
    /// (`[UNAVAILABLE]`, `[SERVERBUG]`): its auth service could not decide.
    /// Never a wrong password (nothing for fail2ban or a failure count).
    #[error("temporary authentication failure: {0}")]
    TempAuth(String),
    /// I/O or parse failure mid-command; the connection is unusable.
    #[error("protocol: {0}")]
    Protocol(String),
    /// The operation took longer than [`OP_TIMEOUT`].
    #[error("timeout")]
    Timeout,
}

impl ImapError {
    /// True when the connection can be reused after this error.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::No(_) | Self::Bad(_))
    }
}

impl From<async_imap::error::Error> for ImapError {
    fn from(e: async_imap::error::Error) -> Self {
        use async_imap::error::Error as E;
        match e {
            E::No(m) => Self::No(m),
            E::Bad(m) => Self::Bad(m),
            // Validation happens before anything is sent.
            E::Validate(v) => Self::Bad(v.to_string()),
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<std::io::Error> for ImapError {
    fn from(e: std::io::Error) -> Self {
        Self::Protocol(e.to_string())
    }
}

/// Server capabilities this client uses.
#[derive(Debug, Clone, Default)]
pub struct Caps {
    pub r#move: bool,
    pub sort: bool,
    pub list_extended: bool,
    pub list_status: bool,
    pub quota: bool,
    pub idle: bool,
}

impl Caps {
    fn from_atoms<'a>(atoms: impl Iterator<Item = &'a str>) -> Self {
        let set: HashSet<String> = atoms.map(str::to_ascii_uppercase).collect();
        Self {
            r#move: set.contains("MOVE"),
            sort: set.contains("SORT"),
            list_extended: set.contains("LIST-EXTENDED"),
            list_status: set.contains("LIST-STATUS"),
            quota: set.contains("QUOTA"),
            idle: set.contains("IDLE"),
        }
    }
}

/// How a connection authenticates.
#[derive(Clone, Copy)]
pub enum Login<'a> {
    /// The mailbox's own password (login check only).
    User { mailbox: &'a str, password: &'a str },
    /// Dovecot master user on behalf of the mailbox.
    Master { mailbox: &'a str },
}

/// One logged-in connection.
pub struct Conn {
    pub s: ImapSession,
    pub caps: Caps,
    /// Role → folder path cache, refreshed when folders change.
    pub roles: Option<HashMap<&'static str, String>>,
    last_used: Instant,
    _global: Option<OwnedSemaphorePermit>,
}

/// Set once Dovecot refused a master login made from 127.0.0.2 with the
/// browser's address (`ID x-originating-ip`): an older master-users entry
/// checks `allow_nets=127.0.0.1/32,::1/128` against that address. Master
/// connections then go out unbound and without the address for the life of
/// the process; the installer's `allow_real_nets` entry fixes it for good.
static MASTER_ID_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether master-user connections (IMAP and ManageSieve) still come from
/// [`stream::TRUSTED_SOURCE`]: false after Dovecot refused such a login
/// (an install whose master-users entry predates `allow_real_nets`).
#[must_use]
pub fn master_from_trusted_source() -> bool {
    !MASTER_ID_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The IMAP `ID` command that tells Dovecot the browser's address, so its
/// auth-failure penalty and logs apply to that address and not to the
/// panel's loopback connection (Dovecot honours it from
/// `login_trusted_networks` only). `None` when `client_ip` is not an IP.
///
/// No `x-originating-port`: the proxy does not pass the client port, and
/// Dovecot refuses port 0.
#[must_use]
pub fn id_command(client_ip: &str) -> Option<String> {
    let ip: std::net::IpAddr = client_ip.trim().parse().ok()?;
    Some(format!("ID (\"x-originating-ip\" \"{ip}\")"))
}

/// Open a connection: greeting, STARTTLS when offered, `ID` with the
/// browser's address (when known), LOGIN.
///
/// `Ok(Err(text))` means the server refused the credentials.
pub async fn open(cfg: &WebmailConfig, login: Login<'_>, client_ip: Option<&str>) -> Result<Result<Conn, String>, ImapError> {
    use std::sync::atomic::Ordering;
    let is_master = matches!(login, Login::Master { .. });
    let trusted = !is_master || master_from_trusted_source();
    let id_cmd = client_ip.and_then(id_command).filter(|_| trusted);
    match open_once(cfg, login, id_cmd.as_deref(), trusted).await {
        Err(ImapError::MasterLogin(text)) if is_master && trusted => {
            MASTER_ID_REFUSED.store(true, Ordering::Relaxed);
            tracing::warn!(
                target: LOG_TARGET,
                error = %text,
                "Dovecot refused the webmail master login from 127.0.0.2 with the client address; \
                 retrying from an unbound socket without it (the master-users entry needs \
                 allow_real_nets=127.0.0.1/32,127.0.0.2/32,::1/128 — rerun the installer's webmail step)"
            );
            open_once(cfg, login, None, false).await
        }
        other => other,
    }
}

async fn open_once(cfg: &WebmailConfig, login: Login<'_>, id_cmd: Option<&str>, trusted_source: bool) -> Result<Result<Conn, String>, ImapError> {
    let host = cfg.imap_host.as_str();
    let tcp = stream::connect_from(host, cfg.imap_port, trusted_source)
        .await
        .map_err(|e| ImapError::Connect(e.to_string()))?;
    let mut client = async_imap::Client::new(MailStream::Plain(tcp));
    // Dovecot may first send "* OK Waiting for authentication process to
    // respond.." (no capabilities) and the real greeting after it.
    let mut greeting_caps = Vec::new();
    for _ in 0..3 {
        let greeting = tokio::time::timeout(stream::CONNECT_TIMEOUT, client.read_response())
            .await
            .map_err(|_| ImapError::Connect("no IMAP greeting".to_owned()))?
            .map_err(|e| ImapError::Connect(e.to_string()))?
            .ok_or_else(|| ImapError::Connect("connection closed before greeting".to_owned()))?;
        greeting_caps = greeting_capabilities(greeting.parsed());
        let waiting = matches!(greeting.parsed(), Response::Data { information: Some(i), .. } if i.starts_with("Waiting"));
        if !greeting_caps.is_empty() || !waiting {
            break;
        }
    }
    let starttls = greeting_caps.iter().any(|c| c.eq_ignore_ascii_case("STARTTLS"));

    let client = if starttls {
        client
            .run_command_and_check_ok("STARTTLS", None)
            .await
            .map_err(|e| ImapError::Connect(format!("STARTTLS: {e}")))?;
        let MailStream::Plain(tcp) = client.into_inner() else {
            return Err(ImapError::Connect("unexpected stream state".to_owned()));
        };
        let tls = stream::upgrade(tcp, host)
            .await
            .map_err(|e| ImapError::Connect(format!("TLS: {e}")))?;
        async_imap::Client::new(tls)
    } else if stream::is_loopback(host) {
        client
    } else {
        return Err(ImapError::Connect(format!("{host} does not offer STARTTLS")));
    };

    let mut client = client;
    if let Some(cmd) = id_cmd {
        // Must come before LOGIN. A NO/BAD (server without ID) is harmless.
        match tokio::time::timeout(stream::CONNECT_TIMEOUT, client.run_command_and_check_ok(cmd, None)).await {
            Err(_) => return Err(ImapError::Connect("no answer to ID".to_owned())),
            Ok(Ok(()) | Err(async_imap::error::Error::No(_) | async_imap::error::Error::Bad(_))) => {}
            Ok(Err(e)) => return Err(ImapError::Connect(format!("ID: {e}"))),
        }
    }

    let (user, password, is_master) = match login {
        Login::User { mailbox, password } => (mailbox.to_owned(), password.to_owned(), false),
        Login::Master { mailbox } => (
            format!("{mailbox}*{}", cfg.master_user),
            cfg.master_password.clone(),
            true,
        ),
    };
    let login = tokio::time::timeout(OP_TIMEOUT, client.login_with_capabilities(&user, &password)).await;
    let (mut s, caps) = match login {
        Err(_) => return Err(ImapError::Timeout),
        Ok(Ok(v)) => v,
        Ok(Err((async_imap::error::Error::No(text), _))) => {
            // A temporary auth failure is not a wrong password (and must not
            // feed fail2ban).
            let upper = text.to_ascii_uppercase();
            if upper.contains("[UNAVAILABLE]") || upper.contains("[SERVERBUG]") || upper.contains("TEMPORARY") {
                return Err(ImapError::TempAuth(text));
            }
            if is_master {
                return Err(ImapError::MasterLogin(text));
            }
            return Ok(Err(text));
        }
        Ok(Err((e, _))) => return Err(ImapError::Connect(format!("LOGIN: {e}"))),
    };
    let caps = match caps {
        Some(c) => Caps::from_atoms(c.iter().filter_map(cap_atom)),
        None => {
            let c = s.capabilities().await?;
            Caps::from_atoms(c.iter().filter_map(cap_atom))
        }
    };
    Ok(Ok(Conn { s, caps, roles: None, last_used: Instant::now(), _global: None }))
}

fn cap_atom(c: &async_imap::types::Capability) -> Option<&str> {
    match c {
        async_imap::types::Capability::Atom(a) => Some(a.as_str()),
        _ => None,
    }
}

fn greeting_capabilities(resp: &Response<'_>) -> Vec<String> {
    match resp {
        Response::Data { code: Some(ResponseCode::Capabilities(caps)), .. } => caps
            .iter()
            .filter_map(|c| match c {
                async_imap::imap_proto::types::Capability::Atom(a) => Some(a.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Check a mailbox password with an IMAP LOGIN as that user (then LOGOUT).
/// `Ok(false)` = wrong credentials.
/// `client_ip` (the browser's address) is passed to Dovecot with `ID`.
pub async fn verify_password(cfg: &WebmailConfig, mailbox: &str, password: &str, client_ip: Option<&str>) -> Result<bool, ImapError> {
    match open(cfg, Login::User { mailbox, password }, client_ip).await? {
        Ok(mut conn) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.s.logout()).await;
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

// ── Pool ───────────────────────────────────────────────────────────────

struct Slot {
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<Conn>>,
}

/// Per-session IMAP connection pool with a server-wide cap.
pub struct ImapPool {
    cfg: Arc<WebmailConfig>,
    global: Arc<Semaphore>,
    slots: DashMap<Vec<u8>, Arc<Slot>>,
}

/// A connection checked out of the pool. Call [`Lease::done`] with the
/// operation's result; dropping it without that closes the connection.
pub struct Lease {
    conn: Option<Conn>,
    slot: Arc<Slot>,
    _permit: OwnedSemaphorePermit,
}

impl Lease {
    /// The leased connection.
    pub fn conn(&mut self) -> &mut Conn {
        self.conn.as_mut().expect("lease holds a connection until done")
    }

    /// Return the connection when `r` left it usable, and pass `r` through.
    pub fn done<T>(mut self, r: Result<T, ImapError>) -> Result<T, ImapError> {
        let reuse = match &r {
            Ok(_) => true,
            Err(e) => e.is_clean(),
        };
        if reuse {
            if let Some(mut c) = self.conn.take() {
                c.last_used = Instant::now();
                if let Ok(mut idle) = self.slot.idle.lock() {
                    if idle.len() < PER_SESSION_CONNECTIONS {
                        idle.push(c);
                    }
                }
            }
        }
        r
    }
}

impl ImapPool {
    #[must_use]
    pub fn new(cfg: Arc<WebmailConfig>) -> Self {
        let max = cfg.max_imap_connections.max(PER_SESSION_CONNECTIONS);
        Self { cfg, global: Arc::new(Semaphore::new(max)), slots: DashMap::new() }
    }

    fn slot(&self, key: &[u8]) -> Arc<Slot> {
        self.slots
            .entry(key.to_vec())
            .or_insert_with(|| {
                Arc::new(Slot {
                    permits: Arc::new(Semaphore::new(PER_SESSION_CONNECTIONS)),
                    idle: Mutex::new(Vec::new()),
                })
            })
            .clone()
    }

    /// Check out a master-user connection for `mailbox` in session `key`.
    pub async fn lease(&self, key: &[u8], mailbox: &str) -> Result<Lease, ImapError> {
        self.lease_from(key, mailbox, None).await
    }

    /// [`Self::lease`]; a new connection tells Dovecot `client_ip` (`ID`).
    pub async fn lease_from(&self, key: &[u8], mailbox: &str, client_ip: Option<&str>) -> Result<Lease, ImapError> {
        let slot = self.slot(key);
        let permit = tokio::time::timeout(Duration::from_secs(30), slot.permits.clone().acquire_owned())
            .await
            .map_err(|_| ImapError::Busy)?
            .map_err(|_| ImapError::Busy)?;
        loop {
            let pooled = slot.idle.lock().ok().and_then(|mut v| v.pop());
            let Some(mut c) = pooled else { break };
            if c.last_used.elapsed() >= IDLE_CLOSE {
                continue;
            }
            if c.last_used.elapsed() >= RECHECK_AFTER
                && tokio::time::timeout(Duration::from_secs(5), c.s.noop()).await.map(|r| r.is_err()).unwrap_or(true)
            {
                continue;
            }
            return Ok(Lease { conn: Some(c), slot, _permit: permit });
        }
        let global = match self.global.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.evict_one_idle();
                self.global.clone().try_acquire_owned().map_err(|_| ImapError::Busy)?
            }
        };
        let mut conn = match open(&self.cfg, Login::Master { mailbox }, client_ip).await? {
            Ok(c) => c,
            Err(text) => return Err(ImapError::MasterLogin(text)),
        };
        conn._global = Some(global);
        Ok(Lease { conn: Some(conn), slot, _permit: permit })
    }

    fn evict_one_idle(&self) {
        let mut oldest: Option<(Arc<Slot>, Instant)> = None;
        for entry in &self.slots {
            if let Ok(idle) = entry.value().idle.lock() {
                if let Some(t) = idle.iter().map(|c| c.last_used).min() {
                    if oldest.as_ref().is_none_or(|(_, o)| t < *o) {
                        oldest = Some((entry.value().clone(), t));
                    }
                }
            }
        }
        if let Some((slot, _)) = oldest {
            if let Ok(mut idle) = slot.idle.lock() {
                if let Some(i) = idle.iter().enumerate().min_by_key(|(_, c)| c.last_used).map(|(i, _)| i) {
                    idle.swap_remove(i);
                }
            }
        }
    }

    /// Close connections idle for [`IDLE_CLOSE`]; forget empty sessions.
    pub async fn reap_idle(&self) {
        let mut to_close = Vec::new();
        self.slots.retain(|_, slot| {
            if let Ok(mut idle) = slot.idle.lock() {
                let mut keep = Vec::new();
                for c in idle.drain(..) {
                    if c.last_used.elapsed() >= IDLE_CLOSE {
                        to_close.push(c);
                    } else {
                        keep.push(c);
                    }
                }
                *idle = keep;
                // Keep the slot while a request holds a permit or a connection idles.
                !idle.is_empty() || slot.permits.available_permits() < PER_SESSION_CONNECTIONS
            } else {
                false
            }
        });
        for mut c in to_close {
            let _ = tokio::time::timeout(Duration::from_secs(3), c.s.logout()).await;
        }
    }

    /// Close every pooled connection of a session (logout, session ended).
    pub fn drop_session(&self, key: &[u8]) {
        self.slots.remove(key);
    }
}

// ── Command helpers ────────────────────────────────────────────────────

/// Quote an IMAP string argument. Non-ASCII text goes as a LITERAL+
/// (Dovecot advertises it). CR, LF and NUL are refused.
pub fn quote(s: &str) -> Result<String, ImapError> {
    if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(ImapError::Bad("Text contains line breaks".to_owned()));
    }
    if s.is_ascii() {
        Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
    } else {
        Ok(format!("{{{}+}}\r\n{s}", s.len()))
    }
}

/// Quote a UTF-8 folder path as an IMAP mailbox name (modified UTF-7).
pub fn mailbox_arg(path: &str) -> Result<String, ImapError> {
    validate_folder_path(path)?;
    quote(&utf7::encode(path))
}

/// Folder paths from the API: non-empty, bounded, no control characters.
pub fn validate_folder_path(path: &str) -> Result<(), ImapError> {
    if path.is_empty() || path.len() > 512 || path.chars().any(char::is_control) {
        return Err(ImapError::Bad("Invalid folder".to_owned()));
    }
    Ok(())
}

/// Run a raw command, handing each untagged response to `each`.
pub async fn exec<F>(s: &mut ImapSession, cmd: &str, mut each: F) -> Result<(), ImapError>
where
    F: FnMut(&Response<'_>) + Send,
{
    while s.unsolicited_responses.try_recv().is_ok() {}
    let id = s.run_command(cmd).await?;
    loop {
        let Some(resp) = s.read_response().await? else {
            return Err(ImapError::Protocol("connection closed".to_owned()));
        };
        let parsed = resp.parsed();
        if let Response::Done { tag, status, information, .. } = parsed {
            if *tag == id {
                let info = information.as_deref().unwrap_or("").to_owned();
                return match status {
                    Status::Ok => Ok(()),
                    Status::No => Err(ImapError::No(info)),
                    _ => Err(ImapError::Bad(info)),
                };
            }
            continue;
        }
        each(parsed);
    }
}

/// Run a command whose responses do not matter.
pub async fn exec_ok(s: &mut ImapSession, cmd: &str) -> Result<(), ImapError> {
    exec(s, cmd, |_| {}).await
}

/// UIDs from SEARCH / SORT responses.
async fn exec_ids(s: &mut ImapSession, cmd: &str) -> Result<Vec<u32>, ImapError> {
    let mut out = Vec::new();
    exec(s, cmd, |r| {
        if let Response::MailboxData(MailboxDatum::Search(v) | MailboxDatum::Sort(v)) = r {
            out.extend_from_slice(v);
        }
    })
    .await?;
    Ok(out)
}

/// `(MESSAGES, UNSEEN)` from a STATUS command.
async fn exec_status(s: &mut ImapSession, path: &str) -> Result<Option<(u32, u32)>, ImapError> {
    let mut out = None;
    exec(s, &format!("STATUS {} (MESSAGES UNSEEN)", mailbox_arg(path)?), |r| {
        if let Response::MailboxData(MailboxDatum::Status { status, .. }) = r {
            out = Some(status_counts(status));
        }
    })
    .await?;
    Ok(out)
}

/// Compress sorted UIDs into an IMAP set (`1:3,7,9:10`).
#[must_use]
pub fn uid_set(uids: &[u32]) -> String {
    let mut v: Vec<u32> = uids.iter().copied().filter(|u| *u > 0).collect();
    v.sort_unstable();
    v.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        i += 1;
    }
    out
}

/// Validate UIDs from a request.
pub fn check_uids(uids: &[u32]) -> Result<(), ImapError> {
    if uids.is_empty() || uids.len() > MAX_UIDS || uids.contains(&0) {
        return Err(ImapError::Bad(format!("Give between 1 and {MAX_UIDS} message ids")));
    }
    Ok(())
}

async fn select(c: &mut Conn, path: &str) -> Result<u32, ImapError> {
    let mut exists = 0;
    exec(&mut c.s, &format!("SELECT {}", mailbox_arg(path)?), |r| {
        if let Response::MailboxData(MailboxDatum::Exists(n)) = r {
            exists = *n;
        }
    })
    .await?;
    Ok(exists)
}

// ── Folders ────────────────────────────────────────────────────────────

/// Special-use role of a folder.
pub type Role = &'static str;

/// A folder as the API returns it.
#[derive(Debug, Clone, Serialize)]
pub struct Folder {
    pub path: String,
    pub name: String,
    pub parent: Option<String>,
    pub delimiter: Option<String>,
    pub special_use: Option<Role>,
    pub total: u32,
    pub unread: u32,
    pub subscribed: bool,
    #[serde(skip)]
    pub selectable: bool,
    #[serde(skip)]
    by_attribute: bool,
}

/// Role from RFC 6154 attributes.
fn attribute_role(attrs: &[NameAttribute<'_>]) -> Option<Role> {
    attrs.iter().find_map(|a| match a {
        NameAttribute::Sent => Some("sent"),
        NameAttribute::Drafts => Some("drafts"),
        NameAttribute::Trash => Some("trash"),
        NameAttribute::Junk => Some("junk"),
        NameAttribute::Archive => Some("archive"),
        _ => None,
    })
}

/// Role from a well-known top-level folder name (servers without SPECIAL-USE).
#[must_use]
pub fn name_role(path: &str, delimiter: Option<&str>) -> Option<Role> {
    if path.eq_ignore_ascii_case("INBOX") {
        return Some("inbox");
    }
    // Only top level (or directly under INBOX on INBOX-prefixed servers).
    let leaf = match delimiter.filter(|d| !d.is_empty()) {
        Some(d) => {
            let parts: Vec<&str> = path.split(d).collect();
            match parts.as_slice() {
                [one] => *one,
                [inbox, one] if inbox.eq_ignore_ascii_case("INBOX") => *one,
                _ => return None,
            }
        }
        None => path,
    };
    match leaf.to_ascii_lowercase().as_str() {
        "sent" | "sent items" | "sent messages" | "sent mail" => Some("sent"),
        "drafts" | "draft" => Some("drafts"),
        "trash" | "deleted items" | "deleted messages" | "bin" => Some("trash"),
        "junk" | "spam" | "junk e-mail" | "junk email" | "bulk mail" => Some("junk"),
        "archive" | "archives" => Some("archive"),
        _ => None,
    }
}

/// Canonical name for a role folder that has to be created.
#[must_use]
pub fn canonical_name(role: Role) -> &'static str {
    match role {
        "sent" => "Sent",
        "drafts" => "Drafts",
        "trash" => "Trash",
        "junk" => "Junk",
        "archive" => "Archive",
        _ => "INBOX",
    }
}

/// Give each role to exactly one folder: attribute-marked folders win over
/// name matches, then the canonical name, then the first listed.
pub fn resolve_roles(folders: &mut [Folder]) {
    for role in ["inbox", "sent", "drafts", "trash", "junk", "archive"] {
        let candidates: Vec<usize> = folders
            .iter()
            .enumerate()
            .filter(|(_, f)| f.special_use == Some(role))
            .map(|(i, _)| i)
            .collect();
        if candidates.len() <= 1 {
            continue;
        }
        let rank = |f: &Folder| -> u8 {
            let canonical = f.path.eq_ignore_ascii_case(canonical_name(role));
            match (f.by_attribute, canonical, f.selectable) {
                (_, _, false) => 9,
                (true, true, _) => 0,
                (true, false, _) => 1,
                (false, true, _) => 2,
                (false, false, _) => 3,
            }
        };
        let winner = *candidates.iter().min_by_key(|i| (rank(&folders[**i]), **i)).expect("non-empty");
        for i in candidates {
            if i != winner {
                folders[i].special_use = None;
            }
        }
    }
}

fn build_folder(raw_name: &str, delimiter: Option<&str>, attrs: &[NameAttribute<'_>]) -> Folder {
    let path = utf7::decode(raw_name);
    let path = if path.eq_ignore_ascii_case("INBOX") { "INBOX".to_owned() } else { path };
    let delimiter = delimiter.map(str::to_owned);
    let (parent, name) = match delimiter.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => match path.rsplit_once(d) {
            Some((p, n)) => (Some(p.to_owned()), n.to_owned()),
            None => (None, path.clone()),
        },
        None => (None, path.clone()),
    };
    let by_attr = attribute_role(attrs);
    let special_use = if path == "INBOX" {
        Some("inbox")
    } else {
        by_attr.or_else(|| name_role(&path, delimiter.as_deref()))
    };
    let selectable = !attrs.iter().any(|a| {
        matches!(a, NameAttribute::NoSelect)
            || matches!(a, NameAttribute::Extension(e) if e.eq_ignore_ascii_case("\\NonExistent"))
    });
    // INBOX always exists and is always shown, subscribed or not.
    let subscribed = path == "INBOX"
        || attrs
            .iter()
            .any(|a| matches!(a, NameAttribute::Extension(e) if e.eq_ignore_ascii_case("\\Subscribed")));
    Folder {
        path,
        name,
        parent,
        delimiter,
        special_use,
        total: 0,
        unread: 0,
        subscribed,
        selectable,
        by_attribute: by_attr.is_some(),
    }
}

fn status_counts(attrs: &[StatusAttribute]) -> (u32, u32) {
    let mut total = 0;
    let mut unread = 0;
    for a in attrs {
        match a {
            StatusAttribute::Messages(n) => total = *n,
            StatusAttribute::Unseen(n) => unread = *n,
            _ => {}
        }
    }
    (total, unread)
}

/// List folders with counts and roles.
pub async fn list_folders(c: &mut Conn, with_counts: bool) -> Result<Vec<Folder>, ImapError> {
    let cmd = if c.caps.list_extended && c.caps.list_status && with_counts {
        "LIST \"\" \"*\" RETURN (SUBSCRIBED SPECIAL-USE STATUS (MESSAGES UNSEEN))"
    } else if c.caps.list_extended {
        "LIST \"\" \"*\" RETURN (SUBSCRIBED SPECIAL-USE)"
    } else {
        "LIST \"\" \"*\""
    };
    let mut folders = Vec::new();
    let mut statuses: HashMap<String, (u32, u32)> = HashMap::new();
    exec(&mut c.s, cmd, |r| match r {
        Response::MailboxData(MailboxDatum::List { name_attributes, delimiter, name }) => {
            folders.push(build_folder(name, delimiter.as_deref(), name_attributes));
        }
        Response::MailboxData(MailboxDatum::Status { mailbox, status }) => {
            statuses.insert(utf7::decode(mailbox), status_counts(status));
        }
        _ => {}
    })
    .await?;
    if !c.caps.list_extended {
        let mut subscribed: HashSet<String> = HashSet::new();
        exec(&mut c.s, "LSUB \"\" \"*\"", |r| {
            if let Response::MailboxData(MailboxDatum::List { name, .. }) = r {
                subscribed.insert(utf7::decode(name));
            }
        })
        .await?;
        for f in &mut folders {
            f.subscribed = subscribed.contains(&f.path) || f.path == "INBOX";
        }
    }
    if with_counts {
        for f in &mut folders {
            if !f.selectable {
                continue;
            }
            let counts = match statuses.get(&f.path) {
                Some(c) => Some(*c),
                None => match exec_status(&mut c.s, &f.path).await {
                    Ok(v) => v,
                    Err(e) if e.is_clean() => None,
                    Err(e) => return Err(e),
                },
            };
            if let Some((t, u)) = counts {
                f.total = t;
                f.unread = u;
            }
        }
    }
    resolve_roles(&mut folders);
    // INBOX first, then roles in a fixed order, then the rest by path.
    let order = |f: &Folder| match f.special_use {
        Some("inbox") => 0,
        Some("drafts") => 1,
        Some("sent") => 2,
        Some("archive") => 3,
        Some("junk") => 4,
        Some("trash") => 5,
        _ => 6,
    };
    folders.sort_by(|a, b| {
        let (oa, ob) = (order(a), order(b));
        if oa == 6 && ob == 6 {
            a.path.to_lowercase().cmp(&b.path.to_lowercase())
        } else {
            oa.cmp(&ob)
        }
    });
    c.roles = Some(
        folders
            .iter()
            .filter_map(|f| f.special_use.map(|r| (r, f.path.clone())))
            .collect(),
    );
    Ok(folders)
}

/// Path of the folder with `role`, creating the canonical folder if missing.
pub async fn role_folder(c: &mut Conn, role: Role) -> Result<String, ImapError> {
    if c.roles.is_none() {
        list_folders(c, false).await?;
    }
    if let Some(p) = c.roles.as_ref().and_then(|r| r.get(role)) {
        return Ok(p.clone());
    }
    let name = canonical_name(role);
    create_folder(c, name).await?;
    c.roles.get_or_insert_with(HashMap::new).insert(role, name.to_owned());
    Ok(name.to_owned())
}

/// Role of `path`, from the cached folder list.
pub async fn role_of(c: &mut Conn, path: &str) -> Result<Option<Role>, ImapError> {
    if c.roles.is_none() {
        list_folders(c, false).await?;
    }
    Ok(c.roles
        .as_ref()
        .and_then(|r| r.iter().find(|(_, p)| p.as_str() == path).map(|(role, _)| *role)))
}

/// Create the standard folders a mailbox is missing (first login).
pub async fn ensure_standard_folders(c: &mut Conn) -> Result<(), ImapError> {
    let folders = list_folders(c, false).await?;
    for role in ["sent", "drafts", "trash", "junk"] {
        if !folders.iter().any(|f| f.special_use == Some(role)) {
            match create_folder(c, canonical_name(role)).await {
                Ok(()) | Err(ImapError::No(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }
    c.roles = None;
    Ok(())
}

/// Create and subscribe a folder.
pub async fn create_folder(c: &mut Conn, path: &str) -> Result<(), ImapError> {
    let arg = mailbox_arg(path)?;
    exec_ok(&mut c.s, &format!("CREATE {arg}")).await?;
    let _ = exec_ok(&mut c.s, &format!("SUBSCRIBE {arg}")).await;
    c.roles = None;
    Ok(())
}

/// Rename a folder and keep it subscribed.
pub async fn rename_folder(c: &mut Conn, from: &str, to: &str) -> Result<(), ImapError> {
    let (a, b) = (mailbox_arg(from)?, mailbox_arg(to)?);
    exec_ok(&mut c.s, &format!("RENAME {a} {b}")).await?;
    let _ = exec_ok(&mut c.s, &format!("UNSUBSCRIBE {a}")).await;
    let _ = exec_ok(&mut c.s, &format!("SUBSCRIBE {b}")).await;
    c.roles = None;
    Ok(())
}

/// Delete a folder (callers refuse special folders first).
pub async fn delete_folder(c: &mut Conn, path: &str) -> Result<(), ImapError> {
    let arg = mailbox_arg(path)?;
    // A selected mailbox cannot be deleted on some servers.
    let _ = exec_ok(&mut c.s, "UNSELECT").await;
    exec_ok(&mut c.s, &format!("DELETE {arg}")).await?;
    let _ = exec_ok(&mut c.s, &format!("UNSUBSCRIBE {arg}")).await;
    c.roles = None;
    Ok(())
}

/// True when `path` has sub-folders in `folders` (a full `LIST "" "*"`).
///
/// IMAP DELETE of a folder with children removes its messages but leaves
/// the folder (as `\Noselect`), so callers refuse that case.
#[must_use]
pub fn has_subfolders(folders: &[Folder], path: &str) -> bool {
    folders.iter().any(|f| {
        f.path != path
            && (f.parent.as_deref() == Some(path)
                || f.delimiter.as_deref().filter(|d| !d.is_empty()).is_some_and(|d| f.path.starts_with(&format!("{path}{d}"))))
    })
}

/// Move every message of `from` to `to` (folder deletion keeps the mail).
pub async fn move_all(c: &mut Conn, from: &str, to: &str) -> Result<(), ImapError> {
    if from == to {
        return Ok(());
    }
    let dest = mailbox_arg(to)?;
    if select(c, from).await? == 0 {
        return Ok(());
    }
    if c.caps.r#move {
        exec_ok(&mut c.s, &format!("UID MOVE 1:* {dest}")).await?;
    } else {
        exec_ok(&mut c.s, &format!("UID COPY 1:* {dest}")).await?;
        exec_ok(&mut c.s, "UID STORE 1:* +FLAGS.SILENT (\\Deleted)").await?;
        exec_ok(&mut c.s, "EXPUNGE").await?;
    }
    Ok(())
}

/// Permanently remove every message of `folder` (empty Trash / Junk).
pub async fn expunge_all(c: &mut Conn, folder: &str) -> Result<(), ImapError> {
    if select(c, folder).await? == 0 {
        return Ok(());
    }
    exec_ok(&mut c.s, "UID STORE 1:* +FLAGS.SILENT (\\Deleted)").await?;
    exec_ok(&mut c.s, "EXPUNGE").await?;
    Ok(())
}

/// Mark every message of `folder` as read.
pub async fn mark_all_seen(c: &mut Conn, folder: &str) -> Result<(), ImapError> {
    if select(c, folder).await? == 0 {
        return Ok(());
    }
    exec_ok(&mut c.s, "UID STORE 1:* +FLAGS.SILENT (\\Seen)").await
}

/// Find a listed folder by path.
pub async fn find_folder(c: &mut Conn, path: &str) -> Result<Option<Folder>, ImapError> {
    Ok(list_folders(c, true).await?.into_iter().find(|f| f.path == path))
}

// ── Message list ───────────────────────────────────────────────────────

/// Sender / recipient as the API returns it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Addr {
    pub name: Option<String>,
    pub address: String,
}

/// Message flags as the API returns them.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Flags {
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
    pub draft: bool,
}

/// One row of the message list.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub uid: u32,
    /// Folder the message is in (set by the listing).
    pub folder: String,
    pub subject: String,
    pub from: Addr,
    pub to: Vec<Addr>,
    pub date: Option<String>,
    pub size: u32,
    pub flags: Flags,
    pub has_attachments: bool,
    pub preview: String,
}

/// List filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFilter {
    Unread,
    Flagged,
    Attachments,
}

/// Search criteria for the list (`q` in the Gmail-style syntax, see
/// [`super::search`]).
pub fn search_criteria(q: Option<&str>, filter: Option<ListFilter>) -> Result<String, ImapError> {
    super::search::criteria_for(q, filter)
}

const SUMMARY_FIELDS: &str = "BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE CONTENT-TYPE CONTENT-TRANSFER-ENCODING)]";

/// One page of a folder: `(total, summaries)`.
pub async fn list_messages(
    c: &mut Conn,
    folder: &str,
    page: u32,
    per_page: u32,
    q: Option<&str>,
    filter: Option<ListFilter>,
    descending: bool,
) -> Result<(u32, Vec<Summary>), ImapError> {
    let criteria = search_criteria(q, filter)?;
    list_matching(c, folder, page, per_page, &criteria, descending).await
}

/// One page of the messages of `folder` matching IMAP `criteria`.
pub async fn list_matching(
    c: &mut Conn,
    folder: &str,
    page: u32,
    per_page: u32,
    criteria: &str,
    descending: bool,
) -> Result<(u32, Vec<Summary>), ImapError> {
    select(c, folder).await?;
    let uids: Vec<u32> = if c.caps.sort {
        let ascending = exec_ids(&mut c.s, &format!("UID SORT (DATE) UTF-8 {criteria}")).await?;
        order_sorted(ascending, descending)
    } else {
        let mut v = exec_ids(&mut c.s, &format!("UID SEARCH CHARSET UTF-8 {criteria}")).await?;
        v.sort_unstable();
        if descending {
            v.reverse();
        }
        v
    };
    let total = u32::try_from(uids.len()).unwrap_or(u32::MAX);
    let start = (page.saturating_sub(1) as usize).saturating_mul(per_page as usize);
    let page_uids: Vec<u32> = uids.iter().skip(start).take(per_page as usize).copied().collect();
    if page_uids.is_empty() {
        return Ok((total, Vec::new()));
    }
    let mut by_uid = fetch_summaries(c, &page_uids).await?;
    let out = page_uids
        .iter()
        .filter_map(|u| by_uid.remove(u))
        .map(|mut m| {
            m.folder = folder.to_owned();
            m
        })
        .collect();
    Ok((total, out))
}

/// Most matches kept per folder by [`search_folders`] (the newest).
pub const ANYWHERE_PER_FOLDER: usize = 500;
/// Most folders searched by [`search_folders`].
pub const ANYWHERE_MAX_FOLDERS: usize = 100;

/// Result of a search across folders.
pub struct MultiResult {
    pub total: u32,
    pub messages: Vec<Summary>,
    /// Some folders had more matches than [`ANYWHERE_PER_FOLDER`], or there
    /// were more than [`ANYWHERE_MAX_FOLDERS`] folders.
    pub truncated: bool,
}

/// Search `folders` one after another and merge the matches by arrival
/// date (INTERNALDATE; a per-folder SORT cannot be merged), then UID.
pub async fn search_folders(
    c: &mut Conn,
    folders: &[String],
    page: u32,
    per_page: u32,
    criteria: &str,
    descending: bool,
) -> Result<MultiResult, ImapError> {
    let mut truncated = folders.len() > ANYWHERE_MAX_FOLDERS;
    // (arrival unix time, folder index, uid)
    let mut hits: Vec<(i64, usize, u32)> = Vec::new();
    for (fi, folder) in folders.iter().take(ANYWHERE_MAX_FOLDERS).enumerate() {
        match select(c, folder).await {
            Ok(_) => {}
            Err(e) if e.is_clean() => continue,
            Err(e) => return Err(e),
        }
        let mut uids = match exec_ids(&mut c.s, &format!("UID SEARCH CHARSET UTF-8 {criteria}")).await {
            Ok(v) => v,
            Err(e) if e.is_clean() => continue,
            Err(e) => return Err(e),
        };
        if uids.is_empty() {
            continue;
        }
        uids.sort_unstable();
        if uids.len() > ANYWHERE_PER_FOLDER {
            truncated = true;
            uids.drain(..uids.len() - ANYWHERE_PER_FOLDER);
        }
        exec(&mut c.s, &format!("UID FETCH {} (UID INTERNALDATE)", uid_set(&uids)), |r| {
            if let Response::Fetch(_, attrs) = r {
                let uid = attrs.iter().find_map(|a| match a {
                    AttributeValue::Uid(u) => Some(*u),
                    _ => None,
                });
                let ts = attrs.iter().find_map(|a| match a {
                    AttributeValue::InternalDate(d) => chrono::DateTime::parse_from_str(d, "%d-%b-%Y %H:%M:%S %z").ok().map(|d| d.timestamp()),
                    _ => None,
                });
                if let Some(uid) = uid {
                    hits.push((ts.unwrap_or(0), fi, uid));
                }
            }
        })
        .await?;
    }
    order_hits(&mut hits, descending);
    let total = u32::try_from(hits.len()).unwrap_or(u32::MAX);
    let start = (page.saturating_sub(1) as usize).saturating_mul(per_page as usize);
    let page_hits: Vec<(i64, usize, u32)> = hits.into_iter().skip(start).take(per_page as usize).collect();
    let mut found: HashMap<(usize, u32), Summary> = HashMap::new();
    let mut by_folder: HashMap<usize, Vec<u32>> = HashMap::new();
    for (_, fi, uid) in &page_hits {
        by_folder.entry(*fi).or_default().push(*uid);
    }
    for (fi, uids) in by_folder {
        select(c, &folders[fi]).await?;
        for (uid, mut m) in fetch_summaries(c, &uids).await? {
            m.folder.clone_from(&folders[fi]);
            found.insert((fi, uid), m);
        }
    }
    let messages = page_hits.iter().filter_map(|(_, fi, uid)| found.remove(&(*fi, *uid))).collect();
    Ok(MultiResult { total, messages, truncated })
}

/// Sort merged hits by time, then folder order, then UID — all in the list
/// direction.
pub fn order_hits(hits: &mut [(i64, usize, u32)], descending: bool) {
    hits.sort_unstable_by(|a, b| if descending { b.cmp(a) } else { a.cmp(b) });
}

/// Order the result of `UID SORT (DATE)`.
///
/// SORT breaks ties by sequence (= UID) order, ascending, and `REVERSE DATE`
/// reverses the date only, so mails with the same Date came out oldest-UID
/// first inside a newest-first list. Asking for `(DATE)` and reversing the
/// whole list here gives "date, then UID" in the same direction both ways.
#[must_use]
pub fn order_sorted(mut ascending: Vec<u32>, descending: bool) -> Vec<u32> {
    if descending {
        ascending.reverse();
    }
    ascending
}

async fn fetch_summaries(c: &mut Conn, uids: &[u32]) -> Result<HashMap<u32, Summary>, ImapError> {
    let cmd = format!(
        "UID FETCH {} (UID FLAGS RFC822.SIZE INTERNALDATE BODYSTRUCTURE {SUMMARY_FIELDS} BODY.PEEK[TEXT]<0.2048>)",
        uid_set(uids)
    );
    let mut out = HashMap::new();
    exec(&mut c.s, &cmd, |r| {
        if let Response::Fetch(_, attrs) = r {
            if let Some(s) = summary_from_attrs(attrs) {
                out.insert(s.uid, s);
            }
        }
    })
    .await?;
    Ok(out)
}

fn flags_from(attrs: &[AttributeValue<'_>]) -> Flags {
    let mut f = Flags::default();
    for a in attrs {
        if let AttributeValue::Flags(list) = a {
            for fl in list {
                match fl.to_ascii_lowercase().as_str() {
                    "\\seen" => f.seen = true,
                    "\\flagged" => f.flagged = true,
                    "\\answered" => f.answered = true,
                    "\\draft" => f.draft = true,
                    _ => {}
                }
            }
        }
    }
    f
}

fn internal_date(attrs: &[AttributeValue<'_>]) -> Option<String> {
    attrs.iter().find_map(|a| match a {
        AttributeValue::InternalDate(d) => chrono::DateTime::parse_from_str(d, "%d-%b-%Y %H:%M:%S %z")
            .ok()
            .map(|d| d.to_rfc3339()),
        _ => None,
    })
}

fn summary_from_attrs(attrs: &[AttributeValue<'_>]) -> Option<Summary> {
    let mut uid = None;
    let mut size = 0;
    let mut header: &[u8] = b"";
    let mut text: &[u8] = b"";
    let mut has_attachments = None;
    for a in attrs {
        match a {
            AttributeValue::Uid(u) => uid = Some(*u),
            AttributeValue::Rfc822Size(s) => size = *s,
            AttributeValue::BodySection { section: Some(SectionPath::Full(MessageSection::Header)), data: Some(d), .. } => {
                header = d;
            }
            AttributeValue::BodySection { section: Some(SectionPath::Full(MessageSection::Text)), data: Some(d), .. } => {
                text = d;
            }
            AttributeValue::BodyStructure(bs) => has_attachments = Some(mime::has_attachments(bs)),
            _ => {}
        }
    }
    let uid = uid?;
    let parsed = mime::parse_summary_headers(header, text);
    Some(Summary {
        uid,
        folder: String::new(),
        subject: parsed.subject,
        from: parsed.from.unwrap_or(Addr { name: None, address: String::new() }),
        to: parsed.to,
        date: parsed.date.or_else(|| internal_date(attrs)),
        size,
        flags: flags_from(attrs),
        has_attachments: has_attachments.unwrap_or(parsed.multipart_mixed),
        preview: parsed.preview,
    })
}

// ── One message ────────────────────────────────────────────────────────

/// Everything needed to render one message.
pub struct FetchedMessage {
    pub uid: u32,
    pub flags: Flags,
    pub size: u32,
    pub internal_date: Option<String>,
    pub header: Vec<u8>,
    pub leaves: Vec<Leaf>,
    pub text_parts: Vec<(Leaf, Vec<u8>)>,
    pub html_parts: Vec<(Leaf, Vec<u8>)>,
}

/// Fetch headers, structure and the displayable body parts of `uid`.
/// `Ok(None)` when the message does not exist.
pub async fn fetch_message(c: &mut Conn, folder: &str, uid: u32) -> Result<Option<FetchedMessage>, ImapError> {
    select(c, folder).await?;
    type Head = (Flags, u32, Option<String>, Vec<u8>, Vec<Leaf>, (Vec<String>, Vec<String>));
    let mut head: Option<Head> = None;
    exec(
        &mut c.s,
        &format!("UID FETCH {uid} (UID FLAGS RFC822.SIZE INTERNALDATE BODYSTRUCTURE BODY.PEEK[HEADER])"),
        |r| {
            let Response::Fetch(_, attrs) = r else { return };
            if head.is_some() || !attrs.iter().any(|a| matches!(a, AttributeValue::Uid(u) if *u == uid)) {
                return;
            }
            let mut header = Vec::new();
            let mut bs: Option<&BodyStructure<'_>> = None;
            let mut size = 0;
            for a in attrs {
                match a {
                    AttributeValue::BodySection { section: Some(SectionPath::Full(MessageSection::Header)), data: Some(d), .. } => {
                        header = d.to_vec();
                    }
                    AttributeValue::Rfc822Size(s) => size = *s,
                    AttributeValue::BodyStructure(b) => bs = Some(b),
                    _ => {}
                }
            }
            if let Some(bs) = bs {
                head = Some((flags_from(attrs), size, internal_date(attrs), header, mime::leaves(bs), mime::body_parts(bs)));
            }
        },
    )
    .await?;
    let Some((flags, size, idate, header, leaves, (text_paths, html_paths))) = head else {
        return Ok(None);
    };

    let wanted: Vec<&String> = text_paths.iter().chain(html_paths.iter()).collect();
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    if !wanted.is_empty() {
        let items: Vec<String> = wanted.iter().map(|p| format!("BODY.PEEK[{p}]")).collect();
        exec(&mut c.s, &format!("UID FETCH {uid} ({})", items.join(" ")), |r| {
            if let Response::Fetch(_, attrs) = r {
                for a in attrs {
                    if let AttributeValue::BodySection { section: Some(SectionPath::Part(path, None)), data, .. } = a {
                        let key = path.iter().map(u32::to_string).collect::<Vec<_>>().join(".");
                        bodies.insert(key, data.as_deref().unwrap_or_default().to_vec());
                    }
                }
            }
        })
        .await?;
    }
    let take = |paths: &[String], bodies: &mut HashMap<String, Vec<u8>>| -> Vec<(Leaf, Vec<u8>)> {
        paths
            .iter()
            .filter_map(|p| {
                let leaf = leaves.iter().find(|l| &l.path == p)?.clone();
                Some((leaf, bodies.remove(p).unwrap_or_default()))
            })
            .collect()
    };
    let text_parts = take(&text_paths, &mut bodies);
    let html_parts = take(&html_paths, &mut bodies);
    Ok(Some(FetchedMessage {
        uid,
        flags,
        size,
        internal_date: idate,
        header,
        leaves,
        text_parts,
        html_parts,
    }))
}

/// Fetch one part (decoded) and its description. `Ok(None)` = no such part.
pub async fn fetch_part(c: &mut Conn, folder: &str, uid: u32, part: &str) -> Result<Option<(Leaf, Vec<u8>)>, ImapError> {
    if !mime::valid_part_path(part) {
        return Ok(None);
    }
    select(c, folder).await?;
    let mut leaf = None;
    exec(&mut c.s, &format!("UID FETCH {uid} (UID BODYSTRUCTURE)"), |r| match r {
        Response::Fetch(_, attrs) if leaf.is_none() && attrs.iter().any(|a| matches!(a, AttributeValue::Uid(u) if *u == uid)) => {
            leaf = attrs.iter().find_map(|a| match a {
                AttributeValue::BodyStructure(bs) => mime::leaves(bs).into_iter().find(|l| l.path == part),
                _ => None,
            });
        }
        _ => {}
    })
    .await?;
    let Some(leaf) = leaf else { return Ok(None) };
    let mut data = None;
    exec(&mut c.s, &format!("UID FETCH {uid} (UID BODY.PEEK[{part}])"), |r| {
        if let Response::Fetch(_, attrs) = r {
            if data.is_none() {
                data = attrs.iter().find_map(|a| match a {
                    AttributeValue::BodySection { section: Some(SectionPath::Part(_, None)), data, .. } => {
                        Some(data.as_deref().unwrap_or_default().to_vec())
                    }
                    _ => None,
                });
            }
        }
    })
    .await?;
    let Some(data) = data else { return Ok(None) };
    let decoded = mime::decode_transfer(&leaf.encoding, &data);
    Ok(Some((leaf, decoded)))
}

/// Fetch a whole message. `Ok(None)` = no such message.
pub async fn fetch_raw(c: &mut Conn, folder: &str, uid: u32) -> Result<Option<Vec<u8>>, ImapError> {
    select(c, folder).await?;
    fetch_raw_selected(c, uid).await
}

async fn fetch_raw_selected(c: &mut Conn, uid: u32) -> Result<Option<Vec<u8>>, ImapError> {
    let mut raw = None;
    exec(&mut c.s, &format!("UID FETCH {uid} (UID BODY.PEEK[])"), |r| match r {
        Response::Fetch(_, attrs) if raw.is_none() && attrs.iter().any(|a| matches!(a, AttributeValue::Uid(u) if *u == uid)) => {
            raw = attrs.iter().find_map(|a| match a {
                AttributeValue::BodySection { section: None, data, .. } | AttributeValue::Rfc822(data) => {
                    Some(data.as_deref().unwrap_or_default().to_vec())
                }
                _ => None,
            });
        }
        _ => {}
    })
    .await?;
    Ok(raw)
}

// ── Flags / move / delete ──────────────────────────────────────────────

/// IMAP system flag for an API flag name.
#[must_use]
pub fn flag_name(f: &str) -> Option<&'static str> {
    match f {
        "seen" => Some("\\Seen"),
        "flagged" => Some("\\Flagged"),
        "answered" => Some("\\Answered"),
        _ => None,
    }
}

/// Add and remove flags on `uids` in `folder`.
pub async fn store_flags(c: &mut Conn, folder: &str, uids: &[u32], add: &[&str], remove: &[&str]) -> Result<(), ImapError> {
    check_uids(uids)?;
    select(c, folder).await?;
    let set = uid_set(uids);
    if !add.is_empty() {
        exec_ok(&mut c.s, &format!("UID STORE {set} +FLAGS.SILENT ({})", add.join(" "))).await?;
    }
    if !remove.is_empty() {
        exec_ok(&mut c.s, &format!("UID STORE {set} -FLAGS.SILENT ({})", remove.join(" "))).await?;
    }
    Ok(())
}

/// Move `uids` from `folder` to `to`.
pub async fn move_messages(c: &mut Conn, folder: &str, uids: &[u32], to: &str) -> Result<(), ImapError> {
    check_uids(uids)?;
    if folder == to {
        return Ok(());
    }
    let dest = mailbox_arg(to)?;
    select(c, folder).await?;
    let set = uid_set(uids);
    if c.caps.r#move {
        exec_ok(&mut c.s, &format!("UID MOVE {set} {dest}")).await?;
    } else {
        exec_ok(&mut c.s, &format!("UID COPY {set} {dest}")).await?;
        exec_ok(&mut c.s, &format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)")).await?;
        exec_ok(&mut c.s, &format!("UID EXPUNGE {set}")).await?;
    }
    Ok(())
}

/// Delete `uids`: to Trash, or expunge when already in Trash or Junk.
pub async fn delete_messages(c: &mut Conn, folder: &str, uids: &[u32]) -> Result<(), ImapError> {
    check_uids(uids)?;
    let role = role_of(c, folder).await?;
    if matches!(role, Some("trash" | "junk")) {
        select(c, folder).await?;
        let set = uid_set(uids);
        exec_ok(&mut c.s, &format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)")).await?;
        exec_ok(&mut c.s, &format!("UID EXPUNGE {set}")).await?;
        return Ok(());
    }
    let trash = role_folder(c, "trash").await?;
    move_messages(c, folder, uids, &trash).await
}

/// Expunge single UIDs quietly (old draft replaced, sent draft removed).
pub async fn expunge_uids(c: &mut Conn, folder: &str, uids: &[u32]) -> Result<(), ImapError> {
    check_uids(uids)?;
    select(c, folder).await?;
    let set = uid_set(uids);
    exec_ok(&mut c.s, &format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)")).await?;
    exec_ok(&mut c.s, &format!("UID EXPUNGE {set}")).await?;
    Ok(())
}

/// Raw copies of up to `max` messages (each at most `max_bytes`) for spam training.
pub async fn raw_messages(c: &mut Conn, folder: &str, uids: &[u32], max: usize, max_bytes: u32) -> Result<Vec<Vec<u8>>, ImapError> {
    select(c, folder).await?;
    let pick: Vec<u32> = uids.iter().copied().take(max).collect();
    if pick.is_empty() {
        return Ok(Vec::new());
    }
    let mut small: Vec<u32> = Vec::new();
    exec(&mut c.s, &format!("UID FETCH {} (UID RFC822.SIZE)", uid_set(&pick)), |r| {
        if let Response::Fetch(_, attrs) = r {
            let uid = attrs.iter().find_map(|a| match a { AttributeValue::Uid(u) => Some(*u), _ => None });
            let size = attrs.iter().find_map(|a| match a { AttributeValue::Rfc822Size(s) => Some(*s), _ => None });
            if let (Some(uid), Some(size)) = (uid, size) {
                if size <= max_bytes {
                    small.push(uid);
                }
            }
        }
    })
    .await?;
    let mut out = Vec::new();
    for uid in small {
        if let Some(raw) = fetch_raw_selected(c, uid).await? {
            out.push(raw);
        }
    }
    Ok(out)
}

// ── Append / search / quota ────────────────────────────────────────────

/// Append a message; returns its UID when it can be found by Message-ID.
pub async fn append(c: &mut Conn, folder: &str, flags: &str, raw: &[u8], message_id: Option<&str>) -> Result<Option<u32>, ImapError> {
    validate_folder_path(folder)?;
    // Dovecot refuses an over-quota APPEND before the literal is sent, and
    // async-imap then reports a bare Error::Append without the server's
    // [OVERQUOTA] text: a full mailbox read as "mail server not reachable".
    // Check the quota first, and treat a reasonless APPEND failure at the
    // limit as over quota.
    let at_limit = match quota(c).await {
        Ok(Quota::Limited { used, limit }) => {
            let len = raw.len() as u64;
            if used.saturating_add(len) > limit.saturating_add(limit / 10) {
                return Err(ImapError::No("[OVERQUOTA] Mailbox is full".to_owned()));
            }
            used.saturating_add(len) > limit
        }
        _ => false,
    };
    if let Err(e) = c.s.append(utf7::encode(folder), Some(flags), None, raw).await {
        let e = ImapError::from(e);
        return Err(match e {
            ImapError::No(_) | ImapError::Bad(_) => e,
            _ if at_limit => ImapError::No("[OVERQUOTA] Mailbox is full".to_owned()),
            other => other,
        });
    }
    let Some(mid) = message_id.filter(|m| !m.is_empty()) else { return Ok(None) };
    select(c, folder).await?;
    Ok(exec_ids(&mut c.s, &format!("UID SEARCH HEADER Message-ID {}", quote(mid)?)).await?.into_iter().max())
}

/// What the server says about the mailbox's storage quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    /// No QUOTA capability (or GETQUOTAROOT refused): use the panel's figures.
    Unsupported,
    /// QUOTA is supported but no storage limit applies (Dovecot leaves an
    /// unlimited resource out of the answer).
    Unlimited,
    /// Storage use and limit, in bytes.
    Limited { used: u64, limit: u64 },
}

/// The STORAGE resource of `GETQUOTAROOT INBOX` (reported in KiB).
pub async fn quota(c: &mut Conn) -> Result<Quota, ImapError> {
    if !c.caps.quota {
        return Ok(Quota::Unsupported);
    }
    match c.s.get_quota_root("INBOX").await {
        Ok((_, quotas)) => Ok(quotas
            .iter()
            .flat_map(|q| q.resources.iter())
            .find_map(|r| {
                matches!(r.name, async_imap::types::QuotaResourceName::Storage)
                    .then(|| storage_quota(r.usage, r.limit))
            })
            .unwrap_or(Quota::Unlimited)),
        Err(e) => {
            let e = ImapError::from(e);
            if e.is_clean() { Ok(Quota::Unsupported) } else { Err(e) }
        }
    }
}

/// STORAGE usage / limit in KiB → bytes; a 0 limit is no limit.
#[must_use]
pub fn storage_quota(usage_kib: u64, limit_kib: u64) -> Quota {
    if limit_kib == 0 {
        Quota::Unlimited
    } else {
        Quota::Limited { used: usage_kib.saturating_mul(1024), limit: limit_kib.saturating_mul(1024) }
    }
}

/// Number of unseen messages in the selected folder.
pub async fn unseen_count(c: &mut Conn, folder: &str) -> Result<u32, ImapError> {
    Ok(exec_status(&mut c.s, folder).await?.map_or(0, |(_, u)| u))
}

// ── IDLE (SSE) ─────────────────────────────────────────────────────────

/// Watch INBOX with IMAP IDLE and send its unread count after every change
/// until `tx` is closed (the SSE client went away). The connection is
/// outside the pool; the caller holds an `idle_slots` permit.
pub async fn idle_loop(cfg: Arc<WebmailConfig>, mailbox: String, client_ip: Option<String>, tx: tokio::sync::mpsc::Sender<u32>) {
    let mut conn = match open(&cfg, Login::Master { mailbox: &mailbox }, client_ip.as_deref()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::warn!(target: LOG_TARGET, error = %e, "webmail IDLE login refused");
            return;
        }
        Err(e) => {
            tracing::warn!(target: LOG_TARGET, error = %e, "webmail IDLE connection failed");
            return;
        }
    };
    if !conn.caps.idle {
        poll_loop(conn, tx).await;
        return;
    }
    if select(&mut conn, "INBOX").await.is_err() {
        return;
    }
    let mut last = unseen_count(&mut conn, "INBOX").await.unwrap_or(0);
    if tx.send(last).await.is_err() {
        return;
    }
    let mut session = conn.s;
    loop {
        let mut handle = session.idle();
        if handle.init().await.is_err() {
            return;
        }
        let changed = {
            let (wait, stop) = handle.wait_with_timeout(Duration::from_secs(25 * 60));
            tokio::select! {
                r = wait => matches!(r, Ok(async_imap::extensions::idle::IdleResponse::NewData(_))),
                () = tx.closed() => {
                    drop(stop);
                    return;
                }
            }
        };
        session = match tokio::time::timeout(Duration::from_secs(10), handle.done()).await {
            Ok(Ok(s)) => s,
            _ => return,
        };
        if changed || tx.is_closed() {
            if tx.is_closed() {
                let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
                return;
            }
            let unseen = match exec_status(&mut session, "INBOX").await {
                Ok(v) => v.map_or(last, |(_, u)| u),
                Err(_) => return,
            };
            if unseen != last || changed {
                last = unseen;
                if tx.send(unseen).await.is_err() {
                    let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
                    return;
                }
            }
        }
    }
}

/// Fallback for servers without IDLE: poll every 60 s.
async fn poll_loop(mut conn: Conn, tx: tokio::sync::mpsc::Sender<u32>) {
    let mut last = None;
    loop {
        let Ok(n) = unseen_count(&mut conn, "INBOX").await else { return };
        if last != Some(n) {
            last = Some(n);
            if tx.send(n).await.is_err() {
                return;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
            () = tx.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(path: &str, attrs: &[NameAttribute<'static>]) -> Folder {
        build_folder(&utf7::encode(path), Some("."), attrs)
    }

    #[test]
    fn special_use_from_attributes_and_names() {
        assert_eq!(folder("INBOX", &[]).special_use, Some("inbox"));
        assert_eq!(folder("Sent", &[NameAttribute::Sent]).special_use, Some("sent"));
        assert_eq!(folder("Gesendet", &[NameAttribute::Sent]).special_use, Some("sent"));
        assert_eq!(folder("Spam", &[]).special_use, Some("junk"));
        assert_eq!(folder("Deleted Items", &[]).special_use, Some("trash"));
        assert_eq!(folder("INBOX.Drafts", &[]).special_use, Some("drafts"));
        assert_eq!(folder("Work.Sent", &[]).special_use, None, "nested names are not roles");
        assert_eq!(folder("Archive", &[NameAttribute::Archive]).special_use, Some("archive"));
        assert_eq!(folder("Projects", &[]).special_use, None);
    }

    #[test]
    fn folder_parent_name_and_flags() {
        let f = folder("Work.Clients.Ünïcode", &[NameAttribute::Extension("\\Subscribed".into())]);
        assert_eq!(f.path, "Work.Clients.Ünïcode");
        assert_eq!(f.name, "Ünïcode");
        assert_eq!(f.parent.as_deref(), Some("Work.Clients"));
        assert!(f.subscribed);
        assert!(f.selectable);
        let ns = folder("Shared", &[NameAttribute::NoSelect]);
        assert!(!ns.selectable);
    }

    #[test]
    fn one_folder_per_role() {
        let mut fs = vec![
            folder("Sent Messages", &[NameAttribute::Sent]),
            folder("Sent", &[NameAttribute::Sent]),
            folder("Spam", &[]),
            folder("Junk", &[NameAttribute::Junk]),
        ];
        resolve_roles(&mut fs);
        let role = |p: &str| fs.iter().find(|f| f.path == p).unwrap().special_use;
        assert_eq!(role("Sent"), Some("sent"));
        assert_eq!(role("Sent Messages"), None);
        assert_eq!(role("Junk"), Some("junk"));
        assert_eq!(role("Spam"), None);
    }

    #[test]
    fn uid_sets_compress() {
        assert_eq!(uid_set(&[3, 1, 2, 7, 9, 10, 10]), "1:3,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
        assert!(check_uids(&[]).is_err());
        assert!(check_uids(&[0]).is_err());
        assert!(check_uids(&[1, 2]).is_ok());
    }

    #[test]
    fn quoting_refuses_line_breaks_and_escapes() {
        assert_eq!(quote(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        assert!(quote("a\r\nb").is_err());
        assert_eq!(quote("ü").unwrap(), "{2+}\r\nü");
        assert_eq!(mailbox_arg("Entwürfe").unwrap(), "\"Entw&APw-rfe\"");
        assert!(mailbox_arg("").is_err());
    }

    #[test]
    fn same_date_ties_follow_uid_in_the_list_direction() {
        // UID SORT (DATE) answer: uids 2 and 3 share a Date, as do 5 and 6.
        let ascending = vec![1, 2, 3, 4, 5, 6];
        assert_eq!(order_sorted(ascending.clone(), false), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(order_sorted(ascending, true), vec![6, 5, 4, 3, 2, 1], "newest first, higher UID first on ties");
        assert!(order_sorted(Vec::new(), true).is_empty());
    }

    #[test]
    fn subfolders_are_detected() {
        let fs = vec![
            folder("INBOX", &[]),
            folder("Projects", &[]),
            folder("Projects.2026", &[]),
            folder("Projects.2026.Q1", &[]),
            folder("ProjectsOld", &[]),
            folder("Lonely", &[]),
        ];
        assert!(has_subfolders(&fs, "Projects"));
        assert!(has_subfolders(&fs, "Projects.2026"));
        assert!(!has_subfolders(&fs, "Projects.2026.Q1"));
        assert!(!has_subfolders(&fs, "ProjectsOld"), "a shared prefix is not a child");
        assert!(!has_subfolders(&fs, "Lonely"));
        // A child whose parent is not listed itself still counts.
        let orphan = vec![folder("A.B", &[])];
        assert!(has_subfolders(&orphan, "A"));
    }

    #[test]
    fn id_command_carries_only_an_ip() {
        assert_eq!(id_command("203.0.113.9").as_deref(), Some("ID (\"x-originating-ip\" \"203.0.113.9\")"));
        assert_eq!(id_command(" 2001:db8::1 ").as_deref(), Some("ID (\"x-originating-ip\" \"2001:db8::1\")"));
        assert_eq!(id_command("unknown"), None);
        assert_eq!(id_command("1.2.3.4\" \"x-evil\" \"1"), None);
        assert_eq!(id_command(""), None);
    }

    #[test]
    fn storage_quota_units() {
        assert_eq!(storage_quota(10, 0), Quota::Unlimited);
        assert_eq!(storage_quota(512, 1024), Quota::Limited { used: 512 * 1024, limit: 1024 * 1024 });
    }

    #[test]
    fn search_criteria_shapes() {
        assert_eq!(search_criteria(None, None).unwrap(), "NOT DELETED");
        assert_eq!(search_criteria(None, Some(ListFilter::Unread)).unwrap(), "NOT DELETED UNSEEN");
        let q = search_criteria(Some("bob"), Some(ListFilter::Flagged)).unwrap();
        assert_eq!(q, "NOT DELETED FLAGGED TEXT \"bob\"");
        assert!(search_criteria(Some("x\r\nA LOGOUT"), None).is_err());
    }

    #[test]
    fn merged_hits_order() {
        let mut h = vec![(100, 1, 5), (200, 0, 3), (100, 0, 9), (100, 1, 4)];
        order_hits(&mut h, true);
        assert_eq!(h, vec![(200, 0, 3), (100, 1, 5), (100, 1, 4), (100, 0, 9)]);
        order_hits(&mut h, false);
        assert_eq!(h, vec![(100, 0, 9), (100, 1, 4), (100, 1, 5), (200, 0, 3)]);
    }
}
