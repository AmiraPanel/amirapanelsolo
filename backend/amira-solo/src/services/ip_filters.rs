//! Address blocks and refusal rules on MiraServe, from the same rows Nginx
//! uses.
//!
//! On Nginx the IP blocklists and Bot Protection's rules (manual rules,
//! one-click blocks, Auto-protect, the AI Security Guard, linked servers)
//! are `geo`/`map` variables in the guard file (`web_guard`). On MiraServe
//! with address lists (0.1.11 `deny-list`, [`lists_available`]) they become:
//!
//! - address lists: files in `/etc/miraserve/lists` that the root helper
//!   writes from what [`build`] renders (`miraserve-cert list-write`), named
//!   by every hosted site (`feeds`: the IP blocklists, `blocks`: address
//!   rules for every website) or by one site (`site-<uuid>`). The panel's
//!   own sites (panel, webmail, the temporary ACME names) never name a list,
//!   so nothing in a list can lock the administrator out. One server-level
//!   exempt list holds what is never refused: loopback, private ranges, this
//!   server's addresses, Cloudflare's ranges, the allowlists and the
//!   server-wide "allow" address rules.
//! - refusal rules: User-Agent, Referer and path "block" rules are rewrite
//!   rules (`rule "…" deny=403 label="bp-<id>" { header … }`) in front of a
//!   site's own rules.
//!
//! What MiraServe cannot say is refused on MiraServe before it is saved
//! ([`refusal`]): "allow" rules by User-Agent, Referer or path (MiraServe
//! checks the address lists first, so such an exception could not let a
//! listed address through), and a website's own "allow" address rule (the
//! exempt list is server-wide). Rows from before a switch from Nginx that
//! cannot be enforced are listed by [`ListSet::not_enforced`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use amira_miraserve::model::{DenyList, DENY_LIST_DIR, MAX_SITE_DENY_LISTS};

use crate::error::AppError;
use crate::services::{ip_asn, ipdb};

/// Most entries of the exempt list (MiraServe's cap). More is an error:
/// the list is never cut.
pub const MAX_EXEMPT: usize = 4096;
/// Most entries of one list file (the root helper's cap).
pub const MAX_LIST_ENTRIES: usize = 1_000_000;
/// Most entries MiraServe takes in one activation (E319 above).
pub const MAX_TOTAL_ENTRIES: usize = 4_000_000;
/// Most refusal rules (User-Agent / Referer / path) one site carries from
/// Bot Protection. MiraServe takes 200 rewrite rules per site; the rest is
/// the site's own (redirects, `.htaccess`, hotlink protection).
pub const MAX_SITE_RULES: usize = 50;
/// Most conditions of one rewrite rule (MiraServe's cap), the rule's own
/// header condition included.
const MAX_CONDS: usize = amira_miraserve::model::MAX_REWRITE_CONDS;

/// Ranges that are never refused: loopback, the private IPv4 networks (the
/// server itself, a proxy, a container, the Cloudflare Tunnel) and the
/// shared address space 100.64.0.0/10, which holds the panel's own probe
/// address ([`PROBE_ADDRESS`]).
pub const ALWAYS_EXEMPT: [&str; 6] = ["127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];

/// The visitor address the panel's own loopback probes of hosted sites
/// claim, where one is needed (docs/MIRASERVE.md, "The probe
/// address"). From the shared address space 100.64.0.0/10: never a feed
/// entry (a reserved range, [`ipdb::blockable`] refuses it), always in
/// MiraServe's exempt list ([`ALWAYS_EXEMPT`]), never a visitor from the
/// internet.
pub const PROBE_ADDRESS: &str = "100.64.0.1";

/// What a MiraServe configuration means for the panel's loopback probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeNeeds {
    /// Loopback is a trusted proxy (a Cloudflare Tunnel is set up): a
    /// request from loopback without `X-Forwarded-For` has no visitor.
    pub loopback_trusted: bool,
    /// A site refuses a request whose visitor is not known: it has a
    /// `deny-list`, `access` or `client-ip` line.
    pub client_rules: bool,
    /// The address lists are in the `deny-list` form (MiraServe 0.1.11+,
    /// with the exempt list), not in older `access` lines.
    pub deny_lists: bool,
}

/// [`ProbeNeeds`] of a MiraServe configuration text (`miraserve.kdl`). Pure.
#[must_use]
pub fn probe_needs(kdl: &str) -> ProbeNeeds {
    let mut out = ProbeNeeds::default();
    for l in kdl.lines().map(str::trim) {
        if l.starts_with("trusted-proxies ") && (l.contains("\"127.0.0.1") || l.contains("\"::1\"") || l.contains("\"::1/128\"")) {
            out.loopback_trusted = true;
        }
        if l.starts_with("deny-list \"") || l == "access {" || l.starts_with("access ") || l.starts_with("client-ip ") || l.starts_with("not-client-ip ") {
            out.client_rules = true;
        }
        if l.starts_with("deny-list \"") || l.starts_with("deny-list-exempt \"") {
            out.deny_lists = true;
        }
    }
    out
}

/// The header the panel's own loopback probes of hosted sites send (the
/// checks after system updates, the ACME self-check, the AI Security
/// Guard's web watch) — the one gate for all of them. From what MiraServe
/// RUNS (the configuration last activated, else the file): only while
/// loopback is a trusted proxy there AND some site refuses an unknown
/// visitor — then a request from loopback without `X-Forwarded-For` would
/// be refused (403). With the header the visitor is [`PROBE_ADDRESS`].
/// Never on Nginx (its sites and apps see the requests as before), never
/// with the kill switch or without lists and access lines. A visitor gains
/// nothing by sending it: MiraServe honours `X-Forwarded-For` only from a
/// trusted peer.
#[must_use]
pub fn loopback_probe_header() -> Option<(&'static str, &'static str)> {
    use crate::services::webserver::{is_miraserve, miraserve};
    if !is_miraserve() {
        return None;
    }
    let live = miraserve::live_probe_needs();
    (live.loopback_trusted && live.client_rules).then_some(("x-forwarded-for", PROBE_ADDRESS))
}

/// The visitor the probes of a web server switch or an upgrade claim, for
/// the whole run (`amira-solo webserver probe-identity`; the scripts store
/// it in their snapshot). `current`/`target`: the web server before and
/// after (the same for an upgrade); `live`: [`probe_needs`] of the running
/// MiraServe configuration (default when Nginx serves). `Ok(None)`: no
/// header — neither server is MiraServe, no tunnel, or nothing refuses an
/// unknown visitor (the running configuration's lines, stored lists and
/// rules, `.htaccess` access rules and client-address conditions). `Err`: a
/// header is needed but the visitor would be answered differently before
/// and after — the run must not start ([`probe_blockers`]). Reads only
/// what older versions' databases have too (it runs before an upgrade's
/// migrations): a table or column not there yet counts as none.
pub async fn probe_identity(db: &PgPool, current: crate::services::webserver::WebServer, target: crate::services::webserver::WebServer, live: ProbeNeeds) -> Result<Option<&'static str>, String> {
    use crate::services::webserver::WebServer;
    if current != WebServer::MiraServe && target != WebServer::MiraServe {
        return Ok(None);
    }
    let tunnel = crate::services::real_ip::reload(db).await.tunnel || live.loopback_trusted;
    if !tunnel {
        return Ok(None);
    }
    let stored = live.client_rules
        || exists_or_none(db, "SELECT EXISTS (SELECT 1 FROM ip_blocklists WHERE is_active)").await?
        || exists_or_none(db, "SELECT EXISTS (SELECT 1 FROM bot_protection_rules WHERE is_active AND (expires_at IS NULL OR expires_at > NOW()))").await?
        || exists_or_none(db, "SELECT EXISTS (SELECT 1 FROM web_rewrite_rules WHERE extras ? 'access' AND extras->'access' <> '{}'::jsonb)").await?
        || exists_or_none(db, "SELECT EXISTS (SELECT 1 FROM web_rewrite_rules WHERE rules::text ~* '(remote_addr|client.?ip)')").await?;
    if !stored {
        return Ok(None);
    }
    // An upgrade (the same web server before and after) is never held up:
    // what the running MiraServe enforces on the address is what it enforces
    // after. Every version that ran MiraServe filtered 100.64.0.0/10 out of
    // its feeds, never wrote Bot Protection rows as `access` lines, and the
    // `.htaccess` access lines are written the same before and after.
    if current == target {
        return Ok(Some(PROBE_ADDRESS));
    }
    let blockers = probe_blockers(db).await?;
    if blockers.is_empty() {
        return Ok(Some(PROBE_ADDRESS));
    }
    Err(format!(
        "the checks of this switch claim the visitor address {PROBE_ADDRESS} (a Cloudflare Tunnel is set up), and {} block(s) it: {}. Nginx would refuse it and MiraServe would not, so the comparison would fail. Remove {PROBE_ADDRESS} from them (it is a shared address space, never a visitor from the internet) and try again",
        blockers.len(),
        blockers.join("; ")
    ))
}

/// `query` (one boolean) — `false` when its table or column does not exist
/// yet (SQLSTATE 42P01 / 42703: an older database before its migrations).
async fn exists_or_none(db: &PgPool, query: &str) -> Result<bool, String> {
    match sqlx::query_scalar::<_, bool>(query).fetch_one(db).await {
        Ok(b) => Ok(b),
        Err(sqlx::Error::Database(d)) if matches!(d.code().as_deref(), Some("42P01" | "42703")) => Ok(false),
        Err(e) => Err(format!("the block lists and rules could not be read: {e}")),
    }
}

/// What would answer [`PROBE_ADDRESS`] differently before and after a
/// switch: the active blocklists and block rules that cover it (Nginx
/// enforces them on it, MiraServe exempts it).
async fn probe_blockers(db: &PgPool) -> Result<Vec<String>, String> {
    let lists: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT bl.name FROM ip_blocklist_entries e JOIN ip_blocklists bl ON bl.id = e.blocklist_id \
         WHERE bl.is_active AND e.ip_cidr >>= $1::inet ORDER BY 1",
    )
    .bind(PROBE_ADDRESS)
    .fetch_all(db)
    .await
    .map_err(|e| format!("the block lists could not be read: {e}"))?;
    let rules: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT name, rule_type, pattern FROM bot_protection_rules WHERE is_active AND action <> 'allow' \
         AND (expires_at IS NULL OR expires_at > NOW()) ORDER BY priority, id",
    )
    .fetch_all(db)
    .await
    {
        Ok(r) => r,
        Err(sqlx::Error::Database(d)) if matches!(d.code().as_deref(), Some("42P01" | "42703")) => Vec::new(),
        Err(e) => return Err(format!("the Bot Protection rules could not be read: {e}")),
    };
    let mut out: Vec<String> = lists.into_iter().map(|n| format!("IP blocklist \"{n}\"")).collect();
    out.extend(rules.into_iter().filter(|(_, t, p)| rule_covers_probe(t, p)).map(|(n, _, _)| format!("Bot Protection rule \"{n}\"")));
    Ok(out)
}

/// An address rule (`ip`, `ip_range`) whose pattern covers
/// [`PROBE_ADDRESS`] (split as [`build`] splits it). Pure.
#[must_use]
pub fn rule_covers_probe(rule_type: &str, pattern: &str) -> bool {
    matches!(rule_type, "ip" | "ip_range") && pattern.split([',', ' ', '\t', '\n', '\r']).filter(|p| !p.is_empty()).any(|p| overlaps(p, PROBE_ADDRESS))
}

/// MiraServe is the web server and enforces address lists: the binary has
/// `deny-list` and `[web.miraserve] deny_lists` is not switched off.
#[must_use]
pub fn lists_available() -> bool {
    crate::services::webserver::is_miraserve() && crate::services::webserver::miraserve::lists_in_use()
}

/// One `bot_protection_rules` row, as far as the lists need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub id: i64,
    pub name: String,
    pub rule_type: String,
    pub pattern: String,
    pub action: String,
    pub domain_id: Option<Uuid>,
    pub priority: i32,
    pub is_active: bool,
    pub expires_at: Option<DateTime<Utc>>,
    /// `manual`, `auto` (Auto-protect), `trap`, …: Nginx folds the address
    /// blocks of Auto-protect into one rule ([`nginx_order`]).
    pub source: String,
}

/// The active rules in the order Nginx's renderer decides them
/// (`bot_protection::group_auto_blocks`): Auto-protect's address blocks of
/// one website (or of every website) all take the place of its first one.
/// MiraServe uses the same order, so an "allow" between two of them lets
/// through on neither server what the earlier group blocks. Pure.
#[must_use]
pub fn nginx_order(rules: &[RuleRow], now: DateTime<Utc>) -> Vec<RuleRow> {
    let groupable = |r: &RuleRow| {
        crate::services::bot_protection::AUTO_SOURCES.contains(&r.source.as_str())
            && r.rule_type == "ip_range"
            && r.action == "block"
            && ipdb::normalize_cidr(r.pattern.trim()).is_some()
    };
    let active: Vec<&RuleRow> = rules.iter().filter(|r| r.is_active && !r.expires_at.is_some_and(|e| e <= now)).collect();
    // (website, the group's rules in their own order)
    let mut groups: Vec<(Option<Uuid>, Vec<RuleRow>)> = Vec::new();
    // Every rule, a group standing where its first rule is.
    enum Slot<'a> {
        One(&'a RuleRow),
        Group(usize),
    }
    let mut slots: Vec<Slot> = Vec::with_capacity(active.len());
    for r in active {
        if !groupable(r) {
            slots.push(Slot::One(r));
            continue;
        }
        if let Some(g) = groups.iter_mut().find(|g| g.0 == r.domain_id) {
            g.1.push(r.clone());
            continue;
        }
        groups.push((r.domain_id, vec![r.clone()]));
        slots.push(Slot::Group(groups.len() - 1));
    }
    let mut out = Vec::with_capacity(rules.len());
    for s in slots {
        match s {
            Slot::One(r) => out.push(r.clone()),
            Slot::Group(i) => out.extend(groups[i].1.iter().cloned()),
        }
    }
    out
}

/// Everything [`build`] reads.
#[derive(Debug, Clone, Default)]
pub struct ListInputs {
    /// The entries of every active IP blocklist.
    pub feeds: Vec<String>,
    /// The active IP blocklists hold more distinct entries than one list
    /// takes: [`build`] refuses rather than cut them off.
    pub feeds_overflow: bool,
    /// Active, unexpired rules in priority order.
    pub rules: Vec<RuleRow>,
    /// Address ranges of each network an `asn` rule names.
    pub networks: HashMap<u32, Arc<Vec<String>>>,
    /// The website names a per-site rule applies to: the site's and its
    /// aliases'.
    pub applies_to: HashMap<Uuid, Vec<String>>,
    /// Admin IP allowlist and Auto-protect allowlist (as typed).
    pub allow: Vec<String>,
    /// This server's addresses (interfaces, mail IP pool).
    pub own: Vec<IpAddr>,
    /// Cloudflare's ranges (stored and built-in).
    pub cloudflare: Vec<String>,
    pub now: Option<DateTime<Utc>>,
}

/// A rule MiraServe does not enforce, and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NotEnforced {
    pub rule_id: i64,
    pub name: String,
    pub reason: String,
    /// A block whose every address an earlier server-wide "allow" rule
    /// (smaller priority number) lets through: the same on Nginx, where the
    /// first matching rule decides. Not a loss of a switch, and not a reason
    /// to refuse that "allow" rule.
    pub shadowed_by_allow: bool,
}

/// The lists and refusal rules for one activation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListSet {
    /// IP blocklists (label `feeds`).
    pub feeds: Vec<String>,
    /// Server-wide address blocks of Bot Protection (label `blocks`).
    pub blocks: Vec<String>,
    /// Rule's website → the address blocks of that one site (label `site`).
    pub sites: BTreeMap<Uuid, Vec<String>>,
    /// Never refused (`deny-list-exempt`).
    pub exempt: Vec<String>,
    /// Refusal rules for every hosted site, in priority order.
    pub rules_every: Vec<amira_miraserve::RewriteRule>,
    /// Website name → its own refusal rules.
    pub rules_site: BTreeMap<String, Vec<amira_miraserve::RewriteRule>>,
    pub not_enforced: Vec<NotEnforced>,
    /// Entries left out because they are not a public range that may be
    /// blocked (private, reserved, too wide) or not an address at all.
    pub dropped: usize,
}

/// One file of the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListFile {
    /// `feeds`, `blocks`, `exempt` or `site-<uuid>`.
    pub kind: String,
    /// What the access log names (`deny="deny-list:<label>"`).
    pub label: &'static str,
    pub entries: usize,
    pub text: String,
}

impl ListFile {
    /// `<kind>-<first 16 hex of SHA-256 of the text>.list`: the name the
    /// root helper gives the file (it prints it; the panel checks the two
    /// agree).
    #[must_use]
    pub fn file_name(&self) -> String {
        list_file_name(&self.kind, &self.text)
    }

    /// The file's path, as the configuration names it.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{DENY_LIST_DIR}/{}", self.file_name())
    }
}

/// [`ListFile::file_name`] of `text` for `kind`. Pure.
#[must_use]
pub fn list_file_name(kind: &str, text: &str) -> String {
    use sha2::Digest as _;
    let hex = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    format!("{kind}-{}.list", &hex[..16])
}

/// The kind of a site's list.
#[must_use]
pub fn site_list_kind(domain_id: Uuid) -> String {
    format!("site-{domain_id}")
}

fn text_of(what: &str, entries: &[String]) -> String {
    let mut out = format!("# Amira Solo: {what}. Generated from the panel's database; edits here are overwritten.\n");
    for e in entries {
        out.push_str(e);
        out.push('\n');
    }
    out
}

impl ListSet {
    /// Every file to write: the deny lists that have entries, and the
    /// exempt list when there is at least one of them.
    #[must_use]
    pub fn files(&self) -> Vec<ListFile> {
        let mut out = Vec::new();
        if !self.feeds.is_empty() {
            out.push(ListFile { kind: "feeds".into(), label: "feeds", entries: self.feeds.len(), text: text_of("IP blocklists", &self.feeds) });
        }
        if !self.blocks.is_empty() {
            out.push(ListFile { kind: "blocks".into(), label: "blocks", entries: self.blocks.len(), text: text_of("address blocks for every website", &self.blocks) });
        }
        for (id, entries) in &self.sites {
            if !entries.is_empty() {
                out.push(ListFile { kind: site_list_kind(*id), label: "site", entries: entries.len(), text: text_of("address blocks for one website", entries) });
            }
        }
        if !out.is_empty() {
            out.push(ListFile { kind: "exempt".into(), label: "exempt", entries: self.exempt.len(), text: text_of("addresses no list refuses", &self.exempt) });
        }
        out
    }

    /// Whether any deny list has an entry.
    #[must_use]
    pub fn denies_anything(&self) -> bool {
        !self.feeds.is_empty() || !self.blocks.is_empty() || self.sites.values().any(|s| !s.is_empty())
    }

    /// Entries of all deny lists, each file once.
    #[must_use]
    pub fn total_entries(&self) -> usize {
        self.feeds.len() + self.blocks.len() + self.sites.values().map(Vec::len).sum::<usize>()
    }

    /// Bot Protection rules a site carries (every site's and its own).
    #[must_use]
    pub fn rules_of(&self, domain: &str) -> usize {
        self.rules_every.len() + self.rules_site.get(domain).map_or(0, Vec::len)
    }
}

/// What the configuration names: the files to write and where each is
/// named, and the refusal rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GuardRefs {
    /// Deny lists every hosted site names.
    #[serde(default)]
    pub every_site: Vec<DenyList>,
    /// Website name → its own deny lists.
    #[serde(default)]
    pub sites: BTreeMap<String, Vec<DenyList>>,
    /// The server's `deny-list-exempt`.
    #[serde(default)]
    pub exempt: Option<String>,
    /// Refusal rules every hosted site carries, in front of its own.
    #[serde(default)]
    pub rules_every: Vec<amira_miraserve::RewriteRule>,
    /// Website name → its own refusal rules (after [`Self::rules_every`]).
    #[serde(default)]
    pub rules_site: BTreeMap<String, Vec<amira_miraserve::RewriteRule>>,
}

impl GuardRefs {
    /// The `deny-list` lines of the hosted site `domain`.
    #[must_use]
    pub fn lists_for(&self, domain: &str) -> Vec<DenyList> {
        let mut out = self.every_site.clone();
        if let Some(own) = self.sites.get(domain) {
            out.extend(own.iter().cloned());
        }
        out.truncate(MAX_SITE_DENY_LISTS);
        out
    }

    /// The refusal rules of the hosted site `domain`, in order.
    #[must_use]
    pub fn rules_for(&self, domain: &str) -> Vec<amira_miraserve::RewriteRule> {
        let mut out = self.rules_every.clone();
        if let Some(own) = self.rules_site.get(domain) {
            out.extend(own.iter().cloned());
        }
        out
    }

    /// Nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.every_site.is_empty() && self.sites.is_empty() && self.exempt.is_none() && self.rules_every.is_empty() && self.rules_site.is_empty()
    }
}

/// Where each file of `set` is named, and the rules. `names`: the website
/// names each rule's website applies to. Pure.
#[must_use]
pub fn references(set: &ListSet, applies_to: &HashMap<Uuid, Vec<String>>) -> (Vec<ListFile>, GuardRefs) {
    let files = set.files();
    let line = |f: &ListFile| DenyList { path: f.path(), label: f.label.to_owned() };
    let mut refs = GuardRefs {
        every_site: files.iter().filter(|f| f.kind == "feeds" || f.kind == "blocks").map(line).collect(),
        exempt: files.iter().find(|f| f.kind == "exempt").map(ListFile::path),
        rules_every: set.rules_every.clone(),
        rules_site: set.rules_site.clone(),
        ..GuardRefs::default()
    };
    for (id, entries) in &set.sites {
        if entries.is_empty() {
            continue;
        }
        let kind = site_list_kind(*id);
        let Some(f) = files.iter().find(|f| f.kind == kind) else { continue };
        // The website's own name first, then its aliases: an alias with
        // rules of its own also carries its parent's list, under another
        // label (a label is unique within a site).
        for (n, name) in applies_to.get(id).map(Vec::as_slice).unwrap_or_default().iter().enumerate() {
            let mut l = line(f);
            if n > 0 {
                l.label = "site-parent".to_owned();
            }
            refs.sites.entry(name.clone()).or_default().push(l);
        }
    }
    (files, refs)
}

/// [`ipdb::normalize_cidr`], with an IPv4-mapped IPv6 address or network
/// (`::ffff:a.b.c.d[/p]`, p ≥ 96) written as the IPv4 one: Rust writes the
/// mapped form with dots, Python's `ipaddress` (the root helper's check) in
/// hex — the two would never agree, and MiraServe matches IPv4 visitors as
/// IPv4 anyway.
#[must_use]
pub fn canonical(s: &str) -> Option<String> {
    let c = ipdb::normalize_cidr(s)?;
    let (addr, prefix) = match c.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok()?),
        None => (c.as_str(), 128),
    };
    if let Ok(IpAddr::V6(v6)) = addr.parse::<IpAddr>() {
        if let (Some(v4), true) = (v6.to_ipv4_mapped(), prefix >= 96) {
            let p4 = prefix - 96;
            return ipdb::normalize_cidr(&if p4 == 32 { v4.to_string() } else { format!("{v4}/{p4}") });
        }
    }
    Some(c)
}

/// A deny-list entry: [`canonical`], then [`ipdb::blockable`] (public, not
/// wider than /8 or /16; [`PROBE_ADDRESS`] is in a reserved range, so no
/// entry ever covers it).
#[must_use]
pub fn deny_entry(s: &str) -> Option<String> {
    ipdb::blockable(&canonical(s)?)
}

/// Canonical form of an exempt entry: any valid address or network not
/// wider than /8 (IPv4) or /16 (IPv6).
#[must_use]
pub fn exempt_entry(s: &str) -> Option<String> {
    let c = canonical(s)?;
    let prefix: u8 = match c.split_once('/') {
        Some((_, p)) => p.parse().ok()?,
        None => return Some(c),
    };
    let min = if c.contains(':') { 16 } else { 8 };
    (prefix >= min).then_some(c)
}

/// Allowlist entries MiraServe's exempt list cannot hold (wider than /8
/// IPv4 or /16 IPv6, or not an address): the refusal of a save that would
/// otherwise be stored and silently left out. `None` on Nginx (its `geo`
/// takes them) and when MiraServe does not use address lists. `what`: the
/// list's name in the answer.
#[must_use]
pub fn exempt_refusal<S: AsRef<str>>(what: &str, entries: &[S]) -> Option<String> {
    // (Also while MiraServe could not be asked: the lists are wanted.)
    if !(crate::services::webserver::is_miraserve() && (lists_available() || crate::services::webserver::miraserve::lists_unknown())) {
        return None;
    }
    exempt_unrepresentable(what, entries)
}

/// Why saving the admin IP allowlist (`admin`) or the Auto-protect
/// allowlist (`auto`) — the other stays as stored — would make the
/// addresses that are never blocked more than MiraServe's exempt list
/// takes. `None`: it fits, or MiraServe does not enforce address lists here.
pub async fn exempt_total_refusal(db: &PgPool, admin: Option<&[String]>, auto: Option<&[String]>) -> Result<Option<String>, AppError> {
    if !(crate::services::webserver::is_miraserve() && (lists_available() || crate::services::webserver::miraserve::lists_unknown())) {
        return Ok(None);
    }
    // The blocklists' entries do not change the exempt list: only whether
    // anything is blocked counts (one stand-in entry), never a million rows
    // read, and never their own size refusal in front of this check.
    let has_feeds: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ip_blocklist_entries e JOIN ip_blocklists bl ON bl.id = e.blocklist_id WHERE bl.is_active)")
        .fetch_one(db)
        .await?;
    let mut inputs = load_with_feeds(db, if has_feeds { vec!["203.0.113.1".to_owned()] } else { Vec::new() }, false).await?;
    let stored_admin: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'admin_allowed_ips'").fetch_optional(db).await?;
    let stored_admin = admin_allowlist(stored_admin.as_deref()).map_err(AppError::Internal)?;
    let stored_auto: Vec<String> = Vec::new();
    inputs.allow = auto.map_or(stored_auto, <[String]>::to_vec);
    inputs.allow.extend(admin.map_or(stored_admin, <[String]>::to_vec));
    Ok(exempt_over_cap(&inputs))
}

/// [`exempt_total_refusal`] of finished inputs. Pure.
#[must_use]
pub fn exempt_over_cap(inputs: &ListInputs) -> Option<String> {
    match build(inputs) {
        Err(e) if e.exempt => Some(e.why),
        _ => None,
    }
}

/// [`exempt_refusal`] without the web server check. Pure.
#[must_use]
pub fn exempt_unrepresentable<S: AsRef<str>>(what: &str, entries: &[S]) -> Option<String> {
    let bad: Vec<&str> = entries.iter().map(AsRef::as_ref).map(str::trim).filter(|e| !e.is_empty() && exempt_entry(e).is_none()).collect();
    if bad.is_empty() {
        return None;
    }
    Some(format!(
        "{what}: MiraServe's exempt list takes ranges up to /8 (IPv4) and /16 (IPv6); split or narrow: {}",
        bad.iter().take(10).copied().collect::<Vec<_>>().join(", ")
    ))
}

/// Rule types that become rewrite rules.
const RULE_KINDS: [&str; 3] = ["user_agent", "referer", "path"];

/// The label of a Bot Protection rule's refusal (`deny="rewrite:bp-<id>"`).
#[must_use]
pub fn rule_label(id: i64) -> String {
    format!("bp-{id}")
}

/// A User-Agent, Referer or path "block" rule as a rewrite rule. Nginx
/// matches User-Agent and Referer without case (`~*`): so does the rule.
/// A path rule is matched against the path MiraServe routes on (decoded,
/// without the query string). `Err`: the pattern is not a regular
/// expression MiraServe takes. Pure.
pub fn refusal_rule(id: i64, rule_type: &str, pattern: &str, not_from: &[String]) -> Result<amira_miraserve::RewriteRule, String> {
    let pattern = pattern.trim();
    // (Every character MiraServe's configuration refuses: controls, line
    // and paragraph separators, direction controls, a byte order mark.)
    if pattern.is_empty() || pattern.chars().any(amira_miraserve::kdl::is_forbidden) {
        return Err("the pattern is empty or holds a control or invisible formatting character".to_owned());
    }
    if pattern.len() > 500 {
        return Err("the pattern is longer than 500 characters".to_owned());
    }
    regex_lite::Regex::new(pattern).map_err(|_| "the pattern is not a valid regular expression".to_owned())?;
    let deny = amira_miraserve::RewriteAction::Deny { status: 403 };
    let mut rule = match rule_type {
        "path" => amira_miraserve::RewriteRule::new(pattern, deny),
        "user_agent" | "referer" => {
            let mut r = amira_miraserve::RewriteRule::new("^/", deny);
            let header = if rule_type == "user_agent" { "User-Agent" } else { "Referer" };
            r.conds.push(amira_miraserve::RewriteCond::header(header, &format!("(?i){pattern}"), false));
            r
        }
        other => return Err(format!("the rule type '{other}' is not a refusal rule")),
    };
    if rule.conds.len() + not_from.len() > MAX_CONDS {
        return Err(format!("{} server-wide \"allow\" address rules come before it; MiraServe takes at most {MAX_CONDS} conditions on one rule", not_from.len()));
    }
    for a in not_from {
        rule.conds.push(amira_miraserve::RewriteCond::client_ip(a, true));
    }
    rule.label = Some(rule_label(id));
    Ok(rule)
}

/// Why MiraServe cannot enforce a rule of this kind, or `None`. Asked before
/// a rule is saved (create, edit, switch on). Pure.
#[must_use]
pub fn refusal(rule_type: &str, action: &str, for_one_site: bool) -> Option<&'static str> {
    let address = matches!(rule_type, "ip_range" | "ip" | "asn");
    if action == "allow" && !address {
        return Some("On MiraServe an \"allow\" rule can only name addresses: MiraServe checks the address lists before User-Agent, Referer and path rules, so such an exception would not let a listed visitor through. Use an address \"allow\" rule, or switch the web server to Nginx");
    }
    if action == "allow" && for_one_site {
        return Some("On MiraServe an \"allow\" address rule applies to every website (MiraServe's exempt list is server-wide): leave the website empty");
    }
    if action == "allow" && rule_type == "asn" {
        return Some("On MiraServe an \"allow\" rule cannot name a whole network: name its address ranges instead");
    }
    if !address && !RULE_KINDS.contains(&rule_type) {
        return Some("MiraServe cannot enforce this rule type");
    }
    None
}

/// `(IPv4?, network as u128, prefix)` of an address or network. Pure.
fn net_of(s: &str) -> Option<(bool, u128, u8)> {
    // (An IPv4-mapped IPv6 address is its IPv4 one, as MiraServe matches it.)
    let c = canonical(s)?;
    let (a, p) = match c.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (c.as_str(), None),
    };
    match a.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some((true, u128::from(u32::from(v4)), p.unwrap_or(32))),
        IpAddr::V6(v6) => Some((false, u128::from(v6), p.unwrap_or(128))),
    }
}

/// `outer` holds all of `inner` (both addresses or networks). Pure.
#[must_use]
pub fn covers(outer: &str, inner: &str) -> bool {
    let (Some((o4, on, op)), Some((i4, inn, ip))) = (net_of(outer), net_of(inner)) else { return false };
    if o4 != i4 || op > ip {
        return false;
    }
    let bits: u32 = if o4 { 32 } else { 128 };
    let p = u32::from(op);
    p == 0 || (on >> (bits - p)) == (inn >> (bits - p))
}

/// Whether two addresses or networks share an address. Pure.
#[must_use]
pub fn overlaps(a: &str, b: &str) -> bool {
    let (Some((a4, an, ap)), Some((b4, bn, bp))) = (net_of(a), net_of(b)) else { return false };
    if a4 != b4 {
        return false;
    }
    let bits: u32 = if a4 { 32 } else { 128 };
    let p = u32::from(ap.min(bp));
    if p == 0 {
        return true;
    }
    (an >> (bits - p)) == (bn >> (bits - p))
}

/// The lists and rules from the rows. Pure. `Err` when a list would be
/// larger than MiraServe or the root helper take (never cut: the caller
/// reports it and the previous lists stay in force).
pub fn build(inputs: &ListInputs) -> Result<ListSet, BuildRefusal> {
    if inputs.feeds_overflow {
        return Err(BuildRefusal::size(format!(
            "the IP blocklists hold more than {MAX_LIST_ENTRIES} distinct entries together, more than one MiraServe list takes (the previous lists stay in force). Switch off or shorten a blocklist"
        )));
    }
    let now = inputs.now.unwrap_or_else(Utc::now);
    let mut dropped = 0usize;
    let take = |raw: &str, into: &mut BTreeSet<String>, dropped: &mut usize| match deny_entry(raw) {
        Some(c) => {
            into.insert(c);
        }
        None => *dropped += 1,
    };
    let mut feeds = BTreeSet::new();
    for f in &inputs.feeds {
        take(f, &mut feeds, &mut dropped);
    }
    let mut blocks = BTreeSet::new();
    let mut sites: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    let mut exempt: BTreeSet<String> = ALWAYS_EXEMPT.iter().filter_map(|s| exempt_entry(s)).collect();
    let mut rules_every = Vec::new();
    let mut rules_site: BTreeMap<String, Vec<amira_miraserve::RewriteRule>> = BTreeMap::new();
    // Server-wide "allow" addresses seen so far (in priority order): a
    // refusal rule after them does not refuse them (Nginx: the first
    // matching rule decides).
    let mut allowed_before: Vec<String> = Vec::new();
    // Address blocks seen so far (in priority order): an "allow" rule after
    // one that covers the same addresses cannot be said with MiraServe's
    // exempt list (which always wins) — on Nginx the earlier block decides.
    let mut blocked_before: Vec<String> = Vec::new();
    let mut not_enforced = Vec::new();
    // Address blocks of the rules (id, name, deny entries): checked against
    // the finished exempt list below.
    let mut block_rules: Vec<(i64, String, Vec<String>)> = Vec::new();
    let mut skip = |r: &RuleRow, reason: &str| not_enforced.push(NotEnforced { rule_id: r.id, name: r.name.clone(), reason: reason.to_owned(), shadowed_by_allow: false });
    // Decided in Nginx's order (Auto-protect's blocks folded together).
    for r in &nginx_order(&inputs.rules, now) {
        if !r.is_active || r.expires_at.is_some_and(|e| e <= now) {
            continue;
        }
        if let Some(why) = refusal(&r.rule_type, &r.action, r.domain_id.is_some()) {
            skip(r, why);
            continue;
        }
        if RULE_KINDS.contains(&r.rule_type.as_str()) {
            // A "block" rule ("challenge"/"rate_limit" of old rows block too).
            let rule = match refusal_rule(r.id, &r.rule_type, &r.pattern, &allowed_before) {
                Ok(rule) => rule,
                Err(why) => {
                    skip(r, &why);
                    continue;
                }
            };
            let full = format!("more than {MAX_SITE_RULES} User-Agent, Referer and path rules apply to a website; MiraServe takes at most {MAX_SITE_RULES} per website from Bot Protection");
            match r.domain_id {
                None => {
                    // Room on every site: the busiest one counts.
                    let busiest = rules_site.values().map(Vec::len).max().unwrap_or(0);
                    if rules_every.len() + busiest >= MAX_SITE_RULES {
                        skip(r, &full);
                        continue;
                    }
                    rules_every.push(rule);
                }
                Some(d) => match inputs.applies_to.get(&d).filter(|n| !n.is_empty()) {
                    Some(names) => {
                        if names.iter().any(|n| rules_every.len() + rules_site.get(n).map_or(0, Vec::len) >= MAX_SITE_RULES) {
                            skip(r, &full);
                            continue;
                        }
                        for n in names {
                            rules_site.entry(n.clone()).or_default().push(rule.clone());
                        }
                    }
                    None => skip(r, "its website is gone"),
                },
            }
            continue;
        }
        let parts: Vec<String> = match r.rule_type.as_str() {
            "ip_range" | "ip" => r.pattern.split([',', ' ']).filter(|p| !p.is_empty()).map(str::to_owned).collect(),
            "asn" => match ip_asn::parse_asn(&r.pattern).and_then(|a| inputs.networks.get(&a)) {
                Some(n) if !n.is_empty() && n.len() <= ip_asn::MAX_NETWORKS => n.iter().cloned().collect(),
                _ => {
                    skip(r, "the address ranges of this network are not known (no ASN database yet) or too many");
                    continue;
                }
            },
            _ => {
                skip(r, "MiraServe cannot enforce this rule type");
                continue;
            }
        };
        if r.action == "allow" {
            if let Some(b) = blocked_before.iter().find(|b| parts.iter().any(|p| overlaps(p, b))) {
                skip(r, &format!("an earlier block rule covers {b} (a smaller priority number, or an Auto-protect block, which all count from Auto-protect's first block of that website, as on Nginx); MiraServe's exempt list always wins over blocks, so this order cannot be kept: give this rule a smaller priority number than the block, or remove the overlap"));
                continue;
            }
            let before = dropped;
            for p in &parts {
                match exempt_entry(p) {
                    Some(c) => {
                        exempt.insert(c.clone());
                        if !allowed_before.contains(&c) {
                            allowed_before.push(c);
                        }
                    }
                    None => dropped += 1,
                }
            }
            if dropped > before {
                skip(r, &format!("{} of its addresses are not taken (not an address, or wider than /8 for IPv4 or /16 for IPv6)", dropped - before));
            }
            continue;
        }
        let before = dropped;
        // (A rule of a website that is gone blocks nothing: never counted.)
        if r.domain_id.is_some_and(|d| inputs.applies_to.get(&d).is_none_or(Vec::is_empty)) {
            skip(r, "its website is gone");
            continue;
        }
        blocked_before.extend(parts.iter().filter_map(|p| deny_entry(p)));
        let denies: Vec<String> = parts.iter().filter_map(|p| deny_entry(p)).collect();
        if !denies.is_empty() {
            block_rules.push((r.id, r.name.clone(), denies));
        }
        match r.domain_id {
            None => {
                for p in &parts {
                    take(p, &mut blocks, &mut dropped);
                }
            }
            Some(d) => {
                for p in &parts {
                    take(p, sites.entry(d).or_default(), &mut dropped);
                }
            }
        }
        if dropped > before {
            let n = dropped - before;
            skip(
                r,
                &if n == parts.len() {
                    "none of its addresses can be blocked (private, reserved, wider than /8 for IPv4 or /16 for IPv6, or not an address): it blocks nothing".to_owned()
                } else {
                    format!("{n} of its addresses cannot be blocked (private, reserved, wider than /8 for IPv4 or /16 for IPv6, or not an address)")
                },
            );
        }
    }
    for a in &inputs.allow {
        match exempt_entry(a) {
            Some(c) => {
                exempt.insert(c);
            }
            None => {
                dropped += 1;
                not_enforced.push(NotEnforced {
                    rule_id: 0,
                    name: format!("allowlist entry {}", a.chars().take(64).collect::<String>()),
                    reason: "not taken into the exempt list (not an address, or wider than /8 for IPv4 or /16 for IPv6): it protects nothing".to_owned(),
                    shadowed_by_allow: false,
                });
            }
        }
    }
    for ip in &inputs.own {
        exempt.insert(crate::services::real_ip::canonical(*ip).to_string());
    }
    for c in &inputs.cloudflare {
        if let Some(c) = exempt_entry(c) {
            exempt.insert(c);
        }
    }
    // A block whose every address the exempt list holds blocks nothing on
    // MiraServe (the exempt list always wins): never shown as enforced, and
    // a new one is refused (`candidate_refusal`), naming the exemption.
    let exemptions: Vec<(String, &str)> = inputs
        .allow
        .iter()
        .filter_map(|a| exempt_entry(a))
        .map(|c| (c, "it is in the admin IP allowlist or the Auto-protect allowlist"))
        .chain(inputs.own.iter().map(|ip| (crate::services::real_ip::canonical(*ip).to_string(), "it is an address of this server")))
        .chain(inputs.cloudflare.iter().filter_map(|c| exempt_entry(c)).map(|c| (c, "it is one of Cloudflare's addresses")))
        .chain(allowed_before.iter().map(|c| (c.clone(), "a server-wide \"allow\" rule lets it through")))
        .chain(ALWAYS_EXEMPT.iter().filter_map(|e| exempt_entry(e)).map(|c| (c, "it is a private or shared address range")))
        .collect();
    for (id, name, denies) in &block_rules {
        // Every address behind an earlier server-wide "allow" rule (an
        // "allow" after an overlapping block never gets into
        // `allowed_before`): Nginx lets them through as well.
        let by_allow: Vec<&String> = denies.iter().filter_map(|d| allowed_before.iter().find(|a| covers(a, d))).collect();
        if !denies.is_empty() && by_allow.len() == denies.len() {
            not_enforced.push(NotEnforced {
                rule_id: *id,
                name: name.clone(),
                reason: format!("an earlier server-wide \"allow\" rule (smaller priority number) lets {} through, as on Nginx", by_allow[0]),
                shadowed_by_allow: true,
            });
            continue;
        }
        let found: Vec<(&String, &str)> = denies.iter().filter_map(|d| exemptions.iter().find(|(e, _)| covers(e, d)).map(|(e, why)| (e, *why))).collect();
        if found.len() == denies.len() {
            if let Some((e, why)) = found.first() {
                not_enforced.push(NotEnforced {
                    rule_id: *id,
                    name: name.clone(),
                    reason: format!("it blocks nothing: MiraServe never refuses {e} ({why})"),
                    shadowed_by_allow: false,
                });
            }
        }
    }
    let set = ListSet {
        feeds: feeds.into_iter().collect(),
        blocks: blocks.into_iter().collect(),
        sites: sites.into_iter().map(|(k, v)| (k, v.into_iter().collect())).filter(|(_, v): &(Uuid, Vec<String>)| !v.is_empty()).collect(),
        exempt: exempt.into_iter().collect(),
        rules_every,
        rules_site,
        not_enforced,
        dropped,
    };
    if set.exempt.len() > MAX_EXEMPT && set.denies_anything() {
        return Err(BuildRefusal::exempt(format!(
            "the addresses that are never blocked (admin IP allowlist, Auto-protect allowlist, server-wide \"allow\" rules, this server's and Cloudflare's addresses) are {} entries; MiraServe takes at most {MAX_EXEMPT}. Shorten the allowlists (use ranges)",
            set.exempt.len()
        )));
    }
    if set.feeds.len() > MAX_LIST_ENTRIES {
        return Err(BuildRefusal::size(format!("the IP blocklists hold {} entries; one list takes at most {MAX_LIST_ENTRIES}", set.feeds.len())));
    }
    if set.blocks.len() > MAX_LIST_ENTRIES {
        return Err(BuildRefusal::other(format!("the address blocks for every website hold {} entries; one list takes at most {MAX_LIST_ENTRIES}", set.blocks.len())));
    }
    if let Some((id, s)) = set.sites.iter().find(|(_, s)| s.len() > MAX_LIST_ENTRIES) {
        return Err(BuildRefusal::other(format!("the address blocks of website {id} hold {} entries; one list takes at most {MAX_LIST_ENTRIES}", s.len())));
    }
    if set.total_entries() > MAX_TOTAL_ENTRIES {
        return Err(BuildRefusal::size(format!("the address lists hold {} entries in all; MiraServe takes at most {MAX_TOTAL_ENTRIES}", set.total_entries())));
    }
    Ok(set)
}

/// Why [`build`] refuses: `size` — the blocklists alone, or all lists
/// together, hold more than MiraServe takes (a blocklist's size can cause
/// it); `exempt` — the exempt list's cap; otherwise anything else (one
/// site's or the server-wide blocks' cap). Only `size` a blocklist causes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRefusal {
    pub size: bool,
    /// The addresses that are never blocked are more than MiraServe's
    /// exempt list takes ([`MAX_EXEMPT`]).
    pub exempt: bool,
    pub why: String,
}

impl BuildRefusal {
    fn size(why: String) -> Self {
        Self { size: true, exempt: false, why }
    }
    fn other(why: String) -> Self {
        Self { size: false, exempt: false, why }
    }
    fn exempt(why: String) -> Self {
        Self { size: false, exempt: true, why }
    }
}

impl std::fmt::Display for BuildRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

// ── reading the rows ─────────────────────────────────────────────────────────

/// Distinct entries of all active IP blocklists, at most `limit`; `true`
/// when there are more.
pub async fn feed_cidrs_bounded(db: &PgPool, limit: usize) -> Result<(Vec<String>, bool), AppError> {
    let ask = i64::try_from(limit).unwrap_or(i64::MAX - 1) + 1;
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT e.ip_cidr::TEXT FROM ip_blocklist_entries e JOIN ip_blocklists bl ON bl.id = e.blocklist_id \
         WHERE bl.is_active = TRUE ORDER BY 1 LIMIT $1",
    )
    .bind(ask)
    .fetch_all(db)
    .await?;
    let over = rows.len() > limit;
    Ok((rows.into_iter().take(limit).map(|(c,)| ipdb::normalize_cidr(&c).unwrap_or(c)).collect(), over))
}

/// The stored admin IP allowlist (`admin_allowed_ips`), in the forms the
/// admin middleware reads (`middleware::admin_ip_allowlist::parse_allowlist`):
/// a JSON array of strings, or entries separated by commas or white space.
/// No row, an empty value or `[]` is none; a `[` value that is not a JSON
/// array of strings is an error, never "none". Pure.
pub fn admin_allowlist(raw: Option<&str>) -> Result<Vec<String>, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(Vec::new()),
        Some(v) if v.starts_with('[') => serde_json::from_str::<Vec<String>>(v).map_err(|e| format!("the admin IP allowlist cannot be read: {e}")),
        Some(v) => Ok(v.split([',', ' ', '\t', '\n', '\r']).map(str::trim).filter(|e| !e.is_empty()).map(str::to_owned).collect()),
    }
}

/// [`ListInputs`] from the database (and this server's interfaces).
pub async fn load(db: &PgPool) -> Result<ListInputs, AppError> {
    let (feeds, feeds_overflow) = feed_cidrs_bounded(db, MAX_LIST_ENTRIES).await?;
    load_with_feeds(db, feeds, feeds_overflow).await
}

/// Distinct entries of the active IP blocklists other than `except`, at
/// most `limit`; `true` when there were more.
async fn feed_cidrs_except(db: &PgPool, limit: usize, except: i64) -> Result<(Vec<String>, bool), AppError> {
    let ask = i64::try_from(limit).unwrap_or(i64::MAX - 1) + 1;
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT e.ip_cidr::TEXT FROM ip_blocklist_entries e JOIN ip_blocklists bl ON bl.id = e.blocklist_id \
         WHERE bl.is_active = TRUE AND bl.id <> $2 ORDER BY 1 LIMIT $1",
    )
    .bind(ask)
    .bind(except)
    .fetch_all(db)
    .await?;
    let over = rows.len() > limit;
    Ok((rows.into_iter().take(limit).map(|(c,)| ipdb::normalize_cidr(&c).unwrap_or(c)).collect(), over))
}

/// [`ListInputs`] from the database with these feed entries.
async fn load_with_feeds(db: &PgPool, feeds: Vec<String>, feeds_overflow: bool) -> Result<ListInputs, AppError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(i64, String, String, String, String, Option<Uuid>, i32, bool, Option<DateTime<Utc>>, String)> = sqlx::query_as(
        "SELECT id, name, rule_type, pattern, action, domain_id, priority, is_active, expires_at, COALESCE(source, 'manual') FROM bot_protection_rules \
         WHERE is_active AND (expires_at IS NULL OR expires_at > NOW()) ORDER BY priority, id",
    )
    .fetch_all(db)
    .await?;
    let rules: Vec<RuleRow> = rows
        .into_iter()
        .map(|(id, name, rule_type, pattern, action, domain_id, priority, is_active, expires_at, source)| RuleRow { id, name, rule_type, pattern, action, domain_id, priority, is_active, expires_at, source })
        .collect();
    let site_ids: Vec<Uuid> = rules.iter().filter_map(|r| r.domain_id).collect::<BTreeSet<_>>().into_iter().collect();
    let mut applies_to = HashMap::new();
    if !site_ids.is_empty() {
        let rows: Vec<(Uuid, String, Vec<String>)> = sqlx::query_as(
            "SELECT d.id, d.domain::text, ARRAY(SELECT a.domain::text FROM domains a WHERE a.parent_domain_id = d.id AND a.domain_type = 'alias' ORDER BY a.domain) \
             FROM domains d WHERE d.id = ANY($1)",
        )
        .bind(&site_ids)
        .fetch_all(db)
        .await?;
        for (id, domain, aliases) in rows {
            let mut all = vec![domain.to_lowercase()];
            all.extend(aliases.into_iter().map(|a| a.to_lowercase()));
            applies_to.insert(id, all);
        }
    }
    let asns: Vec<u32> = rules.iter().filter(|r| r.rule_type == "asn").filter_map(|r| ip_asn::parse_asn(&r.pattern)).collect();
    let networks = if asns.is_empty() {
        HashMap::new()
    } else {
        tokio::task::spawn_blocking(move || asns.into_iter().filter_map(|a| ip_asn::networks_of(a).map(|n| (a, n))).collect::<HashMap<_, _>>())
            .await
            .map_err(|e| AppError::Internal(format!("network lookup failed: {e}")))?
    };
    let mut allow: Vec<String> = Vec::new();
    let admin: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'admin_allowed_ips'").fetch_optional(db).await?;
    allow.extend(admin_allowlist(admin.as_deref()).map_err(AppError::Internal)?);
    let mut own = interface_addresses().await;
    let pool: Vec<String> = sqlx::query_scalar("SELECT ip_address::text FROM email_ip_pool").fetch_all(db).await.unwrap_or_default();
    own.extend(pool.iter().filter_map(|p| crate::services::real_ip::parse_ip(p.split('/').next().unwrap_or(p))));
    let mut cloudflare: Vec<String> = match crate::services::real_ip::stored_ranges(db).await {
        Some(s) => s.v4.iter().chain(&s.v6).filter_map(|c| crate::services::real_ip::Cidr::parse(c)).map(|c| c.to_string()).collect(),
        None => Vec::new(),
    };
    cloudflare.extend(crate::services::real_ip::builtin_ranges().iter().map(ToString::to_string));
    Ok(ListInputs { feeds, feeds_overflow, rules, networks, applies_to, allow, own, cloudflare, now: None })
}

/// Addresses configured on this server's interfaces (`ip -o addr show`).
async fn interface_addresses() -> Vec<IpAddr> {
    let Ok(out) = tokio::process::Command::new("ip").args(["-o", "addr", "show"]).output().await else {
        return Vec::new();
    };
    parse_ip_addr_output(&String::from_utf8_lossy(&out.stdout))
}

fn parse_ip_addr_output(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            words.find(|w| *w == "inet" || *w == "inet6")?;
            words.next()?.split('/').next()?.parse().ok()
        })
        .collect()
}

/// What the last apply on MiraServe left out, for the Bot Protection page.
static NOT_ENFORCED: std::sync::RwLock<Vec<NotEnforced>> = std::sync::RwLock::new(Vec::new());

/// The rules the last apply could not enforce on MiraServe (empty on Nginx).
#[must_use]
pub fn not_enforced() -> Vec<NotEnforced> {
    NOT_ENFORCED.read().map(|v| v.clone()).unwrap_or_default()
}

/// When the soonest block of the last apply expires (Unix seconds;
/// `i64::MAX`: none).
static NEXT_EXPIRY: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MAX);

/// A block of the last apply has expired: the lists must be applied again.
#[must_use]
pub fn expiry_due() -> bool {
    Utc::now().timestamp() >= NEXT_EXPIRY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Why a change that added or changed the rules `candidates` cannot be
/// enforced: a candidate MiraServe cannot enforce, or a rule enforced
/// without the change that the change makes unenforceable. `before`: the
/// set built without the candidates. Pure.
#[must_use]
pub fn candidate_refusal(after: &ListSet, before: &ListSet, candidates: &[i64], running: &BTreeSet<i64>) -> Option<String> {
    let was: BTreeSet<i64> = before.not_enforced.iter().map(|n| n.rule_id).collect();
    // `running`: the rules not enforced in what MiraServe runs now — one
    // left out already (a site over the cap) is not the change's doing,
    // even when the set without the candidate would have room for it.
    let bad: Vec<String> = after
        .not_enforced
        .iter()
        // A block an earlier "allow" lets through is no loss (Nginx does
        // the same), unless that block is what is being saved: a new block
        // that would block nothing is refused.
        .filter(|n| n.rule_id != 0 && (candidates.contains(&n.rule_id) || (!n.shadowed_by_allow && !was.contains(&n.rule_id) && !running.contains(&n.rule_id))))
        .map(|n| if candidates.contains(&n.rule_id) { n.reason.clone() } else { format!("rule \"{}\" would no longer be enforced: {}", n.name, n.reason) })
        .collect();
    (!bad.is_empty()).then(|| format!("MiraServe cannot enforce this: {}", bad.join("; ")))
}

/// Why committing the entries `new` of blocklist `id` (`None`: its stored
/// entries, as when it is switched on) would make the active blocklists
/// impossible to enforce on MiraServe — with them the lists are more than
/// MiraServe takes ([`BuildRefusal::size`]), without them they are not.
/// `None`: the set builds, or the blocklist is not the cause (an exempt
/// list over its cap, another list too large already), or MiraServe does
/// not enforce address lists here. Read under the change lock
/// (`web_guard::begin`): nothing changes the rows in between.
pub async fn feed_refusal(db: &PgPool, id: i64, new: Option<&[String]>) -> Result<Option<String>, AppError> {
    if !lists_available() {
        return Ok(None);
    }
    let (others, others_over) = feed_cidrs_except(db, MAX_LIST_ENTRIES, id).await?;
    let stored: Vec<String> = sqlx::query_scalar::<_, String>("SELECT ip_cidr::TEXT FROM ip_blocklist_entries WHERE blocklist_id = $1").bind(id).fetch_all(db).await?;
    let mine: Vec<String> = new.map_or_else(|| stored.clone(), <[String]>::to_vec);
    let base = load_with_feeds(db, Vec::new(), false).await?;
    let mut with = base.clone();
    (with.feeds, with.feeds_overflow) = merged_feeds(&others, others_over, &mine, MAX_LIST_ENTRIES);
    let Err(refused) = build(&with) else { return Ok(None) };
    if !refused.size {
        return Ok(None);
    }
    let mut without = base.clone();
    (without.feeds, without.feeds_overflow) = (others.clone(), others_over);
    if matches!(build(&without), Err(e) if e.size) {
        return Ok(None);
    }
    // A refresh of an active list when the set is too large already (from
    // an earlier version, a switch that accepted the loss): new entries that
    // do not make the set larger are taken — a list that shrinks helps.
    if new.is_some() {
        let active: bool = sqlx::query_scalar("SELECT is_active FROM ip_blocklists WHERE id = $1").bind(id).fetch_optional(db).await?.unwrap_or(false);
        if active && merged_len(&others, &mine) <= merged_len(&others, &stored) {
            let mut now = base;
            (now.feeds, now.feeds_overflow) = merged_feeds(&others, others_over, &stored, MAX_LIST_ENTRIES);
            if matches!(build(&now), Err(e) if e.size) {
                return Ok(None);
            }
        }
    }
    Ok(Some(refused.why))
}

/// The number of distinct entries of `others` and `mine` together. Pure.
#[must_use]
pub fn merged_len(others: &[String], mine: &[String]) -> usize {
    let mut all: BTreeSet<String> = others.iter().cloned().collect();
    all.extend(mine.iter().map(|c| ipdb::normalize_cidr(c).unwrap_or_else(|| c.clone())));
    all.len()
}

/// Why the active blocklists cannot be enforced as they are stored (more
/// than MiraServe takes: [`BuildRefusal::size`]), with the active lists by
/// size, for an alert. `None`: they can, or MiraServe does not enforce
/// address lists here.
pub async fn stored_size_refusal(db: &PgPool) -> Result<Option<String>, AppError> {
    if !lists_available() {
        return Ok(None);
    }
    let Err(e) = build(&load(db).await?) else { return Ok(None) };
    if !e.size {
        return Ok(None);
    }
    let lists: Vec<(String, i32)> = sqlx::query_as("SELECT name, entries_count FROM ip_blocklists WHERE is_active ORDER BY entries_count DESC, name").fetch_all(db).await?;
    let names: Vec<String> = lists.iter().map(|(n, c)| format!("'{n}' ({c} entries)")).collect();
    Ok(Some(format!("MiraServe cannot enforce the IP blocklists as they are stored ({}). Switch off or shorten one of them: {}", e.why, names.join(", "))))
}

/// `others` and `mine` as one distinct set of feed entries, at most `limit`
/// (`true`: more were there). Pure.
#[must_use]
pub fn merged_feeds(others: &[String], others_over: bool, mine: &[String], limit: usize) -> (Vec<String>, bool) {
    let mut all: BTreeSet<String> = others.iter().cloned().collect();
    all.extend(mine.iter().map(|c| ipdb::normalize_cidr(c).unwrap_or_else(|| c.clone())));
    let over = others_over || all.len() > limit;
    (all.into_iter().take(limit).collect(), over)
}

/// One line per Bot Protection rule (or allowlist entry) a switch to
/// MiraServe with address lists would not carry over, from the database;
/// a set that cannot be built is one line. For the switch's pre-checks.
pub async fn not_carried_lines(db: &PgPool) -> Result<Vec<String>, AppError> {
    let inputs = load(db).await?;
    Ok(match build(&inputs) {
        Ok(set) => switch_losses(&set),
        Err(e) => vec![format!("every site: IP block lists and bot protection rules: {e}")],
    })
}

/// The blocks MiraServe runs let through by an earlier server-wide "allow"
/// rule (as Nginx does), "name: reason" each — what a new or re-enabled
/// "allow" now lets through. Empty on Nginx.
#[must_use]
pub fn let_through() -> Vec<String> {
    if !crate::services::webserver::is_miraserve() {
        return Vec::new();
    }
    not_enforced().into_iter().filter(|n| n.shadowed_by_allow).map(|n| format!("{}: {}", n.name, n.reason)).collect()
}

/// [`not_carried_lines`] of a set that builds: every rule MiraServe does not
/// enforce, except a block an earlier "allow" rule lets through (Nginx does
/// the same). Pure.
#[must_use]
pub fn switch_losses(set: &ListSet) -> Vec<String> {
    set.not_enforced.iter().filter(|n| !n.shadowed_by_allow).map(|n| format!("every site: bot protection rule {}: not enforced by MiraServe ({})", n.name, n.reason)).collect()
}

/// What [`apply`] did.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Applied {
    pub feeds: usize,
    pub blocks: usize,
    pub site_lists: usize,
    pub rules: usize,
    pub skipped_rules: usize,
    pub dropped: usize,
}

/// Put the IP blocklists and Bot Protection's rules into service on
/// MiraServe: render the lists, have the root helper write them, name them
/// in the configuration and reload. When MiraServe refuses, the previous
/// lists stay in force and the error says why; the apply is owed and the
/// next minute's tick tries again ([`crate::services::webserver::miraserve::lists_owed`]).
pub async fn apply(db: &PgPool, candidates: &[i64], seen: u64) -> Result<Applied, AppError> {
    let inputs = load(db).await?;
    let set = build(&inputs).map_err(|e| AppError::Validation(e.why))?;
    if !candidates.is_empty() {
        let mut without = inputs.clone();
        without.rules.retain(|r| !candidates.contains(&r.id));
        let before = build(&without).map_err(|e| AppError::Validation(e.why))?;
        let running: BTreeSet<i64> = not_enforced().iter().map(|n| n.rule_id).collect();
        if let Some(why) = candidate_refusal(&set, &before, candidates, &running) {
            return Err(AppError::Validation(why));
        }
    }
    let (files, refs) = references(&set, &inputs.applies_to);
    crate::services::webserver::miraserve::set_guard(&files, refs, seen).await?;
    // What runs now (a refused or rolled-back change never shows).
    if let Ok(mut slot) = NOT_ENFORCED.write() {
        slot.clone_from(&set.not_enforced);
    }
    for n in set.not_enforced.iter().filter(|n| !n.shadowed_by_allow) {
        tracing::warn!(rule_id = n.rule_id, name = %n.name, reason = %n.reason, "Bot Protection rule not enforced on MiraServe");
    }
    let next = inputs.rules.iter().filter_map(|r| r.expires_at).map(|t| t.timestamp()).min().unwrap_or(i64::MAX);
    NEXT_EXPIRY.store(next, std::sync::atomic::Ordering::Relaxed);
    Ok(Applied {
        feeds: set.feeds.len(),
        blocks: set.blocks.len(),
        site_lists: set.sites.len(),
        rules: set.rules_every.len() + set.rules_site.values().map(Vec::len).sum::<usize>(),
        skipped_rules: set.not_enforced.iter().filter(|n| !n.shadowed_by_allow).count(),
        dropped: set.dropped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: i64, rule_type: &str, pattern: &str, action: &str, domain: Option<Uuid>) -> RuleRow {
        RuleRow { id, name: format!("r{id}"), rule_type: rule_type.into(), pattern: pattern.into(), action: action.into(), domain_id: domain, priority: 100, is_active: true, expires_at: None, source: "manual".into() }
    }

    fn inputs(rules: Vec<RuleRow>) -> ListInputs {
        ListInputs { rules, ..ListInputs::default() }
    }

    /// A block whose every address is exempt (the admin allowlist, the
    /// server itself) is never shown as enforced, and refused when new; a
    /// network that only holds an exempt address is enforced.
    #[test]
    fn a_block_of_an_exempt_address_is_not_enforced() {
        let site = Uuid::new_v4();
        let mut i = inputs(vec![rule(1, "ip", "203.0.113.9", "block", Some(site)), rule(2, "ip_range", "203.0.113.0/24", "block", None), rule(3, "ip", "198.51.100.4", "block", None)]);
        i.applies_to.insert(site, vec!["a.test".into()]);
        i.allow = vec!["203.0.113.9".into()];
        i.own = vec!["198.51.100.4".parse().unwrap()];
        let set = build(&i).unwrap();
        let why = |id: i64| set.not_enforced.iter().find(|n| n.rule_id == id).map(|n| n.reason.clone());
        assert!(why(1).is_some_and(|r| r.contains("203.0.113.9") && r.contains("admin IP allowlist")), "{:?}", why(1));
        assert!(why(3).is_some_and(|r| r.contains("an address of this server")), "{:?}", why(3));
        assert!(why(2).is_none(), "a network around an exempt address still blocks the rest");
        assert!(candidate_refusal(&set, &build(&inputs(vec![])).unwrap(), &[1], &BTreeSet::new()).is_some());
        assert!(covers("203.0.113.0/24", "203.0.113.9") && !covers("203.0.113.9", "203.0.113.0/24"));
    }

    fn prio(mut r: RuleRow, priority: i32) -> RuleRow {
        r.priority = priority;
        r
    }

    /// A server-wide "allow" in front of a block it covers (as Nginx: the
    /// first matching rule decides): the "allow" can be saved, the block is
    /// listed as let through and is no switch loss. A new block behind an
    /// existing "allow" is still refused (it would block nothing).
    #[test]
    fn an_allow_in_front_of_a_block_it_covers_is_taken() {
        // Saved in priority order, as `load` reads them (priority, then id).
        let allow = prio(rule(7, "ip_range", "203.0.113.0/24", "allow", None), 10);
        let block = prio(rule(3, "ip", "203.0.113.9", "block", None), 50);
        let other = prio(rule(4, "ip", "198.51.100.7", "block", None), 50);
        let without = build(&inputs(vec![block.clone(), other.clone()])).unwrap();
        assert!(without.not_enforced.is_empty());
        let with = build(&inputs(vec![allow.clone(), block.clone(), other.clone()])).unwrap();
        let shadowed: Vec<&NotEnforced> = with.not_enforced.iter().collect();
        assert_eq!(shadowed.len(), 1, "{shadowed:?}");
        assert!(shadowed[0].rule_id == 3 && shadowed[0].shadowed_by_allow && shadowed[0].reason.contains("203.0.113.0/24") && shadowed[0].reason.contains("as on Nginx"), "{shadowed:?}");
        // Creating, editing or switching on the "allow" (the candidate of
        // every save path: the rule routes, the MCP tools): not refused,
        // also while the block runs enforced.
        assert_eq!(candidate_refusal(&with, &without, &[7], &BTreeSet::new()), None);
        // No loss for a switch from Nginx; the other block still blocks.
        assert!(switch_losses(&with).is_empty(), "{:?}", switch_losses(&with));
        assert!(with.blocks.contains(&"198.51.100.7".to_owned()) && with.exempt.contains(&"203.0.113.0/24".to_owned()));
        // A new (or edited, or switched on) block behind the "allow": refused.
        let allow_only = build(&inputs(vec![allow.clone(), other.clone()])).unwrap();
        let why = candidate_refusal(&with, &allow_only, &[3], &BTreeSet::new());
        assert!(why.as_deref().is_some_and(|w| w.contains("lets 203.0.113.0/24 through")), "{why:?}");
        // Auto-protect's, the AI Security Guard's and the one-click blocks
        // (priority 50, not shown on the rules page) are rules like any other.
        let mut auto = prio(rule(9, "ip", "203.0.113.77", "block", None), 50);
        auto.name = "Auto-protect: 203.0.113.77".into();
        let before = build(&inputs(vec![auto.clone()])).unwrap();
        let after = build(&inputs(vec![allow.clone(), auto])).unwrap();
        assert_eq!(candidate_refusal(&after, &before, &[7], &BTreeSet::new()), None);
        assert!(switch_losses(&after).is_empty());
        // Equal priorities: the older rule (smaller id) comes first, on
        // Nginx too. A block saved before the "allow" decides: the "allow"
        // is refused with the reason, as before.
        let late_allow = prio(rule(8, "ip_range", "203.0.113.0/24", "allow", None), 50);
        let tied = build(&inputs(vec![block.clone(), late_allow])).unwrap();
        let why = candidate_refusal(&tied, &build(&inputs(vec![block.clone()])).unwrap(), &[8], &BTreeSet::new());
        assert!(why.as_deref().is_some_and(|w| w.contains("smaller priority number than the block")), "{why:?}");
        // A block of an admin-allowlisted address is reported as before.
        let mut listed = inputs(vec![block]);
        listed.allow = vec!["203.0.113.9".into()];
        let listed = build(&listed).unwrap();
        assert!(!listed.not_enforced[0].shadowed_by_allow && switch_losses(&listed).len() == 1);
    }

    /// Auto-protect block A, an "allow" for B, Auto-protect block B, all at
    /// priority 50 for one website: Nginx folds B's block into A's place
    /// (`group_auto_blocks`), so B stays blocked — on MiraServe too: the
    /// "allow" is not taken (and named), never a hidden loss.
    #[test]
    fn auto_protect_blocks_are_decided_where_nginx_folds_them() {
        let site = Uuid::new_v4();
        let auto = |id: i64, ip: &str| RuleRow { source: "auto".into(), ..prio(rule(id, "ip_range", ip, "block", Some(site)), 50) };
        let allow_b = prio(rule(2, "ip_range", "203.0.113.20", "allow", None), 50);
        let rows = vec![auto(1, "203.0.113.10"), allow_b.clone(), auto(3, "203.0.113.20")];
        // Nginx's order: the group (1 and 3) where 1 is, then the "allow".
        assert_eq!(nginx_order(&rows, Utc::now()).iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 3, 2]);
        let mut i = inputs(rows.clone());
        i.applies_to.insert(site, vec!["a.test".into()]);
        let set = build(&i).unwrap();
        assert!(set.sites.get(&site).is_some_and(|l| l.contains(&"203.0.113.20".to_owned())), "B is blocked: {:?}", set.sites);
        assert!(!set.exempt.contains(&"203.0.113.20".to_owned()), "B is not exempt");
        let allow = set.not_enforced.iter().find(|n| n.rule_id == 2).expect("the allow is named");
        assert!(!allow.shadowed_by_allow && allow.reason.contains("Auto-protect"), "{allow:?}");
        assert!(!set.not_enforced.iter().any(|n| n.shadowed_by_allow), "no block is said to be let through: {:?}", set.not_enforced);
        // Re-enabling the "allow" (its candidate save) is refused with the reason.
        let mut without = i.clone();
        without.rules.retain(|r| r.id != 2);
        let why = candidate_refusal(&set, &build(&without).unwrap(), &[2], &BTreeSet::new());
        assert!(why.as_deref().is_some_and(|w| w.contains("Auto-protect")), "{why:?}");
        // A manual block keeps its own place: the same rows with B blocked by
        // hand are let through by the "allow" on both servers.
        let manual = vec![auto(1, "203.0.113.10"), allow_b, prio(rule(3, "ip_range", "203.0.113.20", "block", Some(site)), 50)];
        assert_eq!(nginx_order(&manual, Utc::now()).iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 2, 3]);
        let mut m = inputs(manual);
        m.applies_to.insert(site, vec!["a.test".into()]);
        let set = build(&m).unwrap();
        assert!(set.not_enforced.iter().any(|n| n.rule_id == 3 && n.shadowed_by_allow), "{:?}", set.not_enforced);
        // Inactive or expired rows take no place.
        let mut off = auto(1, "203.0.113.10");
        off.is_active = false;
        assert_eq!(nginx_order(&[off, auto(5, "203.0.113.30")], Utc::now()).iter().map(|r| r.id).collect::<Vec<_>>(), vec![5]);
    }

    /// The allowlists together with every other exempt address: refused
    /// when saving one would pass MiraServe's cap, with the reason.
    #[test]
    fn allowlists_over_the_exempt_cap_are_named() {
        let mut i = inputs(vec![rule(1, "ip", "198.51.100.7", "block", None)]);
        i.allow = (0..MAX_EXEMPT + 10).map(|n| format!("100.{}.{}.{}", 128 + n / 65536, (n / 256) % 256, n % 256)).collect();
        let why = exempt_over_cap(&i);
        assert!(why.as_deref().is_some_and(|w| w.contains("Shorten the allowlists")), "{why:?}");
        i.allow.truncate(100);
        assert_eq!(exempt_over_cap(&i), None);
        // Nothing blocked: no exempt list is written, nothing to refuse.
        i.rules.clear();
        i.allow = (0..MAX_EXEMPT + 10).map(|n| format!("100.{}.{}.{}", 128 + n / 65536, (n / 256) % 256, n % 256)).collect();
        assert_eq!(exempt_over_cap(&i), None);
    }

    #[test]
    fn address_blocks_go_to_the_lists_never_private_or_wide_ones() {
        let site = Uuid::new_v4();
        let mut i = inputs(vec![
            rule(1, "ip_range", "203.0.113.50", "block", None),
            rule(2, "ip_range", "198.51.100.0/24,10.0.0.1", "block", None),
            rule(3, "ip_range", "203.0.113.60", "block", Some(site)),
            rule(4, "ip_range", "1.0.0.0/4", "block", None),
        ]);
        i.applies_to.insert(site, vec!["a.test".into(), "alias.test".into()]);
        i.feeds = vec!["192.0.2.0/24".into(), "45.1.1.0/24".into(), "::ffff:45.2.2.2".into()];
        let set = build(&i).unwrap();
        assert_eq!(set.blocks, vec!["198.51.100.0/24".to_owned(), "203.0.113.50".to_owned()]);
        assert_eq!(set.sites.get(&site).unwrap(), &vec!["203.0.113.60".to_owned()]);
        // A documentation network is blocked whole like any other; the
        // probe address is in the exempt list and in no deny list.
        assert_eq!(set.feeds, vec!["192.0.2.0/24".to_owned(), "45.1.1.0/24".to_owned(), "45.2.2.2".to_owned()]);
        assert!(set.exempt.iter().any(|e| overlaps(e, PROBE_ADDRESS)));
        assert!(deny_entry(PROBE_ADDRESS).is_none() && deny_entry("100.64.0.0/24").is_none());
        assert_eq!(set.dropped, 2, "10.0.0.1 and the /4");
        assert!(set.not_enforced.iter().any(|n| n.rule_id == 4));
        for e in ALWAYS_EXEMPT {
            assert!(set.exempt.contains(&exempt_entry(e).unwrap()), "{e}");
        }
        let (files, refs) = references(&set, &i.applies_to);
        let kinds: Vec<&str> = files.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(kinds, vec!["feeds", "blocks", &site_list_kind(site), "exempt"]);
        assert_eq!(refs.lists_for("a.test").len(), 3);
        assert_eq!(refs.lists_for("alias.test").len(), 3);
        assert_eq!(refs.lists_for("other.test").len(), 2);
        assert_eq!(refs.lists_for("a.test")[2].label, "site");
        assert_eq!(refs.lists_for("alias.test")[2].label, "site-parent");
        assert!(refs.exempt.is_some());
        // An alias with a rule of its own: its own list and its parent's,
        // under two labels (MiraServe refuses a label twice on a site).
        let alias = Uuid::new_v4();
        let mut j = inputs(vec![rule(3, "ip_range", "203.0.113.60", "block", Some(site)), rule(5, "ip_range", "203.0.113.61", "block", Some(alias))]);
        j.applies_to.insert(site, vec!["a.test".into(), "alias.test".into()]);
        j.applies_to.insert(alias, vec!["alias.test".into()]);
        let set = build(&j).unwrap();
        let (_, refs) = references(&set, &j.applies_to);
        let labels: Vec<String> = refs.lists_for("alias.test").into_iter().map(|l| l.label).collect();
        assert_eq!(labels.len(), 2, "{labels:?}");
        assert!(labels.contains(&"site".to_owned()) && labels.contains(&"site-parent".to_owned()), "{labels:?}");
        assert!(labels.iter().all(|l| amira_miraserve::model::label_ok(l)), "{labels:?}");
        // Every file name is what the helper computes from the same bytes.
        for f in &files {
            assert!(f.path().starts_with("/etc/miraserve/lists/") && f.path().ends_with(".list"));
            assert_eq!(f.file_name(), list_file_name(&f.kind, &f.text));
        }
    }

    #[test]
    fn no_block_means_no_file_at_all() {
        let set = build(&inputs(vec![rule(1, "ip_range", "203.0.113.9", "allow", None)])).unwrap();
        assert!(set.files().is_empty(), "an exempt list alone is not written");
        let (files, refs) = references(&set, &HashMap::new());
        assert!(files.is_empty() && refs.is_empty());
    }

    #[test]
    fn user_agent_referer_and_path_blocks_are_labelled_refusal_rules() {
        let site = Uuid::new_v4();
        let mut i = inputs(vec![
            rule(7, "ip_range", "203.0.113.9", "allow", None),
            rule(8, "user_agent", "BadBot", "block", None),
            rule(9, "referer", "spam\\.example", "block", Some(site)),
            rule(10, "path", "^/wp-login\\.php$", "block", None),
        ]);
        i.applies_to.insert(site, vec!["a.test".into()]);
        let set = build(&i).unwrap();
        assert!(set.not_enforced.is_empty(), "{:?}", set.not_enforced);
        assert_eq!(set.rules_every.len(), 2);
        let ua = &set.rules_every[0];
        assert_eq!(ua.label.as_deref(), Some("bp-8"));
        assert_eq!(ua.pattern, "^/");
        assert_eq!(ua.conds[0], amira_miraserve::RewriteCond::header("User-Agent", "(?i)BadBot", false));
        // The server-wide "allow" address before it is not refused by it.
        assert_eq!(ua.conds[1], amira_miraserve::RewriteCond::client_ip("203.0.113.9", true));
        assert_eq!(set.rules_every[1].pattern, "^/wp-login\\.php$");
        assert_eq!(set.rules_every[1].action, amira_miraserve::RewriteAction::Deny { status: 403 });
        assert_eq!(set.rules_site["a.test"][0].label.as_deref(), Some("bp-9"));
        let (_, refs) = references(&set, &i.applies_to);
        assert_eq!(refs.rules_for("a.test").len(), 3);
        assert_eq!(refs.rules_for("b.test").len(), 2);
        // Rules alone need no list file.
        assert!(set.files().is_empty());
    }

    #[test]
    fn what_miraserve_cannot_say_is_refused_before_it_is_saved() {
        assert!(refusal("user_agent", "allow", false).is_some());
        assert!(refusal("path", "allow", false).is_some());
        assert!(refusal("ip_range", "allow", true).is_some());
        assert!(refusal("asn", "allow", false).is_some());
        assert!(refusal("ip_range", "allow", false).is_none());
        assert!(refusal("ip_range", "block", true).is_none());
        assert!(refusal("asn", "block", false).is_none());
        for t in ["user_agent", "referer", "path"] {
            assert!(refusal(t, "block", false).is_none(), "{t}");
            assert!(refusal(t, "block", true).is_none(), "{t}");
        }
        // Old rows of such kinds (before a switch from Nginx) are listed.
        let set = build(&inputs(vec![rule(3, "user_agent", "Good", "allow", None), rule(4, "path", "(", "block", None)])).unwrap();
        let ids: Vec<i64> = set.not_enforced.iter().map(|n| n.rule_id).collect();
        assert_eq!(ids, vec![3, 4]);
    }

    #[test]
    fn expired_and_switched_off_rules_are_gone() {
        let mut off = rule(1, "ip_range", "203.0.113.1", "block", None);
        off.is_active = false;
        let mut old = rule(2, "ip_range", "203.0.113.2", "block", None);
        old.expires_at = Some(Utc::now() - chrono::Duration::minutes(1));
        let set = build(&inputs(vec![off, old, rule(3, "ip_range", "203.0.113.3", "block", None)])).unwrap();
        assert_eq!(set.blocks, vec!["203.0.113.3".to_owned()]);
    }

    #[test]
    fn too_many_is_an_error_never_a_cut() {
        let mut i = inputs(Vec::new());
        i.feeds_overflow = true;
        assert!(build(&i).is_err());
        let mut i = inputs(vec![rule(1, "ip_range", "203.0.113.1", "block", None)]);
        i.allow = (0..MAX_EXEMPT).map(|n| format!("45.{}.{}.0/24", n / 256, n % 256)).collect();
        assert!(build(&i).is_err());
    }

    /// Rules past MiraServe's cap are listed per rule (an older
    /// set still applies) and a NEW one is refused through the candidate
    /// check, as is a change that makes an enforced rule unenforceable.
    #[test]
    fn caps_and_conditions_refuse_the_change_not_the_rest() {
        let site = Uuid::new_v4();
        let mut rules: Vec<RuleRow> = (0..MAX_SITE_RULES as i64).map(|n| rule(n + 1, "user_agent", "x", "block", None)).collect();
        rules.push(rule(100, "path", "^/a", "block", Some(site)));
        let mut i = inputs(rules.clone());
        i.applies_to.insert(site, vec!["a.test".into()]);
        let after = build(&i).unwrap();
        assert_eq!(after.rules_every.len(), MAX_SITE_RULES);
        assert_eq!(after.not_enforced.iter().map(|n| n.rule_id).collect::<Vec<_>>(), vec![100]);
        let mut without = i.clone();
        without.rules.retain(|r| r.id != 100);
        let before = build(&without).unwrap();
        let none = BTreeSet::new();
        assert!(candidate_refusal(&after, &before, &[100], &none).is_some(), "the 51st rule of a site is refused");
        assert!(candidate_refusal(&after, &after, &[], &none).is_none(), "an older set applies as it is");
        // A site already over the cap (rules 1..=50 enforced, 51 left out
        // now): editing rule 50 does not blame rule 51.
        let mut over = inputs((1..=51).map(|i| rule(i, "path", &format!("^/p{i}$"), "block", Some(site))).collect());
        over.applies_to.insert(site, vec!["a.test".into()]);
        let all = build(&over).unwrap();
        let running: BTreeSet<i64> = all.not_enforced.iter().map(|n| n.rule_id).collect();
        assert_eq!(running.iter().copied().collect::<Vec<_>>(), vec![51]);
        let mut without = over.clone();
        without.rules.retain(|r| r.id != 50);
        let before50 = build(&without).unwrap();
        assert!(candidate_refusal(&all, &before50, &[50], &none).is_some(), "without what runs now the edit was refused");
        assert!(candidate_refusal(&all, &before50, &[50], &running).is_none(), "what runs now: the edit stands");
        // 15 server-wide allow addresses before a User-Agent rule fill its
        // conditions; the 16th makes it unenforceable: refused.
        let mut r2: Vec<RuleRow> = (0..15).map(|n| { let mut a = rule(200 + n, "ip_range", &format!("198.51.100.{n}"), "allow", None); a.priority = 1; a }).collect();
        r2.push(rule(300, "user_agent", "Bad", "block", None));
        let before = build(&inputs(r2.clone())).unwrap();
        assert!(before.not_enforced.is_empty(), "{:?}", before.not_enforced);
        let mut extra = rule(400, "ip_range", "198.51.100.99", "allow", None);
        extra.priority = 1;
        r2.insert(0, extra);
        let after = build(&inputs(r2)).unwrap();
        let why = candidate_refusal(&after, &before, &[400], &BTreeSet::new()).expect("refused");
        assert!(why.contains("r300"), "{why}");
        // A pattern longer than MiraServe takes.
        let long = rule(500, "user_agent", &"a".repeat(600), "block", None);
        let set = build(&inputs(vec![long])).unwrap();
        assert!(candidate_refusal(&set, &build(&inputs(vec![])).unwrap(), &[500], &BTreeSet::new()).is_some());
    }

    /// An "allow" rule after a block that covers the same addresses
    /// cannot be kept in MiraServe's order: not enforced (and not exempted);
    /// before the block it is the exempt list, as on Nginx.
    #[test]
    fn an_allow_after_an_overlapping_block_is_not_enforced() {
        let mut block = rule(1, "ip_range", "203.0.113.0/24", "block", None);
        block.priority = 10;
        let mut allow = rule(2, "ip_range", "203.0.113.7", "allow", None);
        allow.priority = 100;
        let set = build(&inputs(vec![block.clone(), allow.clone()])).unwrap();
        assert_eq!(set.not_enforced.iter().map(|n| n.rule_id).collect::<Vec<_>>(), vec![2]);
        assert!(!set.exempt.contains(&"203.0.113.7".to_owned()));
        allow.priority = 5;
        let set = build(&inputs(vec![allow, block])).unwrap();
        assert!(set.not_enforced.is_empty());
        assert!(set.exempt.contains(&"203.0.113.7".to_owned()));
        assert!(overlaps("203.0.113.0/24", "203.0.113.7") && overlaps("10.0.0.0/8", "10.1.0.0/16"));
        assert!(!overlaps("203.0.113.0/25", "203.0.113.200") && !overlaps("::1", "127.0.0.1"));
        // A mapped IPv6 address is its IPv4 one.
        assert!(overlaps("::ffff:203.0.113.7", "203.0.113.0/24"));
    }

    /// The probe header is never sent on Nginx (the unit tests' server).
    #[test]
    fn no_probe_header_on_nginx() {
        assert!(loopback_probe_header().is_none());
    }

    /// The probe needs come from what the configuration says: loopback
    /// trusted, and a line that refuses an unknown visitor.
    #[test]
    fn probe_needs_read_the_configuration() {
        let head = "server {\n    limits {\n        trusted-proxies \"127.0.0.1/32\" \"173.245.48.0/20\" \"::1/128\"\n    }\n    deny-list-exempt \"/etc/miraserve/lists/exempt.list\"\n}\n";
        assert_eq!(probe_needs(head), ProbeNeeds { loopback_trusted: true, client_rules: false, deny_lists: true }, "the exempt list alone refuses nobody");
        for line in ["    deny-list \"/etc/miraserve/lists/feeds.list\" label=\"feeds\"", "    access {", "        client-ip \"203.0.113.0/24\"", "        not-client-ip \"203.0.113.0/24\""] {
            assert!(probe_needs(&format!("{head}site \"a\" {{\n{line}\n}}\n")).client_rules, "{line}");
        }
        assert!(!probe_needs("server {\n    limits {\n        trusted-proxies \"173.245.48.0/20\"\n    }\n}\n").loopback_trusted);
        assert_eq!(probe_needs(""), ProbeNeeds::default());
    }

    /// The probe address is in no feed and always exempt; a block rule that
    /// names it is found (whatever separates the entries), an allow rule or
    /// another network is not.
    #[test]
    fn the_probe_address_is_never_a_feed_entry() {
        assert!(ipdb::blockable(PROBE_ADDRESS).is_none());
        assert!(ALWAYS_EXEMPT.iter().any(|e| overlaps(e, PROBE_ADDRESS)));
        assert!(rule_covers_probe("ip_range", "203.0.113.0/24, 100.64.0.0/10"));
        assert!(rule_covers_probe("ip", "198.51.100.1\t100.64.0.1"));
        assert!(!rule_covers_probe("ip_range", "100.65.0.0/16 192.0.2.0/24"));
        assert!(!rule_covers_probe("user_agent", "100.64.0.1"));
    }

    #[test]
    fn refusal_patterns_take_no_invisible_characters() {
        assert!(refusal_rule(1, "user_agent", "BadBot", &[]).is_ok());
        for bad in ["Bad\u{2028}Bot", "Bad\u{202E}Bot", "Bad\u{FEFF}Bot", "Bad\tBot", ""] {
            assert!(refusal_rule(1, "user_agent", bad, &[]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mapped_addresses_are_written_as_ipv4() {
        assert_eq!(canonical("::ffff:203.0.113.5").as_deref(), Some("203.0.113.5"));
        assert_eq!(canonical("::ffff:203.0.113.0/120").as_deref(), Some("203.0.113.0/24"));
        assert_eq!(exempt_unrepresentable("allowlist", &["8.0.0.0/7", "203.0.113.0/24"]).as_deref().map(|m| m.contains("8.0.0.0/7") && !m.contains("203.0.113")), Some(true));
        assert!(exempt_unrepresentable("allowlist", &["8.0.0.0/8", "2001:db8::/16", " "]).is_none());
        assert_eq!(exempt_entry("10.0.0.0/7"), None);
        assert_eq!(exempt_entry("2001:db8::/15"), None);
        assert_eq!(admin_allowlist(Some("[\"1.2.3.4\"]")).unwrap(), vec!["1.2.3.4".to_owned()]);
        assert!(admin_allowlist(Some("[nope")).is_err());
        assert_eq!(admin_allowlist(Some("1.2.3.4, 10.0.0.0/8\n")).unwrap(), vec!["1.2.3.4".to_owned(), "10.0.0.0/8".to_owned()]);
        assert!(admin_allowlist(None).unwrap().is_empty());
    }
}
