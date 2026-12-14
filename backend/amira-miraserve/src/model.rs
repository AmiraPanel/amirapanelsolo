//! The web server model: what a panel wants served, with no panel types in it.
//!
//! A panel (Solo today, Pro later) fills these structs from its own records;
//! [`crate::render`] turns them into one MiraServe KDL file. Every struct is
//! `serde` so a panel can keep one JSON file per site as its "sites-available".

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// HTTP versions a listener speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    H1,
    H2,
    H3,
}

impl Protocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

/// One `listen` line. A change here needs a restart: MiraServe does not
/// rebind listeners on reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// `":443"`, `"127.0.0.1:8443"`, `"[::]:443"`.
    pub addr: String,
    /// Empty for a `redirect_https` listener.
    #[serde(default)]
    pub protocols: Vec<Protocol>,
    /// Plain HTTP: answers MiraServe's own ACME challenges and sends every
    /// configured host to HTTPS (308).
    #[serde(default)]
    pub redirect_https: bool,
}

impl Listener {
    /// HTTPS listener with HTTP/2 and HTTP/1.1.
    #[must_use]
    pub fn https(addr: &str) -> Self {
        Self { addr: addr.to_owned(), protocols: vec![Protocol::H2, Protocol::H1], redirect_https: false }
    }

    /// Plain HTTP listener that redirects to HTTPS.
    #[must_use]
    pub fn http_redirect(addr: &str) -> Self {
        Self { addr: addr.to_owned(), protocols: Vec::new(), redirect_https: true }
    }
}

/// A certificate file and its private key file (PEM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsPair {
    pub cert: String,
    pub key: String,
}

/// MiraServe's syscall filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Seccomp {
    #[default]
    Strict,
    Standard,
    Off,
}

impl Seccomp {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Off => "off",
        }
    }
}

/// MiraServe's own sandbox (on top of the systemd unit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sandbox {
    /// Unprivileged user the workers run as; `None` keeps the starting user.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    /// Landlock file rules are fixed at start. A document root, certificate
    /// or PHP socket added later is reachable after a plain reload only when
    /// it is under one of the trees below; otherwise it needs a restart.
    pub landlock: bool,
    pub seccomp: Seccomp,
    /// Folders whose whole tree is readable from the start (`/home`, the
    /// panel's certificate folder…). MiraServe 39b3188 and later.
    #[serde(default)]
    pub read_trees: Vec<String>,
    /// Folders whose sockets may be connected to (`/run/php`).
    #[serde(default)]
    pub socket_trees: Vec<String>,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self { user: None, group: None, landlock: false, seccomp: Seccomp::Strict, read_trees: Vec::new(), socket_trees: Vec::new() }
    }
}

impl Sandbox {
    /// True when `path` is inside a read tree or a socket tree.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        self.read_trees.iter().chain(&self.socket_trees).any(|tree| {
            let tree = tree.trim_end_matches('/');
            path == tree || path.strip_prefix(tree).is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// Server-wide limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Limits {
    /// Largest request body, in bytes. MiraServe has ONE limit for the whole
    /// server; the renderer raises it to the largest site limit.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    #[serde(default)]
    pub max_connections: Option<u32>,
    #[serde(default)]
    pub max_connections_per_ip: Option<u32>,
    /// Front proxies whose `X-Forwarded-For` is trusted, as CIDRs. MiraServe
    /// refuses broad ranges; see [`crate::render::trusted_proxy_problem`].
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

/// The `server { }` block. Not hot-reloadable as a whole: a change of
/// listeners, connection limit or sandbox needs a restart
/// ([`ServerModel::restart_fingerprint`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerModel {
    pub listeners: Vec<Listener>,
    /// Certificate for hosts without their own (the self-signed placeholder).
    #[serde(default)]
    pub default_tls: Option<TlsPair>,
    #[serde(default)]
    pub sandbox: Sandbox,
    #[serde(default)]
    pub limits: Limits,
    /// Document roots under `/var/lib`, `/var/log` or `/run` that MiraServe
    /// refuses unless listed here.
    #[serde(default)]
    pub allow_docroots: Vec<String>,
    /// Post-quantum hybrid key exchange. Off makes `check --strict` fail (W001).
    #[serde(default = "yes")]
    pub pqc_hybrid: bool,
    /// Upstream response timeout for every proxy, seconds (MiraServe default 60).
    #[serde(default)]
    pub upstream_response_timeout_secs: Option<u32>,
    /// Slowest response a client may read at, bytes per second
    /// (`timeouts { min-response-rate-bytes-per-sec }`; the older name `-bps`
    /// is the same value, both in one block is E003). MiraServe's default of 1024
    /// lets a client that stops reading hold an HTTP/1.1 connection for
    /// about a minute (30 s + 32 KiB / 1024); a panel sets 2048 — bytes,
    /// not bits — so that a stopped reader goes after about 46 s and a
    /// visitor at 3 KB/s is still served.
    #[serde(default)]
    pub min_response_rate_bps: Option<u32>,
    /// Also accept TLS 1.2 on every site (`tls { min-version "1.2" }`,
    /// MiraServe 9d4bfa2; TLS 1.3 stays preferred). Makes `check --strict`
    /// warn (W002): the caller accepts that code.
    #[serde(default)]
    pub tls12: bool,
    /// `acme-webroot "<dir>"` in the server block (MiraServe 1a77e01): every
    /// configured host answers GET/HEAD /.well-known/acme-challenge/<token>
    /// from this folder before its site gate, owner-dir and routes. The
    /// folder and each token file must be root's or the server user's and
    /// not group/other-writable. With it the per-site challenge route is
    /// not written ([`crate::PanelPaths::acme_webroot`] stays empty).
    #[serde(default)]
    pub acme_webroot: Option<String>,
    /// `deny-list-exempt "<file>"` (MiraServe 0.1.11): addresses no deny
    /// list refuses (at most 4096 entries). Written only when the binary
    /// takes it ([`crate::features::Features::deny_list`]) and only together
    /// with at least one site deny list.
    #[serde(default)]
    pub deny_list_exempt: Option<String>,
}

/// The one folder MiraServe 0.1.11 reads address lists from (root:miraserve
/// 0750, files 0640, every parent root's and writable by nobody else).
pub const DENY_LIST_DIR: &str = "/etc/miraserve/lists";
/// Most `deny-list` lines in one site block.
pub const MAX_SITE_DENY_LISTS: usize = 4;

/// One `deny-list "<file>" label="<label>"` line. The label is what the
/// access log names for a refused request (`deny="deny-list:<label>"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyList {
    /// A file directly in [`DENY_LIST_DIR`].
    pub path: String,
    /// 1-32 characters `a-z 0-9 - _`.
    pub label: String,
}

/// A label MiraServe takes for a deny list or a rewrite rule:
/// `[a-z0-9][a-z0-9_-]{0,31}`. Pure.
#[must_use]
pub fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty() && b.len() <= 32 && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

const fn yes() -> bool {
    true
}

impl ServerModel {
    /// The settings MiraServe reads only at start. When this differs from the
    /// running server's, a reload is not enough.
    #[must_use]
    pub fn restart_fingerprint(&self) -> String {
        let mut listeners: Vec<String> = self
            .listeners
            .iter()
            .map(|l| {
                let protos: Vec<&str> = l.protocols.iter().map(|p| p.as_str()).collect();
                format!("{}|{}|{}", l.addr, protos.join(","), l.redirect_https)
            })
            .collect();
        listeners.sort();
        format!(
            "listen={};maxconn={:?};sandbox={:?}/{:?}/{}/{};trees={:?}/{:?}",
            listeners.join(";"),
            self.limits.max_connections,
            self.sandbox.user,
            self.sandbox.group,
            self.sandbox.landlock,
            self.sandbox.seccomp.as_str(),
            self.sandbox.read_trees,
            self.sandbox.socket_trees,
        )
    }
}

/// `security-headers` policy of a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityHeaders {
    Strict,
    /// What a hosted site needs: HSTS, nosniff, frame options; no CSP that
    /// would break the customer's pages.
    #[default]
    Standard,
    /// Makes `check --strict` fail (W004).
    Off,
}

impl SecurityHeaders {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Off => "off",
        }
    }
}

/// How requests are shared between upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LbPolicy {
    #[default]
    RoundRobin,
    LeastConn,
    Random,
}

impl LbPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::LeastConn => "least-conn",
            Self::Random => "random",
        }
    }
}

/// One backend of a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upstream {
    /// `http://127.0.0.1:3000` or `https://10.0.0.5:8443` (no path rewrite:
    /// the request path is appended as it is).
    pub url: String,
    #[serde(default = "one")]
    pub weight: u32,
}

const fn one() -> u32 {
    1
}

impl Upstream {
    /// Plain HTTP backend on this machine.
    #[must_use]
    pub fn local(port: u16) -> Self {
        Self { url: format!("http://127.0.0.1:{port}"), weight: 1 }
    }
}

/// Active health probe of a proxy's upstreams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheck {
    pub path: String,
    pub interval_secs: u32,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub unhealthy_threshold: Option<u32>,
}

/// A reverse proxy (one upstream) or a load balancer (several).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySpec {
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub policy: LbPolicy,
    /// WebSocket upgrades are passed through (HTTP/1.1 only in MiraServe).
    #[serde(default = "yes")]
    pub websocket: bool,
    /// Send the visitor's `Host` to the upstream (what apps behind Nginx's
    /// `proxy_set_header Host $host` expect).
    #[serde(default = "yes")]
    pub preserve_host: bool,
    /// Flush every chunk at once (SSE, terminals, streaming APIs).
    #[serde(default = "yes")]
    pub streaming: bool,
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    /// Seconds to wait for the upstream's response headers.
    #[serde(default)]
    pub response_timeout_secs: Option<u32>,
    /// Seconds an open response (WebSocket, long poll) may stay silent.
    #[serde(default)]
    pub body_idle_timeout_secs: Option<u32>,
    /// Remove the route's prefix before the request is forwarded
    /// (`/code/abc/x?y=1` on `route "/code/abc/*"` reaches the upstream as
    /// `/x?y=1`). Only on a prefix route that is not `/*`. MiraServe e9131dd.
    #[serde(default)]
    pub strip_prefix: bool,
}

impl ProxySpec {
    /// An app on `127.0.0.1:port`, as the panels proxy them today.
    #[must_use]
    pub fn local_app(port: u16) -> Self {
        Self {
            upstreams: vec![Upstream::local(port)],
            policy: LbPolicy::RoundRobin,
            websocket: true,
            preserve_host: true,
            streaming: true,
            health_check: None,
            response_timeout_secs: None,
            body_idle_timeout_secs: None,
            strip_prefix: false,
        }
    }
}

/// What a site serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum SiteKind {
    /// Files only.
    Static {
        root: String,
        /// Unknown paths get `/index.html` (single-page apps).
        #[serde(default)]
        spa_fallback: bool,
    },
    /// Files plus PHP through the account's PHP-FPM socket.
    Php {
        root: String,
        /// `/run/php/php8.3-fpm-usr_x.sock`.
        fpm_socket: String,
        /// Folders whose unknown paths go to their `index.php` (WordPress,
        /// Laravel…): `"/"` for the document root, `"/blog"` for a sub-folder.
        #[serde(default)]
        front_controllers: Vec<String>,
        /// Unknown paths get `/index.html` instead (a single-page app
        /// uploaded to a PHP site). Ignored when `"/"` is a front controller.
        #[serde(default)]
        spa_fallback: bool,
        /// Seconds PHP may take to answer (MiraServe default 30, max 300).
        #[serde(default)]
        fastcgi_timeout_secs: Option<u32>,
        /// `max-streamed-answers=N` on the route's fastcgi-pass (MiraServe
        /// 0.1.2): how many answers above 32 MiB (PHP downloads) this pool
        /// may stream at once — each holds a worker while the visitor
        /// downloads. The panel writes half of the pool's `pm.max_children`
        /// (at least 1). MiraServe counts per socket path TEXT: one spelling
        /// per pool. None: the server-wide default (4).
        #[serde(default)]
        max_streamed_answers: Option<u32>,
    },
    /// One app behind the web server.
    ReverseProxy { proxy: ProxySpec },
    /// Several backends behind the web server.
    LoadBalancer { proxy: ProxySpec },
}

/// An extra proxied path inside a site (the panel's `/api/*`, a terminal
/// session's `/terminal/10042/*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRoute {
    /// Exact (`/authorize`), prefix (`/api/*`) or extension (`*.json`).
    pub pattern: String,
    pub proxy: ProxySpec,
    /// Response header changes on this route (`headers { … }` in the route):
    /// a terminal session gets a sandbox CSP and loses its Set-Cookie.
    #[serde(default)]
    pub headers: Vec<HeaderChange>,
}

/// A path that answers with a redirect (MiraServe 9d4bfa2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectRoute {
    /// Exact (`/old`), prefix (`/old/*`, `/*`) or extension (`*.pdf`).
    pub pattern: String,
    /// `https://host/…` or a path starting with one `/`. After the host or
    /// the literal start of the path it may use `{path}` (the FULL request
    /// path, also on a prefix route), `{query}`, `{uri}` (path plus `?query`
    /// when there is one) and, on a prefix route only, `{rest}` (the path
    /// after the prefix, without its leading `/`; MiraServe f4c2ef2).
    pub target: String,
    /// 301, 302, 307 or 308.
    pub status: u16,
}

/// Some of a site's hostnames answer every path with a redirect instead of
/// the site (`www.example.com` → `https://example.com/…`). They get a site
/// block of their own, with the site's certificate and the ACME route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRedirect {
    /// The names that redirect. Names the site does not have are ignored;
    /// the site's first hostname never redirects.
    pub hosts: Vec<String>,
    /// `https://host{uri}` (keeps path and query) or `https://host{path}`.
    pub target: String,
    /// 301, 302, 307 or 308.
    pub status: u16,
}

/// What a [`RewriteRule`] does. Exactly one per rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum RewriteAction {
    /// Serve another path of the same site; the address in the browser stays.
    /// Starts with `/` and a literal character; `$0`..`$9` are the captures.
    To { path: String },
    /// Redirect to a path or an `http(s)://` URL with the host written out.
    /// 301, 302, 303, 307 or 308.
    Redirect { target: String, status: u16 },
    /// Refuse with 403, 404 or 410.
    Deny { status: u16 },
    /// Stop the list and leave the request as it is (an exception placed
    /// before a broader rule).
    Pass,
}

/// What a [`RewriteCond`] looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CondSubject {
    /// A request header; [`RewriteCond::name`] is its name.
    Header,
    /// The query string (without `?`).
    Query,
    /// The hostname, lower case and without a port.
    Host,
    /// The visitor's address (after `trusted-proxies`); the pattern is an IP
    /// address or a CIDR range, not a regex (MiraServe dabc290; experimental).
    ClientIp,
}

/// One line of a rule's condition block (MiraServe cae664d): `header "Name"
/// "<regex>"`, `query "<regex>"`, `host "<regex>"`, or the same with `not-`.
/// All conditions of a rule must hold; at most [`MAX_REWRITE_CONDS`].
///
/// A negated header condition also holds when the request has no such
/// header: "no Referer" is `not-header "Referer" "."`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteCond {
    pub subject: CondSubject,
    /// The header name; empty for query and host.
    #[serde(default)]
    pub name: String,
    pub pattern: String,
    #[serde(default)]
    pub negate: bool,
}

impl RewriteCond {
    #[must_use]
    pub fn header(name: &str, pattern: &str, negate: bool) -> Self {
        Self { subject: CondSubject::Header, name: name.to_owned(), pattern: pattern.to_owned(), negate }
    }
    #[must_use]
    pub fn query(pattern: &str, negate: bool) -> Self {
        Self { subject: CondSubject::Query, name: String::new(), pattern: pattern.to_owned(), negate }
    }
    /// `client-ip "<ip or cidr>"` / `not-client-ip`.
    #[must_use]
    pub fn client_ip(cidr: &str, negate: bool) -> Self {
        Self { subject: CondSubject::ClientIp, name: String::new(), pattern: cidr.to_owned(), negate }
    }
    #[must_use]
    pub fn host(pattern: &str, negate: bool) -> Self {
        Self { subject: CondSubject::Host, name: String::new(), pattern: pattern.to_owned(), negate }
    }
}

/// MiraServe's limit of condition lines on one rule.
pub const MAX_REWRITE_CONDS: usize = 16;

/// `header="Name=<regex>"`: the request has this header and its value matches.
/// (A request WITHOUT the header never matches, whatever the regex.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderCond {
    pub name: String,
    pub pattern: String,
}

/// One `rule` of a site's `rewrite { }` block (MiraServe cae664d).
///
/// The pattern is a regular expression (Rust `regex` syntax: no look-around,
/// no backreferences; `(?i)` at the start ignores case) searched
/// in the normalised request path — not anchored unless it says so. Rules
/// run in order, the first match wins, once per request, before the
/// site's routes; the result is not run through the rules again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub pattern: String,
    pub action: RewriteAction,
    /// Only when nothing (no file, no folder) is at the request path under
    /// the site's document root.
    #[serde(default)]
    pub if_not_file: bool,
    /// Only when no regular file is at the request path: a folder is
    /// rewritten too (Apache `!-f` alone).
    #[serde(default)]
    pub if_not_regular_file: bool,
    /// Only for this hostname (compared without case and port).
    #[serde(default)]
    pub host: Option<String>,
    /// Only for this method (`GET`, upper case).
    #[serde(default)]
    pub method: Option<String>,
    /// Only when the query string matches this regex.
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub header: Option<HeaderCond>,
    /// More conditions, also negated ones; all must hold.
    #[serde(default)]
    pub conds: Vec<RewriteCond>,
    /// Add the request's query string to the target (the default).
    #[serde(default = "yes")]
    pub keep_query: bool,
    /// Only when a file or a folder is at the request path (Apache `-f`
    /// together with `-d`; MiraServe 564ece7).
    #[serde(default)]
    pub if_file: bool,
    /// Only when a regular file is at the request path (Apache `-f`).
    #[serde(default)]
    pub if_regular_file: bool,
    /// `label="<label>"` (MiraServe 0.1.11): what the access log names for a
    /// request the rule refused (`deny="rewrite:<label>"`). Written only when
    /// set; [`label_ok`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl RewriteRule {
    /// A rule with no condition that keeps the query string.
    #[must_use]
    pub fn new(pattern: &str, action: RewriteAction) -> Self {
        Self { pattern: pattern.to_owned(), action, if_not_file: false, if_not_regular_file: false, host: None, method: None, query: None, header: None, conds: Vec::new(), keep_query: true, if_file: false, if_regular_file: false, label: None }
    }
}

/// An extra static path with its own root inside a site. MiraServe appends the
/// whole request path to the root (no alias): `/static/branding/logo.png` with
/// root `/opt/panel` reads `/opt/panel/static/branding/logo.png`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    pub pattern: String,
    pub root: String,
}

/// What a response header line does (MiraServe 564ece7 `headers { }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HeaderAction {
    /// Replace (Apache `Header set`).
    Set,
    /// Add a value (Apache `Header append` / `add`).
    Add,
    /// Remove (Apache `Header unset`).
    Remove,
}

/// One line of a `headers { }` block. Applied to every response of the
/// site or route, error pages included, after the security headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderChange {
    pub action: HeaderAction,
    pub name: String,
    /// Empty for [`HeaderAction::Remove`].
    #[serde(default)]
    pub value: String,
}

/// At most this many changes in one `headers` block (MiraServe E309).
pub const MAX_HEADER_CHANGES: usize = 64;
/// Longest header value MiraServe takes.
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;
/// At most this many lines in one `access` block (MiraServe E310).
pub const MAX_ACCESS_RULES: usize = 256;

/// One `access` line (MiraServe dabc290): `allow` or `deny` an IP address, a
/// CIDR range or `all`. The first line that matches decides; no match
/// allows. EXPERIMENTAL: a panel writes it only when the installed MiraServe
/// has the fixed semantics and the operator switched it on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRule {
    pub allow: bool,
    /// `1.2.3.4`, `10.0.0.0/8`, `2001:db8::/32` or `all`.
    pub source: String,
}

/// `basic-auth "<users file>" realm="…"` (MiraServe 2c6a3fc). The users file
/// holds bcrypt hashes only, lies outside every served root and is read
/// without following links. EXPERIMENTAL, as [`AccessRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicAuth {
    pub users_file: String,
    pub realm: String,
}

/// Response headers, visitor list and password of a whole site. The default
/// (all empty) writes nothing. Site level only: MiraServe refuses `access`
/// and `basic-auth` inside a route.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Guard {
    #[serde(default)]
    pub headers: Vec<HeaderChange>,
    #[serde(default)]
    pub access: Vec<AccessRule>,
    #[serde(default)]
    pub basic_auth: Option<BasicAuth>,
}

impl Guard {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.access.is_empty() && self.basic_auth.is_none()
    }
}


/// What a site does on the plain-HTTP (`redirect-https`) listener: the
/// site block's `http` node (MiraServe 0.1.3). ACME tokens and the 421 of an
/// unknown name come first either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum HttpMode {
    /// `http "redirect"`: 308 to HTTPS (MiraServe's default; a site with a
    /// valid certificate and HTTPS forced).
    Redirect,
    /// `http "serve"`: the site answers over plain HTTP/1.1 (no HSTS, no
    /// Alt-Svc; a suspended site's 503 comes directly).
    Serve {
        /// `credentials=#true`: the site's whole-site password is asked
        /// over plain HTTP too (without it such a site answers 403 there).
        /// Written only with a `basic-auth` on the site.
        #[serde(default)]
        credentials: bool,
    },
}

/// One site: a set of hostnames and what answers on them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteModel {
    /// The panel's name for the site (usually the primary hostname). Errors
    /// are reported against it.
    pub id: String,
    /// Primary hostname first, then aliases. An alias that is another site's
    /// hostname is dropped by the renderer (first site wins).
    pub hosts: Vec<String>,
    pub kind: SiteKind,
    /// The site's certificate; `None` uses the server default (the
    /// placeholder) until the first certificate exists.
    #[serde(default)]
    pub tls: Option<TlsPair>,
    /// Also accept TLS 1.2. Makes `check --strict` fail (W002), so the
    /// renderer leaves it out unless [`crate::render::RenderOptions::allow_tls12`].
    #[serde(default)]
    pub compat_tls_1_2: bool,
    /// Status code → file. A relative path is inside the document root.
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,
    /// MiraServe's `wordpress-hardened` preset (blocks xmlrpc.php, PHP in
    /// uploads, sensitive files; rate-limits wp-login).
    #[serde(default)]
    pub wordpress_hardened: bool,
    /// Serve the "suspended" page instead of the site.
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub security_headers: SecurityHeaders,
    /// Largest request body in bytes; see [`Limits::max_body_bytes`].
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Redirects, matched before everything but the ACME route.
    #[serde(default)]
    pub redirects: Vec<RedirectRoute>,
    /// Hostnames of the site that only redirect (`www` to the bare domain or
    /// the other way round). Not used while the site is suspended.
    #[serde(default)]
    pub host_redirect: Option<HostRedirect>,
    /// Rewrite rules, in order; they run before every route. Not written
    /// while the site is suspended.
    #[serde(default)]
    pub rewrites: Vec<RewriteRule>,
    /// Extra proxied paths, matched before the site's own content.
    #[serde(default)]
    pub proxy_routes: Vec<ProxyRoute>,
    /// Extra static paths with their own root, matched before the site's own
    /// content.
    #[serde(default)]
    pub static_routes: Vec<StaticRoute>,
    /// Response headers, visitor list and password of the whole site.
    #[serde(default)]
    pub guard: Guard,
    /// The folder every root of the site must resolve inside (a hosting
    /// account's home). MiraServe answers 503 for this site alone when one
    /// does not. `None`: not written (an older binary, or a site of the
    /// panel itself).
    #[serde(default)]
    pub owner_dir: Option<String>,
    /// The site's `http` node. `None`: not written (a binary before 0.1.3,
    /// or a site of the panel itself): port 80 redirects to HTTPS.
    #[serde(default)]
    pub http: Option<HttpMode>,
    /// Site-level `deny-list` lines (at most [`MAX_SITE_DENY_LISTS`]): only
    /// this site refuses the addresses in them. Empty = nothing written.
    #[serde(default)]
    pub deny_lists: Vec<DenyList>,
}

impl SiteModel {
    /// A site with the defaults and no extras.
    #[must_use]
    pub fn new(id: &str, hosts: Vec<String>, kind: SiteKind) -> Self {
        Self {
            id: id.to_owned(),
            hosts,
            kind,
            tls: None,
            compat_tls_1_2: false,
            error_pages: BTreeMap::new(),
            wordpress_hardened: false,
            suspended: false,
            security_headers: SecurityHeaders::Standard,
            max_body_bytes: None,
            redirects: Vec::new(),
            host_redirect: None,
            rewrites: Vec::new(),
            proxy_routes: Vec::new(),
            static_routes: Vec::new(),
            guard: Guard::default(),
            owner_dir: None,
            http: None,
            deny_lists: Vec::new(),
        }
    }
}

/// Paths the renderer needs that belong to the panel, not to one site.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PanelPaths {
    /// Root served for a suspended site (holds `index.html`). `None`: a
    /// suspended site is left out of the file (its hostname answers 421).
    #[serde(default)]
    pub suspended_root: Option<String>,
    /// Root that holds `.well-known/acme-challenge/<token>` for the panel's
    /// own ACME client. `None`: no HTTP-01 route is added.
    #[serde(default)]
    pub acme_webroot: Option<String>,
}
