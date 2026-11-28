//! Pure parsers and evaluators behind the Security Checkup's checks.
//!
//! Everything here takes command output or configuration text and returns
//! plain data, so each check's judgement is unit-tested on sample output
//! without a server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::NaiveDate;

// ---------------------------------------------------------------------------
// Listening sockets (`ss -H -ltnu`)
// ---------------------------------------------------------------------------

/// Where a socket listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrScope {
    /// 127.0.0.0/8, ::1 — only this server.
    Loopback,
    /// RFC 1918, CGNAT, ULA, link-local — a private network.
    Private,
    /// A specific public address.
    Public,
    /// Every address (`0.0.0.0`, `[::]`, `*`).
    Any,
}

impl AddrScope {
    /// Reachable from outside the server (subject to the firewall).
    #[must_use]
    pub fn is_exposed(self) -> bool {
        matches!(self, Self::Public | Self::Any)
    }
}

/// One listening socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// `tcp` or `udp`.
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub scope: AddrScope,
}

/// Classify a listening address as printed by `ss` (brackets and `%iface`
/// already stripped or not).
#[must_use]
pub fn addr_scope(addr: &str) -> AddrScope {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a);
    if a == "*" || a.is_empty() {
        return AddrScope::Any;
    }
    match a.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4_scope(v4),
        Ok(IpAddr::V6(v6)) => {
            if v6.is_unspecified() {
                AddrScope::Any
            } else if v6.is_loopback() {
                AddrScope::Loopback
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                v4_scope(v4)
            } else if is_private_v6(v6) {
                AddrScope::Private
            } else {
                AddrScope::Public
            }
        }
        // Unknown spellings count as exposed: better a false alarm than a
        // missed public socket.
        Err(_) => AddrScope::Public,
    }
}

fn v4_scope(v4: Ipv4Addr) -> AddrScope {
    if v4.is_unspecified() {
        AddrScope::Any
    } else if v4.is_loopback() {
        AddrScope::Loopback
    } else if v4.is_private() || v4.is_link_local() || is_cgnat(v4) {
        AddrScope::Private
    } else {
        AddrScope::Public
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    let first = v6.segments()[0];
    (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// Parse `ss -H -ltnu` (or `ss -ltnu` with its header): `Netid State Recv-Q
/// Send-Q Local:Port Peer:Port`. Duplicate sockets (one per worker) are
/// collapsed.
#[must_use]
pub fn parse_ss(text: &str) -> Vec<Listener> {
    let mut out: Vec<Listener> = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let Some((addr, port)) = cols[4].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        let clean = addr.split('%').next().unwrap_or(addr).to_owned();
        let l = Listener {
            proto,
            scope: addr_scope(&clean),
            addr: clean,
            port,
        };
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// sshd (`sshd -T`, authorized_keys)
// ---------------------------------------------------------------------------

/// The sshd settings the checkup judges (effective values from `sshd -T`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshdSettings {
    pub permit_root_login: Option<String>,
    pub password_authentication: Option<bool>,
    pub kbd_interactive: Option<bool>,
    pub permit_empty_passwords: Option<bool>,
    pub x11_forwarding: Option<bool>,
    pub max_auth_tries: Option<u32>,
    pub ports: Vec<u16>,
}

impl SshdSettings {
    /// Root may log in with a password (`PermitRootLogin yes`).
    #[must_use]
    pub fn root_login_with_password(&self) -> bool {
        self.permit_root_login.as_deref() == Some("yes")
    }

    /// Root may log in with a key (`yes`, `prohibit-password`,
    /// `without-password`).
    #[must_use]
    pub fn root_login_with_key(&self) -> bool {
        matches!(
            self.permit_root_login.as_deref(),
            Some("yes" | "prohibit-password" | "without-password")
        )
    }

    /// Password-style logins are accepted (password or keyboard-interactive).
    #[must_use]
    pub fn passwords_accepted(&self) -> bool {
        self.password_authentication == Some(true) || self.kbd_interactive == Some(true)
    }
}

fn yes_no(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// Parse `sshd -T` output (lower-case `key value` lines; first value wins,
/// as in sshd itself).
#[must_use]
pub fn parse_sshd_t(text: &str) -> SshdSettings {
    let mut s = SshdSettings::default();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(key), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "permitrootlogin" if s.permit_root_login.is_none() => {
                s.permit_root_login = Some(value.to_ascii_lowercase());
            }
            "passwordauthentication" if s.password_authentication.is_none() => {
                s.password_authentication = yes_no(value);
            }
            "kbdinteractiveauthentication" | "challengeresponseauthentication"
                if s.kbd_interactive.is_none() =>
            {
                s.kbd_interactive = yes_no(value);
            }
            "permitemptypasswords" if s.permit_empty_passwords.is_none() => {
                s.permit_empty_passwords = yes_no(value);
            }
            "x11forwarding" if s.x11_forwarding.is_none() => s.x11_forwarding = yes_no(value),
            "maxauthtries" if s.max_auth_tries.is_none() => s.max_auth_tries = value.parse().ok(),
            "port" => {
                if let Ok(p) = value.parse::<u16>() {
                    if !s.ports.contains(&p) {
                        s.ports.push(p);
                    }
                }
            }
            _ => {}
        }
    }
    s
}

/// Keys in an `authorized_keys` file that really let someone log in: key
/// lines without a `command=` option (cloud images put root's key behind
/// `command="echo 'Please login as the user ubuntu'"`, which refuses the
/// login).
#[must_use]
pub fn usable_authorized_keys(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| {
            let mut has_key = false;
            let mut forced_command = false;
            for (i, word) in l.split_whitespace().enumerate() {
                if is_key_type(word) {
                    has_key = true;
                    break;
                }
                if i == 0 && word.to_ascii_lowercase().contains("command=") {
                    forced_command = true;
                }
            }
            has_key && !forced_command
        })
        .count()
}

fn is_key_type(word: &str) -> bool {
    word.starts_with("ssh-")
        || word.starts_with("ecdsa-sha2-")
        || word.starts_with("sk-ssh-")
        || word.starts_with("sk-ecdsa-")
}

// ---------------------------------------------------------------------------
// ufw (`ufw status verbose`)
// ---------------------------------------------------------------------------

/// One ufw rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwRule {
    /// Port ranges the rule covers; empty = every port ("Anywhere").
    pub ports: Vec<(u16, u16)>,
    /// `tcp`, `udp`, or `None` for both.
    pub proto: Option<String>,
    /// `ALLOW`, `DENY`, `REJECT`, `LIMIT`.
    pub action: String,
    /// The source is "Anywhere".
    pub from_anywhere: bool,
    pub v6: bool,
}

/// `ufw status verbose`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UfwStatus {
    pub active: bool,
    /// `deny`, `reject`, `allow` (incoming).
    pub default_incoming: Option<String>,
    pub rules: Vec<UfwRule>,
}

/// Well-known ufw application profiles (ufw prints the profile name).
fn app_profile_ports(name: &str) -> Option<(Vec<(u16, u16)>, Option<&'static str>)> {
    match name {
        "OpenSSH" => Some((vec![(22, 22)], Some("tcp"))),
        "Postfix" => Some((vec![(25, 25)], Some("tcp"))),
        "Postfix SMTPS" => Some((vec![(465, 465)], Some("tcp"))),
        "Postfix Submission" => Some((vec![(587, 587)], Some("tcp"))),
        "Dovecot IMAP" => Some((vec![(143, 143)], Some("tcp"))),
        "Dovecot Secure IMAP" => Some((vec![(993, 993)], Some("tcp"))),
        "Dovecot POP3" => Some((vec![(110, 110)], Some("tcp"))),
        "Dovecot Secure POP3" => Some((vec![(995, 995)], Some("tcp"))),
        _ => None,
    }
}

/// The "To" column of a rule: `22/tcp`, `80,443/tcp`, `49152:50175/tcp`,
/// `3306`, `Anywhere`. `None` when it is something this parser does not know
/// (an unknown application profile, an interface rule).
fn parse_ufw_to(to: &str) -> Option<(Vec<(u16, u16)>, Option<String>)> {
    let to = to.trim();
    let to = to.strip_suffix("(v6)").map_or(to, str::trim);
    if to.eq_ignore_ascii_case("Anywhere") {
        return Some((Vec::new(), None));
    }
    // `Anywhere on eth0`, `1.2.3.4 22/tcp` (destination-address rules).
    let to = to.rsplit(' ').next().unwrap_or(to);
    if let Some((ports, proto)) = app_profile_ports(to) {
        return Some((ports, proto.map(str::to_owned)));
    }
    let (spec, proto) = match to.split_once('/') {
        Some((s, p)) => (s, Some(p.to_ascii_lowercase())),
        None => (to, None),
    };
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let range = match part.split_once(':') {
            Some((a, b)) => (a.parse().ok()?, b.parse().ok()?),
            None => {
                let p = part.parse().ok()?;
                (p, p)
            }
        };
        ports.push(range);
    }
    if ports.is_empty() {
        return None;
    }
    Some((ports, proto))
}

/// Parse `ufw status verbose` (also works on `ufw status`).
#[must_use]
pub fn parse_ufw_status(text: &str) -> UfwStatus {
    let mut st = UfwStatus::default();
    let mut in_rules = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Status:") {
            st.active = rest.trim().eq_ignore_ascii_case("active");
            continue;
        }
        if let Some(rest) = t.strip_prefix("Default:") {
            // "deny (incoming), allow (outgoing), deny (routed)"
            for part in rest.split(',') {
                let part = part.trim();
                if let Some(policy) = part.strip_suffix("(incoming)") {
                    st.default_incoming = Some(policy.trim().to_ascii_lowercase());
                }
            }
            continue;
        }
        if t.starts_with("--") {
            in_rules = true;
            continue;
        }
        if !in_rules || t.is_empty() {
            continue;
        }
        // Columns are separated by two or more spaces; a comment follows `#`.
        let body = t.split(" # ").next().unwrap_or(t);
        let cols: Vec<&str> = body
            .split("  ")
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect();
        if cols.len() < 3 {
            continue;
        }
        let action_col = cols[1];
        let action = action_col
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if !matches!(action.as_str(), "ALLOW" | "DENY" | "REJECT" | "LIMIT") {
            continue;
        }
        // Only incoming rules decide what the world can reach.
        if action_col.to_ascii_uppercase().contains("OUT")
            || action_col.to_ascii_uppercase().contains("FWD")
        {
            continue;
        }
        let Some((ports, proto)) = parse_ufw_to(cols[0]) else {
            continue;
        };
        let from = cols[2];
        let v6 = cols[0].contains("(v6)") || from.contains("(v6)");
        let from_clean = from.strip_suffix("(v6)").map_or(from, str::trim);
        st.rules.push(UfwRule {
            ports,
            proto,
            action,
            from_anywhere: from_clean.eq_ignore_ascii_case("Anywhere"),
            v6,
        });
    }
    st
}

/// How reachable a port is through the firewall from an arbitrary address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Anyone can connect.
    Open,
    /// Only from the addresses some rule names.
    Restricted,
    /// The firewall drops it.
    Blocked,
}

/// Whether `port/proto` is reachable through ufw (IPv4 rules; ufw keeps the
/// v6 rules in step). Rules are evaluated in order, first match wins; a rule
/// limited to some source addresses only matches traffic from them.
#[must_use]
pub fn ufw_reach(st: &UfwStatus, port: u16, proto: &str) -> Reach {
    if !st.active {
        return Reach::Open;
    }
    let mut restricted = false;
    for r in st.rules.iter().filter(|r| !r.v6) {
        let port_ok = r.ports.is_empty() || r.ports.iter().any(|(a, b)| (*a..=*b).contains(&port));
        let proto_ok = r.proto.as_deref().is_none_or(|p| p == proto);
        if !(port_ok && proto_ok) {
            continue;
        }
        let allows = r.action == "ALLOW" || r.action == "LIMIT";
        if r.from_anywhere {
            return if allows { Reach::Open } else { Reach::Blocked };
        }
        if allows {
            restricted = true;
        }
    }
    match st.default_incoming.as_deref() {
        Some("allow") => Reach::Open,
        _ if restricted => Reach::Restricted,
        _ => Reach::Blocked,
    }
}

// ---------------------------------------------------------------------------
// Packages
// ---------------------------------------------------------------------------

/// A package `apt-get -s dist-upgrade` would upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpgrade {
    pub package: String,
    /// It comes from a `-security` pocket.
    pub security: bool,
}

/// Parse `apt-get -s dist-upgrade` ("Inst pkg [old] (new suite, suite
/// [arch])" lines).
#[must_use]
pub fn parse_apt_simulation(text: &str) -> Vec<PendingUpgrade> {
    text.lines()
        .filter_map(|l| l.strip_prefix("Inst "))
        .filter_map(|rest| {
            let package = rest.split_whitespace().next()?.to_owned();
            let origin = rest.split_once('(').map_or("", |(_, o)| o);
            Some(PendingUpgrade {
                package,
                security: origin.contains("-security"),
            })
        })
        .collect()
}

/// The value of `key` in `apt-config dump` output (`Key "value";`).
#[must_use]
pub fn apt_config_value(dump: &str, key: &str) -> Option<String> {
    dump.lines().rev().find_map(|l| {
        let (k, v) = l.trim().split_once(' ')?;
        if k != key {
            return None;
        }
        Some(v.trim().trim_end_matches(';').trim_matches('"').to_owned())
    })
}

/// `APT::Periodic::*` values are day counts ("1") or durations ("always",
/// "1d"); anything but empty/"0" turns the job on.
#[must_use]
pub fn apt_periodic_on(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        let v = v.trim();
        !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
    })
}

// ---------------------------------------------------------------------------
// fail2ban
// ---------------------------------------------------------------------------

/// The interesting part of `fail2ban-client status <jail>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JailInfo {
    pub file_list: Vec<String>,
    pub journal_matches: Option<String>,
}

impl JailInfo {
    /// The jail reads something (log files or the journal).
    #[must_use]
    pub fn has_source(&self) -> bool {
        !self.file_list.is_empty()
            || self
                .journal_matches
                .as_deref()
                .is_some_and(|m| !m.trim().is_empty())
    }
}

/// Parse `fail2ban-client status <jail>`.
#[must_use]
pub fn parse_jail_status(text: &str) -> JailInfo {
    let mut info = JailInfo::default();
    for line in text.lines() {
        let t = line
            .trim_start_matches(|c: char| c == '|' || c == '`' || c == '-' || c.is_whitespace());
        if let Some(rest) = t.strip_prefix("File list:") {
            info.file_list = rest.split_whitespace().map(str::to_owned).collect();
        } else if let Some(rest) = t.strip_prefix("Journal matches:") {
            info.journal_matches = Some(rest.trim().to_owned());
        }
    }
    info
}

/// Parse the jail list of `fail2ban-client status`.
#[must_use]
pub fn parse_jail_list(text: &str) -> Vec<String> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("`- Jail list:"))
        .map(|rest| {
            rest.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Postfix relay policy
// ---------------------------------------------------------------------------

/// Problems in Postfix's relay configuration (`postconf -h mynetworks
/// smtpd_relay_restrictions smtpd_recipient_restrictions`).
#[must_use]
pub fn relay_config_problems(mynetworks: &str, relay: &str, recipient: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for net in mynetworks
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let net_clean = net
            .trim_start_matches('[')
            .replace("]/", "/")
            .trim_end_matches(']')
            .to_owned();
        let (addr, prefix) = match net_clean.split_once('/') {
            Some((a, p)) => (a.to_owned(), p.parse::<u8>().unwrap_or(255)),
            None => (net_clean.clone(), 255),
        };
        // Lookup tables (hash:/etc/postfix/...) are the admin's own lists.
        if addr.contains(':') && addr.parse::<IpAddr>().is_err() {
            continue;
        }
        match addr_scope(&addr) {
            AddrScope::Loopback | AddrScope::Private => {}
            AddrScope::Any => problems.push(format!(
                "mynetworks contains {net}: every address on the internet may relay mail"
            )),
            AddrScope::Public => {
                let wide = match addr.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => prefix < 24,
                    Ok(IpAddr::V6(_)) => prefix < 48,
                    Err(_) => true,
                };
                if wide {
                    problems.push(format!("mynetworks contains the public range {net}: every address in it may relay mail"));
                }
            }
        }
    }
    let guarded = |list: &str| -> Option<bool> {
        let items: Vec<String> = list
            .split(|c: char| c == ',' || c.is_whitespace())
            // Postfix 3.6+ prints its default as an expression:
            // `${{$compatibility_level} <level {1} ? {} : {permit_mynetworks, ...}}`.
            .map(|s| s.trim_matches(|c| c == '{' || c == '}'))
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if items.is_empty() {
            return None;
        }
        for item in &items {
            match item.as_str() {
                "reject_unauth_destination" | "defer_unauth_destination" => return Some(true),
                "permit" => return Some(false),
                _ => {}
            }
        }
        Some(false)
    };
    let relay_ok = guarded(relay);
    let recipient_ok = guarded(recipient);
    // Both lists are evaluated for every recipient; relaying is refused when
    // either one rejects unknown destinations before any bare `permit`.
    // Both empty = Postfix's defaults, which refuse relaying.
    let open = relay_ok != Some(true)
        && recipient_ok != Some(true)
        && (relay_ok.is_some() || recipient_ok.is_some());
    if open {
        problems.push(
            "neither smtpd_relay_restrictions nor smtpd_recipient_restrictions rejects mail for other domains (reject_unauth_destination)"
                .to_owned(),
        );
    }
    problems
}

/// An SMTP reply code (`250`, `554`) from the first line of a reply.
#[must_use]
pub fn smtp_code(reply: &str) -> Option<u16> {
    reply.get(..3)?.parse().ok()
}

// ---------------------------------------------------------------------------
// rkhunter / chkrootkit
// ---------------------------------------------------------------------------

/// System and service accounts the installer creates (rkhunter reports each
/// one as "added to the passwd file" on its first run).
const KNOWN_ACCOUNTS: &[&str] = &[
    "amira",
    "amira-hosting",
    "postgres",
    "mysql",
    "lsadm",
    "nobody",
    "nogroup",
    "pdns",
    "redis",
    "vmail",
    "dovecot",
    "dovenull",
    "_rspamd",
    "clamav",
    "proftpd",
    "ftp",
    "dnsmasq",
    "docker",
    "usbmux",
    "adm",
    "ssl-cert",
    "mail",
    "postfix",
    "postdrop",
    "opendkim",
    "memcache",
    "systemd-coredump",
    "systemd-timesync",
    "systemd-network",
    "systemd-resolve",
    "_chrony",
    "tss",
    "polkitd",
    "syslog",
    "messagebus",
    "uuidd",
    "tcpdump",
    "landscape",
    "fwupd-refresh",
    "sshd",
    "_apt",
    "lxd",
    "ubuntu",
    "debian-exim",
    "tor",
    "netdata",
    "sudo",
    "users",
    "www-data",
    "crontab",
    "_ssh",
];

/// Executables that legitimately listen on ports rkhunter associates with
/// rootkits (PowerDNS's query port, Docker's proxy, the web server ...).
const KNOWN_PORT_OWNERS: &[&str] = &[
    "/usr/sbin/pdns_server",
    "/usr/bin/docker-proxy",
    "/usr/local/lsws/",
    "/usr/sbin/dovecot",
    "/usr/lib/postfix/",
    "/usr/sbin/proftpd",
    "/usr/bin/redis-server",
    "/usr/sbin/mysqld",
    "/usr/lib/postgresql/",
    "/usr/bin/rspamd",
    "/usr/sbin/sshd",
    "/usr/sbin/named",
    "/usr/bin/code-server",
    "/opt/amira/bin/",
    "/usr/sbin/chronyd",
];

/// Hidden files that exist on every Amira server.
const KNOWN_HIDDEN_PREFIXES: &[&str] = &[
    "/etc/.updated",
    "/etc/.resolv.conf.systemd-resolved.bak",
    "/dev/shm/ols/",
    "/dev/shm/.quic",
    "/etc/.java",
    "/etc/.pwd.lock",
    "/usr/share/.mono",
    "/dev/.lxc",
    "/etc/.etckeeper",
    "/etc/.git",
];

/// Account names an rkhunter passwd/group warning names.
fn quoted_name(line: &str) -> Option<&str> {
    let start = line.find('\'')? + 1;
    let end = start + line[start..].find('\'')?;
    Some(&line[start..end])
}

fn known_account(name: &str) -> bool {
    name.starts_with("usr_") || KNOWN_ACCOUNTS.contains(&name)
}

/// rkhunter / chkrootkit findings sorted into what needs a human and what
/// every Amira server reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootkitTriage {
    /// Lines that may mean a compromise ("possible rootkit", INFECTED) and
    /// are not explained by a known service.
    pub suspicious: Vec<String>,
    /// Unexplained warnings to review.
    pub review: Vec<String>,
    /// Warnings explained by how an Amira server works.
    pub expected: usize,
}

/// Triage rootkit-scanner findings (the `findings` JSON of `rootkit_scans`).
#[must_use]
pub fn triage_rootkit_findings(findings: &[String]) -> RootkitTriage {
    let mut t = RootkitTriage::default();
    for raw in findings {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        // chkrootkit
        if line.contains("INFECTED") {
            // `bindshell ... INFECTED (PORTS: 465)` is Postfix's SMTPS port.
            if lower.contains("bindshell") && (lower.contains("465") || lower.contains("4190")) {
                t.expected += 1;
            } else {
                t.suspicious.push(line.to_owned());
            }
            continue;
        }
        let expected = if lower.contains("has been added to the passwd file")
            || lower.contains("has been removed from the passwd file")
            || lower.contains("has been added to the group file")
            || lower.contains("has been removed from the group file")
            || lower.contains("changes found in the group file for group")
        {
            quoted_name(line).is_some_and(known_account)
        } else if lower.contains("is being used by") {
            KNOWN_PORT_OWNERS.iter().any(|p| line.contains(p))
        } else if let Some(rest) = line
            .split("Hidden file found:")
            .nth(1)
            .or_else(|| line.split("Hidden directory found:").nth(1))
        {
            let path = rest.trim().split(':').next().unwrap_or("").trim();
            KNOWN_HIDDEN_PREFIXES.iter().any(|p| path.starts_with(p))
        } else {
            // rkhunter's own notes that are not findings: package updates
            // change file properties, Debian replaces some tools with scripts,
            // OLS keeps its shared memory in /dev/shm, and the SSH root-login
            // setting is judged by the checkup's own SSH check.
            lower.contains("the file properties have changed")
                || lower.contains("has been replaced by a script")
                || lower.contains("suspicious file types found in /dev")
                || lower.contains("the ssh and rkhunter configuration options should be the same")
                || lower.contains("checking for prerequisites")
        };
        if expected {
            t.expected += 1;
        } else if lower.contains("rootkit") {
            t.suspicious.push(line.to_owned());
        } else {
            t.review.push(line.to_owned());
        }
    }
    t
}

// ---------------------------------------------------------------------------
// DNS (`dig +short TXT`)
// ---------------------------------------------------------------------------

/// TXT records from `dig +short TXT name`: each line is one record made of
/// one or more quoted strings, which are concatenated.
#[must_use]
pub fn parse_dig_txt(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('"'))
        .map(|l| {
            let mut out = String::new();
            let mut in_quotes = false;
            let mut escaped = false;
            for c in l.chars() {
                if escaped {
                    out.push(c);
                    escaped = false;
                } else if c == '\\' && in_quotes {
                    escaped = true;
                } else if c == '"' {
                    in_quotes = !in_quotes;
                } else if in_quotes {
                    out.push(c);
                }
            }
            out
        })
        .collect()
}

/// What a mail domain publishes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailAuth {
    pub spf: bool,
    pub dkim: bool,
    pub dmarc: bool,
}

impl MailAuth {
    /// Names of what is missing, for the finding.
    #[must_use]
    pub fn missing(self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if !self.spf {
            m.push("SPF");
        }
        if !self.dkim {
            m.push("DKIM");
        }
        if !self.dmarc {
            m.push("DMARC");
        }
        m
    }
}

/// Judge the TXT records of `domain`, `<selector>._domainkey.domain` and
/// `_dmarc.domain`.
#[must_use]
pub fn mail_auth(apex: &[String], dkim: &[String], dmarc: &[String]) -> MailAuth {
    MailAuth {
        spf: apex
            .iter()
            .any(|r| r.trim_start().to_ascii_lowercase().starts_with("v=spf1")),
        dkim: dkim.iter().any(|r| {
            let l = r.to_ascii_lowercase().replace(' ', "");
            l.contains("p=") && !l.contains("p=;") && !l.ends_with("p=")
        }),
        dmarc: dmarc
            .iter()
            .any(|r| r.trim_start().to_ascii_lowercase().starts_with("v=dmarc1")),
    }
}

// ---------------------------------------------------------------------------
// PHP end of life
// ---------------------------------------------------------------------------

/// End of security support of a PHP branch (php.net/supported-versions).
/// `None` for a version this table does not know (newer than it).
#[must_use]
pub fn php_end_of_life(version: &str) -> Option<NaiveDate> {
    let mut parts = version.trim().split('.');
    let major: u32 = parts.next()?.trim().parse().ok()?;
    let minor: u32 = parts
        .next()
        .and_then(|m| m.trim().parse().ok())
        .unwrap_or(0);
    let date = |y, m, d| NaiveDate::from_ymd_opt(y, m, d);
    match (major, minor) {
        (0..=6, _) | (7, 0..=3) => date(2021, 12, 6),
        (7, _) => date(2022, 11, 28),
        (8, 0) => date(2023, 11, 26),
        (8, 1) => date(2025, 12, 31),
        (8, 2) => date(2026, 12, 31),
        (8, 3) => date(2027, 12, 31),
        (8, 4) => date(2028, 12, 31),
        (8, 5) => date(2029, 12, 31),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Processes (`ps -eo user:32=,comm=,args=`)
// ---------------------------------------------------------------------------

/// One process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub user: String,
    pub comm: String,
    pub args: String,
}

/// Parse `ps -eo user:32=,comm=,args=`.
#[must_use]
pub fn parse_ps(text: &str) -> Vec<Proc> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let user = it.next()?.to_owned();
            let comm = it.next()?.to_owned();
            let args = it.collect::<Vec<_>>().join(" ");
            Some(Proc { user, comm, args })
        })
        .collect()
}

/// Processes that must not run as root: the panel itself, and hosting
/// accounts' PHP, apps and editors.
#[must_use]
pub fn root_process_problems(procs: &[Proc]) -> Vec<String> {
    let mut out = Vec::new();
    for p in procs {
        let panel = p.comm == "amira-solo";
        // The AI Guard's read-only investigator runs the panel binary as
        // its own, even less privileged user `amira-guard` (no shell, no
        // home, no sudo) by design — not a problem (2026-11-05: the checkup
        // told owners to "fix" it).
        let guard_worker = p.user == "amira-guard" && p.args.split_whitespace().nth(1) == Some("guard-worker");
        if panel && p.user != "amira" && !guard_worker {
            out.push(format!("{} runs as {} (expected: amira)", p.comm, p.user));
            continue;
        }
        if p.user != "root" {
            continue;
        }
        let runtime = p.comm.starts_with("lsphp")
            || p.comm.starts_with("php")
            || matches!(
                p.comm.as_str(),
                "node" | "nodejs" | "code-server" | "ruby" | "java" | "gunicorn" | "uvicorn"
            )
            || p.comm.starts_with("python")
            || p.comm.starts_with("PM2");
        if runtime && (p.comm.starts_with("lsphp") || p.args.contains("/home/usr_")) {
            let args: String = p.args.chars().take(120).collect();
            out.push(format!("{} runs as root: {args}", p.comm));
        }
    }
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// ProFTPD
// ---------------------------------------------------------------------------

/// `Port n` from proftpd.conf (the last one wins, like ProFTPD).
#[must_use]
pub fn proftpd_port(conf: &str) -> Option<u16> {
    conf.lines()
        .filter_map(|l| {
            let mut w = l.split('#').next()?.split_whitespace();
            if !w.next()?.eq_ignore_ascii_case("Port") {
                return None;
            }
            w.next()?.parse().ok()
        })
        .last()
}

/// Whether ProFTPD refuses logins without TLS (`TLSRequired on`, `ctrl`,
/// `auth`, `+data`...; `off` or missing = plain FTP allowed).
#[must_use]
pub fn proftpd_tls_required(conf: &str) -> bool {
    let mut engine = false;
    let mut required = false;
    for l in conf.lines() {
        let mut w = l.split('#').next().unwrap_or("").split_whitespace();
        match w.next().map(str::to_ascii_lowercase).as_deref() {
            Some("tlsengine") => engine = w.next().is_some_and(|v| v.eq_ignore_ascii_case("on")),
            Some("tlsrequired") => required = w.next().is_some_and(|v| !v.eq_ignore_ascii_case("off")),
            _ => {}
        }
    }
    engine && required
}

/// `PassivePorts a b` from proftpd.conf.
#[must_use]
pub fn proftpd_passive_ports(conf: &str) -> Option<(u16, u16)> {
    conf.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        if !w.next()?.eq_ignore_ascii_case("PassivePorts") {
            return None;
        }
        Some((w.next()?.parse().ok()?, w.next()?.parse().ok()?))
    })
}

// ---------------------------------------------------------------------------
// Schedule
// ---------------------------------------------------------------------------

/// Parse a daily run time `HH:MM` (24-hour).
#[must_use]
pub fn parse_hhmm(value: &str) -> Option<chrono::NaiveTime> {
    let (h, m) = value.trim().split_once(':')?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 {
        return None;
    }
    chrono::NaiveTime::from_hms_opt(h.parse().ok()?, m.parse().ok()?, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: &str = "\
tcp   LISTEN 0      4096       127.0.0.1:3306       0.0.0.0:*
tcp   LISTEN 0      511          0.0.0.0:7080       0.0.0.0:*
tcp   LISTEN 0      511          0.0.0.0:7080       0.0.0.0:*
tcp   LISTEN 0      4096            [::]:22            [::]:*
tcp   LISTEN 0      511                *:443              *:*
tcp   LISTEN 0      10    198.51.100.33:53         0.0.0.0:*
tcp   LISTEN 0      511      [::1]:6379             [::]:*
udp   UNCONN 0      0     198.51.100.33%eth0:68    0.0.0.0:*
tcp   LISTEN 0      511   [::ffff:127.0.0.1]:3080   *:*
tcp   LISTEN 0      511      192.168.20.7:9100      0.0.0.0:*
";

    #[test]
    fn ss_listeners_are_classified() {
        let l = parse_ss(SS);
        assert_eq!(l.len(), 9, "duplicate 7080 collapsed: {l:?}");
        let find = |port| l.iter().find(|x| x.port == port).unwrap();
        assert_eq!(find(3306).scope, AddrScope::Loopback);
        assert_eq!(find(7080).scope, AddrScope::Any);
        assert_eq!(find(22).scope, AddrScope::Any);
        assert_eq!(find(443).scope, AddrScope::Any);
        assert_eq!(find(53).scope, AddrScope::Public);
        assert_eq!(find(6379).scope, AddrScope::Loopback);
        assert_eq!(find(68).proto, "udp");
        assert_eq!(find(68).addr, "198.51.100.33");
        assert_eq!(find(3080).scope, AddrScope::Loopback);
        assert_eq!(find(9100).scope, AddrScope::Private);
        assert!(!AddrScope::Private.is_exposed());
        assert!(AddrScope::Public.is_exposed());
    }

    #[test]
    fn address_scopes() {
        assert_eq!(addr_scope("100.64.1.1"), AddrScope::Private);
        assert_eq!(addr_scope("fe80::1"), AddrScope::Private);
        assert_eq!(addr_scope("fd00::5"), AddrScope::Private);
        assert_eq!(addr_scope("2001:db8:2:e3c4::1"), AddrScope::Public);
        assert_eq!(addr_scope("::"), AddrScope::Any);
        assert_eq!(addr_scope("bogus"), AddrScope::Public);
    }

    #[test]
    fn sshd_t_effective_values() {
        let s = parse_sshd_t(
            "port 22\nport 2200\npermitrootlogin yes\npasswordauthentication no\n\
             kbdinteractiveauthentication no\nx11forwarding yes\nmaxauthtries 6\npermitemptypasswords no\n",
        );
        assert_eq!(s.ports, vec![22, 2200]);
        assert!(s.root_login_with_password());
        assert!(s.root_login_with_key());
        assert!(!s.passwords_accepted());
        assert_eq!(s.x11_forwarding, Some(true));
        assert_eq!(s.max_auth_tries, Some(6));
        let p = parse_sshd_t("permitrootlogin without-password\npasswordauthentication yes\n");
        assert!(!p.root_login_with_password());
        assert!(p.root_login_with_key());
        assert!(p.passwords_accepted());
        let n = parse_sshd_t("permitrootlogin no\nkbdinteractiveauthentication yes\n");
        assert!(!n.root_login_with_key());
        assert!(n.passwords_accepted());
    }

    #[test]
    fn authorized_keys_with_forced_command_do_not_count() {
        let text = "\
# comment
ssh-ed25519 AAAAC3Nz admin@laptop
no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command=\"echo 'Please login as the user \\\"ubuntu\\\" rather than the user \\\"root\\\".';echo;sleep 10;exit 142\" ssh-rsa AAAAB3 key
from=\"10.0.0.0/8\" ecdsa-sha2-nistp256 AAAAE2 ops

garbage line
";
        assert_eq!(usable_authorized_keys(text), 2);
        assert_eq!(usable_authorized_keys(""), 0);
    }

    const UFW: &str = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # SSH
80,443/tcp                 ALLOW IN    Anywhere
49152:50175/tcp            ALLOW IN    Anywhere                   # FTP passive
3306                       ALLOW IN    10.0.0.5
8080/tcp                   DENY IN     Anywhere
Anywhere                   ALLOW IN    203.0.113.9
53                         ALLOW IN    Anywhere
OpenSSH                    ALLOW IN    Anywhere
25/tcp                     ALLOW OUT   Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH
";

    #[test]
    fn ufw_status_and_reach() {
        let st = parse_ufw_status(UFW);
        assert!(st.active);
        assert_eq!(st.default_incoming.as_deref(), Some("deny"));
        assert_eq!(
            st.rules.iter().filter(|r| !r.v6).count(),
            8,
            "{:?}",
            st.rules
        );
        assert_eq!(ufw_reach(&st, 22, "tcp"), Reach::Open);
        assert_eq!(ufw_reach(&st, 443, "tcp"), Reach::Open);
        assert_eq!(ufw_reach(&st, 50000, "tcp"), Reach::Open);
        assert_eq!(ufw_reach(&st, 53, "udp"), Reach::Open);
        assert_eq!(ufw_reach(&st, 3306, "tcp"), Reach::Restricted);
        assert_eq!(ufw_reach(&st, 8080, "tcp"), Reach::Blocked);
        // Every port is allowed from 203.0.113.9 only.
        assert_eq!(ufw_reach(&st, 7080, "tcp"), Reach::Restricted);
        // OUT rules do not open anything.
        assert_eq!(ufw_reach(&st, 25, "tcp"), Reach::Restricted);
        let off = parse_ufw_status("Status: inactive\n");
        assert!(!off.active);
        assert_eq!(ufw_reach(&off, 7080, "tcp"), Reach::Open);
        let open_default =
            parse_ufw_status("Status: active\nDefault: allow (incoming), allow (outgoing)\n");
        assert_eq!(ufw_reach(&open_default, 7080, "tcp"), Reach::Open);
        let plain = parse_ufw_status("Status: active\n\nTo                         Action      From\n--                         ------      ----\n3083/tcp                   ALLOW       Anywhere\n");
        assert_eq!(ufw_reach(&plain, 3083, "tcp"), Reach::Open);
        assert_eq!(ufw_reach(&plain, 7080, "tcp"), Reach::Blocked);
    }

    #[test]
    fn apt_simulation_marks_security_updates() {
        let text = "\
NOTE: This is only a simulation!
Inst libssl3t64 [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst vim-common [2:9.1.0016-1ubuntu7.8] (2:9.1.0016-1ubuntu7.9 Ubuntu:24.04/noble-updates [all])
Conf libssl3t64 (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates [amd64])
";
        let u = parse_apt_simulation(text);
        assert_eq!(u.len(), 2);
        assert!(u[0].security);
        assert_eq!(u[0].package, "libssl3t64");
        assert!(!u[1].security);
    }

    #[test]
    fn apt_config_values() {
        let dump = "APT::Periodic \"\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert_eq!(
            apt_config_value(dump, "APT::Periodic::Unattended-Upgrade").as_deref(),
            Some("1")
        );
        assert!(apt_periodic_on(
            apt_config_value(dump, "APT::Periodic::Unattended-Upgrade").as_deref()
        ));
        assert!(!apt_periodic_on(Some("0")));
        assert!(!apt_periodic_on(None));
        assert!(apt_periodic_on(Some("always")));
        let later = format!("{dump}APT::Periodic::Unattended-Upgrade \"0\";\n");
        assert!(!apt_periodic_on(
            apt_config_value(&later, "APT::Periodic::Unattended-Upgrade").as_deref()
        ));
    }

    #[test]
    fn fail2ban_outputs() {
        let list = "Status\n|- Number of jail:\t5\n`- Jail list:\tamira-webmail, dovecot, postfix-sasl, proftpd, sshd\n";
        assert_eq!(
            parse_jail_list(list),
            vec![
                "amira-webmail",
                "dovecot",
                "postfix-sasl",
                "proftpd",
                "sshd"
            ]
        );
        assert!(parse_jail_list("Status\n|- Number of jail:\t0\n`- Jail list:\t\n").is_empty());
        let files = "Status for the jail: dovecot\n|- Filter\n|  |- Currently failed:\t0\n|  |- Total failed:\t3\n|  `- File list:\t/var/log/dovecot-info.log /var/log/dovecot.log\n`- Actions\n   |- Currently banned:\t0\n";
        let j = parse_jail_status(files);
        assert_eq!(
            j.file_list,
            vec!["/var/log/dovecot-info.log", "/var/log/dovecot.log"]
        );
        assert!(j.has_source());
        let journal = "Status for the jail: sshd\n|- Filter\n|  `- Journal matches:\t_SYSTEMD_UNIT=sshd.service + _COMM=sshd\n";
        assert!(parse_jail_status(journal).has_source());
        assert!(!parse_jail_status("Status for the jail: x\n|  `- File list:\t\n").has_source());
    }

    #[test]
    fn relay_policy() {
        let ok = relay_config_problems(
            "127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128",
            "permit_mynetworks permit_sasl_authenticated defer_unauth_destination",
            "",
        );
        assert!(ok.is_empty(), "{ok:?}");
        let default_expr = relay_config_problems(
            "127.0.0.0/8 [::1]/128",
            "${{$compatibility_level} <level {1} ? {} : {permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination}}",
            "",
        );
        assert!(default_expr.is_empty(), "{default_expr:?}");
        let open = relay_config_problems(
            "0.0.0.0/0",
            "permit_mynetworks, reject_unauth_destination",
            "",
        );
        assert_eq!(open.len(), 1);
        let wide = relay_config_problems("127.0.0.0/8 8.0.0.0/8", "reject_unauth_destination", "");
        assert_eq!(wide.len(), 1);
        let single_host = relay_config_problems(
            "127.0.0.0/8 203.0.113.5/32",
            "reject_unauth_destination",
            "",
        );
        assert!(single_host.is_empty());
        let permit = relay_config_problems("127.0.0.0/8", "permit", "permit");
        assert_eq!(permit.len(), 1);
        let recipient_guard = relay_config_problems(
            "127.0.0.0/8",
            "permit_mynetworks",
            "permit_sasl_authenticated, reject_unauth_destination",
        );
        assert!(recipient_guard.is_empty());
        let table = relay_config_problems(
            "127.0.0.0/8 hash:/etc/postfix/network_table",
            "reject_unauth_destination",
            "",
        );
        assert!(table.is_empty());
        assert_eq!(
            smtp_code("554 5.7.1 <x@example.com>: Relay access denied"),
            Some(554)
        );
        assert_eq!(smtp_code("2"), None);
    }

    #[test]
    fn rootkit_triage_ignores_amira_noise() {
        let f: Vec<String> = [
            "Warning: The file properties have changed:",
            "Warning: Network TCP port 32982 is being used by /usr/sbin/pdns_server. Possible rootkit: Solaris Wanuk",
            "Warning: Network TCP port 13000 is being used by /usr/bin/docker-proxy. Possible rootkit: Possible Universal Rootkit (URK) SSH server",
            "Warning: User 'usr_jrzonogq' has been removed from the passwd file.",
            "Warning: Group 'amira-hosting' has been added to the group file.",
            "Warning: Changes found in the group file for group 'adm':",
            "Warning: Hidden file found: /dev/shm/ols/status/.status: ASCII text",
            "Warning: Hidden file found: /etc/.updated: ASCII text",
            "Warning: The SSH and rkhunter configuration options should be the same:",
            "Warning: Suspicious file types found in /dev:",
            "Warning: The command '/usr/bin/lwp-request' has been replaced by a script: /usr/bin/lwp-request: Perl script text executable",
            // Real concerns:
            "Warning: User 'toor' has been added to the passwd file.",
            "Warning: Hidden file found: /usr/lib/.x/bd: ELF 64-bit",
            "Warning: Found possible rootkit file: /usr/lib/libext-2.so.7 (Ebury rootkit)",
            "Warning: Network TCP port 31337 is being used by /tmp/.x/a. Possible rootkit: Back Orifice",
            "Checking `bindshell'... INFECTED (PORTS:  465)",
            "Checking `lkm'... INFECTED",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let t = triage_rootkit_findings(&f);
        assert_eq!(t.expected, 12, "{t:?}");
        assert_eq!(t.review.len(), 2, "{t:?}");
        assert_eq!(t.suspicious.len(), 3, "{t:?}");
        assert!(t.suspicious.iter().any(|s| s.contains("Ebury")));
        assert!(t.suspicious.iter().any(|s| s.contains("lkm")));
    }

    #[test]
    fn dig_txt_records() {
        let out = "\"v=spf1 mx a ip4:203.0.113.5 ~all\"\n\"v=DKIM1; k=rsa; \" \"p=MIIBIjAN\"\n\"google-site-verification=abc\"\n;; connection timed out\n";
        let r = parse_dig_txt(out);
        assert_eq!(r.len(), 3);
        assert_eq!(r[1], "v=DKIM1; k=rsa; p=MIIBIjAN");
        let a = mail_auth(&r[..1], &r[1..2], &["v=DMARC1; p=none".to_owned()]);
        assert_eq!(
            a,
            MailAuth {
                spf: true,
                dkim: true,
                dmarc: true
            }
        );
        let revoked = mail_auth(&[], &["v=DKIM1; p=".to_owned()], &[]);
        assert_eq!(revoked.missing(), vec!["SPF", "DKIM", "DMARC"]);
        assert_eq!(
            parse_dig_txt("\"a \\\"quoted\\\" b\"\n"),
            vec!["a \"quoted\" b"]
        );
    }

    #[test]
    fn php_eol_dates() {
        assert_eq!(
            php_end_of_life("8.1"),
            NaiveDate::from_ymd_opt(2025, 12, 31)
        );
        assert_eq!(
            php_end_of_life("8.4"),
            NaiveDate::from_ymd_opt(2028, 12, 31)
        );
        assert_eq!(
            php_end_of_life("7.4"),
            NaiveDate::from_ymd_opt(2022, 11, 28)
        );
        assert_eq!(php_end_of_life("5.6"), NaiveDate::from_ymd_opt(2021, 12, 6));
        assert_eq!(php_end_of_life("9.0"), None);
        assert_eq!(php_end_of_life("x"), None);
    }

    #[test]
    fn processes_that_must_not_be_root() {
        let ps = "\
amira    amira-solo      /opt/amira-solo/bin/amira-solo
root     amira-solo      /opt/amira-solo/bin/amira-solo
usr_bob  lsphp           lsphp
root     lsphp           lsphp:/home/usr_eve/public_html/index.php
root     node            node /home/usr_eve/app/server.js
root     node            node /usr/lib/node_modules/npm/bin/npm-cli.js
root     clamscan        clamscan -r /home/usr_bob
root     python3         /usr/bin/python3 /usr/bin/fail2ban-server
";
        let p = root_process_problems(&parse_ps(ps));
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(p.iter().any(|x| x.starts_with("amira-solo runs as root")));
        assert!(p.iter().any(|x| x.starts_with("lsphp runs as root")));
        assert!(p.iter().any(|x| x.contains("/home/usr_eve/app/server.js")));
    }

    #[test]
    fn guard_worker_user_is_expected() {
        let ps = "amira-guard amira-solo /opt/x/bin/amira-solo guard-worker\namira-guard amira-solo /opt/x/bin/amira-solo\n";
        let p = root_process_problems(&parse_ps(ps));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("runs as amira-guard"));
    }

    #[test]
    fn passive_ports_and_times() {
        assert_eq!(
            proftpd_passive_ports("ServerName x\nPassivePorts                49152 50175\n"),
            Some((49152, 50175))
        );
        assert_eq!(proftpd_passive_ports("Port 21\n"), None);
        assert_eq!(
            parse_hhmm("03:30"),
            chrono::NaiveTime::from_hms_opt(3, 30, 0)
        );
        assert_eq!(parse_hhmm("3:05"), chrono::NaiveTime::from_hms_opt(3, 5, 0));
        assert!(parse_hhmm("24:00").is_none());
        assert!(parse_hhmm("03:3").is_none());
        assert!(parse_hhmm("0330").is_none());
    }

    #[test]
    fn proftpd_as_installer_solo_writes_it() {
        // installer/solo/lib/proftpd.sh: Port 21, TLSEngine on, TLSRequired off.
        let conf = "ServerName \"x\"\nPort                            21\n<IfModule mod_tls.c>\n    TLSEngine                   on\n    TLSRequired                 off\n</IfModule>\n";
        assert_eq!(proftpd_port(conf), Some(21));
        assert!(!proftpd_tls_required(conf));
        assert!(proftpd_tls_required(&conf.replace("TLSRequired                 off", "TLSRequired on")));
        assert!(!proftpd_tls_required("TLSRequired on\n"), "no TLS engine: nothing enforced");
        assert_eq!(proftpd_port("# Port 2121\nPort 2121\n"), Some(2121));
    }

    #[test]
    fn solo_panel_process_runs_as_amira() {
        let procs = parse_ps("root amira-solo /opt/amira-solo/bin/amira-solo\namira amira-solo /opt/amira-solo/bin/amira-solo\n");
        let problems = root_process_problems(&procs);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("amira-solo runs as root"));
    }
}
