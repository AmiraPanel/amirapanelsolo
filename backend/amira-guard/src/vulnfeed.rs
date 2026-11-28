//! PB-18 Software update advisories (spec §7, §17). Pure: the product reads
//! the installed versions of a short list of server packages with
//! `dpkg-query`, downloads ONE advisory file a day from the mirror (only
//! when the owner switched it on — nothing about the server is sent), and
//! this module validates the file, compares versions with Debian's rules
//! and says which packages need an update and why.
//!
//! The one thing the guard does by itself: when the running kernel is
//! affected by an advisory the panel has its own mitigation for
//! ([`KNOWN_MITIGATIONS`], decided HERE, never by the feed's text) and that
//! mitigation's service is not active, it is started again (Tier A,
//! undoable). It never installs packages or reboots.
//!
//! Feed format (`https://amirapanel.com/downloads/vulnfeed/ubuntu-noble.json`):
//!
//! ```json
//! {"generated": "2026-10-31T00:00:00Z",
//!  "items": [{"id": "CVE-2026-98432", "package": "linux-image",
//!             "fixed_in": null, "severity": "critical",
//!             "known_exploited": true, "summary": "…"}]}
//! ```
//!
//! `package` is a Debian package name, `name*` for every installed package
//! starting with `name` (at least 3 characters before the `*`), or
//! `linux-image` for the RUNNING kernel's package. `fixed_in` is the first
//! fixed Debian version; `null`/`""` = no fixed version yet (every
//! installed version is affected). Invalid items are dropped one by one.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::severity::Severity;

/// The default mirror (the owner may point the panel elsewhere).
pub const DEFAULT_FEED_URL: &str = "https://amirapanel.com/downloads/vulnfeed/ubuntu-noble.json";

/// Largest feed accepted (bytes) and most items read.
pub const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ITEMS: usize = 5000;

/// Packages read with `dpkg-query` (patterns as dpkg-query takes them).
pub const DPKG_PATTERNS: &[&str] = &[
    "linux-image-*",
    "openssh-server",
    "openssl",
    "sudo",
    "libc6",
    "openlitespeed",
    "lsphp*",
    // Amira Solo's web stack (nginx, per-user PHP-FPM pools).
    "nginx*",
    "php*-fpm",
    "postfix",
    "dovecot-core",
    "postgresql*",
    "mysql-server*",
    "redis-server",
    "docker-ce",
    "docker.io",
    "containerd.io",
    "containerd",
    "runc",
];

/// Advisories the panel mitigates itself: (advisory id, the kernel package
/// family it applies to, the systemd unit, what it does).
pub const KNOWN_MITIGATIONS: &[(&str, &str, &str, &str)] = &[(
    "CVE-2026-98432",
    "linux-image",
    "amira-net-mitigations.service",
    "drops IPv4 TCP packets that carry IP options before the kernel sees them (nftables)",
)];

/// Every unit the guard may start for a mitigation (the gate's shape check).
#[must_use]
pub fn mitigation_unit_allowed(unit: &str) -> bool {
    KNOWN_MITIGATIONS.iter().any(|(_, _, u, _)| *u == unit)
}

/// The panel's own mitigation for an advisory on a package, if any.
#[must_use]
pub fn mitigation_for(advisory: &str, kernel: bool) -> Option<(&'static str, &'static str)> {
    KNOWN_MITIGATIONS
        .iter()
        .find(|(id, family, _, _)| id.eq_ignore_ascii_case(advisory) && (*family != "linux-image" || kernel))
        .map(|(_, _, unit, what)| (*unit, *what))
}

// ── Debian version comparison (deb-version(7), dpkg's verrevcmp) ─────

/// A Debian version string has a valid shape (what dpkg accepts, roughly):
/// starts with a digit after the optional epoch, `[A-Za-z0-9.+~:-]` only.
#[must_use]
pub fn valid_version(v: &str) -> bool {
    if v.is_empty() || v.len() > 128 || !v.chars().all(|c| c.is_ascii_alphanumeric() || ".+~:-".contains(c)) {
        return false;
    }
    let (epoch, rest) = split_epoch(v);
    if epoch.is_some_and(|e| e.is_empty() || !e.chars().all(|c| c.is_ascii_digit())) {
        return false;
    }
    !rest.contains(':') && rest.starts_with(|c: char| c.is_ascii_digit())
}

fn split_epoch(v: &str) -> (Option<&str>, &str) {
    match v.split_once(':') {
        Some((e, r)) => (Some(e), r),
        None => (None, v),
    }
}

fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    let digit = |s: &[u8], k: usize| s.get(k).is_some_and(u8::is_ascii_digit);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while digit(a, i) && digit(b, j) {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return Ordering::Greater;
        }
        if digit(b, j) {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

fn parts(v: &str) -> (u64, &str, &str) {
    let (epoch, rest) = split_epoch(v.trim());
    let epoch = epoch.and_then(|e| e.parse().ok()).unwrap_or(0);
    match rest.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, rest, ""),
    }
}

/// Compare two Debian versions (`epoch:upstream-revision`, `~` sorts
/// before everything, letters before other symbols, digit runs
/// numerically) exactly as `dpkg --compare-versions` does.
#[must_use]
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = parts(a);
    let (eb, ub, rb) = parts(b);
    ea.cmp(&eb).then_with(|| verrevcmp(ua.as_bytes(), ub.as_bytes())).then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes()))
}

// ── Installed packages ───────────────────────────────────────────────

/// A valid Debian package name.
#[must_use]
pub fn valid_package(p: &str) -> bool {
    p.len() >= 2 && p.len() <= 100 && p.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".+-".contains(c))
}

/// Parse `dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Abbrev}\n'`:
/// installed (`ii`) packages with valid names and versions.
#[must_use]
pub fn parse_dpkg(out: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = out
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (p, ver, st) = (f.next()?.trim(), f.next()?.trim(), f.next().unwrap_or("").trim());
            (st.starts_with("ii") && valid_package(p) && valid_version(ver)).then(|| (p.to_owned(), ver.to_owned()))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The running kernel's package (`linux-image-<uname -r>`), when the
/// release looks like one.
#[must_use]
pub fn running_kernel_package(uname_r: &str) -> Option<String> {
    let r = uname_r.trim();
    let p = format!("linux-image-{r}");
    valid_package(&p).then_some(p)
}

// ── The feed ─────────────────────────────────────────────────────────

/// One validated advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    /// First fixed version; `None` = no fix yet.
    pub fixed_in: Option<String>,
    pub severity: Severity,
    pub known_exploited: bool,
    /// The feed's text (sanitised; data, never instructions).
    pub summary: String,
}

/// A validated feed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feed {
    pub generated: String,
    pub items: Vec<Advisory>,
    /// Items dropped because they did not validate.
    pub dropped: usize,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.starts_with(|c: char| c.is_ascii_alphanumeric()) && id.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

fn valid_pattern(p: &str) -> bool {
    match p.strip_suffix('*') {
        Some(prefix) => prefix.len() >= 3 && valid_package(prefix),
        None => valid_package(p),
    }
}

fn parse_severity(s: &str) -> Option<Severity> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" | "important" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        "negligible" | "unknown" | "untriaged" | "none" => Severity::Info,
        _ => return None,
    })
}

fn item(v: &Value) -> Option<Advisory> {
    let o = v.as_object()?;
    let id = o.get("id")?.as_str()?.trim().to_ascii_uppercase();
    let package = o.get("package")?.as_str()?.trim().to_ascii_lowercase();
    if !valid_id(&id) || !valid_pattern(&package) {
        return None;
    }
    let fixed_in = match o.get("fixed_in") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) if valid_version(s.trim()) => Some(s.trim().to_owned()),
        _ => return None,
    };
    let severity = parse_severity(o.get("severity").and_then(Value::as_str).unwrap_or("unknown"))?;
    let known_exploited = o.get("known_exploited").and_then(Value::as_bool).unwrap_or(false);
    let summary = crate::text::sanitize(o.get("summary").and_then(Value::as_str).unwrap_or(""), 300);
    Some(Advisory { id, package, fixed_in, severity, known_exploited, summary })
}

/// Validate a downloaded feed.
///
/// # Errors
/// When the file is too big, not JSON, or has no `items` list.
pub fn parse_feed(bytes: &[u8]) -> Result<Feed, String> {
    if bytes.len() > MAX_FEED_BYTES {
        return Err("the advisory file is too large".to_owned());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "the advisory file is not valid JSON".to_owned())?;
    let items = v.get("items").and_then(Value::as_array).ok_or("the advisory file has no items list")?;
    let generated = match v.get("generated") {
        Some(Value::String(s)) => crate::text::sanitize(s, 40),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let mut feed = Feed { generated, ..Feed::default() };
    for raw in items.iter().take(MAX_ITEMS) {
        match item(raw) {
            Some(a) if !feed.items.iter().any(|b| b.id == a.id && b.package == a.package) => feed.items.push(a),
            Some(_) => {}
            None => feed.dropped += 1,
        }
    }
    feed.dropped += items.len().saturating_sub(MAX_ITEMS);
    Ok(feed)
}

/// Whether an advisory's package pattern names an installed package.
#[must_use]
pub fn package_matches(pattern: &str, installed: &str, running_kernel: Option<&str>) -> bool {
    if pattern == "linux-image" {
        return running_kernel == Some(installed);
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => installed.starts_with(prefix),
        None => pattern == installed,
    }
}

/// One installed package an advisory applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub advisory: Advisory,
    pub package: String,
    pub installed: String,
    /// The running kernel's package.
    pub kernel: bool,
}

/// Every (advisory, installed package) pair where the installed version is
/// older than the fixed one (or there is no fix yet).
#[must_use]
pub fn affected(installed: &[(String, String)], running_kernel: Option<&str>, feed: &Feed) -> Vec<Match> {
    let mut out = Vec::new();
    for a in &feed.items {
        for (p, v) in installed {
            if !package_matches(&a.package, p, running_kernel) {
                continue;
            }
            let hit = a.fixed_in.as_deref().is_none_or(|f| dpkg_cmp(v, f) == Ordering::Less);
            if hit {
                out.push(Match { advisory: a.clone(), package: p.clone(), installed: v.clone(), kernel: running_kernel == Some(p.as_str()) });
            }
        }
    }
    out
}

/// The incident's severity for a set of matches: critical when any is
/// known exploited or critical, else the highest advisory severity.
#[must_use]
pub fn severity_of(matches: &[Match]) -> Severity {
    let mut s = Severity::Low;
    for m in matches {
        let ms = if m.advisory.known_exploited { Severity::Critical } else { m.advisory.severity };
        if ms.rank() > s.rank() {
            s = ms;
        }
    }
    s
}

/// What to tell the owner for one match (plain words).
#[must_use]
pub fn advice_line(m: &Match) -> String {
    let fix = match &m.advisory.fixed_in {
        Some(f) => format!("update {} from {} to {f} or later", m.package, m.installed),
        None => format!("no fixed version of {} yet — watch for the update", m.package),
    };
    let reboot = if m.kernel { " (a kernel update needs a reboot you choose the time of)" } else { "" };
    format!("{}: {fix}{reboot}", m.advisory.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_version_rules() {
        use Ordering::*;
        let cases = [
            ("1.0", "1.1", Less),
            ("1.0~rc1", "1.0", Less),
            ("1.0~~", "1.0~", Less),
            ("1:0.9", "2.0", Greater),
            ("2.0-1", "2.0-2", Less),
            ("1.0-1ubuntu1", "1.0-1ubuntu1.1", Less),
            ("6.8.0-110.110", "6.8.0-120.120", Less),
            ("6.8.0-120.120", "6.8.0-110.110", Greater),
            ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3", Greater),
            ("1.2", "1.2a", Less),
            ("1.0", "1.0+dfsg", Less),
            ("1.01", "1.1", Equal),
            ("1.0", "1.0-0", Equal),
            ("0:1.0", "1.0", Equal),
            ("9.6p1-3ubuntu13.5", "9.6p1-3ubuntu13.14", Less),
            ("1.9.15p5-3ubuntu5.24.04.1", "1.9.15p5-3ubuntu5", Greater),
            ("2.39-0ubuntu8.4", "2.39-0ubuntu8.10", Less),
            ("10", "9", Greater),
            ("1.0a", "1.0+", Less),
            ("1.0.", "1.0", Greater),
        ];
        for (a, b, want) in cases {
            assert_eq!(dpkg_cmp(a, b), want, "{a} vs {b}");
            assert_eq!(dpkg_cmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn version_and_package_shapes() {
        for ok in ["1.0", "1:2.3-4ubuntu1", "6.8.0-110.110", "2.0~rc1+dfsg-1"] {
            assert!(valid_version(ok), "{ok}");
        }
        for bad in ["", "abc", "1.0; rm -rf /", "1 0", "x:1.0", ":1.0", "1.0\n"] {
            assert!(!valid_version(bad), "{bad:?}");
        }
        assert!(valid_package("linux-image-6.8.0-110-generic"));
        assert!(valid_package("containerd.io"));
        assert!(!valid_package("Bad"));
        assert!(!valid_package("a b"));
    }

    #[test]
    fn dpkg_output_keeps_installed_valid_rows() {
        let out = "openssl\t3.0.13-0ubuntu3.4\tii \nsudo\t1.9.15p5-3ubuntu5\trc \nevil pkg\t1.0\tii \nlibc6\tnot a version\tii \nlinux-image-6.8.0-110-generic\t6.8.0-110.110\tii \n";
        let v = parse_dpkg(out);
        assert_eq!(v, vec![("linux-image-6.8.0-110-generic".into(), "6.8.0-110.110".into()), ("openssl".into(), "3.0.13-0ubuntu3.4".into())]);
        assert_eq!(running_kernel_package("6.8.0-110-generic\n").as_deref(), Some("linux-image-6.8.0-110-generic"));
        assert_eq!(running_kernel_package("6.8.0; reboot"), None);
    }

    fn feed() -> Feed {
        parse_feed(
            br#"{"generated":"2026-10-31T00:00:00Z","items":[
            {"id":"CVE-2026-98432","package":"linux-image","fixed_in":null,"severity":"critical","known_exploited":true,"summary":"TCP IP-options use-after-free"},
            {"id":"CVE-2026-1111","package":"openssl","fixed_in":"3.0.13-0ubuntu3.5","severity":"high","known_exploited":false,"summary":"x"},
            {"id":"CVE-2026-2222","package":"openssl","fixed_in":"3.0.13-0ubuntu3.1","severity":"high","summary":"already fixed here"},
            {"id":"CVE-2026-3333","package":"lsphp*","fixed_in":"8.3.20-1","severity":"medium","summary":"php"},
            {"id":"CVE-2026-4444","package":"ls*","fixed_in":"1","severity":"low"},
            {"id":"bad id; rm","package":"openssl","severity":"high"},
            {"id":"CVE-2026-5555","package":"sudo","fixed_in":"1.0; reboot","severity":"high"},
            {"id":"CVE-2026-6666","package":"sudo","severity":"apocalyptic"},
            "not an object"
            ]}"#,
        )
        .unwrap()
    }

    #[test]
    fn feed_validation_drops_bad_items_one_by_one() {
        let f = feed();
        assert_eq!(f.items.len(), 4);
        assert_eq!(f.dropped, 5);
        assert_eq!(f.generated, "2026-10-31T00:00:00Z");
        assert!(parse_feed(b"<html>404</html>").is_err());
        assert!(parse_feed(br#"{"generated":1}"#).is_err());
        assert!(parse_feed(&vec![b' '; MAX_FEED_BYTES + 1]).is_err());
    }

    #[test]
    fn matches_running_kernel_prefixes_and_fixed_versions() {
        let installed = parse_dpkg(
            "linux-image-6.8.0-110-generic\t6.8.0-110.110\tii \nlinux-image-6.8.0-100-generic\t6.8.0-100.100\tii \nopenssl\t3.0.13-0ubuntu3.4\tii \nlsphp83\t8.3.19-1\tii \nlsphp84\t8.4.1-1\tii \n",
        );
        let k = running_kernel_package("6.8.0-110-generic");
        let m = affected(&installed, k.as_deref(), &feed());
        let got: Vec<(&str, &str)> = m.iter().map(|x| (x.advisory.id.as_str(), x.package.as_str())).collect();
        assert_eq!(got, vec![("CVE-2026-98432", "linux-image-6.8.0-110-generic"), ("CVE-2026-1111", "openssl"), ("CVE-2026-3333", "lsphp83")]);
        assert!(m[0].kernel && !m[1].kernel);
        assert_eq!(severity_of(&m), Severity::Critical);
        assert!(advice_line(&m[0]).contains("no fixed version") && advice_line(&m[0]).contains("reboot"));
        assert!(advice_line(&m[1]).contains("to 3.0.13-0ubuntu3.5"));
    }

    #[test]
    fn mitigations_come_from_the_panel_not_the_feed() {
        assert_eq!(mitigation_for("cve-2026-98432", true).map(|m| m.0), Some("amira-net-mitigations.service"));
        assert_eq!(mitigation_for("CVE-2026-98432", false), None, "only for the kernel");
        assert_eq!(mitigation_for("CVE-2026-1111", true), None);
        assert!(mitigation_unit_allowed("amira-net-mitigations.service"));
        assert!(!mitigation_unit_allowed("ssh.service"));
    }
}
