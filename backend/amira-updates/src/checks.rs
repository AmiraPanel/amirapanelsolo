//! Before/after checks around every update run.
//!
//! The products take a [`Snapshot`] before and after: the HTTP status of
//! every active site (`curl --resolve <domain>:443:127.0.0.1`, no
//! redirects followed), the number of running containers, the failed
//! systemd units, the panel's health and the local mail ports. [`compare`]
//! lists what got worse; anything there means "roll back what can be
//! rolled back and alert".

use serde::{Deserialize, Serialize};

/// One site's answer (`code` 0 = no answer / timeout / TLS failure).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteStatus {
    pub domain: String,
    pub code: u16,
}

/// A local port and whether it accepted a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortStatus {
    pub port: u16,
    pub open: bool,
}

/// What the server looked like at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub sites: Vec<SiteStatus>,
    /// `None` = Docker is not installed / could not be asked.
    pub containers_running: Option<u32>,
    pub failed_units: Vec<String>,
    pub panel_ok: bool,
    #[serde(default)]
    pub mail_ports: Vec<PortStatus>,
}

/// A site answers well enough: any HTTP status below 500 (a 403 or a
/// redirect is the site's own business), not "no answer".
#[must_use]
pub fn site_ok(code: u16) -> bool {
    (100..500).contains(&code)
}

/// One thing that got worse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Regression {
    /// `site`, `containers`, `unit`, `panel`, `mail_port`.
    pub kind: String,
    pub detail: String,
}

fn code_text(code: u16) -> String {
    if code == 0 {
        "no answer".to_owned()
    } else {
        format!("HTTP {code}")
    }
}

/// Everything that was fine before and is not after.
#[must_use]
pub fn compare(before: &Snapshot, after: &Snapshot) -> Vec<Regression> {
    let mut out = Vec::new();
    for b in &before.sites {
        if !site_ok(b.code) {
            continue;
        }
        if let Some(a) = after.sites.iter().find(|a| a.domain == b.domain) {
            if !site_ok(a.code) {
                out.push(Regression {
                    kind: "site".into(),
                    detail: format!("{}: {} before, {} after", b.domain, code_text(b.code), code_text(a.code)),
                });
            }
        }
    }
    if let (Some(b), Some(a)) = (before.containers_running, after.containers_running) {
        if a < b {
            out.push(Regression { kind: "containers".into(), detail: format!("{b} containers were running, now {a}") });
        }
    } else if before.containers_running.is_some_and(|b| b > 0) && after.containers_running.is_none() {
        out.push(Regression { kind: "containers".into(), detail: "Docker does not answer any more".into() });
    }
    for u in &after.failed_units {
        if !before.failed_units.contains(u) {
            out.push(Regression { kind: "unit".into(), detail: format!("{u} failed") });
        }
    }
    if before.panel_ok && !after.panel_ok {
        out.push(Regression { kind: "panel".into(), detail: "The panel's health check fails".into() });
    }
    for b in &before.mail_ports {
        if b.open && after.mail_ports.iter().any(|a| a.port == b.port && !a.open) {
            out.push(Regression { kind: "mail_port".into(), detail: format!("Mail port {} no longer accepts connections", b.port) });
        }
    }
    out
}

/// One line for the history ("40 sites OK, 3 containers, no failed units").
#[must_use]
pub fn describe(s: &Snapshot) -> String {
    let ok = s.sites.iter().filter(|x| site_ok(x.code)).count();
    let mut parts = vec![if s.sites.is_empty() {
        "no active sites".to_owned()
    } else {
        format!("{ok} of {} sites answer", s.sites.len())
    }];
    if let Some(c) = s.containers_running {
        parts.push(format!("{c} containers running"));
    }
    parts.push(if s.failed_units.is_empty() { "no failed services".to_owned() } else { format!("failed: {}", s.failed_units.join(", ")) });
    parts.push(if s.panel_ok { "panel OK".to_owned() } else { "panel check failed".to_owned() });
    parts.join(", ")
}

/// Parse the helper's `probe` output (`containers_running=N`,
/// `failed_unit=<name>`, `reboot_required=0|1`, `reboot_pkg=<name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub containers_running: Option<u32>,
    pub failed_units: Vec<String>,
    pub reboot_required: bool,
    pub reboot_packages: Vec<String>,
}

fn valid_unit(u: &str) -> bool {
    !u.is_empty() && u.len() <= 200 && u.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-\\".contains(c))
}

#[must_use]
pub fn parse_probe(out: &str) -> Probe {
    let mut p = Probe::default();
    for line in out.lines().take(2000) {
        let Some((k, v)) = line.trim().split_once('=') else { continue };
        match k {
            "containers_running" => p.containers_running = v.parse().ok(),
            "failed_unit" if valid_unit(v) && p.failed_units.len() < 100 => {
                if !p.failed_units.iter().any(|u| u == v) {
                    p.failed_units.push(v.to_owned());
                }
            }
            "reboot_required" => p.reboot_required = v == "1",
            "reboot_pkg" if crate::valid_package(v) && p.reboot_packages.len() < 200 => p.reboot_packages.push(v.to_owned()),
            _ => {}
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(sites: &[(&str, u16)], containers: Option<u32>, failed: &[&str], panel: bool) -> Snapshot {
        Snapshot {
            sites: sites.iter().map(|(d, c)| SiteStatus { domain: (*d).into(), code: *c }).collect(),
            containers_running: containers,
            failed_units: failed.iter().map(|s| (*s).into()).collect(),
            panel_ok: panel,
            mail_ports: vec![PortStatus { port: 25, open: true }, PortStatus { port: 993, open: true }],
        }
    }

    #[test]
    fn nothing_changed() {
        let s = snap(&[("a.com", 200), ("b.com", 301), ("c.com", 403)], Some(3), &[], true);
        assert!(compare(&s, &s).is_empty());
    }

    #[test]
    fn a_site_that_breaks_is_a_regression_one_already_broken_is_not() {
        let b = snap(&[("a.com", 200), ("b.com", 502), ("c.com", 0)], Some(3), &[], true);
        let a = snap(&[("a.com", 503), ("b.com", 502), ("c.com", 0)], Some(3), &[], true);
        let r = compare(&b, &a);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "site");
        assert_eq!(r[0].detail, "a.com: HTTP 200 before, HTTP 503 after");
        let a2 = snap(&[("a.com", 0)], Some(3), &[], true);
        assert_eq!(compare(&b, &a2)[0].detail, "a.com: HTTP 200 before, no answer after");
    }

    #[test]
    fn containers_units_panel_mail() {
        let b = snap(&[], Some(5), &["old.service"], true);
        let mut a = snap(&[], Some(4), &["old.service", "mysql.service"], false);
        a.mail_ports[1].open = false;
        let kinds: Vec<String> = compare(&b, &a).into_iter().map(|r| r.kind).collect();
        assert_eq!(kinds, ["containers", "unit", "panel", "mail_port"]);
        let gone = snap(&[], None, &["old.service"], true);
        assert_eq!(compare(&b, &gone)[0].detail, "Docker does not answer any more");
        // More containers after (one was restarting before) is fine.
        assert!(compare(&b, &snap(&[], Some(6), &["old.service"], true)).is_empty());
    }

    #[test]
    fn site_codes() {
        assert!(site_ok(200) && site_ok(301) && site_ok(404));
        assert!(!site_ok(0) && !site_ok(500) && !site_ok(503));
    }

    #[test]
    fn describe_line() {
        let s = snap(&[("a.com", 200), ("b.com", 500)], Some(2), &[], true);
        assert_eq!(describe(&s), "1 of 2 sites answer, 2 containers running, no failed services, panel OK");
    }

    #[test]
    fn probe_output() {
        let p = parse_probe(
            "containers_running=7\nfailed_unit=mysql.service\nfailed_unit=mysql.service\nfailed_unit=bad unit;rm\n\
             reboot_required=1\nreboot_pkg=linux-image-6.8.0-149-generic\nreboot_pkg=BAD\nnoise\n",
        );
        assert_eq!(p.containers_running, Some(7));
        assert_eq!(p.failed_units, ["mysql.service"]);
        assert!(p.reboot_required);
        assert_eq!(p.reboot_packages, ["linux-image-6.8.0-149-generic"]);
        let none = parse_probe("containers_running=none\nreboot_required=0\n");
        assert_eq!(none.containers_running, None);
        assert!(!none.reboot_required);
    }
}
