//! Which class each pending package belongs to.
//!
//! | Class | Applied | What |
//! |---|---|---|
//! | [`Class::Automatic`] | any time it is found (rate-limited by the product) | Ubuntu security pocket; LiteSpeed lsphp (same PHP line); Sury/Ubuntu PHP `phpX.Y-*` (same line); NodeSource `nodejs` (same major); OLS modules (`ols-*`); OpenSSL, nginx, Python and the rest of the security pocket |
//! | [`Class::Window`] | only inside the maintenance window | the kernel (`linux-image*`, `linux-modules*`, metas), Docker engine/containerd/runc and the Docker CLI plugins, database servers (MySQL/MariaDB/PostgreSQL/Redis/PowerDNS), non-security Ubuntu updates |
//! | [`Class::AskFirst`] | never by itself (notify only) | a new version line (PHP 8.3 → 8.4, Node.js 22 → 24, PostgreSQL 16 → 17, Docker 27 → 28), OpenLiteSpeed itself on Pro (upgraded by panel releases), `-proposed`/`-backports`, repositories Amira does not know |
//!
//! Every decision comes from the package name, the version line (upstream
//! version without epoch and Debian revision) and the repository the
//! candidate comes from — never from free text.

use serde::{Deserialize, Serialize};

use crate::apt::{Pending, Simulation};

/// Which product asks (OpenLiteSpeed is the panel's own web server on Pro).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Pro,
    Solo,
}

/// The three update classes of the design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Automatic,
    Window,
    AskFirst,
}

impl Class {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Automatic => "automatic",
            Class::Window => "window",
            Class::AskFirst => "ask_first",
        }
    }

    /// `automatic` | `window` | `ask_first`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "automatic" => Class::Automatic,
            "window" => Class::Window,
            "ask_first" => Class::AskFirst,
            _ => return None,
        })
    }

    /// Plain words for the page, the digest and MCP.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Class::Automatic => "Automatic",
            Class::Window => "Maintenance window",
            Class::AskFirst => "Ask first",
        }
    }
}

impl Class {
    /// How strict the class is (automatic < window < ask first).
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Class::Automatic => 0,
            Class::Window => 1,
            Class::AskFirst => 2,
        }
    }
}

/// A pending package with its class and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classified {
    /// The name apt takes (`libfoo:i386` for a foreign-arch package).
    pub name: String,
    pub installed: Option<String>,
    pub candidate: String,
    pub class: Class,
    /// `ubuntu_security`, `ubuntu_update`, `lsphp`, `php`, `nodejs`,
    /// `docker`, `kernel`, `database`, `openlitespeed`, `ols_module`,
    /// `nginx`, `python`, `other_repository`.
    pub family: String,
    /// Plain-language reason for the class.
    pub reason: String,
    /// A new package pulled in as a dependency (a new kernel ABI package):
    /// never named on the command line, apt installs it with its parent.
    pub new_dependency: bool,
    /// Installing it means a reboot is needed before it takes effect.
    pub needs_reboot: bool,
    pub security: bool,
    /// Where the candidate comes from (`Ubuntu noble-security`, `Docker CE noble`).
    pub origin: String,
}

/// The upstream part of a Debian version: without the epoch (`5:`) and
/// the Debian revision (`-1ubuntu0.1`).
#[must_use]
pub fn upstream(v: &str) -> &str {
    let v = v.split_once(':').map_or(v, |(_, r)| r);
    v.rsplit_once('-').map_or(v, |(u, _)| u)
}

/// The leading numeric components of the upstream version, up to `n`
/// (`8.3.37` → `[8, 3]` for n=2). Missing or non-numeric parts end it.
#[must_use]
pub fn numeric_prefix(v: &str, n: usize) -> Vec<u64> {
    let mut out = Vec::new();
    for part in upstream(v).split(['.', '+', '~']) {
        if out.len() == n {
            break;
        }
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        match digits.parse() {
            Ok(d) => out.push(d),
            Err(_) => break,
        }
        if digits.len() != part.len() {
            break;
        }
    }
    out
}

/// Same version line: the first `n` numeric parts agree (and both have them).
#[must_use]
pub fn same_line(a: &str, b: &str, n: usize) -> bool {
    let (x, y) = (numeric_prefix(a, n), numeric_prefix(b, n));
    x.len() == n && x == y
}

const KERNEL_PREFIXES: &[&str] = &[
    "linux-image", "linux-modules", "linux-headers", "linux-generic", "linux-virtual", "linux-kvm", "linux-firmware",
    "linux-signed", "linux-objects", "linux-buildinfo", "linux-tools", "linux-cloud-tools", "linux-hwe",
    "linux-oem", "linux-lowlatency", "linux-aws", "linux-azure", "linux-gcp", "linux-oracle",
];

/// A kernel (or kernel meta/firmware) package. `linux-libc-dev` (headers
/// for user programs) and `linux-base` are not.
#[must_use]
pub fn is_kernel(name: &str) -> bool {
    KERNEL_PREFIXES.iter().any(|p| name == *p || name.starts_with(&format!("{p}-")))
}

/// Kernel packages whose new version only runs after a reboot.
fn kernel_needs_reboot(name: &str) -> bool {
    !(name.starts_with("linux-headers") || name.starts_with("linux-tools") || name.starts_with("linux-cloud-tools") || name.starts_with("linux-buildinfo"))
}

const DOCKER: &[&str] = &[
    "docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "containerd.io", "docker-buildx-plugin",
    "docker-compose-plugin", "docker-model-plugin", "docker.io", "containerd", "runc",
];

/// Database and directory servers whose update restarts the service.
fn database_line(name: &str) -> Option<usize> {
    // PostgreSQL server packages carry the major in the name; PGDG's
    // versions are `16.4-1.pgdg24.04+1`, Ubuntu's `16.4-0ubuntu0.24.04.2`.
    if let Some(rest) = name.strip_prefix("postgresql-") {
        let major: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !major.is_empty() && (rest.len() == major.len() || !rest[major.len()..].starts_with("-client")) {
            return Some(1);
        }
    }
    if name.starts_with("mysql-server") || name.starts_with("mariadb-server") || name.starts_with("percona-server-server") {
        return Some(2);
    }
    if matches!(name, "redis-server" | "valkey-server" | "pdns-server" | "mongodb-org-server") || name.starts_with("pdns-backend-") {
        return Some(1);
    }
    None
}

fn origin_text(p: &Pending) -> String {
    let mut v: Vec<String> = p
        .sources
        .iter()
        .map(|s| {
            let label = if s.label.is_empty() { "unknown" } else { s.label.as_str() };
            format!("{label} {}", s.archive)
        })
        .collect();
    v.dedup();
    if v.is_empty() {
        "unknown".to_owned()
    } else {
        v.join(", ")
    }
}

fn line_change(p: &Pending, n: usize) -> bool {
    p.installed.as_deref().is_some_and(|i| !same_line(i, &p.candidate, n))
}

fn unknown_line(p: &Pending, n: usize) -> bool {
    numeric_prefix(&p.candidate, n).len() < n
}

/// `phpX.Y-…` (or exactly `phpX.Y`).
fn php_line_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("php") else { return false };
    let mut parts = rest.splitn(2, '-');
    let ver = parts.next().unwrap_or("");
    let mut nums = ver.split('.');
    matches!((nums.next(), nums.next(), nums.next()), (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty() && a.chars().all(|c| c.is_ascii_digit()) && b.chars().all(|c| c.is_ascii_digit()))
}

fn from_sury(p: &Pending) -> bool {
    p.candidate.contains("deb.sury.org")
        || p.sources.iter().any(|s| s.label.contains("ondrej") || s.label.to_ascii_lowercase().contains("ppa for php"))
}

/// The PostgreSQL project's own repository (apt.postgresql.org), which the
/// installer adds. Its Release label is not always readable from apt's
/// output, so the suite (`noble-pgdg`) or the version (`…pgdg24.04+1`) decides.
fn from_pgdg(p: &Pending) -> bool {
    p.candidate.contains(".pgdg") || p.sources.iter().any(|s| s.archive.ends_with("-pgdg"))
}

/// What a PostgreSQL server update pulls with it from that repository: the
/// client of the same major, the shared wrappers and the client library.
/// (PostGIS and its geo libraries are not here: they change version lines.)
fn pgdg_companion(name: &str) -> bool {
    if matches!(name, "postgresql-common" | "postgresql-client-common" | "libpq5" | "libpq-dev" | "libecpg6" | "libecpg-dev" | "libecpg-compat3" | "libpgtypes3") {
        return true;
    }
    name.strip_prefix("postgresql-client-").is_some_and(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
}

fn from_litespeed(p: &Pending) -> bool {
    p.sources.iter().any(|s| s.label.to_ascii_lowercase().contains("litespeed")) || p.name.starts_with("lsphp") || p.name.starts_with("ols-")
}

fn proposed_or_backports(p: &Pending) -> bool {
    !p.sources.is_empty() && p.sources.iter().all(|s| s.archive.ends_with("-proposed") || s.archive.ends_with("-backports"))
}

struct Verdict {
    class: Class,
    family: &'static str,
    reason: String,
    needs_reboot: bool,
}

fn v(class: Class, family: &'static str, reason: impl Into<String>) -> Verdict {
    Verdict { class, family, reason: reason.into(), needs_reboot: false }
}

fn decide(p: &Pending, product: Product) -> Verdict {
    let name = p.name.as_str();
    let security = p.from_security_pocket();
    if proposed_or_backports(p) {
        return v(Class::AskFirst, "other_repository", "Comes from Ubuntu's -proposed/-backports pocket (not a regular update)");
    }
    if is_kernel(name) {
        let mut out = v(
            Class::Window,
            "kernel",
            if security { "Kernel security update: installed in the maintenance window, takes effect after a reboot" } else { "Kernel update: installed in the maintenance window, takes effect after a reboot" },
        );
        out.needs_reboot = kernel_needs_reboot(name);
        return out;
    }
    if DOCKER.contains(&name) {
        if name == "docker-ce" || name == "docker-ce-cli" || name == "docker.io" {
            if line_change(p, 1) {
                return v(Class::AskFirst, "docker", "New Docker major version: check the release notes first");
            }
        }
        return v(Class::Window, "docker", "Docker engine update: restarts the containers, maintenance window only");
    }
    if let Some(n) = database_line(name) {
        if line_change(p, n) || unknown_line(p, n) && p.installed.is_some() {
            return v(Class::AskFirst, "database", "New database server version line: plan the upgrade first");
        }
        return v(Class::Window, "database", "Database server update: restarts the database, maintenance window only");
    }
    if from_pgdg(p) && pgdg_companion(name) {
        // Without this the server's security release waits for ever: the
        // server is "window", but it cannot be installed without these.
        if name.starts_with("postgresql-client-") && name != "postgresql-client-common" && (line_change(p, 1) || unknown_line(p, 1) && p.installed.is_some()) {
            return v(Class::AskFirst, "database", "New PostgreSQL client version line: plan the upgrade first");
        }
        return v(Class::Window, "database", "PostgreSQL client and library update from the PostgreSQL repository: installed with the server in the maintenance window");
    }
    if name == "openlitespeed" {
        return match product {
            Product::Pro => v(Class::AskFirst, "openlitespeed", "OpenLiteSpeed itself is upgraded by Amira Pro releases"),
            Product::Solo => v(Class::AskFirst, "openlitespeed", "OpenLiteSpeed is not managed by Amira Solo"),
        };
    }
    if name.starts_with("ols-") && from_litespeed(p) {
        return v(Class::Automatic, "ols_module", "OpenLiteSpeed module update: graceful reload");
    }
    if name.starts_with("lsphp") {
        if line_change(p, 2) || unknown_line(p, 2) {
            return v(Class::AskFirst, "lsphp", "New PHP version line: test the sites first");
        }
        return v(Class::Automatic, "lsphp", "PHP patch release (same version line) from LiteSpeed: graceful reload");
    }
    if php_line_name(name) {
        if line_change(p, 2) || unknown_line(p, 2) {
            return v(Class::AskFirst, "php", "New PHP version line: test the sites first");
        }
        if from_sury(p) || security {
            return v(Class::Automatic, "php", "PHP patch release (same version line): PHP-FPM reloads");
        }
        if p.from_ubuntu() {
            return v(Class::Window, "php", "PHP bug-fix update from Ubuntu: maintenance window");
        }
        return v(Class::AskFirst, "other_repository", "PHP from a repository Amira does not know");
    }
    if from_sury(p) {
        // php-common, php-pear… from the PPA: no version line in the name.
        return v(Class::Automatic, "php", "PHP support package from the PHP repository");
    }
    if name == "nodejs" {
        if line_change(p, 1) || unknown_line(p, 1) {
            return v(Class::AskFirst, "nodejs", "New Node.js major version: test the apps first");
        }
        return v(Class::Automatic, "nodejs", "Node.js patch release of the installed major version");
    }
    if p.from_ubuntu() {
        let family = if name.starts_with("python3") || name.starts_with("libpython3") {
            "python"
        } else if name == "nginx" || name.starts_with("nginx-") || name.starts_with("libnginx-mod-") {
            "nginx"
        } else {
            "ubuntu_security"
        };
        if security {
            return v(Class::Automatic, family, "Ubuntu security update");
        }
        return v(Class::Window, if family == "ubuntu_security" { "ubuntu_update" } else { family }, "Ubuntu bug-fix update (not security): maintenance window");
    }
    if name == "nginx" || name.starts_with("nginx-") {
        // nginx.org's repository: patch releases of the same line.
        if line_change(p, 2) || unknown_line(p, 2) {
            return v(Class::AskFirst, "nginx", "New nginx version line");
        }
        return v(Class::Automatic, "nginx", "nginx patch release (same version line): graceful reload");
    }
    v(Class::AskFirst, "other_repository", "From a repository Amira does not know: review first")
}

/// Classify one pending package.
#[must_use]
pub fn classify(p: &Pending, product: Product) -> Classified {
    let d = decide(p, product);
    Classified {
        name: p.apt_name(),
        installed: p.installed.clone(),
        candidate: p.candidate.clone(),
        class: d.class,
        family: d.family.to_owned(),
        reason: d.reason,
        new_dependency: p.installed.is_none(),
        needs_reboot: d.needs_reboot,
        security: p.from_security_pocket(),
        origin: origin_text(p),
    }
}

/// Classify every install of a simulation.
#[must_use]
pub fn classify_all(installs: &[Pending], product: Product) -> Vec<Classified> {
    installs.iter().map(|p| classify(p, product)).collect()
}

/// The names to put on the command line for one class: existing packages
/// only (new dependencies come with their parent).
#[must_use]
pub fn names_for(items: &[Classified], class: Class) -> Vec<String> {
    items.iter().filter(|c| c.class == class && !c.new_dependency).map(|c| c.name.clone()).collect()
}

/// Counts per class (new dependencies not counted).
#[must_use]
pub fn counts(items: &[Classified]) -> (usize, usize, usize) {
    let n = |k| items.iter().filter(|c| c.class == k && !c.new_dependency).count();
    (n(Class::Automatic), n(Class::Window), n(Class::AskFirst))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apt::{parse_simulation, Source};

    fn pkg(name: &str, old: Option<&str>, new: &str, src: &[(&str, &str, &str)]) -> Pending {
        Pending {
            name: name.into(),
            arch_qualifier: None,
            installed: old.map(Into::into),
            candidate: new.into(),
            sources: src.iter().map(|(l, r, a)| Source { label: (*l).into(), release: (*r).into(), archive: (*a).into() }).collect(),
        }
    }
    const SEC: &[(&str, &str, &str)] = &[("Ubuntu", "24.04", "noble-updates"), ("Ubuntu", "24.04", "noble-security")];
    const UPD: &[(&str, &str, &str)] = &[("Ubuntu", "24.04", "noble-updates")];
    const LS: &[(&str, &str, &str)] = &[("LiteSpeed Technologies", "", "noble")];
    const SURY: &[(&str, &str, &str)] = &[("LP-PPA-ondrej-php", "24.04", "noble")];
    const DOCK: &[(&str, &str, &str)] = &[("Docker CE", "", "noble")];
    const NODE: &[(&str, &str, &str)] = &[(". nodistro", "nodistro", "nodistro")];

    fn class(p: &Pending) -> Class {
        classify(p, Product::Pro).class
    }

    #[test]
    fn version_helpers() {
        assert_eq!(upstream("5:27.4.0-1~ubuntu.24.04~noble"), "27.4.0");
        assert_eq!(upstream("8.3.37-1+ubuntu24.04.1+deb.sury.org+1"), "8.3.37");
        assert_eq!(upstream("2:96+ubuntu24.04.1+deb.sury.org+1"), "96+ubuntu24.04.1+deb.sury.org+1");
        assert_eq!(upstream("1.0"), "1.0");
        assert_eq!(numeric_prefix("8.3.37-1+noble", 2), [8, 3]);
        assert_eq!(numeric_prefix("22.23.4-1nodesource1", 1), [22]);
        // A letter ends the numeric part.
        assert_eq!(numeric_prefix("2025b-0ubuntu0.24.04.1", 2), [2025]);
        assert_eq!(numeric_prefix("abc", 2), Vec::<u64>::new());
        assert!(same_line("8.3.36-1+noble", "8.3.37-1+noble", 2));
        assert!(!same_line("8.3.36-1", "8.4.1-1", 2));
        assert!(same_line("16.4-1.pgdg24.04+1", "16.6-0ubuntu0.24.04.1", 1));
        assert!(!same_line("8.0.45-0ubuntu0.24.04.1", "8.4.3-0ubuntu1", 2));
    }

    #[test]
    fn ubuntu_security_is_automatic_and_updates_wait_for_the_window() {
        let ssl = pkg("libssl3t64", Some("3.0.13-0ubuntu3.4"), "3.0.13-0ubuntu3.5", SEC);
        let c = classify(&ssl, Product::Pro);
        assert_eq!((c.class, c.family.as_str(), c.security), (Class::Automatic, "ubuntu_security", true));
        let tz = pkg("tzdata", Some("2024a-0ubuntu0.24.04.1"), "2025b-0ubuntu0.24.04.1", UPD);
        let c = classify(&tz, Product::Pro);
        assert_eq!((c.class, c.family.as_str()), (Class::Window, "ubuntu_update"));
        // Ubuntu Pro (ESM) security pockets count as security too.
        let esm = pkg("libxml2", Some("2.9.14+dfsg-1.3ubuntu3"), "2.9.14+dfsg-1.3ubuntu3.1+esm1", &[("UbuntuESMApps", "24.04", "noble-apps-security")]);
        assert_eq!(class(&esm), Class::Automatic);
    }

    #[test]
    fn python_and_nginx_from_ubuntu_security() {
        let py = pkg("python3.12", Some("3.12.3-1ubuntu0.8"), "3.12.3-1ubuntu0.9", SEC);
        let c = classify(&py, Product::Solo);
        assert_eq!((c.class, c.family.as_str()), (Class::Automatic, "python"));
        let ng = pkg("nginx", Some("1.24.0-2ubuntu7.4"), "1.24.0-2ubuntu7.5", SEC);
        assert_eq!(classify(&ng, Product::Solo).family, "nginx");
        assert_eq!(class(&ng), Class::Automatic);
        let ng_upd = pkg("nginx-common", Some("1.24.0-2ubuntu7.4"), "1.24.0-2ubuntu7.5", UPD);
        assert_eq!(class(&ng_upd), Class::Window);
    }

    #[test]
    fn kernel_waits_for_the_window_and_needs_a_reboot() {
        let meta = pkg("linux-image-generic", Some("6.8.0-147.147"), "6.8.0-149.149", SEC);
        let c = classify(&meta, Product::Pro);
        assert_eq!((c.class, c.needs_reboot, c.family.as_str()), (Class::Window, true, "kernel"));
        let new = pkg("linux-image-6.8.0-149-generic", None, "6.8.0-149.149", SEC);
        let c = classify(&new, Product::Pro);
        assert!(c.new_dependency && c.needs_reboot && c.class == Class::Window);
        let headers = pkg("linux-headers-generic", Some("6.8.0-147.147"), "6.8.0-149.149", SEC);
        assert!(!classify(&headers, Product::Pro).needs_reboot);
        // Not kernels.
        assert!(!is_kernel("linux-libc-dev"));
        assert!(!is_kernel("linux-base"));
        assert!(!is_kernel("linuxlogo"));
        assert!(is_kernel("linux-firmware"));
        assert!(is_kernel("linux-modules-extra-6.8.0-149-generic"));
    }

    #[test]
    fn docker_engine_is_window_and_a_new_major_asks_first() {
        let d = pkg("docker-ce", Some("5:27.3.1-1~ubuntu.24.04~noble"), "5:27.4.0-1~ubuntu.24.04~noble", DOCK);
        assert_eq!(class(&d), Class::Window);
        let major = pkg("docker-ce", Some("5:27.5.1-1~ubuntu.24.04~noble"), "5:28.0.0-1~ubuntu.24.04~noble", DOCK);
        assert_eq!(class(&major), Class::AskFirst);
        let c = pkg("containerd.io", Some("1.7.22-1"), "1.7.24-1", DOCK);
        assert_eq!(class(&c), Class::Window);
        // Ubuntu's own runc/containerd security updates restart containers too.
        let runc = pkg("runc", Some("1.1.12-0ubuntu3.1"), "1.1.12-0ubuntu3.2", SEC);
        assert_eq!(class(&runc), Class::Window);
    }

    #[test]
    fn database_servers() {
        let my = pkg("mysql-server-8.0", Some("8.0.45-0ubuntu0.24.04.1"), "8.0.46-0ubuntu0.24.04.1", SEC);
        assert_eq!(classify(&my, Product::Pro).family, "database");
        assert_eq!(class(&my), Class::Window);
        let my84 = pkg("mysql-server-core-8.0", Some("8.0.45-0ubuntu0.24.04.1"), "8.4.3-0ubuntu1", SEC);
        assert_eq!(class(&my84), Class::AskFirst);
        let pg = pkg("postgresql-16", Some("16.4-0ubuntu0.24.04.2"), "16.6-0ubuntu0.24.04.1", SEC);
        assert_eq!(class(&pg), Class::Window);
        let pgdg = pkg("postgresql-16", Some("16.4-1.pgdg24.04+1"), "16.6-1.pgdg24.04+1", &[("PostgreSQL for Debian/Ubuntu repository", "", "noble-pgdg")]);
        assert_eq!(class(&pgdg), Class::Window);
        // PGDG's server release comes with its client, wrappers and library:
        // all of them must be installable in the window, or the server waits.
        const PGDG: &[(&str, &str, &str)] = &[("", "", "noble-pgdg")];
        for (name, old, new) in [
            ("postgresql-client-16", "16.15-1.pgdg24.04+2", "16.16-1.pgdg24.04+1"),
            ("postgresql-common", "293.pgdg24.04+1", "295.pgdg24.04+1"),
            ("postgresql-client-common", "293.pgdg24.04+1", "295.pgdg24.04+1"),
            ("libpq5", "18.6-1.pgdg24.04+2", "18.7-1.pgdg24.04+2"),
            ("libpq-dev", "18.6-1.pgdg24.04+2", "18.7-1.pgdg24.04+2"),
        ] {
            let c = classify(&pkg(name, Some(old), new, PGDG), Product::Pro);
            assert_eq!((c.class, c.family.as_str()), (Class::Window, "database"), "{name}");
        }
        // PostGIS' geo libraries from the same repository still ask first.
        let gdal = pkg("gdal-data", Some("3.13.2+dfsg-1.pgdg24.04+1"), "3.13.3+dfsg-2.pgdg24.04+1", PGDG);
        assert_eq!(class(&gdal), Class::AskFirst);
        // Client packages are not the server (PostGIS for a server line is).
        let client = pkg("postgresql-client-16", Some("16.4-0ubuntu0.24.04.2"), "16.6-0ubuntu0.24.04.1", SEC);
        assert_eq!(class(&client), Class::Automatic);
        let redis = pkg("redis-server", Some("5:7.0.15-1ubuntu0.24.04.1"), "5:7.0.15-1ubuntu0.24.04.2", SEC);
        assert_eq!(class(&redis), Class::Window);
        let pdns = pkg("pdns-backend-mysql", Some("4.8.3-4build3"), "4.8.3-4ubuntu0.1", SEC);
        assert_eq!(class(&pdns), Class::Window);
    }

    #[test]
    fn litespeed_php_same_line_is_automatic() {
        let l = pkg("lsphp83", Some("8.3.36-1+noble"), "8.3.37-1+noble", LS);
        let c = classify(&l, Product::Pro);
        assert_eq!((c.class, c.family.as_str()), (Class::Automatic, "lsphp"));
        let l2 = pkg("lsphp83-common", Some("8.3.36-1+noble"), "8.3.37-1+noble", LS);
        assert_eq!(class(&l2), Class::Automatic);
        // The repository relabelled a package to a new line (never expected).
        let jump = pkg("lsphp83", Some("8.3.36-1+noble"), "8.4.1-1+noble", LS);
        assert_eq!(class(&jump), Class::AskFirst);
        let ols = pkg("openlitespeed", Some("1.8.3-1"), "1.8.4-1", LS);
        assert_eq!(class(&ols), Class::AskFirst);
        let module = pkg("ols-modsecurity", Some("1.9.3-1+noble"), "1.9.4-1+noble", LS);
        assert_eq!(class(&module), Class::Automatic);
    }

    #[test]
    fn sury_php() {
        let fpm = pkg("php8.3-fpm", Some("8.3.36-1+ubuntu24.04.1+deb.sury.org+1"), "8.3.37-1+ubuntu24.04.1+deb.sury.org+1", SURY);
        let c = classify(&fpm, Product::Solo);
        assert_eq!((c.class, c.family.as_str()), (Class::Automatic, "php"));
        let common = pkg("php-common", Some("2:94+ubuntu24.04.1+deb.sury.org+1"), "2:96+ubuntu24.04.1+deb.sury.org+1", SURY);
        assert_eq!(classify(&common, Product::Solo).class, Class::Automatic);
        let lib = pkg("libpcre2-8-0", Some("10.42-4+ubuntu24.04.1+deb.sury.org+1"), "10.45-1+ubuntu24.04.1+deb.sury.org+1", SURY);
        assert_eq!(classify(&lib, Product::Solo).class, Class::Automatic);
        // Ubuntu's own php8.3 security update.
        let ub = pkg("php8.3-cli", Some("8.3.6-0ubuntu0.24.04.3"), "8.3.6-0ubuntu0.24.04.4", SEC);
        assert_eq!(class(&ub), Class::Automatic);
        let ub_fix = pkg("php8.3-cli", Some("8.3.6-0ubuntu0.24.04.3"), "8.3.6-0ubuntu0.24.04.4", UPD);
        assert_eq!(class(&ub_fix), Class::Window);
        assert!(php_line_name("php8.3"));
        assert!(php_line_name("php8.3-fpm"));
        assert!(!php_line_name("php-common"));
        assert!(!php_line_name("phpmyadmin"));
        assert!(!php_line_name("php8-fpm"));
    }

    #[test]
    fn nodejs_patch_vs_major() {
        let n = pkg("nodejs", Some("22.23.3-1nodesource1"), "22.23.4-1nodesource1", NODE);
        assert_eq!(class(&n), Class::Automatic);
        let major = pkg("nodejs", Some("22.23.4-1nodesource1"), "24.11.0-1nodesource1", NODE);
        assert_eq!(class(&major), Class::AskFirst);
    }

    #[test]
    fn unknown_repositories_and_proposed_ask_first() {
        let cf = pkg("cloudflared", Some("2025.10.0"), "2025.11.1", &[("cloudflared", "", "any")]);
        let c = classify(&cf, Product::Pro);
        assert_eq!((c.class, c.family.as_str()), (Class::AskFirst, "other_repository"));
        let prop = pkg("bash", Some("5.2.21-2ubuntu4"), "5.2.21-2ubuntu5", &[("Ubuntu", "24.04", "noble-proposed")]);
        assert_eq!(class(&prop), Class::AskFirst);
        let local = pkg("thing", Some("1.0"), "1.1", &[("", "", "localhost")]);
        assert_eq!(class(&local), Class::AskFirst);
        let none = pkg("thing", Some("1.0"), "1.1", &[]);
        assert_eq!(class(&none), Class::AskFirst);
    }

    #[test]
    fn names_for_a_class_skip_new_dependencies() {
        let sim = parse_simulation(
            "Inst linux-image-6.8.0-149-generic (6.8.0-149.149 Ubuntu:24.04/noble-security [amd64])\n\
             Inst linux-image-generic [6.8.0-147.147] (6.8.0-149.149 Ubuntu:24.04/noble-security [amd64])\n\
             Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])\n\
             Inst libfoo1:i386 [1.0-1] (1.0-2 Ubuntu:24.04/noble-security [i386])",
        );
        let all = classify_all(&sim.installs, Product::Solo);
        assert_eq!(names_for(&all, Class::Window), ["linux-image-generic"]);
        assert_eq!(names_for(&all, Class::Automatic), ["libssl3t64", "libfoo1:i386"]);
        assert_eq!(counts(&all), (2, 1, 0));
        assert_eq!(all[2].origin, "Ubuntu noble-security");
    }

    #[test]
    fn class_strings_round_trip() {
        for c in [Class::Automatic, Class::Window, Class::AskFirst] {
            assert_eq!(Class::parse(c.as_str()), Some(c));
            assert_eq!(serde_json::to_value(c).unwrap(), serde_json::json!(c.as_str()));
        }
        assert_eq!(Class::parse("all"), None);
    }
}

/// What upgrading `name` ALONE would also upgrade from a stricter class.
/// `sim` is `apt-get -s --only-upgrade --no-remove install <name>`; `items`
/// is the check's classification. Packages apt would newly install (a new
/// dependency) are fine; an existing package that is not pending in the
/// check counts as ask first. Example: ols-modsecurity 1.9.4-3 requires
/// openlitespeed (= 1.9.4-3), and openlitespeed's own postinst runs
/// `systemctl restart lsws`: the module must
/// wait with the web server.
#[must_use]
pub fn stricter_dependencies(sim: &Simulation, name: &str, class: Class, items: &[Classified]) -> Vec<(String, Class)> {
    let base = |n: &str| n.split(':').next().unwrap_or(n).to_owned();
    let me = base(name);
    let mut out = Vec::new();
    for p in &sim.installs {
        if p.name == me || p.installed.is_none() {
            continue;
        }
        let theirs = items
            .iter()
            .find(|c| base(&c.name) == p.name)
            .map_or(Class::AskFirst, |c| c.class);
        if theirs.rank() > class.rank() && !out.iter().any(|(n, _): &(String, Class)| n == &p.name) {
            out.push((p.name.clone(), theirs));
        }
    }
    out
}

#[cfg(test)]
mod dependency_tests {
    use super::*;
    use crate::apt::parse_simulation;

    fn item(name: &str, class: Class) -> Classified {
        Classified {
            name: name.into(),
            installed: Some("1".into()),
            candidate: "2".into(),
            class,
            family: String::new(),
            reason: String::new(),
            new_dependency: false,
            needs_reboot: false,
            security: false,
            origin: String::new(),
        }
    }

    #[test]
    fn module_that_drags_the_web_server_is_held() {
        let sim = parse_simulation(
            "Inst openlitespeed [1.9.4-1+noble] (1.9.4-3+noble LiteSpeed:noble [amd64])\n\
             Inst ols-modsecurity [1.9.4-1+noble] (1.9.4-3+noble LiteSpeed:noble [amd64])\n\
             Conf openlitespeed (1.9.4-3+noble LiteSpeed:noble [amd64])\n",
        );
        let items = vec![item("ols-modsecurity", Class::Automatic), item("openlitespeed", Class::AskFirst)];
        assert_eq!(
            stricter_dependencies(&sim, "ols-modsecurity", Class::Automatic, &items),
            vec![("openlitespeed".to_owned(), Class::AskFirst)]
        );
    }

    #[test]
    fn same_class_and_new_packages_are_fine() {
        let sim = parse_simulation(
            "Inst libssl3t64 [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-security [amd64])\n\
             Inst openssl [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-security [amd64])\n\
             Inst libnew1 (1.0-1 Ubuntu:24.04/noble-security [amd64])\n",
        );
        let items = vec![item("openssl", Class::Automatic), item("libssl3t64", Class::Automatic)];
        assert!(stricter_dependencies(&sim, "openssl", Class::Automatic, &items).is_empty());
    }

    #[test]
    fn unknown_existing_package_counts_as_ask_first() {
        let sim = parse_simulation(
            "Inst foo [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst bar [1] (2 Ubuntu:24.04/noble-updates [amd64])\n",
        );
        let items = vec![item("foo", Class::Automatic)];
        assert_eq!(stricter_dependencies(&sim, "foo", Class::Automatic, &items), vec![("bar".to_owned(), Class::AskFirst)]);
    }
}
