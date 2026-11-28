//! Reading apt's output.
//!
//! - [`parse_simulation`]: `LC_ALL=C apt-get -s -q dist-upgrade`. Every
//!   `Inst` line is one package apt would install now, with the installed
//!   version (`[old]`, absent for a new dependency such as the next kernel's
//!   `linux-image-6.8.0-149-generic`) and the candidate plus its sources
//!   (`Label:Version/Archive`, e.g. `Ubuntu:24.04/noble-security`). `Remv`
//!   lines are packages the upgrade would remove (the helper never removes:
//!   it runs `--no-remove`). Ubuntu's phased updates are already left out
//!   here (apt holds them back), which is what we want.
//! - [`parse_apt_list`]: `apt list --upgradable` (`name/suite[,suite] new
//!   arch [upgradable from: old]`): everything with a newer candidate,
//!   phased or not; the difference to the simulation is shown as "held back".
//!
//! Lines that do not have the expected shape, or carry a package name or
//! version dpkg would not accept, are skipped (never guessed at).

use serde::{Deserialize, Serialize};

use crate::{valid_package, valid_version};

/// One repository a candidate version comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// Release file `Label` (`Ubuntu`, `Docker CE`, `PPA for PHP`…); may be empty.
    pub label: String,
    /// Release file `Version` (`24.04`); may be empty.
    pub release: String,
    /// Archive / suite (`noble-security`, `noble`, `nodistro`).
    pub archive: String,
}

/// One package `apt-get -s dist-upgrade` would install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub name: String,
    /// Multi-arch qualifier from the line (`i386` for `libfoo:i386`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch_qualifier: Option<String>,
    /// Installed version; `None` = a new package pulled in as a dependency.
    pub installed: Option<String>,
    pub candidate: String,
    pub sources: Vec<Source>,
}

impl Pending {
    /// The name as apt takes it on the command line (`libfoo:i386`).
    #[must_use]
    pub fn apt_name(&self) -> String {
        match &self.arch_qualifier {
            Some(a) => format!("{}:{a}", self.name),
            None => self.name.clone(),
        }
    }

    /// Whether any source is a security pocket (`noble-security`, Ubuntu
    /// Pro's `noble-apps-security` / `noble-infra-security`).
    #[must_use]
    pub fn from_security_pocket(&self) -> bool {
        self.sources.iter().any(|s| s.archive.ends_with("-security"))
    }

    /// Whether every source is Ubuntu's own archive (Label `Ubuntu…`).
    #[must_use]
    pub fn from_ubuntu(&self) -> bool {
        !self.sources.is_empty() && self.sources.iter().all(|s| s.label.starts_with("Ubuntu"))
    }
}

/// What the simulation says: installs and removals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Simulation {
    pub installs: Vec<Pending>,
    /// Packages the full upgrade would remove (shown, never removed).
    pub removals: Vec<String>,
}

/// Most lines read (a box with thousands of upgrades is still bounded).
pub const MAX_LINES: usize = 5000;

fn valid_arch(a: &str) -> bool {
    !a.is_empty() && a.len() <= 16 && a.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// `name` or `name:arch` → (name, arch) when valid.
fn split_name(raw: &str) -> Option<(String, Option<String>)> {
    match raw.split_once(':') {
        Some((n, a)) if valid_package(n) && valid_arch(a) => Some((n.to_owned(), Some(a.to_owned()))),
        Some(_) => None,
        None if valid_package(raw) => Some((raw.to_owned(), None)),
        None => None,
    }
}

/// `Ubuntu:24.04/noble-security`, `Docker CE:noble`, `24.04/noble`,
/// `noble`, `localhost` → a [`Source`].
fn parse_source(raw: &str) -> Option<Source> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 200 {
        return None;
    }
    // The label is everything before the LAST ':' that precedes the
    // version/archive part (labels may contain spaces, never '/').
    let (label, rest) = match raw.rsplit_once(':') {
        Some((l, r)) if !r.is_empty() && !l.contains('/') => (l.trim(), r.trim()),
        _ => ("", raw),
    };
    let (release, archive) = match rest.split_once('/') {
        Some((v, a)) => (v.trim(), a.trim()),
        None => ("", rest),
    };
    if archive.is_empty() || archive.contains(char::is_whitespace) {
        return None;
    }
    Some(Source { label: label.to_owned(), release: release.to_owned(), archive: archive.to_owned() })
}

/// One `Inst …` line.
fn parse_inst(line: &str) -> Option<Pending> {
    let rest = line.strip_prefix("Inst ")?.trim();
    let (raw_name, mut rest) = rest.split_once(' ')?;
    let (name, arch_qualifier) = split_name(raw_name)?;
    rest = rest.trim_start();
    let mut installed = None;
    if let Some(r) = rest.strip_prefix('[') {
        let (old, after) = r.split_once(']')?;
        if !valid_version(old) {
            return None;
        }
        installed = Some(old.to_owned());
        rest = after.trim_start();
    }
    let inner = rest.strip_prefix('(')?;
    // The candidate part ends at the last ')' (a trailing " []" lists
    // broken dependencies and is ignored).
    let close = inner.rfind(')')?;
    let inner = inner[..close].trim();
    let (candidate, rels) = inner.split_once(' ')?;
    if !valid_version(candidate) {
        return None;
    }
    // Drop the trailing " [amd64]".
    let rels = match rels.trim_end().rsplit_once(" [") {
        Some((r, arch)) if arch.ends_with(']') => r,
        _ if rels.trim_start().starts_with('[') => "",
        _ => rels,
    };
    let sources = rels.split(", ").filter_map(parse_source).collect();
    Some(Pending { name, arch_qualifier, installed, candidate: candidate.to_owned(), sources })
}

/// Parse `LC_ALL=C apt-get -s -q dist-upgrade` output.
#[must_use]
pub fn parse_simulation(out: &str) -> Simulation {
    let mut sim = Simulation::default();
    for line in out.lines().take(MAX_LINES) {
        let line = line.trim_end();
        if line.starts_with("Inst ") {
            if let Some(p) = parse_inst(line) {
                if !sim.installs.iter().any(|q| q.apt_name() == p.apt_name()) {
                    sim.installs.push(p);
                }
            }
        } else if let Some(r) = line.strip_prefix("Remv ") {
            if let Some((n, _)) = r.split_once(' ').map_or_else(|| split_name(r.trim()), |(n, _)| split_name(n)) {
                if !sim.removals.contains(&n) {
                    sim.removals.push(n);
                }
            }
        }
    }
    sim
}

/// One `apt list --upgradable` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    pub name: String,
    pub suites: Vec<String>,
    pub candidate: String,
    pub arch: String,
    pub installed: String,
}

/// Parse `apt list --upgradable` (the "Listing..." header and apt's
/// "WARNING: apt does not have a stable CLI interface" line are skipped).
#[must_use]
pub fn parse_apt_list(out: &str) -> Vec<Listed> {
    let mut v = Vec::new();
    for line in out.lines().take(MAX_LINES) {
        let Some((name, rest)) = line.trim().split_once('/') else { continue };
        if !valid_package(name) {
            continue;
        }
        let mut it = rest.split_whitespace();
        let (Some(suites), Some(candidate), Some(arch)) = (it.next(), it.next(), it.next()) else { continue };
        let tail: Vec<&str> = it.collect();
        let tail = tail.join(" ");
        let Some(from) = tail.strip_prefix("[upgradable from: ").and_then(|t| t.strip_suffix(']')) else { continue };
        if !valid_version(candidate) || !valid_version(from) || !valid_arch(arch) && arch != "all" {
            continue;
        }
        v.push(Listed {
            name: name.to_owned(),
            suites: suites.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect(),
            candidate: candidate.to_owned(),
            arch: arch.to_owned(),
            installed: from.to_owned(),
        });
    }
    v
}

/// Packages `apt list --upgradable` shows that the simulation would not
/// install now (phased updates, held packages, new dependencies apt will
/// not pull in with a plain upgrade).
#[must_use]
pub fn held_back(listed: &[Listed], sim: &Simulation) -> Vec<String> {
    let mut v: Vec<String> =
        listed.iter().filter(|l| !sim.installs.iter().any(|p| p.name == l.name)).map(|l| l.name.clone()).collect();
    v.sort();
    v.dedup();
    v
}

/// A name the helper accepts: a valid package name, optionally `:arch`.
#[must_use]
pub fn valid_apt_name(s: &str) -> bool {
    split_name(s).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIM: &str = "\
NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-6.8.0-149-generic linux-modules-6.8.0-149-generic
The following packages will be upgraded:
  libssl3t64 linux-image-generic lsphp83 openssl tzdata
5 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-modules-6.8.0-149-generic (6.8.0-149.149 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-149-generic (6.8.0-149.149 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-generic [6.8.0-147.147] (6.8.0-149.149 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []
Inst lsphp83 [8.3.36-1+noble] (8.3.37-1+noble LiteSpeed Technologies:noble [amd64])
Inst docker-ce [5:27.3.1-1~ubuntu.24.04~noble] (5:27.4.0-1~ubuntu.24.04~noble Docker CE:noble [amd64])
Inst nodejs [22.23.3-1nodesource1] (22.23.4-1nodesource1 . nodistro:nodistro/nodistro [amd64])
Inst php8.3-fpm [8.3.36-1+ubuntu24.04.1+deb.sury.org+1] (8.3.37-1+ubuntu24.04.1+deb.sury.org+1 LP-PPA-ondrej-php:24.04/noble [amd64])
Inst tzdata [2024a-0ubuntu0.24.04.1] (2025b-0ubuntu0.24.04.1 Ubuntu:24.04/noble-updates [all])
Inst libfoo1:i386 [1.0-1] (1.0-2 Ubuntu:24.04/noble-security [i386])
Inst local-thing [1.0] (1.1 localhost [amd64])
Inst Bad_Name [1.0] (1.1 Ubuntu:24.04/noble-security [amd64])
Inst evil [1.0] (1.1;rm Ubuntu:24.04/noble-security [amd64])
Remv oldpkg [1.0-1]
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
";

    #[test]
    fn simulation_reads_installs_and_sources() {
        let s = parse_simulation(SIM);
        let names: Vec<String> = s.installs.iter().map(Pending::apt_name).collect();
        assert_eq!(
            names,
            [
                "libssl3t64",
                "openssl",
                "linux-modules-6.8.0-149-generic",
                "linux-image-6.8.0-149-generic",
                "linux-image-generic",
                "lsphp83",
                "docker-ce",
                "nodejs",
                "php8.3-fpm",
                "tzdata",
                "libfoo1:i386",
                "local-thing"
            ]
        );
        let ssl = &s.installs[0];
        assert_eq!(ssl.installed.as_deref(), Some("3.0.13-0ubuntu3.4"));
        assert_eq!(ssl.candidate, "3.0.13-0ubuntu3.5");
        assert_eq!(ssl.sources.len(), 2);
        assert_eq!(ssl.sources[1], Source { label: "Ubuntu".into(), release: "24.04".into(), archive: "noble-security".into() });
        assert!(ssl.from_security_pocket() && ssl.from_ubuntu());
        assert_eq!(s.removals, ["oldpkg"]);
    }

    #[test]
    fn new_dependencies_have_no_installed_version() {
        let s = parse_simulation(SIM);
        let k = s.installs.iter().find(|p| p.name == "linux-image-6.8.0-149-generic").unwrap();
        assert!(k.installed.is_none());
        // The broken-dependency marker "[]" after the parentheses is ignored.
        let meta = s.installs.iter().find(|p| p.name == "linux-image-generic").unwrap();
        assert_eq!(meta.installed.as_deref(), Some("6.8.0-147.147"));
        assert_eq!(meta.candidate, "6.8.0-149.149");
        assert_eq!(meta.sources.len(), 2);
    }

    #[test]
    fn third_party_labels_with_spaces_and_epochs() {
        let s = parse_simulation(SIM);
        let d = s.installs.iter().find(|p| p.name == "docker-ce").unwrap();
        assert_eq!(d.installed.as_deref(), Some("5:27.3.1-1~ubuntu.24.04~noble"));
        assert_eq!(d.candidate, "5:27.4.0-1~ubuntu.24.04~noble");
        assert_eq!(d.sources, [Source { label: "Docker CE".into(), release: String::new(), archive: "noble".into() }]);
        assert!(!d.from_ubuntu() && !d.from_security_pocket());
        let n = s.installs.iter().find(|p| p.name == "nodejs").unwrap();
        assert_eq!(n.sources[0].archive, "nodistro");
        let php = s.installs.iter().find(|p| p.name == "php8.3-fpm").unwrap();
        assert_eq!(php.sources[0].label, "LP-PPA-ondrej-php");
        let local = s.installs.iter().find(|p| p.name == "local-thing").unwrap();
        assert_eq!(local.sources[0].archive, "localhost");
    }

    #[test]
    fn multiarch_names_keep_their_qualifier() {
        let s = parse_simulation(SIM);
        let f = s.installs.iter().find(|p| p.name == "libfoo1").unwrap();
        assert_eq!(f.arch_qualifier.as_deref(), Some("i386"));
        assert_eq!(f.apt_name(), "libfoo1:i386");
    }

    #[test]
    fn invalid_names_and_versions_are_skipped() {
        let s = parse_simulation(SIM);
        assert!(!s.installs.iter().any(|p| p.name.contains("Bad") || p.name == "evil"));
        assert!(parse_simulation("Inst -o [1] (2 Ubuntu:24.04/noble-security [amd64])").installs.is_empty());
        assert!(parse_simulation("Inst foo [1.0] 1.1").installs.is_empty());
        assert!(parse_simulation("Inst foo:AMD64 [1.0] (1.1 x:y [amd64])").installs.is_empty());
        assert!(parse_simulation("").installs.is_empty());
    }

    #[test]
    fn duplicate_inst_lines_count_once() {
        let s = parse_simulation(
            "Inst ab [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst ab [1] (2 Ubuntu:24.04/noble-security [amd64])",
        );
        assert_eq!(s.installs.len(), 1);
    }

    const LIST: &str = "\
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.

Listing...
libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
linux-image-generic/noble-updates,noble-security 6.8.0-149.149 amd64 [upgradable from: 6.8.0-147.147]
docker-ce/noble 5:27.4.0-1~ubuntu.24.04~noble amd64 [upgradable from: 5:27.3.1-1~ubuntu.24.04~noble]
tzdata/noble-updates 2025b-0ubuntu0.24.04.1 all [upgradable from: 2024a-0ubuntu0.24.04.1]
systemd/noble-updates 255.4-1ubuntu8.12 amd64 [upgradable from: 255.4-1ubuntu8.11]
broken line without slash
weird/noble 1.0 amd64
";

    #[test]
    fn apt_list_lines() {
        let l = parse_apt_list(LIST);
        assert_eq!(l.len(), 5);
        assert_eq!(l[0].suites, ["noble-updates", "noble-security"]);
        assert_eq!(l[2].installed, "5:27.3.1-1~ubuntu.24.04~noble");
        assert_eq!(l[3].arch, "all");
    }

    #[test]
    fn held_back_is_listed_but_not_simulated() {
        let l = parse_apt_list(LIST);
        let s = parse_simulation(SIM);
        // systemd is phased (in the list, not in the simulation).
        assert_eq!(held_back(&l, &s), ["systemd"]);
    }

    #[test]
    fn helper_names() {
        assert!(valid_apt_name("libssl3t64"));
        assert!(valid_apt_name("libfoo1:i386"));
        assert!(valid_apt_name("g++-13"));
        assert!(!valid_apt_name("-o"));
        assert!(!valid_apt_name("foo bar"));
        assert!(!valid_apt_name("foo/noble"));
        assert!(!valid_apt_name("foo=1.0"));
        assert!(!valid_apt_name("Foo"));
        assert!(!valid_apt_name(""));
    }
}
