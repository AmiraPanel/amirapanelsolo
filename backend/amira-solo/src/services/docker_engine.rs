//! Docker engine overview and housekeeping for the Docker page's "Docker
//! engine" tab and the `docker_engine_info` / `docker_prune` MCP tools:
//! version, disk usage, whether updates are pending and installed
//! automatically, and cleanups that never touch a container or a volume.
//!
//! Every docker argv here is pinned in `installer/solo/lib/sudoers.sh`
//! (and replayed by `scripts/check-solo-sudo-shapes.sh`): keep them in sync.

use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// What the Docker engine tab shows.
#[derive(Debug, Clone, Serialize, Default)]
pub struct EngineInfo {
    pub server_version: Option<String>,
    pub api_version: Option<String>,
    pub containerd_version: Option<String>,
    pub os: Option<String>,
    /// Ubuntu package that provides Docker (`docker.io` or `docker-ce`).
    pub package: Option<String>,
    pub package_installed: Option<String>,
    /// Newer version in the configured apt sources, when there is one.
    pub package_candidate: Option<String>,
    /// unattended-upgrades is on: security updates (Docker's included)
    /// install by themselves.
    pub auto_updates: bool,
    pub disk: Vec<DiskUsage>,
}

/// One line of `docker system df --format {{json .}}`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskUsage {
    #[serde(rename(deserialize = "Type"))]
    pub kind: String,
    #[serde(rename(deserialize = "TotalCount"), default)]
    pub total: String,
    #[serde(rename(deserialize = "Active"), default)]
    pub active: String,
    #[serde(rename(deserialize = "Size"), default)]
    pub size: String,
    #[serde(rename(deserialize = "Reclaimable"), default)]
    pub reclaimable: String,
}

async fn sudo_docker(args: &[&str]) -> Result<String, AppError> {
    let out = crate::sudo::Sudo::new()
        .args(["-n", "docker"])
        .args(args)
        .output()
        .await
        .map_err(|e| {
            AppError::SystemCommand(format!("docker {}: {e}", args.first().unwrap_or(&"")))
        })?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "docker {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Engine version, disk usage and package/update status.
///
/// # Errors
/// Fails only when `docker version` cannot be run or parsed (Docker missing
/// or the daemon down); disk usage and package details are best-effort.
pub async fn engine_info() -> Result<EngineInfo, AppError> {
    let mut info = EngineInfo::default();
    let version: serde_json::Value =
        serde_json::from_str(&sudo_docker(&["version", "--format", "{{json .}}"]).await?)
            .map_err(|e| AppError::Internal(format!("docker version output: {e}")))?;
    let server = &version["Server"];
    info.server_version = server["Version"].as_str().map(str::to_owned);
    info.api_version = server["ApiVersion"].as_str().map(str::to_owned);
    info.os = server["Os"]
        .as_str()
        .zip(server["Arch"].as_str())
        .map(|(o, a)| format!("{o}/{a}"));
    info.containerd_version = server["Components"].as_array().and_then(|c| {
        c.iter()
            .find(|x| x["Name"] == "containerd")
            .and_then(|x| x["Version"].as_str())
            .map(str::to_owned)
    });
    info.disk = sudo_docker(&["system", "df", "--format", "{{json .}}"])
        .await
        .map(|out| parse_system_df(&out))
        .unwrap_or_default();
    for package in ["docker-ce", "docker.io"] {
        let (installed, candidate) = apt_policy(package).await;
        if installed.is_some() {
            info.package_candidate = candidate.filter(|c| Some(c) != installed.as_ref());
            info.package_installed = installed;
            info.package = Some(package.to_owned());
            break;
        }
    }
    info.auto_updates = auto_updates_on().await && auto_updates_cover(info.package.as_deref()).await;
    Ok(info)
}

fn parse_system_df(out: &str) -> Vec<DiskUsage> {
    out.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// `apt-cache policy <pkg>` (no root needed): (installed, candidate).
async fn apt_policy(package: &str) -> (Option<String>, Option<String>) {
    let Ok(out) = tokio::process::Command::new("apt-cache")
        .args(["policy", package])
        .output()
        .await
    else {
        return (None, None);
    };
    parse_apt_policy(&String::from_utf8_lossy(&out.stdout))
}

fn parse_apt_policy(text: &str) -> (Option<String>, Option<String>) {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != "(none)")
            .map(str::to_owned)
    };
    (field("Installed:"), field("Candidate:"))
}

async fn auto_updates_on() -> bool {
    let enabled = tokio::fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades")
        .await
        .unwrap_or_default();
    auto_upgrades_enabled(&enabled)
}

/// Whether unattended-upgrades updates `package` at all: Ubuntu's own
/// docker.io comes from the Ubuntu archive, which it covers by default;
/// Docker's docker-ce comes from download.docker.com, which it only covers
/// when that origin was added to its allowed origins.
async fn auto_updates_cover(package: Option<&str>) -> bool {
    match package {
        Some("docker.io") => true,
        Some(_) => {
            let mut text = String::new();
            if let Ok(mut dir) = tokio::fs::read_dir("/etc/apt/apt.conf.d").await {
                while let Ok(Some(entry)) = dir.next_entry().await {
                    if entry.file_name().to_string_lossy().contains("unattended") {
                        text.push_str(&tokio::fs::read_to_string(entry.path()).await.unwrap_or_default());
                    }
                }
            }
            origins_include_docker(&text)
        }
        None => false,
    }
}

fn origins_include_docker(conf: &str) -> bool {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .any(|l| l.contains("download.docker.com") || l.contains("o=Docker") || l.contains("\"Docker:"))
}

fn auto_upgrades_enabled(conf: &str) -> bool {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\""))
}

/// What a cleanup removes. None of them removes a container (running or
/// stopped: a stopped app must still start) or a volume (app data).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PruneKind {
    /// Untagged leftovers of rebuilt images and dangling build cache.
    DanglingImages,
    /// Every image no container uses.
    UnusedImages,
    /// Docker's build cache.
    BuildCache,
    /// Networks no container uses.
    Networks,
    /// All of the above.
    All,
}

/// Result of one cleanup run.
#[derive(Debug, Clone, Serialize)]
pub struct PruneReport {
    pub steps: Vec<PruneStep>,
}

/// One docker prune command and what it freed.
#[derive(Debug, Clone, Serialize)]
pub struct PruneStep {
    pub what: &'static str,
    pub reclaimed: Option<String>,
    pub error: Option<String>,
}

/// The docker argv for each cleanup (all pinned in sudoers).
fn prune_plan(kind: PruneKind) -> Vec<(&'static str, &'static [&'static str])> {
    let mut plan: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    let all = kind == PruneKind::All;
    if kind == PruneKind::DanglingImages {
        plan.push(("Dangling images", &["image", "prune", "-f"]));
        plan.push(("Dangling build cache", &["builder", "prune", "-f"]));
    }
    if all || kind == PruneKind::UnusedImages {
        plan.push(("Unused images", &["image", "prune", "-af"]));
    }
    if all || kind == PruneKind::BuildCache {
        plan.push(("Build cache", &["builder", "prune", "-af"]));
    }
    if all || kind == PruneKind::Networks {
        plan.push(("Unused networks", &["network", "prune", "-f"]));
    }
    plan
}

/// Run a cleanup. Each step's failure is reported, not fatal.
pub async fn prune(kind: PruneKind) -> PruneReport {
    let mut steps = Vec::new();
    for (what, args) in prune_plan(kind) {
        steps.push(match sudo_docker(args).await {
            Ok(out) => PruneStep {
                what,
                reclaimed: reclaimed(&out),
                error: None,
            },
            Err(e) => PruneStep {
                what,
                reclaimed: None,
                error: Some(e.to_string()),
            },
        });
    }
    PruneReport { steps }
}

/// "Total reclaimed space: 1.2GB" / "Total:\t1.2GB" (builder prune).
fn reclaimed(out: &str) -> Option<String> {
    out.lines().rev().find_map(|l| {
        let l = l.trim();
        l.strip_prefix("Total reclaimed space:")
            .or_else(|| l.strip_prefix("Total:"))
            .map(|v| v.trim().to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_policy_and_reclaimed_parse() {
        let p = "docker.io:\n  Installed: 29.1.3-0ubuntu3~24.04.2\n  Candidate: 29.1.3-0ubuntu3~24.04.3\n  Version table:\n";
        assert_eq!(
            parse_apt_policy(p),
            (
                Some("29.1.3-0ubuntu3~24.04.2".into()),
                Some("29.1.3-0ubuntu3~24.04.3".into())
            )
        );
        assert_eq!(
            parse_apt_policy("docker-ce:\n  Installed: (none)\n  Candidate: (none)\n"),
            (None, None)
        );
        assert_eq!(
            reclaimed("Deleted Images:\nuntagged: x\n\nTotal reclaimed space: 1.24GB\n"),
            Some("1.24GB".into())
        );
        assert_eq!(
            reclaimed("ID\tRECLAIMABLE\nabc\t12MB\nTotal:\t12MB\n"),
            Some("12MB".into())
        );
    }

    #[test]
    fn docker_origin_detection() {
        assert!(!origins_include_docker("Unattended-Upgrade::Allowed-Origins {\n  \"${distro_id}:${distro_codename}-security\";\n//  \"Docker:noble\";\n};"));
        assert!(origins_include_docker("Unattended-Upgrade::Origins-Pattern {\n  \"origin=Docker,site=download.docker.com\";\n};"));
    }

    #[test]
    fn system_df_lines_parse() {
        let out = concat!(
            r#"{"Active":"8","Reclaimable":"1.2GB (35%)","Size":"3.4GB","TotalCount":"12","Type":"Images"}"#,
            "\n",
            r#"{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Build Cache"}"#,
            "\nnot json\n"
        );
        let d = parse_system_df(out);
        assert_eq!(d.len(), 2);
        assert_eq!(
            (d[0].kind.as_str(), d[0].total.as_str(), d[0].reclaimable.as_str()),
            ("Images", "12", "1.2GB (35%)")
        );
        assert_eq!(d[1].kind, "Build Cache");
    }

    #[test]
    fn auto_upgrades_detection() {
        assert!(auto_upgrades_enabled(
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
        ));
        assert!(!auto_upgrades_enabled("APT::Periodic::Unattended-Upgrade \"0\";\n"));
        assert!(!auto_upgrades_enabled("// APT::Periodic::Unattended-Upgrade \"1\";\n"));
    }

    #[test]
    fn prune_never_touches_containers_or_volumes() {
        for kind in [
            PruneKind::DanglingImages,
            PruneKind::UnusedImages,
            PruneKind::BuildCache,
            PruneKind::Networks,
            PruneKind::All,
        ] {
            for (_, args) in prune_plan(kind) {
                assert!(matches!(args[0], "image" | "builder" | "network"), "{args:?}");
                assert!(!args.contains(&"--volumes"));
            }
        }
        assert_eq!(prune_plan(PruneKind::All).len(), 3);
        assert_eq!(
            prune_plan(PruneKind::DanglingImages)[0].1,
            &["image", "prune", "-f"]
        );
    }
}
