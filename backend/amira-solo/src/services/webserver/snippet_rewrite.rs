//! Rewrite the panel's own Nginx snippets from the current settings: the
//! way forward for a site whose snippet the switch's check lists as "could
//! not be verified as the panel's" (`foreign::Kind::Unverified`) — a file an
//! older release wrote with other text, or one changed by hand.
//!
//! Never automatic and never at an upgrade. Asked for by an administrator:
//! `amira-solo webserver rewrite-snippets [--site <domain>] [--dry-run]`
//! (root), the MCP tool `web_server_switch action=rewrite_snippets` (a
//! preview with a confirm token first) and `POST
//! /admin/server/web-server/rewrite-snippets` (`dry_run` unless set false).
//! The dry run and the preview show, per file, a unified diff between the
//! file on disk and what would be written, so a hand-written rule that
//! would be lost is seen before it is replaced.
//!
//! Only the names of [`rewritable`] are written (Redirects, Error pages,
//! Hotlink protection, the converted .htaccess rules, the WordPress
//! xmlrpc.php block): their writers change the setting and the file under
//! the site lock the rewrite holds. A file of another panel name (cache,
//! Cloudflare origin lock, bot protection, WAF, index.php routing,
//! password-protected folders, single-page-app fallback, Security Guard) is
//! listed with "save that setting again in the panel" and left alone; so is
//! a file whose setting is off, and a file of a name the panel does not
//! write. Only a file whose setting is ON is rewritten from the settings
//! (`foreign::expected_snippets` has its text). The sites are done one at a
//! time, each in one Nginx configuration transaction
//! (`nginx::config_txn_activated`): `nginx -t` and the reload, undone for
//! that site when either fails, which stops the run.

use std::path::Path;

use serde::Serialize;
use sqlx::PgPool;

use super::foreign::{self, Finding, Kind, NginxDirs};
use crate::config::PathsConfig;
use crate::error::AppError;

/// What happens to one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Plan {
    /// Written with the panel's text; `diff` from the file on disk.
    Rewrite { site: String, file: String, diff: String, #[serde(skip)] text: String },
    /// Not touched, and why.
    Leave { site: String, file: String, reason: String },
}

impl Plan {
    /// One block of text for the command line and the preview.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Plan::Rewrite { site, file, diff, .. } => format!("rewrite  {site}: {file}\n{diff}"),
            Plan::Leave { site, file, reason } => format!("leave    {site}: {file} — {reason}"),
        }
    }
}

/// What to do with one finding of the switch's check: `expected` is the
/// panel's text for its site and name (`None`: its setting is off or no
/// setting makes it), `on_disk` the file's text. Pure.
#[must_use]
pub fn decide(finding: &Finding, expected: Option<&str>, on_disk: Result<&str, &str>) -> Plan {
    let (site, file) = (finding.site.clone(), finding.path.clone());
    let leave = |reason: &str| Plan::Leave { site: site.clone(), file: file.clone(), reason: reason.to_owned() };
    if finding.kind != Kind::Unverified {
        return leave("not a snippet the panel writes from a setting (written by hand, a custom snippet, or a rule MiraServe cannot take): not touched");
    }
    let stem = Path::new(&file).file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    if !rewritable(stem) {
        return leave(SAVE_AGAIN);
    }
    match (expected, on_disk) {
        (None, _) => leave("its setting is off, or no setting of the panel makes this file now: not touched (remove it by hand if it is not wanted)"),
        (Some(_), Err(e)) => leave(&format!("could not be read ({e}): not touched")),
        (Some(want), Ok(old)) => Plan::Rewrite { site: site.clone(), file: file.clone(), diff: unified_diff(&file, old, want), text: want.to_owned() },
    }
}

/// A unified diff of `old` (on disk) and `new` (what would be written),
/// three lines of context. Pure.
#[must_use]
pub fn unified_diff(path: &str, old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // Longest common subsequence table (snippets are small).
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    // The edit script: (' ' | '-' | '+', old line no, new line no, text).
    let mut ops: Vec<(char, usize, usize, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            ops.push((' ', i, j, a[i]));
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            // A removed line before an added one, as diff(1) prints them.
            ops.push(('-', i, j, a[i]));
            i += 1;
        } else {
            ops.push(('+', i, j, b[j]));
            j += 1;
        }
    }
    let mut out = format!("--- {path} (on disk)\n+++ {path} (the panel writes)\n");
    if ops.iter().all(|o| o.0 == ' ') {
        return out;
    }
    const CONTEXT: usize = 3;
    let changed: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 != ' ').map(|(k, _)| k).collect();
    let mut k = 0;
    while k < changed.len() {
        let start = changed[k].saturating_sub(CONTEXT);
        let mut end = changed[k];
        while k + 1 < changed.len() && changed[k + 1] <= end + 2 * CONTEXT + 1 {
            k += 1;
            end = changed[k];
        }
        let end = (end + CONTEXT).min(ops.len() - 1);
        let hunk = &ops[start..=end];
        let old_len = hunk.iter().filter(|o| o.0 != '+').count();
        let new_len = hunk.iter().filter(|o| o.0 != '-').count();
        let old_start = hunk.first().map_or(0, |o| o.1) + usize::from(old_len > 0);
        let new_start = hunk.first().map_or(0, |o| o.2) + usize::from(new_len > 0);
        out.push_str(&format!("@@ -{old_start},{old_len} +{new_start},{new_len} @@\n"));
        for (c, _, _, text) in hunk {
            out.push_str(&format!("{c}{text}\n"));
        }
        k += 1;
    }
    out
}

// Tests: the direct read and the root helper's read.
#[cfg(test)]
type Readers = (fn(&str) -> std::io::Result<String>, fn(&str) -> Result<String, String>);
#[cfg(test)]
static TEST_READERS: std::sync::Mutex<Option<Readers>> = std::sync::Mutex::new(None);

/// A planned file's text: read directly, or — when the panel's user may not
/// (1.28.x wrote panel snippets root:root 0600) — through the root helper's
/// read of /etc/nginx, as the switch's check reads it, so such a file can
/// be repaired.
async fn read_planned(path: &str) -> Result<String, String> {
    #[cfg(test)]
    if let Some((direct, root)) = *TEST_READERS.lock().unwrap() {
        return match direct(path) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => root(path),
            Err(e) => Err(e.to_string()),
        };
    }
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::services::nginx::sudo_read_nginx_tree(path).await.map_err(|e2| format!("{e}; as root: {e2}"))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// The permission bits of a file, `None` when it is not there.
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
}

/// The "diff" of a file whose text is right and whose mode is not. Pure.
#[must_use]
pub fn mode_diff(path: &str, mode: u32) -> String {
    format!("--- {path} (on disk)\n+++ {path} (the panel writes)\n(the text is the same; the mode {mode:04o} becomes 0644)\n")
}

/// The plan for every site (or `site`), from the switch's own check.
///
/// # Errors
/// The database cannot be read, a folder cannot be listed, or `site` is not
/// a site of the panel.
pub async fn plan(paths: &PathsConfig, db: &PgPool, site: Option<&str>) -> Result<Vec<Plan>, AppError> {
    plan_in(paths, &NginxDirs::of(paths), db, site).await
}

/// [`plan`] with the folders given (tests).
pub async fn plan_in(paths: &PathsConfig, dirs: &NginxDirs, db: &PgPool, site: Option<&str>) -> Result<Vec<Plan>, AppError> {
    let all: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains ORDER BY 1").fetch_all(db).await?;
    let domains: Vec<String> = match site {
        Some(s) => {
            let s = s.trim().to_ascii_lowercase();
            let one: Vec<String> = all.into_iter().filter(|d| d.eq_ignore_ascii_case(&s)).collect();
            if one.is_empty() {
                return Err(AppError::Validation(format!("{s} is not a site of the panel")));
            }
            one
        }
        None => all,
    };
    let rec = foreign::recorded(paths, db, &domains).await?;
    let dirs_snippets = dirs.snippets.clone();
    let dirs = dirs.clone();
    let scan_domains = domains.clone();
    let rec_for_scan = rec.clone();
    let found = tokio::task::spawn_blocking(move || foreign::scan(&dirs, &scan_domains, &rec_for_scan))
        .await
        .map_err(|e| AppError::Internal(format!("the Nginx folders could not be checked: {e}")))?
        .map_err(|e| AppError::Io(format!("the Nginx folders could not be checked: {e}")))?;
    let mut out = Vec::new();
    // Files with the panel's text but not its mode (1.28.x wrote 0600):
    // rewritten too, so modes converge (the diff says so). Every
    // panel snippet name on disk, also the names without a setting.
    let listed: std::collections::HashSet<&str> = found.iter().map(|f| f.path.as_str()).collect();
    for d in &domains {
        let d = d.to_ascii_lowercase();
        let Ok(rd) = std::fs::read_dir(dirs_snippets.join(&d)) else { continue };
        let mut names: Vec<String> = rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect();
        names.sort();
        for name in names {
            let Some(stem) = name.strip_suffix(".conf").filter(|s| foreign::panel_site_snippet(s)) else { continue };
            let path = dirs_snippets.join(&d).join(&name);
            let file = path.display().to_string();
            let Some(mode) = file_mode(&path) else { continue };
            if mode == 0o644 || listed.contains(file.as_str()) || std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
                continue;
            }
            let Ok(on_disk) = read_planned(&file).await else { continue };
            if let Some(want) = foreign::mode_repair_text(&d, stem, &on_disk, &rec) {
                if rewritable(stem) {
                    out.push(Plan::Rewrite { site: d.clone(), file: file.clone(), diff: mode_diff(&file, mode), text: want });
                } else {
                    out.push(Plan::Leave { site: d.clone(), file: file.clone(), reason: format!("its mode is {mode:04o}, not 0644; {SAVE_AGAIN}") });
                }
            }
        }
    }
    for f in found.iter().filter(|f| site.is_none() || f.site.eq_ignore_ascii_case(&domains[0])) {
        let stem = Path::new(&f.path).file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_owned();
        let expected = rec.expected.get(&(f.site.to_ascii_lowercase(), stem));
        let on_disk = read_planned(&f.path).await;
        out.push(decide(f, expected.map(String::as_str), on_disk.as_deref().map_err(String::as_str)));
    }
    Ok(out)
}

/// A digest of a plan: every file with what would be written (or why it is
/// left), so a confirmation given for one preview does not apply another
/// plan. Pure.
#[must_use]
pub fn plan_digest(plans: &[Plan]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in plans {
        let (kind, file, what) = match p {
            Plan::Rewrite { file, text, .. } => ("w", file, text),
            Plan::Leave { file, reason, .. } => ("l", file, reason),
        };
        for part in [kind, file.as_str(), what.as_str()] {
            h.update(part.len().to_le_bytes());
            h.update(part.as_bytes());
        }
    }
    hex::encode(h.finalize())
}

/// What [`apply`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Applied {
    /// Files written.
    pub written: usize,
    /// Files not written because their setting changed after the plan was
    /// made (run the rewrite again).
    pub changed_meanwhile: Vec<String>,
    /// Sites done (their files written and Nginx reloaded), in order.
    pub sites_done: Vec<String>,
    /// The site the rewrite stopped at and why (nothing after it was
    /// touched; that site's files are as they were).
    pub stopped_at: Option<String>,
}

/// Write the files of `plans` that are rewrites, ONE SITE AT A TIME (never
/// more than one site lock held, whatever the number of sites): the site's
/// lock (`web_apply::
/// domain_lock_db`), the text rendered from the settings again, the files
/// written in one Nginx configuration transaction for that site (`nginx -t`
/// and the reload; undone when either fails), the lock released, the next
/// site. A failure stops there; what was done is reported. Nginx only, and
/// not while a switch runs.
///
/// Only names of [`rewritable`] are written: every writer and remover of
/// them changes the setting and the file under that same site lock, so a
/// file removed by its writer is never written back by the rewrite.
///
/// # Errors
/// MiraServe serves the sites, or a switch runs (nothing written).
pub async fn apply(paths: &PathsConfig, db: &PgPool, plans: &[Plan]) -> Result<Applied, AppError> {
    crate::services::webserver::require_nginx("custom_config")?;
    // The CLI runs outside the panel's request checks.
    if crate::services::webserver::upgrade_in_progress() {
        return Err(AppError::Conflict("A panel upgrade is running or was interrupted; rewrite the snippets when it has finished.".to_owned()));
    }
    if crate::services::webserver::switch_in_progress() {
        return Err(AppError::Conflict("A switch between the web servers is running; rewrite the snippets when it has ended.".to_owned()));
    }
    let mut by_site: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for p in plans {
        if let Plan::Rewrite { site, file, text, .. } = p {
            by_site.entry(site.to_ascii_lowercase()).or_default().push((file.clone(), text.clone()));
        }
    }
    let mut done = Applied::default();
    for (site, writes) in by_site {
        match apply_site(paths, db, &site, &writes).await {
            Ok((written, meanwhile)) => {
                done.written += written;
                done.changed_meanwhile.extend(meanwhile);
                done.sites_done.push(site);
            }
            Err(e) => {
                done.stopped_at = Some(format!("{site}: {e}"));
                break;
            }
        }
    }
    Ok(done)
}

/// [`apply`] for one site: (files written, files whose setting changed).
async fn apply_site(paths: &PathsConfig, db: &PgPool, site: &str, writes: &[(String, String)]) -> Result<(usize, Vec<String>), AppError> {
    let all = || writes.iter().map(|(f, _)| f.clone()).collect::<Vec<_>>();
    let Some(id) = sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM domains WHERE lower(domain) = $1").bind(site).fetch_optional(db).await? else {
        return Ok((0, all()));
    };
    let _lock = crate::services::web_apply::domain_lock_db(id).await?;
    // The files' text before the rewrite is kept first (a hand-edited file
    // the root helper refuses to write back would otherwise be lost when
    // the transaction fails). Not kept: refused.
    save_old_texts(site, writes).await?;
    let touched = all();
    let done = std::sync::Mutex::new((0usize, Vec::new()));
    crate::services::nginx::config_txn_activated(&touched, || async {
        // Rendered again under the lock: a setting changed since the plan
        // was made is not written. The domain must still be there.
        let rec = foreign::recorded(paths, db, &[site.to_owned()]).await?;
        let present: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1)").bind(id).fetch_one(db).await?;
        for (file, text) in writes {
            let stem = Path::new(file).file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_owned();
            // A mode-only repair of a name without a setting (wp-xmlrpc,
            // htaccess): the file must still hold exactly that panel text.
            let still = present
                && rewritable(&stem)
                && (rec.expected.get(&(site.to_owned(), stem.clone())).map(String::as_str) == Some(text.as_str())
                    || read_planned(file).await.ok().and_then(|t| foreign::mode_repair_text(site, &stem, &t, &rec)).as_deref() == Some(text.as_str()));
            if !still {
                done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).1.push(file.clone());
                continue;
            }
            crate::services::nginx::sudo_write_config(file, text).await?;
            done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).0 += 1;
        }
        Ok(())
    })
    .await?;
    Ok(done.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// Where [`apply`] keeps the old text of each file it rewrites:
/// `<this>/<UTC time>-<pid>/<site>/<file>`, 0700 folders and 0600 files of
/// the panel's user (a hand-edited snippet can hold a secret).
pub const OLD_TEXT_DIR: &str = "/opt/amira-solo/backups/snippet-rewrite";

#[cfg(test)]
pub(crate) static OLD_TEXT_DIR_FOR_TESTS: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

fn old_text_run_dir() -> std::path::PathBuf {
    static RUN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let run = RUN.get_or_init(|| format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"), std::process::id()));
    #[cfg(test)]
    return OLD_TEXT_DIR_FOR_TESTS.lock().unwrap().clone().unwrap_or_else(|| std::env::temp_dir().join("amira-snippet-rewrite-tests")).join(run);
    #[cfg(not(test))]
    Path::new(OLD_TEXT_DIR).join(run)
}

/// Keep the current text of each file of `writes` (a missing file: none).
async fn save_old_texts(site: &str, writes: &[(String, String)]) -> Result<(), AppError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let run = old_text_run_dir();
    let fail_in = |d: &Path, e: std::io::Error| AppError::Io(format!("the old text of {site}'s snippets could not be kept in {} ({e}); nothing was rewritten", d.display()));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&run).map_err(|e| fail_in(&run, e))?;
    // A folder of its own for each rewrite of the site in this process
    // (the run folder is per process): `<site>`, then
    // `<site>.2`, `<site>.3`, ...
    let mut dir = run.join(site);
    let mut n = 1;
    loop {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {
                n += 1;
                dir = run.join(format!("{site}.{n}"));
            }
            Err(e) => return Err(fail_in(&dir, e)),
        }
    }
    let fail = |e: std::io::Error| fail_in(&dir, e);
    for (file, _) in writes {
        let old = match read_planned(file).await {
            Ok(t) => t,
            Err(e) if e.contains("No such file") || e.contains("not found") => continue,
            Err(e) => return Err(AppError::Io(format!("{file} could not be read to keep its old text ({e}); nothing was rewritten"))),
        };
        let name = Path::new(file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(&name)).map_err(fail)?;
        std::io::Write::write_all(&mut f, old.as_bytes()).map_err(fail)?;
    }
    Ok(())
}

/// The snippet names the rewrite writes (from the settings, or its own
/// text for a mode repair): `redirects`, `error-pages`, `hotlink` (their
/// rows and files change only under the site lock: web_apply::copy_rows /
/// domain_lock_db), `htaccess` (htaccess::apply holds it) and `wp-xmlrpc*`
/// (wp_toolkit's block_xmlrpc holds it; nothing else writes or removes
/// it). Every other panel name is listed with [`SAVE_AGAIN`] and never
/// written here. Pure.
#[must_use]
pub fn rewritable(stem: &str) -> bool {
    REWRITE_NAMES.contains(&stem) || stem.starts_with("wp-xmlrpc")
}

/// See [`rewritable`].
pub const REWRITE_NAMES: &[&str] = &["redirects", "error-pages", "hotlink", "htaccess"];

/// Why a panel snippet of another name is left alone, and what to do.
pub const SAVE_AGAIN: &str = "written by its own setting, which the rewrite does not write (its writer does not hold the site's lock): save that setting again in the panel, on Nginx, and the panel writes this file again with its text and mode";

#[cfg(test)]
mod tests;
