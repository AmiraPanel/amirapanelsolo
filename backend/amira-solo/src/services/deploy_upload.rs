//! One-archive deploys for people who build with AI tools and have never used
//! Git: upload the project as a ZIP or tar.gz and the panel works out what it
//! is and puts it live (Solo Full; port of Amira Pro's
//! `services::deploy_upload`, same detection and limits).
//!
//! * A ready-made site (`index.html`, or a built `dist/`, `build/`, `out/`
//!   folder) is deployed as static files; single-page apps get an
//!   index.html fallback (an nginx snippet, see [`SPA_CONF`]) so client-side
//!   routes like `/about` do not 404.
//! * Front-end source with an `npm run build` script (Vite, CRA, Astro, …) is
//!   built on the server as the hosting user, and the build output deployed.
//! * Node, Python and PHP apps go through Solo's existing deploy paths
//!   (`mcp::tools::deploy`), which install dependencies and start them. A
//!   plain PHP site (no composer.json) is just put in the web root.
//! * A Dockerfile / compose file is not run from here (as in Pro): the notes
//!   point to the Docker page and the `deploy_docker` / `deploy_compose`
//!   MCP tools.
//!
//! Safety: entries are read in memory and must be regular files with
//! relative paths (no `..`, no absolute paths, no links or devices); junk that
//! never belongs in a deploy (`node_modules`, `.git`, `__MACOSX`, …) is
//! dropped; the repacked tar.gz still goes through `extract_archive_pub`'s
//! validator and is unpacked as the hosting user; builds run as the hosting
//! user with a time limit.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::time::Duration;

use crate::error::AppError;

/// Max total size of the files kept from an upload.
const MAX_KEPT_BYTES: u64 = 200 * 1024 * 1024;
const MAX_FILES: usize = 10_000;
const BUILD_TIMEOUT: Duration = Duration::from_secs(600);

/// Path components that never belong in a deploy.
const JUNK_DIRS: &[&str] = &["node_modules", ".git", "__MACOSX", ".svn", ".hg", ".idea", ".vscode", ".cache", ".turbo"];
const JUNK_FILES: &[&str] = &[".DS_Store", "Thumbs.db", "desktop.ini"];
/// Folders a front-end build writes its output to, in preference order.
const BUILD_OUTPUT_DIRS: &[&str] = &["dist", "build", "out", ".output/public", "public_html"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Static files, deploy as-is.
    Static,
    /// Front-end source: `npm run build`, then deploy the output folder.
    StaticBuild,
    Nodejs,
    Python,
    Php,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Static => "static",
            Kind::StaticBuild => "static-build",
            Kind::Nodejs => "nodejs",
            Kind::Python => "python",
            Kind::Php => "php",
        }
    }
}

#[derive(Debug)]
pub struct Prepared {
    pub kind: Kind,
    /// Files to deploy (relative path → bytes); for `StaticBuild` the source.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Serve index.html for unknown paths (single-page app routing).
    pub spa: bool,
    pub notes: Vec<String>,
}

fn safe_rel_path(raw: &str) -> Option<String> {
    let raw = raw.replace('\\', "/");
    let p = Path::new(raw.trim_start_matches("./"));
    let mut parts: Vec<String> = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            // Absolute paths, `..`, drive prefixes: refuse the entry.
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_junk(rel: &str) -> bool {
    let mut it = rel.split('/').peekable();
    while let Some(part) = it.next() {
        if it.peek().is_none() {
            return JUNK_FILES.contains(&part);
        }
        if JUNK_DIRS.contains(&part) {
            return true;
        }
    }
    false
}

/// Everything an uploaded archive may decompress to, junk (node_modules,
/// .git) and tar headers included; counted while decompressing, so a small
/// archive of zeros stops at the limit.
pub(crate) const MAX_DECOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;
/// Entries an uploaded archive may have, skipped ones included.
const MAX_ENTRIES: usize = 100_000;

/// A reader that fails (instead of silently stopping) once more than
/// `left` bytes came through: a decompression bomb is refused, not
/// truncated into a "valid" shorter archive.
pub(crate) struct CappedReader<R> {
    inner: R,
    left: u64,
}

impl<R: Read> CappedReader<R> {
    pub(crate) fn new(inner: R, cap: u64) -> Self {
        Self { inner, left: cap }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            // Anything more than the cap is an error, even one byte.
            let mut probe = [0_u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::other(format!(
                    "the archive expands to more than {} MB",
                    MAX_DECOMPRESSED_BYTES / (1024 * 1024)
                ))),
            };
        }
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// A tar.gz stream that cannot expand beyond [`MAX_DECOMPRESSED_BYTES`]
/// (tar's own long-name / PAX headers are read through it too).
pub(crate) fn capped_tar_gz(bytes: &[u8]) -> tar::Archive<CappedReader<flate2::read::GzDecoder<&[u8]>>> {
    tar::Archive::new(CappedReader::new(flate2::read::GzDecoder::new(bytes), MAX_DECOMPRESSED_BYTES))
}

/// Read a ZIP or tar.gz into memory, keeping only safe regular files.
pub fn read_archive(bytes: &[u8]) -> Result<(BTreeMap<String, Vec<u8>>, Vec<String>), AppError> {
    let mut files = BTreeMap::new();
    let mut dropped_junk = 0usize;
    let mut total: u64 = 0;
    let mut keep = |rel: Option<String>, data: Vec<u8>, files: &mut BTreeMap<String, Vec<u8>>| -> Result<(), AppError> {
        let rel = rel.ok_or_else(|| AppError::Validation("archive contains an unsafe path (absolute or '..')".into()))?;
        if is_junk(&rel) {
            dropped_junk += 1;
            return Ok(());
        }
        total += data.len() as u64;
        if total > MAX_KEPT_BYTES {
            return Err(AppError::Validation(format!(
                "project is larger than {} MB after removing node_modules/.git",
                MAX_KEPT_BYTES / (1024 * 1024)
            )));
        }
        if files.len() >= MAX_FILES {
            return Err(AppError::Validation(format!("project has more than {MAX_FILES} files")));
        }
        files.insert(rel, data);
        Ok(())
    };

    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .map_err(|e| AppError::Validation(format!("not a valid ZIP file: {e}")))?;
        if zip.len() > MAX_ENTRIES {
            return Err(AppError::Validation(format!("the archive has more than {MAX_ENTRIES} entries")));
        }
        let mut inflated: u64 = 0;
        // What has been kept so far: each entry may only read what is left of
        // the budget (the closure `keep` checks the same sum afterwards).
        let mut used: u64 = 0;
        for i in 0..zip.len() {
            let mut f = zip
                .by_index(i)
                .map_err(|e| AppError::Validation(format!("corrupt ZIP entry: {e}")))?;
            if f.is_dir() {
                continue;
            }
            if f.is_symlink() || !f.is_file() {
                return Err(AppError::Validation(format!("ZIP entry '{}' is a link; links are not allowed", f.name())));
            }
            if f.size() > MAX_KEPT_BYTES {
                return Err(AppError::Validation("a file in the ZIP is too large".into()));
            }
            let rel = safe_rel_path(f.name());
            // Junk is skipped BEFORE it is decompressed.
            if rel.as_deref().is_some_and(is_junk) {
                keep(rel, Vec::new(), &mut files)?; // counted as skipped
                continue;
            }
            // The buffer grows with what is really read: the size in the ZIP
            // header is the uploader's claim and reserves nothing.
            let mut data = Vec::new();
            (&mut f)
                .take(MAX_KEPT_BYTES.saturating_sub(used) + 1)
                .read_to_end(&mut data)
                .map_err(|e| AppError::Validation(format!("cannot read ZIP entry: {e}")))?;
            data.shrink_to_fit();
            used += data.len() as u64;
            inflated += data.len() as u64;
            if inflated > MAX_DECOMPRESSED_BYTES {
                return Err(AppError::Validation("the archive expands too much".into()));
            }
            keep(rel, data, &mut files)?;
        }
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut ar = capped_tar_gz(bytes);
        let mut seen = 0usize;
        let mut used: u64 = 0;
        for entry in ar
            .entries()
            .map_err(|e| AppError::Validation(format!("not a valid tar.gz: {e}")))?
        {
            let mut e = entry.map_err(|e| AppError::Validation(format!("corrupt tar entry: {e}")))?;
            seen += 1;
            if seen > MAX_ENTRIES {
                return Err(AppError::Validation(format!("the archive has more than {MAX_ENTRIES} entries")));
            }
            let et = e.header().entry_type();
            if et.is_dir() || et.is_pax_global_extensions() || et.is_pax_local_extensions() || et.is_gnu_longname() {
                continue;
            }
            if !et.is_file() {
                return Err(AppError::Validation("archive contains links or special files; only regular files are allowed".into()));
            }
            let rel = e.path().ok().and_then(|p| safe_rel_path(&p.to_string_lossy()));
            // Junk is skipped without keeping it (tar discards its data).
            if rel.as_deref().is_some_and(is_junk) {
                keep(rel, Vec::new(), &mut files)?; // counted as skipped
                continue;
            }
            let mut data = Vec::new();
            (&mut e)
                .take(MAX_KEPT_BYTES.saturating_sub(used) + 1)
                .read_to_end(&mut data)
                .map_err(|e| AppError::Validation(format!("cannot read tar entry: {e}")))?;
            data.shrink_to_fit();
            used += data.len() as u64;
            keep(rel, data, &mut files)?;
        }
    } else {
        return Err(AppError::Validation("upload a .zip or .tar.gz archive of your project".into()));
    }

    if files.is_empty() {
        return Err(AppError::Validation("the archive contains no files".into()));
    }
    let mut notes = Vec::new();
    if dropped_junk > 0 {
        notes.push(format!("Skipped {dropped_junk} files from node_modules/.git and similar folders (dependencies are installed on the server)."));
    }
    Ok((files, notes))
}

/// Strip a single wrapping folder (`my-app/…`), as most exports have.
fn unwrap_single_root(files: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    let first: Option<String> = files.keys().next().and_then(|k| k.split_once('/').map(|(a, _)| a.to_owned()));
    match first {
        Some(root) if files.keys().all(|k| k.starts_with(&format!("{root}/"))) => files
            .into_iter()
            .map(|(k, v)| (k[root.len() + 1..].to_owned(), v))
            .collect(),
        _ => files,
    }
}

fn subtree(files: &BTreeMap<String, Vec<u8>>, dir: &str) -> BTreeMap<String, Vec<u8>> {
    let prefix = format!("{dir}/");
    files
        .iter()
        .filter_map(|(k, v)| k.strip_prefix(&prefix).map(|r| (r.to_owned(), v.clone())))
        .collect()
}

/// A single-page app has one HTML entry and loads a JS bundle.
fn looks_like_spa(files: &BTreeMap<String, Vec<u8>>) -> bool {
    let html: Vec<&String> = files.keys().filter(|k| k.ends_with(".html") || k.ends_with(".htm")).collect();
    if html.len() != 1 || html[0] != "index.html" {
        return false;
    }
    let index = String::from_utf8_lossy(&files["index.html"]).to_lowercase();
    index.contains("<script") && (index.contains("type=\"module\"") || index.contains("id=\"root\"") || index.contains("id=\"app\"") || index.contains("id=\"__next\""))
}

/// How `deploy_php` should treat an uploaded PHP project: a Composer
/// project (Laravel, Symfony, Drupal…: dependencies installed, public/ or
/// web/ served) or a plain site whose files are served as they are.
pub fn php_framework(files: &BTreeMap<String, Vec<u8>>) -> &'static str {
    if files.contains_key("composer.json") { "composer" } else { "plain" }
}

/// Work out what the upload is. `forced` overrides detection.
pub fn prepare(bytes: &[u8], forced: Option<&str>) -> Result<Prepared, AppError> {
    let (files, notes) = read_archive(bytes)?;
    prepare_files(files, notes, forced)
}

/// Same detection for files that did not come from an archive (a Git
/// checkout): drop junk, unwrap a single root folder, classify.
pub fn prepare_files(
    files: BTreeMap<String, Vec<u8>>,
    mut notes: Vec<String>,
    forced: Option<&str>,
) -> Result<Prepared, AppError> {
    let files: BTreeMap<String, Vec<u8>> = files.into_iter().filter(|(k, _)| !is_junk(k)).collect();
    if files.is_empty() {
        return Err(AppError::Validation("nothing to deploy".into()));
    }
    let files = unwrap_single_root(files);

    let has = |p: &str| files.contains_key(p);
    let pkg: Option<serde_json::Value> = files
        .get("package.json")
        .and_then(|b| serde_json::from_slice(b).ok());
    let scripts = pkg.as_ref().and_then(|p| p.get("scripts")).and_then(|s| s.as_object()).cloned();
    let deps: Vec<String> = pkg
        .as_ref()
        .map(|p| {
            ["dependencies", "devDependencies"]
                .iter()
                .filter_map(|k| p.get(*k).and_then(|d| d.as_object()))
                .flat_map(|d| d.keys().cloned())
                .collect()
        })
        .unwrap_or_default();
    let server_dep = deps.iter().any(|d| {
        matches!(d.as_str(), "express" | "fastify" | "koa" | "hono" | "@nestjs/core" | "next" | "nuxt" | "@remix-run/node" | "socket.io")
    });
    let built_dir = BUILD_OUTPUT_DIRS
        .iter()
        .find(|d| files.contains_key(&format!("{d}/index.html")))
        .copied();

    let kind = match forced.map(str::to_ascii_lowercase).as_deref() {
        Some("static") => Kind::Static,
        Some("static-build") | Some("build") => Kind::StaticBuild,
        Some("nodejs") | Some("node") => Kind::Nodejs,
        Some("python") => Kind::Python,
        Some("php") => Kind::Php,
        Some("auto") | None | Some("") => {
            if has("Dockerfile") || has("docker-compose.yml") || has("compose.yaml") {
                notes.push("A Dockerfile/compose file was found; it is ignored here. Single containers are started from the Docker page; your AI assistant can run the Dockerfile or a compose file as containers on this website (MCP tools deploy_docker / deploy_compose).".into());
            }
            // PHP first: Laravel & co. ship a package.json with a Vite
            // `build` script that is only for their assets.
            if has("index.php") || has("artisan") || (has("composer.json") && !(pkg.is_some() && server_dep)) {
                Kind::Php
            } else if pkg.is_some() && server_dep {
                Kind::Nodejs
            } else if pkg.is_some() && built_dir.is_none() && scripts.as_ref().is_some_and(|s| s.contains_key("build")) {
                Kind::StaticBuild
            } else if let Some(dir) = built_dir.filter(|_| !has("index.html")) {
                notes.push(format!("Deploying the built site from {dir}/."));
                let sub = subtree(&files, dir);
                let spa = looks_like_spa(&sub);
                return Ok(Prepared { kind: Kind::Static, files: sub, spa, notes });
            } else if pkg.is_some() && scripts.as_ref().is_some_and(|s| s.contains_key("start")) {
                Kind::Nodejs
            } else if has("requirements.txt") || has("pyproject.toml") || has("app.py") || has("main.py") || has("wsgi.py") || has("manage.py") {
                Kind::Python
            } else if has("index.html") {
                Kind::Static
            } else {
                return Err(AppError::Validation(
                    "could not tell what this project is: no index.html, package.json, requirements.txt or index.php at the top level".into(),
                ));
            }
        }
        Some(other) => return Err(AppError::Validation(format!("unknown type '{other}' (use auto, static, static-build, nodejs, python or php)"))),
    };

    let mut files = files;
    if kind == Kind::Static || (kind == Kind::Php && php_framework(&files) == "plain") {
        // Never publish secrets that came along with the site.
        let before = files.len();
        files.retain(|k, _| !k.split('/').any(|p| p.starts_with(".env")));
        if files.len() != before {
            notes.push("Removed .env files: they would be publicly downloadable from this site. Use a config.php outside public view, or app env vars, for secrets.".into());
        }
    }
    let spa = kind == Kind::Static && looks_like_spa(&files);
    Ok(Prepared { kind, files, spa, notes })
}

/// Pack files into a tar.gz (the format `extract_archive_pub` validates).
pub fn pack_tar_gz(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, AppError> {
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tb = tar::Builder::new(enc);
    for (path, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_entry_type(tar::EntryType::Regular);
        tb.append_data(&mut h, path, data.as_slice())
            .map_err(|e| AppError::Internal(format!("pack archive: {e}")))?;
    }
    let enc = tb.into_inner().map_err(|e| AppError::Internal(format!("pack archive: {e}")))?;
    let mut out = enc.finish().map_err(|e| AppError::Internal(format!("pack archive: {e}")))?;
    out.flush().ok();
    Ok(out)
}

/// Build front-end source as the hosting user and return the output files.
pub async fn build_static(
    files: &BTreeMap<String, Vec<u8>>,
    sys_user: &str,
    home: &str,
) -> Result<(BTreeMap<String, Vec<u8>>, Vec<String>), AppError> {
    crate::services::system_user::validate_username(sys_user)?;
    let stage = format!("{home}/.amira-builds/{}", uuid::Uuid::new_v4());
    let tar = {
        let files = files.clone();
        tokio::task::spawn_blocking(move || pack_tar_gz(&files))
            .await
            .map_err(|e| AppError::Internal(format!("pack failed: {e}")))??
    };
    crate::mcp::tools::deploy::extract_archive_pub(tar, &stage, sys_user).await?;

    let run = |args: Vec<&'static str>| {
        let stage = stage.clone();
        let sys_user = sys_user.to_owned();
        async move {
            let mut cmd = crate::sudo::Sudo::new();
            cmd.args(["-u", &sys_user, "-H", "--", "/usr/local/bin/npm", "--prefix", &stage])
                .args(&args)
                .env("CI", "1")
                .kill_on_drop(true);
            match tokio::time::timeout(BUILD_TIMEOUT, cmd.output()).await {
                Err(_) => Err(AppError::Validation(format!("`npm {}` took longer than {} minutes", args.join(" "), BUILD_TIMEOUT.as_secs() / 60))),
                Ok(Err(e)) => Err(AppError::SystemCommand(format!("cannot run npm: {e}"))),
                Ok(Ok(out)) => {
                    let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                    let tail: String = log.lines().rev().take(15).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
                    if out.status.success() { Ok(tail) } else {
                        Err(AppError::Validation(format!("`npm {}` failed:\n{tail}", args.join(" "))))
                    }
                }
            }
        }
    };

    let result: Result<(BTreeMap<String, Vec<u8>>, Vec<String>), AppError> = async {
        let install = if files.contains_key("package-lock.json") { vec!["ci", "--no-audit", "--no-fund"] } else { vec!["install", "--no-audit", "--no-fund"] };
        run(install).await?;
        let tail = run(vec!["run", "build"]).await?;
        // Read the output folder back AS THE SITE USER (tar of the folder,
        // parsed here). The build ran their code, so its output is read with
        // the site user's own access, never the panel's, and links are left
        // out.
        for dir in BUILD_OUTPUT_DIRS {
            let out_dir = format!("{stage}/{dir}");
            let has_index = crate::services::system_user::run_as_user(
                sys_user,
                &["test", "-f", &format!("{out_dir}/index.html")],
            )
            .await
            .is_ok();
            if has_index {
                let built = read_dir_files_as_user(sys_user, &out_dir).await?;
                return Ok((built, vec![format!("Built on the server with `npm run build`; deployed {dir}/."), format!("Build log (end):\n{tail}")]));
            }
        }
        Err(AppError::Validation("the build finished but produced no dist/, build/ or out/ folder with an index.html".into()))
    }
    .await;

    let _ = crate::sudo::Sudo::new()
        .args(["-u", sys_user, "--", "rm", "-rf", "--", &stage])
        .output()
        .await;
    result
}

/// The regular files under `root`, read by `tar -c` running as `sys_user`
/// (symlinks, devices and anything under .git/ or node_modules/ left out).
pub async fn read_dir_files_as_user(sys_user: &str, root: &str) -> Result<BTreeMap<String, Vec<u8>>, AppError> {
    use tokio::io::AsyncReadExt;
    crate::services::system_user::validate_username(sys_user)?;
    // The build output is the tenant's: its size is not trusted. node_modules
    // and .git are left out by tar itself, holes of sparse files are not
    // expanded (`--sparse`), and at most a little more than the deploy limit
    // is read before the stream is cut and refused.
    let mut child = crate::sudo::Sudo::new()
        .args(build_output_tar_args(sys_user, root))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("read build output: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::SystemCommand("read build output: no stdout".to_owned()))?;
    let cap = BUILD_OUTPUT_STREAM_CAP;
    let mut buf = Vec::new();
    stdout
        .take(cap + 1)
        .read_to_end(&mut buf)
        .await
        .map_err(|e| AppError::SystemCommand(format!("read build output: {e}")))?;
    if buf.len() as u64 > cap {
        let _ = child.kill().await;
        return Err(AppError::Validation("build output is too large".into()));
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("read build output: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "read build output: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    tokio::task::spawn_blocking(move || files_from_tar(&buf))
        .await
        .map_err(|e| AppError::Internal(format!("read build output: {e}")))?
}

/// Most of the build output stream read into memory: the deploy limit plus
/// room for tar headers.
const BUILD_OUTPUT_STREAM_CAP: u64 = MAX_KEPT_BYTES + 16 * 1024 * 1024;

/// `sudo -u <user> -- tar …` reading a build output folder.
fn build_output_tar_args(sys_user: &str, root: &str) -> Vec<String> {
    [
        "--non-interactive", "-u", sys_user, "--", "tar", "--sparse",
        "--exclude=./node_modules", "--exclude=./.git", "-c", "-f", "-", "-C", root, ".",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Regular files of a tar stream, keyed by their relative path.
fn files_from_tar(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, AppError> {
    use std::io::Read;
    let mut out = BTreeMap::new();
    let mut total = 0u64;
    let mut archive = tar::Archive::new(bytes);
    for entry in archive.entries().map_err(|e| AppError::Io(format!("read build output: {e}")))? {
        let mut entry = entry.map_err(|e| AppError::Io(format!("read build output: {e}")))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().map_err(|e| AppError::Io(e.to_string()))?.into_owned();
        let mut parts = Vec::new();
        for c in path.components() {
            match c {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
                _ => return Err(AppError::Validation("build output has an unsafe path".into())),
            }
        }
        if parts.is_empty() || parts.iter().any(|p| p == ".git" || p == "node_modules") {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(|e| AppError::Io(e.to_string()))?;
        total += data.len() as u64;
        if total > MAX_KEPT_BYTES || out.len() >= MAX_FILES {
            return Err(AppError::Validation("build output is too large".into()));
        }
        out.insert(parts.join("/"), data);
    }
    Ok(out)
}

/// Per-site nginx snippet section for the single-page-app fallback.
pub const SPA_SECTION: &str = "spa";

/// Single-page apps: unknown paths without a file extension serve
/// index.html; a missing asset still 404s. Only ever reached after nginx
/// itself answered 404, so it never overrides another location (ACME,
/// PHP, directory privacy) and adds no `location /` that could clash with
/// other snippets.
pub const SPA_CONF: &str = r#"# Single-page app: in-app links like /about serve index.html
error_page 404 = @amira_spa;
location @amira_spa {
    if ($uri ~ "\.[A-Za-z0-9]{1,8}$") {
        return 404;
    }
    rewrite ^ /index.html last;
}
"#;

/// Whether Nginx's `spa.conf` of `domain` is the panel's fallback
/// (`webserver::foreign::nginx_spa`): for the local proxy, which notes it.
pub(crate) async fn nginx_spa_state(paths: &crate::config::PathsConfig, domain: &str) -> Result<bool, String> {
    crate::services::webserver::foreign::nginx_spa_any(Path::new(&paths.nginx_snippets_dir), domain).await
}

/// Whether a panel file has the mode the panel writes (0644). Releases up
/// to 1.28.6 wrote 0600: a writer that finds its text right but not this
/// mode writes the file again, so modes converge. A file that
/// cannot be looked at counts as not right.
#[must_use]
pub fn panel_mode_ok(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o644)
}

/// The path of `domain`'s `spa.conf` (for a caller's Nginx transaction).
pub(crate) fn spa_conf_path(paths: &crate::config::PathsConfig, domain: &str) -> String {
    format!("{}/{domain}/{SPA_SECTION}.conf", paths.nginx_snippets_dir)
}

/// Write the panel's `spa.conf` for `domain` on Nginx, without a reload or
/// `nginx -t` of its own (the caller's transaction does both).
pub(crate) async fn write_spa_conf_unchecked(paths: &crate::config::PathsConfig, domain: &str) -> Result<(), AppError> {
    crate::services::nginx_includes::write_include_unchecked(paths, domain, SPA_SECTION, SPA_CONF).await
}

/// Outcome of a deploy, as returned by the upload API and stored in history.
pub struct DeployOutcome {
    pub kind: Kind,
    pub spa: bool,
    pub notes: Vec<String>,
    pub details: serde_json::Value,
}

/// Turn the SPA fallback on or off for a site; on a failed `nginx -t` the
/// snippet is taken out again. Returns a note for the user on failure.
async fn set_spa_fallback(paths: &crate::config::PathsConfig, domain: &str, on: bool) -> Option<String> {
    use crate::services::{nginx, nginx_includes};
    let existed = if crate::services::webserver::is_miraserve() {
        crate::services::webserver::miraserve::has_spa(domain).await
    } else {
        nginx::sudo_read_config(&format!("{}/{domain}/{SPA_SECTION}.conf", paths.nginx_snippets_dir)).await.is_ok()
    };
    if !on && !existed {
        return None;
    }
    let written = if on {
        nginx_includes::write_include(paths, domain, SPA_SECTION, SPA_CONF).await
    } else {
        nginx_includes::remove_include(paths, domain, SPA_SECTION).await
    };
    if let Err(e) = written {
        return Some(format!("Could not set the single-page-app fallback: {e}"));
    }
    if let Err(e) = nginx::reload_nginx().await {
        if on {
            let _ = nginx_includes::remove_include(paths, domain, SPA_SECTION).await;
            let _ = nginx::reload_nginx().await;
        }
        return Some(format!("Could not set the single-page-app fallback: {e}"));
    }
    None
}

/// Build (if needed), publish and start a prepared project on `domain_name`.
pub async fn run_deploy(
    state: &std::sync::Arc<crate::state::AppState>,
    user: &crate::models::AuthUser,
    domain_name: &str,
    prepared: Prepared,
    clean: bool,
    entry_point: Option<String>,
) -> Result<DeployOutcome, AppError> {
    use crate::mcp::tools::deploy;
    use base64::Engine;

    let (_docroot, sys_user, _) = deploy::resolve_domain_context(domain_name, user, state).await?;
    let home = format!("{}/{}", state.config.paths.home_base, sys_user);
    let mut notes = prepared.notes;
    let mut spa = prepared.spa;
    let kind = prepared.kind;

    let php_mode = (kind == Kind::Php).then(|| php_framework(&prepared.files));
    if prepared.files.contains_key("artisan") && php_mode == Some("composer") {
        notes.push("Laravel project: dependencies are installed with Composer and public/ is served. Set APP_KEY and the database in .env.".into());
    }
    // Every deploy needs an active owner account; a build runs `npm` as the
    // site user, so it also needs a plan that includes Node.js (as the MCP
    // runtime deploys).
    let owner: Option<(uuid::Uuid, String)> = sqlx::query_as(
        "SELECT a.id, a.status FROM domains d JOIN accounts a ON a.id = d.account_id WHERE lower(d.domain) = lower($1)",
    )
    .bind(domain_name)
    .fetch_optional(&state.db)
    .await?;
    let (owner_id, owner_status) = owner.ok_or(AppError::NotFound)?;
    if owner_status != "active" {
        return Err(AppError::Forbidden);
    }
    let files = if kind == Kind::StaticBuild {
        deploy::ensure_runtime_allowed(state, owner_id, "nodejs").await?;
        let (built, build_notes) = build_static(&prepared.files, &sys_user, &home).await?;
        notes.extend(build_notes);
        spa = built.keys().filter(|k| k.ends_with(".html")).count() == 1;
        built
    } else {
        prepared.files
    };

    let tar = tokio::task::spawn_blocking(move || pack_tar_gz(&files))
        .await
        .map_err(|e| AppError::Internal(format!("pack failed: {e}")))??;
    let mut args = serde_json::json!({
        "domain": domain_name,
        "archive": base64::engine::general_purpose::STANDARD.encode(&tar),
        "clean": clean,
    });
    if let Some(ep) = entry_point {
        args["entry_point"] = serde_json::json!(ep);
    }
    if let Some(mode) = php_mode {
        args["framework"] = serde_json::json!(mode);
    }

    let result = match kind {
        Kind::Static | Kind::StaticBuild => deploy::deploy_static(args, user, state).await,
        Kind::Nodejs => deploy::deploy_nodejs(args, user, state).await,
        Kind::Python => deploy::deploy_python(args, user, state).await,
        Kind::Php => deploy::deploy_php(args, user, state).await,
    }
    // A deploy failure is about the user's own project (npm errors, missing
    // entry file): show it instead of a generic "system command failed".
    .map_err(|e| match e {
        AppError::SystemCommand(m) | AppError::Io(m) => AppError::Validation(format!("deploy failed: {m}")),
        other => other,
    })?;
    let text = result.content.first().map(|c| c.text.clone()).unwrap_or_default();
    if result.is_error == Some(true) {
        return Err(AppError::Validation(text));
    }
    let mut details: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "message": text }));
    if let Some(extra) = details.get("notes").and_then(|n| n.as_array()) {
        notes.extend(extra.iter().filter_map(|n| n.as_str().map(str::to_owned)));
    }
    // The Deploy page shows a note starting with "Build log" as a log.
    if let Some(log) = details.get("build_log").and_then(|l| l.as_str()).filter(|l| !l.trim().is_empty()) {
        notes.push("Built on the server with `npm run build`.".into());
        notes.push(format!("Build log (end):\n{log}"));
    }
    if let Some(obj) = details.as_object_mut() {
        obj.remove("build_log");
        obj.remove("pm2_output");
    }

    // Only static sites keep the index.html fallback; an app answers its own
    // routes.
    let static_site = matches!(kind, Kind::Static | Kind::StaticBuild);
    let want_spa = static_site && spa;
    if let Some(note) = set_spa_fallback(&state.config.paths, domain_name, want_spa).await {
        notes.push(note);
    } else if want_spa {
        notes.push("Single-page app detected: unknown paths serve index.html so in-app links work.".into());
    }
    Ok(DeployOutcome { kind, spa: want_spa, notes, details })
}

/// One row of a site's deploy history.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct SiteDeploy {
    pub id: uuid::Uuid,
    pub source: String,
    pub trigger: String,
    pub commit_hash: Option<String>,
    pub commit_message: Option<String>,
    pub status: String,
    pub detected: Option<String>,
    pub notes: Option<serde_json::Value>,
    pub error: Option<String>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The latest deploys of a site, newest first.
pub async fn list_deploys(db: &sqlx::PgPool, domain_id: uuid::Uuid) -> Result<Vec<SiteDeploy>, AppError> {
    Ok(sqlx::query_as::<_, SiteDeploy>(
        "SELECT id, source, trigger, commit_hash, commit_message, status, detected, notes, error, started_at, finished_at \
         FROM site_deploys WHERE domain_id = $1 ORDER BY started_at DESC LIMIT 30",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await?)
}

/// Record a deploy in the site's history (`site_deploys`).
pub async fn record_deploy(
    db: &sqlx::PgPool,
    domain_id: uuid::Uuid,
    account_id: uuid::Uuid,
    source: &str,
    trigger: &str,
    commit: Option<(&str, &str)>,
) -> Option<uuid::Uuid> {
    sqlx::query_scalar(
        "INSERT INTO site_deploys (domain_id, account_id, source, trigger, commit_hash, commit_message, status) \
         VALUES ($1, $2, $3, $4, $5, $6, 'running') RETURNING id",
    )
    .bind(domain_id)
    .bind(account_id)
    .bind(source)
    .bind(trigger)
    .bind(commit.map(|c| c.0))
    .bind(commit.map(|c| c.1))
    .fetch_one(db)
    .await
    .map_err(|e| tracing::warn!(error = %e, "could not record deploy"))
    .ok()
}

/// Finish a history row with the outcome.
pub async fn finish_deploy(db: &sqlx::PgPool, id: Option<uuid::Uuid>, outcome: &Result<DeployOutcome, AppError>) {
    let Some(id) = id else { return };
    let (status, detected, notes, error) = match outcome {
        Ok(o) => ("success", Some(o.kind.as_str()), serde_json::json!(o.notes), None),
        Err(e) => ("failed", None, serde_json::json!([]), Some(e.to_string())),
    };
    let _ = sqlx::query(
        "UPDATE site_deploys SET status = $2, detected = $3, notes = $4, error = $5, finished_at = NOW() WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(detected)
    .bind(notes)
    .bind(error)
    .execute(db)
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_of(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            for (p, c) in entries {
                z.start_file(*p, opts).unwrap();
                z.write_all(c.as_bytes()).unwrap();
            }
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn built_spa_in_wrapper_folder_is_static_with_fallback() {
        let z = zip_of(&[
            ("my-app/package.json", r#"{"scripts":{"build":"vite build"},"dependencies":{"react":"18"}}"#),
            ("my-app/src/main.jsx", "x"),
            ("my-app/node_modules/react/index.js", "x"),
            ("my-app/dist/index.html", r#"<div id="root"></div><script type="module" src="/assets/a.js"></script>"#),
            ("my-app/dist/assets/a.js", "x"),
        ]);
        let p = prepare(&z, None).unwrap();
        assert_eq!(p.kind, Kind::Static);
        assert!(p.spa);
        assert!(p.files.contains_key("index.html") && p.files.contains_key("assets/a.js"));
        assert!(!p.files.keys().any(|k| k.contains("node_modules")));
    }

    #[test]
    fn source_without_build_output_is_built() {
        let z = zip_of(&[("package.json", r#"{"scripts":{"build":"vite build"},"devDependencies":{"vite":"5"}}"#), ("index.html", "<script type=\"module\" src=\"/src/main.js\"></script>")]);
        assert_eq!(prepare(&z, None).unwrap().kind, Kind::StaticBuild);
    }

    #[test]
    fn express_app_is_node_and_python_and_php_detected() {
        let z = zip_of(&[("package.json", r#"{"scripts":{"start":"node server.js"},"dependencies":{"express":"4"}}"#), ("server.js", "x")]);
        assert_eq!(prepare(&z, None).unwrap().kind, Kind::Nodejs);
        assert_eq!(prepare(&zip_of(&[("app.py", "x"), ("requirements.txt", "flask")]), None).unwrap().kind, Kind::Python);
        assert_eq!(prepare(&zip_of(&[("index.php", "<?php")]), None).unwrap().kind, Kind::Php);
    }

    #[test]
    fn plain_php_site_is_php_without_composer() {
        let p = prepare(&zip_of(&[("site/index.php", "<?php echo 1;"), ("site/inc/db.php", "<?php"), ("site/.env", "X=1")]), None).unwrap();
        assert_eq!(p.kind, Kind::Php);
        assert_eq!(php_framework(&p.files), "plain");
        assert!(!p.files.contains_key(".env"));
        // Forcing "php" on the same upload gives the same plain mode.
        let p = prepare(&zip_of(&[("index.php", "<?php")]), Some("php")).unwrap();
        assert_eq!((p.kind, php_framework(&p.files)), (Kind::Php, "plain"));
    }

    #[test]
    fn laravel_project_is_composer_php_not_a_vite_build() {
        let p = prepare(
            &zip_of(&[
                ("artisan", "#!/usr/bin/env php"),
                ("composer.json", r#"{"require":{"laravel/framework":"^11"}}"#),
                ("package.json", r#"{"scripts":{"build":"vite build"},"devDependencies":{"vite":"5"}}"#),
                ("public/index.php", "<?php"),
                (".env", "APP_KEY="),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(p.kind, Kind::Php);
        assert_eq!(php_framework(&p.files), "composer");
        assert!(p.files.contains_key(".env"), "a Composer project keeps .env (public/ is served)");
    }

    #[test]
    fn django_and_nextjs_are_detected() {
        let dj = zip_of(&[("manage.py", "x"), ("mysite/wsgi.py", "x"), ("mysite/settings.py", "x")]);
        assert_eq!(prepare(&dj, None).unwrap().kind, Kind::Python);
        let next = zip_of(&[("package.json", r#"{"scripts":{"build":"next build","start":"next start"},"dependencies":{"next":"15"}}"#), ("app/page.tsx", "x")]);
        assert_eq!(prepare(&next, None).unwrap().kind, Kind::Nodejs);
    }

    #[test]
    fn static_site_drops_env_and_multi_page_is_not_spa() {
        let p = prepare(&zip_of(&[("index.html", "<h1>a</h1>"), ("about.html", "b"), (".env", "SECRET=1")]), None).unwrap();
        assert_eq!(p.kind, Kind::Static);
        assert!(!p.spa);
        assert!(!p.files.contains_key(".env"));
    }

    #[test]
    fn dockerfile_project_gets_a_note_and_forced_types_work() {
        let p = prepare(&zip_of(&[("Dockerfile", "FROM nginx"), ("index.html", "<h1>a</h1>")]), None).unwrap();
        assert_eq!(p.kind, Kind::Static);
        assert!(p.notes.iter().any(|n| n.contains("Dockerfile")));
        let z = zip_of(&[("index.html", "x")]);
        assert_eq!(prepare(&z, Some("static-build")).unwrap().kind, Kind::StaticBuild);
        assert_eq!(prepare(&z, Some("node")).unwrap().kind, Kind::Nodejs);
        assert!(prepare(&z, Some("cobol")).is_err());
        assert!(prepare(&zip_of(&[("README.md", "x")]), None).is_err(), "unknown project types are refused");
    }

    #[test]
    fn unsafe_paths_are_refused() {
        assert!(prepare(&zip_of(&[("../evil.html", "x")]), None).is_err());
        assert!(prepare(&zip_of(&[("/abs/evil.html", "x")]), None).is_err());
        assert!(prepare(&zip_of(&[("a/../../evil.html", "x")]), None).is_err());
        assert!(prepare(b"not an archive", None).is_err());
        assert_eq!(safe_rel_path("./a\\b.html").as_deref(), Some("a/b.html"));
        assert_eq!(safe_rel_path("./"), None);
    }

    #[test]
    fn links_in_archives_are_refused() {
        // ZIP: a symlink entry (unix mode 0o120777).
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            z.start_file("index.html", opts).unwrap();
            z.write_all(b"x").unwrap();
            z.add_symlink("passwd", "/etc/passwd", opts).unwrap();
            z.finish().unwrap();
        }
        assert!(read_archive(&buf.into_inner()).is_err());

        // tar.gz: a symlink entry.
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut tb = tar::Builder::new(enc);
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        tb.append_link(&mut h, "passwd", "/etc/passwd").unwrap();
        let tgz = tb.into_inner().unwrap().finish().unwrap();
        assert!(read_archive(&tgz).is_err());
    }

    #[test]
    fn tar_streams_go_through_the_cap() {
        // The tar reader of an upload is the capped one (a bomb fails with
        // the cap's error instead of filling memory).
        let mut tar_bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "index.html", &b"abc"[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let mut ar = capped_tar_gz(&tar_bytes);
        assert_eq!(ar.entries().unwrap().count(), 1);
        assert!(read_archive(&tar_bytes).is_ok());
    }

    #[test]
    fn capped_reader_errors_past_the_cap() {
        let mut r = CappedReader::new(std::io::repeat(1).take(10), 5);
        let mut out = Vec::new();
        assert!(r.read_to_end(&mut out).is_err());
        let mut ok = CappedReader::new(std::io::repeat(1).take(5), 5);
        let mut out = Vec::new();
        assert_eq!(ok.read_to_end(&mut out).unwrap(), 5);
    }

    /// The real `tar` accepts the build-output command and leaves out
    /// node_modules and .git (run as the current user, without sudo).
    #[test]
    fn real_tar_reads_build_output_without_junk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("node_modules/x")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(root.join("index.html"), b"<h1>hi</h1>").unwrap();
        std::fs::write(root.join("assets/app.js"), b"x").unwrap();
        std::fs::write(root.join("node_modules/x/big.js"), b"junk").unwrap();
        std::fs::write(root.join(".git/HEAD"), b"ref").unwrap();
        let args = build_output_tar_args("usr_x", root.to_str().unwrap());
        let tar_args = &args[args.iter().position(|a| a == "tar").unwrap() + 1..];
        let out = std::process::Command::new("tar").args(tar_args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let files = files_from_tar(&out.stdout).unwrap();
        let names: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["assets/app.js", "index.html"]);
    }

    #[test]
    fn junk_is_skipped_and_counted() {
        assert!(is_junk("node_modules/x/index.js"));
        assert!(is_junk("app/.git/HEAD"));
        assert!(is_junk("__MACOSX/._index.html"));
        assert!(is_junk("img/.DS_Store"));
        assert!(!is_junk("src/node_modules.txt"));
        assert!(!is_junk("index.html"));
        let (files, notes) = read_archive(&zip_of(&[("index.html", "x"), (".git/config", "x"), ("Thumbs.db", "x")])).unwrap();
        assert_eq!(files.len(), 1);
        assert!(notes[0].contains("Skipped 2 files"));
        assert!(read_archive(&zip_of(&[("node_modules/a.js", "x")])).is_err(), "nothing left to deploy");
    }

    #[test]
    fn packed_archive_round_trips() {
        let mut m = BTreeMap::new();
        m.insert("index.html".to_owned(), b"hi".to_vec());
        m.insert("assets/a.js".to_owned(), b"x".to_vec());
        let (back, _) = read_archive(&pack_tar_gz(&m).unwrap()).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn spa_snippet_never_adds_a_root_location() {
        // Other per-site snippets and the server block itself own
        // `location /` / ACME / PHP; the fallback only hooks 404s.
        assert!(!SPA_CONF.contains("location /"));
        assert!(SPA_CONF.contains("error_page 404 = @amira_spa;"));
        assert_eq!(SPA_CONF.matches('{').count(), SPA_CONF.matches('}').count());
    }
}
