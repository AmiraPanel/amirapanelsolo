//! MiraServe variant: one access log per site, in the Nginx product's format.
//!
//! MiraServe writes one access log for the whole server (`--access-log`,
//! rotated by MiraServe itself with `--log-max-bytes`/`--log-keep`; the
//! unit's drop-in sets all three). A request line carries the hostname and,
//! since MiraServe 595f6f9, the response size. This task follows that file
//! and appends each request to `<site_log_dir>/<domain>.access.log` as an
//! Nginx Combined line plus `rt=<seconds>` — the `amira` format every reader
//! in the panel already understands (statistics with bandwidth, the live
//! view, the log viewer, the AI guard).
//!
//! An install without `--access-log` has its request lines
//! in `miraserve.log` (older line format, no size). Both are read.
//!
//! Requests for the panel's own names, and for names no site has, are not
//! written anywhere.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use amira_miraserve::accesslog;
use serde::{Deserialize, Serialize};

use super::miraserve::Runtime;

/// Where reading stopped, kept across panel restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Position {
    pub inode: u64,
    pub offset: u64,
}

/// At most this much of the log per round (a burst is caught up over a few rounds).
const MAX_CHUNK: u64 = 8 * 1024 * 1024;

/// The site a hostname belongs to: the name itself, or without `www.`.
fn site_of<'a>(host: &'a str, sites: &HashSet<String>) -> Option<&'a str> {
    if sites.contains(host) {
        return Some(host);
    }
    host.strip_prefix("www.").filter(|bare| sites.contains(*bare))
}

/// Turn a piece of MiraServe's log into per-site lines.
#[must_use]
pub fn split(chunk: &str, sites: &HashSet<String>) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for line in chunk.lines() {
        let Some(parsed) = accesslog::parse_line(line) else { continue };
        let Some(domain) = parsed.hostname().and_then(|h| site_of(h, sites)) else { continue };
        let Some(combined) = accesslog::combined_line(&parsed) else { continue };
        let buf = out.entry(domain.to_owned()).or_default();
        buf.push_str(&combined);
        buf.push('\n');
    }
    out
}

fn append(site_log_dir: &Path, per_site: &BTreeMap<String, String>) -> std::io::Result<()> {
    for (domain, lines) in per_site {
        let path = site_log_dir.join(format!("{domain}.access.log"));
        let mut out = std::fs::OpenOptions::new().append(true).create(true).mode(0o640).open(&path)?;
        out.write_all(lines.as_bytes())?;
    }
    Ok(())
}

/// MiraServe rotated the log (`<log>` → `<log>.1` → `<log>.2` …): read what
/// was not yet read of the file this task was following. Returns how many
/// site files were written; nothing when that file is no longer there.
fn drain_rotated(log: &Path, site_log_dir: &Path, sites: &HashSet<String>, pos: Position) -> std::io::Result<usize> {
    for n in 1..=9 {
        let mut name = log.as_os_str().to_owned();
        name.push(format!(".{n}"));
        let Ok(mut old) = std::fs::File::open(Path::new(&name)) else { break };
        let meta = old.metadata()?;
        if meta.ino() != pos.inode {
            continue;
        }
        if pos.offset >= meta.len() {
            return Ok(0);
        }
        old.seek(SeekFrom::Start(pos.offset))?;
        let mut buf = Vec::new();
        // A rotated file is complete; the cap only guards against a wrong offset.
        old.take(8 * MAX_CHUNK).read_to_end(&mut buf)?;
        let per_site = split(&String::from_utf8_lossy(&buf), sites);
        append(site_log_dir, &per_site)?;
        return Ok(per_site.len());
    }
    Ok(0)
}

/// Read what is new in `log` since `pos` (whole lines only) and append it to
/// the per-site files. Returns the new position and how many site files were
/// written. After a rotation the rest of the old file is read first, then
/// the new one from its start; a truncated log is read from its start; the
/// very first run starts at the end (old requests are not replayed).
pub fn step(log: &Path, site_log_dir: &Path, sites: &HashSet<String>, pos: Option<Position>) -> std::io::Result<(Position, usize)> {
    let mut file = std::fs::File::open(log)?;
    let meta = file.metadata()?;
    let (inode, len) = (meta.ino(), meta.len());
    let mut written_before = 0;
    let start = match pos {
        None => return Ok((Position { inode, offset: len }, 0)),
        Some(p) if p.inode != inode => {
            written_before = drain_rotated(log, site_log_dir, sites, p)?;
            0
        }
        Some(p) if p.offset > len => 0,
        Some(p) => p.offset,
    };
    if start == len {
        return Ok((Position { inode, offset: len }, written_before));
    }
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.take(MAX_CHUNK).read_to_end(&mut buf)?;
    // Only whole lines: the rest is read next time.
    let Some(last_newline) = buf.iter().rposition(|b| *b == b'\n') else {
        // One line longer than the chunk cannot be a request line: skip it.
        let skip = if buf.len() as u64 >= MAX_CHUNK { buf.len() as u64 } else { 0 };
        return Ok((Position { inode, offset: start + skip }, written_before));
    };
    let text = String::from_utf8_lossy(&buf[..=last_newline]);
    let per_site = split(&text, sites);
    append(site_log_dir, &per_site)?;
    Ok((Position { inode, offset: start + last_newline as u64 + 1 }, written_before + per_site.len()))
}

/// The file to follow: the configured one — or, for an older solo.toml
/// (`access_log = ".../miraserve.log"`) on a server whose
/// unit now passes `--access-log`, the `access.log` next to it.
fn followed_log(configured: &str) -> PathBuf {
    let path = PathBuf::from(configured);
    if path.file_name().is_some_and(|n| n == "miraserve.log") {
        let sibling = path.with_file_name("access.log");
        if sibling.exists() {
            return sibling;
        }
    }
    path
}

fn site_names(rt: &Runtime) -> HashSet<String> {
    let mut names = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(Path::new(&rt.cfg.state_dir).join("sites")) {
        for entry in rd.flatten() {
            if let Some(name) = entry.file_name().to_str().and_then(|n| n.strip_suffix(".json")) {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

/// Background task: follow MiraServe's log for as long as the panel runs.
pub async fn run(rt: &'static Runtime) {
    if rt.cfg.access_log.is_empty() {
        return;
    }
    let log = followed_log(&rt.cfg.access_log);
    let out_dir = PathBuf::from(&rt.cfg.site_log_dir);
    let pos_file = Path::new(&rt.cfg.state_dir).join("access-log.position");
    let mut pos: Option<Position> = std::fs::read_to_string(&pos_file).ok().and_then(|t| serde_json::from_str(&t).ok());
    let mut warned = false;
    loop {
        let (log2, out2, sites) = (log.clone(), out_dir.clone(), site_names(rt));
        let result = tokio::task::spawn_blocking(move || step(&log2, &out2, &sites, pos)).await;
        match result {
            Ok(Ok((next, _))) => {
                if Some(next) != pos {
                    pos = Some(next);
                    if let Ok(text) = serde_json::to_string(&next) {
                        let _ = std::fs::write(&pos_file, text);
                    }
                }
                warned = false;
            }
            Ok(Err(e)) => {
                if !warned {
                    tracing::warn!(log = %log.display(), error = %e, "MiraServe's log cannot be read or the per-site logs cannot be written: visitor statistics stand still");
                    warned = true;
                }
            }
            Err(e) => tracing::warn!(error = %e, "access log task failed"),
        }
        // Every half second, so per-site lines are not late.
        // A round with nothing new is a stat and a read of nothing.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(host: &str, path: &str, status: u16) -> String {
        format!("2026-11-20T11:02:13.551204Z  INFO http request completed request_id=x proto=\"h2\" host={host} method=GET target={path} status={status} latency_us=1500 client_ip=203.0.113.9 peer_ip=203.0.113.9 user_agent=\"UA\" referer= redacted=true\n")
    }

    fn sites() -> HashSet<String> {
        ["a.example", "b.example"].iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn requests_go_to_their_site_and_nowhere_else() {
        let log = [line("a.example", "/1", 200), line("www.a.example:443", "/2", 404), line("b.example", "/3", 200), line("panel.example", "/api", 200), "2026 WARN something else\n".to_owned()].concat();
        let out = split(&log, &sites());
        assert_eq!(out.len(), 2);
        assert_eq!(out["a.example"].lines().count(), 2);
        assert_eq!(out["b.example"], "203.0.113.9 - - [20/Nov/2026:11:02:13 +0000] \"GET /3 HTTP/2.0\" 200 0 \"-\" \"UA\" rt=0.002\n");
    }

    #[test]
    fn follows_the_log_across_appends_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("miraserve.log");
        let out = dir.path().join("sites");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(&log, line("a.example", "/old", 200)).unwrap();

        // First run: start at the end, nothing replayed.
        let (pos, n) = step(&log, &out, &sites(), None).unwrap();
        assert_eq!(n, 0);
        assert!(!out.join("a.example.access.log").exists());

        // Two whole lines and half a line.
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        let half = line("b.example", "/half", 200);
        write!(f, "{}{}{}", line("a.example", "/new", 200), line("b.example", "/b", 500), &half[..40]).unwrap();
        let (pos, n) = step(&log, &out, &sites(), Some(pos)).unwrap();
        assert_eq!(n, 2);
        assert!(std::fs::read_to_string(out.join("a.example.access.log")).unwrap().contains("GET /new "));
        // The rest of the half line arrives.
        write!(f, "{}", &half[40..]).unwrap();
        let (pos, _) = step(&log, &out, &sites(), Some(pos)).unwrap();
        assert_eq!(std::fs::read_to_string(out.join("b.example.access.log")).unwrap().lines().count(), 2);
        // Nothing new: nothing written.
        assert_eq!(step(&log, &out, &sites(), Some(pos)).unwrap(), (pos, 0));

        // Rotated with copytruncate: shorter than the saved offset → from the start.
        std::fs::write(&log, line("a.example", "/after-rotate", 200)).unwrap();
        let (_, n) = step(&log, &out, &sites(), Some(pos)).unwrap();
        assert_eq!(n, 1);
        assert!(std::fs::read_to_string(out.join("a.example.access.log")).unwrap().contains("/after-rotate"));
    }

    /// A line of MiraServe f4c2ef2 (`--access-log`): size, no quotes.
    fn new_line(host: &str, path: &str, bytes: u64) -> String {
        format!("2026-11-21T13:42:11.257195Z  INFO http request completed request_id=x proto=\"h1\" host={host} method=GET target={path} status=200 bytes_sent={bytes} body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=2216 client_ip=203.0.113.9 peer_ip=203.0.113.9 user_agent=Mozilla/5.0 (X11) referer=https://ref.example/ redacted=true\n")
    }

    /// MiraServe fd79962: a plain-HTTP request's line ends in ` scheme="http"`.
    /// The site log gets the same Combined line as for HTTPS — the size for
    /// the bandwidth, the referer and the agent for the statistics, the
    /// status and the address for the guard and fail2ban.
    #[test]
    fn a_plain_http_request_reaches_the_site_log_like_an_https_one() {
        let https = "2026-11-24T10:00:00.000001Z  INFO http request completed request_id=x proto=\"h1\" host=\"a.example\" method=\"GET\" target=\"/big.zip\" status=200 bytes_sent=405264 body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=2216 client_ip=203.0.113.9 peer_ip=203.0.113.9 user_agent=\"Mozilla/5.0 (X11)\" referer=\"https://ref.example/\" redacted=true";
        let http = format!("{https} scheme=\"http\"");
        let a = split(&format!("{https}\n"), &sites());
        let b = split(&format!("{http}\n"), &sites());
        assert_eq!(a, b);
        assert_eq!(b["a.example"], "203.0.113.9 - - [24/Nov/2026:10:00:00 +0000] \"GET /big.zip HTTP/1.1\" 200 405264 \"https://ref.example/\" \"Mozilla/5.0 (X11)\" rt=0.002\n");
        let parsed = crate::services::analytics_classify::parse_line(b["a.example"].trim_end()).expect("the statistics read it");
        assert_eq!(parsed.status, 200);
    }

    #[test]
    fn the_size_reaches_the_site_log_for_the_bandwidth_figures() {
        let out = split(&new_line("a.example", "/big.zip", 405_264), &sites());
        assert_eq!(out["a.example"], "203.0.113.9 - - [21/Nov/2026:13:42:11 +0000] \"GET /big.zip HTTP/1.1\" 200 405264 \"https://ref.example/\" \"Mozilla/5.0 (X11)\" rt=0.002\n");
    }

    #[test]
    fn nothing_is_lost_when_miraserve_rotates_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        let out = dir.path().join("sites");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(&log, new_line("a.example", "/1", 10)).unwrap();
        let (pos, _) = step(&log, &out, &sites(), None).unwrap();

        // Two more requests, then MiraServe renames the file and starts a
        // new one — all between two rounds of the task.
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        write!(f, "{}{}", new_line("a.example", "/2", 20), new_line("b.example", "/3", 30)).unwrap();
        drop(f);
        std::fs::rename(&log, dir.path().join("access.log.1")).unwrap();
        std::fs::write(&log, new_line("a.example", "/4", 40)).unwrap();

        let (pos, n) = step(&log, &out, &sites(), Some(pos)).unwrap();
        assert_eq!(n, 3, "a and b from the old file, a from the new one");
        let a = std::fs::read_to_string(out.join("a.example.access.log")).unwrap();
        assert_eq!(a.lines().map(|l| l.split(' ').nth(6).unwrap()).collect::<Vec<_>>(), ["/2", "/4"], "{a}");
        assert!(std::fs::read_to_string(out.join("b.example.access.log")).unwrap().contains("GET /3 "));
        // Not read twice.
        assert_eq!(step(&log, &out, &sites(), Some(pos)).unwrap(), (pos, 0));

        // The old file is already gone (rotated out): the new one is still read.
        std::fs::rename(&log, dir.path().join("access.log.9x")).unwrap();
        std::fs::write(&log, new_line("b.example", "/5", 50)).unwrap();
        let (_, n) = step(&log, &out, &sites(), Some(pos)).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn an_older_solo_toml_follows_the_new_access_log() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("miraserve.log");
        assert_eq!(followed_log(old.to_str().unwrap()), old);
        std::fs::write(dir.path().join("access.log"), "").unwrap();
        assert_eq!(followed_log(old.to_str().unwrap()), dir.path().join("access.log"));
        let other = dir.path().join("custom.log");
        assert_eq!(followed_log(other.to_str().unwrap()), other);
    }
}
