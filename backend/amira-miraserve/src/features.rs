//! What the installed MiraServe binary can take, asked once with `miraserve
//! check` on tiny files (no server, no root). A panel writes a feature only
//! when the binary takes it: the same panel works with an older binary (the
//! feature is refused with a clear message) and a newer one.

use std::path::Path;
use std::process::Command;

/// The features a generated configuration may use beyond the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Features {
    /// `headers { }` on a site or a route (MiraServe 564ece7).
    pub headers: bool,
    /// `if-file` / `if-regular-file` on a rewrite rule (564ece7).
    pub file_tests: bool,
    /// `access { }` and the `client-ip` condition (dabc290). Experimental.
    pub access: bool,
    /// `basic-auth` (2c6a3fc). Experimental.
    pub basic_auth: bool,
    /// `owner-dir "<dir>"` on a site: its roots must resolve inside that
    /// folder, else only that site answers 503 (announced; the commit is
    /// named when it lands).
    pub owner_dir: bool,
    /// `reload --format json` (MiraServe 013bc91): the answer says which
    /// sites were quarantined, and whether the reload was acknowledged.
    pub reload_json: bool,
    /// `acme-webroot "<dir>"` in the server block (MiraServe 1a77e01): the
    /// HTTP-01 answers for every host, before owner-dir and the routes.
    pub acme_webroot: bool,
    /// `max-streamed-answers=N` on a fastcgi-pass (MiraServe 0.1.2: PHP
    /// answers above 32 MiB are streamed instead of 502).
    #[doc(alias = "max-streamed-answers")]
    pub streamed_answers: bool,
    /// `http "serve" credentials=#true` on a site (MiraServe 0.1.3): the
    /// site answers over plain HTTP instead of redirecting, the whole-site
    /// password included. Asked as one: a binary that takes `http` but not
    /// `credentials` is treated as not having it (a password-protected site
    /// would answer 403 over HTTP).
    #[doc(alias = "http")]
    pub http_serve: bool,
    /// `deny-list` / `deny-list-exempt` in files under `/etc/miraserve/lists`
    /// and the rewrite rule `label` (MiraServe 0.1.11). Asked with `miraserve
    /// version`: the word `deny-list` on its `features:` line.
    pub deny_list: bool,
}

/// The `http` lines the `http_serve` probe asks for, each in a site of its
/// own: the shapes the renderer writes (a render test keeps them together).
/// `credentials` is asked on a site with a password, as it is written.
pub const HTTP_PROBES: [&str; 3] = [
    "    http \"redirect\"\n",
    "    http \"serve\"\n",
    "    basic-auth \"/nonexistent/amira-probe\" realm=\"probe\"\n    http \"serve\" credentials=#true\n",
];

const SERVER: &str = "server {\n    listen \"127.0.0.1:65001\" protocols=\"h2,h1\"\n}\n";

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn takes(binary: &Path, site_body: &str) -> Result<bool, String> {
    takes_with(binary, "", site_body)
}

/// [`takes`] with `server_extra` inside the server block. `Err`: the probe
/// could not be MADE (no temporary folder, the file not written, the binary
/// not started) — never the same as "the binary refuses it".
fn takes_with(binary: &Path, server_extra: &str, site_body: &str) -> Result<bool, String> {
    // A random name: a fixed name in the shared /tmp could exist already.
    let mut rnd = [0u8; 12];
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rnd)).map_err(|e| format!("/dev/urandom: {e}"))?;
    }
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("amira-ms-probe-{}-{}-{hex}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join("probe.kdl");
    let site_body = site_body.replace("{DIR}", &dir.display().to_string());
    let server_extra = server_extra.replace("{DIR}", &dir.display().to_string());
    let server = SERVER.replacen("\n}\n", &format!("\n{server_extra}}}\n"), 1);
    let text = format!("{server}site \"probe.invalid\" {{\n    root \"{}/www\"\n{site_body}    route \"/*\" {{\n        respond 503\n    }}\n}}\n", dir.display());
    let result = std::fs::write(&file, text)
        .map_err(|e| format!("{}: {e}", file.display()))
        .and_then(|()| output_within(Command::new(binary).arg("check").arg(&file)).map_err(|e| format!("{}: {e}", binary.display())))
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("is valid") || String::from_utf8_lossy(&o.stderr).contains("is valid"));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// How long one run of the binary may take: a binary that hangs (a stuck
/// file system) makes the probe fail, never wait for ever.
pub const RUN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// `command`'s output, like `Command::output`, but killed after
/// [`RUN_TIMEOUT`] (an error then). Standard input is empty.
fn output_within(command: &mut Command) -> std::io::Result<std::process::Output> {
    use std::io::Read as _;
    let mut child = command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(o) = out.as_mut() {
            let _ = o.read_to_end(&mut b);
        }
        b
    });
    let read_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(e) = err.as_mut() {
            let _ = e.read_to_end(&mut b);
        }
        b
    });
    let deadline = std::time::Instant::now() + RUN_TIMEOUT;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer within {} s", RUN_TIMEOUT.as_secs())));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    Ok(std::process::Output { status, stdout: read_out.join().unwrap_or_default(), stderr: read_err.join().unwrap_or_default() })
}

/// Whether `<binary> <command> --help` names `option`.
fn help_names(binary: &Path, command: &str, option: &str) -> bool {
    output_within(Command::new(binary).args([command, "--help"])).is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(option) || String::from_utf8_lossy(&o.stderr).contains(option))
}

/// `miraserve version`'s first line, `miraserve X.Y.Z[-pre]`: the numbers and
/// whether it is a pre-release. `None` when it does not say.
#[must_use]
pub fn version(binary: &Path) -> Option<(u64, u64, u64, bool)> {
    let out = output_within(Command::new(binary).arg("version")).ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

/// [`version`] of a text (for tests).
#[must_use]
pub fn parse_version(text: &str) -> Option<(u64, u64, u64, bool)> {
    let word = text.lines().next()?.trim().strip_prefix("miraserve ")?.split_whitespace().next()?;
    let (core, pre) = match word.split_once(['-', '+']) {
        Some((c, rest)) => (c, word.as_bytes()[c.len()] == b'-' && !rest.is_empty()),
        None => (word, false),
    };
    let mut n = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((n.next()??, n.next()??, n.next()??, pre))
}

/// Whether the binary is MiraServe 0.1.0 or later (a released version, not
/// 0.1.0-alpha): the one whose whole-site password (throttle per users file,
/// 503 under bcrypt overload, a real Retry-After) and visitor lists the panel
/// turns on by default (owner decision for Solo 1.29).
#[must_use]
pub fn is_release_0_1(version: Option<(u64, u64, u64, bool)>) -> bool {
    version.is_some_and(|(major, minor, patch, pre)| (major, minor, patch) > (0, 1, 0) || ((major, minor, patch) == (0, 1, 0) && !pre))
}

/// Ask the binary. A binary that does not run takes nothing.
#[must_use]
pub fn probe(binary: &Path) -> Features {
    try_probe(binary).unwrap_or_default()
}

/// [`probe`], but a probe that could not be MADE (no temporary folder, the
/// binary does not run, a plain site is not accepted either) is an error,
/// not "the binary takes nothing": the caller must not take a failed probe
/// for a binary without these features.
pub fn try_probe(binary: &Path) -> Result<Features, String> {
    try_probe_with_version(binary).map(|(f, _)| f)
}

/// [`try_probe`] and the binary's [`version`], from ONE run of `miraserve
/// version` (its `features:` line and its first line): never a second run
/// that could answer differently.
pub fn try_probe_with_version(binary: &Path) -> Result<(Features, Option<(u64, u64, u64, bool)>), String> {
    if !takes(binary, "")? {
        return Err(format!("{} could not be asked what it takes (it did not accept a plain site; a full or unwritable temporary folder, or the binary does not run)", binary.display()));
    }
    let (version_text, answered_version) = version_answer(binary)?;
    Ok((
        Features {
            headers: takes(binary, "    headers {\n        set \"X-Amira-Probe\" \"1\"\n    }\n")?,
            file_tests: takes(binary, "    rewrite {\n        rule \"^/amira-probe$\" deny=404 if-regular-file=#true\n    }\n")?,
            access: takes(binary, "    access {\n        allow \"192.0.2.0/24\"\n        deny \"all\"\n    }\n    rewrite {\n        rule \"^/amira-probe$\" deny=404 {\n            client-ip \"192.0.2.1\"\n        }\n    }\n")?,
            basic_auth: takes(binary, "    basic-auth \"/nonexistent/amira-probe\" realm=\"probe\"\n")?,
            owner_dir: takes(binary, "    owner-dir \"{DIR}\"\n")?,
            reload_json: help_names(binary, "reload", "--format"),
            acme_webroot: takes_with(binary, "    acme-webroot \"{DIR}\"\n", "")?,
            streamed_answers: takes(binary, "    route \"*.php\" {\n        fastcgi-pass \"unix:/run/php/amira-probe.sock\" max-streamed-answers=1\n    }\n")?,
            http_serve: takes(binary, HTTP_PROBES[0])? && takes(binary, HTTP_PROBES[1])? && takes(binary, HTTP_PROBES[2])?,
            deny_list: answered_version && features_line_has(&version_text, "deny-list"),
        },
        if answered_version { parse_version(&version_text) } else { None },
    ))
}

/// `Ok(true)`: the command succeeded; `Ok(false)`: the binary answered that
/// it has no such subcommand (its argument parser's own refusal, exit 2);
/// `Err` for every other outcome (it did not run, was killed, panicked).
fn answered(what: &str, o: &std::process::Output) -> Result<bool, String> {
    if o.status.success() {
        return Ok(true);
    }
    let err = String::from_utf8_lossy(&o.stderr);
    if o.status.code() == Some(2) && (err.contains("unrecognized subcommand") || err.contains("unexpected argument")) {
        return Ok(false);
    }
    Err(format!("{what} failed ({}): {}", o.status, err.trim().chars().take(300).collect::<String>()))
}

/// `miraserve version`'s output and whether it answered. A version that
/// answered is an answer (an older binary lacks a feature word); one that
/// did not run or failed otherwise is not: a failure must never be kept as
/// "no address lists".
fn version_answer(binary: &Path) -> Result<(String, bool), String> {
    let o = output_within(Command::new(binary).arg("version")).map_err(|e| format!("miraserve version did not run: {e}"))?;
    let answered = answered("miraserve version", &o)?;
    Ok((String::from_utf8_lossy(&o.stdout).into_owned(), answered))
}

/// Whether the `features:` line of a `miraserve version` text lists `word`
/// (comma or space separated; exact word, any position). Pure.
#[must_use]
pub fn features_line_has(text: &str, word: &str) -> bool {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix("features:"))
        .any(|rest| rest.split(|c: char| c == ',' || c.is_whitespace()).any(|w| w == word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_released_0_1_0_and_later_turn_passwords_and_visitor_lists_on() {
        assert_eq!(parse_version("miraserve 0.1.0\nplatform: x86_64-linux\n"), Some((0, 1, 0, false)));
        assert_eq!(parse_version("miraserve 0.1.0-alpha.0\n"), Some((0, 1, 0, true)));
        assert!(is_release_0_1(parse_version("miraserve 0.1.0\n")));
        assert!(is_release_0_1(parse_version("miraserve 0.1.3\n")));
        assert!(is_release_0_1(parse_version("miraserve 1.0.0-rc.1\n")));
        assert!(!is_release_0_1(parse_version("miraserve 0.1.0-alpha.0\n")), "the RCs before 0.1.0");
        assert!(!is_release_0_1(parse_version("miraserve 0.0.9\n")));
        assert!(!is_release_0_1(parse_version("something else\n")));
        assert!(!is_release_0_1(None));
    }

    #[test]
    fn the_deny_list_word_is_read_from_the_features_line_only() {
        use super::features_line_has as has;
        // 0.1.10 as it prints it.
        let old = "miraserve 0.1.10\nplatform: x86_64-linux\ndefaults: TLS 1.3 only, H3/H2/H1\nfeatures: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless\n";
        assert!(!has(old, "deny-list"));
        assert!(has(old, "writable-set"));
        // 0.1.13 as it prints it.
        let new = old.replace("try-files-extensionless\n", "try-files-extensionless, deny-list, log-redirects\n");
        assert!(has(&new, "deny-list"));
        // 0.1.14 as the released binary prints it: its new words are read,
        // `deny-list` is still found, and nothing else is asked for.
        let v014 = "miraserve 0.1.14\nplatform: x86_64-linux\ndefaults: TLS 1.3 only, X25519MLKEM768 PQC hybrid, H3/H2/H1, dual-stack IPv4+IPv6, cap-std, forbid(unsafe_code)\nfeatures: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field\n";
        assert!(has(v014, "deny-list"));
        assert!(has(v014, "rate-limit-deny-field") && has(v014, "allow-list"));
        assert_eq!(parse_version(v014), Some((0, 1, 14, false)));
        assert!(is_release_0_1(parse_version(v014)));
        // A word that only contains it, or the word on another line, is not it.
        assert!(!has(&old.replace("writable-set", "deny-list-exempt"), "deny-list"));
        assert!(!has("defaults: deny-list\nfeatures: precompressed\n", "deny-list"));
        assert!(!has("", "deny-list"));
    }

    fn stub(dir: &std::path::Path, script: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = dir.join(format!("miraserve-{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// A `version` that failed is no answer — never "no address lists".
    #[test]
    fn a_failed_version_is_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        for code in [1, 101, 127] {
            let b = stub(dir.path(), &format!("echo 'thread main panicked' >&2; exit {code}"));
            assert!(super::version_answer(&b).map(|(t, a)| a && super::features_line_has(&t, "deny-list")).is_err(), "version exit {code}");
        }
        let b = stub(dir.path(), "echo \"error: unrecognized subcommand '$1'\" >&2; exit 2");
        assert_eq!(super::version_answer(&b).map(|(t, a)| a && super::features_line_has(&t, "deny-list")), Ok(false));
        let b = stub(dir.path(), "echo 'miraserve 0.1.13'; echo 'features: precompressed, deny-list, log-redirects'");
        assert_eq!(super::version_answer(&b).map(|(t, a)| a && super::features_line_has(&t, "deny-list")), Ok(true));
        let b = stub(dir.path(), "echo 'miraserve 0.1.10'; echo 'features: precompressed'");
        assert_eq!(super::version_answer(&b).map(|(t, a)| a && super::features_line_has(&t, "deny-list")), Ok(false));
    }
}
