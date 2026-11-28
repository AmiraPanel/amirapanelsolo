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
        .and_then(|()| Command::new(binary).arg("check").arg(&file).output().map_err(|e| format!("{}: {e}", binary.display())))
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("is valid") || String::from_utf8_lossy(&o.stderr).contains("is valid"));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Whether `<binary> <command> --help` names `option`.
fn help_names(binary: &Path, command: &str, option: &str) -> bool {
    Command::new(binary).args([command, "--help"]).output().is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(option) || String::from_utf8_lossy(&o.stderr).contains(option))
}

/// `miraserve version`'s first line, `miraserve X.Y.Z[-pre]`: the numbers and
/// whether it is a pre-release. `None` when it does not say.
#[must_use]
pub fn version(binary: &Path) -> Option<(u64, u64, u64, bool)> {
    let out = Command::new(binary).arg("version").output().ok()?;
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
    if !takes(binary, "")? {
        return Err(format!("{} could not be asked what it takes (it did not accept a plain site; a full or unwritable temporary folder, or the binary does not run)", binary.display()));
    }
    Ok(Features {
        headers: takes(binary, "    headers {\n        set \"X-Amira-Probe\" \"1\"\n    }\n")?,
        file_tests: takes(binary, "    rewrite {\n        rule \"^/amira-probe$\" deny=404 if-regular-file=#true\n    }\n")?,
        access: takes(binary, "    access {\n        allow \"192.0.2.0/24\"\n        deny \"all\"\n    }\n    rewrite {\n        rule \"^/amira-probe$\" deny=404 {\n            client-ip \"192.0.2.1\"\n        }\n    }\n")?,
        basic_auth: takes(binary, "    basic-auth \"/nonexistent/amira-probe\" realm=\"probe\"\n")?,
        owner_dir: takes(binary, "    owner-dir \"{DIR}\"\n")?,
        reload_json: help_names(binary, "reload", "--format"),
        acme_webroot: takes_with(binary, "    acme-webroot \"{DIR}\"\n", "")?,
        streamed_answers: takes(binary, "    route \"*.php\" {\n        fastcgi-pass \"unix:/run/php/amira-probe.sock\" max-streamed-answers=1\n    }\n")?,
        http_serve: takes(binary, HTTP_PROBES[0])? && takes(binary, HTTP_PROBES[1])? && takes(binary, HTTP_PROBES[2])?,
    })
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
}
