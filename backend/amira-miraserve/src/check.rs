//! Running `miraserve check` and reading its JSON report.
//!
//! `miraserve check --strict --fs --format json <file>` prints
//! `{ "valid": bool, "errors": [issue…], "warnings": [issue…], "io_error"?: str }`
//! where an issue is `{ code, severity, message, help?, location?: { line, column, … } }`.
//! Parse and schema errors carry a location. Since MiraServe cdfc7bc every
//! issue of a site also carries `path` (`site[3].tls.cert`), filesystem
//! errors included; before that, filesystem errors (`--fs`, code E301) only
//! named the site's first hostname in the message.
//!
//! `--strict` makes ANY warning fail the check. A panel cannot live with
//! that as it is: turning Landlock off is a warning (W003), Cloudflare's
//! address ranges as trusted proxies are warnings (W022). So the verdict is
//! taken here: errors always fail, warnings fail unless their code is in the
//! accepted list.

use std::path::Path;
use std::process::Command;

use serde::Deserialize;

/// Codes about an address list (MiraServe 0.1.11): errors E312–E321 and the
/// very-short-prefix warning W036. Such an issue is never a site's fault:
/// the whole apply is refused instead of leaving a site out.
#[must_use]
pub fn is_deny_list_code(code: &str) -> bool {
    code == "W036" || (code.len() == 4 && code.strip_prefix('E').and_then(|n| n.parse::<u16>().ok()).is_some_and(|n| (312..=321).contains(&n)))
}

/// The first `E312`–`E321` code a MiraServe message names as a word (a
/// refused reload: `E3xx <ref> [line n:] <path>: <reason>`).
#[must_use]
pub fn deny_list_code_in(message: &str) -> Option<&str> {
    message.split(|c: char| !c.is_ascii_alphanumeric()).find(|w| w.starts_with('E') && is_deny_list_code(w))
}

/// One error or warning from `miraserve check`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Issue {
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub location: Option<Location>,
    /// Where in the configuration the issue is, by key: `server.tls.min-version`,
    /// `site[3].root`, `site[5].route[0].reverse-proxy.upstream[0]` (the
    /// number counts `site` blocks from 0). MiraServe cdfc7bc and later;
    /// filesystem errors carry it too.
    #[serde(default)]
    pub path: Option<String>,
}

impl Issue {
    /// The index of the `site` block the issue is in (`site[3].root` → 3).
    #[must_use]
    pub fn site_index(&self) -> Option<usize> {
        self.path.as_deref()?.strip_prefix("site[")?.split(']').next()?.parse().ok()
    }
}

/// Where in the file an issue is (1-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Location {
    pub line: usize,
    #[serde(default)]
    pub column: usize,
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        if let Some(loc) = self.location {
            write!(f, " (line {})", loc.line)?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct RawReport {
    #[serde(default)]
    errors: Vec<Issue>,
    #[serde(default)]
    warnings: Vec<Issue>,
    #[serde(default)]
    io_error: Option<String>,
}

/// What `miraserve check` said about a file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
}

impl Report {
    /// Errors, plus the warnings whose code is not in `accepted`.
    #[must_use]
    pub fn blocking(&self, accepted: &[String]) -> Vec<Issue> {
        self.errors
            .iter()
            .chain(self.warnings.iter().filter(|w| !accepted.iter().any(|a| a == &w.code)))
            .cloned()
            .collect()
    }
}

/// `miraserve check` could not be run or did not answer in JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("could not run the MiraServe check command ({command}): {message}")]
    Spawn { command: String, message: String },
    #[error("the MiraServe check gave no readable report (exit {code:?}): {output}")]
    NoReport { code: Option<i32>, output: String },
}

/// Read the JSON report of `miraserve check --format json`.
pub fn parse_report(stdout: &str) -> Result<Report, String> {
    let raw: RawReport = serde_json::from_str(stdout.trim()).map_err(|e| e.to_string())?;
    let mut errors = raw.errors;
    if let Some(io) = raw.io_error {
        errors.push(Issue { code: "IO".to_owned(), message: io, help: None, location: None, path: None });
    }
    Ok(Report { errors, warnings: raw.warnings })
}

fn clip(text: &str) -> String {
    let t = text.trim();
    if t.len() > 600 { format!("{}…", t.chars().take(600).collect::<String>()) } else { t.to_owned() }
}

/// Run `argv… <file>` (the check command, e.g. `sudo -n -u miraserve
/// /usr/local/bin/miraserve check --strict --fs --format json`) and read the
/// report. The exit code is ignored: with `--strict` it is 1 for accepted
/// warnings too.
pub fn run_check(argv: &[String], file: &Path) -> Result<Report, CheckError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(CheckError::Spawn { command: String::new(), message: "no check command configured".to_owned() });
    };
    let output = Command::new(program)
        .args(args)
        .arg(file)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| CheckError::Spawn { command: argv.join(" "), message: e.to_string() })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_report(&stdout).map_err(|_| CheckError::NoReport {
        code: output.status.code(),
        output: clip(&format!("{stdout}{}", String::from_utf8_lossy(&output.stderr))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVALID: &str = r#"{
  "valid": false, "strict": true, "source": "conf/t4.kdl",
  "errors": [
    { "code": "E107", "severity": "error", "message": "duplicate site hostname 'a.test'",
      "help": "each hostname may only be bound to one 'site' block",
      "location": { "line": 29, "column": 15, "offset": 910, "length": 8 } },
    { "code": "E301", "severity": "error", "message": "site 'a.test' root directory '/nonexistent/www/a' is missing or unreadable: No such file or directory (os error 2)" }
  ],
  "warnings": [
    { "code": "W003", "severity": "warning", "message": "Linux Landlock LSM filesystem confinement is disabled",
      "help": "set 'landlock true' for defense-in-depth worker isolation",
      "location": { "line": 9, "column": 9, "offset": 399, "length": 15 } },
    { "code": "W022", "severity": "warning", "message": "'trusted-proxies' IPv4 entry '173.245.48.0/20' is broader than /24" }
  ]
}"#;

    #[test]
    fn report_is_parsed_with_and_without_locations() {
        let r = parse_report(INVALID).unwrap();
        assert_eq!(r.errors.len(), 2);
        assert_eq!(r.errors[0].location.unwrap().line, 29);
        assert_eq!(r.errors[1].location, None);
        assert_eq!(r.errors[0].to_string(), "E107: duplicate site hostname 'a.test' (line 29)");
    }

    #[test]
    fn accepted_warnings_do_not_block_errors_always_do() {
        let r = parse_report(INVALID).unwrap();
        assert_eq!(r.blocking(&[]).len(), 4);
        let codes: Vec<String> = r.blocking(&["W003".into(), "W022".into()]).into_iter().map(|i| i.code).collect();
        assert_eq!(codes, ["E107", "E301"]);
        let clean = parse_report(r#"{"valid":false,"strict":true,"source":"x","errors":[],"warnings":[{"code":"W003","severity":"warning","message":"m"}]}"#).unwrap();
        assert!(clean.blocking(&["W003".into()]).is_empty());
        assert_eq!(clean.blocking(&["W022".into()]).len(), 1);
    }

    #[test]
    fn io_error_is_an_error() {
        let r = parse_report(r#"{"valid":false,"strict":true,"source":"x","errors":[],"warnings":[],"io_error":"permission denied"}"#).unwrap();
        assert_eq!(r.errors[0].code, "IO");
    }

    #[test]
    fn a_missing_binary_and_garbage_output_are_reported() {
        let err = run_check(&["/nonexistent/miraserve".into(), "check".into()], Path::new("/dev/null")).unwrap_err();
        assert!(matches!(err, CheckError::Spawn { .. }));
        let err = run_check(&["echo".into(), "not json".into()], Path::new("/dev/null")).unwrap_err();
        assert!(matches!(err, CheckError::NoReport { .. }));
        assert!(parse_report("").is_err());
    }
}
