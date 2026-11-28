//! What a blocked request means, in plain language, and the narrowest
//! exception that would let it through.
//!
//! The input is what the audit log holds for one transaction: the request
//! line (method, path), and the rule messages (`H` section) parsed into
//! [`RuleHit`]s by [`rule_hit_from_message`].

use std::sync::LazyLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::exceptions::{validate_path_prefix, validate_rule_id, validate_target};

/// Longest matched-data snippet kept per hit.
const SNIPPET_CHARS: usize = 120;

/// One rule that matched a request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub id: String,
    #[serde(default)]
    pub msg: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    /// The variable that matched (`ARGS:password`, `REQUEST_FILENAME`,
    /// `ARGS:json.email`), when the message names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable: Option<String>,
    /// A short piece of the matched value (passwords and tokens hidden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// An exception that would let a request through.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedException {
    /// The panel website (set by the caller from the Host header).
    pub domain: Option<String>,
    pub rule_id: String,
    pub target: Option<String>,
    pub path_prefix: Option<String>,
}

/// Explanation and fix for one event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EventInsight {
    /// One or two plain sentences: what the firewall thought it saw.
    pub explanation: String,
    /// The request looks like a real attack (scanner path, traversal,
    /// classic SQL injection, Node.js exploit): do not allow it.
    pub likely_attack: bool,
    /// Why `likely_attack` is set.
    pub attack_reasons: Vec<String>,
    /// Variables that matched, in log order (`ARGS:password`, …).
    pub matched_variables: Vec<String>,
    /// The first of `suggested_exceptions` (convenience for UIs).
    pub suggested_exception: Option<SuggestedException>,
    /// Every exception needed for this exact request to pass: one per
    /// (rule, field) that scored. Usually one.
    pub suggested_exceptions: Vec<SuggestedException>,
    /// Whether this is a CRS (WAF) decision at all; bot protection and IP
    /// blocklist blocks are managed on their own pages.
    pub waf_rule: bool,
}

// ---------------------------------------------------------------------------
// Parsing rule messages
// ---------------------------------------------------------------------------

/// The value of `[name "value"]` in a ModSecurity message. Values may hold
/// quotes; a field ends at `"] [` or at the last `"]`.
#[must_use]
pub fn message_field<'a>(msg: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("[{name} \"");
    let start = msg.find(&open)? + open.len();
    let rest = &msg[start..];
    let end = rest
        .find("\"] [")
        .or_else(|| rest.rfind("\"]"))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

static FOUND_WITHIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    // CRS logdata: "Matched Data: <m> found within ARGS:password: <value>"
    Regex::new(r"found within ([A-Z_]+(?::[^\s:]+)?): ?(.*)$").expect("static regex")
});
static AGAINST_VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    // libmodsecurity: "... against variable `ARGS:id' (Value: `1' OR 1=1' )"
    Regex::new(r"against variable `([A-Z_]+(?::[^`'\s]+)?)'(?: \(Value: `(.*?)' \))?").expect("static regex")
});

/// What a hit's `data` says instead of a secret value.
pub const HIDDEN_SECRET: &str = "[hidden: secret field]";

/// Variables whose values are secrets and never shown.
fn is_secret_variable(var: &str) -> bool {
    let v = var.to_ascii_lowercase();
    ["pass", "pwd", "secret", "token", "authorization", "cookie", "session", "api_key", "apikey"]
        .iter()
        .any(|s| v.contains(s))
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// `(variable, snippet)` from a rule message.
fn variable_and_snippet(msg: &str) -> (Option<String>, Option<String>) {
    let data = message_field(msg, "data").unwrap_or("");
    let (var, value) = if let Some(c) = FOUND_WITHIN_RE.captures(data) {
        (Some(c[1].to_owned()), Some(c[2].to_owned()))
    } else if let Some(c) = AGAINST_VARIABLE_RE.captures(msg) {
        (Some(c[1].to_owned()), c.get(2).map(|m| m.as_str().to_owned()))
    } else {
        (None, (!data.is_empty()).then(|| data.to_owned()))
    };
    let snippet = value.map(|v| {
        if var.as_deref().is_some_and(is_secret_variable) {
            HIDDEN_SECRET.to_owned()
        } else {
            cut(v.trim(), SNIPPET_CHARS)
        }
    });
    (var, snippet.filter(|s| !s.is_empty()))
}

fn severity_name(raw: &str) -> String {
    match raw.trim() {
        "0" | "1" | "2" => "critical".to_owned(),
        "3" => "error".to_owned(),
        "4" => "warning".to_owned(),
        "5" | "6" | "7" => "notice".to_owned(),
        other => other.to_ascii_lowercase(),
    }
}

/// CRS's scoring, reporting and setup rules: they deny or report; the
/// attack itself was matched by an earlier rule.
#[must_use]
pub fn is_scoring_rule(id: &str) -> bool {
    ["949", "959", "980", "901", "905"].iter().any(|p| id.starts_with(p))
}

/// A rule hit from one `ModSecurity: …` message line; `None` when the line
/// names no rule id.
#[must_use]
pub fn rule_hit_from_message(msg: &str) -> Option<RuleHit> {
    let id = message_field(msg, "id").filter(|s| !s.is_empty())?.to_owned();
    let (variable, data) = variable_and_snippet(msg);
    Some(RuleHit {
        id,
        msg: message_field(msg, "msg").map(|s| cut(s, 200)).filter(|s| !s.is_empty()),
        severity: message_field(msg, "severity").map(severity_name).filter(|s| !s.is_empty()),
        variable,
        data,
    })
}

// ---------------------------------------------------------------------------
// Explaining
// ---------------------------------------------------------------------------

/// Paths only scanners ask for (lower-cased path contains one of these).
const SCANNER_PATHS: &[&str] = &[
    "/.env",
    "/.git",
    "/.svn",
    "/.hg",
    "/.bzr",
    "/.npmrc",
    "/.aws/",
    "/.ssh/",
    "/.htpasswd",
    "/.ds_store",
    "/.vscode/",
    "/.idea/",
    "/dockerfile",
    "/docker-compose.y",
    "/wp-config",
    "/phpversion.php",
    "/phpinfo.php",
    "/config.json.bak",
    "/backup.sql",
    "/.config/",
];

/// Rules whose match is an exploit attempt on its own.
const ATTACK_RULES: &[(&str, &str)] = &[
    ("930100", "path traversal (../) in the request"),
    ("930110", "path traversal (../) in the request"),
    ("934100", "Node.js / JavaScript injection payload"),
    ("934130", "JavaScript prototype pollution payload"),
    ("932235", "Unix shell command in the request"),
    ("932200", "Unix shell command in the request"),
    ("944100", "Java exploit payload"),
    ("944110", "Java exploit payload"),
];

static CLASSIC_SQLI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+|\bunion\b[\s/*()]+(?:all\s+)?select\b|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|information_schema|\bwaitfor\s+delay\b|;\s*drop\s+table)"#,
    )
    .expect("static regex")
});
static XSS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:<\s*script|javascript\s*:|\bon(?:error|load|mouseover)\s*=|<\s*svg[^>]*\bon\w+\s*=)").expect("static regex")
});
static TRAVERSAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\.\./|\.\.\\|%2e%2e(?:%2f|/|%5c)|\.\.%2f|/etc/passwd|/proc/self/)").expect("static regex")
});

/// Rough percent-decoding for the heuristics (not for display).
fn percent_decode_lossy(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                // Both digits are < 16, so this fits in a byte.
                out.push(u8::try_from(h * 16 + l).unwrap_or(b'?'));
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// "the “password” field", "the address (URL)", … for a variable.
fn describe_variable(var: &str) -> String {
    let (coll, name) = match var.split_once(':') {
        Some((c, n)) => (c, Some(n)),
        None => (var, None),
    };
    let name = name.map(|n| n.strip_prefix("json.").unwrap_or(n));
    match (coll, name) {
        ("ARGS" | "ARGS_POST", Some(n)) => format!("the “{n}” field"),
        ("ARGS_GET", Some(n)) => format!("the “{n}” parameter in the address"),
        ("ARGS_NAMES" | "ARGS_GET_NAMES" | "ARGS_POST_NAMES", _) => "a field name".to_owned(),
        ("REQUEST_COOKIES", Some(n)) => format!("the “{n}” cookie"),
        ("REQUEST_COOKIES_NAMES", _) => "a cookie name".to_owned(),
        ("REQUEST_HEADERS", Some(n)) => format!("the {n} header"),
        ("REQUEST_FILENAME" | "REQUEST_URI" | "REQUEST_URI_RAW" | "REQUEST_BASENAME", _) => {
            "the page address".to_owned()
        }
        ("REQUEST_BODY", _) => "the request body".to_owned(),
        ("REQUEST_METHOD", _) => "the request method".to_owned(),
        ("FILES" | "FILES_NAMES", _) => "an uploaded file name".to_owned(),
        _ => "the request".to_owned(),
    }
}

/// What a rule family looks for, completing "… looked like ___".
fn family(rule_id: &str) -> &'static str {
    match rule_id.get(..3).unwrap_or("") {
        "942" => "a database attack (SQL injection)",
        "941" => "a script injection attack (cross-site scripting)",
        "930" => "an attempt to read files on the server (path traversal)",
        "931" => "an attempt to load code from another server (remote file inclusion)",
        "932" => "a command for the server's shell (remote command execution)",
        "933" => "PHP code being injected",
        "934" => "an attack on Node.js / JavaScript apps",
        "943" => "an attempt to hijack a login session (session fixation)",
        "944" => "a Java exploit",
        "913" => "a known security scanner",
        "920" | "921" | "922" => "a malformed or smuggled HTTP request (protocol check)",
        "950" | "951" | "952" | "953" | "954" | "955" | "956" => {
            "a page leaking error messages or code (response check)"
        }
        _ => "an attack",
    }
}

/// The path part of a request URI (no query string).
fn path_of(uri: &str) -> &str {
    let p = uri.split(['?', '#']).next().unwrap_or(uri);
    if p.is_empty() { "/" } else { p }
}

/// The path prefix to suggest: the request path, minus trailing segments
/// that are ids (`/api/users/4` → `/api/users/`) so the next record works
/// too. Falls back to no prefix when the path cannot be written safely.
fn suggested_prefix(uri: &str) -> Option<String> {
    let path = path_of(uri);
    let mut segs: Vec<&str> = path.split('/').collect();
    let is_id = |s: &str| {
        !s.is_empty()
            && (s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')))
    };
    let mut trimmed = false;
    while segs.len() > 2 && segs.last().is_some_and(|s| is_id(s)) {
        segs.pop();
        trimmed = true;
    }
    let mut p = segs.join("/");
    if trimmed {
        p.push('/');
    }
    if p.is_empty() {
        p.push('/');
    }
    validate_path_prefix(&p).ok()
}

/// Explain one blocked request.
///
/// `hits` are the rule hits in log order (scoring rules may be included;
/// they are skipped). `domain` is the panel website the Host belongs to.
#[must_use]
pub fn explain(method: Option<&str>, uri: Option<&str>, domain: Option<&str>, hits: &[RuleHit]) -> EventInsight {
    let uri = uri.unwrap_or("");
    let path_lc = path_of(uri).to_ascii_lowercase();
    let decoded_uri = percent_decode_lossy(uri);
    let contributing: Vec<&RuleHit> = hits.iter().filter(|h| !is_scoring_rule(&h.id)).collect();
    let waf_rule = contributing.iter().any(|h| h.id.len() == 6 && h.id.starts_with('9'));

    let mut matched_variables: Vec<String> = Vec::new();
    for h in &contributing {
        if let Some(v) = &h.variable {
            if !matched_variables.contains(v) {
                matched_variables.push(v.clone());
            }
        }
    }

    // ── Attack heuristics ────────────────────────────────────────────
    let mut reasons: Vec<String> = Vec::new();
    let mut add = |r: &str| {
        if !reasons.iter().any(|x| x == r) {
            reasons.push(r.to_owned());
        }
    };
    if let Some(p) = SCANNER_PATHS.iter().find(|p| path_lc.contains(*p)) {
        add(&format!("asks for {p}, a file only vulnerability scanners request"));
    }
    for h in &contributing {
        if let Some((_, why)) = ATTACK_RULES.iter().find(|(id, _)| *id == h.id) {
            add(why);
        }
    }
    let payloads: Vec<String> = contributing
        .iter()
        .filter(|h| !h.variable.as_deref().is_some_and(is_secret_variable))
        .filter_map(|h| h.data.as_deref().map(percent_decode_lossy))
        .chain(std::iter::once(decoded_uri.clone()))
        .collect();
    if payloads.iter().any(|p| CLASSIC_SQLI_RE.is_match(p)) {
        add("classic SQL injection pattern (' OR '1'='1, UNION SELECT, SLEEP()…)");
    }
    if payloads.iter().any(|p| XSS_RE.is_match(p)) {
        add("script tag or event handler in the request");
    }
    if payloads.iter().any(|p| TRAVERSAL_RE.is_match(p)) {
        add("path traversal (../) in the request");
    }
    let likely_attack = !reasons.is_empty();

    // ── Explanation ──────────────────────────────────────────────────
    let explanation = if contributing.is_empty() {
        "The request was refused by the firewall, but the log names no rule that matched.".to_owned()
    } else if !waf_rule {
        match contributing[0].id.get(..3) {
            Some("101") => "Blocked by the server's bot protection (set by the server admin under Security > Bot Protection), not by the WAF rules.".to_owned(),
            Some("103") => "Blocked by a virtual patch: this website runs a plugin, theme or WordPress version with a known vulnerability, and the request went to the vulnerable part. Update the software (WordPress → Security) and the patch goes away.".to_owned(),
            Some("102") => "Blocked because the visitor's IP address is on the server's IP blocklist (set by the server admin under Security > IP Blocklist).".to_owned(),
            _ if contributing[0].id == "1000011" => {
                "The request said it carried JSON, but its body was not valid JSON, so the firewall could not check it \
                 and refused it (400). Fix the app that sends it; only an admin can switch this check off \
                 (disable rule 1000011)."
                    .to_owned()
            }
            _ => format!("Blocked by panel rule {}.", contributing[0].id),
        }
    } else {
        let mut parts: Vec<String> = Vec::new();
        for h in contributing.iter().filter(|h| h.id.starts_with('9')).take(3) {
            let s = if h.id == "911100" {
                format!(
                    "The request used the HTTP method {}, which the firewall does not allow.",
                    method.unwrap_or("?")
                )
            } else if h.id.starts_with("913") {
                "The request came from a tool that identifies itself as a security scanner.".to_owned()
            } else {
                let what = h.variable.as_deref().map_or_else(|| "The request".to_owned(), |v| {
                    let d = describe_variable(v);
                    let mut c = d.chars();
                    c.next().map_or(d.clone(), |f| f.to_uppercase().collect::<String>() + c.as_str())
                });
                format!("{what} looked like {}.", family(&h.id))
            };
            if !parts.contains(&s) {
                parts.push(s);
            }
        }
        let mut e = format!("The firewall thought this was an attack. {}", parts.join(" "));
        if likely_attack {
            e.push_str(" It does look like a real attack — leave it blocked.");
        } else {
            e.push_str(" If this was a normal visitor using the site, it is a false alarm and can be allowed for this page.");
        }
        e
    };

    // ── Narrowest exceptions ─────────────────────────────────────────
    let mut suggested: Vec<SuggestedException> = Vec::new();
    if waf_rule {
        let prefix = suggested_prefix(uri);
        for h in &contributing {
            let Ok(rule_id) = validate_rule_id(&h.id) else { continue };
            let target = h.variable.as_deref().and_then(|v| validate_target(v).ok());
            let s = SuggestedException {
                domain: domain.map(str::to_owned),
                rule_id,
                target,
                path_prefix: prefix.clone(),
            };
            if !suggested.contains(&s) {
                suggested.push(s);
            }
            if suggested.len() >= 8 {
                break;
            }
        }
    }

    EventInsight {
        explanation,
        likely_attack,
        attack_reasons: reasons,
        matched_variables,
        suggested_exception: suggested.first().cloned(),
        suggested_exceptions: suggested,
        waf_rule,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(id: &str, var: Option<&str>, data: Option<&str>) -> RuleHit {
        RuleHit {
            id: id.to_owned(),
            variable: var.map(str::to_owned),
            data: data.map(str::to_owned),
            ..RuleHit::default()
        }
    }

    #[test]
    fn parses_crs_and_engine_messages_and_hides_passwords() {
        let m = r#"ModSecurity: Warning. detected SQLi using libinjection. [file "/x/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1c found within ARGS:password: Test1234!@#"] [severity "2"] [ver "OWASP_CRS/4.0.0"]"#;
        let h = rule_hit_from_message(m).unwrap();
        assert_eq!(h.id, "942100");
        assert_eq!(h.variable.as_deref(), Some("ARGS:password"));
        assert_eq!(h.data.as_deref(), Some("[hidden: secret field]"));
        assert_eq!(h.severity.as_deref(), Some("critical"));

        let m = r#"ModSecurity: Warning. Matched "Operator `Within' with parameter `GET HEAD POST OPTIONS' against variable `REQUEST_METHOD' (Value: `PUT' ) [file "/x/REQUEST-911-METHOD-ENFORCEMENT.conf"] [line "27"] [id "911100"] [msg "Method is not allowed by policy"] [data "PUT"] [severity "2"]"#;
        let h = rule_hit_from_message(m).unwrap();
        assert_eq!(h.variable.as_deref(), Some("REQUEST_METHOD"));
        assert_eq!(h.data.as_deref(), Some("PUT"));

        let m = r#"ModSecurity: Warning. [id "942100"] [data "Matched Data: 1c found within ARGS_GET:doc: 8-ກົດໝາຍ ວ່າດ້ວຍ"] [severity "2"]"#;
        let h = rule_hit_from_message(m).unwrap();
        assert_eq!(h.variable.as_deref(), Some("ARGS_GET:doc"));
        assert_eq!(h.data.as_deref(), Some("8-ກົດໝາຍ ວ່າດ້ວຍ"));

        assert!(rule_hit_from_message("ModSecurity: Warning. no id here").is_none());
        let long = format!(r#"[id "941100"] [data "Matched Data: x found within ARGS:q: {}"]"#, "a".repeat(500));
        assert!(rule_hit_from_message(&long).unwrap().data.unwrap().chars().count() <= SNIPPET_CHARS + 1);
    }

    #[test]
    fn password_false_positive_is_explained_and_fixable() {
        let i = explain(
            Some("POST"),
            Some("/register"),
            Some("registry.example.la"),
            &[
                hit("942100", Some("ARGS:password"), Some("[hidden: secret field]")),
                hit("942100", Some("ARGS:password2"), Some("[hidden: secret field]")),
                hit("949110", None, None),
            ],
        );
        assert!(!i.likely_attack, "{i:?}");
        assert!(i.waf_rule);
        assert!(i.explanation.contains("The “password” field looked like a database attack"), "{}", i.explanation);
        assert_eq!(i.matched_variables, ["ARGS:password", "ARGS:password2"]);
        assert_eq!(i.suggested_exceptions.len(), 2);
        assert_eq!(
            i.suggested_exception,
            Some(SuggestedException {
                domain: Some("registry.example.la".into()),
                rule_id: "942100".into(),
                target: Some("ARGS:password".into()),
                path_prefix: Some("/register".into()),
            })
        );
    }

    #[test]
    fn method_and_lao_text_false_positives() {
        let i = explain(Some("PATCH"), Some("/api/users/4"), Some("hr.example.com"), &[hit("911100", Some("REQUEST_METHOD"), Some("PATCH"))]);
        assert!(!i.likely_attack);
        assert!(i.explanation.contains("HTTP method PATCH"));
        let s = i.suggested_exception.unwrap();
        assert_eq!((s.rule_id.as_str(), s.target, s.path_prefix.as_deref()), ("911100", None, Some("/api/users/")));

        let i = explain(
            Some("GET"),
            Some("/api/law?doc=8-%E0%BA%81%E0%BA%BB%E0%BA%94"),
            Some("law.example.la"),
            &[hit("942100", Some("ARGS_GET:doc"), Some("8-ກົດ")), hit("949110", None, None)],
        );
        assert!(!i.likely_attack, "{i:?}");
        let s = i.suggested_exception.unwrap();
        assert_eq!(s.target.as_deref(), Some("ARGS_GET:doc"));
        assert_eq!(s.path_prefix.as_deref(), Some("/api/law"));
        assert!(i.explanation.contains("“doc” parameter in the address"));
    }

    #[test]
    fn real_attacks_are_flagged() {
        let cases: Vec<(&str, &str, Vec<RuleHit>)> = vec![
            ("GET", "/?lang=../../.env", vec![hit("930100", Some("ARGS:lang"), Some("../../.env")), hit("930110", Some("ARGS:lang"), Some("../"))]),
            ("GET", "/search?q=%27%20OR%20%271%27%3D%271%27%20--", vec![hit("942100", Some("ARGS:q"), Some("' OR '1'='1' --"))]),
            ("POST", "/", vec![hit("934100", Some("ARGS:json.__proto__"), Some("x")), hit("934130", None, None), hit("932235", Some("ARGS:x"), Some("x"))]),
            ("GET", "/.env", vec![hit("930130", Some("REQUEST_FILENAME"), Some("/.env"))]),
            ("GET", "/.git/config", vec![hit("930130", Some("REQUEST_FILENAME"), Some("/.git/"))]),
            ("GET", "/app/Dockerfile", vec![hit("930130", Some("REQUEST_FILENAME"), Some("/dockerfile"))]),
            ("GET", "/phpversion.php", vec![hit("920440", Some("REQUEST_FILENAME"), Some(".php"))]),
            ("GET", "/x?q=<script>alert(1)</script>", vec![hit("941100", Some("ARGS:q"), Some("<script>"))]),
        ];
        for (m, uri, hits) in cases {
            let i = explain(Some(m), Some(uri), Some("a.com"), &hits);
            assert!(i.likely_attack, "{uri}: {i:?}");
            assert!(i.explanation.contains("leave it blocked"), "{uri}");
        }
    }

    #[test]
    fn bot_and_blocklist_blocks_are_not_waf_exceptions() {
        let i = explain(Some("GET"), Some("/feed"), Some("a.com"), &[hit("1010000", Some("REQUEST_HEADERS:User-Agent"), None)]);
        assert!(!i.waf_rule && i.suggested_exception.is_none());
        assert!(i.explanation.contains("bot protection"));
        let i = explain(Some("GET"), Some("/"), None, &[hit("1020000", None, None)]);
        assert!(i.explanation.contains("IP blocklist"));
    }

    #[test]
    fn suggestions_are_always_valid_or_left_out() {
        // A field name the config cannot hold → rule-wide on the page.
        let i = explain(Some("POST"), Some("/a b/\"x"), Some("a.com"), &[hit("942100", Some("ARGS:ກົດ"), Some("x"))]);
        let s = i.suggested_exception.unwrap();
        assert_eq!(s.target, None);
        assert_eq!(s.path_prefix, None, "an unsafe path is not suggested");
        assert_eq!(suggested_prefix("/"), Some("/".into()));
        assert_eq!(suggested_prefix("/api/items/3f2a9c1e-1111-4222-8333-444455556666?x=1"), Some("/api/items/".into()));
        assert_eq!(suggested_prefix("/4"), Some("/4".into()));
    }
}
