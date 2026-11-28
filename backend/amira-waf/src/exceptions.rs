//! Per-site WAF exceptions: "on this site, rule X may ignore field Y on
//! pages under Z".
//!
//! Every value ends up verbatim inside the ModSecurity configuration, so
//! each one is checked against a strict allowlist here (and checked again
//! when rendering, so a row that bypassed the API — a hand edit of the
//! database — is skipped rather than written). One unparsable line makes
//! ModSecurity drop the whole file, i.e. the WAF silently stops filtering.

use std::fmt::Write as _;

/// Id of the first exception rule; the n-th exception gets base + n.
pub const EXCEPTION_RULE_ID_BASE: u32 = 1_100_000;

/// Most exceptions rendered (keeps the ids inside 1100000–1104999).
pub const MAX_EXCEPTIONS: usize = 5_000;

/// Collections a target may name. A target always names one field
/// (`ARGS:doc`): removing a whole collection from a rule would be an
/// exception far wider than any false positive needs.
pub const TARGET_COLLECTIONS: &[&str] = &[
    "ARGS",
    "ARGS_GET",
    "ARGS_POST",
    "REQUEST_COOKIES",
    "REQUEST_HEADERS",
];

/// Longest field name accepted in a target.
const MAX_TARGET_NAME: usize = 128;

/// Longest path prefix accepted.
const MAX_PATH_PREFIX: usize = 200;

/// Which requests an exception covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExceptionScope {
    /// Requests whose Host is one of these names (the site, `www.` and its
    /// aliases). Never empty when rendered: an empty list is skipped, it
    /// does not widen to every site.
    Hosts(Vec<String>),
    /// Every site on the server (admin only).
    AllSites,
}

/// One exception, ready to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// Shown in a comment above the rule (a UUID in practice); only
    /// `[0-9a-f-]` is kept.
    pub label: String,
    pub scope: ExceptionScope,
    pub rule_id: String,
    pub target: Option<String>,
    pub path_prefix: Option<String>,
}

/// A CRS detection rule id that may be excepted, normalised.
///
/// Only single six-digit ids of the CRS detection families are accepted:
/// 911xxx–944xxx (method, scanner, protocol, LFI, RFI, RCE, PHP, Node, XSS,
/// SQLi, session fixation, Java) and 950xxx–956xxx (response checks). The
/// scoring and reporting rules (949110, 959100, 980xxx), the CRS setup
/// (900xxx–905xxx) and every panel rule (999xxx, 1000xxx and up: probe, bot
/// protection, blocklists) are refused.
///
/// # Errors
/// A plain-language message when the id is not one of those.
pub fn validate_rule_id(raw: &str) -> Result<String, String> {
    let id = raw.trim();
    if id.is_empty() || id.len() != 6 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "'{}' is not a rule id: use the six-digit OWASP CRS id from the WAF event, e.g. 942100",
            printable(id)
        ));
    }
    let n: u32 = id.parse().map_err(|_| "invalid rule id".to_owned())?;
    if matches!(n / 1000, 949 | 959) || (980_000..=980_999).contains(&n) {
        return Err(format!(
            "Rule {id} only adds up the score of the rules that matched; it cannot be excepted. \
             Except the rule that matched instead (the WAF event lists it)."
        ));
    }
    if !((911_000..=944_999).contains(&n) || (950_000..=956_999).contains(&n)) {
        return Err(format!(
            "Rule {id} is not an OWASP CRS detection rule (911000–944999 or 950000–956999); \
             only those can be excepted for a site."
        ));
    }
    Ok(id.to_owned())
}

/// A target (`ARGS:doc`, `ARGS_GET:q`, `ARGS_POST:email`,
/// `REQUEST_COOKIES:session`, `REQUEST_HEADERS:User-Agent`), normalised
/// (collection upper-cased).
///
/// The field name may hold ASCII letters, digits, `_`, `.` and `-` (JSON
/// body fields are `json.<key>`, nested `json.user.password`).
///
/// # Errors
/// A plain-language message when the collection or name is not allowed.
pub fn validate_target(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    let Some((coll, name)) = t.split_once(':') else {
        return Err(format!(
            "'{}' is not a field: write it as COLLECTION:name, e.g. ARGS:password or REQUEST_COOKIES:session",
            printable(t)
        ));
    };
    let coll = coll.to_ascii_uppercase();
    if !TARGET_COLLECTIONS.contains(&coll.as_str()) {
        return Err(format!(
            "'{}' cannot be excepted; use one of {}",
            printable(&coll),
            TARGET_COLLECTIONS.join(", ")
        ));
    }
    if name.is_empty()
        || name.len() > MAX_TARGET_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || name.starts_with(['.', '-'])
    {
        return Err(format!(
            "'{}' is not a field name the firewall can match (letters, digits, _ . - only, at most {MAX_TARGET_NAME})",
            printable(name)
        ));
    }
    Ok(format!("{coll}:{name}"))
}

/// A path prefix (`/api/law`): starts with `/`, at most 200 characters of
/// `A-Z a-z 0-9 / _ . ~ % - + @ :`. Non-ASCII paths are given percent-encoded,
/// exactly as browsers send them.
///
/// # Errors
/// A plain-language message when the prefix is not allowed.
pub fn validate_path_prefix(raw: &str) -> Result<String, String> {
    let p = raw.trim();
    if !p.starts_with('/') {
        return Err("The page path must start with / (e.g. /api/law)".to_owned());
    }
    if p.len() > MAX_PATH_PREFIX
        || !p.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'~' | b'%' | b'-' | b'+' | b'@' | b':')
        })
    {
        return Err(format!(
            "'{}' is not a page path the firewall can match: use letters, digits and / _ . ~ % - + @ : only \
             (percent-encode other characters, at most {MAX_PATH_PREFIX})",
            printable(p)
        ));
    }
    Ok(p.to_owned())
}

/// A hostname that can be written into the Host pattern.
#[must_use]
pub fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// The names a site answers to: the domain, `www.` + domain, and the same
/// for each alias; lower-cased, de-duplicated, invalid names dropped.
#[must_use]
pub fn site_hosts(domain: &str, aliases: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in std::iter::once(domain).chain(aliases.iter().map(String::as_str)) {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let bare = name.strip_prefix("www.").unwrap_or(&name).to_owned();
        for h in [bare.clone(), format!("www.{bare}")] {
            if is_valid_host(&h) && !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// `@rx` operand matching exactly these Host values, with an optional
/// trailing dot and anything after a colon (`None` when no value is a valid
/// hostname). Also used by per-site bot rules and exceptions.
///
/// Nginx serves `shop.la.`, `shop.la.:443`, `shop.la:x`
/// and `shop.la:` as `shop.la` (one trailing dot dropped, the port not
/// validated), while ModSecurity sees the raw header, so the match covers
/// those forms too. It cannot reach another site: after the
/// name only a dot and a colon may follow, and Nginx serves what precedes
/// them.
#[must_use]
pub fn host_regex(hosts: &[String]) -> Option<String> {
    let valid: Vec<String> = hosts
        .iter()
        .filter(|h| is_valid_host(h))
        .map(|h| h.replace('.', "\\."))
        .collect();
    if valid.is_empty() {
        return None;
    }
    Some(format!("^(?:{})\\.?(?::.*)?$", valid.join("|")))
}

/// The `ctl:` action of an exception.
fn ctl_action(rule_id: &str, target: Option<&str>) -> String {
    match target {
        Some(t) => format!("ctl:ruleRemoveTargetById={rule_id};{t}"),
        None => format!("ctl:ruleRemoveById={rule_id}"),
    }
}

/// Render one exception as rule `id`. `None` when any value fails
/// validation (the row is skipped, never written half-checked).
#[must_use]
pub fn render_exception(id: u32, ex: &Exception) -> Option<String> {
    let rule_id = validate_rule_id(&ex.rule_id).ok()?;
    let target = match ex.target.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => Some(validate_target(t).ok()?),
        None => None,
    };
    let path = match ex.path_prefix.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(validate_path_prefix(p).ok()?),
        None => None,
    };
    let ctl = ctl_action(&rule_id, target.as_deref());
    let label: String = ex
        .label
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '-')
        .take(36)
        .collect();

    let mut out = String::new();
    let _ = writeln!(out, "# exception {label}");
    match (&ex.scope, path) {
        (ExceptionScope::Hosts(hosts), Some(path)) => {
            let rx = host_regex(hosts)?;
            let _ = writeln!(
                out,
                "SecRule REQUEST_HEADERS:Host \"@rx {rx}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,chain\"\n    \
                 SecRule REQUEST_URI \"@beginsWith {path}\" \"t:none,{ctl}\""
            );
        }
        (ExceptionScope::Hosts(hosts), None) => {
            let rx = host_regex(hosts)?;
            let _ = writeln!(
                out,
                "SecRule REQUEST_HEADERS:Host \"@rx {rx}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,{ctl}\""
            );
        }
        (ExceptionScope::AllSites, Some(path)) => {
            let _ = writeln!(
                out,
                "SecRule REQUEST_URI \"@beginsWith {path}\" \"id:{id},phase:1,pass,nolog,t:none,{ctl}\""
            );
        }
        (ExceptionScope::AllSites, None) => {
            let _ = writeln!(out, "SecAction \"id:{id},phase:1,pass,nolog,t:none,{ctl}\"");
        }
    }
    Some(out)
}

/// Render all exceptions (in the given order) for the CRS section, before
/// the CRS setup include. Empty when there are none.
#[must_use]
pub fn render_exceptions(list: &[Exception]) -> String {
    let mut rules = String::new();
    let mut n: u32 = 0;
    for ex in list.iter().take(MAX_EXCEPTIONS) {
        if let Some(r) = render_exception(EXCEPTION_RULE_ID_BASE + n, ex) {
            rules.push_str(&r);
            n += 1;
        }
    }
    if rules.is_empty() {
        return String::new();
    }
    format!(
        "\n# ── Per-site WAF exceptions (Security > WAF events > Allow) ──────────\n{rules}"
    )
}

/// `s` with control characters replaced, for error messages.
fn printable(s: &str) -> String {
    s.chars()
        .take(80)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Host values Nginx serves as the site match (rules run
    /// `t:lowercase` first); nothing of another site does.
    #[test]
    fn host_regex_matches_what_nginx_serves_as_the_site() {
        let rx = host_regex(&["shop.la".to_owned(), "www.shop.la".to_owned()]).unwrap();
        assert_eq!(rx, r"^(?:shop\.la|www\.shop\.la)\.?(?::.*)?$");
        let re = regex_lite::Regex::new(&rx).unwrap();
        for yes in ["shop.la", "www.shop.la", "shop.la.", "shop.la:443", "shop.la.:443", "shop.la:x", "shop.la:", "www.shop.la.:8443"] {
            assert!(re.is_match(yes), "{yes}");
        }
        for no in ["other.la", "shop.la.evil.com", "xshop.la", "shop.la..", "shop.laa", "evil.shop.la", "shop.la.x", "", "www.shop.la.evil"] {
            assert!(!re.is_match(no), "{no}");
        }
    }

    fn ex(scope: ExceptionScope, rule: &str, target: Option<&str>, path: Option<&str>) -> Exception {
        Exception {
            label: "0b7c1a52-0000-4000-8000-000000000001".to_owned(),
            scope,
            rule_id: rule.to_owned(),
            target: target.map(str::to_owned),
            path_prefix: path.map(str::to_owned),
        }
    }

    #[test]
    fn rule_ids_are_crs_detection_rules_only() {
        for ok in ["942100", "911100", "930120", "941160", "944100", "951110", " 942100 "] {
            assert!(validate_rule_id(ok).is_ok(), "{ok}");
        }
        for bad in [
            "949110", "959100", "980170", "980130", "1000099", "999000", "1010000", "1020000",
            "900000", "901001", "905100", "942100-942199", "94210", "9421000", "942100\n1",
            "942100;", "abc", "", "-942100", "+942100", "942 100", "1100000", "960000",
        ] {
            assert!(validate_rule_id(bad).is_err(), "{bad:?} must be refused");
        }
        // Surrounding whitespace is trimmed: the value written is the bare id.
        assert_eq!(validate_rule_id(" 942100\n").as_deref(), Ok("942100"));
    }

    #[test]
    fn targets_are_one_field_of_an_allowed_collection() {
        assert_eq!(validate_target("ARGS:doc").as_deref(), Ok("ARGS:doc"));
        assert_eq!(validate_target("args_get:q").as_deref(), Ok("ARGS_GET:q"));
        assert_eq!(validate_target("ARGS:json.user.password").as_deref(), Ok("ARGS:json.user.password"));
        assert_eq!(validate_target("REQUEST_HEADERS:User-Agent").as_deref(), Ok("REQUEST_HEADERS:User-Agent"));
        assert_eq!(validate_target("REQUEST_COOKIES:wp_session_1").as_deref(), Ok("REQUEST_COOKIES:wp_session_1"));
        for bad in [
            "ARGS",
            "ARGS:",
            "TX:anomaly_score",
            "REQUEST_BODY:x",
            "REQUEST_URI:x",
            "ARGS:a b",
            "ARGS:a,ctl:ruleEngine=Off",
            "ARGS:a\"",
            "ARGS:a;b",
            "ARGS:/^pass/",
            "ARGS:a|ARGS:b",
            "ARGS:a\nSecRuleEngine Off",
            "ARGS:a\\",
            "ARGS:a'",
            "ARGS:a:b",
            "ARGS:.x",
            "ARGS:ກົດໝາຍ",
            "!ARGS:x",
            "&ARGS:x",
        ] {
            assert!(validate_target(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(validate_target(&format!("ARGS:{}", "a".repeat(129))).is_err());
    }

    #[test]
    fn path_prefixes_are_plain_absolute_paths() {
        assert_eq!(validate_path_prefix("/api/law").as_deref(), Ok("/api/law"));
        assert!(validate_path_prefix("/%E0%BA%81/x_y.php").is_ok());
        assert!(validate_path_prefix("/").is_ok());
        for bad in [
            "api/law",
            "",
            "/api law",
            "/a\"b",
            "/a\nSecRuleEngine Off",
            "/a,b",
            "/a;b",
            "/a\\b",
            "/a'b",
            "/a?b=1",
            "/a#b",
            "/ກົດໝາຍ",
            "/a`b",
            "/a$b",
        ] {
            assert!(validate_path_prefix(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(validate_path_prefix(&format!("/{}", "a".repeat(200))).is_err());
    }

    #[test]
    fn site_hosts_cover_www_and_aliases() {
        assert_eq!(
            site_hosts("Law.Example.la", &["www.legal-alias.la".to_owned(), "bad host".to_owned()]),
            ["law.example.la", "www.law.example.la", "legal-alias.la", "www.legal-alias.la"]
        );
        assert_eq!(site_hosts("www.a.com", &[]), ["a.com", "www.a.com"]);
        assert!(site_hosts("\"x", &[]).is_empty());
    }

    #[test]
    fn renders_the_four_shapes() {
        let hosts = ExceptionScope::Hosts(site_hosts("law.example.la", &[]));
        assert_eq!(
            render_exception(1_100_000, &ex(hosts.clone(), "942100", Some("ARGS:doc"), Some("/api/law"))).unwrap(),
            "# exception 0b7c1a52-0000-4000-8000-000000000001\n\
             SecRule REQUEST_HEADERS:Host \"@rx ^(?:law\\.example\\.la|www\\.law\\.example\\.la)\\.?(?::.*)?$\" \"id:1100000,phase:1,pass,nolog,t:none,t:lowercase,chain\"\n    \
             SecRule REQUEST_URI \"@beginsWith /api/law\" \"t:none,ctl:ruleRemoveTargetById=942100;ARGS:doc\"\n"
        );
        assert_eq!(
            render_exception(1_100_001, &ex(hosts, "911100", None, None)).unwrap(),
            "# exception 0b7c1a52-0000-4000-8000-000000000001\n\
             SecRule REQUEST_HEADERS:Host \"@rx ^(?:law\\.example\\.la|www\\.law\\.example\\.la)\\.?(?::.*)?$\" \"id:1100001,phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleRemoveById=911100\"\n"
        );
        assert!(render_exception(1_100_002, &ex(ExceptionScope::AllSites, "942100", Some("ARGS:q"), Some("/search")))
            .unwrap()
            .contains("SecRule REQUEST_URI \"@beginsWith /search\" \"id:1100002,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:q\"\n"));
        assert!(render_exception(1_100_003, &ex(ExceptionScope::AllSites, "920350", None, None))
            .unwrap()
            .contains("SecAction \"id:1100003,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350\"\n"));
    }

    #[test]
    fn an_invalid_row_is_skipped_never_widened() {
        // No valid host left: skipped, not turned into an every-site rule.
        assert!(render_exception(1, &ex(ExceptionScope::Hosts(vec![]), "942100", None, None)).is_none());
        assert!(render_exception(1, &ex(ExceptionScope::Hosts(vec!["a\" b".into()]), "942100", None, None)).is_none());
        // Bad values that slipped into the database are not written.
        for (rule, target, path) in [
            ("949110", None, None),
            ("942100", Some("ARGS:x\"\nSecRuleEngine Off"), None),
            ("942100", None, Some("/x\" \"id:1,allow")),
            ("942100\nSecRuleEngine Off", None, None),
        ] {
            let e = ex(ExceptionScope::Hosts(vec!["a.com".into()]), rule, target, path);
            assert!(render_exception(1, &e).is_none(), "{e:?}");
        }
        // The label cannot carry a line break into the comment.
        let mut e = ex(ExceptionScope::AllSites, "942100", None, None);
        e.label = "x\nSecRuleEngine Off".to_owned();
        let r = render_exception(1, &e).unwrap();
        assert_eq!(r.lines().count(), 2, "{r}");
        assert!(!r.contains("SecRuleEngine"));
    }

    #[test]
    fn ids_are_consecutive_over_valid_rows_and_capped() {
        let good = ex(ExceptionScope::AllSites, "942100", None, None);
        let bad = ex(ExceptionScope::AllSites, "949110", None, None);
        let out = render_exceptions(&[good.clone(), bad, good.clone()]);
        assert!(out.contains("id:1100000,") && out.contains("id:1100001,") && !out.contains("id:1100002,"));
        assert!(render_exceptions(&[]).is_empty());
        let many = vec![good; MAX_EXCEPTIONS + 3];
        let out = render_exceptions(&many);
        assert!(out.contains("id:1104999,") && !out.contains("id:1105000,"));
    }

    #[test]
    fn rendered_text_never_holds_a_stray_quote_or_line() {
        let e = ex(ExceptionScope::Hosts(site_hosts("a.com", &[])), "942100", Some("ARGS:json.x-y_z"), Some("/p%20q/~r+s@t:u"));
        let r = render_exception(1_100_000, &e).unwrap();
        for line in r.lines().filter(|l| !l.starts_with('#')) {
            assert_eq!(line.matches('"').count(), 4, "{line}");
        }
        assert_eq!(r.lines().count(), 3);
    }
}
