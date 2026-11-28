//! Property tests of the generator's escaping: whatever a panel record holds,
//! a value is either refused or stays inside its own string.
//!
//! No `proptest` in this workspace, so the inputs come from a small seeded
//! generator (the same on every run) over an alphabet of everything KDL
//! treats specially.

use amira_miraserve::kdl::{self, Doc};
use amira_miraserve::model::{PanelPaths, ProxyRoute, ProxySpec, SiteKind, SiteModel, StaticRoute, TlsPair, Upstream};
use amira_miraserve::render;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Characters that matter to a KDL parser, plus ordinary ones.
const HOSTILE: &[&str] = &[
    "\"", "\\", "\n", "\r", "\t", "\0", "{", "}", ";", "=", "/", "//", "/*", "*/", "/-", "#", "#true", "r#\"", "\"#", "(", ")", "[", "]", " ", "\\n", "\\\"",
    "\\u{22}", "\u{85}", "\u{2028}", "\u{2029}", "\u{0B}", "\u{0C}", "\u{7F}", "\u{1B}", "\u{202E}", "\u{FEFF}", "\u{200F}", "site", "server", "route", "root",
    "a", "Z", "0", ".", "-", "_", "é", "ລາວ", "😀", "*", "?", "'", "$", "`", "|", "<", ">", "&", "%", "@", ":", "+", ",", "~", "!",
];

fn hostile(rng: &mut Rng, max_parts: usize) -> String {
    let n = 1 + rng.below(max_parts);
    (0..n).map(|_| HOSTILE[rng.below(HOSTILE.len())]).collect()
}

/// A value that is accepted comes back from an independent KDL parser as
/// exactly the same string, in a document with exactly the nodes written.
#[test]
fn accepted_strings_round_trip_through_a_kdl_parser() {
    let mut rng = Rng(0x00C0_FFEE_D00D_F00D);
    let mut accepted = 0;
    for _ in 0..20_000 {
        let a = hostile(&mut rng, 8);
        let b = hostile(&mut rng, 8);
        let (Ok(ka), Ok(kb)) = (kdl::string("a", &a), kdl::string("b", &b)) else {
            assert!(a.chars().chain(b.chars()).any(kdl::is_forbidden), "refused without a forbidden character: {a:?} {b:?}");
            continue;
        };
        accepted += 1;
        let mut doc = Doc::new();
        doc.open("outer", &[ka.clone()]);
        doc.leaf("inner", &[kb, kdl::prop("key", &ka)]);
        doc.close();
        doc.leaf("after", &[]);
        let text = doc.finish();
        let parsed: ::kdl::KdlDocument = text.parse().unwrap_or_else(|e| panic!("generated KDL does not parse: {e}\n{text}"));
        let names: Vec<&str> = parsed.nodes().iter().map(|n| n.name().value()).collect();
        assert_eq!(names, ["outer", "after"], "{text}");
        let outer = &parsed.nodes()[0];
        assert_eq!(outer.entries().len(), 1);
        assert_eq!(outer.entries()[0].value().as_string(), Some(a.as_str()), "{text}");
        let children = outer.children().expect("children").nodes();
        assert_eq!(children.len(), 1, "{text}");
        assert_eq!(children[0].name().value(), "inner");
        assert_eq!(children[0].entries().len(), 2, "{text}");
        assert_eq!(children[0].entries()[0].value().as_string(), Some(b.as_str()));
        assert_eq!(children[0].get("key").and_then(|v| v.value().as_string()), Some(a.as_str()));
    }
    assert!(accepted > 2_000, "the generator must produce enough accepted values ({accepted})");
}

/// Every forbidden character is refused wherever it stands.
#[test]
fn a_forbidden_character_is_refused_anywhere_in_a_value() {
    let mut rng = Rng(42);
    for code in (0..=0x9F_u32).chain([0x2028, 0x2029, 0x200E, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069, 0xFEFF]) {
        let Some(c) = char::from_u32(code) else { continue };
        if !kdl::is_forbidden(c) {
            continue;
        }
        for _ in 0..20 {
            let mut parts: Vec<String> = (0..3).map(|_| hostile(&mut rng, 3)).collect();
            parts.insert(rng.below(4), c.to_string());
            assert!(kdl::string("v", &parts.concat()).is_err(), "U+{code:04X} accepted");
        }
    }
}

/// What is left of a rendered block when every quoted string is removed.
fn skeleton(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            loop {
                match chars.next() {
                    Some('\\') => {
                        chars.next();
                    }
                    Some('"') => break,
                    Some(_) => {}
                    None => panic!("unterminated string in\n{text}"),
                }
            }
            out.push('S');
        } else {
            out.push(c);
        }
    }
    out
}

const NODE_NAMES: &[&str] = &[
    "site", "preset", "security-headers", "tls", "cert", "key", "compat-tls-1-2", "root", "error-pages", "page", "route", "static", "fastcgi-pass",
    "try-files", "reverse-proxy", "upstream", "lb-policy", "streaming-flush", "preserve-host", "allow-upgrades", "health-check",
    "upstream-response-timeout", "upstream-body-idle-timeout", "redirect", "index", "respond", "strip-prefix", "rewrite", "rule",
    "header", "not-header", "query", "not-query", "host", "not-host",
];

/// A rewrite rule made of hostile text is either refused, or comes back from
/// an independent KDL parser as ONE `rule` node inside ONE `rewrite` block
/// with exactly the pattern, target and conditions that went in: nothing a
/// customer writes in a pattern can end the string, the rule or the block.
#[test]
fn hostile_rewrite_rules_stay_inside_their_rule() {
    use amira_miraserve::model::{HeaderCond, RewriteAction, RewriteRule};
    let mut rng = Rng(0x5EED_0005);
    let panel = PanelPaths { suspended_root: None, acme_webroot: None };
    let (mut rendered, mut refused) = (0, 0);
    for i in 0..20_000 {
        let pattern = hostile(&mut rng, 6);
        let query = hostile(&mut rng, 5);
        let header = hostile(&mut rng, 5);
        // Targets must start like a path or a URL to get past the model's own check.
        let target = format!("{}{}", if i % 2 == 0 { "/t" } else { "https://new.example.com/" }, hostile(&mut rng, 4));
        let action = match i % 3 {
            0 => RewriteAction::To { path: target.clone() },
            1 => RewriteAction::Redirect { target: target.clone(), status: 302 },
            _ => RewriteAction::Deny { status: 403 },
        };
        let mut rule = RewriteRule::new(&pattern, action.clone());
        rule.query = Some(query.clone());
        rule.header = Some(HeaderCond { name: "Referer".into(), pattern: header.clone() });
        let mut site = SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/usr_a/public_html/a.com".into(), spa_fallback: false });
        site.rewrites = vec![rule, RewriteRule::new("^/after$", RewriteAction::Deny { status: 410 })];
        let Ok(text) = render::render_site(&site, &panel) else {
            refused += 1;
            continue;
        };
        rendered += 1;
        let parsed: ::kdl::KdlDocument = text.parse().unwrap_or_else(|e| panic!("generated KDL does not parse: {e}\n{text}"));
        assert_eq!(parsed.nodes().len(), 1, "{text}");
        let site_node = &parsed.nodes()[0];
        assert_eq!(site_node.name().value(), "site");
        let children = site_node.children().expect("site body").nodes();
        let blocks: Vec<_> = children.iter().filter(|n| n.name().value() == "rewrite").collect();
        assert_eq!(blocks.len(), 1, "{text}");
        let names: Vec<&str> = children.iter().map(|n| n.name().value()).collect();
        assert_eq!(names, ["security-headers", "root", "rewrite", "route"], "{text}");
        let rules = blocks[0].children().expect("rules").nodes();
        // The panel's hidden-path rule first, then the two rules.
        assert_eq!(rules.len(), 3, "{text}");
        assert_eq!(rules[0].entries()[0].value().as_string(), Some(render::hidden_path_pattern().as_str()), "{text}");
        let rules = &rules[1..];
        assert!(rules.iter().all(|r| r.name().value() == "rule" && r.children().is_none()), "{text}");
        let r = &rules[0];
        assert_eq!(r.entries()[0].value().as_string(), Some(pattern.as_str()), "{text}");
        assert_eq!(r.get("query").and_then(|v| v.value().as_string()), Some(query.as_str()), "{text}");
        assert_eq!(r.get("header").and_then(|v| v.value().as_string()), Some(format!("Referer={header}").as_str()), "{text}");
        match &action {
            RewriteAction::To { path } => assert_eq!(r.get("to").and_then(|v| v.value().as_string()), Some(path.as_str()), "{text}"),
            RewriteAction::Redirect { target, .. } => assert_eq!(r.get("redirect").and_then(|v| v.value().as_string()), Some(target.as_str()), "{text}"),
            RewriteAction::Deny { .. } => assert_eq!(r.get("deny").and_then(|v| v.value().as_i64()), Some(403), "{text}"),
            RewriteAction::Pass => unreachable!("this test builds no pass rule"),
        }
        // Property names of the first rule: only the ones the generator writes.
        for e in r.entries().iter().skip(1) {
            let name = e.name().map(|n| n.value().to_owned()).unwrap_or_default();
            assert!(["to", "redirect", "status", "deny", "query", "header"].contains(&name.as_str()), "unexpected property '{name}' in\n{text}");
        }
        assert_eq!(rules[1].entries()[0].value().as_string(), Some("^/after$"));
    }
    assert!(rendered > 1_000 && refused > 1_000, "both paths must be exercised (rendered {rendered}, refused {refused})");
}

/// Hostile text in a rule's condition block is refused or comes back as
/// exactly the condition lines that went in, inside that one rule.
#[test]
fn hostile_rewrite_conditions_stay_inside_their_rule() {
    use amira_miraserve::model::{CondSubject, RewriteAction, RewriteCond, RewriteRule};
    let mut rng = Rng(0x5EED_005B);
    let panel = PanelPaths { suspended_root: None, acme_webroot: None };
    let (mut rendered, mut refused) = (0, 0);
    for i in 0..20_000 {
        let n = 1 + rng.below(4);
        let conds: Vec<RewriteCond> = (0..n)
            .map(|k| {
                let pattern = hostile(&mut rng, 4);
                let negate = rng.below(2) == 0;
                match (i + k) % 3 {
                    // One header name in eight is hostile as well.
                    0 => RewriteCond::header(&if rng.below(8) == 0 { hostile(&mut rng, 2) } else { "Referer".to_owned() }, &pattern, negate),
                    1 => RewriteCond::query(&pattern, negate),
                    _ => RewriteCond::host(&pattern, negate),
                }
            })
            .collect();
        // (No boolean property here: the independent parser reads KDL 1,
        // where `#true` does not exist. Strings are the same in both.)
        let mut rule = RewriteRule::new("^/x$", RewriteAction::Deny { status: if i % 2 == 0 { 404 } else { 403 } });
        rule.conds = conds.clone();
        let mut site = SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/usr_a/public_html/a.com".into(), spa_fallback: false });
        site.rewrites = vec![rule, RewriteRule::new("^/after$", RewriteAction::Deny { status: 410 })];
        let Ok(text) = render::render_site(&site, &panel) else {
            refused += 1;
            continue;
        };
        rendered += 1;
        let parsed: ::kdl::KdlDocument = text.parse().unwrap_or_else(|e| panic!("generated KDL does not parse: {e}\n{text}"));
        assert_eq!(parsed.nodes().len(), 1, "{text}");
        let children = parsed.nodes()[0].children().expect("site body").nodes();
        let names: Vec<&str> = children.iter().map(|n| n.name().value()).collect();
        assert_eq!(names, ["security-headers", "root", "rewrite", "route"], "{text}");
        let rules = children[2].children().expect("rules").nodes();
        // The panel's hidden-path rule first, then the two rules.
        assert_eq!(rules.len(), 3, "{text}");
        assert_eq!(rules[0].entries()[0].value().as_string(), Some(render::hidden_path_pattern().as_str()), "{text}");
        let rules = &rules[1..];
        assert!(rules[1].children().is_none(), "{text}");
        assert_eq!(rules[1].entries()[0].value().as_string(), Some("^/after$"));
        let lines = rules[0].children().expect("conditions").nodes();
        assert_eq!(lines.len(), conds.len(), "{text}");
        for (line, c) in lines.iter().zip(&conds) {
            assert!(line.children().is_none(), "{text}");
            let want_name = match (c.subject, c.negate) {
                (CondSubject::Header, false) => "header",
                (CondSubject::Header, true) => "not-header",
                (CondSubject::Query, false) => "query",
                (CondSubject::Query, true) => "not-query",
                (CondSubject::Host, false) => "host",
                (CondSubject::Host, true) => "not-host",
                (CondSubject::ClientIp, false) => "client-ip",
                (CondSubject::ClientIp, true) => "not-client-ip",
            };
            assert_eq!(line.name().value(), want_name, "{text}");
            let args: Vec<&str> = line.entries().iter().map(|e| e.value().as_string().expect("string argument")).collect();
            assert!(line.entries().iter().all(|e| e.name().is_none()), "a condition has no properties: {text}");
            if c.subject == CondSubject::Header {
                assert_eq!(args, [c.name.as_str(), c.pattern.as_str()], "{text}");
            } else {
                assert_eq!(args, [c.pattern.as_str()], "{text}");
            }
        }
    }
    assert!(rendered > 1_000 && refused > 1_000, "both paths must be exercised (rendered {rendered}, refused {refused})");
}

/// Hotlink protection: a customer's "allowed domain" can only ever allow
/// that hostname. Whatever is typed is refused, or the patterns the
/// generator builds accept a Referer exactly when its host IS one of the
/// names — never a longer host, never the name in a path, never a pattern
/// the customer wrote.
#[test]
fn a_hotlink_domain_allows_only_that_hostname() {
    use amira_miraserve::model::RewriteAction;
    const PIECES: &[&str] = &[
        "a", "b", "example", "com", "cdn", "x1", ".", ".", ".", "-", "|", ")", "(", "(?:", ".*", ".+", "*", "+", "?", "[", "]", "[^/]", "^", "$", "\\", "\\.", "/", ":", "@", "#",
        " ", "\n", "\"", "{", "}", "(?i)", "(?s)", "\\E", "\\Q", "é", "%2e",
    ];
    let mut rng = Rng(0x5EED_0707);
    let exts = vec!["jpg".to_owned(), "png".to_owned()];
    let (mut accepted, mut refused) = (0, 0);
    for i in 0..20_000 {
        let hostile_name: String = (0..1 + rng.below(6)).map(|_| PIECES[rng.below(PIECES.len())]).collect();
        let names = vec!["site.test".to_owned(), "www.site.test".to_owned(), hostile_name.clone()];
        let allow_empty = i % 2 == 0;
        let Ok(rule) = render::hotlink_rule(&names, &exts, allow_empty, None) else {
            refused += 1;
            continue;
        };
        accepted += 1;
        // An accepted name is a hostname: nothing but letters, digits, dots and dashes.
        let name = hostile_name.trim().trim_end_matches('.').to_ascii_lowercase();
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'), "accepted {hostile_name:?}");
        assert_eq!(rule.action, RewriteAction::Deny { status: 403 });
        let path = regex_lite::Regex::new(&rule.pattern).expect("path pattern compiles");
        assert!(path.is_match("/img/A.JPG") && path.is_match("/a.png") && !path.is_match("/a.jpg.html") && !path.is_match("/ajpg"));
        let allowed: Vec<regex_lite::Regex> = rule.conds.iter().filter(|c| c.negate).map(|c| regex_lite::Regex::new(&c.pattern).expect("referer pattern compiles")).collect();
        assert_eq!(rule.conds.len(), allowed.len() + usize::from(allow_empty));
        // The rule refuses when NO negated condition's pattern matches.
        let lets_in = |referer: &str| allowed.iter().any(|r| r.is_match(referer));
        for good in [format!("https://{name}/page"), format!("http://{name}"), format!("HTTPS://{}:8443/x", name.to_ascii_uppercase()), "https://www.site.test/".to_owned()] {
            assert!(lets_in(&good), "{good} must be allowed for {hostile_name:?}: {:?}", rule.conds);
        }
        for bad in [
            format!("https://{name}.evil.example/"),
            format!("https://evil.example/{name}/"),
            format!("https://evil.example/?{name}"),
            format!("https://x{name}/"),
            format!("https://evil-{name}/"),
            format!("https://{name}@evil.example/"),
            format!("ftp://{name}/"),
            format!(" https://{name}/"),
            format!("https://evil.example/\nhttps://{name}/"),
            "https://evil.example/".to_owned(),
            "https://site.test.evil.example/".to_owned(),
            "https://siteXtest/".to_owned(),
            String::new(),
        ] {
            // (A name that is itself "evil.example" or a suffix of a probe is not a counter-example.)
            let host = bad.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("").to_ascii_lowercase();
            let scheme_ok = bad.to_ascii_lowercase().starts_with("http://") || bad.to_ascii_lowercase().starts_with("https://");
            if scheme_ok && (host == name || host == "site.test" || host == "www.site.test") {
                continue;
            }
            assert!(!lets_in(&bad), "{bad:?} must NOT be allowed for {hostile_name:?}: {:?}", rule.conds);
        }
    }
    assert!(accepted > 300 && refused > 5_000, "both paths must be exercised (accepted {accepted}, refused {refused})");
}

/// A site built from hostile values is either refused, or renders to ONE
/// `site` node whose every line starts with a node name this crate writes.
#[test]
fn a_site_from_hostile_values_never_adds_a_node() {
    let mut rng = Rng(7);
    let panel = PanelPaths { suspended_root: Some("/opt/panel/suspended".into()), acme_webroot: Some("/opt/panel/acme".into()) };
    let (mut rendered, mut refused) = (0, 0);
    for i in 0..6_000 {
        // Mostly-valid values with one hostile piece spliced in, so that some
        // pass the model checks and reach the escaper.
        let field = |base: &str, rng: &mut Rng| -> String {
            if rng.below(9) == 0 {
                let at = rng.below(base.len() + 1);
                let at = (0..=at).rev().find(|&p| base.is_char_boundary(p)).unwrap_or(0);
                format!("{}{}{}", &base[..at], hostile(rng, 2), &base[at..])
            } else {
                base.to_owned()
            }
        };
        let kind = match i % 4 {
            0 => SiteKind::Static { root: field("/home/usr_a/public_html/a.com", &mut rng), spa_fallback: i % 8 == 0 },
            1 | 2 => SiteKind::Php {
                root: field("/home/usr_a/public_html/a.com", &mut rng),
                fpm_socket: field("/run/php/php8.3-fpm-usr_a.sock", &mut rng),
                front_controllers: vec![field("/", &mut rng), field("/blog", &mut rng)],
                spa_fallback: false,
                fastcgi_timeout_secs: Some(60),
                max_streamed_answers: None,
            },
            _ => SiteKind::ReverseProxy {
                proxy: ProxySpec { upstreams: vec![Upstream { url: field("http://127.0.0.1:3000", &mut rng), weight: 2 }], ..ProxySpec::local_app(1) },
            },
        };
        let mut site = SiteModel::new(&field("a.com", &mut rng), vec![field("a.com", &mut rng), field("www.a.com", &mut rng)], kind);
        site.tls = Some(TlsPair { cert: field("/opt/panel/ssl/a.com/fullchain.pem", &mut rng), key: field("/opt/panel/ssl/a.com/privkey.pem", &mut rng) });
        site.error_pages.insert(404, field("errors/404.html", &mut rng));
        site.proxy_routes.push(ProxyRoute { pattern: field("/api/*", &mut rng), proxy: ProxySpec::local_app(3090), headers: Vec::new() });
        site.static_routes.push(StaticRoute { pattern: field("/static/*", &mut rng), root: field("/opt/panel/static", &mut rng) });
        if i % 5 == 0 {
            site.redirects.push(amira_miraserve::RedirectRoute { pattern: field("/old", &mut rng), target: field("https://new.example.com{uri}", &mut rng), status: 302 });
        }
        if i % 4 != 3 {
            // Customer-supplied rewrite rules (.htaccess import, redirects).
            use amira_miraserve::model::{HeaderCond, RewriteAction, RewriteRule};
            let mut rule = RewriteRule::new(&field(r"^/blog/(\d+)\.html$", &mut rng), RewriteAction::To { path: field("/blog.php?id=$1", &mut rng) });
            rule.query = Some(field("(^|&)a=1", &mut rng));
            rule.header = Some(HeaderCond { name: field("User-Agent", &mut rng), pattern: field("bot|crawl", &mut rng) });
            rule.host = Some(field("a.com", &mut rng));
            site.rewrites.push(rule);
            site.rewrites.push(RewriteRule::new(&field(r"\.(bak|sql)$", &mut rng), RewriteAction::Redirect { target: field("https://new.example.com/x/$1", &mut rng), status: 302 }));
        }
        site.wordpress_hardened = i % 3 == 0;
        site.suspended = i % 11 == 0;

        let Ok(text) = render::render_site(&site, &panel) else {
            refused += 1;
            continue;
        };
        rendered += 1;
        let body: String = text.lines().filter(|l| !l.trim_start().starts_with("//")).map(|l| format!("{l}\n")).collect();
        assert_eq!(text.lines().count() - body.lines().count(), 1, "one comment line:\n{text}");
        assert!(text.starts_with("// site "), "{text}");
        let skel = skeleton(&body);
        let mut depth = 0_i32;
        let mut top_level_nodes = 0;
        for line in skel.lines() {
            let t = line.trim();
            if t == "}" {
                depth -= 1;
                assert!(depth >= 0, "{text}");
                continue;
            }
            let name = t.split(' ').next().unwrap_or("");
            assert!(NODE_NAMES.contains(&name), "unexpected node '{name}' in\n{text}");
            if depth == 0 {
                assert_eq!(name, "site", "{text}");
                top_level_nodes += 1;
            }
            // Outside strings only names, numbers, booleans, `=` and braces.
            assert!(
                t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '=' | '#' | '{' | '}')),
                "unexpected character outside a string in line {t:?} of\n{text}"
            );
            if t.ends_with('{') {
                depth += 1;
            }
            assert_eq!(t.matches('{').count() + t.matches('}').count(), usize::from(t.ends_with('{')), "{text}");
        }
        assert_eq!((depth, top_level_nodes), (0, 1), "{text}");
    }
    assert!(rendered > 500 && refused > 500, "both paths must be exercised (rendered {rendered}, refused {refused})");
}

/// Response headers, visitor lists and a password file — product-
/// neutral fields of the site and route model. A hostile header name or value
/// (and a hostile realm or users file) is refused or stays inside its own
/// string; what is written parses back to exactly the change that was asked.
#[test]
fn hostile_guards_stay_inside_their_block() {
    use amira_miraserve::model::{BasicAuth, HeaderAction, HeaderChange};
    let mut rng = Rng(0x0BAD_CAFE_1234_5678);
    let panel = PanelPaths { suspended_root: None, acme_webroot: None };
    let (mut rendered, mut refused) = (0, 0);
    for i in 0..4_000 {
        let name = if i % 3 == 0 { format!("X-{}", ["Test", "Frame", "A_b", "a.b"][rng.below(4)]) } else { hostile(&mut rng, 4) };
        let value = hostile(&mut rng, 10);
        let realm = hostile(&mut rng, 5);
        let users = if i % 2 == 0 { format!("/home/usr_a/.htpasswds/{}", hostile(&mut rng, 3)) } else { "/home/usr_a/.htpasswds/members".to_owned() };
        let action = [HeaderAction::Set, HeaderAction::Add, HeaderAction::Remove][rng.below(3)];
        let change = HeaderChange { action, name: name.clone(), value: if action == HeaderAction::Remove { String::new() } else { value.clone() } };
        let mut site = SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/usr_a/public_html/a.com".into(), spa_fallback: false });
        site.guard.headers = vec![change.clone()];
        site.guard.basic_auth = Some(BasicAuth { users_file: users.clone(), realm: realm.clone() });
        let Ok(text) = render::render_site(&site, &panel) else {
            refused += 1;
            continue;
        };
        rendered += 1;
        let parsed: ::kdl::KdlDocument = text.parse().unwrap_or_else(|e| panic!("generated KDL does not parse: {e}\n{text}"));
        let site_node = &parsed.nodes()[0];
        let children = site_node.children().expect("site body").nodes();
        let headers: Vec<_> = children.iter().filter(|n| n.name().value() == "headers").collect();
        assert_eq!(headers.len(), 1, "{text}");
        let lines = headers[0].children().expect("header lines").nodes();
        assert_eq!(lines.len(), 1, "{text}");
        let line = &lines[0];
        let want = match action {
            HeaderAction::Set => "set",
            HeaderAction::Add => "add",
            HeaderAction::Remove => "remove",
        };
        assert_eq!(line.name().value(), want, "{text}");
        let args: Vec<&str> = line.entries().iter().map(|e| e.value().as_string().expect("string")).collect();
        if action == HeaderAction::Remove {
            assert_eq!(args, [name.as_str()], "{text}");
        } else {
            assert_eq!(args, [name.as_str(), value.as_str()], "{text}");
        }
        // The site holds the password line, with exactly its file and realm.
        let auth = children.iter().find(|n| n.name().value() == "basic-auth").expect("basic-auth");
        assert_eq!(auth.entries()[0].value().as_string(), Some(users.as_str()), "{text}");
        assert_eq!(auth.get("realm").and_then(|v| v.value().as_string()), Some(realm.as_str()), "{text}");
        assert_eq!(text.matches("site \"").count(), 1, "{text}");
    }
    assert!(rendered > 100 && refused > 100, "rendered {rendered}, refused {refused}");
}
