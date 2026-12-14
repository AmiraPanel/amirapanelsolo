//! Bot protection rules management service.
//!
//! Rules match the User-Agent, the client address, the request path or the
//! Referer and either block the request (403) or let it through without any
//! further checks (the IP blocklist included). They run in priority order and
//! the first match decides.
//!
//! Rules are compiled into nginx `map`/`geo` variables in the server-wide
//! guard file (`web_guard`), one variable per rule, and a final verdict map
//! that every website checks from its `bot-protection.conf` snippet. nginx
//! enforces them on its own: no ModSecurity module needed.
//!
//! Only `block` and `allow` exist: nginx has no challenge page, and a
//! per-rule request counter is not something these rules can express. Old
//! rows with `challenge`/`rate_limit` are enforced as `block`.
//!
//! As in Amira Pro, a rule can apply to one website (`domain_id`: its name,
//! `www.` and aliases, matched against `$host`), match a whole network
//! (`asn`: every address range DB-IP lists for it, `services::ip_asn`), come
//! from Bot Protection itself (`source`: `activity` one-click blocks,
//! `ai_block`, Auto-protect's `auto`/`trap`) and expire (`expires_at`).
//! Auto-protect's address blocks are grouped into one `geo` per website so
//! a busy day's thousands of blocks stay one variable.

use std::collections::HashMap;
use std::sync::Arc;

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::BotProtectionRule;
use crate::services::{ip_asn, ipdb};


/// Columns of [`BotProtectionRule`] (`r` = the rule, `d` = its website).
const COLUMNS: &str = "r.id, r.name, r.rule_type, r.pattern, r.action, r.is_active, r.priority, \
    r.rate_limit_rpm, r.created_at, r.domain_id, d.domain::text AS domain, r.source, r.note, r.expires_at";

/// Sources of the temporary blocks Auto-protect makes (one row per
/// address, possibly thousands): listed on the Auto-protect tab and under
/// Protections, not on the Rules tab.
pub const AUTO_SOURCES: [&str; 2] = ["auto", "trap"];


/// Rules beyond this many are not rendered.
const MAX_RULES: usize = 500;


// ---------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------




/// The active rules (not expired) in the order they are evaluated.
pub async fn active_rules(db: &PgPool) -> Result<Vec<BotProtectionRule>, AppError> {
    let rows = sqlx::query_as::<_, BotProtectionRule>(&format!(
        "SELECT {COLUMNS} FROM bot_protection_rules r LEFT JOIN domains d ON d.id = r.domain_id \
         WHERE r.is_active = TRUE AND (r.expires_at IS NULL OR r.expires_at > NOW()) \
         ORDER BY r.priority ASC, r.id ASC"
    ))
    .fetch_all(db)
    .await?;

    Ok(rows)
}








// ---------------------------------------------------------------------------
// Rule generation -- nginx variables
// ---------------------------------------------------------------------------

/// One rule compiled for nginx.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRule {
    /// The `map`/`geo` block that sets `$amira_bot_r<n>` to 1 on a match.
    pub block: String,
    /// Whether a match lets the request through (`allow`) or blocks it.
    pub allow: bool,
}

/// Name of the per-rule match variable.
#[must_use]
pub fn rule_variable(index: usize) -> String {
    format!("amira_bot_r{index}")
}

/// Compile one rule into an nginx `map` (or `geo` for addresses) that sets
/// `$<variable>` to 1 when the request matches.
///
/// Regex patterns sit in a double-quoted nginx string: control characters
/// are refused, and `\` and `"` are escaped, so a pattern can neither end the
/// string nor add directives.
pub fn compile_rule(
    rule_type: &str,
    pattern: &str,
    action: &str,
    variable: &str,
) -> Result<CompiledRule, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err("pattern cannot be empty".to_owned());
    }
    if pattern.chars().any(char::is_control) {
        return Err("pattern cannot contain line breaks or control characters".to_owned());
    }
    let block = match rule_type {
        // A network rule (and a group of Auto-protect blocks) arrives here
        // with its address ranges as the pattern.
        "ip_range" | "ip" | "asn" => {
            let mut nets = Vec::new();
            for part in pattern.split([',', ' ']).filter(|p| !p.is_empty()) {
                let net = ipdb::normalize_cidr(part)
                    .ok_or_else(|| format!("'{part}' is not an IP address or CIDR range"))?;
                nets.push(net);
            }
            if nets.is_empty() {
                return Err("pattern cannot be empty".to_owned());
            }
            let mut out = format!("geo ${variable} {{\n    default 0;\n");
            for net in nets {
                out.push_str(&format!("    {net} 1;\n"));
            }
            out.push_str("}\n");
            out
        }
        "user_agent" => regex_map("$http_user_agent", "~*", pattern, variable)?,
        "referer" => regex_map("$http_referer", "~*", pattern, variable)?,
        "path" => regex_map("$request_uri", "~", pattern, variable)?,
        other => return Err(format!("unknown rule type '{other}'")),
    };
    Ok(CompiledRule {
        block,
        // "block", and the unenforceable "challenge"/"rate_limit" of old rows.
        allow: action == "allow",
    })
}

fn regex_map(source: &str, op: &str, pattern: &str, variable: &str) -> Result<String, String> {
    let operand = regex_operand(pattern)?;
    Ok(format!(
        "map {source} ${variable} {{\n    default 0;\n    \"{op}{operand}\" 1;\n}}\n"
    ))
}

/// Check that `pattern` is a regular expression and make it safe inside a
/// double-quoted nginx string. `regex_lite`'s syntax is a subset of PCRE's,
/// so whatever it accepts nginx accepts too.
///
/// nginx turns `\\` into `\` and `\"` into `"` inside quotes and keeps every
/// other backslash sequence, so doubling each backslash and escaping each
/// quote hands PCRE exactly the pattern that was validated.
fn regex_operand(pattern: &str) -> Result<String, String> {
    regex_lite::Regex::new(pattern)
        .map_err(|_| "pattern is not a valid regular expression".to_owned())?;
    let mut out = String::with_capacity(pattern.len() + 8);
    for c in pattern.chars() {
        match c {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            _ => out.push(c),
        }
    }
    Ok(out)
}

/// The rule name as it may appear in a config comment.
fn safe_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || " -_.,:()/@+#&!?".contains(c) {
                c
            } else {
                ' '
            }
        })
        .take(80)
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        "unnamed".to_owned()
    } else {
        cleaned
    }
}

/// What rendering needs beyond the rules themselves.
#[derive(Debug, Default)]
pub struct RenderContext {
    /// Hostnames (with `www.` and aliases) of each website a rule names.
    pub hosts: HashMap<Uuid, Vec<String>>,
    /// Address ranges of each network an `asn` rule names.
    pub networks: HashMap<u32, Arc<Vec<String>>>,
}

/// The rules part of the guard file for the active rules, with the
/// hostnames of each per-site rule's website and the address ranges of each
/// network rule (see [`render_rules_with`]).
pub async fn render_active(db: &PgPool) -> Result<(String, Vec<(String, bool)>, usize), AppError> {
    let rules = group_auto_blocks(active_rules(db).await?);
    let mut ctx = RenderContext::default();
    let site_ids: Vec<Uuid> = rules.iter().filter_map(|r| r.domain_id).collect();
    if !site_ids.is_empty() {
        let rows: Vec<(Uuid, String, Vec<String>)> = sqlx::query_as(
            "SELECT d.id, d.domain::text, \
                    ARRAY(SELECT a.domain::text FROM domains a \
                          WHERE a.parent_domain_id = d.id AND a.domain_type = 'alias' ORDER BY a.domain) \
             FROM domains d WHERE d.id = ANY($1)",
        )
        .bind(&site_ids)
        .fetch_all(db)
        .await?;
        for (id, domain, aliases) in rows {
            ctx.hosts.insert(id, amira_waf::exceptions::site_hosts(&domain, &aliases));
        }
    }
    let asns: Vec<u32> = rules
        .iter()
        .filter(|r| r.rule_type == "asn")
        .filter_map(|r| ip_asn::parse_asn(&r.pattern))
        .collect();
    if !asns.is_empty() {
        ctx.networks = tokio::task::spawn_blocking(move || {
            asns.into_iter()
                .filter_map(|a| ip_asn::networks_of(a).map(|n| (a, n)))
                .collect::<HashMap<_, _>>()
        })
        .await
        .map_err(|e| AppError::Internal(format!("network lookup failed: {e}")))?;
    }
    Ok(render_rules_with(&rules, &ctx))
}

/// The active rules Nginx's renderer leaves out ([`render_active`]: more
/// than its 500 rules, an invalid pattern, a website or network that is
/// gone), one line each — what a switch to Nginx would not carry.
pub async fn nginx_losses(db: &PgPool) -> Result<Vec<String>, AppError> {
    let (text, _, skipped) = render_active(db).await?;
    if skipped == 0 {
        return Ok(Vec::new());
    }
    Ok(skipped_lines(&text))
}

/// The `# Skipped …` lines of a rendered guard text, without the `# `. Pure.
#[must_use]
pub fn skipped_lines(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("# Skipped ")).map(|l| format!("bot protection rule {l}")).collect()
}

/// Auto-protect's address blocks rendered as one rule per website (or one
/// for every website) instead of one nginx variable per address: a busy day
/// can make thousands, and every variable is part of the verdict on every
/// request. They all block, so where they sit among other block rules does
/// not matter: the group takes the place of the first one, after any
/// "allow" rule with a lower priority number.
#[must_use]
pub fn group_auto_blocks(rules: Vec<BotProtectionRule>) -> Vec<BotProtectionRule> {
    let groupable = |r: &BotProtectionRule| {
        AUTO_SOURCES.contains(&r.source.as_str())
            && r.rule_type == "ip_range"
            && r.action == "block"
            && ipdb::normalize_cidr(r.pattern.trim()).is_some()
    };
    let mut out: Vec<BotProtectionRule> = Vec::with_capacity(rules.len());
    // (website, index in `out`, addresses)
    let mut groups: Vec<(Option<Uuid>, usize, Vec<String>)> = Vec::new();
    for r in rules {
        if !groupable(&r) {
            out.push(r);
            continue;
        }
        let net = ipdb::normalize_cidr(r.pattern.trim()).unwrap_or_default();
        if let Some(g) = groups.iter_mut().find(|g| g.0 == r.domain_id) {
            if !g.2.contains(&net) {
                g.2.push(net);
            }
            continue;
        }
        groups.push((r.domain_id, out.len(), vec![net]));
        out.push(r);
    }
    for (_, at, nets) in groups {
        let g = &mut out[at];
        let n = nets.len();
        g.name = if n == 1 { "Auto-protect: 1 address".to_owned() } else { format!("Auto-protect: {n} addresses") };
        g.pattern = nets.join(",");
    }
    out
}

/// The rules part of the guard file: one variable per rule plus the list of
/// (variable, allow) pairs in evaluation order. Rules that do not compile are
/// left out with a comment instead of breaking nginx; so is a per-site rule
/// whose website is gone and a network rule without its ranges (no ASN
/// database yet): never widened to every site or every address. Returns the
/// text, the verdict inputs and how many rules were skipped.
#[cfg(test)]
#[must_use]
pub fn render_rules(rules: &[BotProtectionRule]) -> (String, Vec<(String, bool)>, usize) {
    render_rules_with(rules, &RenderContext::default())
}

/// [`render_rules`] with the websites' hostnames and the networks' ranges.
#[must_use]
pub fn render_rules_with(rules: &[BotProtectionRule], ctx: &RenderContext) -> (String, Vec<(String, bool)>, usize) {
    let mut out = String::new();
    let mut verdict = Vec::new();
    let mut skipped = 0;
    for rule in rules {
        let name = safe_name(&rule.name);
        if verdict.len() >= MAX_RULES {
            out.push_str(&format!("# Skipped \"{name}\": more than {MAX_RULES} rules\n"));
            skipped += 1;
            continue;
        }
        let hosts = match rule.domain_id {
            None => None,
            Some(site) => match ctx.hosts.get(&site).filter(|h| !h.is_empty()) {
                Some(h) => Some(h),
                None => {
                    out.push_str(&format!("\n# Skipped \"{name}\" (rule {}): its website is gone\n", rule.id));
                    skipped += 1;
                    continue;
                }
            },
        };
        let networks;
        let pattern = if rule.rule_type == "asn" {
            match ip_asn::parse_asn(&rule.pattern).and_then(|a| ctx.networks.get(&a)) {
                Some(n) if !n.is_empty() && n.len() <= ip_asn::MAX_NETWORKS => {
                    networks = n.join(",");
                    networks.as_str()
                }
                _ => {
                    out.push_str(&format!(
                        "\n# Skipped \"{name}\" (rule {}): address ranges of {} unknown (no ASN database yet) or too many\n",
                        rule.id,
                        safe_name(&rule.pattern)
                    ));
                    skipped += 1;
                    continue;
                }
            }
        } else {
            rule.pattern.as_str()
        };
        let variable = rule_variable(verdict.len());
        match compile_scoped(&rule.rule_type, pattern, &rule.action, &variable, hosts.map(Vec::as_slice)) {
            Ok(compiled) => {
                out.push_str(&format!(
                    "\n# {name} (rule {}, priority {}, {}{})\n",
                    rule.id,
                    rule.priority,
                    if compiled.allow { "allow" } else { "block" },
                    if hosts.is_some() { ", one website" } else { "" }
                ));
                out.push_str(&compiled.block);
                verdict.push((variable, compiled.allow));
            }
            Err(_) => {
                tracing::warn!(rule_id = rule.id, "bot protection rule does not compile, skipped");
                out.push_str(&format!(
                    "\n# Skipped \"{name}\" (rule {}): invalid pattern\n",
                    rule.id
                ));
                skipped += 1;
            }
        }
    }
    (out, verdict, skipped)
}

/// [`compile_rule`] limited to one website: the rule's own test sets
/// `$<variable>_m`, and `$<variable>` is 1 only when that matched AND the
/// request's `$host` (lower case, no port) is one of the website's names.
fn compile_scoped(
    rule_type: &str,
    pattern: &str,
    action: &str,
    variable: &str,
    hosts: Option<&[String]>,
) -> Result<CompiledRule, String> {
    let Some(hosts) = hosts else {
        return compile_rule(rule_type, pattern, action, variable);
    };
    let inner = format!("{variable}_m");
    let mut compiled = compile_rule(rule_type, pattern, action, &inner)?;
    let mut map = format!("map \"$host:${{{inner}}}\" ${variable} {{\n    default 0;\n");
    for h in hosts {
        // site_hosts only returns valid lower-case hostnames; never trust it
        // inside a config string anyway.
        if h.is_empty() || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
            return Err("invalid hostname".to_owned());
        }
        map.push_str(&format!("    \"{h}:1\" 1;\n"));
    }
    map.push_str("}\n");
    compiled.block.push_str(&map);
    Ok(compiled)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------


#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: i64, rule_type: &str, pattern: &str, action: &str) -> BotProtectionRule {
        BotProtectionRule {
            id,
            name: format!("rule {id}"),
            rule_type: rule_type.to_owned(),
            pattern: pattern.to_owned(),
            action: action.to_owned(),
            is_active: true,
            priority: 100,
            rate_limit_rpm: None,
            created_at: chrono::Utc::now(),
            domain_id: None,
            domain: None,
            source: "manual".to_owned(),
            note: None,
            expires_at: None,
        }
    }




    #[test]
    fn compiles_each_type_into_a_variable() {
        let ua = compile_rule("user_agent", "SemrushBot|AhrefsBot", "block", "v").unwrap();
        assert_eq!(
            ua.block,
            "map $http_user_agent $v {\n    default 0;\n    \"~*SemrushBot|AhrefsBot\" 1;\n}\n"
        );
        assert!(!ua.allow);
        let ip = compile_rule("ip_range", "203.0.113.0/24, 2001:db8::1", "allow", "v").unwrap();
        assert_eq!(
            ip.block,
            "geo $v {\n    default 0;\n    203.0.113.0/24 1;\n    2001:db8::1 1;\n}\n"
        );
        assert!(ip.allow);
        let path = compile_rule("path", r"^/wp-login\.php", "block", "v").unwrap();
        assert!(path.block.contains("map $request_uri $v"));
        assert!(path.block.contains(r#""~^/wp-login\\.php" 1;"#));
    }

    #[test]
    fn a_pattern_cannot_break_out_of_the_string() {
        let c = compile_rule("referer", r#"evil"; return 200; #"#, "block", "v");
        // Valid regex: the quote is escaped, the rest stays inside the string.
        let block = c.unwrap().block;
        assert!(block.contains(r#""~*evil\"; return 200; #" 1;"#));
        assert_eq!(block.matches('\n').count(), 4);
    }

    #[test]
    fn old_unenforceable_actions_block() {
        let (text, verdict, skipped) = render_rules(&[
            rule(1, "user_agent", "curl", "challenge"),
            rule(2, "ip_range", "203.0.113.5", "allow"),
            rule(3, "path", "(broken", "block"),
        ]);
        assert_eq!(skipped, 1);
        assert_eq!(
            verdict,
            vec![("amira_bot_r0".to_owned(), false), ("amira_bot_r1".to_owned(), true)]
        );
        assert!(text.contains("Skipped \"rule 3\""));
    }

    #[test]
    fn network_rules_need_their_ranges_and_site_rules_their_website() {
        let site = Uuid::from_u128(7);
        let mut on_site = rule(1, "user_agent", "GPTBot", "block");
        on_site.domain_id = Some(site);
        let net = rule(2, "asn", "AS64500", "block");
        // Without the website's names and the network's ranges: skipped,
        // never widened to every site or every address.
        let (text, verdict, skipped) = render_rules(&[on_site.clone(), net.clone()]);
        assert_eq!((verdict.len(), skipped), (0, 2));
        assert_eq!(skipped_lines(&text).len(), 2, "{text}");
        assert!(text.contains("its website is gone"));
        assert!(text.contains("address ranges of AS64500 unknown"));

        let mut ctx = RenderContext::default();
        ctx.hosts.insert(site, vec!["shop.example".to_owned(), "www.shop.example".to_owned()]);
        ctx.networks.insert(64500, Arc::new(vec!["198.51.100.0/24".to_owned(), "2001:db8::/32".to_owned()]));
        let (text, verdict, skipped) = render_rules_with(&[on_site, net], &ctx);
        assert_eq!((verdict.len(), skipped), (2, 0));
        assert!(text.contains("map $http_user_agent $amira_bot_r0_m {"));
        assert!(text.contains(
            "map \"$host:${amira_bot_r0_m}\" $amira_bot_r0 {\n    default 0;\n    \"shop.example:1\" 1;\n    \"www.shop.example:1\" 1;\n}\n"
        ));
        assert!(text.contains("geo $amira_bot_r1 {\n    default 0;\n    198.51.100.0/24 1;\n    2001:db8::/32 1;\n}\n"));
    }

    #[test]
    fn auto_blocks_are_grouped_per_website() {
        let site = Uuid::from_u128(9);
        let mut rules = vec![rule(1, "ip_range", "192.0.2.1", "allow")];
        for i in 0..300 {
            let mut r = rule(10 + i, "ip_range", &format!("198.51.{}.{}", i / 250, i % 250 + 1), "block");
            r.source = if i % 2 == 0 { "auto" } else { "trap" }.to_owned();
            rules.push(r);
        }
        let mut one_site = rule(900, "ip_range", "203.0.113.9", "block");
        one_site.source = "auto".to_owned();
        one_site.domain_id = Some(site);
        rules.push(one_site);
        rules.push(rule(901, "user_agent", "curl", "block"));
        let grouped = group_auto_blocks(rules);
        assert_eq!(grouped.len(), 4, "allow, all-sites group, one-site group, curl");
        assert_eq!(grouped[1].name, "Auto-protect: 300 addresses");
        assert_eq!(grouped[1].pattern.split(',').count(), 300);
        assert_eq!(grouped[2].domain_id, Some(site));
        assert_eq!(grouped[2].pattern, "203.0.113.9");
        let (_, verdict, skipped) = render_rules(&grouped[..2]);
        assert_eq!((verdict.len(), skipped), (2, 0), "a long group still compiles");
    }
}
