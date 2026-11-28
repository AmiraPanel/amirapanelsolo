//! Cloudflare API token health: is the token valid, what can it do, what is
//! missing for each panel feature, and how to create one that works.
//!
//! Reusable by every Cloudflare feature (DNS sync, zones page, Tunnel,
//! Access): [`required_permissions`] names what a feature needs and
//! [`check`] reports what a token has.
//!
//! What Cloudflare lets a token find out about itself:
//! - `GET /user/tokens/verify` — valid/active, its id and expiry. It does NOT
//!   apply the token's IP filter, so a token that verifies but then fails
//!   everything else with error 9109 "Cannot use the access token from
//!   location: <ip>" is blocked by its IP allowlist (the panel egresses over
//!   IPv6 on dual-stack boxes, so an IPv4-only allowlist is the usual cause).
//! - `GET /user/tokens/{id}` — the policies (permission groups) and the IP
//!   filter, but only for tokens that also hold "API Tokens Read"; most do
//!   not (9109 "Unauthorized to access requested resource").
//! - Every zone object lists the token's effective permissions on that zone
//!   (`"permissions": ["#zone:read", "#dns_records:edit", …]`), which is
//!   what the zone-level checks fall back to.
//! - Account-level permissions (Tunnel, Access) can only be probed by a
//!   harmless read; an "Edit" grant cannot be confirmed without the token
//!   details, so it is reported as unknown rather than guessed.

use serde::Serialize;
use serde_json::Value;

use crate::error::AppError;
use crate::services::cloudflare::{self, CfEnvelope};

/// A panel feature that needs Cloudflare permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CfFeature {
    /// Writing the panel's DNS records to a zone (sync, link, email DNS).
    Dns,
    /// Listing zones (the Cloudflare page, zone picker).
    Zones,
    /// Cloudflare Tunnel (account-level).
    Tunnel,
    /// Cloudflare Access applications and policies (account-level).
    Access,
}

impl CfFeature {
    /// Every feature, in display order.
    pub const ALL: [CfFeature; 4] = [CfFeature::Zones, CfFeature::Dns, CfFeature::Tunnel, CfFeature::Access];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            CfFeature::Dns => "DNS records (sync, link, email DNS)",
            CfFeature::Zones => "Zone list",
            CfFeature::Tunnel => "Cloudflare Tunnel",
            CfFeature::Access => "Cloudflare Access",
        }
    }

    /// Parse the snake_case name used in the API.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dns" => CfFeature::Dns,
            "zones" => CfFeature::Zones,
            "tunnel" => CfFeature::Tunnel,
            "access" => CfFeature::Access,
            _ => return None,
        })
    }
}

/// One Cloudflare permission the panel may need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CfPermission {
    /// Stable id used in reports, e.g. `zone.dns.edit`.
    pub id: &'static str,
    /// As the dashboard shows it when creating a token.
    pub label: &'static str,
    /// `zone` or `account`.
    pub scope: &'static str,
    /// Short key of the dashboard's token-template URL, when a verified one
    /// exists (user-token templates silently drop unknown keys, so only keys
    /// confirmed to work are listed; the rest are added by hand).
    pub template_key: Option<&'static str>,
    /// `read` or `edit` in the template URL.
    pub template_type: &'static str,
    /// Permission-group names in `GET /user/tokens/{id}` that grant it.
    #[serde(skip)]
    pub api_names: &'static [&'static str],
    /// The flag in a zone's `permissions` array that proves it.
    #[serde(skip)]
    pub zone_flag: Option<&'static str>,
}

pub const ZONE_READ: CfPermission = CfPermission {
    id: "zone.zone.read",
    label: "Zone → Zone → Read",
    scope: "zone",
    template_key: Some("zone"),
    template_type: "read",
    api_names: &["Zone Read", "Zone Write"],
    zone_flag: Some("#zone:read"),
};

pub const DNS_READ: CfPermission = CfPermission {
    id: "zone.dns.read",
    label: "Zone → DNS → Read",
    scope: "zone",
    template_key: Some("dns"),
    template_type: "read",
    api_names: &["DNS Read", "DNS Write"],
    zone_flag: Some("#dns_records:read"),
};

pub const DNS_EDIT: CfPermission = CfPermission {
    id: "zone.dns.edit",
    label: "Zone → DNS → Edit",
    scope: "zone",
    template_key: Some("dns"),
    template_type: "edit",
    api_names: &["DNS Write"],
    zone_flag: Some("#dns_records:edit"),
};

pub const TUNNEL_EDIT: CfPermission = CfPermission {
    id: "account.tunnel.edit",
    label: "Account → Cloudflare Tunnel → Edit",
    scope: "account",
    template_key: None,
    template_type: "edit",
    api_names: &["Cloudflare Tunnel Write", "Argo Tunnel Write"],
    zone_flag: None,
};

pub const ACCESS_EDIT: CfPermission = CfPermission {
    id: "account.access_apps.edit",
    label: "Account → Access: Apps and Policies → Edit",
    scope: "account",
    template_key: Some("access"),
    template_type: "edit",
    api_names: &["Access: Apps and Policies Write"],
    zone_flag: None,
};

/// What a feature needs.
#[must_use]
pub fn required_permissions(feature: CfFeature) -> Vec<CfPermission> {
    match feature {
        CfFeature::Zones => vec![ZONE_READ],
        CfFeature::Dns => vec![ZONE_READ, DNS_READ, DNS_EDIT],
        // A tunnel's public hostname is a proxied CNAME in the zone.
        CfFeature::Tunnel => vec![TUNNEL_EDIT, ZONE_READ, DNS_EDIT],
        CfFeature::Access => vec![ACCESS_EDIT, ZONE_READ],
    }
}

/// Every distinct permission of `features`, first-seen order.
#[must_use]
pub fn permissions_for(features: &[CfFeature]) -> Vec<CfPermission> {
    let mut out: Vec<CfPermission> = Vec::new();
    for f in features {
        for p in required_permissions(*f) {
            if !out.iter().any(|o| o.id == p.id) {
                out.push(p);
            }
        }
    }
    out
}

// ── Error classification ───────────────────────────────────────────────

/// What a Cloudflare error means for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfErrorKind {
    /// 9109 "Cannot use the access token from location: <ip>" — the token's
    /// IP allowlist does not contain the address the panel called from.
    IpBlocked(Option<String>),
    /// 9109 "Unauthorized to access requested resource", 10000
    /// "Authentication error", 403 — the token lacks the permission.
    MissingPermission,
    /// 1000 / 6003 / 6111 — not a usable token at all.
    InvalidToken,
    Other,
}

/// Classify a Cloudflare error by code and message.
#[must_use]
pub fn classify_error(code: i64, message: &str) -> CfErrorKind {
    let lower = message.to_ascii_lowercase();
    if code == 9109 && lower.contains("location") {
        let ip = message
            .split_once("location:")
            .map(|(_, ip)| ip.trim().to_owned())
            .filter(|ip| !ip.is_empty());
        return CfErrorKind::IpBlocked(ip);
    }
    match code {
        9109 | 10000 | 9103 => CfErrorKind::MissingPermission,
        1000 | 1001 | 6003 | 6111 | 9106 => CfErrorKind::InvalidToken,
        _ => CfErrorKind::Other,
    }
}

/// The first classified error of an envelope (`Other` when it has none).
#[must_use]
pub fn envelope_error_kind(env: &CfEnvelope) -> CfErrorKind {
    env.errors
        .iter()
        .map(|e| classify_error(e.code, &e.message))
        .find(|k| *k != CfErrorKind::Other)
        .unwrap_or(if env.http_status == 403 { CfErrorKind::MissingPermission } else { CfErrorKind::Other })
}

// ── Parsing token details / zone permissions ────────────────────────────

/// A token's IP filter (from the token details).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IpFilter {
    pub allowed: Vec<String>,
    pub denied: Vec<String>,
}

/// Permission-group names and the IP filter from a `GET /user/tokens/{id}`
/// (or account-token) `result`. Only `allow` policies count.
#[must_use]
pub fn parse_token_details(result: &Value) -> (Vec<String>, Option<IpFilter>) {
    let mut names = Vec::new();
    for policy in result.get("policies").and_then(Value::as_array).into_iter().flatten() {
        if policy.get("effect").and_then(Value::as_str).unwrap_or("allow") != "allow" {
            continue;
        }
        for g in policy.get("permission_groups").and_then(Value::as_array).into_iter().flatten() {
            if let Some(n) = g.get("name").and_then(Value::as_str) {
                if !names.iter().any(|x: &String| x.eq_ignore_ascii_case(n)) {
                    names.push(n.to_owned());
                }
            }
        }
    }
    let ips = |k: &str| -> Vec<String> {
        result
            .pointer(&format!("/condition/request_ip/{k}"))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let filter = IpFilter { allowed: ips("in"), denied: ips("not_in") };
    let filter = (!filter.allowed.is_empty() || !filter.denied.is_empty()).then_some(filter);
    (names, filter)
}

/// How many of `zones` grant `flag` (`#dns_records:edit` …).
#[must_use]
pub fn zones_with_flag(zones: &[Value], flag: &str) -> usize {
    zones
        .iter()
        .filter(|z| {
            z.get("permissions")
                .and_then(Value::as_array)
                .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(flag)))
        })
        .count()
}

// ── Report ─────────────────────────────────────────────────────────────

/// granted | missing | unknown
#[derive(Debug, Clone, Serialize)]
pub struct PermissionState {
    #[serde(flatten)]
    pub permission: CfPermission,
    pub state: &'static str,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeatureReport {
    pub feature: CfFeature,
    pub label: &'static str,
    /// `Some(true)` all granted, `Some(false)` something missing, `None`
    /// when a needed permission could not be checked.
    pub ok: Option<bool>,
    pub missing: Vec<&'static str>,
    pub unknown: Vec<&'static str>,
}

/// Addresses the panel reaches Cloudflare from, to copy into the token's
/// IP allowlist.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EgressIps {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenReport {
    pub valid: bool,
    /// active | disabled | expired (Cloudflare's word), when verified.
    pub status: Option<String>,
    pub token_id: Option<String>,
    /// user | account
    pub token_kind: Option<&'static str>,
    pub expires_on: Option<String>,
    /// The token works but its IP allowlist refused the panel's address.
    pub ip_blocked: bool,
    /// The address Cloudflare saw (from the 9109 message).
    pub blocked_ip: Option<String>,
    pub ip_filter: Option<IpFilter>,
    /// token_details | zone_permissions | none
    pub permissions_source: &'static str,
    pub permissions: Vec<PermissionState>,
    pub features: Vec<FeatureReport>,
    pub zones_visible: Option<u64>,
    pub egress: EgressIps,
    pub create_token_url: String,
    pub guide: Vec<String>,
    pub messages: Vec<String>,
}

/// Dashboard URL that opens "Create Custom Token" with the template
/// permissions of `features` pre-filled (all accounts, all zones). Only the
/// permissions with a verified template key are included; [`guide_steps`]
/// lists the rest. Format per Cloudflare's "API token template URLs" docs:
/// `permissionGroupKeys` is a URL-encoded JSON array of `{key, type}`.
#[must_use]
pub fn create_token_url(features: &[CfFeature], name: &str) -> String {
    let mut keys: Vec<(String, &str)> = Vec::new();
    for p in permissions_for(features) {
        let Some(k) = p.template_key else { continue };
        // dns:edit supersedes dns:read in the same template.
        if let Some(existing) = keys.iter_mut().find(|(kk, _)| kk == k) {
            if p.template_type == "edit" {
                existing.1 = "edit";
            }
            continue;
        }
        keys.push((k.to_owned(), p.template_type));
    }
    let json = Value::Array(
        keys.iter()
            .map(|(k, t)| serde_json::json!({ "key": k, "type": t }))
            .collect(),
    )
    .to_string();
    format!(
        "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys={}&accountId=%2A&zoneId=all&name={}",
        urlencoding::encode(&json),
        urlencoding::encode(name)
    )
}

/// Click-by-click steps for a token with every permission of `features`,
/// and the IP allowlist advice.
#[must_use]
pub fn guide_steps(features: &[CfFeature], egress: &EgressIps) -> Vec<String> {
    let perms = permissions_for(features);
    let mut steps = vec![
        "Open dash.cloudflare.com → My Profile → API Tokens → Create Token → Create Custom Token (or use the link, which pre-fills the zone permissions).".to_owned(),
        "Name it, e.g. \"Amira Panel\".".to_owned(),
    ];
    for p in &perms {
        let (a, b, c) = split_label(p.label);
        steps.push(format!("Permissions: add a row \"{a}\" → \"{b}\" → \"{c}\"."));
    }
    steps.push("Zone Resources: Include → All zones (or the specific zones the panel should manage).".to_owned());
    if perms.iter().any(|p| p.scope == "account") {
        steps.push("Account Resources: Include → your account.".to_owned());
    }
    let ips: Vec<&str> = [egress.ipv4.as_deref(), egress.ipv6.as_deref()].into_iter().flatten().collect();
    if ips.is_empty() {
        steps.push("Client IP Address Filtering: leave empty, or add every address this server can call out from.".to_owned());
    } else {
        steps.push(format!(
            "Client IP Address Filtering: leave empty, or add ALL of: {} — the server calls Cloudflare over IPv6 when it has it, so an IPv4-only list fails with error 9109.",
            ips.join(", ")
        ));
    }
    steps.push("Continue to summary → Create Token, copy it once and paste it here.".to_owned());
    steps
}

fn split_label(label: &str) -> (&str, &str, &str) {
    let mut it = label.split(" → ");
    (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""))
}

/// Feature verdicts from the permission states.
#[must_use]
pub fn evaluate_features(states: &[PermissionState], features: &[CfFeature]) -> Vec<FeatureReport> {
    features
        .iter()
        .map(|f| {
            let mut missing = Vec::new();
            let mut unknown = Vec::new();
            for p in required_permissions(*f) {
                match states.iter().find(|s| s.permission.id == p.id).map(|s| s.state) {
                    Some("granted") => {}
                    Some("missing") => missing.push(p.label),
                    _ => unknown.push(p.label),
                }
            }
            let ok = if !missing.is_empty() {
                Some(false)
            } else if unknown.is_empty() {
                Some(true)
            } else {
                None
            };
            FeatureReport { feature: *f, label: f.label(), ok, missing, unknown }
        })
        .collect()
}

/// Permission states from token-detail group names.
#[must_use]
pub fn states_from_names(names: &[String], perms: &[CfPermission]) -> Vec<PermissionState> {
    perms
        .iter()
        .map(|p| {
            let granted = p.api_names.iter().any(|a| names.iter().any(|n| n.eq_ignore_ascii_case(a)));
            PermissionState { permission: *p, state: if granted { "granted" } else { "missing" }, detail: None }
        })
        .collect()
}

/// Zone-level permission states from the zones' `permissions` arrays
/// (`zones` = what the token can see, `total` = Cloudflare's total count).
#[must_use]
pub fn states_from_zones(zones: &[Value], perms: &[CfPermission]) -> Vec<PermissionState> {
    perms
        .iter()
        .filter_map(|p| {
            let flag = p.zone_flag?;
            if zones.is_empty() {
                return Some(PermissionState {
                    permission: *p,
                    state: "unknown",
                    detail: Some("the token sees no zones".to_owned()),
                });
            }
            let n = zones_with_flag(zones, flag);
            Some(PermissionState {
                permission: *p,
                state: if n > 0 { "granted" } else { "missing" },
                detail: (n > 0 && n < zones.len()).then(|| format!("on {n} of {} zones", zones.len())),
            })
        })
        .collect()
}

/// Full check of `token` for `features` (all features when empty).
pub async fn check(http: &reqwest::Client, token: &str, features: &[CfFeature]) -> Result<TokenReport, AppError> {
    let features: Vec<CfFeature> = if features.is_empty() { CfFeature::ALL.to_vec() } else { features.to_vec() };
    let perms = permissions_for(&features);
    let (v4, v6) = tokio::join!(cloudflare::egress_ip(false), cloudflare::egress_ip(true));
    let egress = EgressIps { ipv4: v4, ipv6: v6 };
    let mut report = TokenReport {
        valid: false,
        status: None,
        token_id: None,
        token_kind: None,
        expires_on: None,
        ip_blocked: false,
        blocked_ip: None,
        ip_filter: None,
        permissions_source: "none",
        permissions: Vec::new(),
        features: Vec::new(),
        zones_visible: None,
        create_token_url: create_token_url(&[CfFeature::Zones, CfFeature::Dns], "Amira Panel"),
        guide: guide_steps(&features, &egress),
        egress,
        messages: Vec::new(),
    };

    // 1. Is it a token at all? User tokens first, then account-owned ones.
    let verify = cloudflare::get_envelope(http, token, "/user/tokens/verify").await?;
    let mut details_path: Option<String> = None;
    if verify.success {
        report.token_kind = Some("user");
        fill_verify(&mut report, verify.result.as_ref());
        if let Some(id) = &report.token_id {
            details_path = Some(format!("/user/tokens/{id}"));
        }
    } else {
        let accounts = cloudflare::get_envelope(http, token, "/accounts?per_page=5").await?;
        let ids: Vec<String> = accounts
            .result
            .as_ref()
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.get("id").and_then(Value::as_str)).map(str::to_owned).collect())
            .unwrap_or_default();
        for acc in &ids {
            let env = cloudflare::get_envelope(http, token, &format!("/accounts/{acc}/tokens/verify")).await?;
            if env.success {
                report.token_kind = Some("account");
                fill_verify(&mut report, env.result.as_ref());
                if let Some(id) = &report.token_id {
                    details_path = Some(format!("/accounts/{acc}/tokens/{id}"));
                }
                break;
            }
        }
        if report.token_kind.is_none() {
            report.messages.push(format!(
                "Cloudflare does not accept this token ({}). Paste the token value (not the token name or the Global API Key).",
                verify.error_text()
            ));
            report.permissions = perms
                .iter()
                .map(|p| PermissionState { permission: *p, state: "unknown", detail: None })
                .collect();
            report.features = evaluate_features(&report.permissions, &features);
            return Ok(report);
        }
    }
    if report.status.as_deref() != Some("active") {
        report.messages.push(format!(
            "The token is {} — re-enable it or create a new one.",
            report.status.as_deref().unwrap_or("not active")
        ));
    }

    // 2. What it can reach (this is also where an IP allowlist bites).
    let zones = cloudflare::get_envelope(http, token, "/zones?per_page=50").await?;
    let zone_items: Vec<Value> = zones.result.clone().and_then(|v| v.as_array().cloned()).unwrap_or_default();
    if zones.success {
        report.zones_visible = zones
            .result_info
            .as_ref()
            .and_then(|i| i.get("total_count"))
            .and_then(Value::as_u64)
            .or(Some(zone_items.len() as u64));
    } else if let CfErrorKind::IpBlocked(ip) = envelope_error_kind(&zones) {
        report.ip_blocked = true;
        report.blocked_ip = ip.clone();
        report.messages.push(format!(
            "Cloudflare refused the panel's address{} (error 9109): the token has an IP allowlist without this server. Add BOTH the IPv4 and the IPv6 address below to the token's Client IP Address Filtering, or remove the filter.",
            ip.map(|i| format!(" {i}")).unwrap_or_default()
        ));
    } else {
        report.messages.push(format!("Listing zones failed: {}", zones.error_text()));
    }

    // 3. Permissions: the token's own details when it may read them,
    // otherwise the per-zone permission flags plus read probes.
    let mut states: Option<Vec<PermissionState>> = None;
    if let Some(path) = details_path.filter(|_| !report.ip_blocked) {
        let det = cloudflare::get_envelope(http, token, &path).await?;
        if det.success {
            if let Some(result) = det.result.as_ref() {
                let (names, filter) = parse_token_details(result);
                report.ip_filter = filter;
                report.permissions_source = "token_details";
                states = Some(states_from_names(&names, &perms));
            }
        }
    }
    let states = match states {
        Some(s) => s,
        None => {
            let mut s = Vec::new();
            if zones.success {
                report.permissions_source = "zone_permissions";
                s.extend(states_from_zones(&zone_items, &perms));
            }
            let account_id = zone_items
                .iter()
                .find_map(|z| z.pointer("/account/id").and_then(Value::as_str))
                .map(str::to_owned);
            for p in &perms {
                if s.iter().any(|x| x.permission.id == p.id) {
                    continue;
                }
                s.push(probe_account_permission(http, token, p, account_id.as_deref(), report.ip_blocked).await);
            }
            s
        }
    };
    report.features = evaluate_features(&states, &features);
    report.permissions = states;
    Ok(report)
}

fn fill_verify(report: &mut TokenReport, result: Option<&Value>) {
    report.valid = true;
    let s = |k: &str| result.and_then(|r| r.get(k)).and_then(Value::as_str).map(str::to_owned);
    report.token_id = s("id");
    report.status = s("status");
    report.expires_on = s("expires_on");
}

/// Best-effort check of an account-level permission by a harmless read.
async fn probe_account_permission(
    http: &reqwest::Client,
    token: &str,
    p: &CfPermission,
    account_id: Option<&str>,
    ip_blocked: bool,
) -> PermissionState {
    let unknown = |d: &str| PermissionState { permission: *p, state: "unknown", detail: Some(d.to_owned()) };
    if ip_blocked {
        return unknown("not checked: the IP allowlist blocks the panel");
    }
    let Some(acc) = account_id else {
        return unknown("not checked: no account visible to the token");
    };
    let path = match p.id {
        "account.tunnel.edit" => format!("/accounts/{acc}/cfd_tunnel?per_page=1"),
        "account.access_apps.edit" => format!("/accounts/{acc}/access/apps?per_page=1"),
        _ => return unknown("not checkable"),
    };
    match cloudflare::get_envelope(http, token, &path).await {
        Ok(env) if env.success => unknown(
            "the token can read this; Edit cannot be confirmed unless the token also has User → API Tokens → Read",
        ),
        Ok(env) => match envelope_error_kind(&env) {
            CfErrorKind::MissingPermission => PermissionState { permission: *p, state: "missing", detail: None },
            _ => unknown(&format!("check failed: {}", env.error_text())),
        },
        Err(e) => unknown(&format!("check failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let text = match name {
            "token_details" => include_str!("../../tests/fixtures/cloudflare/token_details.json"),
            "zones_page" => include_str!("../../tests/fixtures/cloudflare/zones_page1.json"),
            _ => unreachable!(),
        };
        serde_json::from_str(text).expect("fixture parses")
    }

    #[test]
    fn classifies_9109_by_message() {
        assert_eq!(
            classify_error(9109, "Cannot use the access token from location: 2001:db8:2:312b::1"),
            CfErrorKind::IpBlocked(Some("2001:db8:2:312b::1".to_owned()))
        );
        assert_eq!(
            classify_error(9109, "Cannot use the access token from location: 203.0.113.9"),
            CfErrorKind::IpBlocked(Some("203.0.113.9".to_owned()))
        );
        assert_eq!(classify_error(9109, "Unauthorized to access requested resource"), CfErrorKind::MissingPermission);
        assert_eq!(classify_error(10000, "Authentication error"), CfErrorKind::MissingPermission);
        assert_eq!(classify_error(1000, "Invalid API Token"), CfErrorKind::InvalidToken);
        assert_eq!(classify_error(7003, "Could not route"), CfErrorKind::Other);
    }

    #[test]
    fn envelope_kind_reads_recorded_9109() {
        let env: CfEnvelope = serde_json::from_str(include_str!("../../tests/fixtures/cloudflare/error_9109_location.json")).unwrap();
        assert_eq!(envelope_error_kind(&env), CfErrorKind::IpBlocked(Some("2001:db8:2:312b::1".to_owned())));
        let env: CfEnvelope = serde_json::from_str(include_str!("../../tests/fixtures/cloudflare/error_9109_unauthorized.json")).unwrap();
        assert_eq!(envelope_error_kind(&env), CfErrorKind::MissingPermission);
    }

    #[test]
    fn parses_token_details_policies_and_ip_filter() {
        let result = fixture("token_details");
        let (names, filter) = parse_token_details(&result["result"]);
        assert!(names.iter().any(|n| n == "DNS Write"));
        assert!(names.iter().any(|n| n == "Zone Read"));
        assert!(!names.iter().any(|n| n == "Cloudflare Tunnel Write"), "deny policies do not grant");
        let f = filter.expect("ip filter");
        assert_eq!(f.allowed, vec!["198.51.100.7/32".to_owned(), "2001:db8::/64".to_owned()]);
        assert!(f.denied.is_empty());

        let states = states_from_names(&names, &permissions_for(&CfFeature::ALL));
        let state = |id: &str| states.iter().find(|s| s.permission.id == id).unwrap().state;
        assert_eq!(state("zone.dns.edit"), "granted");
        assert_eq!(state("zone.dns.read"), "granted", "DNS Write implies read");
        assert_eq!(state("account.tunnel.edit"), "missing");
        let features = evaluate_features(&states, &CfFeature::ALL);
        let dns = features.iter().find(|f| f.feature == CfFeature::Dns).unwrap();
        assert_eq!(dns.ok, Some(true));
        let tunnel = features.iter().find(|f| f.feature == CfFeature::Tunnel).unwrap();
        assert_eq!(tunnel.ok, Some(false));
        assert_eq!(tunnel.missing, vec!["Account → Cloudflare Tunnel → Edit"]);
    }

    #[test]
    fn zone_permission_flags_drive_zone_level_states() {
        let page = fixture("zones_page");
        let zones = page["result"].as_array().unwrap().clone();
        let states = states_from_zones(&zones, &permissions_for(&[CfFeature::Dns, CfFeature::Tunnel]));
        // Account-level permissions have no zone flag and are left to probes.
        assert!(states.iter().all(|s| s.permission.scope == "zone"));
        let edit = states.iter().find(|s| s.permission.id == "zone.dns.edit").unwrap();
        assert_eq!(edit.state, "granted");
        assert_eq!(edit.detail.as_deref(), Some("on 2 of 3 zones"));
        let read = states.iter().find(|s| s.permission.id == "zone.zone.read").unwrap();
        assert_eq!((read.state, read.detail.as_deref()), ("granted", None));
        assert_eq!(states_from_zones(&[], &[DNS_EDIT])[0].state, "unknown");

        // Unknown account permissions keep the feature verdict open.
        let features = evaluate_features(&states, &[CfFeature::Tunnel, CfFeature::Dns]);
        assert_eq!(features[0].ok, None);
        assert_eq!(features[1].ok, Some(true));
    }

    #[test]
    fn create_token_url_uses_verified_template_keys() {
        let url = create_token_url(&[CfFeature::Zones, CfFeature::Dns], "Amira Panel");
        assert!(url.starts_with("https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys="));
        let encoded = url.split("permissionGroupKeys=").nth(1).unwrap().split('&').next().unwrap();
        let json = urlencoding::decode(encoded).unwrap();
        assert_eq!(json, r#"[{"key":"zone","type":"read"},{"key":"dns","type":"edit"}]"#);
        assert!(url.ends_with("&accountId=%2A&zoneId=all&name=Amira%20Panel"));
        // Tunnel has no verified template key: the URL keeps the zone part and
        // the guide carries the manual step.
        let url = create_token_url(&[CfFeature::Tunnel], "x");
        assert!(!urlencoding::decode(&url).unwrap().contains("tunnel"));
        let steps = guide_steps(&[CfFeature::Tunnel], &EgressIps { ipv4: Some("192.0.2.1".into()), ipv6: Some("2001:db8::1".into()) });
        assert!(steps.iter().any(|s| s.contains("\"Account\" → \"Cloudflare Tunnel\" → \"Edit\"")));
        assert!(steps.iter().any(|s| s.contains("192.0.2.1, 2001:db8::1") && s.contains("9109")));
    }

    #[test]
    fn required_permissions_are_stable() {
        let ids = |f| required_permissions(f).iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(ids(CfFeature::Dns), ["zone.zone.read", "zone.dns.read", "zone.dns.edit"]);
        assert_eq!(ids(CfFeature::Tunnel), ["account.tunnel.edit", "zone.zone.read", "zone.dns.edit"]);
        assert_eq!(ids(CfFeature::Access), ["account.access_apps.edit", "zone.zone.read"]);
        assert_eq!(CfFeature::parse("tunnel"), Some(CfFeature::Tunnel));
    }
}
