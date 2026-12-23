//! Email DNS for a hosted domain: the MX, SPF, DKIM and DMARC records its
//! mail needs, whether they are published, and publishing the missing ones.
//!
//! Where the records are checked/written depends on who serves the domain's
//! DNS:
//! - **Cloudflare** (the domain is linked to a zone): the zone's records;
//! - **PowerDNS** (the panel is authoritative): the panel's `dns_records`,
//!   published through `dns::create_record` (panel DB + PowerDNS RRset);
//! - **external**: public DNS, read only — the report lists what to add at
//!   the DNS host.
//!
//! All three use the Cloudflare zones planner (`cloudflare_zones::plan_sync`),
//! so the rules are the same everywhere: an identical record is adopted, a
//! missing one is created, and a name that already holds something else
//! (another MX, another SPF/DMARC/DKIM policy) is never overwritten — it is
//! reported as a conflict for the user to resolve.

use std::sync::Arc;

use serde::Serialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::cloudflare::CfDnsRecord;
use crate::models::domain::Domain;
use crate::services::cloudflare_zones::{self, DesiredRecord, PlanAction, PlanContext, PlanItem};
use crate::state::AppState;

/// One record the domain's mail needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// mx | spf | dkim | dmarc
    pub kind: &'static str,
    pub record_type: &'static str,
    /// Relative to the domain (`@`, `_dmarc`, `default._domainkey`).
    pub label: String,
    pub content: String,
    pub priority: Option<u16>,
}

impl Wanted {
    fn fqdn(&self, domain: &str) -> String {
        if self.label == "@" {
            domain.to_ascii_lowercase()
        } else {
            format!("{}.{}", self.label, domain).to_ascii_lowercase()
        }
    }

    fn desired(&self, domain: &str) -> DesiredRecord {
        DesiredRecord {
            panel_id: None,
            record_type: self.record_type.to_owned(),
            name: self.fqdn(domain),
            content: self.content.clone(),
            ttl: 3600,
            proxied: false,
            priority: self.priority,
            cf_record_id: None,
        }
    }
}

/// The DMARC policy the panel publishes (same as DKIM generation).
pub fn dmarc_value(domain: &str) -> String {
    format!(
        "v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain}; ruf=mailto:postmaster@{domain}; fo=1"
    )
}

/// The records a domain's mail needs. `dkim` is the TXT value of the
/// domain's DKIM key, when it has one.
pub fn wanted_records(domain: &str, mx_host: &str, spf: &str, dkim: Option<&str>) -> Vec<Wanted> {
    let mut out = vec![
        Wanted {
            kind: "mx",
            record_type: "MX",
            label: "@".to_owned(),
            content: mx_host.trim_end_matches('.').to_ascii_lowercase(),
            priority: Some(10),
        },
        Wanted { kind: "spf", record_type: "TXT", label: "@".to_owned(), content: spf.to_owned(), priority: None },
    ];
    if let Some(dkim) = dkim {
        out.push(Wanted {
            kind: "dkim",
            record_type: "TXT",
            label: "default._domainkey".to_owned(),
            content: dkim.to_owned(),
            priority: None,
        });
    }
    out.push(Wanted {
        kind: "dmarc",
        record_type: "TXT",
        label: "_dmarc".to_owned(),
        content: dmarc_value(domain),
        priority: None,
    });
    out
}

/// Status of one record.
#[derive(Debug, Clone, Serialize)]
pub struct RecordStatus {
    pub kind: &'static str,
    #[serde(rename = "type")]
    pub record_type: &'static str,
    pub name: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// published | missing | conflict
    pub status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub existing: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What `apply` did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Applied {
    pub created: Vec<String>,
    pub adopted: Vec<String>,
    /// Left unchanged because the name already holds something else.
    pub conflicts: Vec<String>,
    pub failed: Vec<String>,
}

/// Mail client settings for the domain's mailboxes.
#[derive(Debug, Clone, Serialize)]
pub struct ClientSettings {
    /// The host name on the mail certificate (IMAP and SMTP).
    pub server: String,
    pub imap_port: u16,
    pub smtp_submission_port: u16,
    pub smtps_port: u16,
    pub username: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct MailDnsReport {
    pub domain: String,
    /// cloudflare | powerdns | external
    pub dns: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    pub mail_host: String,
    pub records: Vec<RecordStatus>,
    pub all_published: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied: Option<Applied>,
    pub client_settings: ClientSettings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Where the domain's DNS is served from.
enum Host {
    Cloudflare { token: String, zone_id: String, zone_name: String },
    PowerDns,
    External,
}

async fn dns_host(state: &Arc<AppState>, domain: &Domain) -> Host {
    if let Some(key) = crate::mcp::tools::resolve_encryption_key(state) {
        if let Some(creds) = crate::services::cloudflare_setup::resolve_cf_credentials(&state.db, domain.id, &key).await {
            return Host::Cloudflare { token: creds.token, zone_id: creds.zone_id, zone_name: creds.zone_name };
        }
    }
    if state.config.dns.is_some()
        && crate::services::domains::powerdns_is_authoritative(
            crate::services::domains::dns_provider_setting(&state.db).await.as_deref(),
        )
    {
        return Host::PowerDns;
    }
    Host::External
}

async fn panel_hostname(state: &Arc<AppState>) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'hostname'")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .map(|v| v.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

async fn postfix_myhostname() -> Option<String> {
    let out = tokio::process::Command::new("/usr/sbin/postconf")
        .args(["-h", "myhostname"])
        .output()
        .await
        .ok()?;
    let host = String::from_utf8_lossy(&out.stdout).trim().trim_end_matches('.').to_ascii_lowercase();
    (out.status.success() && host.contains('.')).then_some(host)
}

/// MX candidates in order: the name Postfix announces, `mail.<apex>`, the
/// panel host name (deduplicated).
pub fn mx_candidates(myhostname: Option<&str>, panel_hostname: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |h: String| {
        if !h.is_empty() && !out.contains(&h) {
            out.push(h);
        }
    };
    if let Some(h) = myhostname {
        push(h.to_owned());
    }
    if let Some(p) = panel_hostname {
        push(crate::services::mail_tls::candidate_hostnames(p).into_iter().next().unwrap_or_default());
        push(p.to_owned());
    }
    out
}


/// The host the MX should name: behind NAT, a public sending address's PTR
/// name ([`nat_mail_host`]); otherwise the first candidate that resolves to
/// this server (an MX at a name that points elsewhere sends the domain's mail
/// to another machine), else the first candidate.
pub(crate) async fn mail_host(state: &Arc<AppState>) -> String {
    let panel = panel_hostname(state).await;
    let candidates = mx_candidates(postfix_myhostname().await.as_deref(), panel.as_deref());
    let addrs = crate::services::acme_dns_check::ServerAddrs::discover(state.config.dns.as_ref()).await;
    for c in &candidates {
        if matches!(
            crate::services::acme_dns_check::check(c, &addrs).await,
            crate::services::acme_dns_check::NameCheck::Here
        ) {
            return c.clone();
        }
    }
    candidates.into_iter().next().unwrap_or_else(|| "localhost".to_owned())
}

async fn dkim_value(state: &Arc<AppState>, domain_id: Uuid) -> Option<String> {
    crate::services::email::get_dkim(&state.db, domain_id).await.ok().flatten().map(|k| k.dns_record)
}

/// Records currently published, from public resolvers (external DNS).
async fn public_records(domain: &str, wanted: &[Wanted]) -> Vec<CfDnsRecord> {
    let mut out = Vec::new();
    let mut seen: Vec<(String, &str)> = Vec::new();
    for w in wanted {
        let name = w.fqdn(domain);
        if seen.contains(&(name.clone(), w.record_type)) {
            continue;
        }
        seen.push((name.clone(), w.record_type));
        for (i, line) in dig(&name, w.record_type).await.into_iter().enumerate() {
            let (priority, content) = if w.record_type == "MX" {
                let mut parts = line.split_whitespace();
                let prio = parts.next().and_then(|p| p.parse::<u16>().ok());
                (prio, parts.next().unwrap_or_default().trim_end_matches('.').to_owned())
            } else {
                (None, cloudflare_zones::unquote_txt(&line))
            };
            out.push(CfDnsRecord {
                id: format!("public-{name}-{}-{i}", w.record_type),
                record_type: w.record_type.to_owned(),
                name: name.clone(),
                content,
                ttl: 3600,
                proxied: false,
                priority,
            });
        }
    }
    out
}

async fn dig(name: &str, rtype: &str) -> Vec<String> {
    for resolver in ["@1.1.1.1", "@8.8.8.8"] {
        let Ok(out) = tokio::process::Command::new("dig")
            .args(["+short", "+time=3", "+tries=1", rtype, name, resolver])
            .output()
            .await
        else {
            continue;
        };
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(';'))
                .map(str::to_owned)
                .collect();
        }
    }
    Vec::new()
}

/// The panel's own rows for the domain, in the planner's shape.
async fn panel_records(state: &Arc<AppState>, domain: &Domain) -> Result<Vec<CfDnsRecord>, AppError> {
    let rows = crate::services::dns::list_records(&state.db, domain.id).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let d = DesiredRecord::from_panel(r, &domain.domain);
            CfDnsRecord {
                id: r.id.to_string(),
                record_type: d.record_type,
                name: d.name,
                content: d.content,
                ttl: d.ttl,
                proxied: false,
                priority: d.priority,
            }
        })
        .collect())
}

/// Turn planner items into record statuses.
pub fn statuses(domain: &str, wanted: &[Wanted], items: &[PlanItem]) -> Vec<RecordStatus> {
    wanted
        .iter()
        .zip(items)
        .map(|(w, item)| {
            let (status, existing) = match &item.action {
                PlanAction::Adopt { .. } | PlanAction::InSync { .. } => ("published", Vec::new()),
                PlanAction::Conflict { existing, .. } => ("conflict", existing.clone()),
                _ => ("missing", Vec::new()),
            };
            let note = match (w.kind, status) {
                ("spf", "conflict") => {
                    let have: Vec<String> = existing
                        .iter()
                        .flat_map(|e| cloudflare_zones::spf_terms(e.trim_start_matches("TXT ")))
                        .collect();
                    let add: Vec<String> = cloudflare_zones::spf_terms(&w.content)
                        .into_iter()
                        .filter(|t| !have.iter().any(|h| h.eq_ignore_ascii_case(t)))
                        .collect();
                    Some(if add.is_empty() {
                        "the existing SPF record already authorises this server".to_owned()
                    } else {
                        format!(
                            "an SPF record already exists; to send from this server add {} to it (a domain may have only one SPF record)",
                            add.join(" ")
                        )
                    })
                }
                ("mx", "conflict") => Some(
                    "the domain's mail goes to another server; replace the MX only if mail should move here".to_owned(),
                ),
                ("dkim", "conflict") => Some("default._domainkey holds a different DKIM key".to_owned()),
                ("dmarc", "conflict") => Some("a DMARC policy already exists; it is kept".to_owned()),
                _ => None,
            };
            RecordStatus {
                kind: w.kind,
                record_type: w.record_type,
                name: w.fqdn(domain),
                content: w.content.clone(),
                priority: w.priority,
                status,
                existing,
                note,
            }
        })
        .collect()
}

/// Check the domain's mail DNS and, with `apply`, publish what is missing
/// (creating the DKIM key first when the domain has none). Never changes a
/// record that holds something else.
pub async fn check_and_apply(state: &Arc<AppState>, domain: &Domain, apply: bool) -> Result<MailDnsReport, AppError> {
    let host = dns_host(state, domain).await;
    if apply && matches!(host, Host::External) {
        // Nothing to write to; fall through to a check with a hint.
    } else if apply && dkim_value(state, domain.id).await.is_none() {
        if let Some(email_config) = state.config.email.as_ref() {
            if let Err(e) =
                crate::services::email::create_dkim_key(&state.db, domain.id, &domain.domain, email_config).await
            {
                tracing::warn!(domain = %domain.domain, error = %e, "DKIM key creation failed; publishing the other mail records");
            }
        }
    }

    let mx = mail_host(state).await;
    let spf = match state.config.dns.as_ref() {
        Some(cfg) => crate::services::email::build_spf_value(&state.db, cfg).await,
        None => "v=spf1 a mx -all".to_owned(),
    };
    let dkim = dkim_value(state, domain.id).await;
    let wanted = wanted_records(&domain.domain, &mx, &spf, dkim.as_deref());
    let desired: Vec<DesiredRecord> = wanted.iter().map(|w| w.desired(&domain.domain)).collect();

    let (dns_name, zone, existing) = match &host {
        Host::Cloudflare { token, zone_id, zone_name } => (
            "cloudflare",
            Some(zone_name.clone()),
            crate::services::cloudflare::list_all_dns_records(&state.http_client, token, zone_id).await?,
        ),
        Host::PowerDns => ("powerdns", None, panel_records(state, domain).await?),
        Host::External => ("external", None, public_records(&domain.domain, &wanted).await),
    };
    let ctx_zone = zone.clone().unwrap_or_else(|| domain.domain.clone());
    let ctx = PlanContext { domain: &domain.domain, zone: &ctx_zone, ipv6_web: false };
    let items = cloudflare_zones::plan_sync(&ctx, &desired, &existing);

    let mut applied = None;
    if apply {
        let mut a = Applied::default();
        for (w, item) in wanted.iter().zip(&items) {
            if let PlanAction::Conflict { existing, .. } = &item.action {
                a.conflicts.push(format!("{} {} (has {})", w.fqdn(&domain.domain), w.record_type, existing.join(", ")));
            }
        }
        match &host {
            Host::Cloudflare { token, zone_id, zone_name } => {
                apply_cloudflare(state, domain, token, zone_id, zone_name, &wanted, &items, &existing, &mut a).await;
            }
            Host::PowerDns => apply_powerdns(state, domain, &wanted, &items, &mut a).await,
            Host::External => {}
        }
        applied = Some(a);
    }

    // Report the state after applying.
    let items = if apply && !matches!(host, Host::External) {
        let existing = match &host {
            Host::Cloudflare { token, zone_id, .. } => {
                crate::services::cloudflare::list_all_dns_records(&state.http_client, token, zone_id).await?
            }
            _ => panel_records(state, domain).await?,
        };
        cloudflare_zones::plan_sync(&ctx, &desired, &existing)
    } else {
        items
    };
    let records = statuses(&domain.domain, &wanted, &items);
    let all_published = records.iter().all(|r| r.status == "published") && dkim.is_some();
    let hint = match host {
        Host::External => Some(format!(
            "{}'s DNS is not managed by this panel; add the missing records at its DNS host",
            domain.domain
        )),
        _ if dkim.is_none() => Some("the domain has no DKIM key yet; apply (or the first mailbox) creates one".to_owned()),
        _ if records.iter().any(|r| r.status == "conflict") => {
            Some("records in conflict were left unchanged; resolve them at the DNS host if mail should use this server".to_owned())
        }
        _ => None,
    };
    let panel = panel_hostname(state).await.unwrap_or_default();
    let ssl_dir = state.config.ssl.as_ref().map(|s| s.cert_base_dir.clone()).unwrap_or_default();
    let server = crate::services::mail_tls::mail_client_hostname(&ssl_dir, &panel).await.unwrap_or_else(|| mx.clone());
    Ok(MailDnsReport {
        domain: domain.domain.clone(),
        dns: dns_name,
        zone,
        mail_host: mx,
        records,
        all_published,
        applied,
        client_settings: ClientSettings {
            server,
            imap_port: 993,
            smtp_submission_port: 587,
            smtps_port: 465,
            username: "the full email address",
        },
        hint,
    })
}

#[allow(clippy::too_many_arguments)]
async fn apply_cloudflare(
    state: &Arc<AppState>,
    domain: &Domain,
    token: &str,
    zone_id: &str,
    zone_name: &str,
    wanted: &[Wanted],
    items: &[PlanItem],
    existing: &[CfDnsRecord],
    a: &mut Applied,
) {
    // Only creates and adoptions; each is mirrored into `dns_records` first
    // (the DNS page renders that table; execute_plan stores the Cloudflare id
    // on the row and notes the record in the ownership ledger).
    let mut todo: Vec<PlanItem> = Vec::new();
    for (w, item) in wanted.iter().zip(items) {
        if !matches!(item.action, PlanAction::Create | PlanAction::Adopt { .. }) {
            continue;
        }
        let mut item = item.clone();
        match mirror_row(state, domain.id, w).await {
            Ok(id) => item.record.panel_id = Some(id),
            Err(e) => tracing::warn!(error = %e, "could not mirror a mail record into dns_records"),
        }
        todo.push(item);
    }
    if todo.is_empty() {
        return;
    }
    let out = cloudflare_zones::execute_plan(
        &state.db,
        &state.http_client,
        token,
        zone_id,
        Some(domain.id),
        &domain.domain,
        &todo,
        existing,
    )
    .await;
    tracing::info!(domain = %domain.domain, zone = zone_name, notes = ?out.notes(), "Mail DNS published to Cloudflare");
    a.created.extend(out.created);
    a.adopted.extend(out.adopted);
    a.failed.extend(out.failed);
}

/// The `dns_records` row for a wanted record (existing identical row reused).
async fn mirror_row(state: &Arc<AppState>, domain_id: Uuid, w: &Wanted) -> Result<Uuid, AppError> {
    if let Some(id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM dns_records WHERE domain_id = $1 AND record_type = $2 AND name = $3 AND content = $4 LIMIT 1",
    )
    .bind(domain_id)
    .bind(w.record_type)
    .bind(&w.label)
    .bind(&w.content)
    .fetch_optional(&state.db)
    .await?
    {
        return Ok(id);
    }
    Ok(sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority) \
         VALUES ($1, $2, $3, $4, 3600, $5) RETURNING id",
    )
    .bind(domain_id)
    .bind(w.record_type)
    .bind(&w.label)
    .bind(&w.content)
    .bind(w.priority.map(i32::from))
    .fetch_one(&state.db)
    .await?)
}

async fn apply_powerdns(state: &Arc<AppState>, domain: &Domain, wanted: &[Wanted], items: &[PlanItem], a: &mut Applied) {
    let Some(dns_cfg) = state.config.dns.as_ref() else { return };
    for (w, item) in wanted.iter().zip(items) {
        // Adopt = an identical row is already there: nothing to write.
        if !matches!(item.action, PlanAction::Create) {
            continue;
        }
        let req = crate::models::dns::CreateDnsRecordRequest {
            record_type: w.record_type.to_owned(),
            name: w.label.clone(),
            content: w.content.clone(),
            ttl: Some(3600),
            priority: w.priority.map(i32::from),
            cf_proxied: Some(false),
        };
        let describe = format!("{} {} {}", w.fqdn(&domain.domain), w.record_type, w.content);
        match crate::services::dns::create_record(&state.db, domain.id, req, dns_cfg, &state.http_client, None, false).await {
            Ok(_) => a.created.push(describe),
            Err(e) => a.failed.push(format!("{describe}: {e}")),
        }
    }
}

/// After a mailbox is created: publish the domain's mail records when the
/// panel manages its DNS. Never fails the mailbox creation.
pub async fn after_mailbox_created(state: &Arc<AppState>, domain: &Domain) -> Option<MailDnsReport> {
    let fut = check_and_apply(state, domain, true);
    match tokio::time::timeout(std::time::Duration::from_secs(45), fut).await {
        Ok(Ok(report)) => Some(report),
        Ok(Err(e)) => {
            tracing::warn!(domain = %domain.domain, error = %e, "Mail DNS publish after mailbox creation failed");
            None
        }
        Err(_) => {
            tracing::warn!(domain = %domain.domain, "Mail DNS publish after mailbox creation timed out");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cf(id: &str, t: &str, name: &str, content: &str, prio: Option<u16>) -> CfDnsRecord {
        CfDnsRecord {
            id: id.to_owned(),
            record_type: t.to_owned(),
            name: name.to_owned(),
            content: content.to_owned(),
            ttl: 1,
            proxied: false,
            priority: prio,
        }
    }

    fn plan(wanted: &[Wanted], existing: &[CfDnsRecord]) -> Vec<RecordStatus> {
        let desired: Vec<DesiredRecord> = wanted.iter().map(|w| w.desired("qa2.example.com")).collect();
        let ctx = PlanContext { domain: "qa2.example.com", zone: "example.com", ipv6_web: false };
        statuses("qa2.example.com", wanted, &cloudflare_zones::plan_sync(&ctx, &desired, existing))
    }

    #[test]
    fn wants_mx_spf_dkim_dmarc() {
        let w = wanted_records("qa2.example.com", "solo.example.com.", "v=spf1 a mx -all", Some("v=DKIM1; k=rsa; p=AB"));
        let kinds: Vec<_> = w.iter().map(|w| w.kind).collect();
        assert_eq!(kinds, ["mx", "spf", "dkim", "dmarc"]);
        assert_eq!(w[0].content, "solo.example.com");
        assert_eq!(w[2].fqdn("qa2.example.com"), "default._domainkey.qa2.example.com");
        assert_eq!(w[3].fqdn("qa2.example.com"), "_dmarc.qa2.example.com");
        assert_eq!(wanted_records("a.b", "m.a.b", "v=spf1 -all", None).len(), 3);
    }

    #[test]
    fn missing_published_and_conflicts_are_told_apart() {
        let w = wanted_records("qa2.example.com", "solo.example.com", "v=spf1 a mx ip4:1.2.3.4 -all", None);
        let existing = vec![
            cf("1", "MX", "qa2.example.com", "mx.google.com", Some(1)),
            cf("2", "TXT", "qa2.example.com", "\"v=spf1 include:_spf.google.com ~all\"", None),
            cf("3", "TXT", "_dmarc.qa2.example.com", "v=DMARC1; p=quarantine; rua=mailto:postmaster@qa2.example.com; ruf=mailto:postmaster@qa2.example.com; fo=1", None),
            cf("4", "TXT", "qa2.example.com", "google-site-verification=x", None),
        ];
        let s = plan(&w, &existing);
        assert_eq!(s[0].status, "conflict"); // another MX: never replaced
        assert_eq!(s[1].status, "conflict"); // another SPF: never a second one
        assert!(s[1].note.as_deref().unwrap().contains("ip4:1.2.3.4"));
        assert_eq!(s[2].status, "published"); // identical DMARC: adopted
        let none = plan(&w, &[]);
        assert!(none.iter().all(|r| r.status == "missing"));
    }

    #[test]
    fn mx_candidates_prefer_postfix_then_mail_then_panel() {
        assert_eq!(
            mx_candidates(Some("mail.example.com"), Some("solo.example.com")),
            vec!["mail.example.com".to_owned(), "solo.example.com".to_owned()]
        );
        assert_eq!(
            mx_candidates(None, Some("solo.example.com")),
            vec!["mail.example.com".to_owned(), "solo.example.com".to_owned()]
        );
        assert!(mx_candidates(None, None).is_empty());
    }

}
