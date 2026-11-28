//! DNS record management — panel DB + PowerDNS sync.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::DnsConfig;
use crate::error::AppError;
use crate::models::cloudflare::CfCreateRecord;
use crate::models::dns::{CreateDnsRecordRequest, DnsRecord, UpdateDnsRecordRequest};
use crate::services::{cloudflare, cloudflare_setup, powerdns};

/// Allowed DNS record types.
const VALID_RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"];

/// Validate a DNS record type.
fn validate_record_type(record_type: &str) -> Result<(), AppError> {
    let upper = record_type.to_uppercase();
    if !VALID_RECORD_TYPES.contains(&upper.as_str()) {
        return Err(AppError::Validation(format!(
            "Invalid record type '{record_type}'. Allowed: {}",
            VALID_RECORD_TYPES.join(", ")
        )));
    }
    Ok(())
}

/// Validate a relative DNS record name and prevent escaping the selected zone.
fn validate_record_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() {
        return Err(AppError::Validation(
            "Record name cannot be empty".to_owned(),
        ));
    }
    if name.ends_with('.') {
        return Err(AppError::Validation(
            "Record name must not end with a dot. Use '@' for the zone apex or a relative name like 'www'.".to_owned(),
        ));
    }
    if name.len() > 253 || !name.is_ascii() || name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::Validation(
            "Record name contains invalid characters".to_owned(),
        ));
    }

    if name != "@" {
        for label in name.split('.') {
            if label.is_empty()
                || label.len() > 63
                || (label != "*"
                    && (!label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                        || label.starts_with('-')
                        || label.ends_with('-')))
            {
                return Err(AppError::Validation(
                    "Record name contains an invalid DNS label".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_dns_hostname(record_type: &str, hostname: &str) -> Result<(), AppError> {
    validate_hostname_field(&format!("{record_type} content"), hostname)
}

/// Validate that `value` is a syntactically valid hostname.
///
/// Shared with the email IP pool, whose `helo_name` / `ptr_hostname` end up
/// verbatim inside Postfix `master.cf` and so must never carry whitespace,
/// newlines or option-looking text.
pub(crate) fn validate_hostname_field(field: &str, value: &str) -> Result<(), AppError> {
    let hostname = value.strip_suffix('.').unwrap_or(value);
    if hostname.is_empty()
        || hostname.len() > 253
        || !hostname.is_ascii()
        || hostname.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(AppError::Validation(format!(
            "{field} must be a valid hostname"
        )));
    }

    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(AppError::Validation(format!(
                "{field} must be a valid hostname"
            )));
        }
    }
    Ok(())
}

/// Basic content validation per DNS record type.
fn validate_record_content(record_type: &str, content: &str) -> Result<(), AppError> {
    if content.is_empty()
        || content
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(AppError::Validation(
            "Record content cannot be empty or contain control characters".to_owned(),
        ));
    }

    match record_type {
        "A" => {
            if content.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(AppError::Validation(format!(
                    "Invalid IPv4 address: {content}"
                )));
            }
        }
        "AAAA" => {
            if content.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(AppError::Validation(format!(
                    "Invalid IPv6 address: {content}"
                )));
            }
        }
        "MX" => validate_dns_hostname("MX", content)?,
        "TXT" => {
            if content.len() > 4096 {
                return Err(AppError::Validation(
                    "TXT record content too long (max 4096 chars)".to_owned(),
                ));
            }
        }
        "CNAME" | "NS" => validate_dns_hostname(record_type, content)?,
        "SRV" => {
            let parts: Vec<&str> = content.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(AppError::Validation(
                    "SRV content must be in format: weight port target (e.g. '0 443 server.example.com')".to_owned(),
                ));
            }
            if parts[0].parse::<u16>().is_err() {
                return Err(AppError::Validation(
                    "SRV weight must be a number (0-65535)".to_owned(),
                ));
            }
            if parts[1].parse::<u16>().is_err() {
                return Err(AppError::Validation(
                    "SRV port must be a number (0-65535)".to_owned(),
                ));
            }
            if parts[2] != "." {
                validate_dns_hostname("SRV", parts[2])?;
            }
        }
        "CAA" => {
            let parts: Vec<&str> = content.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(AppError::Validation(
                    "CAA content must be in format: flags tag value (e.g. '0 issue \"letsencrypt.org\"')".to_owned(),
                ));
            }
            if parts[0].parse::<u8>().is_err() {
                return Err(AppError::Validation(
                    "CAA flags must be a number (0-255)".to_owned(),
                ));
            }
            let valid_tags = ["issue", "issuewild", "iodef"];
            if !valid_tags.contains(&parts[1]) {
                return Err(AppError::Validation(format!(
                    "CAA tag must be one of: {}",
                    valid_tags.join(", ")
                )));
            }
            if parts[2].trim_matches('"').is_empty() {
                return Err(AppError::Validation("CAA value cannot be empty".to_owned()));
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PowerDNS RRset synchronisation
// ---------------------------------------------------------------------------

/// Which panel rows make up an RRset: a domain's records, or the
/// infrastructure (`domain_id IS NULL`) records of a server zone.
#[derive(Debug, Clone, Copy)]
pub enum RrsetScope<'a> {
    Domain(Uuid),
    ServerZone(&'a str),
}

/// Collect the panel's complete view of one RRset — every `dns_records` row
/// sharing the same scope, name and type — plus `extra`, a record that is being
/// written but may not be persisted yet.
async fn rrset_members(
    db: &PgPool,
    scope: RrsetScope<'_>,
    name: &str,
    record_type: &str,
    extra: Option<(&str, Option<i32>)>,
) -> Result<Vec<powerdns::RrsetMember>, AppError> {
    let record_type = record_type.to_uppercase();

    let rows: Vec<(String, Option<i32>)> = match scope {
        RrsetScope::Domain(domain_id) => {
            sqlx::query_as(
                "SELECT content, priority FROM dns_records \
                 WHERE domain_id = $1 AND UPPER(record_type) = $2 AND name = $3 \
                 ORDER BY priority NULLS FIRST, content",
            )
            .bind(domain_id)
            .bind(&record_type)
            .bind(name)
            .fetch_all(db)
            .await?
        }
        RrsetScope::ServerZone(zone) => {
            sqlx::query_as(
                "SELECT content, priority FROM dns_records \
                 WHERE domain_id IS NULL AND server_zone = $1 \
                   AND UPPER(record_type) = $2 AND name = $3 \
                 ORDER BY priority NULLS FIRST, content",
            )
            .bind(zone)
            .bind(&record_type)
            .bind(name)
            .fetch_all(db)
            .await?
        }
    };

    let mut members: Vec<powerdns::RrsetMember> = rows
        .into_iter()
        .map(|(content, priority)| powerdns::RrsetMember::new(content, priority))
        .collect();

    if let Some((content, priority)) = extra {
        if !members.iter().any(|m| m.content == content) {
            members.push(powerdns::RrsetMember::new(content, priority));
        }
    }

    Ok(members)
}

/// Push the **whole** RRset for `name`/`record_type` to PowerDNS, rebuilt from
/// every panel row at that name.
///
/// PowerDNS PATCHes operate per RRset, so one record cannot be written or
/// deleted alone without its siblings (a second MX, a second TXT at the
/// apex): the whole set is sent. `extra` carries a record that is
/// being written but not yet visible in `dns_records`; pass `None` after a
/// delete, in which case an emptied RRset is removed from the zone.
pub async fn sync_rrset(
    db: &PgPool,
    http_client: &reqwest::Client,
    dns_config: &DnsConfig,
    zone: &str,
    scope: RrsetScope<'_>,
    name: &str,
    record_type: &str,
    ttl: u32,
    extra: Option<(&str, Option<i32>)>,
) -> Result<(), AppError> {
    let members = rrset_members(db, scope, name, record_type, extra).await?;
    let result = powerdns::upsert_rrset(
        http_client,
        dns_config,
        zone,
        name,
        record_type,
        ttl,
        &members,
    )
    .await;
    match result {
        // A domain without a local zone on a server whose DNS is
        // elsewhere (Cloudflare) has nothing to publish locally; that is not
        // an error worth a log line per record.
        Err(AppError::NotFoundMsg(msg))
            if !crate::services::domains::powerdns_is_authoritative(
                crate::services::domains::dns_provider_setting(db).await.as_deref(),
            ) =>
        {
            tracing::debug!(zone, %msg, "no local PowerDNS zone; DNS is served elsewhere");
            Ok(())
        }
        // A name inside another domain's zone (a sub-domain made as a domain
        // of its own): its records
        // belong to that zone's owner — nothing to publish here, said once.
        Err(AppError::NotFoundMsg(msg)) if inside_another_zone(db, zone).await => {
            tracing::debug!(zone, %msg, "no zone of its own: the name lies inside another domain's zone");
            Ok(())
        }
        other => other,
    }
}

/// Whether `zone` is a name under another domain of the panel or under the
/// panel's own hostname zone (its parent): then it has no zone of its own.
async fn inside_another_zone(db: &PgPool, zone: &str) -> bool {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    let parent_domain: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM domains WHERE lower(domain) <> $1 AND $1 LIKE '%.' || lower(domain))",
    )
    .bind(&zone)
    .fetch_one(db)
    .await
    .unwrap_or(false);
    if parent_domain {
        return true;
    }
    let host = crate::services::settings::get_panel_hostname(db).await.to_ascii_lowercase();
    // ms.example.com → the panel's names are under example.com (its parent)
    // and under ms.example.com itself.
    let parent = host.split_once('.').map(|(_, p)| p.to_owned()).unwrap_or_default();
    [host.as_str(), parent.as_str()].iter().any(|z| z.contains('.') && zone != *z && zone.ends_with(&format!(".{z}")))
}

/// List DNS records for a domain.
pub async fn list_records(db: &PgPool, domain_id: Uuid) -> Result<Vec<DnsRecord>, AppError> {
    let records = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE domain_id = $1 ORDER BY record_type, name",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await?;
    Ok(records)
}

/// Create a DNS record (panel DB + PowerDNS + Cloudflare).
pub async fn create_record(
    db: &PgPool,
    domain_id: Uuid,
    req: CreateDnsRecordRequest,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    encryption_key: Option<&[u8; 32]>,
    caller_is_admin: bool,
) -> Result<DnsRecordCreated, AppError> {
    let record_type = req.record_type.to_uppercase();
    validate_record_type(&record_type)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut dns_synced = true;

    // Get the domain name for PowerDNS
    let domain = crate::services::domains::get_domain(db, domain_id).await?;

    let name = relative_to_zone(req.name.trim(), &domain.domain);
    let content = req.content.trim().to_owned();
    let ttl = req.ttl.unwrap_or(3600);
    let priority = req.priority;
    // No choice given: website names follow the domain's "Proxy by
    // default" switch (seeded from the global one when it was linked).
    let cf_proxied = match req.cf_proxied {
        Some(p) => p,
        None => {
            domain_proxy_default(db, domain_id).await
                && crate::services::cloudflare_zones::proxy_by_default(&record_type, &name, &domain.domain)
        }
    };

    validate_record_name(&name)?;
    let fqdn = zone_record_fqdn(&name, &domain.domain);
    ensure_name_is_zones_own(db, &domain, &name, &fqdn, &record_type, caller_is_admin).await?;
    if content.is_empty() {
        return Err(AppError::Validation(
            "Record content cannot be empty".to_owned(),
        ));
    }
    if ttl < 60 || ttl > 86400 {
        return Err(AppError::Validation(
            "TTL must be between 60 and 86400 seconds".to_owned(),
        ));
    }
    validate_record_content(&record_type, &content)?;

    // Insert into panel DB
    let mut record = sqlx::query_as::<_, DnsRecord>(
        r#"
        INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority, cf_proxied)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING *
        "#,
    )
    .bind(domain_id)
    .bind(&record_type)
    .bind(&name)
    .bind(&content)
    .bind(ttl)
    .bind(priority)
    .bind(cf_proxied)
    .fetch_one(db)
    .await?;

    // Sync the whole RRset (this record plus every sibling already stored at
    // the same name+type) so a second MX/TXT no longer replaces the first.
    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        &domain.domain,
        RrsetScope::Domain(domain_id),
        &name,
        &record_type,
        ttl.unsigned_abs(),
        Some((&content, priority)),
    )
    .await
    {
        tracing::error!(error = %e, "Failed to sync DNS record to PowerDNS");
        // Don't fail the request — the record is saved in the panel DB — but
        // say so instead of reporting a success.
        dns_synced = false;
        warnings.push(format!("The record is saved in the panel but the DNS server did not take it: {e}"));
    }

    // Cloudflare sync (best-effort)
    if let Some(enc_key) = encryption_key {
        if let Some(creds) = cloudflare_setup::resolve_cf_credentials_as(db, domain_id, enc_key, caller_is_admin).await
        {
            let cf_name = if name == "@" || name.is_empty() {
                domain.domain.clone()
            } else {
                format!("{}.{}", name, domain.domain)
            };
            let cf_content = prepare_cf_content(&record_type, &content);
            let cf_record = CfCreateRecord {
                record_type: record_type.clone(),
                name: cf_name,
                content: cf_content,
                ttl: ttl.unsigned_abs(),
                proxied: cf_proxied && is_proxiable(&record_type),
                priority: priority.map(|p| p as u16),
            };
            match cloudflare::create_or_adopt_dns_record(
                http_client,
                &creds.token,
                &creds.zone_id,
                &cf_record,
            )
            .await.map(|(r, _)| r)
            {
                Ok(cf_rec) => {
                    crate::services::cloudflare_zones::record_written(
                        db,
                        domain_id,
                        &domain.domain,
                        &creds.zone_id,
                        &cf_rec,
                        crate::services::cloudflare_zones::Origin::Created,
                    )
                    .await;
                    // An adopted record keeps the proxy status it has.
                    store_cf_link(db, &mut record, &cf_rec, "create").await;
                }
                Err(e) => {
                    tracing::error!(error = %e, "CF sync failed for record create");
                    dns_synced = false;
                    warnings.push(format!("Cloudflare did not take the record: {e}"));
                }
            }
        }
    }

    Ok(DnsRecordCreated { record, dns_synced, warnings })
}

/// The full name of `name` ("@", "www", ...) in `zone`, lower case.
pub(crate) fn zone_record_fqdn(name: &str, zone: &str) -> String {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    if name == "@" || name.is_empty() {
        zone
    } else {
        format!("{}.{zone}", name.trim_end_matches('.').to_ascii_lowercase())
    }
}

/// Refuse a record at `name` (`fqdn`) in `domain`'s zone that the zone's
/// owner may not publish, change or delete:
/// - a name the server itself uses (its infrastructure records: panel,
///   mail, nameservers);
/// - a name inside a deeper hosted domain of ANOTHER account (the admin gave
///   someone sub.<this domain>; its records are published in this zone);
/// - an `NS` delegation above such a domain or server name: a zone cut at
///   `tenant` hands `app.tenant` (and its ACME challenges) to whatever
///   nameservers the parent's owner names.
/// `caller_is_admin`: the effective privilege of the caller. The server's
/// own names (hostname, nameservers) are open only to an admin-owned domain
/// AND an admin caller (a session or an admin-scoped key); an admin
/// account's key without the admin scope gets no exemption.
pub(crate) async fn ensure_name_is_zones_own(
    db: &PgPool,
    domain: &crate::models::Domain,
    name: &str,
    fqdn: &str,
    record_type: &str,
    caller_is_admin: bool,
) -> Result<(), AppError> {
    let apex = name == "@" || name.is_empty();
    let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
    if !apex {
        // The server's own names: its infrastructure records, and the panel
        // hostname and nameservers from the setup (a Cloudflare-mode install,
        // or a hostname below its zone apex, has no record row for them).
        let infra: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM dns_records WHERE domain_id IS NULL AND server_zone IS NOT NULL \
               AND lower(CASE WHEN name = '@' THEN server_zone ELSE name || '.' || server_zone END) = $1) \
             OR EXISTS (SELECT 1 FROM panel_settings WHERE key IN ('hostname','nameserver_1','nameserver_2') \
               AND lower(trim(trailing '.' from trim(value))) = $1 \
               AND NOT ($3 AND EXISTS (SELECT 1 FROM accounts WHERE id = $2 AND role = 'admin')))",
        )
        .bind(&fqdn)
        .bind(domain.account_id)
        .bind(caller_is_admin)
        .fetch_one(db)
        .await?;
        if infra {
            return Err(AppError::Validation(format!(
                "{fqdn} is used by the server itself (panel, mail or nameserver); edit it under Server DNS instead"
            )));
        }
    }
    let owner: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT domain, account_id FROM domains \
         WHERE domain = $1 OR right($1, length(domain) + 1) = '.' || domain \
         ORDER BY length(domain) DESC LIMIT 1",
    )
    .bind(&fqdn)
    .fetch_optional(db)
    .await?;
    if let Some((owner_domain, owner_account)) = owner {
        if owner_account != domain.account_id {
            return Err(AppError::Validation(format!(
                "{fqdn} belongs to {owner_domain}, another account's domain; its records are managed there"
            )));
        }
    }
    if record_type.eq_ignore_ascii_case("NS") && !apex {
        let below: Option<(String,)> = sqlx::query_as(
            "SELECT domain FROM domains WHERE account_id <> $2 AND right(domain, length($1) + 1) = '.' || $1 \
             UNION ALL \
             SELECT lower(CASE WHEN name = '@' THEN server_zone ELSE name || '.' || server_zone END) \
               FROM dns_records WHERE domain_id IS NULL AND server_zone IS NOT NULL \
                AND right(lower(CASE WHEN name = '@' THEN server_zone ELSE name || '.' || server_zone END), length($1) + 1) = '.' || $1 \
             UNION ALL \
             SELECT lower(trim(trailing '.' from trim(value))) FROM panel_settings \
              WHERE key IN ('hostname','nameserver_1','nameserver_2') \
                AND right(lower(trim(trailing '.' from trim(value))), length($1) + 1) = '.' || $1 \
                AND NOT ($3 AND EXISTS (SELECT 1 FROM accounts WHERE id = $2 AND role = 'admin')) \
             LIMIT 1",
        )
        .bind(&fqdn)
        .bind(domain.account_id)
        .bind(caller_is_admin)
        .fetch_optional(db)
        .await?;
        if let Some((below,)) = below {
            return Err(AppError::Validation(format!(
                "An NS record at {fqdn} would hand {below} (another account's domain or a server name) to other nameservers"
            )));
        }
    }
    Ok(())
}

/// The domain's "Proxy by default" switch (`false` when it is not linked
/// to Cloudflare).
async fn domain_proxy_default(db: &PgPool, domain_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT proxy_default FROM domain_cf_configs WHERE domain_id = $1 AND enabled = true",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

/// Store the Cloudflare id and Cloudflare's proxy status (the source of
/// truth) on the panel's row and in `record`.
async fn store_cf_link(db: &PgPool, record: &mut DnsRecord, cf_rec: &crate::models::cloudflare::CfDnsRecord, what: &str) {
    match sqlx::query("UPDATE dns_records SET cf_record_id = $1, cf_proxied = $2 WHERE id = $3")
        .bind(&cf_rec.id)
        .bind(cf_rec.proxied)
        .bind(record.id)
        .execute(db)
        .await
    {
        Ok(_) => {
            record.cf_record_id = Some(cf_rec.id.clone());
            record.cf_proxied = cf_rec.proxied;
        }
        Err(e) => {
            tracing::error!(error = %e, record_id = %record.id, what, "Failed to store cf_record_id");
        }
    }
}

/// The `PATCH` for a record the panel already manages at Cloudflare.
/// `proxied` is sent only when the caller asked to change it: a content or
/// TTL edit must not re-send the row's (often stale) `false` and turn the
/// proxy the owner had switched on in Cloudflare off. Pure.
#[must_use]
fn cf_update_patch(
    record_type: &str,
    cf_name: String,
    content: &str,
    ttl: u32,
    priority: Option<i32>,
    requested_proxied: Option<bool>,
) -> crate::models::cloudflare::CfPatchRecord {
    crate::models::cloudflare::CfPatchRecord {
        record_type: Some(record_type.to_owned()),
        name: Some(cf_name),
        content: Some(prepare_cf_content(record_type, content)),
        ttl: Some(ttl),
        proxied: requested_proxied.map(|p| p && is_proxiable(record_type)),
        priority: priority.and_then(|p| u16::try_from(p).ok()),
    }
}

/// Update a DNS record.
pub async fn update_record(
    db: &PgPool,
    domain_id: Uuid,
    record_id: Uuid,
    req: UpdateDnsRecordRequest,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    encryption_key: Option<&[u8; 32]>,
    privileged: bool,
) -> Result<DnsUpdateResult, AppError> {
    // Get existing record and verify it belongs to the specified domain
    let existing = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE id = $1 AND domain_id = $2",
    )
    .bind(record_id)
    .bind(domain_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;
    if !privileged {
        // A row made before the name became another account's domain or a
        // server name stays in this zone, but is no longer this owner's.
        let owner = crate::services::domains::get_domain(db, domain_id).await?;
        let fqdn = zone_record_fqdn(&existing.name, &owner.domain);
        ensure_name_is_zones_own(db, &owner, &existing.name, &fqdn, &existing.record_type, false).await?;
    }

    // PowerDNS / Cloudflare problems are reported (dns_synced + warnings),
    // not swallowed behind a success.
    let mut warnings: Vec<String> = Vec::new();
    let mut dns_synced = true;

    let content = req.content.as_deref().unwrap_or(&existing.content);
    let ttl = req.ttl.unwrap_or(existing.ttl.unwrap_or(3600));
    let priority = req.priority.or(existing.priority);
    // Only an explicit choice changes the proxy; otherwise the row keeps
    // its value until Cloudflare's answer below replaces it.
    let cf_proxied = req.cf_proxied.unwrap_or(existing.cf_proxied);

    // Validate updated values
    if let Some(ref new_content) = req.content {
        validate_record_content(&existing.record_type, new_content.trim())?;
    }
    if let Some(new_ttl) = req.ttl {
        if new_ttl < 60 || new_ttl > 86400 {
            return Err(AppError::Validation(
                "TTL must be between 60 and 86400 seconds".to_owned(),
            ));
        }
    }

    // Update in panel DB
    let mut record = sqlx::query_as::<_, DnsRecord>(
        r#"
        UPDATE dns_records SET
            content = $2,
            ttl = $3,
            priority = $4,
            cf_proxied = $5,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(record_id)
    .bind(content)
    .bind(ttl)
    .bind(priority)
    .bind(cf_proxied)
    .fetch_one(db)
    .await?;

    // Get domain name for PowerDNS sync
    let domain = crate::services::domains::get_domain(
        db,
        existing
            .domain_id
            .ok_or(AppError::Internal("Record has no domain_id".to_owned()))?,
    )
    .await?;

    // Sync the whole RRset, not just this record.
    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        &domain.domain,
        RrsetScope::Domain(domain_id),
        &record.name,
        &record.record_type,
        ttl.unsigned_abs(),
        Some((content, priority)),
    )
    .await
    {
        tracing::error!(error = %e, "Failed to sync DNS record update to PowerDNS");
        dns_synced = false;
        warnings.push(format!("The change is saved in the panel but the DNS server did not take it: {e}"));
    }

    // Cloudflare sync (best-effort)
    if let Some(enc_key) = encryption_key {
        if let Some(creds) = cloudflare_setup::resolve_cf_credentials_as(db, domain_id, enc_key, privileged).await
        {
            let cf_name = if record.name == "@" || record.name.is_empty() {
                domain.domain.clone()
            } else {
                format!("{}.{}", record.name, domain.domain)
            };
            if let Some(ref cf_id) = existing.cf_record_id {
                let patch = cf_update_patch(
                    &record.record_type,
                    cf_name,
                    content,
                    ttl.unsigned_abs(),
                    priority,
                    req.cf_proxied,
                );
                match cloudflare::patch_dns_record(
                    http_client,
                    &creds.token,
                    &creds.zone_id,
                    cf_id,
                    &patch,
                )
                .await
                {
                    Ok(cf_rec) => {
                        crate::services::cloudflare_zones::record_written(
                            db,
                            domain_id,
                            &domain.domain,
                            &creds.zone_id,
                            &cf_rec,
                            crate::services::cloudflare_zones::Origin::Keep,
                        )
                        .await;
                        store_cf_link(db, &mut record, &cf_rec, "update").await;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "CF sync failed for record update");
                        dns_synced = false;
                        warnings.push(format!("Cloudflare did not take the change: {e}"));
                    }
                }
            } else {
                let cf_payload = CfCreateRecord {
                    record_type: record.record_type.clone(),
                    name: cf_name,
                    content: prepare_cf_content(&record.record_type, content),
                    ttl: ttl.unsigned_abs(),
                    proxied: cf_proxied && is_proxiable(&record.record_type),
                    priority: priority.map(|p| p as u16),
                };
                // Record may have been added before CF was enabled — try create.
                match cloudflare::create_or_adopt_dns_record(
                    http_client,
                    &creds.token,
                    &creds.zone_id,
                    &cf_payload,
                )
                .await.map(|(r, _)| r)
                {
                    Ok(cf_rec) => {
                        crate::services::cloudflare_zones::record_written(
                            db,
                            domain_id,
                            &domain.domain,
                            &creds.zone_id,
                            &cf_rec,
                            crate::services::cloudflare_zones::Origin::Created,
                        )
                        .await;
                        store_cf_link(db, &mut record, &cf_rec, "update fallback").await;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "CF sync failed for record update (create fallback)");
                        dns_synced = false;
                        warnings.push(format!("Cloudflare did not take the change: {e}"));
                    }
                }
            }
        }
    }

    Ok(DnsUpdateResult { record, dns_synced, warnings })
}

/// What an update did: the stored record (same JSON shape as before) plus
/// whether PowerDNS / Cloudflare took the change.
#[derive(Debug, serde::Serialize)]
pub struct DnsUpdateResult {
    #[serde(flatten)]
    pub record: DnsRecord,
    /// `false` when PowerDNS or Cloudflare refused the change.
    pub dns_synced: bool,
    pub warnings: Vec<String>,
}

/// What a create did: the stored record (same JSON shape as before) plus
/// whether PowerDNS / Cloudflare took it.
#[derive(Debug, serde::Serialize)]
pub struct DnsRecordCreated {
    #[serde(flatten)]
    pub record: DnsRecord,
    /// `false` when PowerDNS or Cloudflare refused the record.
    pub dns_synced: bool,
    pub warnings: Vec<String>,
}

/// What a delete did outside the panel database.
#[derive(Debug, serde::Serialize)]
pub struct DnsDeleteResult {
    pub deleted: bool,
    /// `false` when PowerDNS or Cloudflare did not remove the record.
    pub dns_synced: bool,
    pub warnings: Vec<String>,
}

/// A record name typed as the full name inside the zone
/// (`sub.example.com` in `example.com`) is the same as the relative one
/// (`sub`): the zone is not appended a second time. The zone itself becomes `@`.
fn relative_to_zone(name: &str, domain: &str) -> String {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let zone = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower == zone {
        return "@".to_owned();
    }
    if let Some(rel) = lower.strip_suffix(&format!(".{zone}")) {
        if !rel.is_empty() {
            return name[..rel.len()].to_owned();
        }
    }
    name.to_owned()
}

/// Delete a DNS record.
pub async fn delete_record(
    db: &PgPool,
    domain_id: Uuid,
    record_id: Uuid,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    encryption_key: Option<&[u8; 32]>,
    privileged: bool,
) -> Result<DnsDeleteResult, AppError> {
    // Get record before deleting and verify it belongs to the specified domain
    let record = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE id = $1 AND domain_id = $2",
    )
    .bind(record_id)
    .bind(domain_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let domain = crate::services::domains::get_domain(
        db,
        record
            .domain_id
            .ok_or(AppError::Internal("Record has no domain_id".to_owned()))?,
    )
    .await?;
    if !privileged {
        // Removing an NS delegation is always allowed (only adding one hands
        // names away), hence no record type here.
        let fqdn = zone_record_fqdn(&record.name, &domain.domain);
        ensure_name_is_zones_own(db, &domain, &record.name, &fqdn, "", false).await?;
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut dns_synced = true;

    // Delete from panel DB
    sqlx::query("DELETE FROM dns_records WHERE id = $1")
        .bind(record_id)
        .execute(db)
        .await?;

    // Re-publish what is left of the RRset; PowerDNS only drops the name when
    // the panel has no rows for it any more.
    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        &domain.domain,
        RrsetScope::Domain(domain_id),
        &record.name,
        &record.record_type,
        record.ttl.unwrap_or(3600).unsigned_abs(),
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to delete DNS record from PowerDNS");
        dns_synced = false;
        warnings.push(format!("Removed from the panel, but the DNS server did not remove it: {e}"));
    }

    // Delete from Cloudflare (best-effort)
    if let Some(enc_key) = encryption_key {
        if let Some(ref cf_id) = record.cf_record_id {
            if let Some(creds) =
                cloudflare_setup::resolve_cf_credentials_as(db, domain_id, enc_key, privileged).await
            {
                match cloudflare::delete_dns_record(http_client, &creds.token, &creds.zone_id, cf_id)
                    .await
                {
                    Ok(()) => crate::services::cloudflare_zones::forget_owned(db, cf_id).await,
                    Err(e) => {
                        tracing::error!(error = %e, "CF sync failed for record delete");
                        dns_synced = false;
                        warnings.push(format!("Cloudflare did not remove the record: {e}"));
                    }
                }
            }
        }
    }

    Ok(DnsDeleteResult { deleted: true, dns_synced, warnings })
}

/// Find a parent zone in PowerDNS for a given domain name.
///
/// For example, if `e2etest.amirapanel.com` is the domain and `amirapanel.com`
/// exists as a zone, returns `Some(("amirapanel.com", "e2etest"))`.
async fn find_parent_zone(
    domain_name: &str,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
) -> Option<(String, String)> {
    let parts: Vec<&str> = domain_name.split('.').collect();
    // Try progressively shorter parent domains (skip the first label)
    // e.g., for "sub.example.com" try "example.com"
    for i in 1..parts.len().saturating_sub(1) {
        let parent = parts[i..].join(".");
        if powerdns::get_zone(http_client, dns_config, &parent)
            .await
            .is_ok()
        {
            let subdomain_part = parts[..i].join(".");
            return Some((parent, subdomain_part));
        }
    }
    None
}

/// Where a hosted domain's `name` lives in PowerDNS: its own zone, or — for
/// a domain created inside another zone (`sub.example.com` under
/// `example.com`) — that parent zone, as `<name>.sub` (`sub` for `@`).
pub async fn publish_target(
    http_client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
    name: &str,
) -> (String, String) {
    if powerdns::get_zone(http_client, dns_config, domain).await.is_ok() {
        return (domain.to_owned(), name.to_owned());
    }
    match find_parent_zone(domain, dns_config, http_client).await {
        Some((parent, sub)) if name == "@" || name.is_empty() => (parent, sub),
        Some((parent, sub)) => (parent, format!("{name}.{sub}")),
        None => (domain.to_owned(), name.to_owned()),
    }
}

/// Create a default DNS zone for a newly created domain.
///
/// If the domain is a subdomain of an existing PowerDNS zone (e.g.,
/// `sub.example.com` under `example.com`), adds A/AAAA records to the
/// parent zone instead of creating a new one.
/// Otherwise creates a new zone with default records (A, AAAA, NS, www CNAME).
/// Whether the account owning `domain_name` may write its records into the
/// PowerDNS zone `parent_zone`: the admin may; a hosting account only when
/// that zone is one of its own domains. A zone with no domain row (left
/// behind, or the server's own) is not anybody's to write into.
///
/// `caller_is_admin`: the caller acts with admin privilege (a session or an
/// admin-scoped key of the admin account). Work without a caller (DDNS,
/// cleanup) passes the domain's stored [`parent_zone_grant`] instead: the
/// grant an admin caller gave when the records were first written. An admin
/// account's key without the admin scope gets no admin exemption.
/// Whether an admin caller placed the domain's records into an enclosing
/// zone that is not one of its account's domains (`domains.parent_zone_grant`).
pub(crate) async fn parent_zone_grant(db: &PgPool, domain_name: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT parent_zone_grant FROM domains WHERE lower(domain) = lower($1)")
        .bind(domain_name)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

pub(crate) async fn may_write_parent_zone(db: &PgPool, domain_name: &str, parent_zone: &str, caller_is_admin: bool) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT ($3 AND a.role = 'admin') OR EXISTS ( \
             SELECT 1 FROM domains p WHERE lower(p.domain) = lower($2) AND p.account_id = d.account_id) \
         FROM domains d JOIN accounts a ON a.id = d.account_id WHERE lower(d.domain) = lower($1)",
    )
    .bind(domain_name)
    .bind(parent_zone)
    .bind(caller_is_admin)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

pub async fn create_zone_for_domain(
    db: &PgPool,
    domain_id: Uuid,
    domain_name: &str,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    caller_is_admin: bool,
) -> Result<(), AppError> {
    // Check if this domain is a subdomain of an existing zone
    if let Some((parent_zone, sub_label)) =
        find_parent_zone(domain_name, dns_config, http_client).await
    {
        if !may_write_parent_zone(db, domain_name, &parent_zone, caller_is_admin).await {
            tracing::warn!(
                domain = domain_name,
                parent_zone = parent_zone,
                "DNS zone of another owner: the domain's records were not added to it"
            );
            return Ok(());
        }
        // Remember who allowed it: later writes without a caller (DDNS) and
        // the removal on delete rely on this grant, not on the account role.
        let _ = sqlx::query("UPDATE domains SET parent_zone_grant = $2 WHERE id = $1")
            .bind(domain_id)
            .bind(caller_is_admin)
            .execute(db)
            .await;
        // Add records to the parent zone instead of creating a new one
        tracing::info!(
            domain = domain_name,
            parent_zone = parent_zone,
            sub_label = sub_label,
            "Domain is a subdomain of existing zone, adding records to parent"
        );

        // A record in parent zone
        powerdns::upsert_records(
            http_client,
            dns_config,
            &parent_zone,
            &sub_label,
            "A",
            &crate::services::public_ip::record_ipv4(dns_config),
            3600,
            None,
        )
        .await?;

        // AAAA record in parent zone
        if let Some(ref ipv6) = dns_config.server_ipv6 {
            powerdns::upsert_records(
                http_client,
                dns_config,
                &parent_zone,
                &sub_label,
                "AAAA",
                ipv6,
                3600,
                None,
            )
            .await?;
        }

        // www CNAME (www.sub → sub.parent)
        let www_label = format!("www.{sub_label}");
        powerdns::upsert_records(
            http_client,
            dns_config,
            &parent_zone,
            &www_label,
            "CNAME",
            domain_name,
            3600,
            None,
        )
        .await?;

        // Insert default records into panel DB
        let mut tx = db.begin().await?;

        sqlx::query(
            "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'A', '@', $2, 3600)",
        )
        .bind(domain_id)
        .bind(crate::services::public_ip::record_ipv4(dns_config))
        .execute(&mut *tx)
        .await?;

        if let Some(ref ipv6) = dns_config.server_ipv6 {
            sqlx::query(
                "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'AAAA', '@', $2, 3600)",
            )
            .bind(domain_id)
            .bind(ipv6)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'CNAME', 'www', $2, 3600)",
        )
        .bind(domain_id)
        .bind(domain_name)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        tracing::info!(domain = domain_name, "DNS records added to parent zone");
        return Ok(());
    }

    // No parent zone found — create a new standalone zone. A zone that is
    // already there (409) is adopted only by an admin caller: the panel has
    // no domain row for it (the domain is new), so it is the server's or
    // someone else's.
    let created = powerdns::create_zone(http_client, dns_config, domain_name).await?;
    if !created && !caller_is_admin {
        return Err(AppError::Conflict(format!(
            "A DNS zone for {domain_name} already exists on this server and is not yours"
        )));
    }

    // Check if infrastructure records already exist for this zone (domain_id IS NULL).
    // If so, NS records are already managed as infrastructure — skip inserting them.
    let infra_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dns_records WHERE domain_id IS NULL AND server_zone = $1",
    )
    .bind(domain_name)
    .fetch_one(db)
    .await
    .unwrap_or((0,));

    let has_infra = infra_count.0 > 0;

    // Insert default records into panel DB in a transaction
    let mut tx = db.begin().await?;

    // A record
    sqlx::query(
        "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'A', '@', $2, 3600)",
    )
    .bind(domain_id)
    .bind(crate::services::public_ip::record_ipv4(dns_config))
    .execute(&mut *tx)
    .await?;

    // AAAA record (if configured)
    if let Some(ref ipv6) = dns_config.server_ipv6 {
        sqlx::query(
            "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'AAAA', '@', $2, 3600)",
        )
        .bind(domain_id)
        .bind(ipv6)
        .execute(&mut *tx)
        .await?;
    }

    // NS records — only insert if no infrastructure records manage this zone
    if !has_infra {
        for ns in &dns_config.nameservers {
            sqlx::query(
                "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'NS', '@', $2, 3600)",
            )
            .bind(domain_id)
            .bind(ns)
            .execute(&mut *tx)
            .await?;
        }
    }

    // www CNAME
    sqlx::query(
        "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) VALUES ($1, 'CNAME', 'www', $2, 3600)",
    )
    .bind(domain_id)
    .bind(domain_name)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    tracing::info!(
        domain = domain_name,
        has_infra = has_infra,
        "DNS zone created with default records"
    );

    Ok(())
}

/// Delete DNS records for a domain being removed.
///
/// If the domain is a subdomain of an existing zone, removes the records
/// from the parent zone instead of deleting a standalone zone.
///
/// **Safety:** The entire zone is only deleted when it is safe to do so.
/// The zone is preserved (only domain-specific records removed) if:
/// - The configured nameservers are subdomains of this zone (infrastructure zone)
/// - Other domains in the panel DB are subdomains of this zone
/// `caller_is_admin`: the effective privilege of whoever deletes the domain.
/// Records in an enclosing zone that is not the account's own are removed
/// only by an admin caller, or when an admin caller put them there
/// ([`parent_zone_grant`]): a downgraded key of the admin account deleting
/// `mail.<server zone>` must not wipe the server zone's own records.
pub async fn delete_zone_for_domain(
    db: &PgPool,
    domain_name: &str,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    caller_is_admin: bool,
) -> Result<(), AppError> {
    // Check if this domain is a subdomain of an existing zone
    if let Some((parent_zone, sub_label)) =
        find_parent_zone(domain_name, dns_config, http_client).await
    {
        let admin_ok = caller_is_admin || parent_zone_grant(db, domain_name).await;
        if !may_write_parent_zone(db, domain_name, &parent_zone, admin_ok).await {
            tracing::warn!(domain = domain_name, parent_zone = parent_zone, "DNS zone of another owner left untouched");
            return Ok(());
        }
        // Remove records from parent zone
        powerdns::delete_records(http_client, dns_config, &parent_zone, &sub_label, "A").await?;
        powerdns::delete_records(http_client, dns_config, &parent_zone, &sub_label, "AAAA").await?;
        let www_label = format!("www.{sub_label}");
        powerdns::delete_records(http_client, dns_config, &parent_zone, &www_label, "CNAME")
            .await?;
        tracing::info!(domain = domain_name, "DNS records removed from parent zone");
        return Ok(());
    }

    // Safety check: don't delete the zone if nameservers live under it.
    // e.g., ns1.amirapanel.com is under the amirapanel.com zone — deleting
    // that zone would break DNS resolution for the entire server.
    let zone_suffix = format!(".{domain_name}");
    let ns_under_zone = dns_config.nameservers.iter().any(|ns| {
        ns.ends_with(&zone_suffix)
            || ns
                .strip_suffix('.')
                .map_or(false, |s| s.ends_with(&zone_suffix))
    });

    // Safety check: don't delete the zone if other domains in the panel DB
    // are subdomains of this zone (they'd lose DNS resolution).
    let other_subdomain_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM domains WHERE domain LIKE '%.' || $1 AND domain != $1",
    )
    .bind(domain_name)
    .fetch_one(db)
    .await?;

    if ns_under_zone || other_subdomain_count.0 > 0 {
        if ns_under_zone {
            tracing::warn!(
                domain = domain_name,
                "Zone contains nameserver records — removing only domain-specific records, preserving zone"
            );
        }
        if other_subdomain_count.0 > 0 {
            tracing::warn!(
                domain = domain_name,
                child_domains = other_subdomain_count.0,
                "Zone has child domains — removing only domain-specific records, preserving zone"
            );
        }

        // Only remove the domain's own A, AAAA, and www CNAME records
        // from the zone, leaving everything else intact.
        powerdns::delete_records(http_client, dns_config, domain_name, "@", "A").await?;
        powerdns::delete_records(http_client, dns_config, domain_name, "@", "AAAA").await?;
        powerdns::delete_records(http_client, dns_config, domain_name, "www", "CNAME").await?;
        tracing::info!(
            domain = domain_name,
            "Domain-specific DNS records removed, zone preserved"
        );
        return Ok(());
    }

    powerdns::delete_zone(http_client, dns_config, domain_name).await?;
    tracing::info!(domain = domain_name, "DNS zone deleted");
    Ok(())
}

// ── Cloudflare helpers ───────────────────────────────────────────────────

/// Prepare content for Cloudflare (strip TXT quotes, trailing dots).
fn prepare_cf_content(record_type: &str, content: &str) -> String {
    match record_type {
        "TXT" => content.trim_matches('"').to_owned(),
        "CNAME" | "NS" | "MX" => content.trim_end_matches('.').to_owned(),
        _ => content.to_owned(),
    }
}

/// Check if a record type supports Cloudflare proxy (orange cloud).
fn is_proxiable(record_type: &str) -> bool {
    matches!(record_type, "A" | "AAAA" | "CNAME")
}

// ── Server Infrastructure DNS ────────────────────────────────────────────

/// Resolve the server hostname from config or panel_settings.
pub async fn get_server_hostname(db: &PgPool, dns_config: &DnsConfig) -> Result<String, AppError> {
    // Prefer explicit config value
    if let Some(ref hostname) = dns_config.server_hostname {
        if !hostname.is_empty() {
            return Ok(hostname.clone());
        }
    }
    // Fall back to panel_settings
    let row: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(db)
            .await?;
    row.map(|(v,)| v)
        .ok_or_else(|| AppError::Internal("No server hostname configured".to_owned()))
}

/// List all infrastructure DNS records (domain_id IS NULL).
pub async fn list_server_records(db: &PgPool) -> Result<Vec<DnsRecord>, AppError> {
    let records = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE domain_id IS NULL ORDER BY record_type, name",
    )
    .fetch_all(db)
    .await?;
    Ok(records)
}

/// Create an infrastructure DNS record (domain_id = NULL).
pub async fn create_server_record(
    db: &PgPool,
    req: CreateDnsRecordRequest,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
) -> Result<DnsRecord, AppError> {
    let record_type = req.record_type.to_uppercase();
    validate_record_type(&record_type)?;

    let hostname = get_server_hostname(db, dns_config).await?;
    let (apex, _) = extract_apex_domain(&hostname);
    let apex = apex.to_owned();
    let name = req.name.trim().to_owned();
    let content = req.content.trim().to_owned();
    let ttl = req.ttl.unwrap_or(3600);
    let priority = req.priority;

    validate_record_name(&name)?;
    if content.is_empty() {
        return Err(AppError::Validation(
            "Record content cannot be empty".to_owned(),
        ));
    }
    if ttl < 60 || ttl > 86400 {
        return Err(AppError::Validation(
            "TTL must be between 60 and 86400 seconds".to_owned(),
        ));
    }
    validate_record_content(&record_type, &content)?;

    // Insert into panel DB with domain_id = NULL, server_zone = apex
    let record = sqlx::query_as::<_, DnsRecord>(
        r#"
        INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority, server_zone)
        VALUES (NULL, $1, $2, $3, $4, $5, $6)
        RETURNING *
        "#,
    )
    .bind(&record_type)
    .bind(&name)
    .bind(&content)
    .bind(ttl)
    .bind(priority)
    .bind(&apex)
    .fetch_one(db)
    .await?;

    // Sync to PowerDNS (zone is the apex domain) as a full RRset.
    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        &apex,
        RrsetScope::ServerZone(&apex),
        &name,
        &record_type,
        ttl.unsigned_abs(),
        Some((&content, priority)),
    )
    .await
    {
        tracing::error!(error = %e, "Failed to sync server DNS record to PowerDNS");
    }

    Ok(record)
}

/// Update an infrastructure DNS record.
pub async fn update_server_record(
    db: &PgPool,
    record_id: Uuid,
    req: UpdateDnsRecordRequest,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
) -> Result<DnsRecord, AppError> {
    let existing = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE id = $1 AND domain_id IS NULL",
    )
    .bind(record_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let content = req.content.as_deref().unwrap_or(&existing.content);
    let ttl = req.ttl.unwrap_or(existing.ttl.unwrap_or(3600));
    let priority = req.priority.or(existing.priority);

    if let Some(ref new_content) = req.content {
        validate_record_content(&existing.record_type, new_content.trim())?;
    }
    if let Some(new_ttl) = req.ttl {
        if new_ttl < 60 || new_ttl > 86400 {
            return Err(AppError::Validation(
                "TTL must be between 60 and 86400 seconds".to_owned(),
            ));
        }
    }

    let record = sqlx::query_as::<_, DnsRecord>(
        r#"
        UPDATE dns_records SET
            content = $2,
            ttl = $3,
            priority = $4,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(record_id)
    .bind(content)
    .bind(ttl)
    .bind(priority)
    .fetch_one(db)
    .await?;

    // Sync to PowerDNS (server_zone stores the apex domain)
    let zone = existing.server_zone.as_deref().ok_or_else(|| {
        AppError::Internal("Infrastructure record missing server_zone".to_owned())
    })?;

    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        zone,
        RrsetScope::ServerZone(zone),
        &record.name,
        &record.record_type,
        ttl.unsigned_abs(),
        Some((content, priority)),
    )
    .await
    {
        tracing::error!(error = %e, "Failed to sync server DNS record update to PowerDNS");
    }

    Ok(record)
}

/// Delete an infrastructure DNS record.
pub async fn delete_server_record(
    db: &PgPool,
    record_id: Uuid,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
) -> Result<(), AppError> {
    let record = sqlx::query_as::<_, DnsRecord>(
        "SELECT * FROM dns_records WHERE id = $1 AND domain_id IS NULL",
    )
    .bind(record_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let zone = record.server_zone.as_deref().ok_or_else(|| {
        AppError::Internal("Infrastructure record missing server_zone".to_owned())
    })?;

    sqlx::query("DELETE FROM dns_records WHERE id = $1")
        .bind(record_id)
        .execute(db)
        .await?;

    if let Err(e) = sync_rrset(
        db,
        http_client,
        dns_config,
        zone,
        RrsetScope::ServerZone(zone),
        &record.name,
        &record.record_type,
        record.ttl.unwrap_or(3600).unsigned_abs(),
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to delete server DNS record from PowerDNS");
    }

    Ok(())
}

/// Extract the apex (registrable) domain from a hostname.
///
/// Examples:
///   - `panel.example.com` → `("example.com", Some("panel"))`
///   - `example.com` → `("example.com", None)`
///   - `sub.panel.example.com` → `("example.com", Some("sub.panel"))`
///   - `panel.example.com.` → `("example.com", Some("panel"))` (trailing dot stripped)
///   - `localhost` → `("localhost", None)`
///
/// Returns `(apex_domain, hostname_label)` where `hostname_label` is the part
/// before the apex, or `None` if hostname == apex.
///
/// NOTE: This assumes the apex is always the last 2 labels of the hostname.
/// This is correct for most TLDs (`.com`, `.io`, `.la`, `.dev`) but INCORRECT
/// for country-code second-level domains like `.co.uk`, `.com.au`, `.co.jp`.
/// For such domains, use the `[dns] apex_domain` config override (if available)
/// or set the hostname to the apex itself (e.g. `example.co.uk`).
/// Known multi-label ccTLD suffixes where the second-level label is part of
/// the registry (e.g. `.co.uk`, `.com.la`, `.edu.la`).  When the TLD is one
/// of these, the apex domain needs 3 labels, not 2.
///
/// This is a curated list covering the ccTLDs most likely to appear in
/// Amira Solo deployments.  A full list lives at
/// <https://publicsuffix.org/list/> but embedding the whole thing is not
/// worth the complexity here.
const MULTI_LABEL_TLDS: &[&str] = &[
    // Laos
    "com.la", "edu.la", "gov.la", "net.la", "org.la", // United Kingdom
    "co.uk", "org.uk", "me.uk", "net.uk", "ac.uk", "gov.uk", // Australia
    "com.au", "net.au", "org.au", "edu.au", "gov.au", // Brazil
    "com.br", "net.br", "org.br", "edu.br", "gov.br", // India
    "co.in", "net.in", "org.in", "ac.in", "gov.in", // Japan
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", // New Zealand
    "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz", // South Africa
    "co.za", "org.za", "net.za", "ac.za", "gov.za", // Thailand
    "co.th", "in.th", "ac.th", "go.th", "or.th", // China
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", // Hong Kong
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", // Indonesia
    "co.id", "or.id", "ac.id", "go.id", "web.id", // South Korea
    "co.kr", "or.kr", "ne.kr", "ac.kr", "go.kr", // Malaysia
    "com.my", "net.my", "org.my", "edu.my", "gov.my", // Philippines
    "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph", // Taiwan
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", // Vietnam
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", // Singapore
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    // Generic patterns found in many countries
    "com.bd", "com.pk", "com.ng", "com.eg", "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
];

/// Returns true if the last N labels of `parts` form a known multi-label TLD.
fn is_multi_label_tld(parts: &[&str]) -> bool {
    if parts.len() < 2 {
        return false;
    }
    let candidate = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    MULTI_LABEL_TLDS.contains(&candidate.as_str())
}

pub fn extract_apex_domain(hostname: &str) -> (&str, Option<&str>) {
    // Strip trailing dot (DNS canonical form)
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    let parts: Vec<&str> = hostname.split('.').collect();

    // How many labels make up the TLD?
    // For ".com.la" etc. it's 2 labels; for ".io", ".com" etc. it's 1.
    let tld_labels = if is_multi_label_tld(&parts) { 2 } else { 1 };

    // Apex = tld_labels + 1 (the registrable domain label).
    let apex_label_count = tld_labels + 1;

    if parts.len() <= apex_label_count {
        // Already at apex level (e.g. "example.com", "example.com.la", "localhost")
        (hostname, None)
    } else {
        // hostname is a subdomain — apex is last `apex_label_count` labels
        // e.g. "panel.example.com" -> apex="example.com", label="panel"
        // e.g. "panel.example.com.la" -> apex="example.com.la", label="panel"
        let apex_parts = &parts[parts.len() - apex_label_count..];
        let apex_str = apex_parts.join(".");
        // Find where the apex starts in the original string
        let apex_start = hostname.len() - apex_str.len();
        let apex = &hostname[apex_start..];
        let label = &hostname[..apex_start - 1]; // strip the dot separator
        (apex, Some(label))
    }
}

/// Create the infrastructure DNS zone and seed default records.
///
/// When hostname is a subdomain (e.g. `panel.example.com`), the zone is
/// created at the apex level (`example.com`) and service subdomains
/// (`mail`, `webmail`, `code`) are placed under the apex — NOT under the
/// hostname. This ensures `mail.example.com` (matching the PTR record),
/// not `mail.panel.example.com`.
///
/// Idempotent: skips records that already exist.
pub async fn create_infrastructure_zone(
    db: &PgPool,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    hostname: &str,
) -> Result<(), AppError> {
    create_infrastructure_zone_with_ns(db, dns_config, http_client, hostname, &dns_config.nameservers).await
}

/// The DNS zone that holds the panel's infrastructure records.
///
/// The wizard is given the panel's full hostname (`panel.example.com`), but
/// the delegated zone is the *parent* (`example.com`): that is where the
/// registrar points NS, and where `panel.`, `mail.`, `webmail.` and the
/// `ns1.`/`ns2.` glue must live. Treating the hostname itself as the zone
/// created `panel.example.com` as a zone apex, so the delegated domain had no
/// SOA/NS at all (lame delegation) and its apex, `www`, `mail` and the
/// nameserver names never resolved — found on the first real self-hosted-DNS
/// install (example-demo.com, 2026-10-06).
///
/// Resolution: the longest label suffix shared by the hostname and the first
/// in-bailiwick nameserver (≥ 2 labels); otherwise strip the hostname's first
/// label when it has 3+ labels; otherwise the hostname itself.
pub fn infrastructure_zone_for(hostname: &str, nameservers: &[String]) -> String {
    let host = hostname.trim().trim_end_matches('.').to_lowercase();
    let host_labels: Vec<&str> = host.split('.').collect();
    for ns in nameservers {
        let ns = ns.trim().trim_end_matches('.').to_lowercase();
        let ns_labels: Vec<&str> = ns.split('.').collect();
        let mut common = 0;
        while common < host_labels.len()
            && common < ns_labels.len()
            && host_labels[host_labels.len() - 1 - common] == ns_labels[ns_labels.len() - 1 - common]
        {
            common += 1;
        }
        if common >= 2 {
            return host_labels[host_labels.len() - common..].join(".");
        }
    }
    if host_labels.len() >= 3 {
        host_labels[1..].join(".")
    } else {
        host
    }
}

/// Make the infrastructure zone's NS set (DB rows and PowerDNS) exactly
/// `nameservers`, and add in-zone glue for any that live under `zone`.
async fn reconcile_infrastructure_nameservers(
    db: &PgPool,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    zone: &str,
    nameservers: &[String],
) -> Result<(), AppError> {
    let wanted: Vec<String> = nameservers
        .iter()
        .map(|n| n.trim().trim_end_matches('.').to_lowercase())
        .filter(|n| !n.is_empty())
        .collect();

    let mut tx = db.begin().await?;
    sqlx::query(
        "DELETE FROM dns_records WHERE domain_id IS NULL AND server_zone = $1 \
         AND record_type = 'NS' AND name = '@' \
         AND NOT (lower(trim(trailing '.' from content)) = ANY($2))",
    )
    .bind(zone)
    .bind(&wanted)
    .execute(&mut *tx)
    .await?;
    for ns in &wanted {
        sqlx::query(
            "INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority, server_zone) \
             SELECT NULL, 'NS', '@', $1, 3600, NULL, $2 \
             WHERE NOT EXISTS (SELECT 1 FROM dns_records WHERE domain_id IS NULL AND server_zone = $2 \
               AND record_type = 'NS' AND name = '@' AND lower(trim(trailing '.' from content)) = $1)",
        )
        .bind(ns)
        .bind(zone)
        .execute(&mut *tx)
        .await?;
    }

    let suffix = format!(".{zone}");
    let mut glue: Vec<(String, &'static str, String)> = Vec::new();
    for ns in &wanted {
        if let Some(label) = ns.strip_suffix(&suffix) {
            glue.push((label.to_owned(), "A", crate::services::public_ip::record_ipv4(dns_config)));
            if let Some(v6) = dns_config.server_ipv6.as_deref() {
                glue.push((label.to_owned(), "AAAA", v6.to_owned()));
            }
        }
    }
    for (label, rtype, ip) in &glue {
        sqlx::query(
            "INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority, server_zone) \
             SELECT NULL, $1, $2, $3, 3600, NULL, $4 \
             WHERE NOT EXISTS (SELECT 1 FROM dns_records WHERE domain_id IS NULL AND server_zone = $4 \
               AND record_type = $1 AND name = $2)",
        )
        .bind(*rtype)
        .bind(label)
        .bind(ip)
        .bind(zone)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let members: Vec<powerdns::RrsetMember> =
        wanted.iter().map(|n| powerdns::RrsetMember::new(n.clone(), None)).collect();
    if let Err(e) = powerdns::upsert_rrset(http_client, dns_config, zone, "@", "NS", 3600, &members).await {
        tracing::warn!(error = %e, zone = zone, "Failed to publish reconciled NS set to PowerDNS");
    }
    for (label, rtype, ip) in &glue {
        if let Err(e) =
            powerdns::upsert_records(http_client, dns_config, zone, label, rtype, ip, 3600, None).await
        {
            tracing::warn!(error = %e, zone = zone, name = %label, "Failed to publish nameserver glue");
        }
    }
    Ok(())
}

/// Seed the infrastructure zone with the given nameservers (NS + in-zone glue).
/// Create the infrastructure zone in PowerDNS when it is missing and publish
/// the infrastructure records the panel already holds. Best effort: failures
/// are logged, the caller carries on.
async fn ensure_infrastructure_zone_published(
    db: &PgPool,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    zone: &str,
) {
    if powerdns::get_zone(http_client, dns_config, zone).await.is_ok() {
        return;
    }
    if let Err(e) = powerdns::create_zone(http_client, dns_config, zone).await {
        tracing::warn!(error = %e, zone, "Infrastructure zone is missing in PowerDNS and could not be created");
        return;
    }
    let rows: Vec<(String, String, String, Option<i32>)> = sqlx::query_as(
        "SELECT name, record_type, content, priority FROM dns_records \
         WHERE domain_id IS NULL AND server_zone = $1 AND btrim(content) <> '' ORDER BY created_at",
    )
    .bind(zone)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut rrsets: Vec<((String, String), Vec<powerdns::RrsetMember>)> = Vec::new();
    for (name, record_type, content, priority) in rows {
        let member = powerdns::RrsetMember::new(content, priority);
        let key = (name, record_type);
        match rrsets.iter_mut().find(|(k, _)| *k == key) {
            Some((_, members)) => members.push(member),
            None => rrsets.push((key, vec![member])),
        }
    }
    for ((name, record_type), members) in &rrsets {
        if let Err(e) =
            powerdns::upsert_rrset(http_client, dns_config, zone, name, record_type, 3600, members).await
        {
            tracing::warn!(error = %e, record_type = %record_type, name = %name, "Failed to publish infra RRset to PowerDNS");
        }
    }
    tracing::info!(zone, rrsets = rrsets.len(), "Infrastructure zone was missing in PowerDNS; created and published");
}

pub async fn create_infrastructure_zone_with_ns(
    db: &PgPool,
    dns_config: &DnsConfig,
    http_client: &reqwest::Client,
    hostname: &str,
    nameservers: &[String],
) -> Result<(), AppError> {
    let (apex, hostname_label) = extract_apex_domain(hostname);

    // Check if infra records already exist (keyed by apex domain)
    let existing_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dns_records WHERE domain_id IS NULL AND server_zone = $1",
    )
    .bind(apex)
    .fetch_one(db)
    .await
    .unwrap_or((0,));

    if existing_count.0 > 0 {
        // Seeded before, but the PowerDNS zone may never have been created:
        // create it and publish the records.
        ensure_infrastructure_zone_published(db, dns_config, http_client, apex).await;
        // Already seeded (the hostname wizard step runs before the nameservers
        // step). Make NS + glue match what the operator entered.
        if !nameservers.is_empty() {
            reconcile_infrastructure_nameservers(db, dns_config, http_client, apex, nameservers)
                .await?;
        }
        tracing::info!(
            hostname = hostname,
            apex = apex,
            "Infrastructure DNS records already exist; nameservers reconciled"
        );
        return Ok(());
    }

    // Ensure the zone exists in PowerDNS at the apex level
    if let Err(e) = powerdns::create_zone(http_client, dns_config, apex).await {
        tracing::warn!(error = %e, zone = apex, "Failed to create PowerDNS zone for infrastructure (may already exist)");
    }

    let ipv4 = &crate::services::public_ip::record_ipv4(dns_config);
    let ipv6 = dns_config.server_ipv6.as_deref();

    // Seed infrastructure records
    struct SeedRecord {
        record_type: String,
        name: String,
        content: String,
        priority: Option<i32>,
    }

    let mut seeds: Vec<SeedRecord> = Vec::new();

    // NS records
    for ns in nameservers {
        seeds.push(SeedRecord {
            record_type: "NS".to_owned(),
            name: "@".to_owned(),
            content: ns.clone(),
            priority: None,
        });
    }

    // Glue records for ns1/ns2 (relative to apex)
    let ns_labels: Vec<String> = nameservers
        .iter()
        .filter_map(|ns| {
            let stripped = ns.strip_suffix('.').unwrap_or(ns);
            stripped
                .strip_suffix(&format!(".{apex}"))
                .map(|l| l.to_owned())
        })
        .collect();

    for label in &ns_labels {
        seeds.push(SeedRecord {
            record_type: "A".to_owned(),
            name: label.clone(),
            content: ipv4.clone(),
            priority: None,
        });
        if let Some(v6) = ipv6 {
            seeds.push(SeedRecord {
                record_type: "AAAA".to_owned(),
                name: label.clone(),
                content: v6.to_owned(),
                priority: None,
            });
        }
    }

    // A/AAAA for the apex domain itself (@)
    seeds.push(SeedRecord {
        record_type: "A".to_owned(),
        name: "@".to_owned(),
        content: ipv4.clone(),
        priority: None,
    });
    if let Some(v6) = ipv6 {
        seeds.push(SeedRecord {
            record_type: "AAAA".to_owned(),
            name: "@".to_owned(),
            content: v6.to_owned(),
            priority: None,
        });
    }

    // If hostname is a subdomain, create an A/AAAA for it under the apex
    // e.g. hostname="panel.example.com" → A record for "panel" in zone example.com
    if let Some(label) = hostname_label {
        seeds.push(SeedRecord {
            record_type: "A".to_owned(),
            name: label.to_owned(),
            content: ipv4.clone(),
            priority: None,
        });
        if let Some(v6) = ipv6 {
            seeds.push(SeedRecord {
                record_type: "AAAA".to_owned(),
                name: label.to_owned(),
                content: v6.to_owned(),
                priority: None,
            });
        }
    }

    // Service subdomains: mail, webmail, code — always under the apex
    for sub in &["mail", "webmail", "code"] {
        seeds.push(SeedRecord {
            record_type: "A".to_owned(),
            name: sub.to_string(),
            content: ipv4.clone(),
            priority: None,
        });
        if let Some(v6) = ipv6 {
            seeds.push(SeedRecord {
                record_type: "AAAA".to_owned(),
                name: sub.to_string(),
                content: v6.to_owned(),
                priority: None,
            });
        }
    }

    // MX record: points to mail.{apex}, NOT mail.{hostname}
    seeds.push(SeedRecord {
        record_type: "MX".to_owned(),
        name: "@".to_owned(),
        content: format!("mail.{apex}"),
        priority: Some(10),
    });

    // SPF TXT record
    seeds.push(SeedRecord {
        record_type: "TXT".to_owned(),
        name: "@".to_owned(),
        content: format!("v=spf1 a mx ip4:{ipv4} ~all"),
        priority: None,
    });

    let mut tx = db.begin().await?;

    for seed in &seeds {
        sqlx::query(
            r#"
            INSERT INTO dns_records (domain_id, record_type, name, content, ttl, priority, server_zone)
            VALUES (NULL, $1, $2, $3, 3600, $4, $5)
            "#,
        )
        .bind(&seed.record_type)
        .bind(&seed.name)
        .bind(&seed.content)
        .bind(seed.priority)
        .bind(apex)
        .execute(&mut *tx)
        .await?;

    }

    // Sync to PowerDNS one complete RRset at a time (zone is the apex). A
    // per-record REPLACE keeps only the last value of each set.
    let mut rrsets: Vec<((String, String), Vec<powerdns::RrsetMember>)> = Vec::new();
    for seed in &seeds {
        let key = (seed.name.clone(), seed.record_type.clone());
        let member = powerdns::RrsetMember::new(seed.content.clone(), seed.priority);
        match rrsets.iter_mut().find(|(k, _)| *k == key) {
            Some((_, members)) => members.push(member),
            None => rrsets.push((key, vec![member])),
        }
    }
    for ((name, record_type), members) in &rrsets {
        if let Err(e) =
            powerdns::upsert_rrset(http_client, dns_config, apex, name, record_type, 3600, members)
                .await
        {
            tracing::warn!(error = %e, record_type = %record_type, name = %name, "Failed to sync infra RRset to PowerDNS");
        }
    }

    tx.commit().await?;

    tracing::info!(
        hostname = hostname,
        apex = apex,
        records = seeds.len(),
        "Infrastructure DNS zone created"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A content edit must not carry a proxy status (the row's `false` may
    /// be stale and would switch Cloudflare's proxy off).
    #[test]
    fn content_edit_leaves_cloudflares_proxy_alone() {
        let patch = cf_update_patch("A", "example.com".to_owned(), "203.0.113.9", 300, None, None);
        let body = serde_json::to_value(&patch).unwrap();
        assert!(body.get("proxied").is_none(), "{body}");
        assert_eq!(body["content"], "203.0.113.9");
        assert_eq!(body["type"], "A");
        assert!(body.get("priority").is_none());

        let on = serde_json::to_value(cf_update_patch("CNAME", "www.example.com".to_owned(), "example.com.", 1, None, Some(true))).unwrap();
        assert_eq!(on["proxied"], true);
        assert_eq!(on["content"], "example.com");
        // MX/TXT cannot be proxied: an explicit request is sent as false.
        let mx = serde_json::to_value(cf_update_patch("MX", "example.com".to_owned(), "mail.example.com", 1, Some(10), Some(true))).unwrap();
        assert_eq!(mx["proxied"], false);
        assert_eq!(mx["priority"], 10);
    }

    #[test]
    fn record_names_cannot_escape_the_zone() {
        assert!(validate_record_name("www").is_ok());
        assert!(validate_record_name("_sip._tcp").is_ok());
        assert!(validate_record_name("*.apps").is_ok());
        assert!(validate_record_name("outside.example.").is_err());
        assert!(validate_record_name("../outside").is_err());
        assert!(validate_record_name("bad\nname").is_err());
    }

    #[test]
    fn structured_record_content_is_validated() {
        assert!(validate_record_content("CNAME", "target.example.com.").is_ok());
        assert!(validate_record_content("CNAME", "target example.com").is_err());
        assert!(validate_record_content("SRV", "10 443 target.example.com.").is_ok());
        assert!(validate_record_content("SRV", "10 invalid target").is_err());
        assert!(validate_record_content("CAA", "0 issue \"letsencrypt.org\"").is_ok());
        assert!(validate_record_content("CAA", "0 unknown value").is_err());
    }

    #[test]
    fn test_extract_apex_domain_subdomain() {
        let (apex, label) = extract_apex_domain("panel.example.com");
        assert_eq!(apex, "example.com");
        assert_eq!(label, Some("panel"));
    }

    #[test]
    fn test_extract_apex_domain_apex() {
        let (apex, label) = extract_apex_domain("example.com");
        assert_eq!(apex, "example.com");
        assert_eq!(label, None);
    }

    #[test]
    fn test_extract_apex_domain_deep_subdomain() {
        let (apex, label) = extract_apex_domain("sub.panel.example.com");
        assert_eq!(apex, "example.com");
        assert_eq!(label, Some("sub.panel"));
    }

    #[test]
    fn test_extract_apex_domain_single_label() {
        let (apex, label) = extract_apex_domain("localhost");
        assert_eq!(apex, "localhost");
        assert_eq!(label, None);
    }

    #[test]
    fn test_extract_apex_domain_trailing_dot() {
        let (apex, label) = extract_apex_domain("panel.example.com.");
        assert_eq!(apex, "example.com");
        assert_eq!(label, Some("panel"));
    }

    #[test]
    fn test_extract_apex_domain_apex_trailing_dot() {
        let (apex, label) = extract_apex_domain("example.com.");
        assert_eq!(apex, "example.com");
        assert_eq!(label, None);
    }

    #[test]
    fn test_extract_apex_domain_empty() {
        let (apex, label) = extract_apex_domain("");
        assert_eq!(apex, "");
        assert_eq!(label, None);
    }

    // --- ccTLD / multi-label TLD tests ---

    #[test]
    fn test_extract_apex_domain_com_la() {
        let (apex, label) = extract_apex_domain("example.com.la");
        assert_eq!(apex, "example.com.la");
        assert_eq!(label, None);
    }

    #[test]
    fn test_extract_apex_domain_com_la_subdomain() {
        let (apex, label) = extract_apex_domain("panel.example.com.la");
        assert_eq!(apex, "example.com.la");
        assert_eq!(label, Some("panel"));
    }

    #[test]
    fn test_extract_apex_domain_edu_la() {
        let (apex, label) = extract_apex_domain("www.example.edu.la");
        assert_eq!(apex, "example.edu.la");
        assert_eq!(label, Some("www"));
    }

    #[test]
    fn test_extract_apex_domain_co_uk() {
        let (apex, label) = extract_apex_domain("mail.example.co.uk");
        assert_eq!(apex, "example.co.uk");
        assert_eq!(label, Some("mail"));
    }

    #[test]
    fn test_extract_apex_domain_co_uk_apex() {
        let (apex, label) = extract_apex_domain("example.co.uk");
        assert_eq!(apex, "example.co.uk");
        assert_eq!(label, None);
    }

    #[test]
    fn test_extract_apex_domain_deep_subdomain_cctld() {
        let (apex, label) = extract_apex_domain("a.b.example.com.la");
        assert_eq!(apex, "example.com.la");
        assert_eq!(label, Some("a.b"));
    }

    #[test]
    fn test_extract_apex_domain_regular_tld_unchanged() {
        // .la alone is NOT a multi-label TLD — only .com.la, .edu.la etc.
        let (apex, label) = extract_apex_domain("panel.example.la");
        assert_eq!(apex, "example.la");
        assert_eq!(label, Some("panel"));
    }
}

#[cfg(test)]
mod infrastructure_zone_tests {
    use super::infrastructure_zone_for;

    fn ns(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn panel_host_with_in_bailiwick_nameservers_uses_the_parent() {
        let z = infrastructure_zone_for("panel.example-demo.com", &ns(&["ns1.example-demo.com", "ns2.example-demo.com"]));
        assert_eq!(z, "example-demo.com");
    }

    #[test]
    fn multi_label_public_suffix_is_kept() {
        let z = infrastructure_zone_for("panel.example.edu.la", &ns(&["ns1.example.edu.la"]));
        assert_eq!(z, "example.edu.la");
    }

    #[test]
    fn foreign_nameservers_fall_back_to_stripping_one_label() {
        let z = infrastructure_zone_for("pro.example-hosting.com", &ns(&["jillian.ns.cloudflare.com"]));
        assert_eq!(z, "example-hosting.com");
    }

    #[test]
    fn bare_domain_hostname_is_its_own_zone() {
        assert_eq!(infrastructure_zone_for("example.com", &[]), "example.com");
        assert_eq!(infrastructure_zone_for("Panel.Example.COM.", &[]), "example.com");
    }
}

#[cfg(test)]
mod relative_name_tests {
    use super::relative_to_zone;

    #[test]
    fn full_names_inside_the_zone_become_relative() {
        assert_eq!(relative_to_zone("sub.qa1.example.test", "qa1.example.test"), "sub");
        assert_eq!(relative_to_zone("a.b.QA1.example.test.", "qa1.example.test"), "a.b");
        assert_eq!(relative_to_zone("qa1.example.test", "qa1.example.test"), "@");
        assert_eq!(relative_to_zone("sub", "qa1.example.test"), "sub");
        assert_eq!(relative_to_zone("@", "qa1.example.test"), "@");
        assert_eq!(relative_to_zone("xqa1.example.test", "qa1.example.test"), "xqa1.example.test");
    }
}
