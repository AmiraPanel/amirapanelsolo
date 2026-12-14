//! IP Database / Blocklist management service.
//!
//! Manages IP blocklist sources, downloads and parses IP/CIDR entries from
//! remote feeds, and checks whether a given IP address appears in any active
//! blocklist.  All entries are stored in PostgreSQL and matched using the
//! `inet`/`cidr` containment operator (`>>=`).
//!
//! Enforcement: the entries of all active lists are merged into an nginx
//! `geo` file and every website answers those addresses with 403
//! (`web_guard::apply`; works with or without the ModSecurity module).
//! Private, loopback and other non-public ranges are never loaded, so a list
//! cannot cut the server off from itself or its private network.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sqlx::PgPool;

use crate::error::AppError;
use crate::models::security::{IpBlocklist, IpBlocklistEntry, IpBlocklistRequest, IpCheckResult};

/// Maximum allowed items per page for paginated queries.
const MAX_PER_PAGE: i64 = 200;

/// Largest feed downloaded.
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Most entries kept from one feed.
const MAX_ENTRIES_PER_LIST: usize = 250_000;

/// Most entries in the merged file nginx loads.
const MAX_MERGED_ENTRIES: i64 = 500_000;

/// Longest `category` stored (the column is VARCHAR(50)).
const MAX_CATEGORY_LEN: usize = 50;

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse an IP address or CIDR block, returning it in canonical form with
/// the host bits cleared (`1.2.3.4/24` → `1.2.3.0/24`; a single address
/// stays bare).
pub fn normalize_cidr(s: &str) -> Option<String> {
    let (net, prefix) = parse_cidr(s)?;
    Some(format_cidr(net, prefix))
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 3 => {
            p.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => max,
    };
    if prefix > max {
        return None;
    }
    let net = match addr {
        IpAddr::V4(a) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    };
    Some((net, prefix))
}

fn format_cidr(net: IpAddr, prefix: u8) -> String {
    let full = if net.is_ipv4() { 32 } else { 128 };
    if prefix == full {
        net.to_string()
    } else {
        format!("{net}/{prefix}")
    }
}

/// Ranges a blocklist must never cover: blocking them would cut the server
/// off from itself, its private network or its own reverse proxies.
const RESERVED_V4: [(u32, u8); 9] = [
    (0x0000_0000, 8),  // 0.0.0.0/8
    (0x0A00_0000, 8),  // 10.0.0.0/8
    (0x6440_0000, 10), // 100.64.0.0/10 (CGNAT)
    (0x7F00_0000, 8),  // 127.0.0.0/8
    (0xA9FE_0000, 16), // 169.254.0.0/16
    (0xAC10_0000, 12), // 172.16.0.0/12
    (0xC0A8_0000, 16), // 192.168.0.0/16
    (0xE000_0000, 4),  // 224.0.0.0/4 (multicast)
    (0xF000_0000, 4),  // 240.0.0.0/4 (reserved, broadcast)
];

const RESERVED_V6: [(u128, u8); 5] = [
    (0, 127),               // ::/127 (unspecified, loopback)
    (0xffff_0000_0000, 96), // ::ffff:0:0/96 (IPv4-mapped)
    (0xfc00 << 112, 7),     // fc00::/7 (unique local)
    (0xfe80 << 112, 10),    // fe80::/10 (link local)
    (0xff00 << 112, 8),     // ff00::/8 (multicast)
];

/// `s` in canonical form when it is a public range that may be blocked
/// (not wider than /8 or /16, no reserved range); `None` otherwise.
#[must_use]
pub fn blockable(s: &str) -> Option<String> {
    let (net, prefix) = parse_cidr(s)?;
    is_blockable(net, prefix).then(|| format_cidr(net, prefix))
}

/// Whether `net/prefix` is a public range that may be blocked: not too
/// broad and not overlapping any reserved range.
fn is_blockable(net: IpAddr, prefix: u8) -> bool {
    fn overlaps<T>(a: T, ap: u8, b: T, bp: u8, bits: u32) -> bool
    where
        T: Copy + std::ops::Shr<u32, Output = T> + PartialEq,
    {
        let p = u32::from(ap.min(bp));
        if p == 0 {
            return true;
        }
        (a >> (bits - p)) == (b >> (bits - p))
    }
    match net {
        IpAddr::V4(a) => {
            prefix >= 8
                && !RESERVED_V4
                    .iter()
                    .any(|&(r, rp)| overlaps(u32::from(a), prefix, r, rp, 32))
        }
        IpAddr::V6(a) => {
            prefix >= 16
                && !RESERVED_V6
                    .iter()
                    .any(|&(r, rp)| overlaps(u128::from(a), prefix, r, rp, 128))
        }
    }
}

/// Result of parsing a downloaded list.
#[derive(Debug, Default)]
pub struct ParsedList {
    /// Distinct blockable networks with the line's comment as category.
    pub entries: Vec<(String, Option<String>)>,
    /// Lines that were not an address, or covered a private/reserved range.
    pub skipped: usize,
    /// The list had more than `MAX_ENTRIES_PER_LIST` entries.
    pub truncated: bool,
}

/// Parse a blocklist feed: one address or CIDR per line. `#` starts a
/// comment; `;` starts a comment too (Spamhaus DROP: `1.2.3.0/24 ; SBL123`)
/// and that comment becomes the entry's category. Only the first field of a
/// line counts (`1.2.3.4 <TAB> extra`). Lines that do not parse are counted
/// in `skipped` instead of failing the whole list.
pub fn parse_list(body: &str) -> ParsedList {
    let mut out = ParsedList::default();
    let mut seen = HashSet::new();
    for raw in body.lines() {
        let line = raw.split('#').next().unwrap_or("");
        let (line, comment) = match line.split_once(';') {
            Some((l, c)) => (l, Some(c.trim())),
            None => (line, None),
        };
        let Some(token) = line.split_whitespace().next() else {
            continue;
        };
        let Some((net, prefix)) = parse_cidr(token) else {
            out.skipped += 1;
            continue;
        };
        if !is_blockable(net, prefix) {
            out.skipped += 1;
            continue;
        }
        if out.entries.len() >= MAX_ENTRIES_PER_LIST {
            out.truncated = true;
            out.skipped += 1;
            continue;
        }
        let cidr = format_cidr(net, prefix);
        if seen.insert(cidr.clone()) {
            let category = comment
                .filter(|c| !c.is_empty())
                .map(|c| c.chars().take(MAX_CATEGORY_LEN).collect());
            out.entries.push((cidr, category));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Blocklist refresh
// ---------------------------------------------------------------------------

/// Outcome of a refresh.
#[derive(Debug, Clone, Copy)]
pub struct RefreshOutcome {
    /// Entries stored for the list.
    pub entries: i32,
    /// Lines left out (not an address, or a private/reserved range).
    pub skipped: usize,
}

/// A blocklist feed downloaded and parsed, not stored yet.
#[derive(Debug)]
pub struct Downloaded {
    pub name: String,
    pub parsed: ParsedList,
}

/// Download a blocklist from its `source_url` and parse its IPs/CIDRs.
/// Nothing is stored: [`store_entries`] does that once the caller has
/// checked the new set (`web_guard::refresh_feed`).
pub async fn download_feed(db: &PgPool, blocklist_id: i64) -> Result<Downloaded, AppError> {
    // Fetch the blocklist metadata.
    let blocklist = sqlx::query_as::<_, IpBlocklist>(
        r#"
        SELECT id, name, source_url, is_active, entries_count,
               last_updated, update_frequency_hours, created_at
        FROM ip_blocklists
        WHERE id = $1
        "#,
    )
    .bind(blocklist_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Download the feed. A failed download keeps the previous entries. No
    // redirect or DNS answer may lead it to an internal address.
    let client = crate::services::net_guard::admin_url_client(&blocklist.source_url, std::time::Duration::from_secs(120))
        .await
        .map_err(AppError::Validation)?;
    let response = client
        .get(&blocklist.source_url)
        .send()
        .await
        .map_err(|e| {
            AppError::BadRequest(format!(
                "could not download blocklist '{}': {e}",
                blocklist.name
            ))
        })?;
    if !response.status().is_success() {
        return Err(AppError::BadRequest(format!(
            "could not download blocklist '{}': the server answered {}",
            blocklist.name,
            response.status()
        )));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY_BYTES as u64)
    {
        return Err(AppError::BadRequest(format!(
            "blocklist '{}' is larger than {} MB",
            blocklist.name,
            MAX_BODY_BYTES / (1024 * 1024)
        )));
    }
    let body = response.bytes().await.map_err(|e| {
        AppError::BadRequest(format!(
            "could not read blocklist '{}': {e}",
            blocklist.name
        ))
    })?;
    if body.len() > MAX_BODY_BYTES {
        return Err(AppError::BadRequest(format!(
            "blocklist '{}' is larger than {} MB",
            blocklist.name,
            MAX_BODY_BYTES / (1024 * 1024)
        )));
    }
    let parsed = parse_list(&String::from_utf8_lossy(&body));
    if parsed.entries.is_empty() && parsed.skipped > 0 {
        return Err(AppError::BadRequest(format!(
            "blocklist '{}' contains no usable addresses ({} lines skipped); is the URL a plain IP/CIDR list?",
            blocklist.name, parsed.skipped
        )));
    }
    if parsed.truncated {
        tracing::warn!(
            blocklist_id,
            name = blocklist.name,
            max = MAX_ENTRIES_PER_LIST,
            "blocklist truncated"
        );
    }

    Ok(Downloaded { name: blocklist.name, parsed })
}

/// Replace all entries of a blocklist with `entries` (one transaction) and
/// stamp it updated. The caller has checked the set and holds the change
/// lock (`web_guard::refresh_feed`).
pub async fn store_entries(db: &PgPool, blocklist_id: i64, name: &str, parsed: ParsedList) -> Result<RefreshOutcome, AppError> {
    let count = i32::try_from(parsed.entries.len()).unwrap_or(i32::MAX);
    let skipped = parsed.skipped;
    let (cidrs, categories): (Vec<String>, Vec<Option<String>>) =
        parsed.entries.into_iter().unzip();

    // Replace all entries in a single transaction.
    let mut tx = db.begin().await?;

    sqlx::query("DELETE FROM ip_blocklist_entries WHERE blocklist_id = $1")
        .bind(blocklist_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO ip_blocklist_entries (blocklist_id, ip_cidr, category)
        SELECT $1, e.cidr::cidr, e.category
        FROM unnest($2::text[], $3::text[]) AS e(cidr, category)
        "#,
    )
    .bind(blocklist_id)
    .bind(&cidrs)
    .bind(&categories)
    .execute(&mut *tx)
    .await?;

    // Update metadata on the blocklist row.
    sqlx::query(
        r#"
        UPDATE ip_blocklists
        SET entries_count = $1, last_updated = NOW()
        WHERE id = $2
        "#,
    )
    .bind(count)
    .bind(blocklist_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    tracing::info!(blocklist_id, name, count, skipped, "refreshed IP blocklist");

    Ok(RefreshOutcome { entries: count, skipped })
}

// ---------------------------------------------------------------------------
// Merged list
// ---------------------------------------------------------------------------

/// Distinct entries of all active lists, for the nginx `geo` file.
pub async fn merged_cidrs(db: &PgPool) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT e.ip_cidr::TEXT
        FROM ip_blocklist_entries e
        JOIN ip_blocklists bl ON bl.id = e.blocklist_id
        WHERE bl.is_active = TRUE
        ORDER BY 1
        LIMIT $1
        "#,
    )
    .bind(MAX_MERGED_ENTRIES)
    .fetch_all(db)
    .await?;
    // `cidr::TEXT` always carries the prefix (`1.2.3.4/32`); nginx takes it,
    // the bare form is just shorter.
    Ok(rows
        .into_iter()
        .map(|(c,)| normalize_cidr(&c).unwrap_or(c))
        .collect())
}

// ---------------------------------------------------------------------------
// IP check
// ---------------------------------------------------------------------------

/// Check whether an IP address is present in any active blocklist.
///
/// Uses the PostgreSQL `>>=` operator (CIDR contains) against the
/// `ip_blocklist_entries` table, returning the names of all matching lists.
pub async fn check_ip(db: &PgPool, ip: &str) -> Result<IpCheckResult, AppError> {
    let ip = ip.trim();
    if ip.parse::<IpAddr>().is_err() {
        return Err(AppError::Validation(format!("'{ip}' is not an IP address")));
    }

    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT bl.name
        FROM ip_blocklist_entries e
        JOIN ip_blocklists bl ON bl.id = e.blocklist_id
        WHERE e.ip_cidr >>= $1::inet
          AND bl.is_active = TRUE
        ORDER BY bl.name
        "#,
    )
    .bind(ip)
    .fetch_all(db)
    .await?;

    let matching_lists: Vec<String> = rows.into_iter().map(|(name,)| name).collect();

    Ok(IpCheckResult {
        ip: ip.to_owned(),
        is_blocked: !matching_lists.is_empty(),
        matching_lists,
    })
}

// ---------------------------------------------------------------------------
// Blocklist CRUD
// ---------------------------------------------------------------------------

fn validate_request(req: &IpBlocklistRequest) -> Result<(), AppError> {
    if req.name.trim().is_empty() {
        return Err(AppError::Validation(
            "blocklist name cannot be empty".to_owned(),
        ));
    }
    let url = req.source_url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(AppError::Validation(
            "source URL must be an http:// or https:// address".to_owned(),
        ));
    }
    if !(1..=8760).contains(&req.update_frequency_hours) {
        return Err(AppError::Validation(
            "update frequency must be between 1 and 8760 hours".to_owned(),
        ));
    }
    Ok(())
}

/// List all IP blocklist sources.
pub async fn list_blocklists(db: &PgPool) -> Result<Vec<IpBlocklist>, AppError> {
    let rows = sqlx::query_as::<_, IpBlocklist>(
        r#"
        SELECT id, name, source_url, is_active, entries_count,
               last_updated, update_frequency_hours, created_at
        FROM ip_blocklists
        ORDER BY name
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(rows)
}

/// One IP blocklist source.
pub async fn get_blocklist(db: &PgPool, id: i64) -> Result<IpBlocklist, AppError> {
    sqlx::query_as::<_, IpBlocklist>(
        "SELECT id, name, source_url, is_active, entries_count, last_updated, update_frequency_hours, created_at \
         FROM ip_blocklists WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Create a new IP blocklist source.
pub async fn create_blocklist(
    db: &PgPool,
    req: IpBlocklistRequest,
) -> Result<IpBlocklist, AppError> {
    validate_request(&req)?;

    let row = sqlx::query_as::<_, IpBlocklist>(
        r#"
        INSERT INTO ip_blocklists (name, source_url, update_frequency_hours, is_active)
        VALUES ($1, $2, $3, COALESCE($4, TRUE))
        RETURNING id, name, source_url, is_active, entries_count,
                  last_updated, update_frequency_hours, created_at
        "#,
    )
    .bind(req.name.trim())
    .bind(req.source_url.trim())
    .bind(req.update_frequency_hours)
    .bind(req.is_active)
    .fetch_one(db)
    .await?;

    Ok(row)
}

/// Update an existing IP blocklist source. `is_active` is kept when the
/// request leaves it out.
pub async fn update_blocklist(
    db: &PgPool,
    id: i64,
    req: IpBlocklistRequest,
) -> Result<IpBlocklist, AppError> {
    validate_request(&req)?;

    let row = sqlx::query_as::<_, IpBlocklist>(
        r#"
        UPDATE ip_blocklists
        SET name = $1, source_url = $2, update_frequency_hours = $3,
            is_active = COALESCE($4, is_active)
        WHERE id = $5
        RETURNING id, name, source_url, is_active, entries_count,
                  last_updated, update_frequency_hours, created_at
        "#,
    )
    .bind(req.name.trim())
    .bind(req.source_url.trim())
    .bind(req.update_frequency_hours)
    .bind(req.is_active)
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(row)
}

/// Turn a blocklist on or off (its entries stay stored).
pub async fn set_active(db: &PgPool, id: i64, active: bool) -> Result<IpBlocklist, AppError> {
    sqlx::query_as::<_, IpBlocklist>(
        r#"
        UPDATE ip_blocklists SET is_active = $1 WHERE id = $2
        RETURNING id, name, source_url, is_active, entries_count,
                  last_updated, update_frequency_hours, created_at
        "#,
    )
    .bind(active)
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Delete an IP blocklist and all its entries.
pub async fn delete_blocklist(db: &PgPool, id: i64) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM ip_blocklists WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Blocklist entries (paginated)
// ---------------------------------------------------------------------------

/// List entries for a specific blocklist with pagination.
///
/// Returns the entries and the total count.
pub async fn list_entries(
    db: &PgPool,
    blocklist_id: i64,
    page: i64,
    per_page: i64,
) -> Result<(Vec<IpBlocklistEntry>, i64), AppError> {
    let page = page.max(1);
    let per_page = per_page.clamp(1, MAX_PER_PAGE);
    let offset = (page - 1) * per_page;

    let total: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM ip_blocklist_entries WHERE blocklist_id = $1")
            .bind(blocklist_id)
            .fetch_one(db)
            .await?;

    let entries = sqlx::query_as::<_, IpBlocklistEntry>(
        r#"
        SELECT id, blocklist_id, ip_cidr::TEXT as ip_cidr, category
        FROM ip_blocklist_entries
        WHERE blocklist_id = $1
        ORDER BY id
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(blocklist_id)
    .bind(per_page)
    .bind(offset)
    .fetch_all(db)
    .await?;

    Ok((entries, total.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spamhaus_drop_comments_and_junk() {
        let body = "; Spamhaus DROP List 2026/10/08\n\
                    ; Last-Modified: Wed, 08 Oct 2026\n\
                    1.10.16.0/20 ; SBL256894\n\
                    2.56.192.0/22 ; SBL459831\n\
                    \n\
                    # a comment\n\
                    198.51.100.7   # trailing comment\n\
                    203.0.113.0/24\textra column\n\
                    not-an-ip\n\
                    1.2.3.4/33\n\
                    5.6.7.8/24\n\
                    1.10.16.0/20 ; duplicate\n";
        let parsed = parse_list(body);
        let cidrs: Vec<&str> = parsed.entries.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(
            cidrs,
            [
                "1.10.16.0/20",
                "2.56.192.0/22",
                "198.51.100.7",
                "203.0.113.0/24",
                "5.6.7.0/24"
            ]
        );
        assert_eq!(parsed.entries[0].1.as_deref(), Some("SBL256894"));
        assert_eq!(parsed.entries[2].1, None);
        assert_eq!(parsed.skipped, 2, "not-an-ip and /33");
        assert!(!parsed.truncated);
    }

    #[test]
    fn never_loads_private_or_overly_broad_ranges() {
        let body = "10.0.0.0/8\n192.168.20.0/24\n127.0.0.1\n172.20.1.1\n100.64.0.0/10\n\
                    169.254.1.1\n0.0.0.0/0\n64.0.0.0/2\n224.0.0.1\n255.255.255.255\n\
                    ::1\n::\nfe80::1\nfd00::/8\nff02::1\n::ffff:1.2.3.4\n2000::/3\n\
                    8.8.8.8\n2001:db8::/32\n";
        let parsed = parse_list(body);
        let cidrs: Vec<&str> = parsed.entries.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(cidrs, ["8.8.8.8", "2001:db8::/32"]);
        assert_eq!(parsed.skipped, 17);
    }

    #[test]
    fn normalises_addresses() {
        assert_eq!(normalize_cidr("1.2.3.4/24").as_deref(), Some("1.2.3.0/24"));
        assert_eq!(normalize_cidr("1.2.3.4/32").as_deref(), Some("1.2.3.4"));
        assert_eq!(
            normalize_cidr(" 2001:db8::1/48 ").as_deref(),
            Some("2001:db8::/48")
        );
        assert_eq!(normalize_cidr("1.2.3.4/").as_deref(), None);
        assert_eq!(normalize_cidr("1.2.3.4/+8").as_deref(), None);
        assert_eq!(normalize_cidr("::1/129").as_deref(), None);
    }
}
