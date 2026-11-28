//! URL redirect management service.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::redirect::{CreateRedirectRequest, UpdateRedirectRequest, UrlRedirect};
use crate::services::{nginx_includes, web_rules};

/// List redirects for a domain.
pub async fn list_redirects(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<UrlRedirect>, AppError> {
    let redirects = sqlx::query_as::<_, UrlRedirect>(
        "SELECT * FROM url_redirects WHERE domain_id = $1 AND account_id = $2 ORDER BY source_path",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(redirects)
}

/// Get a redirect by ID.
pub async fn get_redirect(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<UrlRedirect, AppError> {
    sqlx::query_as::<_, UrlRedirect>(
        "SELECT * FROM url_redirects WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// What a redirect covers: [`UrlRedirect::scope`].
pub const SCOPES: [&str; 5] = ["path", "folder", "site", "www_to_apex", "apex_to_www"];

/// A request, checked and in the form the table keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Planned {
    source_path: String,
    destination_url: String,
    scope: &'static str,
    keep_query: bool,
    is_regex: bool,
}

const ONLY_ON_VARIANT: &str = "Redirects of a folder, of the whole site and between www and the bare domain, and keeping the query string, need the MiraServe variant. On Nginx use an exact path or a regular expression.";

/// Check a redirect and bring it into the stored form.
///
/// `path` rows are what the Nginx product has always written. The other
/// scopes exist on the MiraServe variant only:
///
/// | scope | stored source | destination |
/// |---|---|---|
/// | `folder` | `/old/*` | a path or URL; the rest of the request path is added |
/// | `site` | `/*` | `https://other-host[/base]`; the request path is added |
/// | `www_to_apex` | `@www` | `https://<domain>` (set here) |
/// | `apex_to_www` | `@apex` | `https://www.<domain>` (set here) |
/// MiraServe's limit for a redirect or rewrite target, in bytes (E306 / E308).
const MAX_MIRASERVE_TARGET_BYTES: usize = 2048;

fn plan(domain: &str, scope: Option<&str>, source: &str, destination: &str, is_regex: bool, keep_query: Option<bool>, on_variant: bool) -> Result<Planned, AppError> {
    let scope: &'static str = match scope.map(str::trim).filter(|s| !s.is_empty()) {
        None => "path",
        Some(s) => *SCOPES.iter().find(|k| **k == s).ok_or_else(|| AppError::Validation(format!("Unknown redirect scope '{s}' (use path, folder, site, www_to_apex or apex_to_www)")))?,
    };
    if !on_variant {
        if scope != "path" || keep_query == Some(true) {
            return Err(AppError::Validation(ONLY_ON_VARIANT.to_owned()));
        }
        return Ok(Planned {
            source_path: web_rules::normalize_redirect_source(source, is_regex)?,
            destination_url: web_rules::normalize_redirect_destination(destination)?,
            scope,
            keep_query: false,
            is_regex,
        });
    }
    // MiraServe (17ec17b) takes a target of at most 2048 bytes, counted
    // with what the panel adds to the destination: `?{query}` for a page,
    // `/{rest}?{query}` for a folder, `{uri}` for a whole site. Said here,
    // before anything is stored, and not by the web server's check.
    let added = match scope {
        "folder" => "/{rest}?{query}".len(),
        "site" => "{uri}".len(),
        "path" if !is_regex => "?{query}".len(),
        _ => 0,
    };
    let length = destination.trim().len() + added;
    if length > MAX_MIRASERVE_TARGET_BYTES {
        return Err(AppError::Validation(format!(
            "The destination is too long: {length} bytes with the {added} the panel adds for the path and the query; the web server takes {MAX_MIRASERVE_TARGET_BYTES}"
        )));
    }
    if is_regex {
        // A regular expression is a rewrite rule that redirects (MiraServe
        // c5628d1). Only for a redirect of paths; `$1`..`$9` in the target.
        if scope != "path" {
            return Err(AppError::Validation("A regular expression is its own kind of redirect: choose 'one page' with the pattern, not a folder, site or www redirect".to_owned()));
        }
        let source_path = web_rules::normalize_redirect_source(source, true)?;
        return Ok(Planned {
            source_path,
            destination_url: web_rules::normalize_redirect_destination(destination)?,
            scope,
            keep_query: keep_query.unwrap_or(true),
            is_regex: true,
        });
    }
    let no_query = |dest: &str, what: &str| -> Result<(), AppError> {
        if dest.contains('?') { Err(AppError::Validation(format!("{what}: the destination must not hold a '?' (the visitor's path is added to it)"))) } else { Ok(()) }
    };
    match scope {
        "path" => {
            let source_path = web_rules::normalize_redirect_source(source, is_regex)?;
            let destination_url = web_rules::normalize_redirect_destination(destination)?;
            Ok(Planned { source_path, destination_url, scope, keep_query: keep_query.unwrap_or(true), is_regex })
        }
        "folder" => {
            // "/old", "/old/" and "/old/*" all mean the folder /old.
            let folder = source.trim();
            let folder = folder.strip_suffix("/*").unwrap_or(folder).trim_end_matches('/');
            if folder.is_empty() {
                return Err(AppError::Validation("A folder redirect needs a folder (for example /old). To redirect every path use the whole-site redirect.".to_owned()));
            }
            let folder = web_rules::normalize_redirect_source(folder, false)?;
            let destination_url = web_rules::normalize_redirect_destination(destination)?;
            no_query(&destination_url, "Folder redirect")?;
            let destination_url = destination_url.trim_end_matches('/').to_owned();
            if destination_url.is_empty() {
                // "/" as destination: /old/a/b → /a/b. MiraServe refuses a
                // target that starts with the visitor's path ("/{rest}").
                return Err(AppError::Validation("Folder redirect: the destination needs a folder or a host (for example /new or https://new.example.com), not just /".to_owned()));
            }
            Ok(Planned { source_path: format!("{folder}/*"), destination_url, scope, keep_query: keep_query.unwrap_or(true), is_regex: false })
        }
        "site" => {
            let destination_url = web_rules::normalize_redirect_destination(destination)?;
            no_query(&destination_url, "Whole-site redirect")?;
            let host = url::Url::parse(&destination_url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase));
            let Some(host) = host else {
                return Err(AppError::Validation("Whole-site redirect: the destination must be a full address on another host (https://new.example.com)".to_owned()));
            };
            if host == domain || host == format!("www.{domain}") {
                return Err(AppError::Validation(format!("Whole-site redirect: {host} is this site — it would redirect to itself. For www use the www option.")));
            }
            Ok(Planned { source_path: "/*".to_owned(), destination_url: destination_url.trim_end_matches('/').to_owned(), scope, keep_query: keep_query.unwrap_or(true), is_regex: false })
        }
        "www_to_apex" => Ok(Planned { source_path: "@www".to_owned(), destination_url: format!("https://{domain}"), scope, keep_query: keep_query.unwrap_or(true), is_regex: false }),
        _ => Ok(Planned { source_path: "@apex".to_owned(), destination_url: format!("https://www.{domain}"), scope, keep_query: keep_query.unwrap_or(true), is_regex: false }),
    }
}

async fn domain_name(db: &PgPool, domain_id: Uuid, account_id: Uuid) -> Result<String, AppError> {
    sqlx::query_scalar::<_, String>("SELECT domain FROM domains WHERE id = $1 AND account_id = $2")
        .bind(domain_id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Only one of the two www directions per site.
async fn other_www_redirect(db: &PgPool, domain_id: Uuid, except: Option<Uuid>) -> Result<bool, AppError> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM url_redirects WHERE domain_id = $1 AND source_path IN ('@www', '@apex') AND ($2::uuid IS NULL OR id <> $2)")
        .bind(domain_id)
        .bind(except)
        .fetch_one(db)
        .await?;
    Ok(n > 0)
}

fn unique_error(e: sqlx::Error) -> AppError {
    match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("idx_url_redirects_unique") => AppError::Conflict("A redirect for this source path already exists".to_owned()),
        _ => AppError::Database(e),
    }
}

/// Create a redirect.
pub async fn create_redirect(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    req: &CreateRedirectRequest,
) -> Result<UrlRedirect, AppError> {
    if req.redirect_type != 301 && req.redirect_type != 302 {
        return Err(AppError::Validation(
            "Redirect type must be 301 or 302".to_owned(),
        ));
    }
    let on_variant = crate::services::webserver::is_miraserve();
    let needs_name = on_variant && req.scope.as_deref().is_some_and(|s| s != "path");
    let domain = if needs_name { domain_name(db, domain_id, account_id).await? } else { String::new() };
    let planned = plan(&domain, req.scope.as_deref(), &req.source_path, &req.destination_url, req.is_regex, req.keep_query, on_variant)?;
    if planned.scope.contains("www") && other_www_redirect(db, domain_id, None).await? {
        return Err(AppError::Conflict("This site already has a www redirect. Delete it first to change the direction.".to_owned()));
    }

    let redirect = sqlx::query_as::<_, UrlRedirect>(
        r#"INSERT INTO url_redirects (account_id, domain_id, source_path, destination_url, redirect_type, is_regex)
           SELECT $1, $2, $3, $4, $5, $6
           FROM domains WHERE id = $2 AND account_id = $1
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(&planned.source_path)
    .bind(&planned.destination_url)
    .bind(req.redirect_type)
    .bind(planned.is_regex)
    .fetch_optional(db)
    .await
    .map_err(unique_error)?
    .ok_or(AppError::NotFound)?;

    // The two newer columns are only written when they differ from their
    // defaults: the Nginx product never needs them (nor their migration).
    if planned.scope == "path" && !planned.keep_query {
        return Ok(redirect);
    }
    match sqlx::query_as::<_, UrlRedirect>("UPDATE url_redirects SET scope = $1, keep_query = $2 WHERE id = $3 RETURNING *")
        .bind(planned.scope)
        .bind(planned.keep_query)
        .bind(redirect.id)
        .fetch_one(db)
        .await
    {
        Ok(saved) => Ok(saved),
        Err(e) => {
            let _ = sqlx::query("DELETE FROM url_redirects WHERE id = $1").bind(redirect.id).execute(db).await;
            Err(AppError::Internal(format!("could not store the redirect's scope (is migration 20261122000000_url_redirect_scope applied?): {e}")))
        }
    }
}

/// Update a redirect.
pub async fn update_redirect(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
    req: &UpdateRedirectRequest,
) -> Result<UrlRedirect, AppError> {
    let existing = get_redirect(db, id, domain_id, account_id).await?;
    let redirect_type = req.redirect_type.unwrap_or(existing.redirect_type);
    let is_regex = req.is_regex.unwrap_or(existing.is_regex);
    if !matches!(redirect_type, 301 | 302) {
        return Err(AppError::Validation(
            "Redirect type must be 301 or 302".to_owned(),
        ));
    }
    if req.scope.as_deref().is_some_and(|s| !s.trim().is_empty() && s != existing.scope()) {
        return Err(AppError::Validation("The scope of a redirect cannot be changed: delete it and add a new one".to_owned()));
    }
    let on_variant = crate::services::webserver::is_miraserve();
    let is_active = req.is_active.unwrap_or(existing.is_active);

    // A row of a newer scope on Nginx (after a switch back): it is not
    // applied there; only switching it on or off is possible.
    if !on_variant && existing.scope() != "path" {
        if req.source_path.is_some() || req.destination_url.is_some() || req.keep_query.is_some() {
            return Err(AppError::Validation(ONLY_ON_VARIANT.to_owned()));
        }
        return sqlx::query_as::<_, UrlRedirect>("UPDATE url_redirects SET redirect_type = $1, is_active = $2, updated_at = NOW() WHERE id = $3 AND domain_id = $4 AND account_id = $5 RETURNING *")
            .bind(redirect_type)
            .bind(is_active)
            .bind(id)
            .bind(domain_id)
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound);
    }

    let domain = if existing.scope() == "path" { String::new() } else { domain_name(db, domain_id, account_id).await? };
    let planned = plan(
        &domain,
        Some(existing.scope()),
        req.source_path.as_deref().unwrap_or(&existing.source_path),
        req.destination_url.as_deref().unwrap_or(&existing.destination_url),
        is_regex,
        // Not sent: what the row has. On Nginx the column is never set.
        if on_variant { Some(req.keep_query.unwrap_or(existing.keep_query)) } else { req.keep_query },
        on_variant,
    )?;

    let redirect = sqlx::query_as::<_, UrlRedirect>(
        r#"UPDATE url_redirects
           SET source_path = $1, destination_url = $2, redirect_type = $3,
               is_regex = $4, is_active = $5, updated_at = NOW()
           WHERE id = $6 AND domain_id = $7 AND account_id = $8
           RETURNING *"#,
    )
    .bind(&planned.source_path)
    .bind(&planned.destination_url)
    .bind(redirect_type)
    .bind(planned.is_regex)
    .bind(is_active)
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await
    .map_err(unique_error)?
    .ok_or(AppError::NotFound)?;

    if planned.keep_query == existing.keep_query {
        return Ok(redirect);
    }
    sqlx::query_as::<_, UrlRedirect>("UPDATE url_redirects SET keep_query = $1 WHERE id = $2 RETURNING *")
        .bind(planned.keep_query)
        .bind(id)
        .fetch_one(db)
        .await
        .map_err(|e| AppError::Internal(format!("could not store 'keep the query string' (is migration 20261122000000_url_redirect_scope applied?): {e}")))
}

/// Delete a redirect.
pub async fn delete_redirect(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<(), AppError> {
    let result = sqlx::query(
        "DELETE FROM url_redirects WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .execute(db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// What the active rows of a site become on MiraServe: its routes
/// (pattern, target, status) and the www redirect, if any.
///
/// The query string: `{uri}` carries path and query; for an exact path or a
/// folder it is `?{query}` — or `&{query}` when the destination has a query
/// of its own. Since MiraServe e6ea3d1 both vanish with their separator when
/// the request has no query, so keeping the query is the default everywhere.
#[allow(clippy::type_complexity)]
fn miraserve_rules(rows: &[UrlRedirect]) -> Result<(Vec<(String, String, u16)>, Option<(bool, u16, bool)>, Vec<amira_miraserve::RewriteRule>), AppError> {
    let mut routes = Vec::new();
    let mut www = None;
    let mut regex = Vec::new();
    for r in rows {
        if !matches!(r.redirect_type, 301 | 302) {
            return Err(AppError::Validation("Stored redirect type is invalid".to_owned()));
        }
        let status = r.redirect_type as u16;
        if r.is_regex {
            // A rewrite rule that redirects. The pattern is searched in the
            // path, as Nginx's `rewrite` does; MiraServe checks it when the
            // site block is checked (E308 names a pattern it does not take).
            let mut rule = amira_miraserve::RewriteRule::new(
                &web_rules::normalize_redirect_source(&r.source_path, true)?,
                amira_miraserve::RewriteAction::Redirect { target: web_rules::normalize_redirect_destination(&r.destination_url)?, status },
            );
            rule.keep_query = r.keep_query;
            regex.push(rule);
            continue;
        }
        let query = match (r.keep_query, r.destination_url.contains('?')) {
            (false, _) => "",
            (true, false) => "?{query}",
            (true, true) => "&{query}",
        };
        match r.scope() {
            "folder" => {
                let folder = r.source_path.strip_suffix("/*").unwrap_or(&r.source_path);
                let folder = web_rules::normalize_redirect_source(folder, false)?;
                let dest = web_rules::normalize_redirect_destination(&r.destination_url)?;
                routes.push((format!("{folder}/*"), format!("{}/{{rest}}{query}", dest.trim_end_matches('/')), status));
            }
            "site" => {
                let dest = web_rules::normalize_redirect_destination(&r.destination_url)?;
                let tail = if r.keep_query { "{uri}" } else { "{path}" };
                routes.push(("/*".to_owned(), format!("{}{tail}", dest.trim_end_matches('/')), status));
            }
            "www_to_apex" => www = Some((false, status, r.keep_query)),
            "apex_to_www" => www = Some((true, status, r.keep_query)),
            _ => {
                let source = web_rules::normalize_redirect_source(&r.source_path, false)?;
                let dest = web_rules::normalize_redirect_destination(&r.destination_url)?;
                routes.push((source, format!("{dest}{query}"), status));
            }
        }
    }
    Ok((routes, www, regex))
}

/// Sync all active redirects for a domain into an Nginx include snippet
/// (MiraServe variant: into the site's record).
pub async fn sync_redirects(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
    domain_name: &str,
) -> Result<(), AppError> {
    let redirects = sqlx::query_as::<_, UrlRedirect>(
        "SELECT * FROM url_redirects WHERE domain_id = $1 AND account_id = $2 AND is_active = TRUE ORDER BY source_path",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;

    if crate::services::webserver::is_miraserve() {
        let (routes, www, regex) = miraserve_rules(&redirects)?;
        return crate::services::webserver::miraserve::set_redirect_rules(domain_name, routes, www, regex).await;
    }

    match nginx_redirects(redirects)? {
        None => nginx_includes::remove_include(paths, domain_name, "redirects").await,
        Some((redirects_vec, scoped)) => nginx_includes::write_redirects_scoped(paths, domain_name, &redirects_vec, &scoped).await,
    }
}

/// What Nginx's `redirects.conf` is made from, for the active rows of a
/// domain; `None`: no file. (Also what the switch's check renders to
/// compare: webserver::foreign.)
pub fn nginx_redirects(redirects: Vec<UrlRedirect>) -> Result<Option<(Vec<(String, String, u16, bool)>, Vec<nginx_includes::ScopedRedirect>)>, AppError> {
    // Exact paths and regular expressions; and the rows of another scope
    // (a folder, the whole site, www) that were made on the MiraServe
    // variant before a switch back: Nginx serves them as well.
    // A page redirect that keeps the visitor's query string (a row made on
    // the variant) is written with `rewrite`, which carries it.
    let (redirects, scoped_rows): (Vec<UrlRedirect>, Vec<UrlRedirect>) = redirects.into_iter().partition(|r| r.scope() == "path" && !r.keep_query);
    let scoped = nginx_scoped(&scoped_rows)?;

    if redirects.is_empty() && scoped.is_empty() {
        return Ok(None);
    }

    let redirects_vec: Vec<(String, String, u16, bool)> = redirects
        .iter()
        .map(|r| -> Result<_, AppError> {
            if !matches!(r.redirect_type, 301 | 302) {
                return Err(AppError::Validation(
                    "Stored redirect type is invalid".to_owned(),
                ));
            }
            Ok((
                web_rules::normalize_redirect_source(&r.source_path, r.is_regex)?,
                web_rules::normalize_redirect_destination(&r.destination_url)?,
                r.redirect_type as u16,
                r.is_regex,
            ))
        })
        .collect::<Result<_, _>>()?;
    Ok(Some((redirects_vec, scoped)))
}

/// The rows of scope folder / site / www in the form the Nginx writer takes.
fn nginx_scoped(rows: &[UrlRedirect]) -> Result<Vec<nginx_includes::ScopedRedirect>, AppError> {
    use nginx_includes::{ScopedKind, ScopedRedirect};
    rows.iter()
        .map(|r| {
            if !matches!(r.redirect_type, 301 | 302) {
                return Err(AppError::Validation("Stored redirect type is invalid".to_owned()));
            }
            let kind = match r.scope() {
                "folder" => ScopedKind::Folder { folder: r.source_path.strip_suffix("/*").unwrap_or(&r.source_path).to_owned(), destination: r.destination_url.clone() },
                "site" => ScopedKind::Site { destination: r.destination_url.clone() },
                "www_to_apex" => ScopedKind::Www { to_www: false },
                "apex_to_www" => ScopedKind::Www { to_www: true },
                "path" => ScopedKind::Page { source: r.source_path.clone(), destination: r.destination_url.clone(), regex: r.is_regex },
                other => return Err(AppError::Validation(format!("Stored redirect scope '{other}' is unknown"))),
            };
            Ok(ScopedRedirect { kind, code: r.redirect_type as u16, keep_query: r.keep_query })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(scope: Option<&str>, source: &str, dest: &str, keep: Option<bool>) -> Result<Planned, AppError> {
        plan("example.com", scope, source, dest, false, keep, true)
    }

    fn row(scope: &str, source: &str, dest: &str, keep_query: bool, code: i32) -> UrlRedirect {
        UrlRedirect {
            id: Uuid::nil(),
            account_id: Uuid::nil(),
            domain_id: Uuid::nil(),
            source_path: source.to_owned(),
            destination_url: dest.to_owned(),
            redirect_type: code,
            is_regex: false,
            is_active: true,
            scope: scope.to_owned(),
            keep_query,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn nginx_takes_exact_paths_only_and_is_unchanged() {
        let plain = plan("example.com", None, "old-page", "https://new.example/x", false, None, false).unwrap();
        assert_eq!((plain.source_path.as_str(), plain.scope, plain.keep_query), ("/old-page", "path", false));
        assert!(plan("example.com", None, "^/a/(.*)$", "/b/$1", true, None, false).is_ok(), "regular expressions stay an Nginx feature");
        for scope in ["folder", "site", "www_to_apex", "apex_to_www"] {
            let e = plan("example.com", Some(scope), "/old", "https://new.example", false, None, false).unwrap_err();
            assert!(matches!(&e, AppError::Validation(m) if m.contains("MiraServe variant")), "{scope}: {e}");
        }
        assert!(plan("example.com", None, "/old", "/new", false, Some(true), false).is_err(), "keep_query is refused on Nginx, not silently dropped");
        assert!(plan("example.com", None, "/old", "/new", false, Some(false), false).is_ok());
    }

    #[test]
    fn scopes_are_stored_in_one_form_each() {
        // A folder, however it is typed.
        for typed in ["/old", "/old/", "/old/*", "old"] {
            let f = p(Some("folder"), typed, "/new/", None).unwrap();
            assert_eq!((f.source_path.as_str(), f.destination_url.as_str(), f.keep_query), ("/old/*", "/new", true), "{typed}");
        }
        assert!(p(Some("folder"), "/", "/new", None).is_err(), "the root folder is the whole site");
        assert!(p(Some("folder"), "/*", "/new", None).is_err());
        assert!(p(Some("folder"), "/old", "/", None).is_err(), "'/{{rest}}' is refused by MiraServe");
        assert!(p(Some("folder"), "/old", "/new?x=1", None).is_err());
        assert!(p(Some("folder"), "/old/../etc", "/new", None).is_err());

        let s = p(Some("site"), "ignored", "https://new.example.com/", None).unwrap();
        assert_eq!((s.source_path.as_str(), s.destination_url.as_str(), s.keep_query), ("/*", "https://new.example.com", true));
        assert!(p(Some("site"), "", "/just-a-path", None).is_err(), "a whole-site redirect goes to another host");
        assert!(p(Some("site"), "", "https://example.com/x", None).is_err(), "…never to itself");
        assert!(p(Some("site"), "", "https://www.example.com", None).is_err());
        assert!(p(Some("site"), "", "https://new.example.com/?a=1", None).is_err());

        let w = p(Some("www_to_apex"), "whatever", "whatever", None).unwrap();
        assert_eq!((w.source_path.as_str(), w.destination_url.as_str(), w.keep_query), ("@www", "https://example.com", true));
        let a = p(Some("apex_to_www"), "", "", Some(false)).unwrap();
        assert_eq!((a.source_path.as_str(), a.destination_url.as_str(), a.keep_query), ("@apex", "https://www.example.com", false));

        // An exact path: the query string is kept unless switched off, also
        // next to a query of the destination's own.
        assert!(p(None, "/old", "/new", None).unwrap().keep_query);
        assert!(!p(Some("path"), "/old", "/new", Some(false)).unwrap().keep_query);
        assert!(p(None, "/old", "/new?fixed=1", None).unwrap().keep_query);
        assert!(p(Some("everything"), "/old", "/new", None).is_err());
        assert!(plan("example.com", Some("folder"), "/old", "/new", true, None, true).is_err(), "no regular expression with a folder");
        // A regular expression is taken (a rewrite rule that redirects).
        let re = plan("example.com", None, "^/a/(.*)$", "/b/$1", true, None, true).unwrap();
        assert_eq!((re.source_path.as_str(), re.destination_url.as_str(), re.is_regex, re.keep_query), ("^/a/(.*)$", "/b/$1", true, true));
        assert!(plan("example.com", None, "(?i)^/a$", "/b", true, None, true).is_ok(), "(?i) is taken since MiraServe cae664d");
        // 2048 bytes for the target as it is written, the panel's additions included.
        let long = |n: usize| format!("/{}", "a".repeat(n - 1));
        assert!(plan("example.com", None, "/old", &long(2040), false, None, true).is_ok(), "2040 + ?{{query}} = 2048");
        let e = plan("example.com", None, "/old", &long(2041), false, None, true).unwrap_err().to_string();
        assert!(e.contains("too long") && e.contains("2049") && e.contains("2048"), "{e}");
        assert!(plan("example.com", Some("folder"), "/old", &long(2033), false, None, true).is_ok(), "2033 + /{{rest}}?{{query}} = 2048");
        assert!(plan("example.com", Some("folder"), "/old", &long(2034), false, None, true).is_err());
        assert!(plan("example.com", None, "^/a$", &long(2048), true, None, true).is_ok(), "a regex redirect adds nothing");
        assert!(plan("example.com", None, "^/a$", &long(2049), true, None, true).is_err());
        assert!(plan("example.com", None, "^/a(", "/b", true, None, true).is_err(), "not a regular expression");
    }

    #[test]
    fn rows_become_miraserve_routes() {
        let rows = [
            row("path", "/old-page", "/new-page", false, 301),
            row("path", "/search", "https://find.example/s", true, 302),
            row("path", "/tagged", "/landing?from=old", true, 302),
            row("folder", "/blog/*", "https://blog.example.com", false, 301),
            row("folder", "/shop/*", "/store", true, 302),
            row("site", "/*", "https://new.example.com", true, 301),
            row("www_to_apex", "@www", "https://example.com", true, 301),
            // A database without the migration: the empty scope is a path.
            row("", "/legacy", "/x", false, 301),
        ];
        let (routes, www, regex) = miraserve_rules(&rows).unwrap();
        assert!(regex.is_empty());
        assert_eq!(
            routes,
            [
                ("/old-page".to_owned(), "/new-page".to_owned(), 301),
                ("/search".to_owned(), "https://find.example/s?{query}".to_owned(), 302),
                ("/tagged".to_owned(), "/landing?from=old&{query}".to_owned(), 302),
                ("/blog/*".to_owned(), "https://blog.example.com/{rest}".to_owned(), 301),
                ("/shop/*".to_owned(), "/store/{rest}?{query}".to_owned(), 302),
                ("/*".to_owned(), "https://new.example.com{uri}".to_owned(), 301),
                ("/legacy".to_owned(), "/x".to_owned(), 301),
            ]
        );
        assert_eq!(www, Some((false, 301, true)));
        // Every target is one the generator accepts.
        for (pattern, target, _) in &routes {
            assert!(amira_miraserve::render::check_redirect_route(pattern, target).is_ok(), "{pattern} → {target}");
        }
        let (routes, www, _) = miraserve_rules(&[row("site", "/*", "https://new.example.com/base", false, 302), row("apex_to_www", "@apex", "https://www.example.com", false, 302)]).unwrap();
        assert_eq!(routes, [("/*".to_owned(), "https://new.example.com/base{path}".to_owned(), 302)]);
        assert_eq!(www, Some((true, 302, false)));
        // A regular expression becomes a rewrite rule that redirects; a row
        // from the time on Nginx keeps dropping the query string.
        let mut old = row("path", "^/a/(.*)$", "/b/$1", false, 301);
        old.is_regex = true;
        let mut new = row("path", r"^/item/(\d+)\.html$", "https://shop.example.com/p/$1", true, 302);
        new.is_regex = true;
        let (routes, www, regex) = miraserve_rules(&[old, row("path", "/kept", "/x", false, 301), new]).unwrap();
        assert_eq!((routes, www), (vec![("/kept".to_owned(), "/x".to_owned(), 301)], None));
        assert_eq!(regex.len(), 2);
        assert_eq!(regex[0], amira_miraserve::RewriteRule { keep_query: false, ..amira_miraserve::RewriteRule::new("^/a/(.*)$", amira_miraserve::RewriteAction::Redirect { target: "/b/$1".into(), status: 301 }) });
        assert_eq!(regex[1], amira_miraserve::RewriteRule::new(r"^/item/(\d+)\.html$", amira_miraserve::RewriteAction::Redirect { target: "https://shop.example.com/p/$1".into(), status: 302 }));
    }
}
