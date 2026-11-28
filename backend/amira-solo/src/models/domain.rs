use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A domain managed by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Domain {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain: String,
    pub domain_type: String,
    pub parent_domain_id: Option<Uuid>,
    pub document_root: Option<String>,
    pub php_version: Option<String>,
    pub ssl_enabled: Option<bool>,
    pub ssl_cert_path: Option<String>,
    pub ssl_key_path: Option<String>,
    pub ssl_expiry: Option<DateTime<Utc>>,
    pub ssl_auto_renew: Option<bool>,
    pub ssl_issuer: Option<String>,
    pub status: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Plain HTTP redirects to HTTPS while the site has a valid certificate
    /// (`domains.force_https`). `None` only before the migration ran (a
    /// read that does not select the column): treat as on.
    #[sqlx(default)]
    #[serde(default)]
    pub force_https: Option<bool>,
    /// `force_https` can be turned off here: MiraServe with `http "serve"`
    /// (0.1.3+). In every domain answer, so a tenant's page knows without
    /// the admin-only web-server route. Not a column.
    #[sqlx(default)]
    #[serde(default)]
    pub plain_http_supported: bool,
    /// The site was taken out of Nginx because its own configuration made
    /// `nginx -t` fail (services::nginx broken-site isolation). Not a column.
    #[sqlx(default)]
    #[serde(default)]
    pub site_offline: bool,
    /// Why (the Nginx error for this site), on single-domain reads.
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_reason: Option<String>,
    /// Set when the domain was saved but the web server did not take the
    /// new configuration (the web server's own check refused it). Not a
    /// column.
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_server_notice: Option<String>,
}

/// Request body for creating a domain.
#[derive(Debug, Deserialize)]
pub struct CreateDomainRequest {
    pub domain: String,
    /// Administrators only: the account the domain is made for (default:
    /// the caller's own). A subdomain of the server's own zone can only be
    /// given to a hosting account this way.
    #[serde(default)]
    pub account_id: Option<Uuid>,
    pub domain_type: Option<String>,
    pub parent_domain_id: Option<Uuid>,
    pub php_version: Option<String>,
    pub document_root: Option<String>,
}

/// Request body for updating a domain.
#[derive(Debug, Deserialize)]
pub struct UpdateDomainRequest {
    pub php_version: Option<String>,
    pub document_root: Option<String>,
    pub ssl_enabled: Option<bool>,
    /// Redirect plain HTTP to HTTPS when the site has a valid certificate
    /// (`domains.force_https`). Off: MiraServe 0.1.3 or later only.
    #[serde(default)]
    pub force_https: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The redirect setting is in every domain answer (GET, list, PUT), so
    /// the panel shows the real value.
    #[test]
    fn force_https_is_in_the_domain_answer() {
        let now = chrono::Utc::now();
        let d = Domain {
            id: Uuid::nil(), account_id: Uuid::nil(), domain: "a.example".into(), domain_type: "primary".into(), parent_domain_id: None,
            document_root: None, php_version: None, ssl_enabled: Some(true), ssl_cert_path: None, ssl_key_path: None, ssl_expiry: None,
            ssl_auto_renew: Some(true), ssl_issuer: None, status: None, created_at: now, updated_at: now, force_https: Some(false), plain_http_supported: true,
            site_offline: false, offline_reason: None, web_server_notice: None,
        };
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["force_https"], serde_json::json!(false));
        assert_eq!(json["plain_http_supported"], serde_json::json!(true));
        let req: UpdateDomainRequest = serde_json::from_str(r#"{"force_https": true}"#).unwrap();
        assert_eq!(req.force_https, Some(true));
        let req: UpdateDomainRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(req.force_https, None, "not given: unchanged");
    }
}
