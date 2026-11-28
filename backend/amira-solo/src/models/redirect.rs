use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A URL redirect rule.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct UrlRedirect {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub source_path: String,
    pub destination_url: String,
    pub redirect_type: i32,
    pub is_regex: bool,
    pub is_active: bool,
    /// `path`, `folder`, `site`, `www_to_apex` or `apex_to_www` (migration
    /// 20261122000000). Empty on a database without that migration: `path`.
    #[sqlx(default)]
    pub scope: String,
    /// Add the request's query string to the destination (MiraServe variant).
    #[sqlx(default)]
    pub keep_query: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl UrlRedirect {
    /// [`UrlRedirect::scope`], with the empty value of an old database read
    /// as `path`.
    #[must_use]
    pub fn scope(&self) -> &str {
        if self.scope.is_empty() { "path" } else { &self.scope }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateRedirectRequest {
    pub source_path: String,
    pub destination_url: String,
    #[serde(default = "default_redirect_type")]
    pub redirect_type: i32,
    #[serde(default)]
    pub is_regex: bool,
    /// MiraServe variant: `path` (default), `folder`, `site`, `www_to_apex`,
    /// `apex_to_www`.
    #[serde(default)]
    pub scope: Option<String>,
    /// MiraServe variant: keep the query string. Default: yes.
    #[serde(default)]
    pub keep_query: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateRedirectRequest {
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default)]
    pub destination_url: Option<String>,
    #[serde(default)]
    pub redirect_type: Option<i32>,
    #[serde(default)]
    pub is_regex: Option<bool>,
    #[serde(default)]
    pub is_active: Option<bool>,
    /// The scope of a redirect cannot be changed; sending the current one is fine.
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub keep_query: Option<bool>,
}

fn default_redirect_type() -> i32 {
    301
}
