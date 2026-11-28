use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Hotlink protection configuration for a domain.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct HotlinkProtection {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub is_enabled: bool,
    pub allowed_domains: Vec<String>,
    pub protected_extensions: String,
    pub redirect_url: Option<String>,
    pub allow_empty_referrer: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateHotlinkRequest {
    #[serde(default)]
    pub is_enabled: Option<bool>,
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(default)]
    pub protected_extensions: Option<String>,
    /// Outer `None` means omitted; `Some(None)` explicitly clears the URL.
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub redirect_url: Option<Option<String>>,
    #[serde(default)]
    pub allow_empty_referrer: Option<bool>,
}

fn deserialize_optional_nullable<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_omitted_null_and_value_redirects() {
        let omitted: UpdateHotlinkRequest = serde_json::from_str("{}").unwrap();
        assert!(omitted.redirect_url.is_none());

        let cleared: UpdateHotlinkRequest =
            serde_json::from_str(r#"{"redirect_url":null}"#).unwrap();
        assert!(matches!(cleared.redirect_url, Some(None)));

        let value: UpdateHotlinkRequest =
            serde_json::from_str(r#"{"redirect_url":"/blocked.html"}"#).unwrap();
        assert_eq!(value.redirect_url, Some(Some("/blocked.html".to_owned())));
    }
}
