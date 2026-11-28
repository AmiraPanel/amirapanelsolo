//! MCP `email_dns`: the mail DNS records (MX, SPF, DKIM, DMARC) a domain
//! needs, whether they are published, and publishing the missing ones
//! (`services::mail_dns`).

use std::sync::Arc;

use serde_json::Value;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, resolve_domain, schema, str_type};

/// Registered last in `tool_definitions` (mod.rs) so a Full license's tool
/// cap keeps counting the same tools.
pub fn tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "email_dns".to_owned(),
        description: "Email DNS for a domain: the MX, SPF, DKIM and DMARC records its mail needs, whether each one is \
                      published (published / missing / conflict) and where the domain's DNS is served (cloudflare, \
                      powerdns or external), plus the mail client settings (server, ports). apply=true publishes the \
                      missing records when this panel manages the domain's DNS and creates the DKIM key if the domain \
                      has none. A name that already holds something else (another MX, another SPF/DMARC policy, another \
                      DKIM key) is never overwritten — it is reported as a conflict with a note on what to change. \
                      For external DNS the result lists what to add at the DNS host."
            .to_owned(),
        input_schema: schema(
            &[("domain", "Domain name", str_type())],
            &[("apply", "Publish the missing records (default false: check only)", bool_type())],
        ),
    }]
}

pub async fn email_dns(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);
    let domain = resolve_domain(domain_name, user, state).await?;
    let report = crate::services::mail_dns::check_and_apply(state, &domain, apply).await?;
    Ok(ToolsCallResult::json(&report))
}
