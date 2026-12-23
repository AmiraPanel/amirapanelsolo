//! MCP tools for email account and forwarder management.

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::email::{
    CreateEmailAccountRequest, CreateForwarderRequest, UpdateEmailAccountRequest,
};
use crate::models::AuthUser;
use crate::services::email;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, resolve_domain, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "email_list_accounts".to_owned(),
            description: "List all email accounts for a domain.".to_owned(),
            input_schema: schema(&[("domain", "Domain name", str_type())], &[]),
        },
        ToolDef {
            name: "email_create_account".to_owned(),
            description: "Create an email account for a domain. When this panel manages the domain's DNS (PowerDNS or a linked Cloudflare zone) the domain's MX, SPF, DKIM and DMARC records are published too (the result's email_dns part); records that already hold something else are never overwritten, they are reported as conflicts.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    (
                        "email",
                        "Full email address (e.g. user@example.com)",
                        str_type(),
                    ),
                    ("password", "Account password", str_type()),
                ],
                &[("quota_mb", "Mailbox quota in MB (0 = unlimited)", int_type())],
            ),
        },
        ToolDef {
            name: "email_delete_account".to_owned(),
            description: "Delete an email account.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    (
                        "email_id",
                        "UUID of the email account to delete",
                        str_type(),
                    ),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "email_update_password".to_owned(),
            description: "Update an email account's password and optionally its quota.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("email_id", "UUID of the email account", str_type()),
                    ("password", "New password", str_type()),
                ],
                &[("quota_mb", "New mailbox quota in MB (0 = unlimited)", int_type())],
            ),
        },
        ToolDef {
            name: "email_list_forwarders".to_owned(),
            description: "List all email forwarders for a domain.".to_owned(),
            input_schema: schema(&[("domain", "Domain name", str_type())], &[]),
        },
        ToolDef {
            name: "email_create_forwarder".to_owned(),
            description: "Create an email forwarder for a domain.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("source_email", "Source email address", str_type()),
                    ("destination_email", "Destination email address", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "email_delete_forwarder".to_owned(),
            description: "Delete an email forwarder.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    (
                        "forwarder_id",
                        "UUID of the forwarder to delete",
                        str_type(),
                    ),
                ],
                &[],
            ),
        },
    ]
}

pub async fn email_list_accounts(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let mail_base_dir = state
        .config
        .email
        .as_ref()
        .map(|e| e.mail_base_dir.as_str())
        .unwrap_or("/var/mail/vhosts");
    let accounts = email::list_accounts_with_usage(&state.db, domain.id, mail_base_dir).await?;
    Ok(ToolsCallResult::json(&accounts))
}

pub async fn email_create_account(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // Either is enough: the domain follows from a full address, and a bare
    // local part (`email` or `username` without "@") gets the domain added.
    let arg = |k: &str| args.get(k).and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty());
    let given = arg("email").or_else(|| arg("username"));
    let domain_name = arg("domain")
        .or_else(|| given.and_then(|e| e.split_once('@')).map(|(_, d)| d))
        .ok_or_else(|| AppError::BadRequest("email is required: the full address, e.g. info@example.com".to_owned()))?;
    let email_addr = match given {
        Some(e) if e.contains('@') => e.to_owned(),
        Some(local) => format!("{local}@{domain_name}"),
        None => return Err(AppError::BadRequest("email is required: the full address, e.g. info@example.com".to_owned())),
    };
    let email_addr = email_addr.as_str();
    let password = args
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("password is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email not configured".to_owned()))?;

    let req = CreateEmailAccountRequest {
        email: email_addr.to_owned(),
        password: password.to_owned(),
        quota_mb: args
            .get("quota_mb")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32),
    };

    // The mailbox belongs to the domain's hosting account (as the REST
    // route does), never to the admin who called the tool.
    let account = email::create_account(&state.db, domain.account_id, domain.id, req, email_config).await?;
    let mut out = serde_json::to_value(&account)
        .map_err(|e| AppError::Internal(format!("serialize account: {e}")))?;
    let report = crate::services::mail_dns::after_mailbox_created(state, &domain).await;
    if let (Some(obj), Some(report)) = (out.as_object_mut(), report) {
        obj.insert(
            "email_dns".to_owned(),
            serde_json::to_value(&report).unwrap_or(Value::Null),
        );
    }
    Ok(ToolsCallResult::json(&out))
}

pub async fn email_delete_account(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let email_id: Uuid = args
        .get("email_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("email_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("email_id must be a valid UUID".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email not configured".to_owned()))?;

    email::delete_account(&state.db, email_id, domain.id, email_config).await?;
    Ok(ToolsCallResult::json(&serde_json::json!({"deleted": true})))
}

pub async fn email_update_password(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let email_id: Uuid = args
        .get("email_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("email_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("email_id must be a valid UUID".to_owned()))?;
    let password = args
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("password is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email not configured".to_owned()))?;

    let req = UpdateEmailAccountRequest {
        password: Some(password.to_owned()),
        quota_mb: args
            .get("quota_mb")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32),
        is_active: None,
        catchall: None,
        autoresponder_enabled: None,
        autoresponder_subject: None,
        autoresponder_body: None,
    };

    let account = email::update_account(&state.db, email_id, domain.id, req, email_config).await?;
    Ok(ToolsCallResult::json(&account))
}

pub async fn email_list_forwarders(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let forwarders = email::list_forwarders(&state.db, domain.id).await?;
    Ok(ToolsCallResult::json(&forwarders))
}

pub async fn email_create_forwarder(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let source_email = args
        .get("source_email")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("source_email is required".to_owned()))?;
    let destination_email = args
        .get("destination_email")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("destination_email is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email not configured".to_owned()))?;

    let req = CreateForwarderRequest {
        source_email: source_email.to_owned(),
        destination_email: destination_email.to_owned(),
    };

    let forwarder =
        email::create_forwarder(&state.db, user.id, domain.id, req, email_config).await?;
    Ok(ToolsCallResult::json(&forwarder))
}

pub async fn email_delete_forwarder(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let forwarder_id: uuid::Uuid = args
        .get("forwarder_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("forwarder_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("forwarder_id must be a valid UUID".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email not configured".to_owned()))?;

    email::delete_forwarder(&state.db, forwarder_id, domain.id, email_config).await?;
    Ok(ToolsCallResult::json(&serde_json::json!({"deleted": true})))
}
