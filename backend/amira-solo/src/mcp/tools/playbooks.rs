//! MCP tools for the support playbooks (`services::playbooks`): tested
//! procedures for common hosting tickets. Read-only and secret-free, so they
//! are open to every edition (Community too) and every API key scope.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::playbooks;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

/// The playbook tool names (read-only, open to everyone, outside the Solo
/// Full license's tool-count cap).
pub const TOOLS: &[&str] = &["playbook_list", "playbook_get"];

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "playbook_list".into(),
            description: "List the panel's support playbooks: tested step-by-step procedures for common \
                hosting problems (hacked WordPress, uploads and page-builder saves that fail, mail apps \
                that cannot log in, phishing, webmail errors, backups, full disk). Pass the customer's words as query \
                to find the matching one. Returns id, title, symptoms and since (the panel version the \
                procedure assumes). Then read it with playbook_get before changing anything."
                .into(),
            input_schema: schema(&[], &[("query", "Words describing the problem, e.g. '403 when saving a page'", str_type())]),
        },
        ToolDef {
            name: "playbook_get".into(),
            description: "Read one support playbook (Markdown) by its id from playbook_list, and follow it: \
                find the exact cause first, make the narrowest reversible change, ask before anything that \
                affects other people, and say when it is a panel bug (suggest panel_update)."
                .into(),
            input_schema: schema(&[("id", "Playbook id from playbook_list, e.g. waf-403-false-positive", str_type())], &[]),
        },
    ]
}

fn summary(p: &playbooks::Playbook) -> Value {
    json!({ "id": p.id, "title": p.title, "symptoms": p.symptoms, "since": p.since })
}

pub async fn playbook_list(args: Value, _user: &AuthUser, _state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    Ok(list(&args))
}

pub async fn playbook_get(args: Value, _user: &AuthUser, _state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    get(&args)
}

fn list(args: &Value) -> ToolsCallResult {
    let query = args.get("query").and_then(Value::as_str).filter(|q| !q.trim().is_empty());
    let found: Vec<Value> = playbooks::search(query).into_iter().map(summary).collect();
    let hint = if found.is_empty() {
        "No playbook matches; call playbook_list without query to see them all."
    } else {
        "Call playbook_get with the id of the one that matches the problem, and follow it."
    };
    ToolsCallResult::json(&json!({ "playbooks": found, "count": found.len(), "hint": hint }))
}

fn get(args: &Value) -> Result<ToolsCallResult, AppError> {
    let id = args.get("id").and_then(Value::as_str).map(str::trim).unwrap_or("");
    if id.is_empty() {
        return Err(AppError::Validation("id is required (see playbook_list)".into()));
    }
    match playbooks::get(id) {
        Some(p) => Ok(ToolsCallResult::text(p.markdown.to_owned())),
        None => {
            let known: Vec<&str> = playbooks::all().iter().map(|p| p.id.as_str()).collect();
            Err(AppError::Validation(format!("No playbook with id '{id}'. Known ids: {}", known.join(", "))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(r: &ToolsCallResult) -> Value {
        serde_json::from_str(&r.content[0].text).unwrap()
    }

    #[test]
    fn list_returns_summaries_and_filters_by_query() {
        let all = body(&list(&json!({})));
        assert_eq!(all["count"].as_u64().unwrap() as usize, playbooks::all().len());
        let first = &all["playbooks"][0];
        assert!(first["id"].is_string() && first["title"].is_string() && first["symptoms"].is_array());
        assert!(first.get("since").is_some());
        let disk = body(&list(&json!({ "query": "no space left on device" })));
        assert_eq!(disk["playbooks"][0]["id"], "disk-full");
        let none = body(&list(&json!({ "query": "zzqqxx" })));
        assert_eq!(none["count"], 0);
    }

    #[test]
    fn get_returns_markdown_or_a_clear_error() {
        let r = get(&json!({ "id": "disk-full" })).unwrap();
        assert!(r.content[0].text.starts_with("---\nid: disk-full"));
        match get(&json!({ "id": "nope" })) {
            Err(AppError::Validation(m)) => assert!(m.contains("No playbook with id 'nope'") && m.contains("disk-full")),
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(get(&json!({})), Err(AppError::Validation(_))));
    }

    #[test]
    fn playbook_tools_are_read_only_and_open_to_everyone() {
        for name in TOOLS {
            assert_eq!(super::super::tool_permission_scope(name), "read", "{name}");
            assert_eq!(super::super::tool_required_feature(name), None, "{name}");
        }
        let defined: Vec<String> = tool_definitions().into_iter().map(|t| t.name).collect();
        assert_eq!(defined, TOOLS);
    }
}
