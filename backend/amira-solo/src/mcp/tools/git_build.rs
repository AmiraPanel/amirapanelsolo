//! Docker containers built from a Git repository, for AI clients.
//!
//! `deploy_docker` only takes an image or Dockerfile text, so an assistant
//! could not set up the panel's "Build from Git" containers (clone, build the
//! repo's Dockerfile, rebuild on every push) and fell back to `docker compose`
//! over SSH. `deploy_git` creates the same container the Docker page does and,
//! when it rebuilds on push and the repo is on GitHub, registers the push
//! webhook with the account's Git credential — server-side, so the webhook
//! secret never passes through the AI. `git_credentials_list` names the
//! credentials (never their tokens).

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::docker::CreateDockerfileContainerRequest;
use crate::models::AuthUser;
use crate::services::{docker, git_credentials};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, resolve_encryption_key, schema, str_map_type, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "git_credentials_list".into(),
            description: "List your saved Git credentials (name, provider, whether the last test passed) for \
                deploy_git. Tokens are never shown."
                .into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "deploy_git".into(),
            description: "Create a Docker container that the panel builds from a Git repository's Dockerfile \
                (the Docker page's \"Build from Git\"), optionally published on one of your websites (or route a hostname to its host_port with cloudflare_tunnel_route). With \
                deploy_on_push (default true) every push to the branch rebuilds it; for GitHub repos the push \
                webhook is registered for you with the Git credential. Use this instead of docker compose or \
                SSH: one container per service, settings and secrets via docker_update_env, status via \
                get_deploy_status / container_logs. The build runs in the background."
                .into(),
            input_schema: schema(
                &[
                    ("name", "Container name: lowercase letters, digits, - (e.g. shop-web)", str_type()),
                    ("git_repo_url", "HTTPS URL of the repository", str_type()),
                ],
                &[
                    ("git_branch", "Branch to build (default main)", str_type()),
                    ("dockerfile_path", "Dockerfile path in the repo (default Dockerfile)", str_type()),
                    ("build_context", "Build context folder in the repo (default .)", str_type()),
                    ("credential", "Git credential name or id for a private repo (git_credentials_list)", str_type()),
                    ("container_port", "Port the app listens on inside the container (default 80)", int_type()),
                    ("domain", "Publish the container on this website of yours", str_type()),
                    ("env_vars", "Environment variables (written to .env in the build folder too)", str_map_type()),
                    ("deploy_on_push", "Rebuild on every push to the branch (default true)", bool_type()),
                    ("memory_limit_mb", "Memory limit in MB", int_type()),
                    ("cpu_limit_pct", "CPU limit in percent of one core", int_type()),
                ],
            ),
        },
    ]
}

fn opt<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn opt_i32(args: &Value, key: &str) -> Option<i32> {
    args.get(key).and_then(Value::as_i64).and_then(|n| i32::try_from(n).ok())
}

/// `owner/repo` of a GitHub HTTPS URL.
fn github_repo(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://github.com/")?;
    let mut parts = rest.trim_end_matches('/').trim_end_matches(".git").splitn(3, '/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    (!owner.is_empty() && !repo.is_empty()).then(|| format!("{owner}/{repo}"))
}

/// Register the push webhook on GitHub with the credential's token. Returns a
/// short status for the tool result; never the secret.
async fn register_github_hook(repo: &str, token: &str, url: &str, secret: &str) -> String {
    let client = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build() {
        Ok(c) => c,
        Err(e) => return format!("not registered: {e}"),
    };
    let api = format!("https://api.github.com/repos/{repo}/hooks");
    let auth = format!("Bearer {token}");
    // Already there (a rerun)? Then leave it.
    if let Ok(r) = client.get(&api).header("Authorization", &auth).header("User-Agent", "amira-panel").send().await {
        if let Ok(hooks) = r.json::<Vec<Value>>().await {
            if hooks.iter().any(|h| h["config"]["url"].as_str() == Some(url)) {
                return "already registered".into();
            }
        }
    }
    let body = json!({
        "name": "web", "active": true, "events": ["push"],
        "config": {"url": url, "content_type": "json", "secret": secret, "insecure_ssl": "0"}
    });
    match client.post(&api).header("Authorization", &auth).header("User-Agent", "amira-panel").json(&body).send().await {
        Ok(r) if r.status().is_success() => "registered".into(),
        Ok(r) => format!(
            "not registered (GitHub answered {}): the credential needs the repository's webhook permission; \
             add it on the Docker page (Git deploy) instead",
            r.status()
        ),
        Err(e) => format!("not registered: {e}"),
    }
}

pub async fn dispatch(name: &str, args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    match name {
        "git_credentials_list" => {
            let creds = git_credentials::list_credentials(&state.db, user.id).await?;
            let out: Vec<Value> = creds
                .iter()
                .map(|c| json!({"id": c.id, "name": c.name, "provider": c.provider, "verified": c.is_verified, "last_test_error": c.last_test_error}))
                .collect();
            Ok(ToolsCallResult::json(&json!({ "credentials": out })))
        }
        "deploy_git" => deploy_git(args, user, state).await,
        other => Err(AppError::BadRequest(format!("unknown tool {other}"))),
    }
}

async fn deploy_git(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let key = resolve_encryption_key(state)
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".into()))?;
    let name = opt(&args, "name").ok_or_else(|| AppError::BadRequest("name is required".into()))?;
    let repo_url = opt(&args, "git_repo_url").ok_or_else(|| AppError::BadRequest("git_repo_url is required".into()))?;

    let credential = match opt(&args, "credential") {
        Some(c) => Some(
            git_credentials::list_credentials(&state.db, user.id)
                .await?
                .into_iter()
                .find(|x| x.name == c || x.id.to_string() == c)
                .ok_or_else(|| AppError::BadRequest(format!("No Git credential '{c}' (git_credentials_list shows yours)")))?,
        ),
        None => None,
    };
    let domain = match opt(&args, "domain") {
        Some(d) => Some(super::resolve_domain(d, user, state).await?),
        None => None,
    };
    // Not on a domain sent to a local app: the domain's app lock is taken
    // after the build and held until the
    // container is published on it.
    let deploy_on_push = args.get("deploy_on_push").and_then(Value::as_bool).unwrap_or(true);

    // A new container: nothing stored, so a placeholder is refused.
    let mut env_vars = args.get("env_vars").filter(|v| v.is_object()).cloned();
    if let Some(Value::Object(env)) = env_vars.as_mut() {
        crate::mcp::secret_output::restore_placeholders(env, None)?;
    }
    let req = CreateDockerfileContainerRequest {
        name: name.to_owned(),
        git_repo_url: repo_url.to_owned(),
        git_branch: opt(&args, "git_branch").unwrap_or("main").to_owned(),
        dockerfile_path: opt(&args, "dockerfile_path").unwrap_or("Dockerfile").to_owned(),
        build_context: opt(&args, "build_context").unwrap_or(".").to_owned(),
        credential_id: credential.as_ref().map(|c| c.id),
        deploy_on_push,
        container_port: Some(opt_i32(&args, "container_port").unwrap_or(80)),
        memory_limit_mb: opt_i32(&args, "memory_limit_mb"),
        cpu_limit_pct: opt_i32(&args, "cpu_limit_pct"),
        env_vars,
        volumes: None,
        restart_policy: "always".to_owned(),
    };
    let mut container =
        docker::create_dockerfile_container(&state.db, user.id, req, &key, state.docker_build_semaphore.clone()).await?;

    // Publish on the website (same as the Docker page's "Publish on").
    let mut published = None;
    if let (Some(d), Some(port)) = (&domain, container.port) {
        let _claim = crate::services::local_proxy::claim_for_proxy(&state.db, d.id).await?;
        super::deploy::setup_nginx_proxy(&state.config.paths, &d.domain, port).await?;
        container = sqlx::query_as("UPDATE docker_containers SET domain_id = $1, updated_at = NOW() WHERE id = $2 RETURNING *")
            .bind(d.id)
            .bind(container.id)
            .fetch_one(&state.db)
            .await?;
        published = Some(d.domain.clone());
    }

    // Push webhook.
    let webhook = if !deploy_on_push {
        "off (deploy_on_push=false): rebuild with docker_rebuild".to_owned()
    } else {
        match (github_repo(repo_url), &credential) {
            (Some(repo), Some(cred)) => {
                let info = docker::get_docker_webhook_info(&state.db, container.id, user.id).await?;
                match info {
                    Some(info) => {
                        let (_, token) = git_credentials::get_credential_for_repo(&state.db, cred.id, user.id, &key, repo_url).await?;
                        let base = crate::services::agent_upload::panel_base_url(&state.db).await;
                        let url = format!("{base}{}", info.webhook_url);
                        register_github_hook(&repo, &token, &url, &info.webhook_secret).await
                    }
                    None => "not available for this container".to_owned(),
                }
            }
            _ => "not registered automatically (needs a GitHub repo and a credential): add it on the Docker page \
                  (Git deploy), or rebuild with docker_rebuild"
                .to_owned(),
        }
    };

    Ok(ToolsCallResult::json(&json!({
        "status": container.status,
        "container": container.name,
        "id": container.id,
        "host_port": container.port,
        "published_on": published,
        "push_webhook": webhook,
        "next": "The build runs in the background: follow it with get_deploy_status or container_logs. \
                 Add secrets with docker_update_env."
    })))
}

#[cfg(test)]
mod tests {
    use super::github_repo;

    #[test]
    fn parses_github_urls() {
        assert_eq!(github_repo("https://github.com/Example-Org/exampledata.git").as_deref(), Some("Example-Org/exampledata"));
        assert_eq!(github_repo("https://github.com/a/b/").as_deref(), Some("a/b"));
        assert_eq!(github_repo("https://gitlab.com/a/b"), None);
        assert_eq!(github_repo("https://github.com/a"), None);
    }
}
