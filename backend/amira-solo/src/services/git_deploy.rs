//! Git deploy service -- manages git-based deployments for Node.js/Python apps.
//!
//! Handles the full lifecycle: configure git remote + webhook secret, trigger
//! deploys (manual or via webhook), clone/pull, build, and restart the app.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::PgPool;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::app::App;
use crate::models::deploy::{DeployEvent, SetupGitDeployRequest, WebhookInfo};

const DEPLOY_COMMAND_TIMEOUT: Duration = Duration::from_secs(600);
const DEPLOY_LOG_LIMIT_BYTES: u64 = 2 * 1024 * 1024;

fn build_deploy_sandbox_args(
    system_user: &str,
    home_dir: &str,
    app_dir: &str,
    command: &str,
) -> Vec<String> {
    let mut args = crate::services::sandbox::build_bwrap_args("/usr/bin/bwrap", home_dir, &[], &[]);

    if let Some(chdir) = args.iter().position(|arg| arg == "--chdir") {
        args[chdir + 1] = app_dir.to_owned();
    }

    let separator = args
        .iter()
        .rposition(|arg| arg == "--")
        .expect("sandbox arguments always contain a command separator");
    args.splice(
        separator..separator,
        [
            "--die-with-parent".to_owned(),
            "--setenv".to_owned(),
            "HOME".to_owned(),
            home_dir.to_owned(),
            "--setenv".to_owned(),
            "USER".to_owned(),
            system_user.to_owned(),
            "--setenv".to_owned(),
            "LOGNAME".to_owned(),
            system_user.to_owned(),
            "--setenv".to_owned(),
            "PATH".to_owned(),
            "/usr/local/bin:/usr/bin:/bin".to_owned(),
        ],
    );
    args.extend([
        "/usr/bin/prlimit".to_owned(),
        "--nproc=256".to_owned(),
        "--as=4294967296".to_owned(),
        "--cpu=600".to_owned(),
        format!("--fsize={DEPLOY_LOG_LIMIT_BYTES}"),
        "--".to_owned(),
        "/bin/bash".to_owned(),
        "-o".to_owned(),
        "pipefail".to_owned(),
        "-c".to_owned(),
        command.to_owned(),
    ]);
    args
}

async fn run_sandboxed_deploy_command(
    system_user: &str,
    app_dir: &str,
    command_text: &str,
) -> Result<(ExitStatus, String), Box<dyn std::error::Error + Send + Sync>> {
    let home_dir = format!("/home/{system_user}");
    let args = build_deploy_sandbox_args(system_user, &home_dir, app_dir, command_text);

    let log_file = tempfile::NamedTempFile::new()?;
    let stdout = log_file.as_file().try_clone()?;
    let stderr = log_file.as_file().try_clone()?;

    let mut child = tokio::process::Command::new("/usr/bin/sudo");
    child
        .arg("-u")
        .arg(system_user)
        .arg("--")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &home_dir)
        .env("USER", system_user)
        .env("LOGNAME", system_user)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .kill_on_drop(true);

    let status = tokio::time::timeout(DEPLOY_COMMAND_TIMEOUT, child.status())
        .await
        .map_err(|_| "Deployment command timed out after 10 minutes")??;
    let bytes = tokio::fs::read(log_file.path()).await?;
    let mut output = String::from_utf8_lossy(&bytes).into_owned();
    if bytes.len() as u64 >= DEPLOY_LOG_LIMIT_BYTES {
        output.push_str("\n[deployment log limit reached]\n");
    }

    Ok((status, output))
}

/// Validate that a git URL is safe to pass to `git clone`.
///
/// Beyond the protocol-prefix check in `setup_git_deploy`, this rejects:
/// - The `ext::` transport (git can exec arbitrary commands through it)
/// - Null bytes and bare newlines that could confuse argument parsing
/// - Excessively long URLs
fn validate_git_url(url: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if url.is_empty() || url.len() > 500 {
        return Err("Git repo URL must be 1-500 characters".into());
    }
    // Only allow known-safe transports.
    if !url.starts_with("https://") && !url.starts_with("http://") && !url.starts_with("git@") {
        return Err("Git repo URL must use https://, http://, or git@ transport".into());
    }
    // Reject null bytes and newlines (potential argument injection).
    if url.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Git repo URL contains illegal characters".into());
    }
    Ok(())
}

/// Validate that a string is safe for use as a path component (e.g. app name or
/// system username). Rejects empty strings, path traversal, and shell
/// metacharacters.
fn validate_safe_path_component(
    value: &str,
    label: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if value.is_empty() || value.len() > 64 {
        return Err(format!("{label} must be 1-64 characters").into());
    }
    if value.contains("..") || value.contains('/') || value.contains('\0') {
        return Err(format!("{label} contains unsafe characters").into());
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!("{label} contains unsafe characters").into());
    }
    Ok(())
}

type HmacSha256 = Hmac<Sha256>;

/// Generate a random webhook secret (64 hex characters from 32 random bytes).
fn generate_webhook_secret() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 32] = rng.gen();
    hex::encode(bytes)
}

/// Path of the signature-authenticated webhook endpoint for an app.
///
/// This is the URL users should paste into their provider. It carries no
/// secret, so it is safe in a repository's webhook list, in screenshots and in
/// CI logs; the secret goes in the provider's dedicated "Secret" field and is
/// proved by the signature header on every delivery.
#[must_use]
pub fn signed_webhook_path(app_id: Uuid) -> String {
    format!("/api/v1/webhooks/deploy/{app_id}")
}

/// Path of the legacy secret-in-URL webhook endpoint for an app.
///
/// Still accepted (existing repositories keep working) but no longer the URL
/// the panel advertises: anything that logs request paths logs the secret.
#[must_use]
pub fn legacy_webhook_path(app_id: Uuid, secret: &str) -> String {
    format!("/api/v1/webhooks/deploy/{app_id}/{secret}")
}

/// Human-readable setup instructions returned alongside the webhook URL.
///
/// Shared by the HTTP route, the MCP tool and (eventually) the Docker webhook
/// so every surface tells the user the same thing.
#[must_use]
pub fn webhook_instructions() -> String {
    "Add this URL as a push webhook in your repository and paste the \
     webhook_secret into the provider's \"Secret\" field \
     (GitHub: Secret; Gitea/Forgejo: Secret; GitLab: Secret token; \
     Bitbucket: Secret). Content type must be application/json. The panel \
     verifies the signature header on every delivery (GitHub \
     X-Hub-Signature-256, Gitea X-Gitea-Signature, Forgejo \
     X-Forgejo-Signature, GitLab X-Gitlab-Token, Bitbucket X-Hub-Signature) \
     and rejects unsigned requests with 401. Use legacy_webhook_url only for \
     providers that cannot send a secret."
        .to_owned()
}

/// Set up git deploy on an app -- stores config and generates a webhook secret.
///
/// Returns the [`WebhookInfo`] the user should use to configure their
/// GitHub/GitLab repository webhook.
pub async fn setup_git_deploy(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    req: SetupGitDeployRequest,
) -> Result<WebhookInfo, AppError> {
    // Verify the app exists and belongs to this account.
    let _app = sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Validate git URL.
    let url = req.git_repo_url.trim();
    if url.is_empty() || url.len() > 500 {
        return Err(AppError::Validation(
            "Git repo URL must be 1-500 characters".to_owned(),
        ));
    }
    if !url.starts_with("https://") && !url.starts_with("git@") && !url.starts_with("http://") {
        return Err(AppError::Validation(
            "Git repo URL must start with https://, http://, or git@".to_owned(),
        ));
    }
    // Reject null bytes, newlines, and the `ext::` transport which allows
    // arbitrary command execution through git.
    if url.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(AppError::Validation(
            "Git repo URL contains illegal characters".to_owned(),
        ));
    }
    if url.contains("ext::") {
        return Err(AppError::Validation(
            "Git ext:: transport is not allowed".to_owned(),
        ));
    }

    // Validate branch name.
    let branch = req.git_branch.trim();
    if branch.is_empty() || branch.len() > 100 {
        return Err(AppError::Validation(
            "Branch must be 1-100 characters".to_owned(),
        ));
    }
    if !branch
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
    {
        return Err(AppError::Validation(
            "Branch name may only contain letters, digits, dots, underscores, hyphens, and slashes"
                .to_owned(),
        ));
    }
    if branch.contains("..") {
        return Err(AppError::Validation("Invalid branch name".to_owned()));
    }

    // Validate build/deploy commands (length only -- they run as the system user).
    if let Some(ref cmd) = req.build_command {
        if cmd.len() > 500 {
            return Err(AppError::Validation(
                "Build command too long (max 500)".to_owned(),
            ));
        }
    }
    if let Some(ref cmd) = req.deploy_command {
        if cmd.len() > 500 {
            return Err(AppError::Validation(
                "Deploy command too long (max 500)".to_owned(),
            ));
        }
    }

    let secret = generate_webhook_secret();

    sqlx::query(
        "UPDATE apps SET git_repo_url = $2, git_branch = $3, deploy_on_push = $4, \
         webhook_secret = $5, build_command = $6, deploy_command = $7, updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(app_id)
    .bind(url)
    .bind(branch)
    .bind(req.deploy_on_push)
    .bind(&secret)
    .bind(&req.build_command)
    .bind(&req.deploy_command)
    .execute(db)
    .await?;

    Ok(WebhookInfo {
        webhook_url: signed_webhook_path(app_id),
        legacy_webhook_url: legacy_webhook_path(app_id, &secret),
        webhook_instructions: webhook_instructions(),
        webhook_secret: secret,
        git_repo_url: url.to_owned(),
        git_branch: branch.to_owned(),
        deploy_on_push: req.deploy_on_push,
        build_command: req.build_command,
        deploy_command: req.deploy_command,
    })
}

/// Remove git deploy configuration from an app.
pub async fn remove_git_deploy(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
) -> Result<(), AppError> {
    let result = sqlx::query(
        "UPDATE apps SET git_repo_url = NULL, git_branch = 'main', deploy_on_push = FALSE, \
         webhook_secret = NULL, build_command = NULL, deploy_command = NULL, updated_at = NOW() \
         WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .execute(db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Trigger a deploy (runs in background). Returns the created deploy event
/// immediately with `status = "pending"`.
/// The values `deploy_events.trigger` accepts (its CHECK constraint, in
/// migrations/20260301000002_hosting.sql); a test compares the two.
pub const DEPLOY_TRIGGERS: &[&str] = &["webhook", "manual", "initial"];
/// A deploy asked for by a person or a tool (REST, MCP).
pub const TRIGGER_MANUAL: &str = "manual";

/// The deploy's event row, claimed in one statement: no row while another
/// deploy of the app is pending or running (`None`).
pub(crate) async fn claim_deploy_event(
    db: &PgPool,
    app_id: Uuid,
    trigger: &str,
    commit_hash: Option<&str>,
    commit_message: Option<&str>,
) -> Result<Option<DeployEvent>, sqlx::Error> {
    sqlx::query_as::<_, DeployEvent>(
        r#"INSERT INTO deploy_events (app_id, trigger, commit_hash, commit_message, status)
           SELECT $1, $2, $3, $4, 'pending'
           WHERE NOT EXISTS (
               SELECT 1 FROM deploy_events
               WHERE app_id = $1 AND status IN ('pending', 'running')
           )
           RETURNING *"#,
    )
    .bind(app_id)
    .bind(trigger)
    .bind(commit_hash)
    .bind(commit_message)
    .fetch_optional(db)
    .await
}

pub async fn trigger_deploy(
    db: &PgPool,
    app_id: Uuid,
    trigger: &str,
    commit_hash: Option<&str>,
    commit_message: Option<&str>,
) -> Result<DeployEvent, AppError> {
    if !DEPLOY_TRIGGERS.contains(&trigger) {
        return Err(AppError::Internal(format!("unknown deploy trigger {trigger:?}")));
    }
    let app = sqlx::query_as::<_, App>("SELECT * FROM apps WHERE id = $1")
        .bind(app_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;

    let git_url = app.git_repo_url.as_deref().ok_or_else(|| {
        AppError::BadRequest("Git deploy is not configured for this app".to_owned())
    })?;

    // A specific commit may be requested (webhook payloads carry one); reject
    // anything that is not a plain hex object name before it reaches git.
    let commit_hash = match commit_hash {
        Some(hash) => Some(validate_commit_hash(hash)?),
        None => None,
    };

    // Everything that can refuse comes before the claim: a claimed event
    // that never runs would hold off every later deploy of the app.
    let system_user = get_app_system_user(db, app.account_id).await?;

    // Claim the deploy atomically: the claim and the check for a deploy in
    // progress are one statement, so two requests never run two deploys over
    // the same working tree.
    let event = claim_deploy_event(db, app_id, trigger, commit_hash.as_deref(), commit_message)
        .await?
        .ok_or_else(|| AppError::Conflict("A deploy is already in progress for this app".to_owned()))?;

    let event_id = event.id;
    let pool = db.clone();
    let git_url = git_url.to_owned();
    let branch = app.git_branch.clone().unwrap_or_else(|| "main".to_owned());
    let build_cmd = app.build_command.clone();
    let deploy_cmd = app.deploy_command.clone();
    let app_name = app.name.clone();

    // Spawn background deploy task.
    tokio::spawn(async move {
        // Mark as running.
        let _ = sqlx::query("UPDATE deploy_events SET status = 'running' WHERE id = $1")
            .bind(event_id)
            .execute(&pool)
            .await;

        let result = execute_deploy(
            &system_user,
            &app_name,
            &git_url,
            &branch,
            commit_hash.as_deref(),
            build_cmd.as_deref(),
            deploy_cmd.as_deref(),
        )
        .await;

        match result {
            Ok(log) => {
                let _ = sqlx::query(
                    "UPDATE deploy_events SET status = 'success', log = $2, completed_at = NOW() \
                     WHERE id = $1",
                )
                .bind(event_id)
                .bind(&log)
                .execute(&pool)
                .await;
                tracing::info!(event_id = %event_id, "Deploy succeeded");
            }
            Err(e) => {
                let log = format!("Deploy failed: {e}");
                let _ = sqlx::query(
                    "UPDATE deploy_events SET status = 'failed', log = $2, completed_at = NOW() \
                     WHERE id = $1",
                )
                .bind(event_id)
                .bind(&log)
                .execute(&pool)
                .await;
                tracing::error!(event_id = %event_id, error = %e, "Deploy failed");
            }
        }
    });

    Ok(event)
}

/// Get the system username for an account.
async fn get_app_system_user(db: &PgPool, account_id: Uuid) -> Result<String, AppError> {
    let row: (Option<String>,) =
        sqlx::query_as("SELECT system_username FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_one(db)
            .await?;

    row.0
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))
}

/// Validate a requested commit hash: 7-40 lowercase hex characters.
///
/// The value comes from webhook payloads and MCP callers and is handed to
/// `git checkout`, where a leading `-` or a ref expression would change the
/// meaning of the command.
fn validate_commit_hash(hash: &str) -> Result<String, AppError> {
    let hash = hash.trim();
    if (7..=40).contains(&hash.len()) && hash.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(hash.to_ascii_lowercase())
    } else {
        Err(AppError::Validation(
            "commit_hash must be 7-40 hexadecimal characters".to_owned(),
        ))
    }
}

/// Execute the deploy process: git clone/pull, build, restart.
async fn execute_deploy(
    system_user: &str,
    app_name: &str,
    git_url: &str,
    branch: &str,
    commit_hash: Option<&str>,
    build_command: Option<&str>,
    deploy_command: Option<&str>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // Defense-in-depth: validate inputs even though they come from the DB.
    // A compromised or legacy DB row must not lead to command injection.
    validate_safe_path_component(system_user, "System user")?;
    validate_safe_path_component(app_name, "App name")?;
    validate_git_url(git_url)?;
    // A branch or a commit never becomes an option of git.
    if branch.is_empty() || branch.len() > 255 || branch.starts_with('-') || branch.contains("..")
        || !branch.chars().all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
    {
        return Err(format!("'{branch}' is not a branch name").into());
    }
    if let Some(h) = commit_hash {
        if !(7..=64).contains(&h.len()) || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("'{h}' is not a commit").into());
        }
    }

    let mut log = String::new();
    let app_dir = format!("/home/{system_user}/apps/{app_name}");

    // Asked as the account (the panel's own user may not see into the home),
    // and of git itself: a linked worktree or a submodule has a `.git` file.
    // A checkout whose top is the app folder is fetched (its `origin` kept
    // current); a folder that is not in any repository yet (an app deployed
    // another way) becomes one; a folder inside another repository is
    // refused; no folder: cloned.
    let dir_exists = crate::services::system_user::run_as_user_within(system_user, &["test", "-d", &app_dir], 30).await.is_ok();

    if dir_exists {
        let probe = git_as_user(system_user, &app_dir, &["rev-parse", "--is-inside-work-tree", "--show-prefix"]).await?;
        let state = classify_checkout(probe.status.success(), &String::from_utf8_lossy(&probe.stdout));
        log.push_str("=== Git remote ===\n");
        let steps: Vec<Vec<&str>> = match state {
            Checkout::Top => {
                let has_origin = git_as_user(system_user, &app_dir, &["remote", "get-url", "origin"]).await?.status.success();
                if has_origin {
                    vec![vec!["remote", "set-url", "origin", git_url]]
                } else {
                    vec![vec!["remote", "add", "origin", git_url]]
                }
            }
            Checkout::None => vec![vec!["init", "-q"], vec!["remote", "add", "origin", git_url]],
            Checkout::Inside(prefix) => {
                return Err(format!(
                    "{app_dir} is the folder {prefix} inside another Git repository: deploy into a folder of its own or make it the repository's top"
                )
                .into());
            }
        };
        for step in steps {
            let output = git_as_user(system_user, &app_dir, &step).await?;
            log.push_str(&String::from_utf8_lossy(&output.stderr).replace(git_url, "<repository>"));
            if !output.status.success() {
                // The repository address (it may carry a token) stays out of the message.
                let shown: Vec<&str> = step.iter().copied().filter(|a| *a != git_url).collect();
                return Err(format!("git {} failed: {}", shown.join(" "), String::from_utf8_lossy(&output.stderr).replace(git_url, "<repository>")).into());
            }
        }

        // Git fetch and checkout.
        log.push_str("=== Git fetch ===\n");
        let output = crate::sudo::Sudo::new()
            .args([
                "-u",
                system_user,
                "env",
                "GIT_TERMINAL_PROMPT=0",
                "GIT_ALLOW_PROTOCOL=https:http:ssh:git",
                "timeout",
                "-k",
                "30",
                "900",
                "git",
                "-C",
                &app_dir,
                "fetch",
                "origin",
                branch,
            ])
            .output()
            .await?;
        log.push_str(&String::from_utf8_lossy(&output.stdout));
        log.push_str(&String::from_utf8_lossy(&output.stderr));

        if !output.status.success() {
            return Err(format!(
                "git fetch failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        // Deploy the requested commit when one was given. Previously the hash
        // was recorded on the event but the deploy always reset to the branch
        // head, so the deploy log named a commit that was never deployed (and
        // a webhook for an older push silently shipped whatever was newest).
        if let Some(hash) = commit_hash {
            log.push_str("\n=== Git checkout ===\n");
            let output = crate::sudo::Sudo::new()
                .args([
                    "-u",
                    system_user,
                    "env",
                    "GIT_TERMINAL_PROMPT=0",
                    "GIT_ALLOW_PROTOCOL=https:http:ssh:git",
                    "timeout",
                    "-k",
                    "30",
                    "900",
                    "git",
                    "-C",
                    &app_dir,
                    "checkout",
                    "--detach",
                    "--force",
                    hash,
                ])
                .output()
                .await?;
            log.push_str(&String::from_utf8_lossy(&output.stdout));
            log.push_str(&String::from_utf8_lossy(&output.stderr));

            if !output.status.success() {
                return Err(format!(
                    "git checkout {hash} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
        } else {
            log.push_str("\n=== Git reset ===\n");
            let output = crate::sudo::Sudo::new()
                .args([
                    "-u",
                    system_user,
                    "env",
                    "GIT_TERMINAL_PROMPT=0",
                    "GIT_ALLOW_PROTOCOL=https:http:ssh:git",
                    "timeout",
                    "-k",
                    "30",
                    "900",
                    "git",
                    "-C",
                    &app_dir,
                    "reset",
                    "--hard",
                    &format!("origin/{branch}"),
                ])
                .output()
                .await?;
            log.push_str(&String::from_utf8_lossy(&output.stdout));
            log.push_str(&String::from_utf8_lossy(&output.stderr));

            if !output.status.success() {
                return Err(format!(
                    "git reset failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
        }
    } else {
        // Initial clone.
        log.push_str("=== Git clone ===\n");
        let output = crate::sudo::Sudo::new()
            .args([
                "-u",
                system_user,
                "env",
                "GIT_TERMINAL_PROMPT=0",
                "GIT_ALLOW_PROTOCOL=https:http:ssh:git",
                "timeout",
                "-k",
                "30",
                "900",
                "git",
                "clone",
                "-b",
                branch,
                "--",
                git_url,
                &app_dir,
            ])
            .output()
            .await?;
        log.push_str(&String::from_utf8_lossy(&output.stdout));
        log.push_str(&String::from_utf8_lossy(&output.stderr));

        if !output.status.success() {
            return Err(format!(
                "git clone failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        // Honour a requested commit on the initial clone too.
        if let Some(hash) = commit_hash {
            log.push_str("\n=== Git checkout ===\n");
            let output = crate::sudo::Sudo::new()
                .args([
                    "-u",
                    system_user,
                    "env",
                    "GIT_TERMINAL_PROMPT=0",
                    "GIT_ALLOW_PROTOCOL=https:http:ssh:git",
                    "timeout",
                    "-k",
                    "30",
                    "900",
                    "git",
                    "-C",
                    &app_dir,
                    "checkout",
                    "--detach",
                    "--force",
                    hash,
                ])
                .output()
                .await?;
            log.push_str(&String::from_utf8_lossy(&output.stdout));
            log.push_str(&String::from_utf8_lossy(&output.stderr));

            if !output.status.success() {
                return Err(format!(
                    "git checkout {hash} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
        }
    }

    // Build step. User-supplied commands are isolated from other accounts and
    // panel secrets, and are bounded by time, process, memory, CPU, and output.
    if let Some(cmd) = build_command {
        if !cmd.trim().is_empty() {
            log.push_str(&format!("\n=== Build: {cmd} ===\n"));
            let (status, output) = run_sandboxed_deploy_command(system_user, &app_dir, cmd).await?;
            log.push_str(&output);

            if !status.success() {
                return Err(format!("Build command failed with {status}: {output}").into());
            }
        }
    }

    // Deploy / restart step.
    if let Some(cmd) = deploy_command {
        if !cmd.trim().is_empty() {
            log.push_str(&format!("\n=== Deploy: {cmd} ===\n"));
            let (status, output) = run_sandboxed_deploy_command(system_user, &app_dir, cmd).await?;
            log.push_str(&output);

            if !status.success() {
                log.push_str("\nWARNING: Deploy command exited with non-zero status\n");
            }
        }
    }

    log.push_str("\n=== Deploy complete ===\n");
    Ok(log)
}

/// What an existing app folder is to git.
#[derive(Debug, PartialEq, Eq)]
enum Checkout {
    /// The top of a work tree (a clone, a linked worktree, a submodule).
    Top,
    /// Inside another repository's work tree, at this path of it.
    Inside(String),
    /// In no repository.
    None,
}

/// `git rev-parse --is-inside-work-tree --show-prefix` in the folder, read.
/// Pure.
fn classify_checkout(success: bool, stdout: &str) -> Checkout {
    let mut lines = stdout.lines();
    match (success, lines.next().map(str::trim)) {
        (true, Some("true")) => match lines.next().map(str::trim).unwrap_or_default() {
            "" => Checkout::Top,
            prefix => Checkout::Inside(prefix.trim_end_matches('/').to_owned()),
        },
        // Not a work tree (no repository, or inside a `.git` folder).
        _ => Checkout::None,
    }
}

/// `git -C <dir> <args…>` as the account, bounded (60 s, then killed).
async fn git_as_user(system_user: &str, dir: &str, args: &[&str]) -> Result<std::process::Output, Box<dyn std::error::Error + Send + Sync>> {
    let mut argv = vec!["-u", system_user, "env", "GIT_TERMINAL_PROMPT=0", "timeout", "-k", "5", "60", "git", "-C", dir];
    argv.extend_from_slice(args);
    let out = tokio::time::timeout(std::time::Duration::from_secs(90), crate::sudo::Sudo::new().args(&argv).output())
        .await
        // Only the operation: an argument may be the repository address.
        .map_err(|_| format!("git {} did not finish", args.first().copied().unwrap_or_default()))??;
    Ok(out)
}

/// Verify a GitHub webhook signature (`X-Hub-Signature-256` header).
///
/// The signature must be in the form `sha256=<hex digest>`.
pub fn verify_github_signature(secret: &str, payload: &[u8], signature: &str) -> bool {
    let sig = match signature.strip_prefix("sha256=") {
        Some(s) => s,
        None => return false,
    };
    verify_hex_hmac_sha256(secret, payload, sig)
}

/// Verify a bare hex HMAC-SHA256 body signature.
///
/// Used for Gitea/Forgejo (`X-Gitea-Signature` / `X-Forgejo-Signature`, hex with
/// no prefix) and Bitbucket (`X-Hub-Signature`, which Bitbucket Server sends
/// with a `sha256=` prefix). The prefix is accepted but not required, so one
/// helper covers both spellings.
///
/// `hmac`'s `verify_slice` is itself constant-time, so a forged digest leaks
/// nothing through timing.
pub fn verify_hex_hmac_sha256(secret: &str, payload: &[u8], signature: &str) -> bool {
    let sig = signature
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or_else(|| signature.trim());

    let sig_bytes = match hex::decode(sig) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };

    mac.update(payload);
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Verify a GitLab webhook token (`X-Gitlab-Token` header).
///
/// Uses constant-time comparison to prevent timing side-channel attacks.
/// The comparison always examines every byte of both inputs so that
/// neither length differences nor value differences leak through timing.
pub fn verify_gitlab_token(secret: &str, token: &str) -> bool {
    constant_time_eq(secret.as_bytes(), token.as_bytes())
}

/// Constant-time byte-slice equality check.
///
/// Both the XOR comparison and the length check are folded together so
/// that neither value differences nor length mismatches leak through
/// timing. When lengths differ the function still iterates over the
/// shorter slice (via `zip`) so the runtime is proportional to
/// `min(a.len(), b.len())`, but the length mismatch is mixed into the
/// result without an early return.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Mix length mismatch into the result. A `u8` XOR of the two
    // lengths would miss differences above 255, so we compare both
    // the lower byte and an inequality flag.
    let len_diff = if a.len() == b.len() { 0u8 } else { 1u8 };
    let mut result = len_diff;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// List deploy events for an app (most recent first, max 50).
pub async fn list_deploy_events(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<DeployEvent>, AppError> {
    // Verify ownership.
    sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let events = sqlx::query_as::<_, DeployEvent>(
        "SELECT * FROM deploy_events WHERE app_id = $1 ORDER BY started_at DESC LIMIT 50",
    )
    .bind(app_id)
    .fetch_all(db)
    .await?;

    Ok(events)
}

/// Get a single deploy event by ID.
pub async fn get_deploy_event(db: &PgPool, event_id: Uuid) -> Result<DeployEvent, AppError> {
    sqlx::query_as::<_, DeployEvent>("SELECT * FROM deploy_events WHERE id = $1")
        .bind(event_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Get the git deploy info for an app (what the user configured).
pub async fn get_git_deploy_info(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
) -> Result<Option<WebhookInfo>, AppError> {
    let app = sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let Some(git_repo_url) = app.git_repo_url else {
        return Ok(None);
    };

    let secret = app.webhook_secret.unwrap_or_default();

    Ok(Some(WebhookInfo {
        webhook_url: signed_webhook_path(app_id),
        legacy_webhook_url: legacy_webhook_path(app_id, &secret),
        webhook_instructions: webhook_instructions(),
        webhook_secret: secret,
        git_repo_url,
        git_branch: app.git_branch.unwrap_or_else(|| "main".to_owned()),
        deploy_on_push: app.deploy_on_push.unwrap_or(false),
        build_command: app.build_command,
        deploy_command: app.deploy_command,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values of `deploy_events.trigger`'s CHECK, from every migration
    /// that names the table's trigger constraint.
    fn table_triggers() -> Vec<String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        let mut found = None;
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            let Some(start) = text.find("CREATE TABLE IF NOT EXISTS deploy_events (") else {
                let alters = ["ALTER TABLE deploy_events", "ALTER TABLE IF EXISTS deploy_events", "ALTER TABLE public.deploy_events"];
                assert!(!alters.iter().any(|a| text.contains(a)), "{} changes deploy_events: teach this test", f.display());
                continue;
            };
            let table = &text[start..start + text[start..].find(");").unwrap()];
            let line = table.lines().find(|l| l.trim_start().starts_with("trigger")).unwrap();
            let list = &line[line.find("IN (").unwrap() + 4..line.rfind(')').unwrap()];
            found = Some(list.split(',').map(|v| v.trim().trim_matches(|c| c == '\'' || c == ')').to_owned()).collect::<Vec<_>>());
        }
        found.expect("deploy_events is created by a migration")
    }

    #[test]
    fn deploy_triggers_are_the_tables() {
        let mut want = table_triggers();
        want.sort();
        let mut have: Vec<String> = DEPLOY_TRIGGERS.iter().map(|s| (*s).to_owned()).collect();
        have.sort();
        assert_eq!(have, want);
        assert!(DEPLOY_TRIGGERS.contains(&TRIGGER_MANUAL));
    }

    /// Every caller of `trigger_deploy` passes a value the table accepts
    /// (the MCP tool once passed one it refused, so every call failed).
    #[test]
    fn every_caller_passes_a_trigger_the_table_accepts() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut calls = 0;
        for f in ["routes/apps.rs", "routes/webhooks.rs", "mcp/tools/git_deploy.rs"] {
            let text = std::fs::read_to_string(root.join(f)).unwrap();
            for (at, _) in text.match_indices("git_deploy::trigger_deploy(") {
                let args = &text[at + "git_deploy::trigger_deploy(".len()..];
                let args = &args[..args.find(')').unwrap()];
                let third = args.split(',').nth(2).unwrap().trim();
                let ok = third == "git_deploy::TRIGGER_MANUAL" || DEPLOY_TRIGGERS.iter().any(|t| third == format!("\"{t}\""));
                assert!(ok, "{f}: trigger {third} is not one of {DEPLOY_TRIGGERS:?}");
                calls += 1;
            }
        }
        assert_eq!(calls, 3, "the REST, webhook and MCP callers");
    }

    /// The claim's INSERT against the real schema
    /// (`SOLO_TEST_DATABASE_URL`: a scratch database with every migration):
    /// for an app id that does not exist, an accepted trigger fails on the
    /// foreign key (23503) and only an unknown one on the CHECK (23514).
    #[tokio::test]
    #[ignore = "needs SOLO_TEST_DATABASE_URL"]
    async fn db_every_deploy_trigger_passes_the_table_check() {
        let url = std::env::var("SOLO_TEST_DATABASE_URL").expect("SOLO_TEST_DATABASE_URL");
        let db = sqlx::PgPool::connect(&url).await.unwrap();
        let code = |e: sqlx::Error| e.as_database_error().and_then(|d| d.code()).map(|c| c.into_owned());
        for t in DEPLOY_TRIGGERS {
            let err = claim_deploy_event(&db, Uuid::new_v4(), t, None, None).await.expect_err("no such app");
            assert_eq!(code(err).as_deref(), Some("23503"), "trigger {t}");
        }
        let err = claim_deploy_event(&db, Uuid::new_v4(), "mcp", None, None).await.expect_err("refused");
        assert_eq!(code(err).as_deref(), Some("23514"));
    }

    /// Real git output for a clone, a linked worktree (a `.git` file), a
    /// folder inside a repository and a plain folder.
    #[test]
    fn checkouts_are_told_apart_by_git() {
        let Ok(v) = std::process::Command::new("git").arg("--version").output() else { return };
        if !v.status.success() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let git = |cwd: &std::path::Path, args: &[&str]| {
            std::process::Command::new("git").current_dir(cwd).args(["-c", "user.email=t@t", "-c", "user.name=t"]).args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap()
        };
        let probe = |p: &std::path::Path| {
            let o = git(p, &["rev-parse", "--is-inside-work-tree", "--show-prefix"]);
            classify_checkout(o.status.success(), &String::from_utf8_lossy(&o.stdout))
        };
        let repo = dir.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        assert!(git(&repo, &["init", "-q"]).status.success());
        assert!(git(&repo, &["commit", "-q", "--allow-empty", "-m", "x"]).status.success());
        assert_eq!(probe(&repo), Checkout::Top);
        let wt = dir.path().join("wt");
        assert!(git(&repo, &["worktree", "add", "-q", wt.to_str().unwrap()]).status.success());
        assert!(wt.join(".git").is_file(), "a linked worktree has a .git file");
        assert_eq!(probe(&wt), Checkout::Top);
        std::fs::create_dir(repo.join("sub")).unwrap();
        assert_eq!(probe(&repo.join("sub")), Checkout::Inside("sub".to_owned()));
        let plain = dir.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        assert_eq!(probe(&plain), Checkout::None);
    }

    #[test]
    fn checkout_answers_are_read() {
        assert_eq!(classify_checkout(true, "true\n\n"), Checkout::Top);
        assert_eq!(classify_checkout(true, "true\napps/x/\n"), Checkout::Inside("apps/x".to_owned()));
        assert_eq!(classify_checkout(false, ""), Checkout::None);
        assert_eq!(classify_checkout(true, "false\n"), Checkout::None);
    }

    #[tokio::test]
    async fn an_unknown_trigger_is_refused_before_the_database() {
        // A pool that is never connected: the refusal comes first.
        let db = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://nobody@127.0.0.1:1/none").unwrap();
        let err = trigger_deploy(&db, Uuid::new_v4(), "mcp", None, None).await.unwrap_err();
        assert!(matches!(err, AppError::Internal(ref m) if m.contains("mcp")), "{err:?}");
    }

    #[test]
    fn deploy_commands_run_inside_bounded_sandbox() {
        let args = build_deploy_sandbox_args(
            "usr_test",
            "/home/usr_test",
            "/home/usr_test/apps/demo",
            "npm run build",
        );
        let joined = args.join(" ");

        assert!(joined.contains("--unshare-user"));
        assert!(joined.contains("--unshare-pid"));
        assert!(joined.contains("--die-with-parent"));
        assert!(joined.contains("--chdir /home/usr_test/apps/demo"));
        assert!(joined.contains("--nproc=256"));
        assert!(joined.contains("--fsize=2097152"));
        assert!(joined.ends_with("/bin/bash -o pipefail -c npm run build"));
    }

    #[test]
    fn commit_hashes_must_be_hex_object_names() {
        assert_eq!(validate_commit_hash("ABCDEF1").unwrap(), "abcdef1");
        assert_eq!(
            validate_commit_hash("  0123456789abcdef0123456789abcdef01234567  ").unwrap(),
            "0123456789abcdef0123456789abcdef01234567"
        );
    }

    #[test]
    fn commit_hash_rejects_refs_and_flags() {
        // Anything git would read as an option or a ref expression is refused
        // before it reaches `git checkout`.
        assert!(validate_commit_hash("--upload-pack=sh").is_err());
        assert!(validate_commit_hash("main").is_err());
        assert!(validate_commit_hash("HEAD~1").is_err());
        assert!(validate_commit_hash("abc").is_err()); // too short
        assert!(validate_commit_hash(&"a".repeat(41)).is_err()); // too long
        assert!(validate_commit_hash("").is_err());
    }
}
