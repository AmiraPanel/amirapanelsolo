//! WP-CLI wrapper — low-level functions for WordPress management.
//!
//! All commands are executed via `sudo -u {system_user} wp ...` with argument
//! arrays (no shell string interpolation) to prevent command injection.
//!
//! **Important:** WP-CLI uses `--key=value` syntax for all named parameters.
//! Space-separated `--key value` is NOT supported — WP-CLI treats the value
//! as a positional argument and the flag as empty/boolean.

use crate::error::AppError;

const WP_CLI_PATH: &str = "/usr/local/bin/wp";

/// Run a WP-CLI command as the given system user in the specified directory.
async fn wp_cmd(system_user: &str, wp_root: &str, args: &[String]) -> Result<String, AppError> {
    let path_arg = format!("--path={wp_root}");
    let mut cmd_args: Vec<&str> = vec!["-u", system_user, WP_CLI_PATH, &path_arg];
    cmd_args.extend(args.iter().map(|s| s.as_str()));

    let output = crate::sudo::Sudo::new()
        .args(&cmd_args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute wp-cli: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "wp-cli exited with {}: {}",
            output.status,
            stderr.trim()
        )))
    }
}

/// Any WP-CLI command as the given system user (arguments as an array).
pub async fn run(system_user: &str, wp_root: &str, args: &[&str]) -> Result<String, AppError> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    wp_cmd(system_user, wp_root, &args).await
}

/// Run a WP-CLI command as the given system user, feeding one secret value on
/// stdin instead of putting it on the command line.
///
/// WP-CLI's `--prompt=<arg>` reads the named parameter from STDIN when stdin
/// is not a TTY, which keeps passwords out of `/proc/<pid>/cmdline` where any
/// local user can read them for the lifetime of the process.
pub(crate) async fn wp_cmd_with_secret(
    system_user: &str,
    wp_root: &str,
    args: &[String],
    secret: &str,
) -> Result<String, AppError> {
    use tokio::io::AsyncWriteExt;

    // A newline would be read as the end of the prompted value (and the rest
    // as the answer to the next prompt), so reject it outright.
    if secret.contains('\n') || secret.contains('\r') {
        return Err(AppError::Validation(
            "Password must not contain line breaks".to_owned(),
        ));
    }

    let path_arg = format!("--path={wp_root}");
    let mut cmd_args: Vec<&str> = vec!["-u", system_user, WP_CLI_PATH, &path_arg];
    cmd_args.extend(args.iter().map(|s| s.as_str()));

    let mut child = crate::sudo::Sudo::new()
        .args(&cmd_args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to execute wp-cli: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{secret}\n").as_bytes())
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to send wp-cli input: {e}")))?;
        stdin
            .shutdown()
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to close wp-cli input: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute wp-cli: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "wp-cli exited with {}: {}",
            output.status,
            stderr.trim()
        )))
    }
}

/// Download WordPress core files.
pub async fn download_core(
    system_user: &str,
    wp_root: &str,
    version: Option<&str>,
) -> Result<(), AppError> {
    let mut args: Vec<String> = vec!["core".into(), "download".into()];
    if let Some(v) = version {
        args.push(format!("--version={v}"));
    }
    wp_cmd(system_user, wp_root, &args).await?;
    Ok(())
}

/// Create wp-config.php.
pub async fn create_config(
    system_user: &str,
    wp_root: &str,
    db_name: &str,
    db_user: &str,
    db_password: &str,
    table_prefix: &str,
) -> Result<(), AppError> {
    // `--dbpass` on the command line leaks the database password through
    // /proc/<pid>/cmdline; `--prompt=dbpass` takes it on stdin instead.
    let args: Vec<String> = vec![
        "config".into(),
        "create".into(),
        format!("--dbname={db_name}"),
        format!("--dbuser={db_user}"),
        format!("--dbhost=localhost"),
        format!("--dbprefix={table_prefix}"),
        "--prompt=dbpass".into(),
    ];
    wp_cmd_with_secret(system_user, wp_root, &args, db_password).await?;
    // wp-cli writes wp-config.php 0644: the database password and salts were
    // readable by every local user. 0640 as the site's own user (PHP-FPM runs
    // as that user; nginx never reads it).
    let wp_config = format!("{}/wp-config.php", wp_root.trim_end_matches('/'));
    if let Err(e) =
        crate::services::system_user::run_as_user(system_user, &["chmod", "640", "--", &wp_config]).await
    {
        tracing::warn!(path = %wp_config, error = %e, "could not restrict wp-config.php to 0640");
    }
    Ok(())
}

/// Install WordPress core (creates tables and sets up admin user).
pub async fn install_core(
    system_user: &str,
    wp_root: &str,
    url: &str,
    title: &str,
    admin_user: &str,
    admin_password: &str,
    admin_email: &str,
) -> Result<(), AppError> {
    // The WordPress admin password goes in on stdin (`--prompt=admin_password`)
    // rather than as an argument (arguments are visible in /proc).
    let args: Vec<String> = vec![
        "core".into(),
        "install".into(),
        format!("--url={url}"),
        format!("--title={title}"),
        format!("--admin_user={admin_user}"),
        format!("--admin_email={admin_email}"),
        "--skip-email".into(),
        "--prompt=admin_password".into(),
    ];
    wp_cmd_with_secret(system_user, wp_root, &args, admin_password).await?;
    Ok(())
}

/// Get the installed WordPress version.
pub async fn get_version(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(system_user, wp_root, &["core".into(), "version".into()]).await
}

/// Install a plugin.
pub async fn install_plugin(
    system_user: &str,
    wp_root: &str,
    plugin: &str,
    activate: bool,
) -> Result<(), AppError> {
    let mut args: Vec<String> = vec!["plugin".into(), "install".into(), plugin.into()];
    if activate {
        args.push("--activate".into());
    }
    wp_cmd(system_user, wp_root, &args).await?;
    Ok(())
}

/// List installed plugins (JSON output).
pub async fn list_plugins(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "list".into(), "--format=json".into()],
    )
    .await
}

/// Update a plugin.
pub async fn update_plugin(system_user: &str, wp_root: &str, plugin: &str) -> Result<(), AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "update".into(), plugin.into()],
    )
    .await?;
    Ok(())
}

/// Set a wp-config constant (e.g., DISALLOW_FILE_EDIT).
pub async fn config_set(
    system_user: &str,
    wp_root: &str,
    key: &str,
    value: &str,
    raw: bool,
) -> Result<(), AppError> {
    let mut args: Vec<String> = vec!["config".into(), "set".into()];
    if raw {
        args.push("--raw".into());
    }
    args.push(key.into());
    args.push(value.into());
    wp_cmd(system_user, wp_root, &args).await?;
    Ok(())
}

/// Update WordPress core.
pub async fn update_core(system_user: &str, wp_root: &str) -> Result<(), AppError> {
    wp_cmd(system_user, wp_root, &["core".into(), "update".into()]).await?;
    Ok(())
}

/// Update WordPress database after core update.
pub async fn update_db(system_user: &str, wp_root: &str) -> Result<(), AppError> {
    wp_cmd(system_user, wp_root, &["core".into(), "update-db".into()]).await?;
    Ok(())
}

/// Delete a plugin.
pub async fn delete_plugin(system_user: &str, wp_root: &str, plugin: &str) -> Result<(), AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "delete".into(), plugin.into()],
    )
    .await?;
    Ok(())
}

/// Regenerate salts in wp-config.php.
pub async fn shuffle_salts(system_user: &str, wp_root: &str) -> Result<(), AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["config".into(), "shuffle-salts".into()],
    )
    .await?;
    Ok(())
}

// ── Theme operations ────────────────────────────────────────────────

/// List installed themes (JSON output).
pub async fn list_themes(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["theme".into(), "list".into(), "--format=json".into()],
    )
    .await
}

/// Install a theme from wordpress.org.
pub async fn install_theme(
    system_user: &str,
    wp_root: &str,
    theme: &str,
    activate: bool,
) -> Result<String, AppError> {
    let mut args: Vec<String> = vec!["theme".into(), "install".into(), theme.into()];
    if activate {
        args.push("--activate".into());
    }
    wp_cmd(system_user, wp_root, &args).await
}

/// Activate an installed theme.
pub async fn activate_theme(
    system_user: &str,
    wp_root: &str,
    theme: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["theme".into(), "activate".into(), theme.into()],
    )
    .await
}

/// Delete a theme.
pub async fn delete_theme(
    system_user: &str,
    wp_root: &str,
    theme: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["theme".into(), "delete".into(), theme.into()],
    )
    .await
}

/// Update a theme.
pub async fn update_theme(
    system_user: &str,
    wp_root: &str,
    theme: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["theme".into(), "update".into(), theme.into()],
    )
    .await
}

/// Get the active theme (JSON output).
pub async fn get_active_theme(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "theme".into(),
            "list".into(),
            "--status=active".into(),
            "--format=json".into(),
        ],
    )
    .await
}

// ── Plugin extras ───────────────────────────────────────────────────

/// Activate a plugin.
pub async fn activate_plugin(
    system_user: &str,
    wp_root: &str,
    plugin: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "activate".into(), plugin.into()],
    )
    .await
}

/// Deactivate a plugin.
pub async fn deactivate_plugin(
    system_user: &str,
    wp_root: &str,
    plugin: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "deactivate".into(), plugin.into()],
    )
    .await
}

// ── Content operations ──────────────────────────────────────────────

/// Create a post/page. Returns the new post ID.
pub async fn create_post(
    system_user: &str,
    wp_root: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["post".into(), "create".into()];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--porcelain".into());
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Update a post/page.
pub async fn update_post(
    system_user: &str,
    wp_root: &str,
    post_id: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["post".into(), "update".into(), post_id.into()];
    cmd_args.extend_from_slice(args);
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Delete a post/page.
pub async fn delete_post(
    system_user: &str,
    wp_root: &str,
    post_id: &str,
    force: bool,
) -> Result<String, AppError> {
    let mut args: Vec<String> = vec!["post".into(), "delete".into(), post_id.into()];
    if force {
        args.push("--force".into());
    }
    wp_cmd(system_user, wp_root, &args).await
}

/// Get a single post (JSON output).
pub async fn get_post(system_user: &str, wp_root: &str, post_id: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "post".into(),
            "get".into(),
            post_id.into(),
            "--format=json".into(),
        ],
    )
    .await
}

/// List posts (JSON output).
pub async fn list_posts(
    system_user: &str,
    wp_root: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["post".into(), "list".into()];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--format=json".into());
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Update a post meta field.
pub async fn update_post_meta(
    system_user: &str,
    wp_root: &str,
    post_id: &str,
    key: &str,
    value: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "post".into(),
            "meta".into(),
            "update".into(),
            post_id.into(),
            key.into(),
            value.into(),
        ],
    )
    .await
}

// ── Menu operations ─────────────────────────────────────────────────

/// Create a navigation menu. Returns the new menu ID.
pub async fn create_menu(system_user: &str, wp_root: &str, name: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "menu".into(),
            "create".into(),
            name.into(),
            "--porcelain".into(),
        ],
    )
    .await
}

/// Delete a navigation menu.
pub async fn delete_menu(
    system_user: &str,
    wp_root: &str,
    menu_id: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["menu".into(), "delete".into(), menu_id.into()],
    )
    .await
}

/// List navigation menus (JSON output).
pub async fn list_menus(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["menu".into(), "list".into(), "--format=json".into()],
    )
    .await
}

/// Add an item to a navigation menu. Returns the new item ID.
pub async fn add_menu_item(
    system_user: &str,
    wp_root: &str,
    menu_id: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec![
        "menu".into(),
        "item".into(),
        "add-post".into(),
        menu_id.into(),
    ];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--porcelain".into());
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Add a custom link to a navigation menu. Returns the new item ID.
pub async fn add_menu_custom_item(
    system_user: &str,
    wp_root: &str,
    menu_id: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec![
        "menu".into(),
        "item".into(),
        "add-custom".into(),
        menu_id.into(),
    ];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--porcelain".into());
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Remove a menu item.
pub async fn remove_menu_item(
    system_user: &str,
    wp_root: &str,
    item_id: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "menu".into(),
            "item".into(),
            "delete".into(),
            item_id.into(),
        ],
    )
    .await
}

/// Assign a menu to a theme location.
pub async fn assign_menu_location(
    system_user: &str,
    wp_root: &str,
    menu_id: &str,
    location: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "menu".into(),
            "location".into(),
            "assign".into(),
            menu_id.into(),
            location.into(),
        ],
    )
    .await
}

/// List registered menu locations (JSON output).
pub async fn list_menu_locations(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "menu".into(),
            "location".into(),
            "list".into(),
            "--format=json".into(),
        ],
    )
    .await
}

// ── Option operations ───────────────────────────────────────────────

/// Get a WordPress option value.
pub async fn get_option(system_user: &str, wp_root: &str, key: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["option".into(), "get".into(), key.into()],
    )
    .await
}

/// Update a WordPress option.
pub async fn update_option(
    system_user: &str,
    wp_root: &str,
    key: &str,
    value: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["option".into(), "update".into(), key.into(), value.into()],
    )
    .await
}

/// List WordPress options (JSON output).
pub async fn list_options(
    system_user: &str,
    wp_root: &str,
    search: Option<&str>,
) -> Result<String, AppError> {
    let mut args: Vec<String> = vec!["option".into(), "list".into()];
    if let Some(s) = search {
        args.push(format!("--search={s}"));
    }
    args.push("--format=json".into());
    wp_cmd(system_user, wp_root, &args).await
}

/// Delete a WordPress option.
pub async fn delete_option(
    system_user: &str,
    wp_root: &str,
    key: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["option".into(), "delete".into(), key.into()],
    )
    .await
}

// ── User operations ─────────────────────────────────────────────────

/// Create a WordPress user, optionally setting the password via stdin.
/// Returns the new user ID.
///
/// `--user_pass=<pw>` would expose the new account's password in
/// `/proc/<pid>/cmdline`; `--prompt=user_pass` reads it from stdin instead.
pub async fn create_user(
    system_user: &str,
    wp_root: &str,
    username: &str,
    email: &str,
    args: &[String],
    password: Option<&str>,
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["user".into(), "create".into()];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--porcelain".into());
    if password.is_some() {
        cmd_args.push("--prompt=user_pass".into());
    }
    cmd_args.push(username.into());
    cmd_args.push(email.into());
    match password {
        Some(pw) => wp_cmd_with_secret(system_user, wp_root, &cmd_args, pw).await,
        None => wp_cmd(system_user, wp_root, &cmd_args).await,
    }
}

/// Get a single WordPress user (JSON output).
pub async fn get_user(system_user: &str, wp_root: &str, user_id: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "user".into(),
            "get".into(),
            user_id.into(),
            "--format=json".into(),
        ],
    )
    .await
}

/// List WordPress users (JSON output).
pub async fn list_users(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["user".into(), "list".into(), "--format=json".into()],
    )
    .await
}

/// Update a WordPress user, optionally setting the password via stdin.
///
/// See `create_user` — the password never reaches the argv.
pub async fn update_user(
    system_user: &str,
    wp_root: &str,
    user_id: &str,
    args: &[String],
    password: Option<&str>,
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["user".into(), "update".into(), user_id.into()];
    cmd_args.extend_from_slice(args);
    match password {
        Some(pw) => {
            cmd_args.push("--prompt=user_pass".into());
            wp_cmd_with_secret(system_user, wp_root, &cmd_args, pw).await
        }
        None => wp_cmd(system_user, wp_root, &cmd_args).await,
    }
}

/// Delete a WordPress user.
pub async fn delete_user(
    system_user: &str,
    wp_root: &str,
    user_id: &str,
    reassign: Option<&str>,
) -> Result<String, AppError> {
    let mut args: Vec<String> = vec![
        "user".into(),
        "delete".into(),
        user_id.into(),
        "--yes".into(),
    ];
    if let Some(r) = reassign {
        args.push(format!("--reassign={r}"));
    }
    wp_cmd(system_user, wp_root, &args).await
}

// ── Database operations ─────────────────────────────────────────────

/// Search and replace in the WordPress database.
pub async fn search_replace(
    system_user: &str,
    wp_root: &str,
    old_value: &str,
    new_value: &str,
    dry_run: bool,
) -> Result<String, AppError> {
    let mut args: Vec<String> = vec!["search-replace".into(), old_value.into(), new_value.into()];
    if dry_run {
        args.push("--dry-run".into());
    }
    wp_cmd(system_user, wp_root, &args).await
}

/// Export the WordPress database.
pub async fn db_export(system_user: &str, wp_root: &str, file: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["db".into(), "export".into(), file.into()],
    )
    .await
}

/// Import a SQL file into the WordPress database.
pub async fn db_import(system_user: &str, wp_root: &str, file: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["db".into(), "import".into(), file.into()],
    )
    .await
}

/// Optimize the WordPress database.
pub async fn db_optimize(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(system_user, wp_root, &["db".into(), "optimize".into()]).await
}

// ── Maintenance operations ──────────────────────────────────────────

/// Enable or disable maintenance mode.
pub async fn maintenance_mode(
    system_user: &str,
    wp_root: &str,
    enable: bool,
) -> Result<String, AppError> {
    let action = if enable { "activate" } else { "deactivate" };
    wp_cmd(
        system_user,
        wp_root,
        &["maintenance-mode".into(), action.into()],
    )
    .await
}

/// Verify WordPress core checksums.
pub async fn verify_checksums(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["core".into(), "verify-checksums".into()],
    )
    .await
}

/// Flush rewrite rules.
pub async fn flush_rewrite(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(system_user, wp_root, &["rewrite".into(), "flush".into()]).await
}

/// Update all plugins.
pub async fn update_all_plugins(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["plugin".into(), "update".into(), "--all".into()],
    )
    .await
}

/// Update all themes.
pub async fn update_all_themes(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["theme".into(), "update".into(), "--all".into()],
    )
    .await
}

/// List cron events (JSON output).
pub async fn cron_event_list(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "cron".into(),
            "event".into(),
            "list".into(),
            "--format=json".into(),
        ],
    )
    .await
}

/// Run a cron event by hook name.
pub async fn cron_event_run(
    system_user: &str,
    wp_root: &str,
    hook: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["cron".into(), "event".into(), "run".into(), hook.into()],
    )
    .await
}

/// Flush the object cache.
pub async fn cache_flush(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(system_user, wp_root, &["cache".into(), "flush".into()]).await
}

/// Delete all transients.
pub async fn transient_delete_all(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["transient".into(), "delete".into(), "--all".into()],
    )
    .await
}

// ── Export / Import ─────────────────────────────────────────────────

/// Export WXR content.
pub async fn export_content(
    system_user: &str,
    wp_root: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["export".into()];
    cmd_args.extend_from_slice(args);
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// Import WXR content.
pub async fn import_content(
    system_user: &str,
    wp_root: &str,
    file: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["import".into(), "--authors=create".into(), file.into()],
    )
    .await
}

// ── Media ───────────────────────────────────────────────────────────

/// Import media from a URL.
pub async fn media_import(
    system_user: &str,
    wp_root: &str,
    url: &str,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd_args: Vec<String> = vec!["media".into(), "import".into()];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--porcelain".into());
    cmd_args.push(url.into());
    wp_cmd(system_user, wp_root, &cmd_args).await
}

/// List media items (JSON output).
pub async fn list_media(system_user: &str, wp_root: &str, count: i64) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "post".into(),
            "list".into(),
            "--post_type=attachment".into(),
            format!("--posts_per_page={count}"),
            "--format=json".into(),
        ],
    )
    .await
}

/// Delete a media attachment.
pub async fn delete_media(
    system_user: &str,
    wp_root: &str,
    media_id: &str,
) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &[
            "post".into(),
            "delete".into(),
            media_id.into(),
            "--force".into(),
        ],
    )
    .await
}

// ── Config extras ───────────────────────────────────────────────────

/// Get a wp-config constant value.
pub async fn config_get(system_user: &str, wp_root: &str, key: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["config".into(), "get".into(), key.into()],
    )
    .await
}

/// List all wp-config constants (JSON output).
pub async fn config_list(system_user: &str, wp_root: &str) -> Result<String, AppError> {
    wp_cmd(
        system_user,
        wp_root,
        &["config".into(), "list".into(), "--format=json".into()],
    )
    .await
}
