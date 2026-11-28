//! Composer + Artisan CLI wrappers.
//!
//! All commands are executed via `sudo -u {system_user} ...` with argument
//! arrays (no shell string interpolation) to prevent command injection.

use crate::error::AppError;

const COMPOSER_PATH: &str = "/usr/local/bin/composer";

/// Run a Composer command as the given system user in the specified directory.
pub async fn composer_cmd(
    system_user: &str,
    working_dir: &str,
    args: &[String],
    home_dir: &str,
) -> Result<String, AppError> {
    let composer_home = format!("{home_dir}/.composer");

    let mut cmd_args: Vec<&str> = vec!["-u", system_user, COMPOSER_PATH];
    cmd_args.extend(args.iter().map(|s| s.as_str()));

    let output = crate::sudo::Sudo::new()
        .args(&cmd_args)
        .current_dir(working_dir)
        .env("COMPOSER_HOME", &composer_home)
        .env("HOME", home_dir)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute composer: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "composer exited with {}: {}",
            output.status,
            stderr.trim()
        )))
    }
}

/// Create a new project via `composer create-project`.
pub async fn create_project(
    system_user: &str,
    project_dir: &str,
    package: &str,
    home_dir: &str,
) -> Result<String, AppError> {
    let args: Vec<String> = vec![
        "create-project".into(),
        package.into(),
        project_dir.into(),
        "--no-interaction".into(),
        "--prefer-dist".into(),
        "--no-dev".into(),
    ];
    // Run from the parent directory; composer create-project creates the target dir.
    let parent = std::path::Path::new(project_dir)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "/tmp".to_owned());
    composer_cmd(system_user, &parent, &args, home_dir).await
}

/// Install dependencies in an existing project.
pub async fn install_deps(
    system_user: &str,
    project_dir: &str,
    home_dir: &str,
) -> Result<String, AppError> {
    let args: Vec<String> = vec![
        "install".into(),
        "--no-interaction".into(),
        "--optimize-autoloader".into(),
    ];
    composer_cmd(system_user, project_dir, &args, home_dir).await
}

/// Run a `php artisan` command as the given system user.
///
/// Uses the domain's LSPHP binary to match the PHP version configured for the domain.
pub async fn artisan_cmd(
    system_user: &str,
    project_dir: &str,
    args: &[String],
    php_version: &str,
) -> Result<String, AppError> {
    let php_bin = format!("/usr/bin/php{php_version}");
    let artisan_path = format!("{project_dir}/artisan");

    let mut cmd_args: Vec<&str> = vec!["-u", system_user, &php_bin, &artisan_path];
    cmd_args.extend(args.iter().map(|s| s.as_str()));

    let output = crate::sudo::Sudo::new()
        .args(&cmd_args)
        .current_dir(project_dir)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute artisan: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Artisan may output useful info to stdout even on failure
        let combined = if stdout.is_empty() {
            stderr.trim().to_string()
        } else {
            format!("{}\n{}", stdout.trim(), stderr.trim())
        };
        Err(AppError::SystemCommand(format!(
            "artisan exited with {}: {}",
            output.status, combined
        )))
    }
}
