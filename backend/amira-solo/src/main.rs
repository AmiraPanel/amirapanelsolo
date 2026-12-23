mod config;
mod error;
mod mcp;
mod middleware;
mod models;
mod oauth;
mod routes;
mod services;
mod state;
mod sudo;
mod tasks;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::http::{header, Method};
use sqlx::postgres::PgPoolOptions;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::mcp::session::McpSessionStore;
use crate::state::AppState;

/// What the command line asks for. Anything other than no arguments must not
/// start the panel (`amira-solo --version` must not start a second copy next
/// to the running service).
#[derive(Debug, PartialEq)]
enum Cli {
    Serve,
    Version,
    Help,
    /// `webmail-import-roundcube [--db <file>] [--dry-run] [--force] [--json]`:
    /// copy Roundcube's address books into Amira Webmail (run by the
    /// upgrade before Roundcube is removed). Never starts the panel.
    WebmailImportRoundcube(RoundcubeImportArgs),
    /// `reset-2fa [<email or username>]`: turn off two-factor sign-in for an
    /// owner who lost their authenticator (services::two_factor_reset).
    Reset2fa(crate::services::two_factor_reset::Reset2faArgs),
    /// `webserver convert nginx|miraserve`: write every site for the other
    /// web server (services::webserver::switch). Run by
    /// installer/solo/switch-webserver.sh, never by hand on a live server.
    WebserverConvert(crate::services::webserver::WebServer),
    /// `webserver foreign-files`: the Nginx files no panel writer produces
    /// (hand-made rules, custom snippets) and the rules of panel snippets
    /// MiraServe cannot take, one line each
    /// (services::webserver::foreign). Read only; the switch to MiraServe
    /// refuses while there are any.
    WebserverForeignFiles,
    /// `webserver rule-losses`: the IP block lists / Bot Protection rules a
    /// switch to MiraServe with address lists (0.1.11+) would not carry
    /// over, one line each (services::ip_filters). Read only.
    /// The target: MiraServe (no argument, or `miraserve`) or `nginx`.
    WebserverRuleLosses(crate::services::webserver::WebServer),
    /// `webserver probe-identity [nginx|miraserve]`: the visitor address the
    /// probes of a switch to that web server (none: an upgrade, the same
    /// server) claim, or nothing (`services::ip_filters::probe_identity`).
    /// Exit 3: an address is needed but a stored block covers it — the run
    /// must not start. Run by switch-webserver.sh and upgrade.sh.
    WebserverProbeIdentity(Option<crate::services::webserver::WebServer>),
    /// `webserver import-htaccess <site> <file> [--dry-run]` (root): convert
    /// one .htaccess file for a site with the panel's own converter and
    /// store the result as "Convert .htaccess" does. The free edition has
    /// no "Convert .htaccess" page (Solo Full); this command is its way in.
    WebserverImportHtaccess { site: String, file: String, dry_run: bool },
    /// `webserver rewrite-snippets [--site <domain>] [--dry-run]` (root):
    /// write the panel's own Nginx snippets again from the current settings,
    /// showing a diff per file first (services::webserver::snippet_rewrite).
    WebserverRewriteSnippets { site: Option<String>, dry_run: bool },
    /// `migrate-app-env`: the 1.28.6 upgrade step — app units exactly as
    /// 1.28.5 wrote them get their variables in root-only files; every other
    /// unit is left as it is (run by the upgrade as the panel's user).
    MigrateAppEnv,
    /// `suspend-marks`: a suspended site's Nginx file on standard input, the
    /// same file with the 503 in every server block on standard output (the
    /// upgrade completes sites suspended by an older version with it).
    SuspendMarks,
    Unknown(String),
}

#[derive(Debug, PartialEq)]
struct RoundcubeImportArgs {
    db: String,
    dry_run: bool,
    force: bool,
    json: bool,
}

fn parse_cli(args: &[String]) -> Cli {
    match args.first().map(String::as_str) {
        None => Cli::Serve,
        Some("--version" | "-V" | "version") => Cli::Version,
        Some("--help" | "-h" | "help") => Cli::Help,
        Some("webmail-import-roundcube") => {
            let mut parsed = RoundcubeImportArgs {
                db: crate::services::webmail::roundcube::DEFAULT_DB.to_owned(),
                dry_run: false,
                force: false,
                json: false,
            };
            let mut rest = args[1..].iter();
            while let Some(a) = rest.next() {
                match a.as_str() {
                    "--dry-run" => parsed.dry_run = true,
                    "--force" => parsed.force = true,
                    "--json" => parsed.json = true,
                    "--db" => match rest.next() {
                        Some(path) if !path.is_empty() => parsed.db = path.clone(),
                        _ => return Cli::Unknown("--db needs a file".to_owned()),
                    },
                    other => return Cli::Unknown(other.to_owned()),
                }
            }
            Cli::WebmailImportRoundcube(parsed)
        }
        Some("webserver") => match (args.get(1).map(String::as_str), args.get(2).map(String::as_str), args.len()) {
            (Some("convert"), Some("nginx"), 3) => Cli::WebserverConvert(crate::services::webserver::WebServer::Nginx),
            (Some("convert"), Some("miraserve"), 3) => Cli::WebserverConvert(crate::services::webserver::WebServer::MiraServe),
            (Some("foreign-files"), None, 2) => Cli::WebserverForeignFiles,
            (Some("rule-losses"), None, 2) | (Some("rule-losses"), Some("miraserve"), 3) => Cli::WebserverRuleLosses(crate::services::webserver::WebServer::MiraServe),
            (Some("rule-losses"), Some("nginx"), 3) => Cli::WebserverRuleLosses(crate::services::webserver::WebServer::Nginx),
            (Some("probe-identity"), None, 2) => Cli::WebserverProbeIdentity(None),
            (Some("probe-identity"), Some("nginx"), 3) => Cli::WebserverProbeIdentity(Some(crate::services::webserver::WebServer::Nginx)),
            (Some("probe-identity"), Some("miraserve"), 3) => Cli::WebserverProbeIdentity(Some(crate::services::webserver::WebServer::MiraServe)),
            (Some("import-htaccess"), Some(site), 4 | 5) if !site.starts_with('-') => {
                let file = args[3].clone();
                match args.get(4).map(String::as_str) {
                    None => Cli::WebserverImportHtaccess { site: site.to_owned(), file, dry_run: false },
                    Some("--dry-run") => Cli::WebserverImportHtaccess { site: site.to_owned(), file, dry_run: true },
                    Some(other) => Cli::Unknown(format!("webserver import-htaccess: unknown option {other}")),
                }
            }
            (Some("rewrite-snippets"), _, _) => {
                let (mut site, mut dry_run) = (None, false);
                let mut rest = args[2..].iter();
                while let Some(a) = rest.next() {
                    match a.as_str() {
                        "--dry-run" => dry_run = true,
                        "--site" => match rest.next() {
                            Some(s) if !s.starts_with('-') => site = Some(s.clone()),
                            _ => return Cli::Unknown("webserver rewrite-snippets: --site needs a domain".to_owned()),
                        },
                        other => return Cli::Unknown(format!("webserver rewrite-snippets: unknown option {other}")),
                    }
                }
                Cli::WebserverRewriteSnippets { site, dry_run }
            }
            _ => Cli::Unknown("webserver: use 'webserver convert nginx|miraserve', 'webserver foreign-files', 'webserver rule-losses', 'webserver import-htaccess <site> <file> [--dry-run]' or 'webserver rewrite-snippets [--site <domain>] [--dry-run]'".to_owned()),
        },
        Some("migrate-app-env") if args.len() == 1 => Cli::MigrateAppEnv,
        Some("suspend-marks") if args.len() == 1 => Cli::SuspendMarks,
        Some("reset-2fa") => match crate::services::two_factor_reset::parse_args(&args[1..]) {
            Ok(parsed) => Cli::Reset2fa(parsed),
            Err(e) => Cli::Unknown(e),
        },
        Some(other) => Cli::Unknown(other.to_owned()),
    }
}

/// The configuration file the panel reads.
fn config_path() -> &'static str {
    if Path::new("/opt/amira-solo/config/solo.toml").exists() {
        "/opt/amira-solo/config/solo.toml"
    } else {
        "./config/solo.toml"
    }
}

/// `amira-solo webmail-import-roundcube`: see
/// `services::webmail::roundcube`. Exits non-zero when the import could not
/// complete, so the upgrade keeps Roundcube.
async fn run_roundcube_import(a: RoundcubeImportArgs) -> Result<(), Box<dyn std::error::Error>> {
    use crate::services::webmail::roundcube;
    let config = Config::load(Path::new(config_path()))?;
    crate::services::webserver::init(&config);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&config.database.url)
        .await
        .map_err(|e| format!("failed to connect to database: {e}"))?;
    if !a.force && !a.dry_run {
        if let Some(at) = roundcube::already_imported(&pool).await? {
            if a.json {
                let at_value = serde_json::from_str::<serde_json::Value>(&at).unwrap_or_else(|_| at.clone().into());
                println!("{}", serde_json::json!({ "already_imported": at_value }));
            } else {
                println!("Roundcube data was already imported ({at}); nothing to do (use --force to import again)");
            }
            return Ok(());
        }
    }
    let report = roundcube::import(&pool, Path::new(&a.db), a.dry_run).await?;
    if a.json {
        println!("{}", serde_json::to_string(&report)?);
        return Ok(());
    }
    let verb = if a.dry_run { "would import" } else { "imported" };
    println!(
        "Roundcube {verb}: {} mailbox(es) of {} Roundcube user(s); contacts read {}, created {}, updated {}, unchanged {}, unusable {}; identities {}",
        report.mailboxes_imported,
        report.roundcube_users,
        report.contacts_read,
        report.contacts_created,
        report.contacts_updated,
        report.contacts_unchanged,
        report.contacts_invalid,
        report.identities_applied,
    );
    if !report.missing_mailboxes.is_empty() {
        println!("skipped (mailbox no longer exists): {}", report.missing_mailboxes.join(", "));
    }
    Ok(())
}

/// What every writer of web server files needs to know in a command-line
/// run, as the panel's own start does it: the paths (broken-site isolation)
/// and the database (the site context of the root helper's `config-put`).
fn remember_web_writer_context(config: &Config, pool: &sqlx::PgPool) {
    crate::services::nginx::remember_paths(&config.paths);
    crate::services::nginx::remember_db(pool);
}

/// `amira-solo webserver convert <target>`: see `services::webserver::switch`.
/// Prints one line per site; `Ok(false)` when a site could not be converted.
/// The panel's names and port the switch will write to `[web.miraserve]`
/// once the conversion succeeds (`AMIRA_SWITCH_PANEL_HOSTS`: comma
/// separated; `AMIRA_SWITCH_PANEL_PORT`). The conversion writes the panel
/// site with them, so MiraServe answers the panel by its addresses from its
/// first request. Values already in solo.toml are replaced only by non-empty
/// ones; a port that is not a number is ignored.
fn apply_switch_panel_env(cfg: &mut crate::config::MiraserveConfig, hosts: Option<&str>, port: Option<&str>) {
    let names: Vec<String> = hosts
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.len() <= 255 && !h.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\'))
        .map(str::to_owned)
        .collect();
    if !names.is_empty() {
        cfg.panel_hosts = names;
    }
    if let Some(p) = port.and_then(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0) {
        cfg.panel_port = Some(p);
    }
}

async fn run_webserver_convert(target: crate::services::webserver::WebServer) -> Result<bool, Box<dyn std::error::Error>> {
    let mut config = Config::load(Path::new(config_path()))?;
    if target == crate::services::webserver::WebServer::MiraServe {
        apply_switch_panel_env(
            &mut config.web.miraserve,
            std::env::var("AMIRA_SWITCH_PANEL_HOSTS").ok().as_deref(),
            std::env::var("AMIRA_SWITCH_PANEL_PORT").ok().as_deref(),
        );
    }
    crate::services::webserver::init_as(target, &config);
    // Run by the switch, which holds the maintenance lock exclusively.
    crate::services::maintenance::set_switch_child();
    // The conversion lives only as long as its switch: it relies on the
    // switch's locks, so it ends at once when the switch is gone.
    if let Some(pid) = std::env::var("AMIRA_SWITCH_PID").ok().and_then(|p| p.parse::<u32>().ok()) {
        std::thread::spawn(move || loop {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                eprintln!("amira-solo webserver convert: the switch (process {pid}) has ended — stopped");
                std::process::exit(3);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
    }
    let pool = PgPoolOptions::new().max_connections(2).connect(&config.database.url).await?;
    crate::services::webserver::set_db(pool.clone());
    // The proxies the web server trusts (Cloudflare's ranges, loopback while
    // a tunnel is set up), as the panel has them: the converted MiraServe
    // configuration names them from its first request.
    crate::services::real_ip::reload(&pool).await;
    // Nginx files go through the root helper's config-put, which needs each
    // site's account, ports and id from the database.
    remember_web_writer_context(&config, &pool);
    let report = crate::services::webserver::switch::convert(&config, &pool, target).await?;
    for domain in &report.converted {
        println!("ok      {domain}");
    }
    for (domain, why) in &report.failed {
        println!("FAILED  {domain}: {why}");
    }
    for note in &report.notes {
        println!("note    {note}");
    }
    println!("{} site(s) written for {}, {} failed", report.converted.len(), target.as_str(), report.failed.len());
    Ok(report.failed.is_empty())
}

/// `amira-solo webserver foreign-files`: see `services::webserver::foreign`.
/// Prints one line per file; nothing when there is none.
async fn run_webserver_foreign_files() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(Path::new(config_path()))?;
    let pool = PgPoolOptions::new().max_connections(1).connect(&config.database.url).await?;
    for line in crate::services::webserver::foreign::list(&config.paths, &pool).await? {
        println!("{line}");
    }
    // And the panel snippets' rules MiraServe cannot take (AI Guard blocks,
    // Convert .htaccess for Nginx; `foreign::not_carried`).
    for f in crate::services::webserver::foreign::not_carried(&config.paths, &pool).await? {
        println!("{}", f.line());
    }
    Ok(())
}

/// `amira-solo webserver rule-losses`: see `services::ip_filters::not_carried_lines`.
/// Prints one line per rule; nothing when every rule is carried over.
/// `rule-losses nginx`: the rules Nginx would leave out
/// (`services::bot_protection::nginx_losses`).
async fn run_webserver_rule_losses(target: crate::services::webserver::WebServer) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(Path::new(config_path()))?;
    let pool = PgPoolOptions::new().max_connections(1).connect(&config.database.url).await?;
    let lines = match target {
        crate::services::webserver::WebServer::MiraServe => crate::services::ip_filters::not_carried_lines(&pool).await?,
        crate::services::webserver::WebServer::Nginx => crate::services::bot_protection::nginx_losses(&pool).await?,
    };
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

/// `amira-solo webserver probe-identity [nginx|miraserve]`: see
/// [`Cli::WebserverProbeIdentity`]. Prints the address or nothing.
/// `Ok(Err(why))`: no address may be used (exit 3).
async fn run_webserver_probe_identity(target: Option<crate::services::webserver::WebServer>) -> Result<Result<(), String>, Box<dyn std::error::Error>> {
    use crate::services::webserver::WebServer;
    let config = Config::load(Path::new(config_path()))?;
    let current = match config.web.server {
        crate::config::WebServerKind::Nginx => WebServer::Nginx,
        crate::config::WebServerKind::Miraserve => WebServer::MiraServe,
    };
    // Neither server is MiraServe (an upgrade on Nginx, for one): no
    // visitor address, and no database asked.
    if current != WebServer::MiraServe && target.unwrap_or(current) != WebServer::MiraServe {
        return Ok(Ok(()));
    }
    // What the running MiraServe configuration says (nothing on Nginx).
    let live = if current == WebServer::MiraServe {
        match std::fs::read_to_string(&config.web.miraserve.config_path) {
            Ok(text) => crate::services::ip_filters::probe_needs(&text),
            Err(e) => return Err(format!("{}: {e}", config.web.miraserve.config_path).into()),
        }
    } else {
        crate::services::ip_filters::ProbeNeeds::default()
    };
    let pool = PgPoolOptions::new().max_connections(1).acquire_timeout(std::time::Duration::from_secs(10)).connect(&config.database.url).await?;
    Ok(match crate::services::ip_filters::probe_identity(&pool, current, target.unwrap_or(current), live).await {
        Ok(Some(address)) => {
            println!("{address}");
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(why) => Err(why),
    })
}

/// `amira-solo webserver rewrite-snippets [--site <domain>] [--dry-run]`
/// (as root or as the panel's user; it works as the panel's user either way —
/// the installed `amira-solo` launcher already runs it so): every panel
/// snippet the switch's check
/// cannot verify, with a diff, then — without `--dry-run` — the ones whose
/// setting is on written from the settings in one Nginx transaction.
/// `Ok(false)`: nothing was written although there was something to write.
async fn run_rewrite_snippets(site: Option<&str>, dry_run: bool) -> Result<bool, Box<dyn std::error::Error>> {
    // Root or the panel's user (anyone else is refused here).
    drop_to_panel_user(Path::new(config_path()))?;
    let config = Config::load(Path::new(config_path()))?;
    crate::services::webserver::init(&config);
    let pool = PgPoolOptions::new().max_connections(2).acquire_timeout(std::time::Duration::from_secs(10)).connect(&config.database.url).await?;
    crate::services::webserver::set_db(pool.clone());
    remember_web_writer_context(&config, &pool);
    use crate::services::webserver::snippet_rewrite::{self, Plan};
    let plans = snippet_rewrite::plan(&config.paths, &pool, site).await?;
    if plans.is_empty() {
        println!("Nothing to do: every panel snippet holds what the panel writes from its settings.");
        return Ok(true);
    }
    for p in &plans {
        println!("{}", p.describe());
    }
    let n = plans.iter().filter(|p| matches!(p, Plan::Rewrite { .. })).count();
    if dry_run {
        println!("Dry run: nothing was written ({n} file(s) would be).");
        return Ok(true);
    }
    match snippet_rewrite::apply(&config.paths, &pool, &plans).await {
        Ok(done) => {
            println!("{} file(s) written on {} site(s); Nginx checked and reloaded after each site.", done.written, done.sites_done.len());
            for f in &done.changed_meanwhile {
                println!("not written (its setting changed meanwhile; run the command again): {f}");
            }
            if let Some(why) = &done.stopped_at {
                eprintln!("Stopped at {why}. That site and the sites after it were not changed; run the command again when the cause is fixed.");
            }
            Ok(done.changed_meanwhile.is_empty() && done.stopped_at.is_none())
        }
        Err(e) => {
            eprintln!("Nothing was changed: {e}");
            Ok(false)
        }
    }
}

/// The owner of the panel's configuration file: the panel's user. Never root
/// (that would mean files the panel cannot read).
fn panel_owner(config: &Path) -> Result<(u32, u32), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(config).map_err(|e| format!("{}: {e}", config.display()))?;
    if meta.uid() == 0 {
        return Err(format!("{} belongs to root, not to the panel's user: give it back (chown amira:amira) first", config.display()));
    }
    Ok((meta.uid(), meta.gid()))
}

/// Root → the panel's user (its groups too), for the rest of the process.
/// Already that user: nothing to do. Another user: refused.
fn drop_to_panel_user(config: &Path) -> Result<(), String> {
    let (uid, gid) = panel_owner(config)?;
    // SAFETY: plain libc calls; their results are checked.
    unsafe {
        let me = libc::geteuid();
        if me == uid {
            return Ok(());
        }
        if me != 0 {
            return Err("run it as root or as the panel's user".to_owned());
        }
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return Err(format!("no user with id {uid}"));
        }
        if libc::initgroups((*pw).pw_name, gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            return Err(format!("could not become the panel's user (uid {uid}): {}", std::io::Error::last_os_error()));
        }
        if libc::geteuid() != uid || libc::setuid(0) == 0 {
            return Err("could not drop root for good".to_owned());
        }
    }
    Ok(())
}


/// The Community build has no `.htaccess` converter (it is a Solo Full
/// module), so the command says so instead of doing nothing.
async fn run_import_htaccess(_site: &str, _file: &str, _dry_run: bool) -> Result<bool, Box<dyn std::error::Error>> {
    Err("this build has no .htaccess converter (it is part of Solo Full)".into())
}

/// `amira-solo reset-2fa`: see `services::two_factor_reset`.
async fn run_reset_2fa(
    a: crate::services::two_factor_reset::Reset2faArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(Path::new(config_path()))?;
    crate::services::webserver::init(&config);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&config.database.url)
        .await
        .map_err(|e| format!("failed to connect to database: {e}"))?;
    let outcome = crate::services::two_factor_reset::run(&pool, &a).await?;
    if outcome.was_enabled {
        println!("Two-factor sign-in reset.");
    } else {
        println!("Two-factor sign-in was not enabled; any unfinished setup was cleared.");
    }
    println!("  Account:  {} ({})", outcome.username, outcome.email);
    println!(
        "  Browser sessions signed out: {} (MCP connectors and API keys keep working).",
        outcome.sessions_signed_out
    );
    println!("  Log in with the password alone, then set up 2FA again in Account → Security.");
    Ok(())
}

/// `amira-solo migrate-app-env`: see `services::apps::migrate_app_env_units`.
async fn run_migrate_app_env() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(Path::new(config_path()))?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&config.database.url)
        .await
        .map_err(|e| format!("failed to connect to database: {e}"))?;
    // One line per unit, as it happens: an interrupted run says what it did.
    crate::services::apps::migrate_app_env_units(&pool, &config.paths.home_base, |line| {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}").and_then(|()| out.flush());
    })
    .await?;
    Ok(())
}

fn edition() -> &'static str {
    if cfg!(feature = "full") {
        "Full"
    } else {
        "Community"
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli(&args) {
        Cli::Serve => {}
        Cli::Version => {
            println!("amira-solo {} ({})", env!("CARGO_PKG_VERSION"), edition());
            return Ok(());
        }
        Cli::Help => {
            println!(
                "amira-solo {} ({})\n\nUsage: amira-solo [--version | --help]\n       amira-solo webmail-import-roundcube [--db <roundcube.db>] [--dry-run] [--force] [--json]\n       amira-solo reset-2fa [<email or username>]   (lost authenticator: turn 2FA off; run as root)\n       amira-solo webserver import-htaccess <site> <file> [--dry-run]   (convert one .htaccess file for a site; run as root)\n\nWith no arguments it runs the panel; normally systemd starts it\n(systemctl status amira-solo).",
                env!("CARGO_PKG_VERSION"),
                edition()
            );
            return Ok(());
        }
        Cli::WebmailImportRoundcube(a) => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            if let Err(e) = run_roundcube_import(a).await {
                eprintln!("amira-solo: Roundcube import failed: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::SuspendMarks => {
            use std::io::{Read as _, Write as _};
            let mut text = String::new();
            let done = std::io::stdin()
                .take((16 << 20) + 1)
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())
                .and_then(|n| if n > 16 << 20 { Err("larger than 16 MiB".to_owned()) } else { Ok(()) })
                .and_then(|()| crate::services::nginx::render_suspended_server_block(&text, "the site").map_err(|e| e.to_string()))
                .and_then(|out| std::io::stdout().write_all(out.as_bytes()).map_err(|e| e.to_string()));
            if let Err(e) = done {
                eprintln!("amira-solo: suspend-marks: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::WebserverConvert(target) => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            match run_webserver_convert(target).await {
                Ok(true) => return Ok(()),
                Ok(false) => std::process::exit(1),
                Err(e) => {
                    eprintln!("amira-solo: webserver convert failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cli::WebserverForeignFiles => {
            if let Err(e) = run_webserver_foreign_files().await {
                eprintln!("amira-solo: webserver foreign-files failed: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::WebserverProbeIdentity(target) => match run_webserver_probe_identity(target).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(why)) => {
                eprintln!("amira-solo: {why}");
                std::process::exit(3);
            }
            Err(e) => {
                eprintln!("amira-solo: webserver probe-identity failed: {e}");
                std::process::exit(1);
            }
        },
        Cli::WebserverRuleLosses(target) => {
            if let Err(e) = run_webserver_rule_losses(target).await {
                eprintln!("amira-solo: webserver rule-losses failed: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::WebserverImportHtaccess { site, file, dry_run } => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            match run_import_htaccess(&site, &file, dry_run).await {
                Ok(true) => return Ok(()),
                Ok(false) => std::process::exit(1),
                Err(e) => {
                    eprintln!("amira-solo: webserver import-htaccess failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cli::WebserverRewriteSnippets { site, dry_run } => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            match run_rewrite_snippets(site.as_deref(), dry_run).await {
                Ok(true) => return Ok(()),
                Ok(false) => std::process::exit(1),
                Err(e) => {
                    eprintln!("amira-solo: webserver rewrite-snippets failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cli::MigrateAppEnv => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            if let Err(e) = run_migrate_app_env().await {
                eprintln!("amira-solo: migrate-app-env failed: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::Reset2fa(a) => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
                .with_writer(std::io::stderr)
                .init();
            if let Err(e) = run_reset_2fa(a).await {
                eprintln!("amira-solo: reset-2fa failed: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Cli::Unknown(arg) => {
            eprintln!("amira-solo: unknown argument '{arg}' (try --help)");
            std::process::exit(2);
        }
    }

    // Install rustls crypto provider (required by instant-acme / reqwest).
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls CryptoProvider");

    // Load .env file if present (development convenience).
    let _ = dotenvy::dotenv();

    // Initialise structured logging.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    tracing::info!("Amira Solo starting...");

    // Resolve configuration file path.
    let config_path = config_path();

    tracing::info!(path = config_path, "loading configuration");

    let config = Config::load(Path::new(config_path))?;
    // Nginx (default) or MiraServe (`[web] server`), before anything
    // touches the web server.
    crate::services::webserver::init(&config);
    if let Some(email) = config.email.clone() {
        let _ = crate::services::email::RUNTIME_CONFIG.set(email);
    }

    // Create the PostgreSQL connection pool.
    let db = PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .min_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .idle_timeout(std::time::Duration::from_secs(300))
        .connect(&config.database.url)
        .await;
    let db = match db {
        Ok(db) => db,
        Err(e) => {
            return Err(format!("failed to connect to database: {e}").into());
        }
    };

    tracing::info!("database connection pool established");

    crate::services::webserver::set_db(db.clone());
    // The proxies the web server trusts (Cloudflare's ranges, loopback while
    // a tunnel is set up), before any task can write MiraServe's
    // configuration: the first apply at start names them as they are.
    crate::services::real_ip::reload(&db).await;

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port)
        .parse()
        .map_err(|e| format!("invalid listen address: {e}"))?;

    let http_client = reqwest::Client::new();

    // Amira Webmail: off (503) unless solo.toml has a usable [webmail].
    let webmail = crate::services::webmail::Webmail::from_config(config.webmail.as_ref());
    if let Some(wm) = &webmail {
        crate::services::webmail::set_runtime(wm);
        wm.spawn_maintenance(db.clone());
    }

    let mcp_sessions = Arc::new(McpSessionStore::new());
    mcp_sessions.spawn_cleanup_task();

    // Load initial license limits (fall back to free tier on error).
    let initial_limits = match crate::services::license::get_license_status(&db).await {
        Ok(status) => {
            tracing::info!(product = %status.product, "license loaded");
            status.limits
        }
        Err(_) => {
            tracing::info!("no license found, using free tier limits");
            crate::services::license::free_limits()
        }
    };

    let state = Arc::new(AppState {
        db: db.clone(),
        config: config.clone(),
        http_client,
        scan_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        goaccess_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        docker_build_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        rate_limiter: crate::middleware::rate_limit::RateLimiter::new(),
        cached_hostname: Arc::new(tokio::sync::RwLock::new(
            crate::services::settings::CachedHostname::new(),
        )),
        mcp_sessions,
        cached_license_limits: Arc::new(tokio::sync::RwLock::new(initial_limits)),
        webmail,
    });

    // Docker builds a restart killed would block every later deploy. Before
    // the background tasks: the supervision's first tick must not see their
    // rows half-way.
    crate::services::docker::fail_interrupted_builds(&db).await;
    // ...and Compose stacks a restart left marked busy (no helper outlives
    // the panel's cgroup).
    // This process's token: busy marks of another process are stale.
    crate::services::compose_stacks::note_process_start();
    crate::services::compose_stacks::clear_interrupted_markers(&db).await;

    // ── Spawn background tasks (merged from amira-daemon) ───────────────
    tasks::spawn_all(
        db.clone(),
        config.clone(),
        Some(state.cached_license_limits.clone()),
    )
    .await;
    // Server → Reboot → Scheduled reboot (checks every minute).
    crate::services::reboot_schedule::spawn(state.clone());
    // Docker Compose stacks deployed before pinning: converted.
    crate::services::compose_stacks::spawn_legacy_converter(state.clone());
    // Server → OS Updates: automatic security updates and the maintenance
    // window (checks every minute; both editions).
    crate::services::os_updates::spawn(state.clone());
    // Firewall → Fail2ban Whitelist: re-applied after fail2ban restarts.
    crate::services::fail2ban_whitelist::spawn(db.clone());
    // Apps' startup mode (Auto/Manual) after a reboot.
    {
        let db = db.clone();
        tokio::spawn(async move { crate::services::apps::reconcile_boot_state(&db).await });
    }
    // Postfix: who may send as a forwarder address is rebuilt from the panel's
    // records at every start (an install or upgrade seeded it from the raw
    // alias map, cross-account forwarders included).
    if let Some(email_cfg) = state.config.email.clone() {
        let db = db.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::services::postfix::rebuild_virtual_aliases(&db, &email_cfg).await {
                tracing::warn!(error = %e, "Postfix alias and sender-login maps not rebuilt at start");
            }
        });
    }
    // Nginx: the paths the broken-site isolation of reloads uses.
    crate::services::nginx::remember_paths(&state.config.paths);
    crate::services::nginx::remember_db(&state.db);
    // Local-proxy changes a restart left pending: settled at start and every
    // minute (after remember_db: the writes need the site context).
    {
        let (db, config) = (db.clone(), config.clone());
        tokio::spawn(crate::services::local_proxy::recovery_loop(db, config));
    }
    // Sites left proxying to a freed port (a container removed while
    // published): served from their files again.
    tokio::spawn(crate::services::site_backends::mend_orphaned_sites(db.clone(), state.config.clone()));
    tokio::spawn(crate::services::accounts::check_id_prefixes(db.clone()));
    // MySQL: once, rewrite pre-escape wildcard grants on panel databases.
    crate::services::mysql_db::spawn_escape_legacy_grants_once(db.clone(), state.config.mysql.clone());
    // Load balancers: once per policy version, switch off customer backends
    // that point at loopback/private addresses (they predate the check).
    {
        let db = db.clone();
        let paths = state.config.paths.clone();
        tokio::spawn(async move {
            crate::services::load_balancer::revalidate_backends_once(&db, &paths).await;
            // Upstreams named after the balancer id.
            crate::services::load_balancer::migrate_upstream_names(&db, &paths).await;
            crate::services::load_balancer::resync_localhost_backends_once(&db, &paths).await;
        });
    }

    // ── Build the router ────────────────────────────────────────────────

    let cors = {
        let base = CorsLayer::new()
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                "Mcp-Session-Id".parse().unwrap(),
                "Last-Event-ID".parse().unwrap(),
                "MCP-Protocol-Version".parse().unwrap(),
            ])
            .expose_headers([
                "Mcp-Session-Id".parse::<axum::http::HeaderName>().unwrap(),
                header::WWW_AUTHENTICATE,
            ])
            .max_age(std::time::Duration::from_secs(86400));

        if let Some(ref origins) = state.config.server.cors_origins {
            let allowed: Vec<_> = origins
                .split(',')
                .filter_map(|s| s.trim().parse::<axum::http::HeaderValue>().ok())
                .collect();
            if allowed.is_empty() {
                base
            } else {
                tracing::info!(origins = %origins, "CORS: allowing configured origins");
                base.allow_origin(allowed)
            }
        } else {
            base
        }
    };


    let app = routes::build_router(state.clone()).layer(cors);
    let app = app.layer(TraceLayer::new_for_http());

    tracing::info!(%addr, "Amira Solo server starting");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    // Close database pool on shutdown.
    db.close().await;

    tracing::info!("Amira Solo stopped");
    Ok(())
}

async fn shutdown_signal() {
    tokio::signal::ctrl_c().await.ok();
    tracing::info!("shutdown signal received, gracefully stopping...");
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    /// The switch's panel names reach the converted panel site; empty or
    /// unusable values keep what solo.toml has.
    #[test]
    fn switch_panel_env_sets_names_and_port() {
        let mut cfg = crate::config::MiraserveConfig::default();
        apply_switch_panel_env(&mut cfg, Some("192.168.1.69, [2001:db8::4],panel.example.com,"), Some("3080"));
        assert_eq!(cfg.panel_hosts, vec!["192.168.1.69", "[2001:db8::4]", "panel.example.com"]);
        assert_eq!(cfg.panel_port, Some(3080));

        let mut kept = crate::config::MiraserveConfig::default();
        kept.panel_hosts = vec!["203.0.113.7".into()];
        kept.panel_port = Some(8443);
        apply_switch_panel_env(&mut kept, Some(""), Some("x"));
        apply_switch_panel_env(&mut kept, None, Some("0"));
        assert_eq!(kept.panel_hosts, vec!["203.0.113.7"]);
        assert_eq!(kept.panel_port, Some(8443));

        let mut odd = crate::config::MiraserveConfig::default();
        apply_switch_panel_env(&mut odd, Some("a b,\"q\",ok.example"), None);
        assert_eq!(odd.panel_hosts, vec!["ok.example"]);
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The documented `sudo amira-solo webserver rewrite-snippets` runs,
    /// through the installed launcher, AS THE PANEL'S USER
    /// (`runuser -u amira`). The command runs as the panel's owner: the user
    /// that owns the configuration file passes, as it is (the launcher's
    /// shape).
    #[test]
    fn rewrite_snippets_runs_as_the_panel_user_as_the_launcher_starts_it() {
        let launcher = include_str!("../../../installer/solo/lib/miraserve.sh");
        assert!(launcher.contains("exec runuser -u ${AMIRA_USER:-amira} -- \"${AMIRA_HOME}/bin/amira-solo\" \"\\$@\""), "the launcher's shape");
        let src = include_str!("main.rs");
        let f = &src[src.find("async fn run_rewrite_snippets").unwrap()..];
        let f = &f[..f.find("\n}\n").unwrap()];
        assert!(!f.contains("geteuid"), "no root-only check before drop_to_panel_user");
        assert!(f.contains("drop_to_panel_user(Path::new(config_path()))?;"));
        // SAFETY: a plain libc call.
        if unsafe { libc::geteuid() } == 0 {
            return; // as root this would change the test's user
        }
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("solo.toml");
        std::fs::write(&conf, "").unwrap();
        assert_eq!(drop_to_panel_user(&conf), Ok(()), "the panel's own user (owner of the config) runs it");
    }

    /// The root helper's `config-put` needs the database for each site's
    /// account. Every command-line path that writes web server files must
    /// set the writer's context first.
    #[test]
    fn command_line_web_writers_set_the_writer_context() {
        let src = include_str!("main.rs");
        // run_import_htaccess is Solo Full (the Community tree has no such
        // function). Search definitions at the start of a line, not this list.
        let mut writers = vec!["async fn run_webserver_convert("];
        if cfg!(feature = "full") {
            writers.push("async fn run_import_htaccess(");
        }
        for f in writers {
            let start = src.find(&format!("\n{f}")).map(|i| i + 1).unwrap_or_else(|| panic!("{f} not found"));
            let body = &src[start..];
            let end = body.find("\n}\n").expect("end of the function");
            let body = &body[..end];
            let ctx = body.find("remember_web_writer_context(").unwrap_or_else(|| panic!("{f} does not call remember_web_writer_context"));
            for writer in ["switch::convert(", "AppState {"] {
                if let Some(w) = body.find(writer) {
                    assert!(ctx < w, "{f}: the writer context must be set before {writer}");
                }
            }
        }
    }

    #[test]
    fn version_and_help_never_serve() {
        assert_eq!(parse_cli(&args(&[])), Cli::Serve);
        assert_eq!(parse_cli(&args(&["--version"])), Cli::Version);
        assert_eq!(parse_cli(&args(&["-V"])), Cli::Version);
        assert_eq!(parse_cli(&args(&["--help"])), Cli::Help);
        assert_eq!(parse_cli(&args(&["-h"])), Cli::Help);
        assert_eq!(parse_cli(&args(&["--port"])), Cli::Unknown("--port".to_owned()));
    }

    #[test]
    fn roundcube_import_arguments() {
        assert_eq!(
            parse_cli(&args(&["webmail-import-roundcube"])),
            Cli::WebmailImportRoundcube(RoundcubeImportArgs {
                db: crate::services::webmail::roundcube::DEFAULT_DB.to_owned(),
                dry_run: false,
                force: false,
                json: false,
            })
        );
        assert_eq!(
            parse_cli(&args(&["webmail-import-roundcube", "--db", "/tmp/x.db", "--dry-run", "--json"])),
            Cli::WebmailImportRoundcube(RoundcubeImportArgs {
                db: "/tmp/x.db".to_owned(),
                dry_run: true,
                force: false,
                json: true,
            })
        );
        assert!(matches!(parse_cli(&args(&["webmail-import-roundcube", "--db"])), Cli::Unknown(_)));
        assert!(matches!(parse_cli(&args(&["webmail-import-roundcube", "--serve"])), Cli::Unknown(_)));
    }

    #[test]
    fn reset_2fa_arguments() {
        use crate::services::two_factor_reset::Reset2faArgs;
        assert_eq!(parse_cli(&args(&["reset-2fa"])), Cli::Reset2fa(Reset2faArgs { account: None }));
        assert_eq!(parse_cli(&args(&["migrate-app-env"])), Cli::MigrateAppEnv);
        assert_eq!(parse_cli(&args(&["suspend-marks"])), Cli::SuspendMarks);
        assert!(matches!(parse_cli(&args(&["migrate-app-env", "x"])), Cli::Unknown(_)));
        assert_eq!(
            parse_cli(&args(&["reset-2fa", "me@example.com"])),
            Cli::Reset2fa(Reset2faArgs { account: Some("me@example.com".to_owned()) })
        );
        assert!(matches!(parse_cli(&args(&["reset-2fa", "--force"])), Cli::Unknown(_)));
    }

    /// "Convert .htaccess" is a Solo Full page (the API answers 403
    /// solo_full_required on the free edition); root has this command.
    /// The command works as the owner of the panel's configuration, never
    /// as root (whose files the panel cannot read).
    #[test]
    fn the_panel_user_is_the_owner_of_its_configuration() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("solo.toml");
        std::fs::write(&f, "").unwrap();
        let (uid, _) = panel_owner(&f).unwrap();
        assert_eq!(uid, unsafe { libc::geteuid() });
        // As that user already: nothing changes, no error.
        assert!(drop_to_panel_user(&f).is_ok());
        assert!(panel_owner(&tmp.path().join("none.toml")).is_err());
    }

    #[test]
    fn import_htaccess_arguments() {
        assert_eq!(
            parse_cli(&args(&["webserver", "import-htaccess", "a.example", "/root/.htaccess"])),
            Cli::WebserverImportHtaccess { site: "a.example".to_owned(), file: "/root/.htaccess".to_owned(), dry_run: false }
        );
        assert_eq!(
            parse_cli(&args(&["webserver", "import-htaccess", "a.example", "/root/.htaccess", "--dry-run"])),
            Cli::WebserverImportHtaccess { site: "a.example".to_owned(), file: "/root/.htaccess".to_owned(), dry_run: true }
        );
        assert!(matches!(parse_cli(&args(&["webserver", "import-htaccess", "a.example"])), Cli::Unknown(_)));
        assert!(matches!(parse_cli(&args(&["webserver", "import-htaccess", "a.example", "f", "--force"])), Cli::Unknown(_)));
        assert!(matches!(parse_cli(&args(&["webserver", "import-htaccess", "--dry-run", "f"])), Cli::Unknown(_)));
    }

    #[test]
    fn foreign_files_takes_no_arguments() {
        assert_eq!(parse_cli(&args(&["webserver", "foreign-files"])), Cli::WebserverForeignFiles);
        assert_eq!(parse_cli(&args(&["webserver", "rule-losses"])), Cli::WebserverRuleLosses(crate::services::webserver::WebServer::MiraServe));
        assert_eq!(parse_cli(&args(&["webserver", "rule-losses", "miraserve"])), Cli::WebserverRuleLosses(crate::services::webserver::WebServer::MiraServe));
        assert_eq!(parse_cli(&args(&["webserver", "rule-losses", "nginx"])), Cli::WebserverRuleLosses(crate::services::webserver::WebServer::Nginx));
        assert!(matches!(parse_cli(&args(&["webserver", "rule-losses", "x"])), Cli::Unknown(_)));
        assert_eq!(parse_cli(&args(&["webserver", "probe-identity"])), Cli::WebserverProbeIdentity(None));
        assert_eq!(parse_cli(&args(&["webserver", "probe-identity", "nginx"])), Cli::WebserverProbeIdentity(Some(crate::services::webserver::WebServer::Nginx)));
        assert_eq!(parse_cli(&args(&["webserver", "probe-identity", "miraserve"])), Cli::WebserverProbeIdentity(Some(crate::services::webserver::WebServer::MiraServe)));
        assert!(matches!(parse_cli(&args(&["webserver", "probe-identity", "x"])), Cli::Unknown(_)));
        assert_eq!(parse_cli(&args(&["webserver", "rewrite-snippets"])), Cli::WebserverRewriteSnippets { site: None, dry_run: false });
        assert_eq!(
            parse_cli(&args(&["webserver", "rewrite-snippets", "--site", "a.example", "--dry-run"])),
            Cli::WebserverRewriteSnippets { site: Some("a.example".to_owned()), dry_run: true }
        );
        assert!(matches!(parse_cli(&args(&["webserver", "rewrite-snippets", "--site"])), Cli::Unknown(_)));
        assert!(matches!(parse_cli(&args(&["webserver", "rewrite-snippets", "--all"])), Cli::Unknown(_)));
        assert!(matches!(parse_cli(&args(&["webserver", "foreign-files", "x"])), Cli::Unknown(_)));
    }
}
