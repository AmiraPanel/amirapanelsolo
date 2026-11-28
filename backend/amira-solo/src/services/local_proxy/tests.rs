use super::*;

fn config() -> Config {
    // The example leaves out the hosting PostgreSQL password (the installer writes it).
    let text = include_str!("../../../../../config/solo.toml.example").replace("[postgres_user]\n", "[postgres_user]\nadmin_password = \"x\"\n");
    let mut c: Config = toml::from_str(&text).expect("the example solo.toml parses");
    c.server.port = 3090;
    // (`[panel] port` as an older solo.toml has it: not there. 3080 must be
    // refused all the same — the test no longer sets it.)
    c.panel.port = None;
    c
}

#[test]
fn ports_out_of_range_or_of_the_panel_are_refused() {
    let c = config();
    for p in [-1, 0, 80, 443, 1023, 65536, 100_000] {
        assert_eq!(port_refusal(p, &c).as_deref(), Some("The port must be a number from 1024 to 65535."), "{p}");
    }
    assert_eq!(port_refusal(3090, &c).as_deref(), Some("Port 3090 is the panel's own backend."));
    assert_eq!(port_refusal(3080, &c).as_deref(), Some("Port 3080 is the panel's own HTTPS port."));
    let mut ms = c.clone();
    ms.web.miraserve.panel_port = Some(8443);
    assert_eq!(port_refusal(8443, &ms).as_deref(), Some("Port 8443 is the panel's own HTTPS port."));
    // The databases and mail filters of the security checkup's list.
    for (p, name) in [(3306, "MySQL"), (5432, "PostgreSQL (panel)"), (5433, "PostgreSQL"), (6379, "Redis"), (8081, "PowerDNS API"), (4190, "ManageSieve"), (11333, "Rspamd")] {
        let why = port_refusal(p, &c).unwrap_or_else(|| panic!("{p} is taken"));
        assert!(why.contains(name), "{p}: {why}");
    }
    // Ranges the panel hands out: terminal/code-server, Docker, apps.
    assert_eq!(port_refusal(10042, &c).as_deref(), Some("Ports 10000-10999 are for the panel's terminal and code editor sessions."));
    // The editors' own listeners, a
    // panel database on another port, 3080 without `[panel] port`.
    assert_eq!(port_refusal(11042, &c).as_deref(), Some("Ports 11000-11999 are for the panel's code editor sessions."));
    let mut other_db = c.clone();
    other_db.database.url = "postgres://amira_solo:x@127.0.0.1:5544/amira_solo".to_owned();
    assert_eq!(port_refusal(5544, &other_db).as_deref(), Some("Port 5544 is used by PostgreSQL (panel) on this server."));
    let mut set_port = c.clone();
    set_port.panel.port = Some(8444);
    assert_eq!(port_refusal(8444, &set_port).as_deref(), Some("Port 8444 is the panel's own HTTPS port."));
    assert!(port_refusal(13501, &c).is_some_and(|w| w.contains("13000-13999") && w.contains("Docker")));
    assert!(port_refusal(12000, &c).is_some_and(|w| w.contains("12000-12999") && w.contains("deploy it as an app")));
    // The services of the production servers this was made for, and the edges.
    for p in [18877, 3084, 1024, 8080, 65535] {
        assert_eq!(port_refusal(p, &c), None, "{p}");
    }
}

#[test]
fn one_owner_per_website() {
    assert_eq!(other_owner_text("a.test", Owners::default()), None);
    let app = other_owner_text("a.test", Owners { apps: 1, ..Owners::default() }).unwrap();
    assert_eq!(app, "a.test is already served by an app of the panel. Remove it first (or use that instead): a website goes to one app only.");
    assert!(other_owner_text("a.test", Owners { containers: 2, ..Owners::default() }).unwrap().contains("a Docker container"));
    assert!(other_owner_text("a.test", Owners { stacks: 1, ..Owners::default() }).unwrap().contains("a Docker Compose stack"));
    assert!(other_owner_text("a.test", Owners { balancers: 1, ..Owners::default() }).unwrap().contains("a load balancer"));
    assert_eq!(
        taken_text("a.test", 18877),
        "a.test is sent to a local app on 127.0.0.1:18877 (domain page, \"Send this website to a local app\"). Turn that off first: a website goes to one app only."
    );
}

#[test]
fn the_preview_says_what_visitors_get() {
    let on = visitors_with_proxy("https://a.test", 18877, true, false);
    assert!(on.contains("http://127.0.0.1:18877") && on.contains("WebSocket") && on.contains("certificate") && !on.contains("502"), "{on}");
    let down = visitors_with_proxy("https://a.test", 18877, false, true);
    assert!(down.contains("502 Bad Gateway") && down.contains("suspended"), "{down}");
    let off = visitors_with_files("https://a.test", "/home/usr_a/public_html/a.test", "8.3", Some(18877), false);
    assert!(off.contains("/home/usr_a/public_html/a.test") && off.contains("PHP 8.3") && off.contains("keeps running"), "{off}");
    assert!(not_listening_text(3084).contains("The setting is kept"));
}

#[test]
fn the_old_port_is_allowed_only_while_a_change_runs() {
    let held = |d: &str| IN_FLIGHT.lock().unwrap().as_ref().and_then(|m| m.get(d).copied());
    {
        let _f = InFlight::hold("Shop.Test", Some(3084));
        assert_eq!(held("shop.test"), Some(3084));
        let _none = InFlight::hold("other.test", None);
        assert_eq!(held("other.test"), None);
    }
    assert_eq!(held("shop.test"), None, "gone when the change ends");
}

/// The root helper takes a site's proxy to a loopback port only when the
/// port is in the list the panel passes (`write_context`): the local proxy
/// port must be in it, or every write of such a site is refused.
#[test]
fn the_root_helper_takes_the_proxy_site_only_with_its_port() {
    let site = nginx::generate_proxy_server_block("lp.test", "127.0.0.1:18877", "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges", None, None, false);
    let check = |ports: &str| {
        use std::io::Write as _;
        let (script, prefix) = crate::sudo::helper_paths();
        let mut child = std::process::Command::new("python3")
            .arg("-I")
            .arg(script)
            .args(["content-check", "/etc/nginx/sites-available/lp.test.conf", "usr_admin", ports, crate::sudo::TEST_SITE_ID])
            .env("AMIRA_ROOTFS_DRYRUN", "1")
            .env("AMIRA_ROOTFS_PREFIX", prefix)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(site.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (ok, err) = check("12001,18877");
    assert!(ok, "accepted with the port: {err}");
    let (ok, err) = check("12001");
    assert!(!ok && err.contains("not this site's own backend"), "refused without it: {err}");
}

/// Nothing this feature writes is a file `foreign-files` would list: it
/// writes no snippet of its own and no file name of its own.
#[test]
fn it_writes_no_file_of_its_own() {
    let src = include_str!("../local_proxy.rs");
    for needle in ["write_include", "snippets_dir", "/etc/nginx/"] {
        assert!(!src.contains(needle), "local_proxy.rs names {needle}");
    }
}

// ── With a database ────────────────────────────────────────────────────
//
// `LOCAL_PROXY_TEST_DATABASE_URL=postgres://… cargo test -p amira-solo --lib
// -- --ignored local_proxy::tests::db_ --test-threads=1` on a database with
// every migration of backend/amira-solo/migrations applied. No sudo runs:
// the web server parts are recorded (crate::sudo::record_sudo).
// Run each `db_` test on its own (`--exact <name>`): the panel's database
// handles are process-wide (OnceLock), so a second test that calls `set`
// or `clear` in the same process waits on the first test's dead pool.

async fn test_db() -> PgPool {
    let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
    sqlx::postgres::PgPoolOptions::new().max_connections(4).connect(&url).await.expect("test database")
}

struct Fixture {
    account: Uuid,
    user: String,
}

async fn account(db: &PgPool) -> Fixture {
    let tag = Uuid::new_v4().simple().to_string();
    let user = format!("usr_lp{}", &tag[..8]);
    let account: Uuid = sqlx::query_scalar(
        "INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $3, 'active') RETURNING id",
    )
    .bind(format!("{tag}@lp.test"))
    .bind(&user)
    .bind(&user)
    .fetch_one(db)
    .await
    .unwrap();
    Fixture { account, user }
}

async fn domain(db: &PgPool, f: &Fixture, name: &str) -> Domain {
    let name = format!("{}-{name}", &Uuid::new_v4().simple().to_string()[..8]);
    let id: Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, $3, '8.2') RETURNING id")
        .bind(f.account)
        .bind(&name)
        .bind(format!("/home/{}/public_html/{name}", f.user))
        .fetch_one(db)
        .await
        .unwrap();
    crate::services::domains::get_domain(db, id).await.unwrap()
}

#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_apps_balancers_and_the_local_proxy_refuse_each_other() {
    let db = test_db().await;
    let f = account(&db).await;
    let files = domain(&db, &f, "files.test").await;
    let with_app = domain(&db, &f, "app.test").await;
    let with_lb = domain(&db, &f, "lb.test").await;
    let with_container = domain(&db, &f, "box.test").await;
    let with_stack = domain(&db, &f, "stack.test").await;
    sqlx::query("INSERT INTO apps (account_id, domain_id, name, app_type, port, status) VALUES ($1, $2, $3, 'nodejs', NULL, 'running')")
        .bind(f.account)
        .bind(with_app.id)
        .bind(format!("a{}", &Uuid::new_v4().simple().to_string()[..8]))
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO load_balancers (account_id, domain_id, name) VALUES ($1, $2, 'main')").bind(f.account).bind(with_lb.id).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO docker_containers (account_id, name, image, domain_id, status) VALUES ($1, $2, 'nginx', $3, 'running')")
        .bind(f.account)
        .bind(format!("c{}", &Uuid::new_v4().simple().to_string()[..8]))
        .bind(with_container.id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user) VALUES ($1, $2, $3, $4, '/x', $5)")
        .bind(f.account)
        .bind(with_stack.id)
        .bind(&with_stack.domain)
        .bind(format!("p{}", &Uuid::new_v4().simple().to_string()[..8]))
        .bind(&f.user)
        .execute(&db)
        .await
        .unwrap();

    // The local proxy refuses a domain another app of the panel serves.
    assert_eq!(other_owner(&db, &files).await.unwrap(), None);
    for (d, what) in [(&with_app, "an app"), (&with_lb, "a load balancer"), (&with_container, "a Docker container"), (&with_stack, "a Docker Compose stack")] {
        let why = other_owner(&db, d).await.unwrap().unwrap_or_else(|| panic!("{} has {what}", d.domain));
        assert!(why.contains(what), "{why}");
    }
    let refused = set(&db, &config(), &with_app, 18877).await.unwrap_err().to_string();
    assert!(refused.contains("already served by an app") && refused.starts_with("validation error"), "{refused}");
    assert_eq!(port_of(&db, with_app.id).await.unwrap(), None, "a refused set stores nothing");

    // And the others refuse a domain sent to a local app.
    store(&db, files.id, Some(&Row { port: 18877, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    assert_eq!(port_of(&db, files.id).await.unwrap(), Some(18877));
    let e = refuse_if_set(&db, files.id).await.unwrap_err().to_string();
    assert!(e.contains(&files.domain) && e.contains("127.0.0.1:18877") && e.contains("Turn that off first"), "{e}");
    refuse_if_set(&db, with_app.id).await.unwrap();
    let e = crate::services::load_balancer::create_load_balancer(
        &db,
        f.account,
        files.id,
        serde_json::from_value(serde_json::json!({ "name": "main", "backends": [] })).unwrap(),
        &files.domain,
        &config().paths,
        true,
    )
    .await
    .err()
    .expect("a balancer on a local-proxy domain is refused")
    .to_string();
    assert!(e.contains("Turn that off first"), "{e}");

    // Removing an app never touches the setting, clearing it never touches theirs.
    sqlx::query("UPDATE apps SET status = 'deleted' WHERE domain_id = $1").bind(with_app.id).execute(&db).await.unwrap();
    assert_eq!(port_of(&db, files.id).await.unwrap(), Some(18877));
    assert_eq!(owners(&db, with_app.id).await.unwrap(), Owners::default(), "a deleted app is no owner");
    store(&db, files.id, None).await.unwrap();
    assert_eq!(owners(&db, with_lb.id).await.unwrap().balancers, 1);

    // The database refuses a port below 1024 by itself.
    assert!(sqlx::query("INSERT INTO domain_local_proxies (domain_id, port) VALUES ($1, 80)").bind(with_lb.id).execute(&db).await.is_err());

    // Deleting the domain deletes the row.
    store(&db, files.id, Some(&Row { port: 3084, spa_fallback: true, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    sqlx::query("DELETE FROM domains WHERE id = $1").bind(files.id).execute(&db).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM domain_local_proxies WHERE domain_id = $1").bind(files.id).fetch_one(&db).await.unwrap();
    assert_eq!(left, 0);
}

/// A switch writes each site from `switch::ROWS_SQL`: the owner's local
/// proxy wins over a stale `web_proxy_sites` row and over an old app port,
/// in both directions (the query is the same for either target).
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_switch_writes_the_local_proxy_site_on_its_port() {
    let db = test_db().await;
    let f = account(&db).await;
    let lp = domain(&db, &f, "lp.test").await;
    let plain = domain(&db, &f, "plain.test").await;
    let app = domain(&db, &f, "withapp.test").await;
    store(&db, lp.id, Some(&Row { port: 18877, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    sqlx::query("INSERT INTO web_proxy_sites (domain, port) VALUES ($1, 9999), ($2, 13501) ON CONFLICT (domain) DO UPDATE SET port = EXCLUDED.port")
        .bind(&lp.domain)
        .bind(&app.domain)
        .execute(&db)
        .await
        .unwrap();
    let ports: HashMap<String, Option<i32>> = webserver::switch::proxy_ports(&db).await.unwrap().into_iter().collect();
    assert_eq!(ports[&lp.domain], Some(18877), "the owner's setting wins");
    assert_eq!(ports[&plain.domain], None, "a files site stays one");
    assert_eq!(ports[&app.domain], Some(13501), "other proxy sites as before");
    // The root helper's port list for the site's own file.
    assert_eq!(ports_for_site_file(&db, lp.id, &lp.domain).await, vec![18877]);
    {
        let _f = InFlight::hold(&lp.domain, Some(3084));
        assert_eq!(ports_for_site_file(&db, lp.id, &lp.domain).await, vec![18877, 3084]);
    }
    assert!(ports_for_site_file(&db, plain.id, &plain.domain).await.is_empty());
}

/// A database the migration has not reached: the other writers go on (no
/// local proxy anywhere), the feature itself says what to do.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_an_unmigrated_database_keeps_the_other_writers() {
    let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
    let admin = test_db().await;
    sqlx::query("CREATE SCHEMA IF NOT EXISTS lp_unmigrated").execute(&admin).await.unwrap();
    let opts: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let db = sqlx::postgres::PgPoolOptions::new().max_connections(2).connect_with(opts.options([("search_path", "lp_unmigrated")])).await.unwrap();
    let id = Uuid::new_v4();
    assert_eq!(port_of(&db, id).await.unwrap(), None);
    refuse_if_set(&db, id).await.unwrap();
    assert!(ports_for_site_file(&db, id, "x.test").await.is_empty());
    let e = row_of(&db, id).await.unwrap_err().to_string();
    assert!(e.contains("run the panel upgrade"), "{e}");
    let e = store(&db, id, None).await.unwrap_err().to_string();
    assert!(e.contains("domain_local_proxies is missing"), "{e}");
}

/// The whole `set` and `clear` on Nginx with sudo recorded: the row, the
/// site-kind record, and the site file written through the root helper
/// with the local port in its port list — the new port on `set`, the old
/// one still while `clear` writes the files site back.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_set_and_clear_on_nginx_write_the_site_with_its_port() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "site.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;

    let (r, calls) = crate::sudo::record_sudo(set(&db, &c, &d, 18877)).await;
    let st = r.unwrap_or_else(|e| panic!("set: {e}"));
    assert!(st.enabled && st.port == Some(18877) && st.changed == Some(true), "{st:?}");
    let kind: Option<i32> = sqlx::query_scalar("SELECT port FROM web_proxy_sites WHERE domain = $1").bind(&d.domain).fetch_optional(&db).await.unwrap();
    assert_eq!(kind, Some(18877));
    let conf = format!("{}/{}.conf", c.paths.nginx_sites_available, d.domain);
    let put = |calls: &[Vec<String>]| -> Vec<String> {
        calls.iter().filter_map(|c| c.iter().position(|a| a == "config-put").filter(|i| c.get(i + 1) == Some(&conf)).map(|i| c[i + 3].clone())).collect()
    };
    let ports = put(&calls);
    assert!(!ports.is_empty() && ports.iter().all(|p| p.split(',').any(|x| x == "18877")), "set wrote the site with port 18877 allowed: {ports:?}");
    assert!(calls.iter().any(|c| c.iter().any(|a| a == "nginx") && c.iter().any(|a| a == "-t")), "nginx -t ran: {calls:?}");

    // The same port again: nothing changes.
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, 18877)).await;
    assert_eq!(r.unwrap().changed, Some(false));

    let (r, calls) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    let st = r.unwrap_or_else(|e| panic!("clear: {e}"));
    assert!(!st.enabled && st.changed == Some(true) && st.what_visitors_get.contains("PHP 8.2"), "{st:?}");
    assert_eq!(port_of(&db, d.id).await.unwrap(), None);
    let kind: Option<i32> = sqlx::query_scalar("SELECT port FROM web_proxy_sites WHERE domain = $1").bind(&d.domain).fetch_optional(&db).await.unwrap();
    assert_eq!(kind, None, "a files site again");
    let ports = put(&calls);
    assert!(!ports.is_empty() && ports.iter().all(|p| p.split(',').any(|x| x == "18877")), "the old port is allowed while clear writes (for its undo): {ports:?}");
    assert!(IN_FLIGHT.lock().unwrap().as_ref().is_none_or(|m| !m.contains_key(&d.domain)));
    // Clearing again: nothing to do.
    let (r, calls) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    assert_eq!(r.unwrap().changed, Some(false));
    assert!(put(&calls).is_empty(), "nothing written");
}

/// Every writer that puts another owner
/// on a domain takes the domain's app lock (`claim_for_proxy`) before its
/// check and keeps it past its INSERT and proxy write; none checks without
/// the lock (the MCP app deploys' `reserve_app_port` runs under
/// the lock its callers hold).
#[test]
fn every_other_owner_claims_the_domain_under_its_lock() {
    let body = |src: &'static str, f: &str| -> &'static str {
        let start = src.find(f).unwrap_or_else(|| panic!("{f}"));
        let rest = &src[start..];
        &rest[..rest[1..].find("\npub async fn ").map_or(rest.len(), |i| i + 1)]
    };
    let apps = include_str!("../apps.rs");
    let lb = include_str!("../load_balancer.rs");
    let deploy = include_str!("../../mcp/tools/deploy.rs");
    let git = include_str!("../../mcp/tools/git_build.rs");
    for (name, text, laters) in [
        ("create_app", body(apps, "pub async fn create_app("), &["INSERT INTO apps", "setup_proxy("][..]),
        ("create_load_balancer", body(lb, "pub async fn create_load_balancer("), &["INSERT INTO load_balancers", "sync_live("][..]),
        ("deploy_docker", body(deploy, "pub async fn deploy_docker("), &["setup_nginx_proxy("][..]),
        ("git_build", git, &["setup_nginx_proxy("][..]),
    ] {
        let claim = text.find("let _claim = ").unwrap_or_else(|| panic!("{name}: no claim_for_proxy"));
        assert!(text[claim..].split_once(';').unwrap().0.contains("local_proxy::claim_for_proxy("), "{name}");
        for later in laters {
            assert!(text.find(later).is_some_and(|i| i > claim), "{name}: {later} before the claim");
        }
        assert!(!text.contains("refuse_if_set("), "{name}: an unlocked check");
    }
    let reserve = body(deploy, "async fn reserve_app_port(");
    assert!(reserve.contains("refuse_if_set("));
}

#[test]
fn clear_says_why_it_refuses() {
    let t = clear_refused_text(&other_owner_text("a.test", Owners { apps: 1, ..Owners::default() }).unwrap());
    assert!(t.contains("already served by an app") && t.contains("kept until that is removed"), "{t}");
}

/// Item 1 with a database: the claim holds the lock `set` and `clear`
/// take; a claim on a domain sent to a local app is refused; and `clear`
/// refuses (and keeps the row) while another owner is on the domain.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_claim_serialises_with_the_local_proxy_and_clear_never_lies() {
    let db = test_db().await;
    let f = account(&db).await;
    let d = domain(&db, &f, "claim.test").await;
    let claim = claim_for_proxy(&db, d.id).await.unwrap();
    // Tried, never waited for.
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), try_claim(&db, d.id, true)).await.expect("no wait");
    assert!(matches!(&second, Err(AppError::Busy(m)) if *m == WEBSITE_BUSY), "a second change of the website is refused at once");
    assert!(matches!(tokio::time::timeout(std::time::Duration::from_secs(5), claim_for_proxy(&db, d.id)).await.expect("no wait"), Err(AppError::Busy(_))));
    drop(claim);
    let lock = try_claim(&db, d.id, true).await;
    assert!(lock.is_ok(), "and go on after it");
    let other = domain(&db, &f, "claim2.test").await;
    assert!(matches!(try_claim(&db, other.id, true).await, Err(AppError::Busy(m)) if m == PORTS_BUSY), "the port claims are one");
    assert!(try_claim(&db, other.id, false).await.is_ok(), "another website's own lock is free");
    drop(lock);

    store(&db, d.id, Some(&Row { port: 18877, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let e = claim_for_proxy(&db, d.id).await.err().expect("refused").to_string();
    assert!(e.contains("Turn that off first"), "{e}");

    // Both owners (by hand in the database): clear refuses, the row stays.
    sqlx::query("INSERT INTO load_balancers (account_id, domain_id, name) VALUES ($1, $2, 'main')").bind(f.account).bind(d.id).execute(&db).await.unwrap();
    let e = clear(&db, &config(), &d).await.unwrap_err();
    assert!(matches!(&e, AppError::Conflict(m) if m.contains("a load balancer") && m.contains("kept until")), "{e}");
    assert_eq!(port_of(&db, d.id).await.unwrap(), Some(18877), "the setting stays");
}

/// The fallback noted from Nginx is its
/// `spa.conf` (the panel's text only), and clear on Nginx writes the file
/// when the fallback was on and the file is not there.
#[test]
fn the_spa_fallback_is_noted_and_restored_on_nginx() {
    assert!(spa_on_nginx(Ok(true)));
    assert!(!spa_on_nginx(Ok(false)));
    assert!(!spa_on_nginx(Err("changed by hand".into())), "a hand-made file is not the panel's");
    assert!(spa_conf_to_write(true, &Ok(false)), "on (e.g. noted on MiraServe), no file: written");
    assert!(!spa_conf_to_write(true, &Ok(true)), "already the panel's file");
    assert!(!spa_conf_to_write(true, &Err("changed by hand".into())), "a hand-made file is left alone");
    assert!(!spa_conf_to_write(false, &Ok(false)));
}

/// Item 2 with a database, on Nginx: `set` notes the fallback from
/// `spa.conf`; `clear` of a row noted on MiraServe (no file on Nginx)
/// writes `spa.conf` through the root helper, inside the transaction.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_spa_fallback_survives_a_switch_while_proxied() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "spa.test").await;
    let tmp = tempfile::tempdir().unwrap();
    let mut c = config();
    c.paths.nginx_snippets_dir = tmp.path().display().to_string();
    std::fs::create_dir_all(tmp.path().join(&d.domain)).unwrap();
    let text = format!("# Managed by Amira Solo — spa configuration for {}\n# Do not edit manually\n{}", d.domain, crate::services::deploy_upload::SPA_CONF);
    std::fs::write(tmp.path().join(&d.domain).join("spa.conf"), text).unwrap();
    assert_eq!(webserver::foreign::nginx_spa(tmp.path(), &d.domain), Ok(true), "the fixture is the panel's text");
    let _g = crate::sudo::RECORD_LOCK.lock().await;

    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, 18877)).await;
    r.unwrap_or_else(|e| panic!("set: {e}"));
    assert!(row_of(&db, d.id).await.unwrap().unwrap().spa_fallback, "noted from spa.conf on Nginx");

    // As after a switch MiraServe -> Nginx: the fallback was noted on, and
    // Nginx has no file (the real snippets folder, where the root helper
    // writes: no spa.conf for this new domain on this machine).
    let c = config();
    store(&db, d.id, Some(&Row { port: 18877, spa_fallback: true, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let spa_conf = crate::services::deploy_upload::spa_conf_path(&c.paths, &d.domain);
    let writes = |calls: &[Vec<String>]| calls.iter().any(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1) == Some(&spa_conf)));
    let (r, calls) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap_or_else(|e| panic!("clear: {e}"));
    assert!(writes(&calls), "spa.conf written: {calls:?}");

    // A site without the fallback: nothing noted, nothing written.
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, 18877)).await;
    r.unwrap();
    assert!(!row_of(&db, d.id).await.unwrap().unwrap().spa_fallback);
    let (r, calls) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
    assert!(!writes(&calls), "{calls:?}");
}

#[test]
fn a_published_port_is_named_with_its_program() {
    let t = published_text(18877, "a Docker Compose stack of the panel", Some("t.test"));
    assert!(t.contains("Port 18877") && t.contains("Compose stack") && t.contains("site t.test") && t.contains("Choose another port"), "{t}");
}

/// Both ways: a local proxy is refused
/// on a port a tenant's stack (or app, or container) publishes, and a
/// Compose deploy is refused a host port a website is sent to or one of
/// the panel's.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_local_proxy_and_tenant_ports_refuse_each_other() {
    let db = test_db().await;
    let f = account(&db).await;
    let tenant = account(&db).await;
    let site = domain(&db, &f, "admin.test").await;
    let theirs = domain(&db, &tenant, "tenant.test").await;
    let port: i32 = 20000 + i32::try_from(Uuid::new_v4().as_u128() % 9000).unwrap();
    sqlx::query("INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports) VALUES ($1, $2, $3, $4, '/x', $5, $6)")
        .bind(tenant.account)
        .bind(theirs.id)
        .bind(&theirs.domain)
        .bind(format!("p{}", &Uuid::new_v4().simple().to_string()[..8]))
        .bind(&tenant.user)
        .bind(vec![port])
        .execute(&db)
        .await
        .unwrap();
    let p = u16::try_from(port).unwrap();
    let why = port_published_by_panel(&db, p).await.unwrap().expect("published");
    assert!(why.contains("Compose stack") && why.contains(&theirs.domain), "{why}");
    let e = preview_set(&db, &config(), &site, i64::from(port)).await.unwrap_err().to_string();
    assert!(e.contains("Compose stack"), "{e}");
    assert_eq!(port_published_by_panel(&db, p + 1).await.unwrap(), None);

    // The other way: the website's port, and a port of the panel.
    store(&db, site.id, Some(&Row { port: port + 1, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let mut l = hold_port_claims(&db).await.unwrap();
    let e = refuse_compose_ports(&mut l, &config(), &[port + 2, port + 1]).await.unwrap_err().to_string();
    // The website is not named (it may be another account's).
    assert!(e.contains(&format!("host port {}", port + 1)) && !e.contains(&site.domain), "{e}");
    let e = refuse_compose_ports(&mut l, &config(), &[3090]).await.unwrap_err().to_string();
    assert!(e.contains("panel's own backend"), "{e}");
    refuse_compose_ports(&mut l, &config(), &[port + 2]).await.unwrap();
    drop(l);
    store(&db, site.id, None).await.unwrap();
}

/// A repair / domain update / SSL
/// request regenerates the site; for a site sent to a local app the row
/// decides, not the file (missing here: the recorded `cat` finds nothing),
/// and a new document root is not served.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_regenerated_site_stays_the_local_proxy() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "regen.test").await;
    let c = config();
    store(&db, d.id, Some(&Row { port: 18879, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let lp = stored_for_site(&d.domain).await.unwrap().expect("stored");
    assert_eq!((lp.port, lp.cert.as_deref(), lp.force_https), (18879, None, true));
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let root = format!("/home/{}/public_html/elsewhere", f.user);
    let (r, calls) = crate::sudo::record_sudo(nginx::regenerate_server_block(&c.paths, &d.domain, &f.user, "8.3", Some(&root), None, None, None)).await;
    r.unwrap_or_else(|e| panic!("regenerate: {e}"));
    let kind: Option<i32> = sqlx::query_scalar("SELECT port FROM web_proxy_sites WHERE domain = $1").bind(&d.domain).fetch_optional(&db).await.unwrap();
    assert_eq!(kind, Some(18879), "written as the proxy to its port");
    assert!(!calls.iter().any(|c| c.iter().any(|a| a.ends_with("/php-fastcgi.inc"))), "not as a PHP site: {calls:?}");
    // The domain's certificate is used when the caller gives none.
    sqlx::query("UPDATE domains SET ssl_enabled = true, ssl_cert_path = '/opt/amira-solo/ssl/certs/x/fullchain.pem', ssl_key_path = '/opt/amira-solo/ssl/certs/x/privkey.pem' WHERE id = $1").bind(d.id).execute(&db).await.unwrap();
    assert_eq!(stored_for_site(&d.domain).await.unwrap().unwrap().cert.as_deref(), Some("/opt/amira-solo/ssl/certs/x/fullchain.pem"));
    store(&db, d.id, None).await.unwrap();
    assert_eq!(stored_for_site(&d.domain).await.unwrap(), None);
}

/// A failed lookup is an error, never
/// "not sent to a local app"; a missing table (not migrated) is "not sent".
#[test]
fn a_failed_lookup_is_not_taken_for_no_local_proxy() {
    let e = stored_from("a.test", Err(sqlx::Error::PoolTimedOut)).unwrap_err();
    assert!(matches!(&e, AppError::Unavailable(m) if m.contains("could not be read") && m.contains("not written")), "{e}");
    assert_eq!(stored_from("a.test", Ok(None)).unwrap(), None);
    let s = stored_from("a.test", Ok(Some((Some(18877), Some(true), Some("/c".into()), Some("/k".into()), Some(false))))).unwrap().unwrap();
    assert_eq!((s.port, s.cert.as_deref(), s.force_https), (18877, Some("/c"), false));
    assert!(stored_from("a.test", Ok(Some((Some(70000), None, None, None, None)))).is_err());
}

/// On Nginx a reload that fails after
/// `nginx -t` passed makes `set` and `clear` fail and undo their state.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_failed_reload_fails_set_and_clear() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "reload.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let (r, calls) = crate::sudo::record_sudo_failing("reload nginx", set(&db, &c, &d, 18881)).await;
    let e = r.expect_err("set must fail");
    assert!(matches!(&e, AppError::Unavailable(m) if m.contains("did not reload") && m.contains("undone")), "the plain reason reaches the caller (V5): {e}");
    assert!(calls.iter().filter(|c| c.windows(2).any(|w| w == ["reload", "nginx"])).count() >= 2, "reloaded again after the undo: {calls:?}");
    assert_eq!(port_of(&db, d.id).await.unwrap(), None, "the row is undone");
    let kind: Option<i32> = sqlx::query_scalar("SELECT port FROM web_proxy_sites WHERE domain = $1").bind(&d.domain).fetch_optional(&db).await.unwrap();
    assert_eq!(kind, None, "the site kind is undone");

    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, 18881)).await;
    r.unwrap();
    let (r, _) = crate::sudo::record_sudo_failing("reload nginx", clear(&db, &c, &d)).await;
    assert!(r.is_err(), "clear must fail");
    assert_eq!(port_of(&db, d.id).await.unwrap(), Some(18881), "the setting is kept");
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// `clear` waits for the port claims
/// (a Compose deploy's claim step holds them) and keeps them while it
/// writes and activates the files site.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_clear_holds_the_port_claims() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "claimclear.test").await;
    store(&db, d.id, Some(&Row { port: 18882, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let held = hold_port_claims(&db).await.unwrap();
    let (r, _) = tokio::time::timeout(std::time::Duration::from_secs(5), crate::sudo::record_sudo(clear(&db, &c, &d))).await.expect("no wait");
    assert!(matches!(&r, Err(AppError::Busy(m)) if *m == PORTS_BUSY), "clear is refused at once while the claims are held: {r:?}");
    assert_eq!(port_of(&db, d.id).await.unwrap(), Some(18882), "and has not let the port go");
    drop(held);
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// No lock is held while Docker builds,
/// pulls or starts: Compose claims its ports in its row first and lets the
/// domain lock go; Docker and the Dockerfile build take the domain lock only
/// after their build or pull.
#[test]
fn no_lock_is_held_across_docker_builds() {
    let deploy = include_str!("../../mcp/tools/deploy.rs");
    let compose = &deploy[deploy.find("pub async fn deploy_compose(").unwrap()..];
    let project = compose.find("try_lock_project(").expect("the project's lock");
    let claim = compose.find("compose_stacks::claim_ports_and_services(").expect("claim step");
    let helper = compose.find("COMPOSE_UP_HELPER,").expect("helper");
    assert!(project < claim && claim < helper, "project lock, claim (one short transaction), then the helper");
    assert!(!compose[..helper].contains("hold_port_claims(") && !compose[..helper].contains("claim_for_proxy("), "no database lock held across the helper");
    let docker = &deploy[deploy.find("pub async fn deploy_docker(").unwrap()..deploy.find("pub async fn deploy_compose(").unwrap()];
    // Each branch: its build (or pull) comes before its claim.
    let claims: Vec<usize> = docker.match_indices("claim_for_proxy(").map(|(i, _)| i).collect();
    assert_eq!(claims.len(), 2, "one claim per branch");
    let build = docker.find("\"build\", &format!(\"--account=").unwrap();
    let pull = docker.find("\"pull\", image").unwrap();
    assert!(build < claims[0] && claims[0] < pull && pull < claims[1], "build, claim | pull, claim");
    let git = include_str!("../../mcp/tools/git_build.rs");
    assert!(git.find("create_dockerfile_container(").unwrap() < git.find("claim_for_proxy(").unwrap());
}

/// Who listens on the port, from
/// /proc/net/tcp (any user may read it, with each socket's uid).
#[test]
fn another_accounts_listener_is_refused() {
    let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:4955 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 111 1 0 100 0 0 10 0\n\
   1: 0100007F:4956 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1004        0 112 1 0 100 0 0 10 0\n\
   2: 00000000:4956 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 113 1 0 100 0 0 10 0\n\
   3: 0A000005:4955 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1005        0 114 1 0 100 0 0 10 0\n";
    assert_eq!(loopback_listener_uids(tcp, 0x4955), vec![1003], "LISTEN on 127.0.0.1:18773; not 10.0.0.5");
    assert_eq!(loopback_listener_uids(tcp, 0x4956), vec![0], "an established socket is no listener");
    let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid\n\
   0: 00000000000000000000000000000000:4955 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1006 0 1\n";
    assert_eq!(loopback_listener_uids(tcp6, 0x4955), vec![1006]);
    // A program listening on [::1] only counts too; a uid without
    // a name is still someone else's.
    let tcp6_lo = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid\n\
   0: 00000000000000000000000001000000:4955 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1007 0 1\n";
    assert_eq!(loopback_listener_uids(tcp6_lo, 0x4955), vec![1007]);
    assert_eq!(super::listener_names("usr_a:x:1003:1003::/home/usr_a:/bin/bash\n", &[1003, 4242]), vec!["usr_a".to_owned(), "uid 4242".to_owned()]);
    assert!(compose_listener_refusal(18773, &["uid 4242".to_owned()], "usr_a").is_some());
    let passwd = "root:x:0:0:root:/root:/bin/bash\nusr_a:x:1003:1003::/home/usr_a:/bin/bash\nusr_b:x:1006:1006::/home/usr_b:/bin/bash\n";
    assert_eq!(user_names(passwd, &[1003, 0]), vec!["root".to_owned(), "usr_a".to_owned()]);
    let accounts = vec!["usr_a".to_owned(), "usr_b".to_owned()];
    let why = listener_refusal(18773, &["usr_b".to_owned()], Some("usr_a"), &accounts).expect("refused");
    assert!(why.contains("usr_b") && why.contains("Port 18773"), "{why}");
    assert_eq!(listener_refusal(18773, &["usr_a".to_owned()], Some("usr_a"), &accounts), None, "the website's own account");
    assert_eq!(listener_refusal(18773, &["root".to_owned(), "www-data".to_owned()], Some("usr_a"), &accounts), None, "root / system users");
    assert!(not_listening_text(18773).contains("any program on this server can open port 18773"));
}

/// A Compose deploy claims its
/// ports in its row before anything runs (a local proxy then refuses them);
/// a new stack whose `up` failed is brought down and its claim removed; a
/// redeploy keeps its row with the old and the new ports.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_compose_claims_its_ports_before_it_runs() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    let tenant = account(&db).await;
    let d = domain(&db, &tenant, "stack.test").await;
    let project = format!("p{}", &Uuid::new_v4().simple().to_string()[..10]);
    let base: i32 = 30000 + i32::try_from(Uuid::new_v4().as_u128() % 9000).unwrap();
    let c = config();
    let before = compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.unwrap();
    assert!(before.is_none(), "a new stack");
    let p = u16::try_from(base).unwrap();
    assert!(port_published_by_panel(&db, p).await.unwrap().is_some_and(|w| w.contains("Compose")), "claimed before it runs");
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let (note, calls) = crate::sudo::record_sudo(compose_stacks::after_failed_up(&db, &project, &tenant.user, true, before)).await;
    assert!(note.contains("brought down") && calls.iter().any(|c| c.iter().any(|a| a == "down")), "{note} {calls:?}");
    assert_eq!(port_published_by_panel(&db, p).await.unwrap(), None, "the claim is gone");

    // A redeploy: the old ports stay claimed with the new ones; a failed up keeps them.
    compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.unwrap();
    // While that deploy runs (its marker,
    // also after a panel restart took the in-process lock away) a second
    // deploy and a removal are refused.
    let e = compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base + 1]).await.unwrap_err();
    assert!(matches!(&e, AppError::Busy(m) if *m == compose_stacks::PROJECT_BUSY), "{e}");
    let running: compose_stacks::ComposeStack = sqlx::query_as("SELECT * FROM compose_stacks WHERE project_name = $1").bind(&project).fetch_one(&db).await.unwrap();
    let (r, calls) = crate::sudo::record_sudo(compose_stacks::take_down(&db, &running)).await;
    assert!(matches!(&r, Err(AppError::Busy(m)) if *m == compose_stacks::PROJECT_BUSY) && calls.is_empty(), "{r:?}");
    // It ends (record clears the marker): the next deploy may claim.
    compose_stacks::record(&db, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.unwrap();
    let before = compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base + 1]).await.unwrap();
    assert!(before.is_some());
    assert!(port_published_by_panel(&db, p).await.unwrap().is_some() && port_published_by_panel(&db, p + 1).await.unwrap().is_some());
    let (note, calls) = crate::sudo::record_sudo(compose_stacks::after_failed_up(&db, &project, &tenant.user, false, before)).await;
    assert!(note.contains("stays listed") && calls.is_empty(), "{note}");
    assert!(port_published_by_panel(&db, p).await.unwrap().is_some());
    // A successful redeploy with fewer
    // services keeps the old ports (their containers still run).
    compose_stacks::record(&db, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base + 1]).await.unwrap();
    assert!(port_published_by_panel(&db, p).await.unwrap().is_some() && port_published_by_panel(&db, p + 1).await.unwrap().is_some(), "only grows");
    let ports: Vec<i32> = sqlx::query_scalar("SELECT host_ports FROM compose_stacks WHERE project_name = $1").bind(&project).fetch_one(&db).await.unwrap();
    assert_eq!(ports, vec![base, base + 1]);
    // Removal frees them, after `down`, and not while a deploy runs.
    let stack: compose_stacks::ComposeStack = sqlx::query_as("SELECT * FROM compose_stacks WHERE project_name = $1").bind(&project).fetch_one(&db).await.unwrap();
    {
        let _deploying = compose_stacks::try_lock_project(&project).unwrap();
        let (r, _) = crate::sudo::record_sudo(compose_stacks::take_down(&db, &stack)).await;
        assert!(matches!(&r, Err(AppError::Busy(m)) if *m == compose_stacks::PROJECT_BUSY), "{r:?}");
    }
    let (r, _) = crate::sudo::record_sudo(compose_stacks::take_down(&db, &stack)).await;
    r.unwrap();
    assert_eq!(port_published_by_panel(&db, p).await.unwrap(), None, "freed by the removal");
    // A port a website is sent to, or one of the panel's, is refused at the claim.
    let e = compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[3090]).await.unwrap_err();
    assert!(e.to_string().contains("panel's own backend"), "{e}");
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await.unwrap();
}

/// The switch's check reads every setting
/// it renders the panel's snippets from; on the real schema each query runs
/// (a failing one would make every switch refuse).
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_snippet_check_reads_its_settings() {
    let db = test_db().await;
    let f = account(&db).await;
    let d = domain(&db, &f, "check.test").await;
    sqlx::query("INSERT INTO url_redirects (account_id, domain_id, source_path, destination_url, redirect_type) VALUES ($1, $2, '/old', 'https://x.test/new', 301)")
        .bind(f.account)
        .bind(d.id)
        .execute(&db)
        .await
        .unwrap();
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains").fetch_all(&db).await.unwrap();
    let rec = webserver::foreign::recorded(&config().paths, &db, &domains).await.unwrap_or_else(|e| panic!("{e}"));
    let key = (d.domain.clone(), "redirects".to_owned());
    assert!(rec.expected.get(&key).is_some_and(|t| t.contains("/old")), "{:?}", rec.expected.get(&key));
    assert!(rec.expected.contains_key(&(d.domain.clone(), "bot-protection".to_owned())));
}

/// One operation at a time per Compose
/// project; a second is refused at once, another project is free.
#[test]
fn a_compose_project_takes_one_operation_at_a_time() {
    use crate::services::compose_stacks::{try_lock_project, PROJECT_BUSY};
    let a = try_lock_project("usr_a_shop_test").unwrap();
    assert!(matches!(try_lock_project("usr_a_shop_test"), Err(AppError::Busy(m)) if m == PROJECT_BUSY));
    let b = try_lock_project("usr_b_other_test").expect("another project");
    drop(a);
    let again = try_lock_project("usr_a_shop_test").expect("free again once the first ends");
    drop((b, again));
}

/// The sites-enabled link is in the undo list only when root
/// does not find it (then the change creates it and the undo removes it).
#[tokio::test]
async fn an_existing_sites_enabled_link_is_never_in_the_undo_list() {
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let enabled = format!("{}/v4.test.conf", c.paths.nginx_sites_enabled);
    let (found, _) = crate::sudo::record_sudo(site_files(&c.paths, "v4.test")).await;
    assert!(!found.contains(&enabled), "root finds it: not touched: {found:?}");
    let (missing, _) = crate::sudo::record_sudo_failing("test -f", site_files(&c.paths, "v4.test")).await;
    assert!(missing.contains(&enabled), "root does not find it: the change makes it, the undo removes it");
}

/// The reason of a failed activation, plain and without file
/// text.
#[test]
fn a_failed_activation_says_why() {
    let t = nginx::activation_failure_text("system command failed: Nginx config test failed: 2026/11/26 [emerg] unknown directive \"x\" in /etc/nginx/conf.d/x.conf:2");
    assert!(t.contains("configuration test failed") && !t.contains("/etc/nginx") && !t.contains("unknown directive"), "{t}");
    assert!(nginx::activation_failure_text("Nginx reload failed: unit not active").contains("did not reload"));
}

/// The MCP removal (and its confirm preview) finds a Compose
/// stack by project or domain — an admin any account's, a tenant its own.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_stack_is_found_for_its_removal() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    let tenant = account(&db).await;
    let other = account(&db).await;
    let d = domain(&db, &tenant, "rm.test").await;
    let project = format!("p{}", &Uuid::new_v4().simple().to_string()[..10]);
    compose_stacks::record(&db, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[24001]).await.unwrap();
    let user = |id: Uuid, role: &str| crate::models::AuthUser { id, email: "x@y.z".into(), role: role.into(), is_api_key: false, api_key_id: None, api_permissions: None };
    for name in [project.as_str(), d.domain.as_str()] {
        assert!(compose_stacks::find_for(&db, &user(tenant.account, "user"), name).await.unwrap().is_some(), "{name}: its owner");
        assert!(compose_stacks::find_for(&db, &user(Uuid::new_v4(), "admin"), name).await.unwrap().is_some(), "{name}: an admin");
        assert!(compose_stacks::find_for(&db, &user(other.account, "user"), name).await.unwrap().is_none(), "{name}: not another tenant");
    }
    let stack = compose_stacks::find_for(&db, &user(tenant.account, "user"), &project).await.unwrap().unwrap();
    let preview = compose_stacks::removal_preview(&stack, &compose_stacks::host_ports(&db, &stack).await);
    assert_eq!(preview["host_ports"], serde_json::json!([24001]));
    assert!(preview["what_happens"].as_str().unwrap().contains("free"));
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await.unwrap();
}

/// The busy mark depends on neither process arguments nor time:
/// only the operation's own task and the panel's start clear it — safe
/// because the panel's unit keeps systemd's default KillMode
/// (control-group): no helper outlives a stop, restart or crash.
#[test]
fn the_busy_mark_has_no_expiry_and_no_process_scan() {
    let src = include_str!("../compose_stacks.rs");
    let code = src.split("\n#[cfg(test)]").next().unwrap();
    for gone in ["/proc", "EXTRACT(EPOCH", "cmdline", "_SECS"] {
        assert!(!code.contains(gone), "{gone} in compose_stacks.rs");
    }
    let main = include_str!("../../main.rs");
    let start = main.find("crate::services::docker::fail_interrupted_builds(&db).await;").expect("the panel's start");
    assert!(main[start..start + 400].contains("crate::services::compose_stacks::clear_interrupted_markers(&db).await;"), "cleared at the panel's start");
    assert_eq!(main.matches("clear_interrupted_markers").count(), 1, "only there (not in the CLI or the guard worker)");
    let setup = include_str!("../../../../../installer/solo/lib/setup.sh");
    let unit = &setup[setup.find("cat > /etc/systemd/system/amira-solo.service").unwrap()..];
    let unit = &unit[..unit.find("\nEOF").unwrap()];
    assert!(!unit.contains("KillMode"), "the panel's unit must keep KillMode=control-group");
    let hardening = &setup[setup.find("amira_panel_unit_hardening()").unwrap()..];
    assert!(!hardening[..hardening.find("\n}\n").unwrap()].contains("KillMode"));
}

/// A stack that cannot be removed stops a
/// domain's (and so an account's) deletion; the account's stacks block its
/// deletion like its containers.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_busy_stack_stops_the_deletion() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    let tenant = account(&db).await;
    let d = domain(&db, &tenant, "del.test").await;
    let project = format!("p{}", &Uuid::new_v4().simple().to_string()[..10]);
    compose_stacks::record(&db, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[25001]).await.unwrap();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    {
        let _deploying = compose_stacks::try_lock_project(&project).unwrap();
        let (r, _) = crate::sudo::record_sudo(compose_stacks::take_down_for_domain(&db, d.id)).await;
        assert!(matches!(&r, Err(AppError::Conflict(m)) if m.contains(&project) && m.contains("nothing was deleted")), "{r:?}");
    }
    assert_eq!(compose_stacks::host_ports(&db, &compose_stacks::find(&db, tenant.account, &project).await.unwrap().unwrap()).await, vec![25001], "the stack and its claim stay");
    let accounts = include_str!("../accounts.rs");
    assert!(accounts.contains("OR EXISTS (SELECT 1 FROM compose_stacks WHERE account_id = $1)"), "a cleanup blocker of the account");
    let (r, _) = crate::sudo::record_sudo(compose_stacks::take_down_for_domain(&db, d.id)).await;
    r.unwrap();
}

/// A deploy a restart interrupted leaves
/// its stack marked busy; the panel's start clears every mark.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_panel_start_clears_interrupted_busy_marks() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    let c = config();
    let tenant = account(&db).await;
    let d = domain(&db, &tenant, "restart.test").await;
    let project = format!("p{}", &Uuid::new_v4().simple().to_string()[..10]);
    let base = 26000 + i32::from(Uuid::new_v4().as_bytes()[0]) * 4;
    compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.unwrap();
    let e = compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.unwrap_err();
    assert!(matches!(&e, AppError::Busy(m) if *m == compose_stacks::PROJECT_BUSY), "busy however old the mark is: {e}");
    compose_stacks::clear_interrupted_markers(&db).await;
    compose_stacks::claim_ports(&db, &c, tenant.account, Some(d.id), &d.domain, &project, "/x", &tenant.user, &[base]).await.expect("free after the start");
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await.unwrap();
}

/// On Nginx a site rewrite (a domain
/// update's, a repair's) whose reload or `nginx -t` fails is refused — the
/// files are put back and the call fails, so the domain update puts its
/// row back — and the undo never writes the site's text over the existing
/// sites-enabled link.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_site_rewrite_nginx_refuses_is_undone_and_fails() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "t5.test").await;
    let c = config();
    let available = format!("{}/{}.conf", c.paths.nginx_sites_available, d.domain);
    let enabled = format!("{}/{}.conf", c.paths.nginx_sites_enabled, d.domain);
    let root = format!("/home/{}/public_html/{}/sub", f.user, d.domain);
    let put_to = |calls: &[Vec<String>], path: &str| calls.iter().filter(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1).map(String::as_str) == Some(path))).count();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    for words in ["reload nginx", "nginx -t"] {
        let (r, calls) = crate::sudo::record_sudo_failing(words, nginx::repair_site(&c.paths, &d.domain, &f.user, "8.2", Some(&root))).await;
        assert!(r.is_err(), "{words}: refused");
        assert!(put_to(&calls, &available) >= 2, "{words}: written, then put back: {calls:?}");
        assert_eq!(put_to(&calls, &enabled), 0, "{words}: the existing link is never written over: {calls:?}");
    }
    let (r, _) = crate::sudo::record_sudo(nginx::repair_site(&c.paths, &d.domain, &f.user, "8.2", Some(&root))).await;
    r.unwrap();
}

/// `clear` in persisted steps: a crash after each step leaves the row marked
/// clearing: the port stays claimed, the site still counts as sent to a
/// local app, `set` refuses, the status says so, and clearing again
/// finishes. The web server refusing the files site is the same.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_an_interrupted_clear_keeps_the_port_and_resumes() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "crash.test").await;
    let other = domain(&db, &f, "crash-other.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let port = 18890 + u16::from(Uuid::new_v4().as_bytes()[0] % 50);
    let clearing = |db: PgPool, id: Uuid| async move { sqlx::query_scalar::<_, bool>("SELECT clearing FROM domain_local_proxies WHERE domain_id = $1").bind(id).fetch_optional(&db).await.unwrap() };
    for crash in [Some(1u8), Some(2u8), None] {
        let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(port))).await;
        r.unwrap_or_else(|e| panic!("set: {e}"));
        let failed = match crash {
            Some(step) => {
                *CRASH_AFTER.lock().unwrap() = Some(step);
                let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
                *CRASH_AFTER.lock().unwrap() = None;
                r.expect_err("crashed")
            }
            // The web server refuses the files site (step 2 fails).
            None => crate::sudo::record_sudo_failing("reload nginx", clear(&db, &c, &d)).await.0.expect_err("refused"),
        };
        let what = format!("{crash:?}: {failed}");
        assert_eq!(clearing(db.clone(), d.id).await, Some(true), "{what}: the row stays, marked");
        assert_eq!(port_of(&db, d.id).await.unwrap(), Some(port), "{what}: still sent to a local app for every check");
        assert!(refuse_if_set(&db, d.id).await.is_err(), "{what}");
        let r = compose_stacks::claim_ports(&db, &c, f.account, Some(other.id), &other.domain, &format!("p{}", &Uuid::new_v4().simple().to_string()[..8]), "/x", &f.user, &[i32::from(port)]).await;
        let e = r.expect_err("the port stays claimed: a Compose stack cannot take it").to_string();
        assert!(e.contains("is the port a website on this server is sent to"), "{what}: {e}");
        let st = status(&db, &c, &d).await.unwrap();
        assert!(st.clearing && st.warnings.iter().any(|w| w.contains("Run clear (turn it off) again")), "{what}: {st:?}");
        let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(port) + 1)).await;
        assert!(matches!(&r, Err(AppError::Conflict(m)) if m.contains("Finish the clear first")), "{what}: {r:?}");
        // Clearing again finishes.
        let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
        let st = r.unwrap_or_else(|e| panic!("{what}: clear again: {e}"));
        assert!(!st.enabled && !st.clearing && st.changed == Some(true), "{what}: {st:?}");
        assert_eq!(clearing(db.clone(), d.id).await, None, "{what}: the row is gone");
    }
    // While marked, the site is written as the files site (a regeneration
    // never proxies a site being cleared).
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(port))).await;
    r.unwrap();
    mark_clearing(&db, d.id).await.unwrap();
    assert!(stored_for_site(&d.domain).await.unwrap().is_none());
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// A free-looking test port in 27000-28999 (the shared test database keeps
/// other tests' rows).
fn test_port() -> i32 {
    27000 + i32::from(u16::from_le_bytes([Uuid::new_v4().as_bytes()[0], Uuid::new_v4().as_bytes()[1]]) % 2000)
}

/// A new port of another stack (any account)
/// or with another user's listener is refused when it is claimed; a failed
/// redeploy keeps it.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_compose_claim_takes_no_port_of_another_stack_or_listener() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    let c = config();
    let (a, b) = (account(&db).await, account(&db).await);
    let (da, db_) = (domain(&db, &a, "victim.test").await, domain(&db, &b, "poison.test").await);
    let (pa, pb) = (format!("pa{}", &Uuid::new_v4().simple().to_string()[..8]), format!("pb{}", &Uuid::new_v4().simple().to_string()[..8]));
    let (victim, own, extra) = (test_port(), test_port() + 2000, test_port() + 4000);
    compose_stacks::claim_ports(&db, &c, a.account, Some(da.id), &da.domain, &pa, "/x", &a.user, &[victim]).await.unwrap();
    compose_stacks::record(&db, a.account, Some(da.id), &da.domain, &pa, "/x", &a.user, &[victim]).await.unwrap();
    // B cannot claim A's port, in a first deploy or a redeploy.
    let e = compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[victim]).await.unwrap_err();
    assert!(e.to_string().contains("another Docker Compose stack"), "{e}");
    compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own]).await.unwrap();
    compose_stacks::record(&db, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own]).await.unwrap();
    let e = compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own, victim]).await.unwrap_err();
    assert!(e.to_string().contains("another Docker Compose stack"), "{e}");
    // A port another user's program listens on (this test's user, not usr_lp…).
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = i32::from(l.local_addr().unwrap().port());
    if (1024..65536).contains(&busy) && crate::services::local_proxy::port_refusal(i64::from(busy), &c).is_none() {
        let e = compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own, busy]).await.unwrap_err();
        assert!(e.to_string().contains("in use on this server by a program of another user"), "{e}");
    }
    drop(l);
    // A redeploy with a new port fails: the new port stays claimed (a
    // surviving container may publish it), checked as every
    // new port was when it was claimed.
    let before = compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own, extra]).await.unwrap();
    let _ = compose_stacks::after_failed_up(&db, &pb, &b.user, false, before).await;
    let ports: Vec<i32> = sqlx::query_scalar("SELECT host_ports FROM compose_stacks WHERE project_name = $1").bind(&pb).fetch_one(&db).await.unwrap();
    assert_eq!(ports, vec![own, extra], "the new port stays claimed");
    // The retry: its own claimed ports are not re-checked (not foreign).
    compose_stacks::claim_ports(&db, &c, b.account, Some(db_.id), &db_.domain, &pb, "/x", &b.user, &[own, extra]).await.expect("the retry keeps its ports");
    let lb_owns = |acc: Uuid, p: i32| {
        let db = db.clone();
        async move { crate::services::load_balancer::account_owns_local_port(&db, acc, u16::try_from(p).unwrap()).await.unwrap() }
    };
    assert!(lb_owns(b.account, extra).await && !lb_owns(b.account, victim).await, "B's load balancer owns its claimed port, not A's");
    assert!(lb_owns(b.account, own).await && lb_owns(a.account, victim).await);
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = ANY($1)").bind(vec![pa, pb]).execute(&db).await.unwrap();
}

/// The listener rule and the caps. Pure.
#[test]
fn compose_port_rules() {
    use crate::services::compose_stacks::{port_cap_refusal, MAX_ACCOUNT_STACK_PORTS, MAX_STACK_PORTS};
    assert!(compose_listener_refusal(8080, &["usr_a".into()], "usr_a").is_none(), "the stack's own account");
    assert!(compose_listener_refusal(8080, &["root".into()], "usr_a").is_some(), "root: another stack's docker-proxy or an admin's service");
    assert!(compose_listener_refusal(8080, &["usr_b".into()], "usr_a").is_some());
    assert!(port_cap_refusal(MAX_STACK_PORTS, 0).is_none());
    assert!(port_cap_refusal(MAX_STACK_PORTS + 1, 0).is_some_and(|m| m.contains("at most 32")));
    assert!(port_cap_refusal(MAX_STACK_PORTS, MAX_ACCOUNT_STACK_PORTS - MAX_STACK_PORTS).is_none());
    assert!(port_cap_refusal(1, MAX_ACCOUNT_STACK_PORTS).is_some_and(|m| m.contains("at most 128")));
    assert!(MAX_ACCOUNT_STACK_PORTS + 8 < 200, "below the root helper's 200 ports");
    assert_eq!(nginx::ports_arg(&[5, 3, 5, 0, 70000, 3]), "5,3");
    let many: Vec<i32> = (1000..1300).collect();
    assert_eq!(nginx::ports_arg(&many).split(',').count(), 200);
}

/// With more than 200 ports in the account the site's own ports still come
/// first in the write context (its suspension works); an over-cap stack is
/// refused.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_site_ports_come_first_in_the_write_context() {
    let db = test_db().await;
    nginx::remember_db(&db);
    let c = config();
    let f = account(&db).await;
    let (site, other) = (domain(&db, &f, "first.test").await, domain(&db, &f, "other.test").await);
    let p = format!("pw{}", &Uuid::new_v4().simple().to_string()[..8]);
    let many: Vec<i32> = (40000..40250).collect();
    // A legacy row over every cap (written before the caps).
    sqlx::query("INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports) VALUES ($1, $2, $3, $4, '/x', $5, $6)")
        .bind(f.account).bind(other.id).bind(&other.domain).bind(&p).bind(&f.user).bind(&many).execute(&db).await.unwrap();
    store(&db, site.id, Some(&Row { port: 49999, spa_fallback: false, clearing: false, previous_port: None, ..Default::default() })).await.unwrap();
    let mine = format!("pm{}", &Uuid::new_v4().simple().to_string()[..8]);
    sqlx::query("INSERT INTO compose_stacks (account_id, domain_id, domain, project_name, project_dir, sys_user, host_ports) VALUES ($1, $2, $3, $4, '/x', $5, '{49998}')")
        .bind(f.account).bind(site.id).bind(&site.domain).bind(&mine).bind(&f.user).execute(&db).await.unwrap();
    let (_, ports, _) = nginx::write_context(&format!("/etc/nginx/sites-available/{}.conf", site.domain)).await;
    let list: Vec<&str> = ports.split(',').collect();
    assert_eq!(&list[..2], &["49999", "49998"], "the site's local proxy, then its stack: {ports}");
    assert_eq!(list.len(), 200);
    // The legacy stack is refused on redeploy, with the reason.
    let e = crate::services::compose_stacks::claim_ports(&db, &c, f.account, Some(other.id), &other.domain, &p, "/x", &f.user, &[40000]).await.unwrap_err();
    assert!(e.to_string().contains("at most 32 host ports"), "{e}");
    store(&db, site.id, None).await.unwrap();
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = ANY($1)").bind(vec![p, mine]).execute(&db).await.unwrap();
}

/// A deploy task that panics (or fails after `up`) does not leave its stack
/// marked busy: the mark is
/// cleared on every way out, and the project's lock goes only after it.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_panicking_deploy_clears_its_busy_mark() {
    use crate::services::compose_stacks::{self, BusyMark};
    let db = test_db().await;
    let c = config();
    let f = account(&db).await;
    let d = domain(&db, &f, "panic.test").await;
    let project = format!("pp{}", &Uuid::new_v4().simple().to_string()[..8]);
    let lock = compose_stacks::try_lock_project(&project).unwrap();
    compose_stacks::claim_ports(&db, &c, f.account, Some(d.id), &d.domain, &project, "/x", &f.user, &[test_port()]).await.unwrap();
    let (db2, p2) = (db.clone(), project.clone());
    let r = tokio::spawn(async move {
        let _mark = BusyMark::new(db2, &p2, lock);
        panic!("a deploy task panics");
    })
    .await;
    assert!(r.is_err_and(|e| e.is_panic()));
    let mut cleared = false;
    for _ in 0..50 {
        let busy: bool = sqlx::query_scalar("SELECT busy_since IS NOT NULL FROM compose_stacks WHERE project_name = $1").bind(&project).fetch_one(&db).await.unwrap();
        if !busy && compose_stacks::try_lock_project(&project).is_ok() {
            cleared = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(cleared, "the mark is cleared and the lock let go");
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await.unwrap();
}

/// The claims have a pool of their own, so
/// claims held across slow work cannot take the lock pool the panel's
/// changing requests (the admin's suspension too) need; a full claim pool
/// is a 409, not a 503.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_claims_cannot_starve_the_lock_pool() {
    let db = test_db().await;
    crate::services::maintenance::init(&db);
    let (claims, locks) = (crate::services::maintenance::claim_pool().unwrap(), crate::services::maintenance::lock_pool().unwrap());
    assert!(!std::ptr::eq(claims, locks));
    let f = account(&db).await;
    let mut held = Vec::new();
    for i in 0..crate::services::maintenance::CLAIM_CONNECTIONS {
        let d = domain(&db, &f, &format!("busy{i}.test")).await;
        held.push(try_claim(&db, d.id, false).await.unwrap());
    }
    let d = domain(&db, &f, "one-more.test").await;
    let e = try_claim(&db, d.id, false).await.unwrap_err();
    assert!(matches!(&e, AppError::Busy(m) if *m == CLAIMS_BUSY), "{e}");
    // The lock pool is untouched: the shared maintenance lock is taken at once.
    let t = std::time::Instant::now();
    let _shared = crate::services::maintenance::shared().await.unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(2));
    drop(held);
}

/// A clear a panel restart interrupted: the panel's start finishes it through
/// `clear` itself once the web server runs.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_panel_start_finishes_an_interrupted_clear() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "restart-clear.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let port = 18950 + u16::from(Uuid::new_v4().as_bytes()[0] % 40);
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(port))).await;
    r.unwrap();
    *CRASH_AFTER.lock().unwrap() = Some(1);
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    *CRASH_AFTER.lock().unwrap() = None;
    assert!(r.is_err());
    assert!(row_of(&db, d.id).await.unwrap().is_some_and(|r| r.clearing), "interrupted: marked");
    let (finished, calls) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    assert!(finished.unwrap(), "finished at the start");
    assert!(calls.iter().any(|c| c.iter().any(|a| a == "is-active")), "the web server was asked first: {calls:?}");
    assert!(row_of(&db, d.id).await.unwrap().is_none(), "the row is gone, the port free");
    let main = include_str!("../../main.rs");
    let at = main.find("crate::services::nginx::remember_db(&state.db);").unwrap();
    assert!(main[at..].find("local_proxy::recovery_loop(db, config)").is_some_and(|i| i < 600), "started after remember_db");
}

/// A port CHANGE: the old port stays claimed (persisted)
/// until the new one is active; the panel's start finishes the change.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_port_change_keeps_the_old_port_until_it_is_active() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "change.test").await;
    let other = account(&db).await;
    let od = domain(&db, &other, "taker.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let old = 19100 + u16::from(Uuid::new_v4().as_bytes()[0] % 50) * 2;
    let new = old + 1;
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(old))).await;
    r.unwrap();
    let taker = |p: u16| {
        let (db, c, od, user, acc) = (db.clone(), c.clone(), od.clone(), other.user.clone(), other.account);
        async move {
            let project = format!("pt{}", &Uuid::new_v4().simple().to_string()[..8]);
            let r = compose_stacks::claim_ports(&db, &c, acc, Some(od.id), &od.domain, &project, "/x", &user, &[i32::from(p)]).await;
            let _ = sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await;
            r.map(|_| ())
        }
    };
    // 1. The state a restart between the row and the web server leaves:
    //    the new port stored, the old one kept.
    store(&db, d.id, Some(&Row { port: i32::from(new), spa_fallback: false, clearing: false, previous_port: Some(i32::from(old)), activating: true, ..Default::default() })).await.unwrap();
    assert!(taker(old).await.is_err_and(|e| e.to_string().contains("is the port a website on this server is sent to")), "the old port stays claimed");
    assert!(taker(new).await.is_err(), "the new one too");
    assert!(ports_for_site_file(&db, d.id, &d.domain).await.contains(&i32::from(old)), "the site file may still name the old port");
    // The panel's start finishes it: written for the new port, old let go.
    let (finished, _) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    assert!(finished.unwrap());
    let row = row_of(&db, d.id).await.unwrap().unwrap();
    assert_eq!((row.port, row.previous_port), (i32::from(new), None));
    assert!(taker(old).await.is_ok(), "the old port is free once the new one is active");
    // 2. A change interrupted after the web server took it: the same.
    *SET_CRASH.lock().unwrap() = true;
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(old))).await;
    *SET_CRASH.lock().unwrap() = false;
    assert!(r.is_err());
    assert_eq!(row_of(&db, d.id).await.unwrap().unwrap().previous_port, Some(i32::from(new)), "the port before is still claimed");
    // A retry (set again with the same port) finishes it.
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(old))).await;
    r.unwrap();
    assert_eq!(row_of(&db, d.id).await.unwrap().unwrap().previous_port, None);
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// With PostgreSQL briefly away the deploy task's clear
/// is tried again (the project lock held meanwhile); and a mark of another
/// panel process is stale.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_busy_mark_survives_no_database_blip() {
    use crate::services::compose_stacks::{self, BusyMark, CLEAR_FAILS};
    use std::sync::atomic::Ordering::SeqCst;
    let db = test_db().await;
    let c = config();
    let f = account(&db).await;
    let d = domain(&db, &f, "blip.test").await;
    let project = format!("pb{}", &Uuid::new_v4().simple().to_string()[..8]);
    let busy = |db: PgPool, p: String| async move { sqlx::query_scalar::<_, bool>("SELECT busy_since IS NOT NULL FROM compose_stacks WHERE project_name = $1").bind(p).fetch_one(&db).await.unwrap() };
    let lock = compose_stacks::try_lock_project(&project).unwrap();
    compose_stacks::claim_ports(&db, &c, f.account, Some(d.id), &d.domain, &project, "/x", &f.user, &[test_port()]).await.unwrap();
    CLEAR_FAILS.store(2, SeqCst);
    drop(BusyMark::new(db.clone(), &project, lock));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(busy(db.clone(), project.clone()).await && compose_stacks::try_lock_project(&project).is_err(), "still trying, the lock held");
    let mut cleared = false;
    for _ in 0..80 {
        if !busy(db.clone(), project.clone()).await && compose_stacks::try_lock_project(&project).is_ok() {
            cleared = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(cleared && CLEAR_FAILS.load(SeqCst) == 0, "cleared after the failures, then the lock let go");
    // A mark of another process (its token), or one
    // without a token (a build before the column), is stale — whatever its
    // time; a mark of this process counts.
    compose_stacks::note_process_start();
    for (owner, what) in [("'0123456789abcdef0123456789abcdef'", "a foreign token"), ("NULL", "no token")] {
        sqlx::query(&format!("UPDATE compose_stacks SET busy_since = NOW() + interval '1 hour', busy_owner = {owner} WHERE project_name = $1")).bind(&project).execute(&db).await.unwrap();
        compose_stacks::claim_ports(&db, &c, f.account, Some(d.id), &d.domain, &project, "/x", &f.user, &[test_port() + 100]).await
            .unwrap_or_else(|e| panic!("a mark with {what} must not count: {e}"));
        let e = compose_stacks::claim_ports(&db, &c, f.account, Some(d.id), &d.domain, &project, "/x", &f.user, &[test_port() + 200]).await.unwrap_err();
        assert!(matches!(&e, AppError::Busy(m) if *m == compose_stacks::PROJECT_BUSY), "the mark this process just set counts: {e}");
    }
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await.unwrap();
}

/// A hosting account whose system user is the user running the tests: a
/// listener this test opens is that account's program.
async fn account_of_this_user(db: &PgPool) -> String {
    let me = std::env::var("USER").unwrap_or_else(|_| "tester".to_owned());
    sqlx::query("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') ON CONFLICT DO NOTHING")
        .bind(format!("{me}@lp-me.test"))
        .bind(&me)
        .execute(db)
        .await
        .unwrap();
    me
}

/// One pending operation per row.
/// - A -> B pending: C is refused (and clear too); A and B stay claimed.
/// - B taken by another account's program before the recovery: rolled back
///   to A (never activated), the reason shown.
/// - An interrupted FIRST enable is pending, and the recovery finishes it.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_one_pending_change_per_site_and_the_recovery_checks_again() {
    use crate::services::compose_stacks;
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "pend.test").await;
    let other = account(&db).await;
    let od = domain(&db, &other, "pend-taker.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let _me = account_of_this_user(&db).await;
    // B: a port this test can listen on later (another account's program).
    let lb = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let b = lb.local_addr().unwrap().port();
    drop(lb);
    let a = 19300 + u16::from(Uuid::new_v4().as_bytes()[0] % 60) * 3;
    let cc = a + 1;
    if port_refusal(i64::from(b), &c).is_some() {
        return; // an ephemeral port the panel refuses anyway: nothing to show
    }
    let taker = |p: u16| {
        let (db, c, od, user, acc) = (db.clone(), c.clone(), od.clone(), other.user.clone(), other.account);
        async move {
            let project = format!("pt{}", &Uuid::new_v4().simple().to_string()[..8]);
            let r = compose_stacks::claim_ports(&db, &c, acc, Some(od.id), &od.domain, &project, "/x", &user, &[i32::from(p)]).await;
            let _ = sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&project).execute(&db).await;
            r.is_ok()
        }
    };
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(a))).await;
    r.unwrap();
    // A -> B interrupted between the row and the web server.
    store(&db, d.id, Some(&Row { port: i32::from(b), previous_port: Some(i32::from(a)), activating: true, ..Default::default() })).await.unwrap();
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(cc))).await;
    assert!(matches!(&r, Err(AppError::Conflict(m)) if m == PENDING_TEXT), "another target is refused: {r:?}");
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    assert!(matches!(&r, Err(AppError::Conflict(m)) if m == PENDING_TEXT), "clear too: {r:?}");
    let row = row_of(&db, d.id).await.unwrap().unwrap();
    assert_eq!((row.port, row.previous_port, row.activating), (i32::from(b), Some(i32::from(a)), true), "nothing changed");
    assert!(!taker(a).await && !taker(b).await, "A and B stay claimed while pending");
    // Another account's program now listens on B: the recovery checks again
    // and puts A back.
    let listener = std::net::TcpListener::bind(("127.0.0.1", b)).unwrap();
    let (settled, calls) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    drop(listener);
    assert!(settled.unwrap());
    let row = row_of(&db, d.id).await.unwrap().unwrap();
    assert_eq!((row.port, row.previous_port, row.activating), (i32::from(a), None, false), "rolled back to A");
    assert!(row.recovery_note.as_deref().is_some_and(|n| n.contains("put this setting back")), "{:?}", row.recovery_note);
    let st = status(&db, &c, &d).await.unwrap();
    assert!(st.warnings.iter().any(|w| w.contains("put this setting back")), "{:?}", st.warnings);
    let wrote_b = calls.iter().any(|call| call.iter().any(|x| x == "config-put") && call.iter().any(|x| x == &b.to_string()) && !call.iter().any(|x| x == &a.to_string()));
    assert!(!wrote_b, "the site was never written for B alone: {calls:?}");
    assert!(taker(b).await, "B is free");
    // An interrupted FIRST enable (files site -> C): pending, then finished.
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
    *SET_CRASH.lock().unwrap() = true;
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(cc))).await;
    *SET_CRASH.lock().unwrap() = false;
    assert!(r.is_err());
    let row = row_of(&db, d.id).await.unwrap().unwrap();
    assert!(row.activating && row.previous_port.is_none(), "the first enable is pending: {row:?}");
    assert!(status(&db, &c, &d).await.unwrap().warnings.iter().any(|w| w.contains("being applied")));
    let (settled, _) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    assert!(settled.unwrap());
    assert!(!row_of(&db, d.id).await.unwrap().unwrap().activating, "finished");
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// A round whose enumeration fails does nothing and the
/// next one settles; a site that keeps failing does not hold the others.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_recovery_rounds_retry_and_treat_sites_apart() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    crate::services::maintenance::init(&db);
    let f = account(&db).await;
    let stuck = domain(&db, &f, "stuck.test").await;
    let fine = domain(&db, &f, "fine.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let p = 19500 + u16::from(Uuid::new_v4().as_bytes()[0] % 90) * 2;
    for (d, port) in [(&stuck, p), (&fine, p + 1)] {
        store(&db, d.id, Some(&Row { port: i32::from(port), activating: true, ..Default::default() })).await.unwrap();
    }
    // The database is away: the round does nothing (and fails nothing).
    let away = sqlx::postgres::PgPoolOptions::new().acquire_timeout(std::time::Duration::from_millis(300)).connect_lazy("postgres://nobody@127.0.0.1:1/none").unwrap();
    assert_eq!(finish_interrupted_clears(&away, &c).await, 0);
    // One site stays busy (another change holds it): the other is settled
    // in the same round; the busy one in a later round.
    let held = try_claim(&db, stuck.id, false).await.unwrap();
    let (n, _) = crate::sudo::record_sudo(finish_interrupted_clears(&db, &c)).await;
    assert!(n >= 1);
    assert!(!row_of(&db, fine.id).await.unwrap().unwrap().activating, "the other site is settled");
    assert!(row_of(&db, stuck.id).await.unwrap().unwrap().activating, "the busy one waits");
    drop(held);
    let (n, _) = crate::sudo::record_sudo(finish_interrupted_clears(&db, &c)).await;
    assert!(n >= 1);
    assert!(!row_of(&db, stuck.id).await.unwrap().unwrap().activating, "settled in the next round");
    for d in [&stuck, &fine] {
        let (r, _) = crate::sudo::record_sudo(clear(&db, &c, d)).await;
        r.unwrap();
    }
    assert!(transient(&AppError::Conflict(PENDING_TEXT.to_owned())) && !transient(&AppError::Validation("x".into())));
}

/// A row from before the `activating` column (an
/// interrupted first enable looks like a settled one) is reconciled once,
/// through the validated recovery.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_rows_from_before_the_pending_mark_are_reconciled_once() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "old-row.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let port = 19700 + u16::from(Uuid::new_v4().as_bytes()[0] % 90);
    store(&db, d.id, Some(&Row { port: i32::from(port), ..Default::default() })).await.unwrap();
    assert!(!row_of(&db, d.id).await.unwrap().unwrap().pending(), "looks settled");
    sqlx::raw_sql(include_str!("../../../migrations/20261203000000_local_proxy_reconcile.sql")).execute(&db).await.unwrap();
    assert!(row_of(&db, d.id).await.unwrap().unwrap().activating, "marked for reconciliation");
    let (settled, calls) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    assert!(settled.unwrap());
    assert!(calls.iter().any(|call| call.iter().any(|a| a == "config-put")), "the site was written for its port: {calls:?}");
    assert!(!row_of(&db, d.id).await.unwrap().unwrap().pending(), "settled");
    let (r, _) = crate::sudo::record_sudo(clear(&db, &c, &d)).await;
    r.unwrap();
}

/// While a change is pending, every generic writer (a
/// certificate request, a repair, the switch) writes the CONFIRMED state —
/// the port before, or the files site for a first enable — never the pending
/// target; a rollback whose port before is no longer safe goes to files.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_generic_writers_see_the_confirmed_state_and_a_rollback_is_checked() {
    let db = test_db().await;
    webserver::set_db(db.clone());
    nginx::remember_db(&db);
    let f = account(&db).await;
    let d = domain(&db, &f, "confirmed.test").await;
    let c = config();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let _me = account_of_this_user(&db).await;
    let la = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let lb = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (a, b) = (la.local_addr().unwrap().port(), lb.local_addr().unwrap().port());
    drop((la, lb));
    if port_refusal(i64::from(a), &c).is_some() || port_refusal(i64::from(b), &c).is_some() {
        return;
    }
    let (r, _) = crate::sudo::record_sudo(set(&db, &c, &d, i64::from(a))).await;
    r.unwrap();
    // A -> B pending: the writers see A.
    store(&db, d.id, Some(&Row { port: i32::from(b), previous_port: Some(i32::from(a)), activating: true, ..Default::default() })).await.unwrap();
    assert_eq!(stored_for_site(&d.domain).await.unwrap().map(|s| s.port), Some(a), "a certificate request rewrites A, not B");
    assert_eq!(port_for_site(&d.domain).await.unwrap(), Some(b), "the guard still knows the target");
    let ports: HashMap<String, Option<i32>> = webserver::switch::proxy_ports(&db).await.unwrap().into_iter().collect();
    assert_eq!(ports[&d.domain], Some(i32::from(a)), "the switch writes A");
    assert!(crate::services::site_backends::backend_ports(&db, &d.domain).await.unwrap().contains(&a));
    assert!(!crate::services::site_backends::backend_ports(&db, &d.domain).await.unwrap().contains(&b), "a pending B is not a backend yet");
    // Both A and B now taken by another account's program: B is refused,
    // and A is not safe either — the website goes to its files.
    let (ha, hb) = (std::net::TcpListener::bind(("127.0.0.1", a)).unwrap(), std::net::TcpListener::bind(("127.0.0.1", b)).unwrap());
    let (settled, _) = crate::sudo::record_sudo(finish_once(&db, &c, d.id)).await;
    drop((ha, hb));
    assert!(settled.unwrap());
    assert!(row_of(&db, d.id).await.unwrap().is_none(), "files site, no proxy left");
    // A pending FIRST enable: the writers see the files site.
    store(&db, d.id, Some(&Row { port: i32::from(b), activating: true, ..Default::default() })).await.unwrap();
    assert_eq!(stored_for_site(&d.domain).await.unwrap(), None);
    let ports: HashMap<String, Option<i32>> = webserver::switch::proxy_ports(&db).await.unwrap().into_iter().collect();
    assert_ne!(ports[&d.domain], Some(i32::from(b)));
    store(&db, d.id, None).await.unwrap();
}

/// A stack's services and the single containers
/// count together against the plan, reserved in the claim; a stack's own
/// services are never refused (conversion, redeploy without new services).
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_compose_services_count_against_the_plan() {
    use crate::services::compose_stacks::{self, ServicesClaim};
    let db = test_db().await;
    let f = account(&db).await;
    let d1 = domain(&db, &f, "count-a.test").await;
    let d2 = domain(&db, &f, "count-b.test").await;
    let c = config();
    let base: i32 = 30000 + i32::try_from(Uuid::new_v4().as_u128() % 9000).unwrap();
    sqlx::query("INSERT INTO docker_containers (account_id, name, image, tag, port, container_port, status, restart_policy) VALUES ($1, $2, 'nginx', 'latest', $3, 80, 'running', 'no')")
        .bind(f.account)
        .bind(format!("single{}", &Uuid::new_v4().simple().to_string()[..6]))
        .bind(base)
        .execute(&db)
        .await
        .unwrap();
    let claim = |dom: &Domain, project: String, count: i32, converting: bool, port: i32| {
        let (db, c, f) = (db.clone(), c.clone(), (f.account, f.user.clone()));
        let dom = (dom.id, dom.domain.clone());
        async move {
            compose_stacks::claim_ports_and_services(&db, &c, f.0, Some(dom.0), &dom.1, &project, "/x", &f.1, &[port], Some(ServicesClaim { count, max_containers: 3, plan_name: "Test", converting }))
                .await
        }
    };
    let pa = format!("pa{}", &Uuid::new_v4().simple().to_string()[..8]);
    let pb = format!("pb{}", &Uuid::new_v4().simple().to_string()[..8]);
    let over = claim(&d1, pa.clone(), 3, false, base + 1).await;
    let fits = claim(&d1, pa.clone(), 2, false, base + 1).await;
    let second = claim(&d2, pb.clone(), 1, false, base + 2).await;
    // Over the plan now: the stack's own two services still redeploy and
    // convert; a third one does not.
    sqlx::query("INSERT INTO docker_containers (account_id, name, image, tag, port, container_port, status, restart_policy) VALUES ($1, $2, 'nginx', 'latest', $3, 80, 'running', 'no')")
        .bind(f.account)
        .bind(format!("single{}", &Uuid::new_v4().simple().to_string()[..6]))
        .bind(base + 3)
        .execute(&db)
        .await
        .unwrap();
    // The deploy ran: the stack is recorded, not busy.
    let done = |p: String| {
        let db = db.clone();
        async move { sqlx::query("UPDATE compose_stacks SET busy_since = NULL, busy_owner = NULL WHERE project_name = $1").bind(p).execute(&db).await.unwrap() }
    };
    done(pa.clone()).await;
    let again = claim(&d1, pa.clone(), 2, false, base + 1).await;
    done(pa.clone()).await;
    let convert = claim(&d1, pa.clone(), 2, true, base + 1).await;
    done(pa.clone()).await;
    let grows = claim(&d1, pa.clone(), 3, false, base + 1).await;
    sqlx::query("DELETE FROM compose_stacks WHERE project_name = $1").bind(&pa).execute(&db).await.unwrap();
    assert!(matches!(&over, Err(AppError::Conflict(m)) if m.contains("plan Test")), "1 single + 3 services > 3: {over:?}");
    assert!(fits.is_ok(), "1 + 2 fits: {fits:?}");
    assert!(matches!(&second, Err(AppError::Conflict(_))), "the first stack's reservation counts: {second:?}");
    assert!(again.is_ok() && convert.is_ok(), "its own services: {again:?} {convert:?}");
    assert!(matches!(&grows, Err(AppError::Conflict(_))), "an added service is checked: {grows:?}");
}
