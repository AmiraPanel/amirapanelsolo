use super::*;

fn finding(kind: Kind) -> Finding {
    Finding { site: "shop.test".into(), path: "/etc/nginx/amira.d/shop.test/hotlink.conf".into(), kind }
}

#[test]
fn only_panel_snippets_with_their_setting_on_are_rewritten() {
    let want = "# Managed by Amira Solo — hotlink configuration for shop.test\n# Do not edit manually\nnew\n";
    match decide(&finding(Kind::Unverified), Some(want), Ok("old\n")) {
        Plan::Rewrite { text, diff, .. } => {
            assert_eq!(text, want);
            assert!(diff.contains("-old") && diff.contains("+new"), "{diff}");
        }
        other => panic!("{other:?}"),
    }
    let off = decide(&finding(Kind::Unverified), None, Ok("old\n"));
    assert!(matches!(&off, Plan::Leave { reason, .. } if reason.contains("setting is off")), "{off:?}");
    for kind in [Kind::HandMade, Kind::CustomSnippet, Kind::HandMadeSite, Kind::HtaccessRules, Kind::GuardDeny("/x".into()), Kind::XmlrpcBlock("/xmlrpc.php".into())] {
        let p = decide(&finding(kind.clone()), Some(want), Ok("old\n"));
        assert!(matches!(&p, Plan::Leave { reason, .. } if reason.contains("not touched")), "{kind:?}: {p:?}");
    }
    let unreadable = decide(&finding(Kind::Unverified), Some(want), Err("Permission denied"));
    assert!(matches!(&unreadable, Plan::Leave { reason, .. } if reason.contains("could not be read")));
}

#[test]
fn the_diff_shows_a_hand_written_line_that_would_be_lost() {
    let panel = "# Managed by Amira Solo — cache configuration for shop.test\n# Do not edit manually\nfastcgi_cache amira_shop_dtest;\nfastcgi_cache_lock on;\n";
    let disk = "# Managed by Amira Solo — cache configuration for shop.test\n# Do not edit manually\nfastcgi_cache amira_shop_dtest;\nlocation /private/ { deny all; }\nfastcgi_cache_lock on;\n";
    let d = unified_diff("/etc/nginx/amira.d/shop.test/cache.conf", disk, panel);
    assert!(d.starts_with("--- /etc/nginx/amira.d/shop.test/cache.conf (on disk)\n+++ /etc/nginx/amira.d/shop.test/cache.conf (the panel writes)\n"), "{d}");
    assert!(d.contains("@@ -1,5 +1,4 @@\n"), "{d}");
    assert!(d.contains("\n-location /private/ { deny all; }\n") && !d.contains("\n+location"), "{d}");
    assert!(d.contains("\n fastcgi_cache_lock on;\n"), "context: {d}");
    assert_eq!(unified_diff("/f", panel, panel).lines().count(), 2, "nothing changes: the header only");
    // Far apart changes are two hunks.
    let a: String = (1..=20).map(|n| format!("l{n}\n")).collect();
    let b = a.replace("l2\n", "L2\n").replace("l19\n", "L19\n");
    let d = unified_diff("/f", &a, &b);
    assert_eq!(d.matches("@@ ").count(), 2, "{d}");
    assert!(d.contains("-l2\n+L2\n") && d.contains("-l19\n+L19\n"), "{d}");
}

// ── With a database (LOCAL_PROXY_TEST_DATABASE_URL, as services::local_proxy) ──

async fn test_db() -> PgPool {
    let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
    sqlx::postgres::PgPoolOptions::new().max_connections(4).connect(&url).await.expect("test database")
}

fn paths() -> PathsConfig {
    let text = include_str!("../../../../../../config/solo.toml.example").replace("[postgres_user]\n", "[postgres_user]\nadmin_password = \"x\"\n");
    toml::from_str::<crate::config::Config>(&text).expect("the example solo.toml parses").paths
}

/// Drifted hotlink and cache snippets
/// are listed; the dry run changes nothing and shows a hand-written line in
/// its diff; what the rewrite writes clears the listing; the rewrite writes
/// exactly those files in one Nginx transaction (nginx -t, reload).
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_drifted_snippets_are_planned_shown_and_cleared() {
    let db = test_db().await;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let user = format!("usr_rw{}", &tag[..8]);
    let account: uuid::Uuid = sqlx::query_scalar("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') RETURNING id")
        .bind(format!("{tag}@rw.test"))
        .bind(&user)
        .fetch_one(&db)
        .await
        .unwrap();
    let domain = format!("{}-rw.test", &tag[..8]);
    let domain_id: uuid::Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, $3, '8.3') RETURNING id")
        .bind(account)
        .bind(&domain)
        .bind(format!("/home/{user}/public_html/{domain}"))
        .fetch_one(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO hotlink_protection (account_id, domain_id, is_enabled, protected_extensions) VALUES ($1, $2, TRUE, 'jpg,png')").bind(account).bind(domain_id).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO custom_error_pages (account_id, domain_id, error_code, page_path) VALUES ($1, $2, 404, '/404.html')").bind(account).bind(domain_id).execute(&db).await.unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let dirs = NginxDirs { conf_d: tmp.path().join("conf.d"), sites_enabled: tmp.path().join("sites-enabled"), snippets: tmp.path().join("amira.d") };
    let site_dir = dirs.snippets.join(&domain);
    std::fs::create_dir_all(&site_dir).unwrap();
    // An older release's hotlink text, and a cache file with a rule added by hand.
    let old_hotlink = format!("# Managed by Amira Solo — hotlink configuration for {domain}\n# Do not edit manually\nlocation ~* \\.(jpg|png)$ {{\n    valid_referers none server_names {domain} www.{domain};\n    if ($invalid_referer) {{\n        return 403;\n    }}\n}}\n");
    std::fs::write(site_dir.join("hotlink.conf"), &old_hotlink).unwrap();
    let rec = foreign::recorded(&paths(), &db, &[domain.clone()]).await.unwrap();
    let pages_text = rec.expected[&(domain.clone(), "error-pages".to_owned())].clone();
    let hand = "location /private/ { deny all; }";
    std::fs::write(site_dir.join("error-pages.conf"), format!("{pages_text}{hand}\n")).unwrap();

    let plans = plan_in(&paths(), &dirs, &db, Some(&domain)).await.unwrap();
    let rewrites: Vec<&Plan> = plans.iter().filter(|p| matches!(p, Plan::Rewrite { .. })).collect();
    assert_eq!(rewrites.len(), 2, "{plans:?}");
    let pages_diff = plans.iter().find_map(|p| match p { Plan::Rewrite { file, diff, .. } if file.ends_with("error-pages.conf") => Some(diff.clone()), _ => None }).unwrap();
    assert!(pages_diff.contains(&format!("-{hand}")), "the hand-written line is shown: {pages_diff}");
    assert_eq!(std::fs::read_to_string(site_dir.join("hotlink.conf")).unwrap(), old_hotlink, "the dry run changed nothing");

    // What the rewrite writes clears the listing.
    for p in &plans {
        if let Plan::Rewrite { file, text, .. } = p {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(file, text).unwrap();
            // As the root helper writes it (0644).
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    assert!(plan_in(&paths(), &dirs, &db, Some(&domain)).await.unwrap().is_empty(), "nothing left to list");
    // The panel's text with a mode of 1.28.x (0600) is
    // rewritten too, the "diff" saying only the mode changes.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(site_dir.join("hotlink.conf"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let plans = plan_in(&paths(), &dirs, &db, Some(&domain)).await.unwrap();
        assert!(matches!(&plans[..], [Plan::Rewrite { diff, .. }] if diff.contains("the mode 0600 becomes 0644")), "{plans:?}");
        std::fs::set_permissions(site_dir.join("hotlink.conf"), std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    // The rewrite itself: those files, through the root helper, with nginx -t and a reload.
    let real: Vec<Plan> = plans
        .iter()
        .map(|p| match p {
            Plan::Rewrite { site, file, diff, text } => Plan::Rewrite { site: site.clone(), file: format!("/etc/nginx/amira.d/{domain}/{}", Path::new(file).file_name().unwrap().to_string_lossy()), diff: diff.clone(), text: text.clone() },
            other => other.clone(),
        })
        .collect();
    crate::services::webserver::set_db(db.clone());
    crate::services::nginx::remember_db(&db);
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let (r, calls) = crate::sudo::record_sudo(apply(&paths(), &db, &real)).await;
    assert_eq!(r.unwrap(), Applied { written: 2, sites_done: vec![domain.clone()], ..Applied::default() });
    for name in ["hotlink.conf", "error-pages.conf"] {
        let target = format!("/etc/nginx/amira.d/{domain}/{name}");
        assert!(calls.iter().any(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1) == Some(&target))), "{name}: {calls:?}");
    }
    assert!(calls.iter().any(|c| c.iter().any(|a| a == "-t")) && calls.iter().any(|c| c.windows(2).any(|w| w == ["reload", "nginx"])), "{calls:?}");
}

/// A planned file the panel's user may
/// not read (root:root 0600 from 1.28.x) is read through the root helper.
#[tokio::test]
async fn a_file_the_panel_user_cannot_read_is_planned_from_the_root_read() {
    fn denied(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
    fn as_root(_: &str) -> Result<String, String> {
        Ok("old text\n".to_owned())
    }
    *TEST_READERS.lock().unwrap() = Some((denied, as_root));
    let text = read_planned("/etc/nginx/amira.d/shop.test/hotlink.conf").await;
    *TEST_READERS.lock().unwrap() = None;
    assert_eq!(text.as_deref(), Ok("old text\n"));
    // ...so it is planned as a rewrite (with its diff), not left "unreadable".
    let p = decide(&finding(Kind::Unverified), Some("new text\n"), text.as_deref().map_err(String::as_str));
    assert!(matches!(&p, Plan::Rewrite { diff, .. } if diff.contains("-old text") && diff.contains("+new text")), "{p:?}");
}

/// A file whose setting changed after the
/// plan was made is not written, and is reported.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_a_setting_turned_off_meanwhile_is_not_written() {
    let db = test_db().await;
    crate::services::webserver::set_db(db.clone());
    crate::services::nginx::remember_db(&db);
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let user = format!("usr_rw{}", &tag[..8]);
    let account: uuid::Uuid = sqlx::query_scalar("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') RETURNING id")
        .bind(format!("{tag}@rw2.test"))
        .bind(&user)
        .fetch_one(&db)
        .await
        .unwrap();
    let domain = format!("{}-rw2.test", &tag[..8]);
    let domain_id: uuid::Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, $3, '8.3') RETURNING id")
        .bind(account)
        .bind(&domain)
        .bind(format!("/home/{user}/public_html/{domain}"))
        .fetch_one(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO hotlink_protection (account_id, domain_id, is_enabled, protected_extensions) VALUES ($1, $2, TRUE, 'jpg')").bind(account).bind(domain_id).execute(&db).await.unwrap();
    let rec = foreign::recorded(&paths(), &db, &[domain.clone()]).await.unwrap();
    let text = rec.expected[&(domain.clone(), "hotlink".to_owned())].clone();
    let file = format!("/etc/nginx/amira.d/{domain}/hotlink.conf");
    let plans = vec![Plan::Rewrite { site: domain.clone(), file: file.clone(), diff: String::new(), text }];
    // The tenant turns hotlink protection off before the rewrite applies.
    sqlx::query("UPDATE hotlink_protection SET is_enabled = FALSE WHERE domain_id = $1").bind(domain_id).execute(&db).await.unwrap();
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    let (r, calls) = crate::sudo::record_sudo(apply(&paths(), &db, &plans)).await;
    assert_eq!(r.unwrap(), Applied { changed_meanwhile: vec![file.clone()], sites_done: vec![domain.clone()], ..Applied::default() });
    assert!(!calls.iter().any(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1) == Some(&file))), "not written: {calls:?}");
}

/// A 0600
/// `wp-xmlrpc.conf` with the panel's block is planned (mode repair) and
/// written; one with other text, of a WordPress the panel knows, is
/// rewritten with its diff; a 0600 `spa.conf` (its writer does not hold the
/// site lock) is listed with "save that setting again", never written.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_the_mode_repair_writes_only_names_under_the_site_lock() {
    use std::os::unix::fs::PermissionsExt;
    let db = test_db().await;
    crate::services::webserver::set_db(db.clone());
    crate::services::nginx::remember_db(&db);
    let (account, domain_id, domain) = site(&db, "rw3").await;
    sqlx::query("INSERT INTO wordpress_installs (account_id, domain_id, path) VALUES ($1, $2, '/')").bind(account).bind(domain_id).execute(&db).await.unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dirs = NginxDirs { conf_d: tmp.path().join("conf.d"), sites_enabled: tmp.path().join("sites-enabled"), snippets: tmp.path().join("amira.d") };
    let site_dir = dirs.snippets.join(&domain);
    std::fs::create_dir_all(&site_dir).unwrap();
    let block = crate::services::wp_toolkit::xmlrpc_snippet("/");
    let spa = crate::services::nginx_includes::managed_text("spa", &domain, crate::services::deploy_upload::SPA_CONF);
    for (name, text) in [("wp-xmlrpc.conf", block.as_str()), ("spa.conf", spa.as_str())] {
        std::fs::write(site_dir.join(name), text).unwrap();
        std::fs::set_permissions(site_dir.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let plans = plan_in(&paths(), &dirs, &db, Some(&domain)).await.unwrap();
    assert_eq!(plans.len(), 2, "{plans:?}");
    assert!(plans.iter().any(|p| matches!(p, Plan::Rewrite { file, diff, .. } if file.ends_with("wp-xmlrpc.conf") && diff.contains("the mode 0600 becomes 0644"))), "{plans:?}");
    assert!(plans.iter().any(|p| matches!(p, Plan::Leave { file, reason, .. } if file.ends_with("spa.conf") && reason.contains("0600") && reason.contains("save that setting again"))), "{plans:?}");
    // Other text in the block of a known WordPress: rewritten, with its diff.
    std::fs::write(site_dir.join("wp-xmlrpc.conf"), "location = /xmlrpc.php { allow 10.0.0.1; deny all; }\n").unwrap();
    let plans = plan_in(&paths(), &dirs, &db, Some(&domain)).await.unwrap();
    let x = plans.iter().find(|p| matches!(p, Plan::Rewrite { file, .. } if file.ends_with("wp-xmlrpc.conf"))).expect("planned");
    assert!(matches!(x, Plan::Rewrite { diff, text, .. } if diff.contains("-location = /xmlrpc.php { allow") && *text == block), "{x:?}");
    // Even a forged plan for spa.conf is not written.
    let real = vec![
        Plan::Rewrite { site: domain.clone(), file: format!("/etc/nginx/amira.d/{domain}/wp-xmlrpc.conf"), diff: String::new(), text: block.clone() },
        Plan::Rewrite { site: domain.clone(), file: format!("/etc/nginx/amira.d/{domain}/spa.conf"), diff: String::new(), text: spa.clone() },
    ];
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    fn denied(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
    fn on_disk(path: &str) -> Result<String, String> {
        Ok(if path.ends_with("wp-xmlrpc.conf") { "location = /xmlrpc.php { allow 10.0.0.1; deny all; }\n".to_owned() } else { String::new() })
    }
    *TEST_READERS.lock().unwrap() = Some((denied, on_disk));
    let (r, calls) = crate::sudo::record_sudo(apply(&paths(), &db, &real)).await;
    *TEST_READERS.lock().unwrap() = None;
    let done = r.unwrap();
    assert_eq!((done.written, done.changed_meanwhile.len()), (1, 1), "{done:?}");
    let put = |name: &str| calls.iter().any(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1) == Some(&format!("/etc/nginx/amira.d/{domain}/{name}"))));
    assert!(put("wp-xmlrpc.conf") && !put("spa.conf"), "{calls:?}");
    // The old text was kept first, 0600.
    {
        use std::os::unix::fs::PermissionsExt;
        let kept = old_text_run_dir().join(&domain).join("wp-xmlrpc.conf");
        let mode = std::fs::metadata(&kept).map(|m| m.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600), "{}", kept.display());
        assert!(std::fs::read_to_string(&kept).unwrap().contains("allow 10.0.0.1"));
    }
}

/// A site of its own account: (account, domain id, domain).
async fn site(db: &PgPool, tag_name: &str) -> (uuid::Uuid, uuid::Uuid, String) {
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let user = format!("usr_rw{}", &tag[..8]);
    let account: uuid::Uuid = sqlx::query_scalar("INSERT INTO accounts (email, password_hash, username, system_username, status) VALUES ($1, 'x', $2, $2, 'active') RETURNING id")
        .bind(format!("{tag}@{tag_name}.test"))
        .bind(&user)
        .fetch_one(db)
        .await
        .unwrap();
    let domain = format!("{}-{tag_name}.test", &tag[..8]);
    let domain_id: uuid::Uuid = sqlx::query_scalar("INSERT INTO domains (account_id, domain, document_root, php_version) VALUES ($1, $2, $3, '8.3') RETURNING id")
        .bind(account)
        .bind(&domain)
        .bind(format!("/home/{user}/public_html/{domain}"))
        .fetch_one(db)
        .await
        .unwrap();
    (account, domain_id, domain)
}

/// An all-sites rewrite takes one site's lock at a time. 40 sites are
/// rewritten one at a time: never more than one site lock held.
#[tokio::test]
#[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
async fn db_forty_sites_are_rewritten_one_at_a_time() {
    use std::sync::atomic::Ordering::SeqCst;
    let db = test_db().await;
    crate::services::webserver::set_db(db.clone());
    crate::services::nginx::remember_db(&db);
    let mut plans = Vec::new();
    for _ in 0..40 {
        let (account, domain_id, domain) = site(&db, "many").await;
        sqlx::query("INSERT INTO hotlink_protection (account_id, domain_id, is_enabled, protected_extensions) VALUES ($1, $2, TRUE, 'jpg')").bind(account).bind(domain_id).execute(&db).await.unwrap();
        let rec = foreign::recorded(&paths(), &db, &[domain.clone()]).await.unwrap();
        let text = rec.expected[&(domain.clone(), "hotlink".to_owned())].clone();
        plans.push(Plan::Rewrite { site: domain.clone(), file: format!("/etc/nginx/amira.d/{domain}/hotlink.conf"), diff: String::new(), text });
    }
    let _g = crate::sudo::RECORD_LOCK.lock().await;
    crate::services::web_apply::GUARDS_MAX.store(0, SeqCst);
    let (r, _) = crate::sudo::record_sudo(apply(&paths(), &db, &plans)).await;
    let done = r.unwrap();
    assert_eq!((done.written, done.sites_done.len(), done.stopped_at.as_deref()), (40, 40, None), "{done:?}");
    assert_eq!(crate::services::web_apply::GUARDS_MAX.load(SeqCst), 1, "one site lock at a time");
    assert_eq!(crate::services::web_apply::GUARDS_HELD.load(SeqCst), 0);
    // A site whose Nginx check fails stops the run there; the sites before it are reported done.
    let (r, _) = crate::sudo::record_sudo_failing("reload nginx", apply(&paths(), &db, &plans[..3])).await;
    let done = r.unwrap();
    assert!(done.sites_done.is_empty() && done.stopped_at.as_deref().is_some_and(|w| w.starts_with(&plans[..3].iter().map(plans_site).min().unwrap())), "{done:?}");
}

fn plans_site(p: &Plan) -> String {
    match p {
        Plan::Rewrite { site, .. } | Plan::Leave { site, .. } => site.clone(),
    }
}

/// Every snippet name the panel writes is
/// either written by the rewrite — and then every writer and remover of it
/// holds the site lock the rewrite holds — or left with "save that setting
/// again" (never written).
#[test]
fn every_snippet_name_is_rewritten_under_the_site_lock_or_left_alone() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    fn walk(d: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") && !p.to_string_lossy().ends_with("tests.rs") {
                out.push((p.display().to_string(), std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    walk(&src, &mut files);
    let locked = |text: &str| text.contains("domain_lock_db(") || text.contains("copy_rows(") || text.contains("copy_rows_held(");
    // name -> the calls that write or remove its file (outside their own definition).
    let writers: &[(&str, &[&str], &[&str])] = &[
        ("redirects", &["sync_redirects(", "write_redirects(", "write_redirects_scoped("], &["services/redirects.rs", "services/nginx_includes.rs"]),
        ("error-pages", &["sync_error_pages(", "write_error_pages("], &["services/error_pages.rs", "services/nginx_includes.rs"]),
        ("hotlink", &["sync_hotlink_rules(", "write_hotlink_protection("], &["services/hotlink.rs", "services/nginx_includes.rs"]),
        ("htaccess", &["nginx_includes::write_include(paths, &domain.domain, SECTION", "nginx_includes::remove_include(paths, &domain.domain, SECTION"], &[]),
    ];
    for (name, calls, own) in writers {
        assert!(rewritable(name), "{name}");
        for (path, text) in &files {
            let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
            if own.iter().any(|o| path.ends_with(o)) || !calls.iter().any(|c| code.contains(c)) {
                continue;
            }
            // The switch rewrites them from the same rows (no setting
            // changes); the rewrite refuses while a switch runs.
            if path.ends_with("services/webserver/switch.rs") {
                continue;
            }
            assert!(locked(code), "{name}: {path} writes it without the site lock");
        }
    }
    // The row changes of the three rule tables are made under the lock too.
    for (path, text) in &files {
        let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        for c in ["redirects::create_redirect(", "redirects::update_redirect(", "redirects::delete_redirect(", "error_pages::create_error_page(", "error_pages::update_error_page(", "error_pages::delete_error_page(", "hotlink::update_hotlink("] {
            if code.contains(c) {
                assert!(locked(code), "{c} in {path} without the site lock");
            }
        }
    }
    let toolkit = include_str!("../../wp_toolkit.rs");
    let block = &toolkit[toolkit.find("async fn block_xmlrpc").unwrap()..];
    let block = &block[..block.find("\n}\n").unwrap()];
    let lock_at = block.find("domain_lock_db(site.domain.id)").expect("block_xmlrpc holds the site lock");
    // Its undo (undo_xmlrpc: write back or remove) runs inside it, under the lock.
    assert!(lock_at < block.find("sudo_write_config").unwrap() && lock_at < block.find("undo_xmlrpc(").unwrap());
    let toolkit_code = toolkit.split("\n#[cfg(test)]\nmod tests").next().unwrap();
    assert_eq!(toolkit_code.matches("undo_xmlrpc(").count(), 2, "defined once, called only by block_xmlrpc");
    assert!(rewritable("wp-xmlrpc") && rewritable("wp-xmlrpc-blog"));
    assert_eq!(toolkit.matches("xmlrpc_snippet_path(site)").count(), 2, "one read, one writer (block_xmlrpc): nothing else writes or removes it");
    // Every other panel name is left with "save that setting again".
    for stem in foreign::SITE_SNIPPETS.iter().copied().chain(["privacy-0a1b"]) {
        if rewritable(stem) {
            continue;
        }
        let f = Finding { site: "shop.test".into(), path: format!("/etc/nginx/amira.d/shop.test/{stem}.conf"), kind: Kind::Unverified };
        let p = decide(&f, Some("text\n"), Ok("old\n"));
        assert!(matches!(&p, Plan::Leave { reason, .. } if reason == SAVE_AGAIN), "{stem}: {p:?}");
    }
    assert!(apply_src_refuses_a_switch());
}

fn apply_src_refuses_a_switch() -> bool {
    let src = include_str!("../snippet_rewrite.rs");
    let body = &src[src.find("pub async fn apply(").unwrap()..];
    body[..body.find("\n}\n").unwrap()].contains("switch_in_progress()")
}

/// The MCP confirmation is bound to the previewed plan.
#[test]
fn the_confirmation_is_for_the_previewed_plan() {
    let rw = |text: &str| Plan::Rewrite { site: "a.test".into(), file: "/etc/nginx/amira.d/a.test/hotlink.conf".into(), diff: String::new(), text: text.into() };
    assert_eq!(plan_digest(&[rw("x\n")]), plan_digest(&[rw("x\n")]));
    assert_ne!(plan_digest(&[rw("x\n")]), plan_digest(&[rw("y\n")]), "other text");
    assert_ne!(plan_digest(&[rw("x\n")]), plan_digest(&[rw("x\n"), rw("x\n")]), "another file");
    assert_ne!(plan_digest(&[rw("ab")]), plan_digest(&[Plan::Rewrite { site: "a.test".into(), file: "/etc/nginx/amira.d/a.test/hotlink.confa".into(), diff: String::new(), text: "b".into() }]), "no ambiguity");
    let tool = include_str!("../../../mcp/tools/web_server_switch.rs");
    assert!(tool.contains("snippet_rewrite::plan_digest(&plans)"), "the scope carries the digest");
}

/// A change that failed with a file that
/// could not be put back says so, never "undone".
#[test]
fn a_failed_undo_is_not_reported_as_undone() {
    let t = crate::services::nginx::undo_failed_text("The change was undone because the web server did not reload.", &["/etc/nginx/amira.d/a.test/hotlink.conf".to_owned()]);
    assert!(t.contains("could NOT be put back") && t.contains("hotlink.conf"), "{t}");
    let src = include_str!("../../nginx.rs");
    assert!(src.contains("Err(e) if !not_back.is_empty() => Err(AppError::Internal(undo_failed_text("));
    let apply_src = include_str!("../snippet_rewrite.rs");
    let a = &apply_src[apply_src.find("pub async fn apply(").unwrap()..];
    assert!(a[..a.find("\n}\n").unwrap()].contains("upgrade_in_progress()"), "refused during an upgrade");
}

/// The old texts of a second rewrite of the same site in
/// one process go to a folder of their own.
#[tokio::test]
async fn a_second_rewrite_of_a_site_keeps_its_own_old_texts() {
    let tmp = std::env::temp_dir().join(format!("amira-srw-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let f = tmp.join("redirects.conf");
    std::fs::write(&f, "old one").unwrap();
    let site = format!("twice-{}.test", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let writes = vec![(f.to_string_lossy().into_owned(), String::new())];
    save_old_texts(&site, &writes).await.unwrap();
    std::fs::write(&f, "old two").unwrap();
    save_old_texts(&site, &writes).await.expect("a second rewrite in the same process");
    let run = old_text_run_dir();
    assert_eq!(std::fs::read_to_string(run.join(&site).join("redirects.conf")).unwrap(), "old one");
    assert_eq!(std::fs::read_to_string(run.join(format!("{site}.2")).join("redirects.conf")).unwrap(), "old two");
    let _ = std::fs::remove_dir_all(&tmp);
}
