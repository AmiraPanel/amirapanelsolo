//! MiraServe 0.1.8's W033 (a site's FastCGI socket the checking account
//! cannot use) is a per-site warning: the site it names is left out with the
//! reason, and it never fails the whole apply. The check command is a
//! stand-in script that answers a fixed report (no binary needed).

use std::fs;
use std::path::PathBuf;

use amira_miraserve::model::*;
use amira_miraserve::{Applier, Commands};

fn server(dir: &std::path::Path) -> ServerModel {
    let p = |rel: &str| dir.join(rel).to_string_lossy().into_owned();
    ServerModel {
        listeners: vec![Listener::https("127.0.0.1:18443"), Listener::http_redirect("127.0.0.1:18080")],
        default_tls: Some(TlsPair { cert: p("ssl/default.crt"), key: p("ssl/default.key") }),
        sandbox: Sandbox { landlock: true, read_trees: vec![p("home"), p("ssl")], socket_trees: vec![p("run")], ..Sandbox::default() },
        limits: Limits { trusted_proxies: vec!["127.0.0.1/32".into()], ..Limits::default() },
        allow_docroots: vec![],
        pqc_hybrid: true,
        upstream_response_timeout_secs: Some(120),
        min_response_rate_bps: Some(16384),
        tls12: false,
        acme_webroot: None,
        deny_list_exempt: None,
    }
}

fn sites(dir: &std::path::Path) -> Vec<SiteModel> {
    let p = |rel: &str| dir.join(rel).to_string_lossy().into_owned();
    let static_site = SiteModel::new("a.test", vec!["a.test".into()], SiteKind::Static { root: p("home/usr_a/public_html/a.test"), spa_fallback: false });
    let php_site = SiteModel::new(
        "b.test",
        vec!["b.test".into()],
        SiteKind::Php {
            root: p("home/usr_b/public_html/b.test"),
            fpm_socket: p("run/php8.3-fpm-usr_b.sock"),
            front_controllers: vec![],
            spa_fallback: false,
            fastcgi_timeout_secs: None,
            max_streamed_answers: None,
        },
    );
    vec![static_site, php_site]
}

/// An applier whose check is `sh -c <script> sh <file>`.
fn applier(dir: &std::path::Path, script: &str) -> Applier {
    Applier {
        config_path: dir.join("conf/miraserve.kdl"),
        commands: Commands {
            check: vec!["sh".into(), "-c".into(), script.into(), "sh".into()],
            reload: vec!["false".into()],
            restart: vec!["false".into()],
            is_active: vec!["false".into()],
        },
        accepted_warnings: vec![],
        file_mode: 0o640,
        candidate_path: None,
    }
}

fn dir() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::Builder::new().prefix("amira-ms-w033-").tempdir_in("/tmp").unwrap();
    let d = t.path().to_path_buf();
    fs::create_dir_all(d.join("conf")).unwrap();
    (t, d)
}

/// W033 with its key path, as MiraServe 0.1.8 writes it
/// (`site[N].route[M].fastcgi-pass`): only the PHP site is left out.
#[test]
fn a_w033_site_is_left_out_and_the_rest_is_applied() {
    let (_t, d) = dir();
    // The report names the site block holding the fastcgi-pass, by key path.
    let script = r#"line=$(grep -n 'fastcgi-pass' "$1" | head -n 1 | cut -d: -f1)
if [ -n "$line" ]; then
  n=$(head -n "$line" "$1" | grep -c '^site ')
  printf '{"valid":false,"errors":[],"warnings":[{"code":"W033","severity":"warning","message":"site FastCGI Unix socket requires read and write permission","path":"site[%s].route[0].fastcgi-pass"}]}' "$((n - 1))"
else
  printf '{"valid":true,"errors":[],"warnings":[]}'
fi"#;
    let a = applier(&d, script);
    let out = a.write(&server(&d), &sites(&d), &PanelPaths::default()).expect("one site's socket never fails the whole apply");
    assert_eq!(out.rejected.len(), 1, "{:?}", out.rejected);
    assert_eq!(out.rejected[0].id, "b.test");
    assert!(out.rejected[0].reasons[0].starts_with("W033: "), "{:?}", out.rejected);
    let text = fs::read_to_string(d.join("conf/miraserve.kdl")).unwrap();
    assert!(text.contains("site \"a.test\"") && !text.contains("site \"b.test\""), "{text}");
}

/// A W033 that names no site (no key path, no line) cannot leave a site out:
/// it does not block, and nothing is refused as a whole.
#[test]
fn a_w033_that_names_no_site_does_not_block() {
    let (_t, d) = dir();
    let script = r#"printf '{"valid":false,"errors":[],"warnings":[{"code":"W033","severity":"warning","message":"socket"}]}'"#;
    let a = applier(&d, script);
    let rejected = a.dry_run(&server(&d), &sites(&d), &PanelPaths::default()).expect("not a whole failure");
    assert!(rejected.is_empty(), "{rejected:?}");
    // Another unaccepted warning without a site still blocks as before.
    let other = r#"printf '{"valid":false,"errors":[],"warnings":[{"code":"W099","severity":"warning","message":"unknown"}]}'"#;
    assert!(applier(&d, other).dry_run(&server(&d), &sites(&d), &PanelPaths::default()).is_err(), "an unknown server-wide warning is still refused");
}

/// W035 (Landlock not confirmed by the checking process) is accepted when
/// Landlock is on; W033 is never in the accepted list (it leaves its site out).
#[test]
fn w035_is_accepted_with_landlock_and_w033_never() {
    assert!(amira_miraserve::panel_accepted_warnings(true, false).iter().any(|c| c == "W035"));
    assert!(!amira_miraserve::panel_accepted_warnings(true, false).iter().any(|c| c == "W003"));
    assert!(amira_miraserve::panel_accepted_warnings(false, false).iter().any(|c| c == "W003"));
    for landlock in [true, false] {
        assert!(!amira_miraserve::panel_accepted_warnings(landlock, true).iter().any(|c| c == "W033" || c == "W034"));
    }
    assert_eq!(amira_miraserve::apply::PER_SITE_WARNINGS, ["W033"]);
}
