//! The address-list and labelled-rule directives against the real
//! `miraserve` binary (0.1.11 or later: `deny-list` on its `features:`
//! line). Skipped (passes, prints SKIPPED) without `$MIRASERVE_BIN` or with
//! an older binary. `check` without `--fs` only parses: the list files the
//! panel names live in /etc/miraserve/lists, which a test cannot write.

use std::path::PathBuf;
use std::process::Command;

use amira_miraserve::model::*;
use amira_miraserve::render::render_config;

fn miraserve_with_lists() -> Option<PathBuf> {
    let bin: PathBuf = std::env::var_os("MIRASERVE_BIN")?.into();
    let out = Command::new(&bin).arg("version").output().ok()?;
    if !amira_miraserve::features::features_line_has(&String::from_utf8_lossy(&out.stdout), "deny-list") {
        eprintln!("SKIPPED: {} has no deny-list", bin.display());
        return None;
    }
    Some(bin)
}

#[test]
fn site_lists_the_exempt_list_and_labelled_rules_are_valid() {
    let Some(bin) = miraserve_with_lists() else { return };
    let dir = tempfile::Builder::new().prefix("amira-ms-").tempdir_in("/tmp").unwrap();
    let root = dir.path().join("www");
    std::fs::create_dir_all(&root).unwrap();
    let server = ServerModel {
        listeners: vec![Listener::https("127.0.0.1:65003")],
        default_tls: None,
        sandbox: Sandbox { user: None, landlock: false, ..Sandbox::default() },
        limits: Limits::default(),
        allow_docroots: vec![],
        pqc_hybrid: true,
        upstream_response_timeout_secs: None,
        min_response_rate_bps: None,
        tls12: false,
        acme_webroot: None,
        deny_list_exempt: Some("/etc/miraserve/lists/exempt-2222222222222222.list".into()),
    };
    let mut site = SiteModel::new("a.test", vec!["a.test".into(), "www.a.test".into()], SiteKind::Static { root: root.display().to_string(), spa_fallback: false });
    site.deny_lists = vec![
        DenyList { path: "/etc/miraserve/lists/feeds-0123456789abcdef.list".into(), label: "feeds".into() },
        DenyList { path: "/etc/miraserve/lists/blocks-1111111111111111.list".into(), label: "blocks".into() },
        DenyList { path: "/etc/miraserve/lists/site-0b9c6a52-1f3e-4d5a-9c7b-2e8f00a1b2c3-3333333333333333.list".into(), label: "site".into() },
    ];
    site.host_redirect = Some(HostRedirect { hosts: vec!["www.a.test".into()], target: "https://a.test{uri}".into(), status: 301 });
    let mut ua = RewriteRule::new("^/", RewriteAction::Deny { status: 403 });
    ua.label = Some("bp-12".into());
    ua.conds = vec![RewriteCond::header("User-Agent", "(?i)BadBot", false), RewriteCond::client_ip("203.0.113.9", true)];
    let mut path = RewriteRule::new("^/\\.env$", RewriteAction::Deny { status: 403 });
    path.label = Some("guard-1".into());
    site.rewrites = vec![ua, path, RewriteRule::new("^/old$", RewriteAction::Redirect { target: "/new".into(), status: 301 })];
    let text = render_config(&server, &[site], &PanelPaths::default()).unwrap().text;
    let file = dir.path().join("t.kdl");
    std::fs::write(&file, &text).unwrap();
    let out = Command::new(&bin).arg("check").arg(&file).output().unwrap();
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(all.contains("is valid"), "{all}\n{text}");
}
