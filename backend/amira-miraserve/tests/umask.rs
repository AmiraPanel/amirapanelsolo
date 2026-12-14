//! Under umask 077 a candidate file written with the default mode would be
//! 0600, and MiraServe's own user could not read it for `check`. The written
//! files (candidate and configuration) carry the applier's mode exactly.
//!
//! Its own test binary: the umask is the whole process's.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use amira_miraserve::model::*;
use amira_miraserve::{Applier, Commands};

#[test]
fn files_have_the_applier_mode_whatever_the_umask() {
    // SAFETY: umask has no preconditions; this binary has one test.
    unsafe { libc::umask(0o077) };
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    fs::create_dir(&conf).unwrap();
    let log = dir.path().join("modes.log");
    // The check records the mode of the candidate it is given.
    let check = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        format!("stat -c %a \"$1\" >> {}; echo '{{\"errors\":[],\"warnings\":[]}}'", log.display()),
        "sh".to_owned(),
    ];
    let applier = Applier {
        config_path: conf.join("miraserve.kdl"),
        commands: Commands { check, reload: vec![], restart: vec![], is_active: vec![] },
        accepted_warnings: vec![],
        file_mode: 0o640,
        candidate_path: None,
    };
    let server = ServerModel {
        listeners: vec![Listener::https("127.0.0.1:18443")],
        default_tls: None,
        sandbox: Sandbox::default(),
        limits: Limits::default(),
        allow_docroots: vec![],
        pqc_hybrid: true,
        upstream_response_timeout_secs: None,
        min_response_rate_bps: None,
        tls12: false,
        acme_webroot: None,
        deny_list_exempt: None,
    };
    let site = SiteModel::new("a.test", vec!["a.test".into()], SiteKind::Static { root: dir.path().join("www").display().to_string(), spa_fallback: false });
    fs::create_dir(dir.path().join("www")).unwrap();
    applier.write(&server, &[site], &PanelPaths { suspended_root: None, acme_webroot: None }).expect("write");
    let modes = fs::read_to_string(&log).unwrap();
    assert!(!modes.trim().is_empty() && modes.lines().all(|m| m == "640"), "candidate modes: {modes}");
    assert_eq!(fs::metadata(conf.join("miraserve.kdl")).unwrap().permissions().mode() & 0o777, 0o640);
}
