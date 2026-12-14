//! The generator against the real `miraserve` binary.
//!
//! These tests need MiraServe (commit 39b3188 or later, for the sandbox
//! `read-tree` / `socket-tree` settings). The binary is looked for in
//! `$MIRASERVE_BIN`, then in `PATH`, then in `~/miraserve/target/release/`.
//! When none is found every test prints "SKIPPED" and passes — run them on a
//! machine that has the binary before trusting a generator change.
//!
//! Nothing is started: `check` only reads; reload and restart are stand-in
//! commands. The running server is covered by
//! `scripts/miraserve-variant-smoke.sh`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use amira_miraserve::check::run_check;
use amira_miraserve::model::*;
use amira_miraserve::{Action, Applier, ApplyError, Commands};

fn miraserve() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("MIRASERVE_BIN") {
        candidates.push(p.into());
    }
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|d| d.join("miraserve")));
    }
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(Path::new(&home).join("miraserve/target/release/miraserve"));
    }
    let found = candidates.into_iter().find(|p| p.is_file());
    if found.is_none() {
        eprintln!("SKIPPED: no miraserve binary (set MIRASERVE_BIN=/path/to/miraserve)");
    }
    found
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
}

impl Fixture {
    fn new(bin: PathBuf) -> Self {
        // No dot in the name: MiraServe refuses hidden folders in a document root.
        let dir = tempfile::Builder::new().prefix("amira-ms-").tempdir_in("/tmp").expect("temp dir");
        let root = dir.path().to_path_buf();
        for d in ["conf", "ssl", "run", "panel/suspended", "panel/acme/.well-known/acme-challenge", "panel/frontend", "home/usr_a/public_html/a.test/errors", "home/usr_b/public_html/b.test"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("panel/suspended/index.html"), "suspended").unwrap();
        fs::write(root.join("panel/frontend/index.html"), "panel").unwrap();
        fs::write(root.join("home/usr_a/public_html/a.test/index.html"), "a").unwrap();
        fs::write(root.join("home/usr_a/public_html/a.test/errors/404.html"), "nothing here").unwrap();
        fs::write(root.join("home/usr_b/public_html/b.test/index.php"), "<?php echo 1;").unwrap();
        let out = Command::new(&bin)
            .args(["cert", "generate-dev", "--hosts", "a.test,b.test", "--cert"])
            .arg(root.join("ssl/default.crt"))
            .arg("--key")
            .arg(root.join("ssl/default.key"))
            .output()
            .expect("run miraserve cert");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Self { _dir: dir, root, bin }
    }

    fn p(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }

    fn server(&self) -> ServerModel {
        ServerModel {
            listeners: vec![Listener::https("127.0.0.1:18443"), Listener::http_redirect("127.0.0.1:18080")],
            default_tls: Some(TlsPair { cert: self.p("ssl/default.crt"), key: self.p("ssl/default.key") }),
            sandbox: Sandbox {
                landlock: true,
                read_trees: vec![self.p("home"), self.p("ssl"), self.p("panel")],
                socket_trees: vec![self.p("run")],
                ..Sandbox::default()
            },
            limits: Limits { max_body_bytes: Some(512 * 1024 * 1024), trusted_proxies: vec!["127.0.0.1/32".into()], ..Limits::default() },
            allow_docroots: vec![],
            pqc_hybrid: true,
            upstream_response_timeout_secs: Some(120),
            min_response_rate_bps: Some(16384),
            tls12: false,
            acme_webroot: None,
            deny_list_exempt: None,
        }
    }

    fn panel(&self) -> PanelPaths {
        PanelPaths { suspended_root: Some(self.p("panel/suspended")), acme_webroot: Some(self.p("panel/acme")) }
    }

    fn check_argv(&self) -> Vec<String> {
        vec![self.bin.to_string_lossy().into_owned(), "check".into(), "--strict".into(), "--fs".into(), "--format".into(), "json".into()]
    }

    /// Reload and restart are shell lines that append to `conf/calls.log`.
    fn applier(&self, reload_ok: bool) -> Applier {
        let log = self.p("conf/calls.log");
        let sh = |line: String| vec!["sh".to_owned(), "-c".to_owned(), line];
        Applier {
            config_path: self.root.join("conf/miraserve.kdl"),
            commands: Commands {
                check: self.check_argv(),
                // `sh -c '…' sh <file>`: the appended file lands in $1.
                reload: {
                    let mut v = sh(format!("echo reload >> {log}; {}", if reload_ok { "true" } else { "echo 'error: MiraServe PID 1 reload failed: router error' >&2; false" }));
                    v.push("sh".to_owned());
                    v
                },
                restart: sh(format!("echo restart >> {log}")),
                is_active: vec!["true".to_owned()],
            },
            accepted_warnings: vec![],
            file_mode: 0o640,
            candidate_path: None,
        }
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.root.join("conf/calls.log")).unwrap_or_default().lines().map(str::to_owned).collect()
    }

    fn static_site(&self) -> SiteModel {
        let mut s = SiteModel::new("a.test", vec!["a.test".into(), "www.a.test".into()], SiteKind::Static { root: self.p("home/usr_a/public_html/a.test"), spa_fallback: false });
        s.error_pages.insert(404, "errors/404.html".into());
        s
    }

    fn php_site(&self) -> SiteModel {
        let mut s = SiteModel::new(
            "b.test",
            vec!["b.test".into()],
            SiteKind::Php {
                root: self.p("home/usr_b/public_html/b.test"),
                fpm_socket: self.p("run/php8.3-fpm-usr_b.sock"),
                front_controllers: vec!["/".into(), "/blog".into()],
                spa_fallback: false,
                fastcgi_timeout_secs: Some(120),
                max_streamed_answers: None,
            },
        );
        s.wordpress_hardened = true;
        s.tls = Some(TlsPair { cert: self.p("ssl/default.crt"), key: self.p("ssl/default.key") });
        s
    }
}

/// After an OS update replaced a file MiraServe 0.1.8/0.1.9 granted at start
/// (`/etc/ca-certificates.conf`), every reload is refused with `restart
/// required:`. ONE restart with the new file (confirmed by a reload of it);
/// when that does not work, the previous file goes back with one more
/// restart and the caller gets an error. Never a hunt for a bad site, never
/// a third restart.
#[test]
fn a_reload_refused_with_restart_required_restarts_once_with_the_new_file() {
    use amira_miraserve::{reload_failure, ReloadFailure};
    // Exactly as `miraserve reload` printed it on a VM.
    const VM: &str = "error: MiraServe PID 11562 reload failed: restart required: path(s) outside the startup Landlock policy: /etc/ca-certificates.conf; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered";
    assert_eq!(reload_failure(VM), ReloadFailure::RestartRequired);

    let Some(bin) = miraserve() else { return };
    // `answers`: what the reload command says, one line per call ("ok" = exit 0,
    // the last line repeats); `restart_fails`: how many restarts fail (the
    // service is down after a failed one).
    let run = |answers: &[&str], restart_fails: u32, can_restart: bool| {
        let f = Fixture::new(bin.clone());
        let mut applier = f.applier(true);
        applier.apply(&f.server(), &[f.static_site()], &f.panel(), false).expect("first apply");
        let log = f.p("conf/calls.log");
        let (list, fails, up) = (f.p("conf/answers"), f.p("conf/fails"), f.p("conf/up"));
        fs::write(&list, answers.join("\n") + "\n").unwrap();
        fs::write(&fails, format!("{restart_fails}\n")).unwrap();
        fs::write(&up, "").unwrap();
        let script = f.root.join("conf/reload.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\necho reload >> {log}\nline=$(head -n 1 {list})\n[ $(wc -l < {list}) -gt 1 ] && sed -i 1d {list}\n[ \"$line\" = ok ] && exit 0\necho \"$line\" >&2\nexit 1\n"),
        )
        .unwrap();
        applier.commands.reload = vec!["sh".to_owned(), script.to_string_lossy().into_owned()];
        applier.commands.restart = if can_restart {
            let line = format!("echo restart >> {log}; n=$(cat {fails}); if [ \"$n\" -gt 0 ]; then echo $((n-1)) > {fails}; rm -f {up}; echo 'Job for miraserve.service failed' >&2; exit 1; fi; touch {up}");
            vec!["sh".to_owned(), "-c".to_owned(), line]
        } else {
            Vec::new()
        };
        applier.commands.is_active = vec!["test".to_owned(), "-f".to_owned(), up.clone()];
        let before = fs::read_to_string(&applier.config_path).unwrap();
        let count = |what: &str| f.calls().iter().filter(|c| *c == what).count();
        let (restarts, reloads) = (count("restart"), count("reload"));
        let result = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false);
        let after = fs::read_to_string(&applier.config_path).unwrap();
        (result, before, after, count("restart") - restarts, count("reload") - reloads)
    };

    // The restart works: the NEW file runs.
    let (result, before, after, restarts, reloads) = run(&[VM, "ok"], 0, true);
    let out = result.expect("applied by one restart");
    assert_eq!(out.action, Action::RestartedOnRequest);
    assert_eq!(out.rejected, vec![], "no site is blamed");
    assert_ne!(after, before, "the new file stays");
    assert_eq!((restarts, reloads), (1, 2), "refused, restart, the reload that confirms");

    // The restart fails: the previous file goes back, one more restart
    // brings the server up with it, and the caller gets an error.
    let (result, before, after, restarts, reloads) = run(&[VM], 1, true);
    let err = result.expect_err("the restart failed");
    let text = err.to_string();
    assert!(matches!(err, ApplyError::Activate { restored: true, blamed: None, .. }), "{text}");
    assert!(text.contains("asked for a restart") && text.contains("/etc/ca-certificates.conf") && text.contains("was put back"), "{text}");
    assert_eq!(after, before, "the previous file is back");
    assert_eq!((restarts, reloads), (2, 1));

    // Every reload, also the one after the restart, says "restart
    // required": no loop — one restart with the new file, one with the
    // previous one, then an error.
    let (result, before, after, restarts, reloads) = run(&[VM], 0, true);
    assert!(matches!(result, Err(ApplyError::Activate { restored: true, .. })), "{result:?}");
    assert_eq!(after, before);
    assert_eq!((restarts, reloads), (2, 3), "refused, confirm refused, the previous file's reload refused");

    // The reload after the restart fails in another way, and so does the
    // reload of the previous file: the server may still run the new file,
    // so the previous one is brought up by the second restart.
    let (result, before, after, restarts, reloads) = run(&[VM, "error: the server's status could not be read"], 0, true);
    assert!(matches!(result, Err(ApplyError::Activate { restored: true, .. })), "{result:?}");
    assert_eq!(after, before);
    assert_eq!((restarts, reloads), (2, 3), "refused, confirm failed, the previous file's reload failed");

    // No restart command: nothing to try; no hunt for a site either.
    let (result, before, after, restarts, reloads) = run(&[VM], 0, false);
    assert!(matches!(result, Err(ApplyError::Activate { restored: false, .. })), "{result:?}");
    assert_eq!(after, before);
    assert_eq!((restarts, reloads), (0, 2));
}

/// systemd-resolved's folder as one more read-tree (a server whose
/// `/etc/resolv.conf` links into it): `check --strict --fs` takes it, with
/// the socket tree and the writable folders disjoint from it.
#[test]
fn the_resolver_folder_passes_the_strict_filesystem_check() {
    let Some(bin) = miraserve() else { return };
    if !Path::new("/run/systemd/resolve").is_dir() {
        eprintln!("SKIPPED: no /run/systemd/resolve on this machine");
        return;
    }
    let f = Fixture::new(bin);
    let mut server = f.server();
    server.sandbox.read_trees.push("/run/systemd/resolve".to_owned());
    let applier = f.applier(true);
    let out = applier.apply(&server, &[f.static_site(), f.php_site()], &f.panel(), false).expect("accepted");
    assert_eq!(out.rejected, vec![]);
    let text = fs::read_to_string(&applier.config_path).unwrap();
    assert!(text.lines().any(|l| l.trim_start().starts_with("read-tree") && l.contains("\"/run/systemd/resolve\"")), "{text}");
}

/// `miraserve reload` of afa5ea3 has three failures; the applier treats
/// each as what it is. The reload command here is a script that answers
/// from a list, one line per call (the real messages).
#[test]
fn reload_still_starting_and_timeout_are_asked_again() {
    use amira_miraserve::{reload_failure, ReloadFailure};
    const STARTING: &str = "error: MiraServe PID 4242 is still starting and cannot reload yet; no signal was sent, try again";
    const TIMEOUT: &str = "error: timed out after 20 s waiting for the server to report the reload; the signal was sent, so the reload may still complete (check server logs and run `miraserve reload` again to confirm)";
    const REFUSED: &str = "error: MiraServe PID 4242 reload failed: router error";
    assert_eq!(reload_failure(STARTING), ReloadFailure::StillStarting);
    assert_eq!(reload_failure(TIMEOUT), ReloadFailure::Unknown);
    assert_eq!(reload_failure(REFUSED), ReloadFailure::Refused);
    // Right after a restart: no process holds the PID file yet (811ab8d waits 5 s for it itself).
    const STALE: &str = "error: PID file '/run/miraserve/miraserve.pid' is not locked by a running MiraServe server (stale PID after crash/SIGKILL); refusing to send SIGHUP";
    assert_eq!(reload_failure(STALE), ReloadFailure::NotRunning);
    assert_eq!(reload_failure("error: timed out waiting for server to report SIGHUP reload status (check server logs)"), ReloadFailure::Unknown, "the wording before afa5ea3");
    // 17ec17b / e42d428: the status file must come from the process that is signalled.
    const OLDER: &str = "error: the running server (PID 4242) was started by an older MiraServe and cannot be reloaded by this version; restart it (for example: systemctl restart miraserve). No signal was sent";
    const NOT_READY: &str = "error: MiraServe PID 4242 has not reported that it is ready to reload (status file '/run/miraserve/miraserve.pid.reload'); no signal was sent, try again";
    assert_eq!(reload_failure(OLDER), ReloadFailure::OlderServer);
    assert_eq!(reload_failure(NOT_READY), ReloadFailure::NotReady);

    let Some(bin) = miraserve() else { return };
    // (answers of the reload command in order, reload calls expected, applied?)
    let cases: [(&[&str], usize, bool); 9] = [
        (&["ok"], 1, true),
        // Not ready (the reload command waited 30 s itself), same binary: asked once more.
        (&[NOT_READY, "ok"], 2, true),
        (&[STALE, "ok"], 2, true),
        (&[STALE, STALE, STALE, "ok"], 4, true),
        (&[STARTING, "ok"], 2, true),
        (&[TIMEOUT, "ok"], 2, true),
        (&[TIMEOUT, TIMEOUT], 2, false),
        (&[TIMEOUT, REFUSED], 2, false),
        (&[REFUSED], 1, false),
    ];
    for (answers, calls, applied) in cases {
        let f = Fixture::new(bin.clone());
        let mut applier = f.applier(true);
        // First apply starts the server (restart); the change after it reloads.
        applier.apply(&f.server(), &[f.static_site()], &f.panel(), false).expect("first apply");
        let script = f.root.join("conf/reload.sh");
        let list = f.root.join("conf/answers");
        fs::write(&list, answers.join("\n") + "\n").unwrap();
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho reload >> {log}\nline=$(head -n 1 {list})\nsed -i 1d {list}\n[ \"$line\" = ok ] && exit 0\necho \"$line\" >&2\nexit 1\n",
                log = f.p("conf/calls.log"),
                list = list.display()
            ),
        )
        .unwrap();
        applier.commands.reload = vec!["sh".to_owned(), script.to_string_lossy().into_owned()];
        let before = fs::read_to_string(&applier.config_path).unwrap();
        let result = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false);
        let reloads = f.calls().iter().filter(|c| *c == "reload").count();
        if applied {
            assert_eq!(reloads, calls, "{answers:?}");
            assert_eq!(result.expect("applied").action, Action::Reloaded, "{answers:?}");
            assert_ne!(fs::read_to_string(&applier.config_path).unwrap(), before, "{answers:?}");
        } else {
            // The first attempt asked `calls` times before anything else was tried.
            assert!(reloads >= calls, "{answers:?}: {reloads} reload calls");
        }
    }

    // The running server was started by an older MiraServe than the binary
    // (an upgrade replaced it): ONE restart with the new file — no second
    // ask, no hunt for a bad site, no old file put back.
    // And "not ready" from a process that is older than the binary on disk
    // (17ec17b's own wording for the same situation): the same.
    for (answer, with_older_process) in [(OLDER, false), (NOT_READY, true)] {
        let f = Fixture::new(bin.clone());
        let mut applier = f.applier(true);
        applier.apply(&f.server(), &[f.static_site()], &f.panel(), false).expect("first apply");
        let script = f.root.join("conf/reload.sh");
        fs::write(&script, format!("#!/bin/sh\necho reload >> {log}\necho \"{answer}\" >&2\nexit 1\n", log = f.p("conf/calls.log"))).unwrap();
        applier.commands.reload = vec!["sh".to_owned(), script.to_string_lossy().into_owned()];
        if with_older_process {
            // This test process is "the server"; the "binary" was written just now.
            let pid_file = f.root.join("conf/fake.pid");
            fs::write(&pid_file, format!("{}\n", std::process::id())).unwrap();
            let binary = f.root.join("conf/miraserve-new");
            fs::write(&binary, "new").unwrap();
            applier.commands.reload.extend([binary.to_string_lossy().into_owned(), "reload".to_owned(), "--pid-file".to_owned(), pid_file.to_string_lossy().into_owned()]);
        }
        let before = fs::read_to_string(&applier.config_path).unwrap();
        let (restarts_before, reloads_before) = (f.calls().iter().filter(|c| *c == "restart").count(), f.calls().iter().filter(|c| *c == "reload").count());
        let out = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false).expect("applied by a restart");
        assert_eq!(out.action, Action::Restarted, "{answer}");
        assert_eq!(out.rejected, vec![], "{answer}");
        assert_eq!(f.calls().iter().filter(|c| *c == "restart").count(), restarts_before + 1, "{answer}");
        assert_eq!(f.calls().iter().filter(|c| *c == "reload").count(), reloads_before + 1, "asked once: {answer}");
        assert_ne!(fs::read_to_string(&applier.config_path).unwrap(), before, "{answer}");
    }

    // Never ready, and the process is not older than the binary: a clear
    // error. The file is not called refused, no site is blamed, the old
    // file IS put back (the caller undoes the
    // change in its records; a later start must not bring it up), and the
    // next apply restarts.
    let f = Fixture::new(bin.clone());
    let mut applier = f.applier(true);
    applier.apply(&f.server(), &[f.static_site()], &f.panel(), false).expect("first apply");
    let script = f.root.join("conf/reload.sh");
    fs::write(&script, format!("#!/bin/sh\necho reload >> {log}\necho \"{NOT_READY}\" >&2\nexit 1\n", log = f.p("conf/calls.log"))).unwrap();
    applier.commands.reload = vec!["sh".to_owned(), script.to_string_lossy().into_owned()];
    let before = fs::read_to_string(&applier.config_path).unwrap();
    let (restarts_before, reloads_before) = (f.calls().iter().filter(|c| *c == "restart").count(), f.calls().iter().filter(|c| *c == "reload").count());
    let err = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false).expect_err("not ready");
    assert!(matches!(err, amira_miraserve::ApplyError::NotReady(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("did not report that it is ready to reload") && !text.contains("did not accept") && !text.contains("refused"), "{text}");
    assert_eq!(f.calls().iter().filter(|c| *c == "reload").count(), reloads_before + 2, "asked twice, then stopped");
    assert_eq!(f.calls().iter().filter(|c| *c == "restart").count(), restarts_before);
    assert_eq!(fs::read_to_string(&applier.config_path).unwrap(), before, "the file that was there is back");
    let again = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false).expect("the next apply");
    assert_eq!(again.action, Action::Restarted);

    // Which process is "older than the binary".
    {
        use amira_miraserve::predates;
        use std::time::{Duration, UNIX_EPOCH};
        let (t1, t2) = (UNIX_EPOCH + Duration::from_secs(100), UNIX_EPOCH + Duration::from_secs(200));
        assert!(predates(Some((1, 10)), Some((1, 11)), None, None), "another file than the one on disk");
        assert!(!predates(Some((1, 10)), Some((1, 10)), Some(t1), Some(t2)), "the same file: the times do not matter");
        assert!(predates(None, Some((1, 11)), Some(t1), Some(t2)), "started before the binary was written");
        assert!(!predates(None, Some((1, 11)), Some(t2), Some(t1)));
        assert!(!predates(None, None, None, Some(t2)), "nothing known: no");
    }

    // No process ever takes the PID file: the server is down. After the
    // wait the applier starts it with the new file — it does not call the
    // file refused, and it does not put the old one back.
    let f = Fixture::new(bin);
    let mut applier = f.applier(true);
    applier.apply(&f.server(), &[f.static_site()], &f.panel(), false).expect("first apply");
    let script = f.root.join("conf/reload.sh");
    fs::write(&script, format!("#!/bin/sh\necho reload >> {log}\necho \"{STALE}\" >&2\nexit 1\n", log = f.p("conf/calls.log"))).unwrap();
    applier.commands.reload = vec!["sh".to_owned(), script.to_string_lossy().into_owned()];
    let before = fs::read_to_string(&applier.config_path).unwrap();
    let restarts_before = f.calls().iter().filter(|c| *c == "restart").count();
    let started = std::time::Instant::now();
    let out = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false).expect("applied by a start");
    assert_eq!(out.action, Action::Restarted);
    assert_eq!(out.rejected, vec![]);
    assert!(started.elapsed() >= std::time::Duration::from_secs(7) && started.elapsed() < std::time::Duration::from_secs(30), "{:?}", started.elapsed());
    assert_eq!(f.calls().iter().filter(|c| *c == "restart").count(), restarts_before + 1);
    assert_ne!(fs::read_to_string(&applier.config_path).unwrap(), before);
}

fn every_kind(f: &Fixture) -> Vec<SiteModel> {
    let mut plain_php = f.php_site();
    plain_php.id = "plain.test".into();
    plain_php.hosts = vec!["plain.test".into()];
    plain_php.wordpress_hardened = false;
    if let SiteKind::Php { front_controllers, .. } = &mut plain_php.kind {
        front_controllers.clear();
    }

    let app = SiteModel::new("app.test", vec!["app.test".into()], SiteKind::ReverseProxy { proxy: ProxySpec::local_app(18090) });

    let mut lb_spec = ProxySpec::local_app(18090);
    lb_spec.upstreams.push(Upstream { url: "http://127.0.0.1:18091".into(), weight: 2 });
    lb_spec.policy = LbPolicy::LeastConn;
    lb_spec.health_check = Some(HealthCheck { path: "/".into(), interval_secs: 5, timeout_secs: Some(2), unhealthy_threshold: Some(3) });
    let lb = SiteModel::new("lb.test", vec!["lb.test".into()], SiteKind::LoadBalancer { proxy: lb_spec });

    let mut suspended = f.php_site();
    suspended.id = "gone.test".into();
    suspended.hosts = vec!["gone.test".into()];
    suspended.suspended = true;

    // The panel: static frontend, API and WebSocket paths to the backend, a
    // terminal session, reachable by IP address too.
    let mut panel = SiteModel::new("panel", vec!["panel.test".into(), "127.0.0.1".into()], SiteKind::Static { root: f.p("panel/frontend"), spa_fallback: true });
    for pattern in ["/api/*", "/authorize", "/token", "/register", "/.well-known/oauth-authorization-server", "/terminal/10042/*"] {
        let mut proxy = ProxySpec::local_app(3090);
        proxy.body_idle_timeout_secs = Some(3600);
        panel.proxy_routes.push(ProxyRoute { pattern: pattern.into(), proxy, headers: Vec::new() });
    }
    panel.static_routes.push(StaticRoute { pattern: "/static/branding/*".into(), root: f.p("panel") });

    // Rewrite rules of every shape the generator writes (MiraServe cae664d):
    // pass, a file-only test, a condition block with negation, hotlink.
    let mut rules = f.static_site();
    rules.id = "rules.test".into();
    rules.hosts = vec!["rules.test".into(), "www.rules.test".into()];
    {
        use amira_miraserve::model::{RewriteAction, RewriteCond, RewriteRule};
        let mut front = RewriteRule::new("(?i)^/app/", RewriteAction::To { path: "/app/index.html".into() });
        front.if_not_regular_file = true;
        front.conds = vec![RewriteCond::header("X-Requested-With", "^XMLHttpRequest$", true), RewriteCond::query("(^|&)raw=1(&|$)", true), RewriteCond::host(r"^(www\.)?rules\.test$", false)];
        let many: Vec<String> = (0..100).map(|i| format!("allowed-partner-number-{i}.example-domain.com")).collect();
        rules.rewrites = vec![
            RewriteRule::new("^/keep/", RewriteAction::Pass),
            amira_miraserve::render::hotlink_rule(&rules.hosts, &["jpg".into(), "png".into()], true, None).expect("hotlink"),
            amira_miraserve::render::hotlink_rule(&many, &["woff2".into()], false, Some("https://rules.test/no.html")).expect("hotlink, many names"),
            front,
            RewriteRule::new("^/go$", RewriteAction::Redirect { target: "/there".into(), status: 303 }),
        ];
    }

    vec![f.static_site(), f.php_site(), plain_php, app, lb, suspended, panel, rules]
}

#[test]
fn every_site_kind_passes_strict_check_with_landlock_on() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let applier = f.applier(true);
    let out = applier.apply(&f.server(), &every_kind(&f), &f.panel(), false).expect("apply");
    assert_eq!(out.rejected, vec![], "no site may be rejected");
    assert_eq!(out.sites_written, 8);
    // First apply: no state yet, so the server is (re)started.
    assert_eq!(out.action, Action::Restarted);
    assert_eq!(f.calls(), ["restart"]);

    // Not one warning: `--strict` itself agrees.
    let report = run_check(&f.check_argv(), &applier.config_path).expect("check");
    assert_eq!((report.errors, report.warnings), (vec![], vec![]));
    let status = Command::new(&f.bin).args(["check", "--strict", "--fs", "--quiet"]).arg(&applier.config_path).status().unwrap();
    assert!(status.success(), "miraserve check --strict --fs must exit 0");
}

/// MiraServe 0.1.2: the panel writes each pool's own streamed-answer cap
/// and the site's timeout on its fastcgi-pass; strict check takes both.
/// (Skips on a binary older than 0.1.2, which refuses the property.)
#[test]
fn a_php_route_with_its_streamed_answer_cap_and_timeout_passes_strict_check() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin.clone());
    if !amira_miraserve::features::probe(&bin).streamed_answers {
        eprintln!("SKIPPED: this miraserve predates 0.1.2 (no max-streamed-answers)");
        return;
    }
    let mut php = f.php_site();
    if let SiteKind::Php { max_streamed_answers, fastcgi_timeout_secs, .. } = &mut php.kind {
        *max_streamed_answers = Some(2);
        *fastcgi_timeout_secs = Some(300);
    }
    let applier = f.applier(true);
    let out = applier.apply(&f.server(), &[php], &f.panel(), false).expect("apply");
    assert!(out.rejected.is_empty(), "no site may be rejected: {:?}", out.rejected);
    let text = fs::read_to_string(&applier.config_path).unwrap();
    assert!(text.contains("max-streamed-answers=2") && text.contains("timeout=\"300s\""), "{text}");
    let status = Command::new(&f.bin).args(["check", "--strict", "--fs", "--quiet"]).arg(&applier.config_path).status().unwrap();
    assert!(status.success(), "miraserve check --strict --fs must exit 0");
}

/// MiraServe 0.1.8: a PHP site whose FastCGI socket the checking account
/// cannot read and write gets W033 under `check --fs`. The panel leaves only
/// that site out, with the reason, and applies the rest; the whole apply
/// never fails on it. (Skips before 0.1.8, which has no W033.)
#[test]
fn a_php_site_with_an_unusable_socket_is_left_out_alone() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let socket = f.root.join("run/php8.3-fpm-usr_b.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
    // Mode 0: the owner (the check runs as this user) may not use it.
    fs::set_permissions(&socket, fs::Permissions::from_mode(0)).unwrap();
    let report = {
        let applier = f.applier(true);
        let text = amira_miraserve::render::render_config(&f.server(), &[f.static_site(), f.php_site()], &f.panel()).unwrap().text;
        fs::write(&applier.config_path, text).unwrap();
        run_check(&f.check_argv(), &applier.config_path).expect("check")
    };
    if !report.warnings.iter().any(|w| w.code == "W033") {
        eprintln!("SKIPPED: this miraserve raises no W033 (before 0.1.8, or the check runs as root)");
        return;
    }
    let applier = f.applier(true);
    let out = applier.apply(&f.server(), &[f.static_site(), f.php_site()], &f.panel(), false).expect("a W033 never fails the whole apply");
    assert_eq!(out.rejected.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["b.test"], "{:?}", out.rejected);
    assert!(out.rejected[0].reasons.iter().any(|r| r.starts_with("W033: ")), "{:?}", out.rejected);
    let text = fs::read_to_string(&applier.config_path).unwrap();
    assert!(text.contains("site \"a.test\"") && !text.contains("site \"b.test\""), "{text}");
    assert!(run_check(&f.check_argv(), &applier.config_path).unwrap().blocking(&[]).is_empty(), "what is on disk passes the strict check");
}

#[test]
fn bad_sites_are_named_left_out_and_the_rest_is_served() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);

    // No line number: the document root does not exist (found by --fs).
    let mut missing_root = f.static_site();
    missing_root.id = "missing.test".into();
    missing_root.hosts = vec!["missing.test".into()];
    missing_root.kind = SiteKind::Static { root: f.p("home/usr_a/public_html/not-there"), spa_fallback: false };
    // With a line number: a port MiraServe refuses and this crate lets through.
    let bad_upstream = SiteModel::new(
        "badport.test",
        vec!["badport.test".into()],
        SiteKind::ReverseProxy { proxy: ProxySpec { upstreams: vec![Upstream { url: "http://127.0.0.1:99999".into(), weight: 1 }], ..ProxySpec::local_app(1) } },
    );
    // Refused before any file is written.
    let mut bad_host = f.static_site();
    bad_host.id = "bad host".into();
    bad_host.hosts = vec!["bad host\" {".into()];

    let sites = vec![f.static_site(), missing_root, bad_upstream, f.php_site(), bad_host];
    let applier = f.applier(true);
    let out = applier.apply(&f.server(), &sites, &f.panel(), false).expect("apply");

    let mut ids: Vec<&str> = out.rejected.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["bad host", "badport.test", "missing.test"], "{:?}", out.rejected);
    let reason = |id: &str| out.rejected.iter().find(|r| r.id == id).unwrap().reasons.join(" | ");
    // MiraServe c4654d3 and later: warning W023 ("that site will return 503");
    // before: error E301. Blocking here because this applier accepts nothing.
    assert!((reason("missing.test").contains("W023") || reason("missing.test").contains("E301")) && reason("missing.test").contains("not-there"), "{}", reason("missing.test"));
    assert!(reason("badport.test").starts_with('E'), "{}", reason("badport.test"));
    assert!(reason("bad host").contains("not a valid hostname"));

    let text = fs::read_to_string(&applier.config_path).unwrap();
    assert!(text.contains("site \"a.test\" \"www.a.test\"") && text.contains("site \"b.test\""));
    assert!(!text.contains("missing.test") && !text.contains("badport.test") && !text.contains("bad host"));
    assert_eq!(out.sites_written, 2);
    // What is on disk passes the check.
    assert!(run_check(&f.check_argv(), &applier.config_path).unwrap().blocking(&[]).is_empty());
    // No candidate file is left behind.
    let leftovers: Vec<_> = fs::read_dir(f.root.join("conf")).unwrap().filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".amira-")).collect();
    assert_eq!(leftovers, Vec::<String>::new());

    // A panel that accepts W023 keeps the site with the missing folder in
    // the file (MiraServe answers 503 for it) and is told about it.
    let mut lenient = f.applier(true);
    lenient.accepted_warnings = vec!["W023".into()];
    let out = lenient.apply(&f.server(), &sites, &f.panel(), false).expect("apply");
    if out.rejected.iter().all(|r| r.id != "missing.test") {
        let warned: Vec<&str> = out.warnings.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(warned, ["missing.test"], "{:?}", out.warnings);
        assert!(out.warnings[0].reasons[0].contains("W023") && out.warnings[0].reasons[0].contains("not-there"), "{:?}", out.warnings);
        assert!(fs::read_to_string(&lenient.config_path).unwrap().contains("site \"missing.test\""));
        assert_eq!(out.sites_written, 3);
    }
}

#[test]
fn check_site_judges_one_block_before_it_is_added() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let applier = f.applier(true);
    assert_eq!(applier.check_site(&f.server(), &f.php_site(), &f.panel()).unwrap(), Ok(()));
    let mut bad = f.static_site();
    bad.error_pages.insert(500, "errors/500.html".into());
    let failure = applier.check_site(&f.server(), &bad, &f.panel()).unwrap().unwrap_err();
    assert_eq!(failure.id, "a.test");
    // MiraServe 5d6bccf and later: warning W023 (it would serve its built-in
    // page); before: error E301. Blocking here because nothing is accepted.
    assert!((failure.reasons[0].contains("W023") || failure.reasons[0].contains("E301")) && failure.reasons[0].contains("500"), "{failure}");
    // A panel that accepts W023 gets the site through: the page is dropped by
    // MiraServe, the site is served.
    let mut lenient = f.applier(true);
    lenient.accepted_warnings = vec!["W023".into()];
    if failure.reasons[0].contains("W023") {
        assert_eq!(lenient.check_site(&f.server(), &bad, &f.panel()).unwrap(), Ok(()));
    }
    assert!(!applier.config_path.exists(), "check_site writes nothing");
}

#[test]
fn a_bad_server_block_is_not_blamed_on_the_sites() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let mut server = f.server();
    server.default_tls = Some(TlsPair { cert: f.p("ssl/nope.crt"), key: f.p("ssl/nope.key") });
    let err = f.applier(true).apply(&server, &[f.static_site(), f.php_site()], &f.panel(), false).unwrap_err();
    let ApplyError::Whole { issues } = err else { panic!("expected a whole-file error, got {err}") };
    assert!(issues.iter().any(|i| i.message.contains("nope.crt")), "{issues:?}");
    assert!(!f.root.join("conf/miraserve.kdl").exists());
}

/// The configuration FOLDER was replaced under a running
/// server (deleted and restored). MiraServe's sandbox still holds the old
/// one, so a reload cannot work: the next change restarts.
/// MiraServe dc927f7: a stop that lost access-log lines exits
/// non-zero, and the restart command may fail although the new process
/// runs. When the service is active, that is a restart, not a failed apply.
#[test]
fn a_restart_that_answers_an_error_but_runs_is_a_restart() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let (server, panel) = (f.server(), f.panel());
    let mut a = f.applier(true);
    let log = f.p("conf/calls.log");
    a.commands.restart = vec!["sh".to_owned(), "-c".to_owned(), format!("echo restart-lossy >> {log}; false")];
    assert_eq!(a.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Restarted);
    // Not running afterwards: a failure, as before — said as the service's,
    // not as a refused configuration (systemd's start limit, for one).
    a.commands.is_active = vec!["false".to_owned()];
    let e = a.apply(&server, &[f.static_site(), f.php_site()], &panel, false).unwrap_err().to_string();
    assert!(e.contains("could not be started or reloaded") && e.contains("passed `miraserve check`") && !e.contains("did not accept"), "{e}");
}

#[test]
fn a_replaced_configuration_folder_means_restart() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let (server, panel) = (f.server(), f.panel());
    let ok = f.applier(true);
    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Restarted);
    assert_eq!(ok.apply(&server, &[f.static_site(), f.php_site()], &panel, false).unwrap().action, Action::Reloaded);
    // Files replaced inside the folder (by rename): still a reload.
    let conf = f.root.join("conf");
    let text = fs::read_to_string(conf.join("miraserve.kdl")).unwrap();
    fs::write(conf.join("new.kdl"), &text).unwrap();
    fs::rename(conf.join("new.kdl"), conf.join("miraserve.kdl")).unwrap();
    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Reloaded);
    // The folder itself replaced, every file copied back — the state file too.
    let old = f.root.join("conf-old");
    fs::rename(&conf, &old).unwrap();
    fs::create_dir(&conf).unwrap();
    for entry in fs::read_dir(&old).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), conf.join(entry.file_name())).unwrap();
    }
    assert_eq!(ok.apply(&server, &[f.static_site(), f.php_site()], &panel, false).unwrap().action, Action::Restarted);
    // …and from then on reloads again.
    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Reloaded);
    assert_eq!(f.calls(), ["restart", "reload", "reload", "restart", "reload"]);
}

#[test]
fn reload_restart_unchanged_and_roll_back() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let (server, panel) = (f.server(), f.panel());
    let ok = f.applier(true);

    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Restarted);
    let first = fs::read_to_string(&ok.config_path).unwrap();
    // Same model: nothing to do; forced: a reload (certificates are re-read).
    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, false).unwrap().action, Action::Unchanged);
    assert_eq!(ok.apply(&server, &[f.static_site()], &panel, true).unwrap().action, Action::Reloaded);
    // A new site under the read trees: reload only.
    assert_eq!(ok.apply(&server, &[f.static_site(), f.php_site()], &panel, false).unwrap().action, Action::Reloaded);
    let second = fs::read_to_string(&ok.config_path).unwrap();
    assert_eq!(fs::read_to_string(ok.prev_path()).unwrap(), first, "the previous file is kept as .prev");
    assert_eq!(f.calls(), ["restart", "reload", "reload"]);

    // MiraServe refuses the reload of the new file (here: any file without
    // the static site): the file that was serving comes back AND is
    // reloaded — `restored` says both happened.
    let mut failing = f.applier(false);
    let host = f.static_site().hosts[0].clone();
    failing.commands.reload = vec!["sh".into(), "-c".into(), format!("echo reload >> {log}; grep -q '{host}' \"$1\" || {{ echo 'error: MiraServe PID 1 reload failed: router error' >&2; false; }}", log = f.p("conf/calls.log")), "sh".into()];
    let err = failing.apply(&server, &[f.php_site()], &panel, false).unwrap_err();
    match err {
        ApplyError::Activate { restored, message, .. } => {
            assert!(restored);
            assert_eq!(fs::read_to_string(&failing.config_path).unwrap(), second, "the serving file is back");
            assert!(message.contains("reload failed"), "{message}");
        }
        other => panic!("expected an activation error, got {other}"),
    }
    assert_eq!(fs::read_to_string(&ok.config_path).unwrap(), second);

    // A new listener cannot be reloaded.
    let mut more = server.clone();
    more.listeners.push(Listener::https("127.0.0.1:18444"));
    assert_eq!(ok.apply(&more, &[f.static_site(), f.php_site()], &panel, false).unwrap().action, Action::Restarted);
    // A document root outside the read trees neither.
    fs::create_dir_all("/tmp/amira-ms-outside-tree/www").unwrap();
    let outside = SiteModel::new("out.test", vec!["out.test".into()], SiteKind::Static { root: "/tmp/amira-ms-outside-tree/www".into(), spa_fallback: false });
    assert_eq!(ok.apply(&more, &[f.static_site(), f.php_site(), outside], &panel, false).unwrap().action, Action::Restarted);
    let _ = fs::remove_dir_all("/tmp/amira-ms-outside-tree");
}

/// MiraServe accepts the file at `check` and refuses it at reload (or at
/// start): the sites it cannot load are found by trying subsets, the others
/// are served, and what is on disk is the file that loaded.
#[test]
fn a_site_that_only_fails_at_load_time_is_isolated() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let log = f.p("conf/calls.log");
    let mut applier = f.applier(true);
    // The stand-in server refuses any file that names poison.test or venom.test.
    let refuse = format!("echo attempt >> {log}; if grep -q 'poison.test\\|venom.test' \"$1\"; then echo 'error: reload failed: router error' >&2; exit 1; fi");
    applier.commands.reload = vec!["sh".into(), "-c".into(), refuse.clone(), "sh".into()];
    applier.commands.restart = vec!["sh".into(), "-c".into(), refuse.replace("\"$1\"", &f.p("conf/miraserve.kdl"))];
    // A refused start leaves the service down (a restart that answers an
    // error while the service runs counts as a restart).
    applier.commands.is_active = vec!["sh".into(), "-c".into(), format!("! grep -q 'poison.test\\|venom.test' {}", f.p("conf/miraserve.kdl"))];

    let named = |name: &str| {
        let mut s = f.static_site();
        s.id = name.into();
        s.hosts = vec![name.into()];
        s
    };
    let sites: Vec<SiteModel> = ["one.test", "poison.test", "two.test", "three.test", "venom.test", "four.test", "five.test"].iter().map(|n| named(n)).collect();
    let out = applier.apply(&f.server(), &sites, &f.panel(), false).expect("the good sites must go live");
    let mut bad: Vec<&str> = out.rejected.iter().map(|r| r.id.as_str()).collect();
    bad.sort_unstable();
    assert_eq!(bad, ["poison.test", "venom.test"]);
    assert!(out.rejected[0].reasons[0].contains("could not load the site"), "{:?}", out.rejected);
    assert_eq!(out.sites_written, 5);
    let text = fs::read_to_string(&applier.config_path).unwrap();
    for good in ["one.test", "two.test", "three.test", "four.test", "five.test"] {
        assert!(text.contains(&format!("site \"{good}\"")), "{good} missing");
    }
    assert!(!text.contains("poison.test") && !text.contains("venom.test"));
    assert!(f.calls().len() <= 20, "too many attempts: {}", f.calls().len());

    // Not the sites' fault (the server refuses even an empty file): nothing
    // is isolated, the previous file comes back.
    let before = text;
    let always = f.applier(false);
    let err = always.apply(&f.server(), &sites[..1], &f.panel(), false).unwrap_err();
    // The file is back on disk, but this server refuses every file, the
    // restored one too: `restored` says so.
    assert!(matches!(err, ApplyError::Activate { restored: false, .. }), "{err}");
    assert_eq!(fs::read_to_string(&applier.config_path).unwrap(), before);
}

/// MiraServe's own parser reads back exactly the values that were written.
/// MiraServe 17ec17b: a redirect or rewrite target has at most 2048 bytes.
/// The generator draws the line at the same byte, with its own message —
/// the longest target it lets through is one MiraServe takes.
#[test]
fn target_length_limit_is_the_servers() {
    use amira_miraserve::model::{RedirectRoute, RewriteAction, RewriteRule};
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let applier = f.applier(true);
    let long = |n: usize| format!("/{}", "a".repeat(n - 1));
    let site = |redirect: String, to: String, rule_redirect: String| {
        let mut s = f.static_site();
        s.redirects = vec![RedirectRoute { pattern: "/old".into(), target: redirect, status: 301 }];
        s.rewrites = vec![RewriteRule::new("^/a$", RewriteAction::To { path: to }), RewriteRule::new("^/b$", RewriteAction::Redirect { target: rule_redirect, status: 302 })];
        s
    };
    // 2048 bytes each, one of them made of the panel's own addition.
    let fits = site(format!("{}?{{query}}", long(2040)), long(2048), long(2048));
    let out = applier.apply(&f.server(), &[fits], &f.panel(), false).expect("apply");
    assert_eq!(out.rejected, vec![], "2048 bytes are taken by the generator and by MiraServe");
    for (n, bad) in [site(long(2049), "/x".into(), "/y".into()), site("/x".into(), long(2049), "/y".into()), site("/x".into(), "/y".into(), long(2049))].into_iter().enumerate() {
        // (With a second site: a file without any site is refused as a whole.)
        let out = applier.apply(&f.server(), &[bad, f.php_site()], &f.panel(), false).expect("apply");
        assert_eq!(out.rejected.len(), 1, "case {n}");
        let why = out.rejected[0].reasons.join(" ");
        assert!(why.contains("2049 bytes long; MiraServe takes 2048"), "case {n}: the generator's own words, not the server's: {why}");
    }
    // What the generator writes for "nothing there" is 404 or a path —
    // never one of the statuses MiraServe refuses in try-files.
    let text = fs::read_to_string(&applier.config_path).unwrap();
    for refused in ["\"=401\"", "\"=405\"", "\"=407\"", "\"=426\""] {
        assert!(!text.contains(refused), "{refused}");
    }
}

#[test]
fn awkward_but_legal_values_arrive_unchanged() {
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin);
    let odd_root = f.p("home/usr_a/public_html/My Site+v2@home");
    fs::create_dir_all(&odd_root).unwrap();
    let site = SiteModel::new("odd.test", vec!["odd.test".into(), "*.odd.test".into(), "xn--80ak6aa92e.test".into()], SiteKind::Static { root: odd_root.clone(), spa_fallback: true });
    let applier = f.applier(true);
    let out = applier.apply(&f.server(), &[site], &f.panel(), false).unwrap();
    assert_eq!(out.rejected, vec![]);
    let dump = Command::new(&f.bin).args(["check", "--fs", "--format", "json", "--dump-normalized"]).arg(&applier.config_path).output().unwrap();
    let json: serde_json::Value = serde_json::from_slice(&dump.stdout).unwrap();
    let parsed = &json["config"]["sites"][0];
    assert_eq!(parsed["root"], serde_json::Value::String(odd_root));
    assert_eq!(parsed["hosts"], serde_json::json!(["odd.test", "*.odd.test", "xn--80ak6aa92e.test"]));
    assert_eq!(json["config"]["sites"].as_array().unwrap().len(), 1);
}

/// The feature probe answers what the binary really takes — the
/// generated site with headers / a file test / an access list / a password
/// is valid exactly when the probe says so (349da3f: none, 564ece7: headers
/// and file tests, 2c6a3fc: all four).
#[test]
fn the_feature_probe_matches_what_the_binary_takes() {
    use amira_miraserve::model::{AccessRule, BasicAuth, HeaderAction, HeaderChange};
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin.clone());
    let got = amira_miraserve::features::probe(&bin);
    let valid = |site: &SiteModel| -> bool {
        let text = format!("server {{\n    listen \"127.0.0.1:65002\" protocols=\"h2,h1\"\n}}\n{}", amira_miraserve::render::render_site(site, &PanelPaths { suspended_root: None, acme_webroot: None }).unwrap());
        let file = f.root.join("conf/probe-site.kdl");
        fs::write(&file, text).unwrap();
        let out = Command::new(&bin).arg("check").arg(&file).output().unwrap();
        String::from_utf8_lossy(&out.stdout).contains("is valid") || String::from_utf8_lossy(&out.stderr).contains("is valid")
    };
    let mut headers = f.static_site();
    headers.error_pages.clear();
    headers.guard.headers = vec![HeaderChange { action: HeaderAction::Set, name: "Cache-Control".into(), value: "no-store".into() }];
    let mut file_test = f.static_site();
    file_test.error_pages.clear();
    let mut rule = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
    rule.if_regular_file = true;
    file_test.rewrites = vec![rule];
    let mut access = f.static_site();
    access.error_pages.clear();
    access.guard.access = vec![AccessRule { allow: false, source: "all".into() }];
    let mut auth = f.static_site();
    auth.error_pages.clear();
    auth.guard.basic_auth = Some(BasicAuth { users_file: "/nonexistent/users".into(), realm: "R".into() });
    assert_eq!((valid(&headers), valid(&file_test), valid(&access), valid(&auth)), (got.headers, got.file_tests, got.access, got.basic_auth), "{got:?}");
    // MiraServe 0.1.3: `http "serve"` with credentials on a site with a
    // password, and `http "redirect"` — all valid exactly when the probe
    // says the binary has plain HTTP.
    let mut serve = auth.clone();
    serve.http = Some(amira_miraserve::HttpMode::Serve { credentials: true });
    let mut redirect = f.static_site();
    redirect.error_pages.clear();
    redirect.http = Some(amira_miraserve::HttpMode::Redirect);
    assert_eq!(valid(&serve) && valid(&redirect), got.http_serve, "{got:?}");
}

/// MiraServe 0.1.3: a site that serves plain HTTP, with and without its
/// password over HTTP, passes strict check. (Skips before 0.1.3.)
#[test]
fn a_plain_http_site_passes_strict_check() {
    use amira_miraserve::model::BasicAuth;
    let Some(bin) = miraserve() else { return };
    let f = Fixture::new(bin.clone());
    if !amira_miraserve::features::probe(&bin).http_serve {
        eprintln!("SKIPPED: this miraserve predates 0.1.3 (no http \"serve\")");
        return;
    }
    let mut serve = f.static_site();
    serve.http = Some(amira_miraserve::HttpMode::Serve { credentials: false });
    let mut redirect = f.php_site();
    redirect.http = Some(amira_miraserve::HttpMode::Redirect);
    let users = f.root.join("users.htpasswd");
    fs::write(&users, "u:$2y$05$abcdefghijklmnopqrstuuK8Qm0j3n9qvJYQ2l1vJ1XQ3B8Tq5yW2\n").unwrap();
    let mut locked = f.static_site();
    locked.id = "locked.test".into();
    locked.hosts = vec!["locked.test".into()];
    locked.guard.basic_auth = Some(BasicAuth { users_file: users.display().to_string(), realm: "R".into() });
    locked.http = Some(amira_miraserve::HttpMode::Serve { credentials: true });
    // W032 ("passwords travel unencrypted") is what credentials=#true means;
    // Solo accepts it (miraserve.rs accepted_warnings). W024/W029 come only
    // from this fixture: its temp folder is owned by the test user, not root.
    let accepted = ["W032", "W024", "W029"];
    let mut applier = f.applier(true);
    applier.accepted_warnings = accepted.iter().map(|c| (*c).to_owned()).collect();
    let out = applier.apply(&f.server(), &[serve.clone(), redirect.clone(), locked.clone()], &f.panel(), false).expect("apply");
    assert!(out.rejected.is_empty(), "no site may be rejected: {:?}", out.rejected);
    let text = fs::read_to_string(&applier.config_path).unwrap();
    assert!(text.contains("http \"serve\"\n") && text.contains("http \"redirect\"") && text.contains("http \"serve\" credentials=#true"), "{text}");
    let mut check = Command::new(&f.bin);
    check.args(["check", "--strict", "--fs", "--quiet"]);
    for code in accepted {
        check.args(["--allow-warning", code]);
    }
    let status = check.arg(&applier.config_path).status().unwrap();
    assert!(status.success(), "miraserve check --strict --fs must exit 0 with the accepted warnings");
    // Without accepting W032 the password site is left out, never served
    // silently: this is the failure Solo's accepted list prevents.
    let mut strict = f.applier(true);
    strict.accepted_warnings = vec!["W024".to_owned(), "W029".to_owned()];
    let out = strict.apply(&f.server(), &[serve, redirect, locked], &f.panel(), false).expect("apply");
    assert_eq!(out.rejected.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["locked.test"], "{:?}", out.rejected);
}

/// Plain HTTP/1.1 GET on the redirect listener: (status, body).
fn http_get(port: u16, host: &str, path: &str) -> Option<(u16, String)> {
    use std::io::{Read as _, Write as _};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
    write!(s, "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").ok()?;
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.split_whitespace().nth(1)?.parse().ok()?;
    let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default();
    Some((status, body))
}

/// MiraServe answers server.acme-webroot tokens only for hosts that match a
/// configured site (0.1.2, 0.1.3): a name waiting for its certificate that
/// no site has is answered through the panel's pending site — written WITH
/// the server-level webroot too, without a challenge route and without
/// owner-dir — while tenant sites keep owner-dir. A real server, as the
/// user, on high ports.
#[test]
fn a_token_for_a_pending_only_name_is_answered_with_the_server_webroot() {
    let Some(bin) = miraserve() else { return };
    if !amira_miraserve::features::probe(&bin).acme_webroot {
        eprintln!("SKIPPED: this miraserve has no server-level acme-webroot");
        return;
    }
    let f = Fixture::new(bin.clone());
    let tokens = f.root.join("panel/acme/.well-known/acme-challenge");
    // MiraServe answers only an RFC 8555 key authorization for that very
    // token: `<base64url token>.<43-character thumbprint>`.
    let thumb = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
    assert_eq!(thumb.len(), 43);
    let (pending_token, site_token) = ("PendingTok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "SiteTok_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let pending_body = format!("{pending_token}.{thumb}");
    let site_body = format!("{site_token}.{thumb}");
    fs::write(tokens.join(pending_token), &pending_body).unwrap();
    fs::write(tokens.join(site_token), &site_body).unwrap();
    // The challenge folder and its files: not writable by group or others
    // (MiraServe refuses them otherwise; the caller's umask may be 002).
    {
        use std::os::unix::fs::PermissionsExt as _;
        for d in ["panel/acme", "panel/acme/.well-known", "panel/acme/.well-known/acme-challenge"] {
            fs::set_permissions(f.root.join(d), fs::Permissions::from_mode(0o755)).unwrap();
        }
        for t in [pending_token, site_token] {
            fs::set_permissions(tokens.join(t), fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    let https_port = 20000 + (std::process::id() % 20000) as u16;
    let http_port = https_port + 1;
    let mut server = f.server();
    server.listeners = vec![Listener::https(&format!("127.0.0.1:{https_port}")), Listener::http_redirect(&format!("127.0.0.1:{http_port}"))];
    server.acme_webroot = Some(f.p("panel/acme"));
    server.sandbox.read_trees.push(f.p("panel/acme"));
    // A tenant site with owner-dir and the pending site as Solo writes them
    // with the server-level webroot (no per-site route: panel.acme_webroot None).
    let mut tenant = f.static_site();
    tenant.error_pages.clear();
    tenant.owner_dir = Some(f.p("home/usr_a"));
    // Multi-SAN: an order for a.test, www.a.test and mail.a.test; only the
    // mail name has no site of its own.
    let pending = SiteModel::new("amira-acme-pending", vec!["mail.a.test".into()], SiteKind::Static { root: f.p("panel/acme"), spa_fallback: false });
    let panel = PanelPaths { suspended_root: Some(f.p("panel/suspended")), acme_webroot: None };
    let rendered = amira_miraserve::render::render_config(&server, &[tenant, pending], &panel).unwrap();
    assert!(!rendered.text.contains("acme-challenge/*"), "no per-site challenge route:\n{}", rendered.text);
    let conf = f.root.join("conf/live.kdl");
    fs::write(&conf, &rendered.text).unwrap();
    let check = Command::new(&bin).args(["check", "--fs"]).arg(&conf).output().unwrap();
    assert!(check.status.success(), "{}{}", String::from_utf8_lossy(&check.stdout), String::from_utf8_lossy(&check.stderr));
    let mut child = Command::new(&bin)
        .arg("run")
        .arg(&conf)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(f.root.join("conf/run.out")).unwrap())
        .stderr(std::fs::File::create(f.root.join("conf/run.log")).unwrap())
        .spawn()
        .unwrap();
    let mut up = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", http_port)).is_ok() {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let results = up.then(|| {
        (
            http_get(http_port, "mail.a.test", &format!("/.well-known/acme-challenge/{pending_token}")),
            http_get(http_port, "a.test", &format!("/.well-known/acme-challenge/{site_token}")),
            http_get(http_port, "nosite.test", &format!("/.well-known/acme-challenge/{pending_token}")),
            http_get(http_port, "a.test", "/"),
        )
    });
    let _ = child.kill();
    let _ = child.wait();
    let log = fs::read_to_string(f.root.join("conf/run.log")).unwrap_or_default() + &fs::read_to_string(f.root.join("conf/run.out")).unwrap_or_default();
    let (pending_tok, site_tok, nosite, page) = results.unwrap_or_else(|| panic!("miraserve did not start:\n{log}"));
    assert_eq!(pending_tok.as_ref().map(|r| (r.0, r.1.trim_end())), Some((200, pending_body.as_str())), "a name only the pending site has\n{log}");
    assert_eq!(site_tok.as_ref().map(|r| (r.0, r.1.trim_end())), Some((200, site_body.as_str())), "an owner-dir tenant site's name\n{log}");
    assert_eq!(nosite.map(|r| r.0), Some(421), "a name no site has: 421 (why the pending site is needed)");
    assert_eq!(page.map(|r| r.0), Some(308), "everything else on the redirect listener goes to HTTPS");
}
