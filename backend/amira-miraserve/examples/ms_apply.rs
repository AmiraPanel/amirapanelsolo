//! Drive the generator from a shell: read a JSON request, apply it, print the
//! result as JSON. Used by `scripts/miraserve-variant-smoke.sh`.
//!
//! ```text
//! cargo run -p amira-miraserve --example ms_apply -- request.json
//! ```
//!
//! Request:
//! `{ "config_path": "...", "commands": { "check": [...], "reload": [...],
//!    "restart": [...], "is_active": [...] }, "accepted_warnings": ["W003"],
//!    "server": ServerModel, "sites": [SiteModel…], "panel": PanelPaths,
//!    "force_reload": false, "print": false }`
//! With `"print": true` the file is only rendered to standard output.
//! Exit code: 0 applied with no site rejected, 2 applied with rejected sites,
//! 1 not applied.

use std::path::PathBuf;
use std::process::ExitCode;

use amira_miraserve::{render, Action, Applier, ApplyError, Commands, PanelPaths, ServerModel, SiteModel};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Request {
    config_path: PathBuf,
    commands: Commands,
    #[serde(default)]
    accepted_warnings: Vec<String>,
    server: ServerModel,
    #[serde(default)]
    sites: Vec<SiteModel>,
    #[serde(default)]
    panel: PanelPaths,
    #[serde(default)]
    force_reload: bool,
    #[serde(default)]
    print: bool,
}

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: ms_apply <request.json>");
        return ExitCode::from(1);
    };
    let req: Request = match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::from(1);
        }
    };
    if req.print {
        return match render::render_config(&req.server, &req.sites, &req.panel) {
            Ok(r) => {
                print!("{}", r.text);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }
    let applier = Applier { config_path: req.config_path, commands: req.commands, accepted_warnings: req.accepted_warnings, file_mode: 0o640, candidate_path: None };
    let rejected_json = |r: &[amira_miraserve::SiteFailure]| r.iter().map(|f| json!({ "id": f.id, "reasons": f.reasons })).collect::<Vec<_>>();
    match applier.apply(&req.server, &req.sites, &req.panel, req.force_reload) {
        Ok(out) => {
            let action = match out.action {
                Action::Unchanged => "unchanged",
                Action::Reloaded => "reloaded",
                Action::Restarted => "restarted",
                Action::RestartedOnRequest => "restarted_on_request",
            };
            println!("{}", json!({ "ok": true, "action": action, "sites_written": out.sites_written, "rejected": rejected_json(&out.rejected), "warnings": rejected_json(&out.warnings) }));
            if out.rejected.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) }
        }
        Err(err) => {
            let (restored, blamed, rejected) = match &err {
                ApplyError::Activate { restored, blamed, rejected, .. } => (Some(*restored), blamed.clone(), rejected_json(rejected)),
                _ => (None, None, Vec::new()),
            };
            println!("{}", json!({ "ok": false, "error": err.to_string(), "restored": restored, "blamed": blamed, "rejected": rejected }));
            ExitCode::from(1)
        }
    }
}
