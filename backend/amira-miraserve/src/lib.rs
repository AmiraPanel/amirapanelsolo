//! MiraServe as the web server of an Amira panel.
//!
//! MiraServe is configured by ONE KDL file. This crate turns a neutral model
//! of "what should be served" into that file and puts it into service safely:
//!
//! - [`model`] — sites and server settings, free of panel types (Solo uses it
//!   today; Pro can fill the same structs later).
//! - [`kdl`] — escaping: no value can leave its string or add a node.
//! - [`render`] — model → KDL, deterministic.
//! - [`check`] — `miraserve check` and its JSON report.
//! - [`apply`] — validate (per site when needed), write atomically, reload or
//!   restart, roll back on failure.
//! - [`accesslog`] — MiraServe's access log lines.
//!
//! The crate has no async runtime: the commands it runs take milliseconds;
//! call [`apply::Applier`] from a blocking context.

pub mod accesslog;
pub mod apply;
pub mod check;
pub mod features;
pub mod kdl;
pub mod model;
pub mod render;

pub use apply::{asks_for_restart, predates, reload_failure, Action, Applier, ApplyError, Commands, Outcome, ReloadFailure, SiteFailure};
pub use model::{
    AccessRule, BasicAuth, CondSubject, Guard, HeaderAction, HeaderChange, HeaderCond, HealthCheck, HostRedirect, HttpMode, LbPolicy, Limits, Listener, PanelPaths, Protocol, ProxyRoute, ProxySpec, RedirectRoute, RewriteAction, RewriteCond, RewriteRule, Sandbox, Seccomp, SecurityHeaders, ServerModel,
    SiteKind, SiteModel, StaticRoute, TlsPair, Upstream,
};

/// Warning codes of `miraserve check --strict` a panel has to live with:
/// - `W003` — Landlock (or seccomp) is off. With Landlock on, a new document
///   root or PHP socket is unreachable until a restart.
/// - `W022` — a trusted proxy range wider than /24 (IPv4) or /64 (IPv6):
///   Cloudflare's published ranges are /12 to /22 and /29 to /32.
/// - `W035` (MiraServe 0.1.8, only with Landlock on and `--fs`) — the
///   checking process could not confirm Landlock (its own query, outside
///   the service's sandbox). It says nothing about the file; a server that
///   really cannot use Landlock refuses to START, which the restart and roll
///   back of the applier handle.
///
/// `W033` (a site's PHP socket) is not here: it is a per-site warning
/// ([`apply::PER_SITE_WARNINGS`]). `W034` only comes with `--trusted-paths`,
/// which a panel never passes.
///
/// `W021` ("a loopback or private listener serves real hostnames and no
/// trusted proxy is set") is NOT accepted: since MiraServe e9131dd it no
/// longer fires for an extra listener port next to 443/80 (the panel's own
/// port), and a panel listens on every address, never on a private one.
#[must_use]
pub fn panel_accepted_warnings(landlock: bool, wide_trusted_proxies: bool) -> Vec<String> {
    let mut codes = Vec::new();
    if landlock {
        codes.push("W035".to_owned());
    } else {
        codes.push("W003".to_owned());
    }
    if wide_trusted_proxies {
        codes.push("W022".to_owned());
    }
    codes
}
