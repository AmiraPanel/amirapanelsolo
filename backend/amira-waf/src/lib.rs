//! ModSecurity (libmodsecurity v3) + OWASP CRS 4 helpers shared by Amira Pro
//! (OpenLiteSpeed) and Amira Solo (nginx).
//!
//! - [`defaults`]: the panel's default false-positive exclusions, rendered
//!   before the CRS setup include (allowed methods, password fields, JSON
//!   request bodies).
//! - [`exceptions`]: per-site WAF exceptions — strict validation of every
//!   value that is written into the ModSecurity configuration, and the
//!   chained `SecRule`s they become.
//! - [`events`]: rule hits parsed from audit-log messages, and the plain
//!   explanation / attack heuristic / narrowest suggested exception for a
//!   blocked request.
//!
//! # Rule ids owned by the panel
//!
//! | id                  | what                                             |
//! |---------------------|--------------------------------------------------|
//! | 999000–999099       | panel exclusions (Pro, `services::modsecurity`)  |
//! | 1000010, 1000011    | JSON request bodies parsed; invalid JSON → 400   |
//! | 1000099             | liveness probe (Pro)                             |
//! | 1000100–1000306     | WordPress / cookie / OAuth exclusions (Pro)      |
//! | 1000400             | allowed HTTP methods ([`defaults`])              |
//! | 1000401             | password fields ([`defaults`])                   |
//! | 1000402             | WordPress REST method override ([`defaults`])    |
//! | 1009000             | paranoia level (Pro)                             |
//! | 1010000–1019999     | bot protection rules                             |
//! | 1020000–1029999     | IP blocklist rules                               |
//! | 1030000–1039999     | virtual patches (`vpatch`)                       |
//! | 1100000–1104999     | per-site exceptions ([`exceptions`])             |
//!
//! Ids of the defaults are stable: an operator may switch one off with
//! Security > WAF > Disabled Rules (`SecRuleRemoveById 1000010` turns JSON
//! body inspection off server-wide).

#![warn(clippy::all)]

pub mod defaults;
pub mod events;
pub mod exceptions;
pub mod wp_version;

pub use defaults::render_default_exclusions;
pub use events::{explain, EventInsight, RuleHit, SuggestedException};
pub use exceptions::{
    render_exceptions, validate_path_prefix, validate_rule_id, validate_target, Exception,
    ExceptionScope,
};
