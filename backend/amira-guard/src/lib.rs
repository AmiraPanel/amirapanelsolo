//! Amira AI Security Guard — shared core (Phase 1).
//!
//! Pure, I/O-free logic used by Amira Pro (`amira-api` / `amira-daemon`) and
//! Amira Solo Full. It holds the incident / action model, the deterministic
//! **Action Gate** (protected targets, evidence re-verification, blast-radius
//! caps, tier decision), the playbooks PB-1…PB-8, the backdoor / web-shell and
//! database-exfiltration heuristics, the AI prompt-construction helpers and
//! the strict AI-output parser, plus signed one-tap approval tokens and the
//! Discord notification payload builder. Products supply the adapters
//! (filesystem, processes, DB, executors, notification transports).
//!
//! Safety never depends on the AI model: the gate, the protected targets, the
//! evidence checks and the caps are identical for every provider (spec §12).
//!
//! The crate feature `full` (default) holds the guard itself. Without it only
//! the pure checks that the Amira Solo Community edition also uses are
//! compiled: kernel and package advisories ([`vulnfeed`]), the container
//! list parser ([`containers`]), the nginx deny snippet format
//! ([`exposure`]), the Discord payload builder ([`discord`]), and the
//! shared [`severity`] and [`text`] helpers.

#![forbid(unsafe_code)]

pub mod severity;
pub mod text;

pub mod containers;
pub mod discord;
pub mod exposure;
pub mod vulnfeed;


