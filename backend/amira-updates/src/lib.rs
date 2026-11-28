//! Automatic security updates and the maintenance window — shared core.
//!
//! Pure, I/O-free
//! logic used by Amira Pro (`amira-api`) and Amira Solo:
//!
//! - [`apt`]: parse `apt-get -s dist-upgrade` (what would be installed, from
//!   which repository) and `apt list --upgradable` (what apt knows about,
//!   including packages Ubuntu holds back while phasing).
//! - [`classify`]: each pending package goes into one class — automatic
//!   (security patch in the same version line, graceful reload), maintenance
//!   window (restarts customer workloads or the server: Docker, database
//!   servers, the kernel, non-security Ubuntu updates) or ask first (a new
//!   version line, a repository Amira does not know, OpenLiteSpeed itself on
//!   Pro). Decided from the package name, the version line and the
//!   repository; never from anything an AI or a web page said.
//! - [`policy`]: the per-server settings, the window clock (start + length in
//!   the server's time zone, across midnight), the digest clock and the
//!   kernel-reboot rule (reboot only for a pending kernel that fixes a known
//!   exploited or critical advisory, when the owner allows it).
//! - [`checks`]: compare the before/after checks (sites, containers, failed
//!   units, panel, mail ports) and say what got worse.
//! - [`report`]: plain-language run summaries and the digest, and the fixed
//!   prompt that asks an AI (when one is configured) only to rewrite the
//!   factual list in plain words.
//!
//! The products run the commands through a root helper
//! (`installer/os-updates.sh`) that re-validates every package name itself.

#![forbid(unsafe_code)]

pub mod apt;
pub mod checks;
pub mod classify;
pub mod policy;
pub mod report;

pub use amira_guard::vulnfeed::{dpkg_cmp, valid_package, valid_version};
