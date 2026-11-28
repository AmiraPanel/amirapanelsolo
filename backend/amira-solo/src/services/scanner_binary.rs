//! Shared "is this external scanner actually installed?" detection.
//!
//! `rkhunter`, `lynis` and `chkrootkit` are optional packages. When one is
//! absent, `sudo <path> …` exits non-zero and prints
//! `sudo: /usr/bin/rkhunter: command not found` — which the scanner services
//! used to record as a **completed** scan whose output happened to contain no
//! findings. The API then answered `status: "completed", warnings_count: 0`,
//! i.e. a clean bill of health for a scan that never ran.
//!
//! Every scanner runner calls [`missing_binary`] before recording a result so
//! a missing tool is reported as `failed` with an actionable message.

use std::path::Path;

/// If `path` does not name an installed executable, return the message to
/// store as the scan's failure reason.
///
/// Checked before spawning: an absolute path that does not exist on disk.
pub fn preflight_missing(tool: &str, path: &str) -> Option<String> {
    if path.starts_with('/') && !Path::new(path).exists() {
        return Some(format!(
            "{tool} is not installed ({path} does not exist). \
             Install it (e.g. `apt-get install {tool}`) and re-run the scan."
        ));
    }
    None
}

/// If the finished process shows the binary was never executed, return the
/// message to store as the scan's failure reason.
///
/// `sudo` reports a missing command as `command not found` and exits 1, while
/// a shell-mediated exec reports 127; both are covered, as is the
/// `No such file or directory` spelling some wrappers use.
pub fn missing_binary(tool: &str, path: &str, exit_code: Option<i32>, output: &str) -> Option<String> {
    // An absolute path that simply is not there needs no output heuristics.
    if let Some(msg) = preflight_missing(tool, path) {
        return Some(msg);
    }

    let looks_missing = exit_code == Some(127)
        || output.contains("command not found")
        || (output.contains("No such file or directory") && output.contains(path));

    if looks_missing {
        return Some(format!(
            "{tool} is not installed ({path} could not be executed). \
             Install it (e.g. `apt-get install {tool}`) and re-run the scan. \
             Scanner output: {}",
            output.trim()
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_command_not_found_is_detected() {
        let out = "sudo: /bin/sh: command not found";
        assert!(missing_binary("rkhunter", INSTALLED, Some(1), out).is_some());
    }

    #[test]
    fn exit_127_is_detected() {
        assert!(missing_binary("lynis", INSTALLED, Some(127), "").is_some());
    }

    #[test]
    fn enoent_naming_the_binary_is_detected() {
        let out = "execvp: /bin/sh: No such file or directory";
        assert!(missing_binary("lynis", INSTALLED, Some(1), out).is_some());
    }

    // `/bin/sh` stands in for an installed scanner: it exists on every box the
    // test suite runs on, so these cases exercise the OUTPUT heuristics rather
    // than the "path does not exist" short-circuit.
    const INSTALLED: &str = "/bin/sh";

    #[test]
    fn a_real_scan_is_not_mistaken_for_a_missing_binary() {
        // rkhunter exits 1 when it has warnings; that is a real result.
        let out = "Warning: The file properties have changed\n[ Warning ]";
        assert!(missing_binary("rkhunter", INSTALLED, Some(1), out).is_none());
        assert!(missing_binary("rkhunter", INSTALLED, Some(0), "OK").is_none());
    }

    #[test]
    fn a_scan_reporting_a_missing_scan_target_is_not_a_missing_binary() {
        // "No such file or directory" about something OTHER than the binary
        // must not be misread as "the scanner is not installed".
        let out = "/home/usr_x/gone: No such file or directory";
        assert!(missing_binary("clamscan", INSTALLED, Some(1), out).is_none());
    }

    #[test]
    fn an_uninstalled_absolute_path_is_detected_without_any_output() {
        assert!(missing_binary("lynis", "/nonexistent/bin/lynis", Some(0), "").is_some());
    }

    #[test]
    fn preflight_only_fires_for_a_missing_absolute_path() {
        assert!(preflight_missing("rkhunter", "/nonexistent/bin/rkhunter").is_some());
        assert!(preflight_missing("rkhunter", "/bin/sh").is_none());
        // A bare name is resolved through PATH at spawn time; leave it to
        // missing_binary().
        assert!(preflight_missing("rkhunter", "rkhunter").is_none());
    }
}
