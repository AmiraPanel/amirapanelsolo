//! Sliding-window counters keyed by string (mailbox login failures, sends).
//!
//! The panel's IP limiter prunes everything older than two minutes, which is
//! too short for the 10-minute mailbox failure window, so webmail keeps its
//! own small structure with an explicit window.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Counts events per key inside a fixed sliding window.
#[derive(Debug)]
pub struct SlidingWindow {
    window: Duration,
    events: DashMap<String, VecDeque<Instant>>,
}

impl SlidingWindow {
    #[must_use]
    pub fn new(window: Duration) -> Self {
        Self { window, events: DashMap::new() }
    }

    /// `Err(retry_after_secs)` when `key` already has `limit` events in the
    /// window; does not record anything.
    pub fn check(&self, key: &str, limit: usize) -> Result<(), u64> {
        self.check_at(key, limit, Instant::now())
    }

    fn check_at(&self, key: &str, limit: usize, now: Instant) -> Result<(), u64> {
        let Some(mut q) = self.events.get_mut(key) else { return Ok(()) };
        Self::trim(&mut q, self.window, now);
        if q.len() >= limit {
            let oldest = q.front().copied().unwrap_or(now);
            let wait = self.window.saturating_sub(now.duration_since(oldest));
            return Err(wait.as_secs().max(1));
        }
        Ok(())
    }

    /// Record one event for `key`.
    pub fn record(&self, key: &str) {
        self.record_at(key, Instant::now());
    }

    fn record_at(&self, key: &str, now: Instant) {
        let mut q = self.events.entry(key.to_owned()).or_default();
        Self::trim(&mut q, self.window, now);
        q.push_back(now);
    }

    /// Check and record in one step (for quotas such as sends per hour).
    /// Atomic: concurrent callers for one key cannot both pass the limit.
    pub fn take(&self, key: &str, limit: usize) -> Result<(), u64> {
        let now = Instant::now();
        let mut q = self.events.entry(key.to_owned()).or_default();
        Self::trim(&mut q, self.window, now);
        if q.len() >= limit {
            let oldest = q.front().copied().unwrap_or(now);
            return Err(self.window.saturating_sub(now.duration_since(oldest)).as_secs().max(1));
        }
        q.push_back(now);
        Ok(())
    }

    /// Forget a key (successful login clears its failures).
    pub fn clear(&self, key: &str) {
        self.events.remove(key);
    }

    /// Drop keys with no events left in the window.
    pub fn prune(&self) {
        let now = Instant::now();
        let window = self.window;
        self.events.retain(|_, q| {
            Self::trim(q, window, now);
            !q.is_empty()
        });
    }

    fn trim(q: &mut VecDeque<Instant>, window: Duration, now: Instant) {
        while let Some(front) = q.front() {
            if now.duration_since(*front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_limit_and_unlocks_after_window() {
        let w = SlidingWindow::new(Duration::from_secs(600));
        let t0 = Instant::now();
        for i in 0..5 {
            assert!(w.check_at("a@x.com", 5, t0).is_ok(), "attempt {i} allowed");
            w.record_at("a@x.com", t0);
        }
        let retry = w.check_at("a@x.com", 5, t0 + Duration::from_secs(60)).unwrap_err();
        assert!((530..=540).contains(&retry), "retry {retry}");
        // Other mailboxes are not affected.
        assert!(w.check_at("b@x.com", 5, t0).is_ok());
        // After the window the lock is gone.
        assert!(w.check_at("a@x.com", 5, t0 + Duration::from_secs(601)).is_ok());
    }

    #[test]
    fn clear_and_prune() {
        let w = SlidingWindow::new(Duration::from_secs(60));
        w.record("k");
        assert!(w.check("k", 1).is_err());
        w.clear("k");
        assert!(w.check("k", 1).is_ok());
        w.record("k");
        w.prune();
        assert_eq!(w.events.len(), 1);
    }

    #[test]
    fn take_counts_and_refuses() {
        let w = SlidingWindow::new(Duration::from_secs(3600));
        assert!(w.take("m", 2).is_ok());
        assert!(w.take("m", 2).is_ok());
        assert!(w.take("m", 2).is_err());
    }
}
