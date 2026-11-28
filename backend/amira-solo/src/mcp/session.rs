use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use rand::Rng;
use uuid::Uuid;

/// A session ends after this long without a request…
const SESSION_IDLE_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// …and at the latest this long after it was created.
const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub struct McpSession {
    pub account_id: Uuid,
    pub created_at: Instant,
    pub last_used: Instant,
}

impl McpSession {
    /// Sessions end when idle for [`SESSION_IDLE_TTL`] or older than
    /// [`SESSION_TTL`]. Only the absolute age counted before, so every
    /// connect from claude.ai, Claude Desktop, phones… stayed counted for a
    /// day and an owner with a few devices hit "Too many active sessions".
    fn alive(&self) -> bool {
        self.last_used.elapsed() <= SESSION_IDLE_TTL && self.created_at.elapsed() <= SESSION_TTL
    }
}

pub struct McpSessionStore {
    sessions: Arc<DashMap<String, McpSession>>,
}

impl McpSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
        }
    }

    pub fn create_session(&self, account_id: Uuid) -> String {
        let mut rng = rand::thread_rng();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        let session_id = hex::encode(bytes);

        self.sessions.insert(
            session_id.clone(),
            McpSession {
                account_id,
                created_at: Instant::now(),
                last_used: Instant::now(),
            },
        );

        session_id
    }

    pub fn count_for_account(&self, account_id: Uuid) -> usize {
        self.sessions
            .iter()
            .filter(|e| e.value().account_id == account_id && e.value().alive())
            .count()
    }

    pub fn validate(&self, session_id: &str) -> Option<Uuid> {
        let mut entry = self.sessions.get_mut(session_id)?;
        if !entry.alive() {
            drop(entry);
            self.sessions.remove(session_id);
            return None;
        }
        entry.last_used = Instant::now();
        Some(entry.account_id)
    }

    /// Create a session for `account_id`, first ending its least recently
    /// used session(s) when it already has `max`. A new connection always
    /// works; an abandoned one (a closed chat, another device) gives way.
    /// Returns the new id and how many sessions were ended.
    pub fn create_session_evicting(&self, account_id: Uuid, max: usize) -> (String, usize) {
        let mut mine: Vec<(String, Instant)> = self
            .sessions
            .iter()
            .filter(|e| e.value().account_id == account_id && e.value().alive())
            .map(|e| (e.key().clone(), e.value().last_used))
            .collect();
        let mut evicted = 0;
        if mine.len() >= max {
            mine.sort_by_key(|(_, used)| *used);
            for (key, _) in mine.iter().take(mine.len() + 1 - max.max(1)) {
                self.sessions.remove(key);
                evicted += 1;
            }
        }
        (self.create_session(account_id), evicted)
    }

    pub fn remove(&self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    pub fn list_all(&self) -> Vec<(String, Uuid, Instant)> {
        self.sessions
            .iter()
            .filter(|e| e.value().alive())
            .map(|e| (e.key().clone(), e.value().account_id, e.value().created_at))
            .collect()
    }

    /// Remove all sessions for a given account. Returns count removed.
    pub fn remove_all_for_account(&self, account_id: Uuid) -> usize {
        let keys: Vec<String> = self
            .sessions
            .iter()
            .filter(|e| e.value().account_id == account_id)
            .map(|e| e.key().clone())
            .collect();
        let count = keys.len();
        for key in keys {
            self.sessions.remove(&key);
        }
        count
    }

    /// Remove all sessions older than SESSION_TTL.
    pub fn cleanup_expired(&self) {
        self.sessions
            .retain(|_, session| session.alive());
    }

    pub fn spawn_cleanup_task(&self)
    where
        Self: 'static,
    {
        let sessions = self.sessions.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            loop {
                interval.tick().await;
                sessions.retain(|_, v| v.alive());
            }
        });
    }
}

#[cfg(test)]
mod eviction_tests {
    use super::*;

    #[test]
    fn a_new_connection_replaces_the_least_recently_used_one() {
        let store = McpSessionStore::new();
        let a = Uuid::new_v4();
        let first = store.create_session(a);
        let second = store.create_session(a);
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.validate(&first).is_some()); // first used more recently than second
        let (_new, evicted) = store.create_session_evicting(a, 2);
        assert_eq!(evicted, 1);
        assert!(store.validate(&second).is_none());
        assert!(store.validate(&first).is_some());
        assert_eq!(store.count_for_account(a), 2);
        // Other accounts are untouched.
        let b = Uuid::new_v4();
        store.create_session(b);
        assert_eq!(store.count_for_account(b), 1);
    }
}
