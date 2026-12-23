//! In-process locks per named thing (an account), held across work that
//! changes the host and the database together, so two such operations on
//! the same thing never interleave. Solo is one process: every writer of an
//! account's status takes this lock.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use uuid::Uuid;

type Key = (&'static str, Uuid);

static LOCKS: LazyLock<Mutex<HashMap<Key, Arc<tokio::sync::Mutex<()>>>>> = LazyLock::new(Default::default);

/// Removes the map's entry when nobody else holds or waits for it. Made
/// before the wait, so it runs for a waiter that is dropped as well as for
/// a holder — always after that one's own reference is gone.
#[derive(Debug)]
struct Cleanup(Key);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // (Every waiter takes its reference under this same lock: one that
        // sees only the map's own is the last.)
        if locks.get(&self.0).is_some_and(|lock| Arc::strong_count(lock) == 1) {
            locks.remove(&self.0);
        }
    }
}

/// Held while the thing is being worked on; released when dropped.
#[derive(Debug)]
pub struct LocalLock {
    // (Fields drop in order: the guard, with its reference, before the cleanup.)
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _cleanup: Cleanup,
}

/// Wait for the lock of `(scope, id)` in this process. Cancellation safe:
/// a caller dropped while it waits takes nothing and leaves nothing behind.
pub async fn hold(scope: &'static str, id: Uuid) -> LocalLock {
    let key = (scope, id);
    let cleanup = Cleanup(key);
    let lock = {
        let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.entry(key).or_default().clone()
    };
    let guard = lock.lock_owned().await;
    LocalLock { _guard: guard, _cleanup: cleanup }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_holder_per_key_and_no_entry_left() {
        let a = Uuid::new_v4();
        let held = hold("t", a).await;
        // Another key is free; the same key waits.
        drop(hold("t", Uuid::new_v4()).await);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), hold("t", a)).await.is_err());
        drop(held);
        drop(hold("t", a).await);
        assert!(!LOCKS.lock().unwrap().contains_key(&("t", a)));
    }
}
