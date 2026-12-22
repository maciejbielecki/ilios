//! Failed logins for names that have no account.
//!
//! An existing account answers 423 once it is locked. If unknown names never
//! did, a few wrong passwords would tell which names exist, so they are
//! counted and "locked" the same way, in memory.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Names remembered; more than that takes an attacker who is rate-limited
/// for hours.
const MAX_NAMES: usize = 20_000;

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    locked_until: Option<Instant>,
    last: Instant,
}

/// Counters by lower-case name.
#[derive(Debug, Default)]
pub struct UnknownNames(Mutex<HashMap<String, Entry>>);

impl UnknownNames {
    /// Remaining lock of `name`.
    pub fn locked(&self, name: &str, now: Instant) -> Option<Duration> {
        let until = self.0.lock().ok()?.get(&name.to_lowercase())?.locked_until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Count a failure like `register_failure` does for an account.
    pub fn failed(&self, name: &str, max_failures: u32, lock: Duration, now: Instant) {
        let Ok(mut m) = self.0.lock() else { return };
        let key = name.to_lowercase();
        if m.len() >= MAX_NAMES
            && !m.contains_key(&key)
            && let Some(oldest) = m.iter().min_by_key(|(_, e)| e.last).map(|(k, _)| k.clone())
        {
            m.remove(&oldest);
        }
        let e = m.entry(key).or_insert(Entry { failures: 0, locked_until: None, last: now });
        e.last = now;
        e.failures += 1;
        if e.failures >= max_failures {
            e.failures = 0;
            e.locked_until = Some(now + lock);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_like_an_account() {
        let (n, t, lock) = (UnknownNames::default(), Instant::now(), Duration::from_secs(60));
        for _ in 0..2 {
            n.failed("Ghost", 3, lock, t);
            assert_eq!(n.locked("ghost", t), None);
        }
        n.failed("ghost", 3, lock, t);
        assert_eq!(n.locked("GHOST", t), Some(lock));
        assert_eq!(n.locked("ghost", t + lock), None);
        n.failed("ghost", 3, lock, t + lock);
        assert_eq!(n.locked("ghost", t + lock), None, "the counter starts again");
        assert_eq!(n.locked("other", t), None);
    }
}
