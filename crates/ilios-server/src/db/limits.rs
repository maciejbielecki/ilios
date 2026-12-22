//! Limits of concurrent heavy reads (event search, charts, dashboard).
//!
//! A person with several tabs, or a script, can ask for more searches at a
//! time than the API pool has connections; everybody else would then wait for
//! a free one. A heavy read therefore needs a permit: a few per user, and
//! always fewer than the pool, so that cheap requests get through.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Heavy reads one user may run at a time.
const PER_USER: usize = 3;
/// Connections of the API pool that heavy reads leave to others.
const RESERVED: u32 = 2;
/// How long a read waits for its turn before the client is told to slow down.
const WAIT: Duration = Duration::from_secs(8);

struct HeavyReads {
    all: Arc<Semaphore>,
    users: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
}

/// Permission to run one heavy read; released on drop.
#[derive(Debug)]
pub struct Permit {
    _user: OwnedSemaphorePermit,
    _all: OwnedSemaphorePermit,
}

impl HeavyReads {
    fn new(connections: u32) -> Self {
        let all = connections.saturating_sub(RESERVED).max(1) as usize;
        HeavyReads { all: Arc::new(Semaphore::new(all)), users: Mutex::new(HashMap::new()) }
    }

    fn of_user(&self, user: Uuid) -> Arc<Semaphore> {
        let mut users = self.users.lock().unwrap_or_else(|p| p.into_inner());
        if users.len() > 1000 {
            // nobody holds or awaits a permit of an entry only the map refers to
            users.retain(|_, s| Arc::strong_count(s) > 1);
        }
        users.entry(user).or_insert_with(|| Arc::new(Semaphore::new(PER_USER))).clone()
    }

    async fn permit(&self, user: Uuid, wait: Duration) -> Option<Permit> {
        let turn = async {
            // the user's own limit first: waiting for it must not take a shared place
            let own = self.of_user(user).acquire_owned().await.ok()?;
            let all = self.all.clone().acquire_owned().await.ok()?;
            Some(Permit { _user: own, _all: all })
        };
        tokio::time::timeout(wait, turn).await.ok().flatten()
    }
}

/// Wait for the turn of a heavy read of `user`; 429 when it does not come.
pub async fn heavy_read(state: &AppState, user: Uuid) -> ApiResult<Permit> {
    let limits = state.ext.get_or_insert_with(|| HeavyReads::new(state.db.options().get_max_connections()));
    limits.permit(user, WAIT).await.ok_or_else(|| ApiError::rate_limited(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_user_cannot_take_every_connection() {
        let l = HeavyReads::new(7);
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let short = Duration::from_millis(20);
        let mut held = Vec::new();
        for _ in 0..PER_USER {
            held.push(l.permit(a, short).await.expect("within the limit of the user"));
        }
        assert!(l.permit(a, short).await.is_none(), "the user has to wait");
        held.push(l.permit(b, short).await.expect("another user gets through"));
        held.push(l.permit(b, short).await.expect("another user gets through"));
        assert!(l.permit(b, short).await.is_none(), "two connections stay free");
        held.clear();
        assert!(l.permit(a, short).await.is_some(), "permits come back");
    }
}
