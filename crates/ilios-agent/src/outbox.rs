//! Event batches of the privileged helper that the main process has not
//! confirmed yet.
//!
//! The main process acknowledges a batch once it is in the durable buffer.
//! Until then the helper keeps it, across sessions: what was on the way when
//! the main process stopped or crashed is sent again to the next one. A batch
//! can therefore arrive twice; buffer and server ignore known event ids.
//!
//! The outbox is in memory. When the helper itself stops it waits for the
//! outstanding acknowledgements. A crash of the helper loses its content; the
//! collectors that keep a read position read it again, because they save the
//! position only for what is confirmed ([`ilios_core::delivery`]).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use ilios_core::Event;
use tokio::sync::Notify;

/// Unconfirmed batches after which the helper's modules have to wait.
const MAX_BATCHES: usize = 64;
const MAX_BYTES: usize = 32 * 1024 * 1024;

/// A numbered batch. Numbers start at 1 for each helper process.
#[derive(Debug, Clone)]
pub struct Batch {
    pub seq: u64,
    pub events: Arc<Vec<Event>>,
    bytes: usize,
}

#[derive(Default)]
struct State {
    batches: VecDeque<Batch>,
    bytes: usize,
    last_seq: u64,
    lost: u64,
}

#[derive(Default)]
pub struct Outbox {
    state: Mutex<State>,
    /// Signalled when a batch arrived or left.
    changed: Notify,
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until there is room for another batch.
    pub async fn wait_for_room(&self) {
        self.wait(|s| s.batches.len() < MAX_BATCHES && s.bytes < MAX_BYTES).await;
    }

    /// Wait until every batch is confirmed.
    pub async fn wait_until_empty(&self) {
        self.wait(|s| s.batches.is_empty()).await;
    }

    async fn wait(&self, done: impl Fn(&State) -> bool) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the look at the state, so no change is missed.
            changed.as_mut().enable();
            if done(&self.lock()) {
                return;
            }
            changed.await;
        }
    }

    /// Add a batch. While a session ends nobody waits for room; then twice the
    /// normal amount is the limit; what exceeds it is counted as lost and
    /// returned.
    pub fn push(&self, events: Vec<Event>, bytes: usize) -> Result<(), Vec<Event>> {
        if events.is_empty() {
            return Ok(());
        }
        {
            let mut s = self.lock();
            if s.batches.len() >= 2 * MAX_BATCHES || s.bytes >= 2 * MAX_BYTES {
                s.lost += events.len() as u64;
                tracing::error!(events = events.len(), "helper events given up: the main process does not take them");
                return Err(events);
            }
            s.last_seq += 1;
            s.bytes += bytes;
            let seq = s.last_seq;
            s.batches.push_back(Batch { seq, events: Arc::new(events), bytes });
        }
        self.changed.notify_waiters();
        Ok(())
    }

    /// The first batch after `seq`, waiting for one.
    pub async fn next_after(&self, seq: u64) -> Batch {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(b) = self.lock().batches.iter().find(|b| b.seq > seq) {
                return b.clone();
            }
            changed.await;
        }
    }

    /// The main process is done with this batch, which is returned.
    pub fn ack(&self, seq: u64) -> Option<Batch> {
        let batch = {
            let mut s = self.lock();
            let i = s.batches.iter().position(|b| b.seq == seq)?;
            let b = s.batches.remove(i)?;
            s.bytes -= b.bytes;
            b
        };
        self.changed.notify_waiters();
        Some(batch)
    }

    /// Unconfirmed events.
    pub fn pending(&self) -> usize {
        self.lock().batches.iter().map(|b| b.events.len()).sum()
    }

    /// Events lost since the last call.
    pub fn take_lost(&self) -> u64 {
        std::mem::take(&mut self.lock().lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn batch(n: usize) -> Vec<Event> {
        (0..n).map(|_| Event::new("m.x", ilios_core::EventCategory::Log, "log")).collect()
    }

    #[tokio::test]
    async fn batches_stay_until_confirmed() {
        let o = Outbox::default();
        o.push(batch(2), 10).unwrap();
        o.push(batch(1), 5).unwrap();
        assert_eq!(o.next_after(0).await.seq, 1);
        assert_eq!(o.next_after(1).await.seq, 2);
        assert_eq!(o.ack(2).unwrap().events.len(), 1);
        assert!(o.ack(2).is_none());
        // a new session starts from the beginning and gets what is left
        assert_eq!(o.next_after(0).await.seq, 1);
        assert_eq!(o.pending(), 2);
        assert!(tokio::time::timeout(Duration::from_millis(50), o.next_after(1)).await.is_err());
        o.ack(1).unwrap();
        tokio::time::timeout(Duration::from_secs(1), o.wait_until_empty()).await.unwrap();
        o.push(batch(1), 5).unwrap();
        assert_eq!(o.next_after(0).await.seq, 3, "numbers are not used again");
    }

    #[tokio::test]
    async fn room_is_limited_and_losses_are_counted() {
        let o = Arc::new(Outbox::default());
        for _ in 0..MAX_BATCHES {
            o.push(batch(1), 1).unwrap();
        }
        assert!(tokio::time::timeout(Duration::from_millis(50), o.wait_for_room()).await.is_err());
        let o2 = o.clone();
        let waiting = tokio::spawn(async move { o2.wait_for_room().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        o.ack(1).unwrap();
        tokio::time::timeout(Duration::from_secs(1), waiting).await.unwrap().unwrap();
        let refused = (0..2 * MAX_BATCHES).filter(|_| o.push(batch(1), 1).is_err()).count();
        assert_eq!(refused, MAX_BATCHES - 1, "given back");
        assert_eq!(o.pending(), 2 * MAX_BATCHES);
        assert_eq!((o.take_lost(), o.take_lost()), (MAX_BATCHES as u64 - 1, 0));
    }
}
