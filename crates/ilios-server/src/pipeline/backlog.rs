//! The durable side of the detection queue (`detection_queue`).
//!
//! Every ingested batch has a row until it has been evaluated. Normally the
//! row is only written and deleted again, because the batch itself travels
//! through memory. After a start, an overload or a lost hand-over the rows
//! are the only copy: the pipeline then **catches up**, which means that
//! every batch, also a new one, is taken from the table in order until the
//! table is empty. Mixing both ways would evaluate new events before older
//! ones and break sequences.
//!
//! [`Gate`] keeps a batch from being evaluated twice (once from the table and
//! once from the channel), which would count its events twice.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ilios_core::Event;
use serde_json::Value;
use sqlx::Row;
use tokio::sync::Notify;
use uuid::Uuid;

use super::Pipeline;
use crate::ingest::IngestedBatch;
use crate::state::AppState;

/// Setting: hours after which an unevaluated batch is given up.
pub const K_MAX_HOURS: &str = "pipeline.backlog_max_hours";
/// Setting: events that may wait in the table.
pub const K_MAX_EVENTS: &str = "pipeline.backlog_max_events";
/// Evaluations of one batch from the table before it is given up: it ended
/// the process each time.
pub const MAX_ATTEMPTS: i32 = 5;
/// How long the id of a batch evaluated from the table is remembered while
/// its message may still be in the channel.
const DONE_TTL: Duration = Duration::from_secs(600);

/// What to do with a batch that arrived through the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Evaluate it from memory.
    Memory,
    /// Leave it to the table.
    Table,
    /// It has been evaluated from the table already.
    Done,
    /// It is not in the table and does not fit: not evaluated.
    Lost,
}

#[derive(Default)]
struct GateState {
    catching_up: bool,
    /// A batch was left to the table since the table was last read.
    left: bool,
    done: HashMap<i64, Instant>,
}

/// Decides between memory and table (see the module documentation).
#[derive(Default)]
pub struct Gate {
    state: Mutex<GateState>,
    /// Wakes the worker when catching up begins.
    pub wake: Notify,
}

impl Gate {
    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take everything from the table until it is empty.
    pub fn catch_up(&self) {
        {
            let mut g = self.lock();
            g.catching_up = true;
            g.left = true;
        }
        self.wake.notify_one();
    }

    pub fn is_catching_up(&self) -> bool {
        self.lock().catching_up
    }

    /// Route a batch from the channel. `to_memory` runs while the decision is
    /// locked, so the worker cannot switch over in between.
    pub fn route(&self, queue_id: Option<i64>, fits: bool, to_memory: impl FnOnce()) -> Route {
        let mut g = self.lock();
        let Some(id) = queue_id else {
            if fits {
                to_memory();
                return Route::Memory;
            }
            return Route::Lost;
        };
        if g.done.remove(&id).is_some() {
            return Route::Done;
        }
        if !g.catching_up && fits {
            to_memory();
            return Route::Memory;
        }
        let started = !std::mem::replace(&mut g.catching_up, true);
        g.left = true;
        drop(g);
        if started {
            self.wake.notify_one();
        }
        Route::Table
    }

    /// Call before reading the table.
    fn before_read(&self) {
        self.lock().left = false;
    }

    /// The table was read and is empty: go back to memory, unless a batch was
    /// left to the table in the meantime. True when switched.
    fn finish(&self) -> bool {
        let mut g = self.lock();
        if g.left {
            return false;
        }
        g.catching_up = false;
        true
    }

    fn evaluated(&self, id: i64) {
        let mut g = self.lock();
        g.done.insert(id, Instant::now());
        if g.done.len().is_multiple_of(256) {
            g.done.retain(|_, t| t.elapsed() < DONE_TTL);
        }
    }
}

/// A row of `detection_queue`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: i64,
    agent_id: Uuid,
    system_id: Uuid,
    event_ids: Vec<Uuid>,
    from_ts: DateTime<Utc>,
    to_ts: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// The oldest waiting batches; empty = caught up (see [`Gate::finish`]).
pub async fn next_entries(state: &AppState, svc: &Pipeline) -> Result<Vec<Entry>, sqlx::Error> {
    loop {
        svc.gate.before_read();
        let rows =
            sqlx::query("SELECT id, agent_id, system_id, event_ids, from_ts, to_ts, created_at FROM detection_queue ORDER BY id LIMIT 50")
                .fetch_all(&state.db_work)
                .await?;
        if rows.is_empty() && !svc.gate.finish() {
            continue;
        }
        return rows
            .iter()
            .map(|r| {
                Ok(Entry {
                    id: r.try_get("id")?,
                    agent_id: r.try_get("agent_id")?,
                    system_id: r.try_get("system_id")?,
                    event_ids: r.try_get("event_ids")?,
                    from_ts: r.try_get("from_ts")?,
                    to_ts: r.try_get("to_ts")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect();
    }
}

/// Read the events of a waiting batch. `None`: given up after too many
/// attempts, or gone in the meantime. Metric samples are not part of it, and
/// a software inventory comes without its package list (the packages are in
/// `software_inventory`).
pub async fn load(state: &AppState, svc: &Pipeline, e: &Entry) -> Result<Option<Arc<IngestedBatch>>, sqlx::Error> {
    let data: Vec<Value> = sqlx::query_scalar("SELECT data FROM events WHERE id = ANY($1) AND ts >= $2 AND ts <= $3 ORDER BY ts")
        .bind(&e.event_ids)
        .bind(e.from_ts)
        .bind(e.to_ts)
        .fetch_all(&state.db_work)
        .await?;
    // only now: a read that fails is repeated and says nothing about the batch
    let attempts: Option<i32> = sqlx::query_scalar("UPDATE detection_queue SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts")
        .bind(e.id)
        .fetch_optional(&state.db_work)
        .await?;
    match attempts {
        None => return Ok(None),
        Some(n) if n > MAX_ATTEMPTS => {
            tracing::error!(batch = e.id, agent_id = %e.agent_id, events = e.event_ids.len(),
                "a batch of events was not evaluated: the server stopped during each of {MAX_ATTEMPTS} attempts");
            skipped(svc, 1, e.event_ids.len() as u64);
            remove(state, svc, e.id).await?;
            return Ok(None);
        }
        Some(_) => {}
    }
    let events: Vec<Event> = data.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect();
    let missing = e.event_ids.len().saturating_sub(events.len());
    if missing > 0 {
        tracing::warn!(batch = e.id, missing, "events of a waiting batch are no longer stored and were not evaluated");
        skipped(svc, 0, missing as u64);
    }
    Ok(Some(Arc::new(IngestedBatch { agent_id: e.agent_id, system_id: e.system_id, events, queue_id: Some(e.id), bytes: 0 })))
}

/// The batch is evaluated and its detections are stored.
pub async fn remove(state: &AppState, svc: &Pipeline, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM detection_queue WHERE id = $1").bind(id).execute(&state.db_work).await?;
    if svc.gate.is_catching_up() {
        svc.gate.evaluated(id);
    }
    Ok(())
}

fn skipped(svc: &Pipeline, batches: u64, events: u64) {
    use std::sync::atomic::Ordering::Relaxed;
    svc.counters.batches_shed.fetch_add(batches, Relaxed);
    svc.counters.events_shed.fetch_add(events, Relaxed);
}

/// Are there rows that no message in memory stands for? Rows of batches on
/// their way through memory are younger than this.
pub async fn has_forgotten(state: &AppState) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM detection_queue WHERE created_at < now() - interval '30 seconds')")
        .fetch_one(&state.db_work)
        .await
}

/// Give up what exceeds the limits: batches older than
/// [`K_MAX_HOURS`], then the oldest above [`K_MAX_EVENTS`] events.
pub async fn enforce_limits(state: &AppState, svc: &Pipeline) -> Result<(), sqlx::Error> {
    let hours = state.settings.get_i64(K_MAX_HOURS).max(1) as i32;
    let max = state.settings.get_i64(K_MAX_EVENTS).max(1);
    let counts: Vec<i32> = sqlx::query_scalar(
        "DELETE FROM detection_queue WHERE created_at < now() - make_interval(hours => $1) OR id IN (
             SELECT id FROM (SELECT id, sum(event_count) OVER (ORDER BY id DESC) AS newer FROM detection_queue) q WHERE newer > $2)
         RETURNING event_count",
    )
    .bind(hours)
    .bind(max)
    .fetch_all(&state.db_work)
    .await?;
    if !counts.is_empty() {
        let events: u64 = counts.iter().map(|c| u64::from(c.unsigned_abs())).sum();
        skipped(svc, counts.len() as u64, events);
        tracing::error!(
            batches = counts.len(),
            events,
            "events waiting for detection exceeded {K_MAX_HOURS} or {K_MAX_EVENTS}: the oldest are stored but were not evaluated"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routed(g: &Gate, id: i64, fits: bool) -> (Route, bool) {
        let mut sent = false;
        let r = g.route(Some(id), fits, || sent = true);
        (r, sent)
    }

    #[test]
    fn an_overload_moves_everything_to_the_table_until_it_is_empty() {
        let g = Gate::default();
        assert_eq!(routed(&g, 1, true), (Route::Memory, true));
        assert_eq!(routed(&g, 2, false), (Route::Table, false));
        // there is room again, but 2 has not been evaluated yet
        assert_eq!(routed(&g, 3, true), (Route::Table, false));
        g.before_read();
        g.evaluated(2);
        g.evaluated(3);
        assert_eq!(routed(&g, 4, true), (Route::Table, false));
        assert!(!g.finish(), "4 arrived after the table was read");
        g.before_read();
        assert!(g.finish());
        assert_eq!(routed(&g, 5, true), (Route::Memory, true));
    }

    #[test]
    fn a_batch_evaluated_from_the_table_is_not_evaluated_again() {
        let g = Gate::default();
        g.catch_up();
        g.before_read();
        g.evaluated(7); // committed, read from the table, message still in the channel
        g.before_read();
        assert!(g.finish());
        assert_eq!(routed(&g, 7, true), (Route::Done, false));
        assert_eq!(routed(&g, 8, true), (Route::Memory, true));
    }

    #[test]
    fn metric_batches_have_no_row() {
        let g = Gate::default();
        g.catch_up();
        assert_eq!(g.route(None, true, || {}), Route::Memory);
        assert_eq!(g.route(None, false, || {}), Route::Lost);
    }
}
