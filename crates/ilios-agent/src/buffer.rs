//! Durable local event buffer (SQLite, WAL).
//!
//! Events are stored as their canonical JSON (the same document that goes on
//! the wire) in insertion order. Delivery reads the oldest events first and
//! deletes exactly the ids the server acknowledged, which gives at-least-once
//! semantics across crashes and outages.
//!
//! The buffer is bounded by a byte budget (`buffer_max_mb`, counting the JSON
//! payload sizes). When an insert would exceed it, the *lowest severity*
//! events are evicted first and, within a severity, the *oldest* first. Every
//! eviction is counted in `dropped_events` (persisted) and the caller is told
//! so it can record a `buffer_overflow` agent event.
//!
//! All SQLite access is synchronous; the async wrappers run it on Tokio's
//! blocking pool so the async worker threads never block on disk I/O.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ilios_core::Event;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Largest single event accepted into the buffer (1 MiB of JSON). Anything
/// bigger could never be delivered inside a gRPC message budget sensibly.
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// A buffered event ready for delivery.
#[derive(Debug, Clone)]
pub struct BufferedEvent {
    pub seq: i64,
    pub id: Uuid,
    pub json: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

/// Buffer statistics, shown by `status` and sent in `AgentHealth`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferStats {
    pub events: u64,
    pub bytes: u64,
    pub limit_bytes: u64,
    /// Events evicted because of the size limit (persisted across restarts).
    pub dropped_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest: Option<DateTime<Utc>>,
}

/// Outcome of an insert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InsertOutcome {
    pub inserted: usize,
    /// Events evicted to make room (may include some of the new ones when
    /// they themselves are the lowest-severity, oldest data).
    pub evicted: u64,
    /// Events refused because they are individually too large or failed to
    /// serialize.
    pub refused: usize,
}

struct Inner {
    conn: Connection,
    bytes: u64,
    count: u64,
    limit: u64,
    dropped: u64,
}

/// Handle to the buffer. Cheap to clone.
#[derive(Clone)]
pub struct Buffer {
    inner: Arc<Mutex<Inner>>,
    path: PathBuf,
}

impl std::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Buffer").field("path", &self.path).finish()
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    severity   INTEGER NOT NULL,
    size       INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    json       BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS events_evict ON events(severity, seq);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
";

impl Buffer {
    /// Open (or create) the buffer database at `path` with a byte limit.
    pub fn open(path: &Path, limit_bytes: u64) -> Result<Buffer> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("cannot open event buffer {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // WAL + NORMAL: durable across process crashes, one fsync per checkpoint.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA).context("cannot initialise event buffer schema")?;
        let (count, bytes): (i64, i64) =
            conn.query_row("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM events", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let dropped: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'dropped_events'", [], |r| r.get(0)).optional()?.unwrap_or(0);
        Ok(Buffer {
            inner: Arc::new(Mutex::new(Inner {
                conn,
                bytes: bytes.max(0) as u64,
                count: count.max(0) as u64,
                limit: limit_bytes.max(1),
                dropped: dropped.max(0) as u64,
            })),
            path: path.to_path_buf(),
        })
    }

    /// Open an existing buffer read-only (used by `status` while the agent runs).
    pub fn stats_readonly(path: &Path) -> Result<BufferStats> {
        let conn =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)
                .with_context(|| format!("cannot open event buffer {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        let (count, bytes, oldest): (i64, i64, Option<i64>) =
            conn.query_row("SELECT COUNT(*), COALESCE(SUM(size), 0), MIN(created_ms) FROM events", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        let dropped: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'dropped_events'", [], |r| r.get(0)).optional()?.unwrap_or(0);
        Ok(BufferStats {
            events: count as u64,
            bytes: bytes as u64,
            limit_bytes: 0,
            dropped_events: dropped as u64,
            oldest: oldest.and_then(DateTime::<Utc>::from_timestamp_millis),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change the byte limit (applied on the next insert).
    pub fn set_limit(&self, limit_bytes: u64) {
        self.lock().limit = limit_bytes.max(1);
    }

    /// Insert events (one transaction). Evicts according to the policy when
    /// the limit would be exceeded.
    pub fn insert_blocking(&self, events: &[Event]) -> Result<InsertOutcome> {
        let mut out = InsertOutcome::default();
        let mut rows = Vec::with_capacity(events.len());
        for ev in events {
            match serde_json::to_vec(ev) {
                Ok(json) if json.len() <= MAX_EVENT_BYTES => rows.push((ev, json)),
                Ok(json) => {
                    tracing::warn!(id = %ev.id, module = %ev.module, bytes = json.len(), "event too large for the buffer, refused");
                    out.refused += 1;
                }
                Err(e) => {
                    tracing::warn!(id = %ev.id, error = %e, "event cannot be serialized, refused");
                    out.refused += 1;
                }
            }
        }
        if rows.is_empty() {
            return Ok(out);
        }
        let mut g = self.lock();
        let inner = &mut *g;
        let tx = inner.conn.transaction()?;
        let now = Utc::now().timestamp_millis();
        let mut added_bytes = 0u64;
        {
            let mut stmt =
                tx.prepare_cached("INSERT OR IGNORE INTO events (id, severity, size, created_ms, json) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            for (ev, json) in &rows {
                let n = stmt.execute(params![ev.id.to_string(), ev.severity.as_i16() as i64, json.len() as i64, now, json])?;
                if n == 1 {
                    out.inserted += 1;
                    added_bytes += json.len() as u64;
                }
            }
        }
        let mut bytes = inner.bytes + added_bytes;
        let mut count = inner.count + out.inserted as u64;
        if bytes > inner.limit {
            // Evict lowest severity first, oldest first, until under the limit.
            let mut victims: Vec<(i64, i64)> = Vec::new();
            {
                let mut stmt = tx.prepare_cached("SELECT seq, size FROM events ORDER BY severity ASC, seq ASC")?;
                let mut q = stmt.query([])?;
                let mut freed = 0u64;
                while let Some(r) = q.next()? {
                    let (seq, size): (i64, i64) = (r.get(0)?, r.get(1)?);
                    victims.push((seq, size));
                    freed += size.max(0) as u64;
                    if bytes - freed <= inner.limit {
                        break;
                    }
                }
            }
            {
                let mut del = tx.prepare_cached("DELETE FROM events WHERE seq = ?1")?;
                for (seq, size) in &victims {
                    del.execute(params![seq])?;
                    bytes -= (*size).max(0) as u64;
                    count -= 1;
                }
            }
            out.evicted = victims.len() as u64;
            let dropped = inner.dropped + out.evicted;
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('dropped_events', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![dropped as i64],
            )?;
            tx.commit()?;
            inner.dropped = dropped;
        } else {
            tx.commit()?;
        }
        inner.bytes = bytes;
        inner.count = count;
        Ok(out)
    }

    /// Oldest events, at most `max_events` and at most `max_bytes` of JSON
    /// (always at least one event when the buffer is not empty).
    pub fn peek_blocking(&self, max_events: usize, max_bytes: usize) -> Result<Vec<BufferedEvent>> {
        let g = self.lock();
        let mut stmt = g.conn.prepare_cached("SELECT seq, id, created_ms, json FROM events ORDER BY seq ASC LIMIT ?1")?;
        let mut q = stmt.query(params![max_events.max(1) as i64])?;
        let mut out = Vec::new();
        let mut total = 0usize;
        while let Some(r) = q.next()? {
            let seq: i64 = r.get(0)?;
            let id: String = r.get(1)?;
            let created: i64 = r.get(2)?;
            let json: Vec<u8> = r.get(3)?;
            if !out.is_empty() && total + json.len() > max_bytes {
                break;
            }
            total += json.len();
            let Ok(id) = Uuid::parse_str(&id) else {
                // Cannot happen for rows we wrote; skip defensively.
                continue;
            };
            out.push(BufferedEvent { seq, id, json, created_at: DateTime::<Utc>::from_timestamp_millis(created).unwrap_or_else(Utc::now) });
        }
        Ok(out)
    }

    /// Delete the given event ids (the part of a batch the server acked).
    pub fn remove_blocking(&self, ids: &[Uuid]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut g = self.lock();
        let inner = &mut *g;
        let tx = inner.conn.transaction()?;
        let mut removed = 0u64;
        let mut freed = 0u64;
        {
            let mut sel = tx.prepare_cached("SELECT size FROM events WHERE id = ?1")?;
            let mut del = tx.prepare_cached("DELETE FROM events WHERE id = ?1")?;
            for id in ids {
                let key = id.to_string();
                if let Some(size) = sel.query_row(params![key], |r| r.get::<_, i64>(0)).optional()? {
                    del.execute(params![key])?;
                    removed += 1;
                    freed += size.max(0) as u64;
                }
            }
        }
        tx.commit()?;
        inner.bytes = inner.bytes.saturating_sub(freed);
        inner.count = inner.count.saturating_sub(removed);
        Ok(removed)
    }

    /// Current statistics.
    pub fn stats_blocking(&self) -> Result<BufferStats> {
        let g = self.lock();
        let oldest: Option<i64> = g.conn.query_row("SELECT MIN(created_ms) FROM events", [], |r| r.get(0))?;
        Ok(BufferStats {
            events: g.count,
            bytes: g.bytes,
            limit_bytes: g.limit,
            dropped_events: g.dropped,
            oldest: oldest.and_then(DateTime::<Utc>::from_timestamp_millis),
        })
    }

    /// Cheap counters (no query).
    pub fn counters(&self) -> (u64, u64, u64) {
        let g = self.lock();
        (g.count, g.bytes, g.dropped)
    }

    // -- async wrappers (run on the blocking pool) -------------------------

    pub async fn insert(&self, events: Vec<Event>) -> Result<InsertOutcome> {
        let b = self.clone();
        tokio::task::spawn_blocking(move || b.insert_blocking(&events)).await.context("buffer task failed")?
    }

    pub async fn peek(&self, max_events: usize, max_bytes: usize) -> Result<Vec<BufferedEvent>> {
        let b = self.clone();
        tokio::task::spawn_blocking(move || b.peek_blocking(max_events, max_bytes)).await.context("buffer task failed")?
    }

    pub async fn remove(&self, ids: Vec<Uuid>) -> Result<u64> {
        let b = self.clone();
        tokio::task::spawn_blocking(move || b.remove_blocking(&ids)).await.context("buffer task failed")?
    }

    pub async fn stats(&self) -> Result<BufferStats> {
        let b = self.clone();
        tokio::task::spawn_blocking(move || b.stats_blocking()).await.context("buffer task failed")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{EventCategory, Severity};

    fn ev(sev: Severity, msg: &str) -> Event {
        // Fixed timestamps so all events of equal message length serialize to
        // the same size; pad the message to compensate the severity name.
        let fixed = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let pad = 8 - sev.as_str().len();
        let mut e = Event::new("test.mod", EventCategory::Log, "log").severity(sev).message(format!("{msg}{}", "_".repeat(pad))).at(fixed);
        e.observed_at = fixed;
        e
    }

    fn size_of(e: &Event) -> u64 {
        serde_json::to_vec(e).unwrap().len() as u64
    }

    #[test]
    fn durable_across_reopen_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        let evs: Vec<Event> = (0..50).map(|i| ev(Severity::Info, &format!("m{i}"))).collect();
        {
            let b = Buffer::open(&path, 1 << 30).unwrap();
            let o = b.insert_blocking(&evs).unwrap();
            assert_eq!(o.inserted, 50);
            // duplicate ids are ignored (idempotent re-insert)
            assert_eq!(b.insert_blocking(&evs[..5]).unwrap().inserted, 0);
        }
        let b = Buffer::open(&path, 1 << 30).unwrap();
        let s = b.stats_blocking().unwrap();
        assert_eq!(s.events, 50);
        assert_eq!(s.bytes, evs.iter().map(size_of).sum::<u64>());
        let got = b.peek_blocking(1000, usize::MAX).unwrap();
        let ids: Vec<Uuid> = got.iter().map(|g| g.id).collect();
        assert_eq!(ids, evs.iter().map(|e| e.id).collect::<Vec<_>>(), "FIFO order preserved");
        // the stored JSON is the canonical event
        let back: Event = serde_json::from_slice(&got[3].json).unwrap();
        assert_eq!(back, evs[3]);
        // ack part of it
        assert_eq!(b.remove_blocking(&ids[..20]).unwrap(), 20);
        assert_eq!(b.remove_blocking(&ids[..20]).unwrap(), 0, "removing twice is a no-op");
        drop(b);
        let b = Buffer::open(&path, 1 << 30).unwrap();
        let rest = b.peek_blocking(1000, usize::MAX).unwrap();
        assert_eq!(rest.len(), 30);
        assert_eq!(rest[0].id, ids[20]);
        assert_eq!(Buffer::stats_readonly(&path).unwrap().events, 30);
    }

    #[test]
    fn peek_respects_limits() {
        let dir = tempfile::tempdir().unwrap();
        let b = Buffer::open(&dir.path().join("b.db"), 1 << 30).unwrap();
        let evs: Vec<Event> = (0..10).map(|i| ev(Severity::Info, &format!("m{i}"))).collect();
        b.insert_blocking(&evs).unwrap();
        assert_eq!(b.peek_blocking(3, usize::MAX).unwrap().len(), 3);
        let one = size_of(&evs[0]) as usize;
        assert_eq!(b.peek_blocking(10, one * 2 + 1).unwrap().len(), 2);
        // never returns nothing when non-empty, even if one event exceeds max_bytes
        assert_eq!(b.peek_blocking(10, 1).unwrap().len(), 1);
    }

    #[test]
    fn eviction_drops_lowest_severity_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.db");
        let hi_old = ev(Severity::High, "high-old-xxxxxxxx");
        let info_old = ev(Severity::Info, "info-old-xxxxxxxx");
        let low = ev(Severity::Low, "low-xxxxxxxxxxxxx");
        let info_new = ev(Severity::Info, "info-new-xxxxxxxx");
        let all = [hi_old.clone(), info_old.clone(), low.clone(), info_new.clone()];
        // All four events have the same serialized size S; the limit holds 3.5 S.
        let s0 = size_of(&hi_old);
        assert!(all.iter().all(|e| size_of(e) == s0));
        let limit = s0 * 7 / 2;
        let b = Buffer::open(&path, limit).unwrap();
        assert_eq!(b.insert_blocking(&all[..3]).unwrap().evicted, 0);
        // 4th event: the oldest Info event goes.
        let o = b.insert_blocking(&all[3..]).unwrap();
        assert_eq!((o.inserted, o.evicted), (1, 1));
        let left = |b: &Buffer| -> Vec<Uuid> { b.peek_blocking(10, usize::MAX).unwrap().iter().map(|e| e.id).collect() };
        assert_eq!(left(&b), vec![hi_old.id, low.id, info_new.id]);
        let s = b.stats_blocking().unwrap();
        assert_eq!(s.dropped_events, 1);
        assert!(s.bytes <= limit);
        drop(b);
        // dropped counter is persisted
        let b = Buffer::open(&path, limit).unwrap();
        assert_eq!(b.stats_blocking().unwrap().dropped_events, 1);
        // next: the remaining Info goes before Low, Low before High.
        let c1 = ev(Severity::Critical, "crit-1-xxxxxxxxxx");
        let c2 = ev(Severity::Critical, "crit-2-xxxxxxxxxx");
        assert_eq!(size_of(&c1), s0);
        assert_eq!(b.insert_blocking(std::slice::from_ref(&c1)).unwrap().evicted, 1);
        assert_eq!(left(&b), vec![hi_old.id, low.id, c1.id]);
        assert_eq!(b.insert_blocking(std::slice::from_ref(&c2)).unwrap().evicted, 1);
        assert_eq!(left(&b), vec![hi_old.id, c1.id, c2.id]);
        assert_eq!(b.stats_blocking().unwrap().dropped_events, 3);
    }

    #[test]
    fn refuses_oversized_events() {
        let dir = tempfile::tempdir().unwrap();
        let b = Buffer::open(&dir.path().join("b.db"), 1 << 30).unwrap();
        let huge = ev(Severity::Info, &"x".repeat(MAX_EVENT_BYTES + 10));
        let o = b.insert_blocking(&[huge, ev(Severity::Info, "ok")]).unwrap();
        assert_eq!((o.inserted, o.refused), (1, 1));
    }

    #[tokio::test]
    async fn async_wrappers_work() {
        let dir = tempfile::tempdir().unwrap();
        let b = Buffer::open(&dir.path().join("b.db"), 1 << 30).unwrap();
        b.insert(vec![ev(Severity::Info, "a")]).await.unwrap();
        let p = b.peek(10, usize::MAX).await.unwrap();
        b.remove(p.iter().map(|e| e.id).collect()).await.unwrap();
        assert_eq!(b.stats().await.unwrap().events, 0);
    }
}
