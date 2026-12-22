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
//! All SQLite access is synchronous; the async wrappers run it on a thread of
//! their own. Not on Tokio's blocking pool: collectors use that one, and a few
//! slow ones must not keep events from being stored.
//!
//! A database file that SQLite calls damaged is set aside as
//! `buffer.db.corrupt-<time>` and replaced by an empty one: an agent that
//! cannot store events is blind, and it would stay so until somebody noticed.
//! Every other error (locked, no permission, disk full) leaves the file alone.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};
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

/// The counters an operation changes; kept only when it succeeds.
struct State {
    bytes: u64,
    count: u64,
    dropped: u64,
}

/// A damaged buffer file that was set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined {
    pub path: PathBuf,
    pub error: String,
}

/// Damaged buffer files kept for examination.
const KEEP_CORRUPT: usize = 2;

struct Inner {
    /// `None` between setting a damaged file aside and opening the new one.
    conn: Option<Connection>,
    bytes: u64,
    count: u64,
    dropped: u64,
}

/// Copies of the counters in [`Inner`], readable while a transaction runs.
#[derive(Default)]
struct Counters {
    bytes: AtomicU64,
    count: AtomicU64,
    dropped: AtomicU64,
    limit: AtomicU64,
}

type Job = Box<dyn FnOnce() + Send>;

/// Handle to the buffer. Cheap to clone.
#[derive(Clone)]
pub struct Buffer {
    inner: Arc<Mutex<Inner>>,
    counters: Arc<Counters>,
    quarantined: Arc<Mutex<Option<Quarantined>>>,
    worker: std::sync::mpsc::Sender<Job>,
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

/// Whether SQLite reports the file itself as damaged.
pub fn is_corrupt(e: &anyhow::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    e.chain()
        .filter_map(|c| c.downcast_ref::<rusqlite::Error>())
        .any(|e| matches!(e.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase)))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// Move the damaged database (with its journal files) aside, keeping only the
/// newest [`KEEP_CORRUPT`]. No connection to it may be open.
fn set_aside(path: &Path, error: String) -> Result<Quarantined> {
    let stamp = Utc::now().format("%Y%m%dT%H%M%S%3fZ");
    let aside = with_suffix(path, &format!(".corrupt-{stamp}"));
    std::fs::rename(path, &aside).with_context(|| format!("cannot move the damaged {} aside", path.display()))?;
    for j in ["-wal", "-shm"] {
        let from = with_suffix(path, j);
        // A journal of the old database must never be applied to the new one.
        if from.exists() && std::fs::rename(&from, with_suffix(&aside, j)).is_err() {
            std::fs::remove_file(&from).with_context(|| format!("cannot remove {}", from.display()))?;
        }
    }
    let prefix = format!("{}.corrupt-", path.file_name().unwrap_or_default().to_string_lossy());
    let mut old: Vec<PathBuf> = std::fs::read_dir(path.parent().unwrap_or(Path::new(".")))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(&prefix) && !n.ends_with("-wal") && !n.ends_with("-shm")
        })
        .map(|e| e.path())
        .collect();
    old.sort();
    for p in old.iter().rev().skip(KEEP_CORRUPT) {
        for f in [p.clone(), with_suffix(p, "-wal"), with_suffix(p, "-shm")] {
            let _ = std::fs::remove_file(f);
        }
    }
    tracing::error!(%error, moved_to = %aside.display(), "the event buffer is damaged; continuing with an empty one");
    Ok(Quarantined { path: aside, error })
}

impl Inner {
    fn open_or_replace(path: &Path) -> Result<(Inner, Option<Quarantined>)> {
        match Inner::open(path) {
            Ok(i) => Ok((i, None)),
            Err(e) if is_corrupt(&e) => {
                let q = set_aside(path, format!("{e:#}"))?;
                Ok((Inner::open(path)?, Some(q)))
            }
            Err(e) => Err(e),
        }
    }

    fn open(path: &Path) -> Result<Inner> {
        let conn = Connection::open(path).with_context(|| format!("cannot open event buffer {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // FULL: a commit survives a power loss. The collectors move their saved
        // positions past an event as soon as its commit has returned.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(SCHEMA).context("cannot initialise event buffer schema")?;
        let (count, bytes): (i64, i64) =
            conn.query_row("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM events", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let dropped: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'dropped_events'", [], |r| r.get(0)).optional()?.unwrap_or(0);
        Ok(Inner { conn: Some(conn), bytes: bytes.max(0) as u64, count: count.max(0) as u64, dropped: dropped.max(0) as u64 })
    }
}

fn insert_rows(
    conn: &mut Connection,
    st: &mut State,
    limit: u64,
    rows: &[(&Event, Vec<u8>)],
    mut out: InsertOutcome,
) -> Result<InsertOutcome> {
    let tx = conn.transaction()?;
    let now = Utc::now().timestamp_millis();
    let mut added_bytes = 0u64;
    {
        let mut stmt =
            tx.prepare_cached("INSERT OR IGNORE INTO events (id, severity, size, created_ms, json) VALUES (?1, ?2, ?3, ?4, ?5)")?;
        for (ev, json) in rows {
            let n = stmt.execute(params![ev.id.to_string(), ev.severity.as_i16() as i64, json.len() as i64, now, json])?;
            if n == 1 {
                out.inserted += 1;
                added_bytes += json.len() as u64;
            }
        }
    }
    let mut bytes = st.bytes + added_bytes;
    let mut count = st.count + out.inserted as u64;
    if bytes > limit {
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
                if bytes - freed <= limit {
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
        let dropped = st.dropped + out.evicted;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('dropped_events', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![dropped as i64],
        )?;
        tx.commit()?;
        st.dropped = dropped;
    } else {
        tx.commit()?;
    }
    st.bytes = bytes;
    st.count = count;
    Ok(out)
}

fn peek_rows(conn: &Connection, max_events: usize, max_bytes: usize) -> Result<Vec<BufferedEvent>> {
    let mut stmt = conn.prepare_cached("SELECT seq, id, created_ms, json FROM events ORDER BY seq ASC LIMIT ?1")?;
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

fn remove_rows(conn: &mut Connection, st: &mut State, ids: &[Uuid]) -> Result<u64> {
    let tx = conn.transaction()?;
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
    st.bytes = st.bytes.saturating_sub(freed);
    st.count = st.count.saturating_sub(removed);
    Ok(removed)
}

impl Buffer {
    /// Open (or create) the buffer database at `path` with a byte limit.
    pub fn open(path: &Path, limit_bytes: u64) -> Result<Buffer> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        let (inner, quarantined) = Inner::open_or_replace(path)?;
        let (worker, jobs) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("ilios-buffer".into())
            .spawn(move || {
                for job in jobs {
                    // The caller sees its answer missing; the thread must survive for the others.
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                }
            })
            .context("cannot start the buffer thread")?;
        let b = Buffer {
            inner: Arc::new(Mutex::new(inner)),
            counters: Arc::default(),
            quarantined: Arc::new(Mutex::new(quarantined)),
            worker,
            path: path.to_path_buf(),
        };
        b.set_limit(limit_bytes);
        b.publish(&b.lock());
        Ok(b)
    }

    /// The damaged file that was replaced since the last call, for the report.
    pub fn take_quarantined(&self) -> Option<Quarantined> {
        self.quarantined.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    #[cfg(test)]
    pub(crate) fn set_busy_timeout(&self, t: std::time::Duration) {
        self.lock().conn.as_ref().unwrap().busy_timeout(t).unwrap();
    }

    fn note_quarantined(&self, q: Option<Quarantined>) {
        if q.is_some() {
            *self.quarantined.lock().unwrap_or_else(|e| e.into_inner()) = q;
        }
    }

    fn publish(&self, g: &Inner) {
        self.counters.bytes.store(g.bytes, Ordering::Relaxed);
        self.counters.count.store(g.count, Ordering::Relaxed);
        self.counters.dropped.store(g.dropped, Ordering::Relaxed);
    }

    /// Run `f` on the open database. Damage found on the way sets the file
    /// aside; the call still fails, a repetition works on the new file.
    fn with<R>(&self, f: impl FnOnce(&mut Connection, &mut State) -> Result<R>) -> Result<R> {
        let mut g = self.lock();
        if g.conn.is_none() {
            let (inner, q) = Inner::open_or_replace(&self.path)?;
            *g = inner;
            self.note_quarantined(q);
        }
        let inner = &mut *g;
        let conn = inner.conn.as_mut().ok_or_else(|| anyhow!("the event buffer is not open"))?;
        let mut st = State { bytes: inner.bytes, count: inner.count, dropped: inner.dropped };
        let r = f(conn, &mut st);
        match &r {
            Ok(_) => (inner.bytes, inner.count, inner.dropped) = (st.bytes, st.count, st.dropped),
            Err(e) if is_corrupt(e) => {
                let error = format!("{e:#}");
                inner.conn = None;
                (inner.bytes, inner.count) = (0, 0);
                match set_aside(&self.path, error) {
                    Ok(q) => self.note_quarantined(Some(q)),
                    Err(e) => tracing::error!(error = %format!("{e:#}"), "the event buffer is damaged"),
                }
            }
            Err(_) => {}
        }
        self.publish(&g);
        r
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
        self.counters.limit.store(limit_bytes.max(1), Ordering::Relaxed);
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
        let limit = self.counters.limit.load(Ordering::Relaxed);
        self.with(|conn, st| insert_rows(conn, st, limit, &rows, out))
    }

    /// Oldest events, at most `max_events` and at most `max_bytes` of JSON
    /// (always at least one event when the buffer is not empty).
    pub fn peek_blocking(&self, max_events: usize, max_bytes: usize) -> Result<Vec<BufferedEvent>> {
        self.with(|conn, _| peek_rows(conn, max_events, max_bytes))
    }

    /// Delete the given event ids (the part of a batch the server acked).
    pub fn remove_blocking(&self, ids: &[Uuid]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        self.with(|conn, st| remove_rows(conn, st, ids))
    }

    /// Current statistics.
    pub fn stats_blocking(&self) -> Result<BufferStats> {
        let limit_bytes = self.counters.limit.load(Ordering::Relaxed);
        self.with(|conn, st| {
            let oldest: Option<i64> = conn.query_row("SELECT MIN(created_ms) FROM events", [], |r| r.get(0))?;
            Ok(BufferStats {
                events: st.count,
                bytes: st.bytes,
                limit_bytes,
                dropped_events: st.dropped,
                oldest: oldest.and_then(DateTime::<Utc>::from_timestamp_millis),
            })
        })
    }

    /// Cheap counters: events, bytes, dropped events. Never waits for the disk.
    pub fn counters(&self) -> (u64, u64, u64) {
        let c = &self.counters;
        (c.count.load(Ordering::Relaxed), c.bytes.load(Ordering::Relaxed), c.dropped.load(Ordering::Relaxed))
    }

    // -- async wrappers (run on the buffer thread) ---------------------------

    async fn run<R: Send + 'static>(&self, f: impl FnOnce(&Buffer) -> Result<R> + Send + 'static) -> Result<R> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let b = self.clone();
        self.worker
            .send(Box::new(move || {
                let r = f(&b);
                // Before the answer: whoever gets it may drop the last handle and open the file again.
                drop(b);
                let _ = tx.send(r);
            }))
            .map_err(|_| anyhow!("the buffer thread has ended"))?;
        rx.await.context("buffer task failed")?
    }

    pub async fn insert(&self, events: Vec<Event>) -> Result<InsertOutcome> {
        self.insert_shared(Arc::new(events)).await
    }

    /// Like [`Buffer::insert`]; the caller keeps the events for a repetition.
    pub async fn insert_shared(&self, events: Arc<Vec<Event>>) -> Result<InsertOutcome> {
        self.run(move |b| b.insert_blocking(&events)).await
    }

    pub async fn peek(&self, max_events: usize, max_bytes: usize) -> Result<Vec<BufferedEvent>> {
        self.run(move |b| b.peek_blocking(max_events, max_bytes)).await
    }

    pub async fn remove(&self, ids: Vec<Uuid>) -> Result<u64> {
        self.run(move |b| b.remove_blocking(&ids)).await
    }

    pub async fn stats(&self) -> Result<BufferStats> {
        self.run(|b| b.stats_blocking()).await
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

    fn damage(path: &Path) {
        let evs: Vec<Event> = (0..500).map(|i| ev(Severity::Info, &format!("m{i}"))).collect();
        Buffer::open(path, 1 << 30).unwrap().insert_blocking(&evs).unwrap();
        for j in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(with_suffix(path, j));
        }
        let mut raw = std::fs::read(path).unwrap();
        let n = raw.len();
        raw[..n / 2].fill(0x5a);
        std::fs::write(path, raw).unwrap();
    }

    fn corrupt_files(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".corrupt-")).count()
    }

    #[test]
    fn damaged_file_is_set_aside_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        for round in 1..=4 {
            damage(&path);
            let b = Buffer::open(&path, 1 << 30).unwrap();
            let q = b.take_quarantined().expect("reported once");
            assert!(q.path.exists() && !q.error.is_empty());
            assert!(b.take_quarantined().is_none());
            assert_eq!(b.insert_blocking(&[ev(Severity::Info, "new")]).unwrap().inserted, 1);
            assert_eq!(corrupt_files(dir.path()), round.min(KEEP_CORRUPT));
            drop(b);
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn damage_while_running_is_survived() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        let b = Buffer::open(&path, 1 << 30).unwrap();
        b.insert_blocking(&[ev(Severity::Info, "a")]).unwrap();
        let r: Result<()> = b.with(|_, _| {
            let e = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT);
            Err(rusqlite::Error::SqliteFailure(e, None).into())
        });
        assert!(r.is_err());
        assert_eq!(b.counters().0, 0);
        assert!(b.take_quarantined().is_some());
        assert_eq!(b.insert_blocking(&[ev(Severity::Info, "b")]).unwrap().inserted, 1);
        assert_eq!(b.stats_blocking().unwrap().events, 1);
    }

    #[test]
    fn other_errors_leave_the_file_alone() {
        let dir = tempfile::tempdir().unwrap();
        // Not a file at all: "unable to open", not "damaged".
        let path = dir.path().join("buffer.db");
        std::fs::create_dir(&path).unwrap();
        assert!(Buffer::open(&path, 1 << 30).is_err());
        assert!(path.is_dir() && corrupt_files(dir.path()) == 0);
        // Locked by another process.
        let path = dir.path().join("b2.db");
        let b = Buffer::open(&path, 1 << 30).unwrap();
        b.insert_blocking(&[ev(Severity::Info, "a")]).unwrap();
        b.set_busy_timeout(std::time::Duration::from_millis(10));
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(b.insert_blocking(&[ev(Severity::Info, "b")]).is_err());
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(b.insert_blocking(&[ev(Severity::Info, "c")]).unwrap().inserted, 1);
        assert!(corrupt_files(dir.path()) == 0 && b.take_quarantined().is_none());
        assert_eq!(b.counters().0, 2);
    }

    /// Collectors may occupy the whole blocking pool.
    #[test]
    fn works_while_the_blocking_pool_is_full() {
        let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let b = Buffer::open(&dir.path().join("b.db"), 1 << 30).unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        rt.block_on(async {
            let _busy = tokio::task::spawn_blocking(move || wait.recv());
            let insert = b.insert(vec![ev(Severity::Info, "a")]);
            let r = tokio::time::timeout(std::time::Duration::from_secs(5), insert).await;
            release.send(()).unwrap();
            assert_eq!(r.expect("not blocked by the pool").unwrap().inserted, 1);
        });
    }
}
