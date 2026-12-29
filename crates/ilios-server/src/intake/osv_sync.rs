//! Scheduled download of OSV advisories, one ecosystem at a time.
//!
//! Layout of the source (the public OSV bucket or a mirror of it):
//! `<base>/<ecosystem>/all.zip` holds every advisory, `modified_id.csv`
//! (optional) the ids with their last change, newest first, and `<id>.json`
//! a single one. The first run reads the archive; later runs read the index
//! up to the newest change already stored and fetch those advisories, or the
//! archive again when there are many. Without an index the archive is
//! fetched whenever it changed.
//!
//! The archive goes to a temporary file and is read entry by entry, so the
//! memory needed does not depend on its size.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_detect::Advisory;
use ilios_detect::vuln::{RangeEvent, RangeKind, parse_osv_value};
use ilios_notify::{DownloadError, DownloadRequest, Url, download};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::{Notify, mpsc};

use super::zip::Archive;
use crate::audit::{self, AuditEntry};
use crate::pipeline::vuln;
use crate::state::AppState;

/// Ecosystems that can be chosen: (name, whether the inventory of today's
/// agents contains packages of it).
pub const ECOSYSTEMS: [(&str, bool); 15] = [
    ("AlmaLinux", true),
    ("Debian", true),
    ("Red Hat", true),
    ("Rocky Linux", true),
    ("SUSE", true),
    ("Ubuntu", true),
    ("openSUSE", true),
    ("Alpine", false),
    ("Go", false),
    ("Maven", false),
    ("NuGet", false),
    ("Packagist", false),
    ("PyPI", false),
    ("crates.io", false),
    ("npm", false),
];

const MAX_ARCHIVE: u64 = 2 * 1024 * 1024 * 1024;
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(2 * 3600);
const MAX_ADVISORY: u64 = 16 * 1024 * 1024;
const MAX_INDEX: u64 = 256 * 1024 * 1024;
/// The same limit as for the id of an advisory.
const MAX_ID: usize = 200;
/// More changed advisories than this are taken from the archive.
const MAX_SINGLE: usize = 500;
/// Advisories stored in one transaction, and the memory they may take: a
/// source decides how large they are. One more is being read and one may wait
/// in between.
const BATCH: usize = 200;
const BATCH_BYTES: usize = 32 * 1024 * 1024;
const POLL: Duration = Duration::from_secs(60);

/// Changes dated later than this are not believed. With one of them noted as
/// the newest change, no real one would be fetched any more.
fn latest_credible() -> DateTime<Utc> {
    Utc::now() + chrono::Duration::days(1)
}

#[derive(Default)]
struct Wake(Notify);

fn waker(state: &AppState) -> Arc<Wake> {
    state.ext.get_or_insert_with(Wake::default)
}

/// Look for due ecosystems now (after a change of the settings).
pub fn wake(state: &AppState) {
    waker(state).0.notify_one();
}

pub fn start(state: &AppState) {
    let st = state.clone();
    state.tasks.spawn("osv.sync", move || scheduler(st.clone()));
}

/// Where the archive is kept while it is read.
fn archive_path(state: &AppState) -> PathBuf {
    state.config.server.data_dir.join("osv-download.tmp")
}

async fn scheduler(state: AppState) {
    let stop = state.tasks.stop_token();
    let wake = waker(&state);
    // left behind by a server that was stopped meanwhile
    let _ = std::fs::remove_file(archive_path(&state));
    loop {
        let due: Result<Option<String>, _> = sqlx::query_scalar(
            "SELECT ecosystem FROM osv_ecosystems WHERE next_run_at <= now() AND (SELECT enabled FROM osv_sync) ORDER BY next_run_at, ecosystem LIMIT 1",
        )
        .fetch_optional(&state.db_work)
        .await;
        match due {
            Ok(Some(eco)) => {
                let run = async {
                    if let Err(e) = sync(&state, &eco).await {
                        tracing::warn!(ecosystem = %eco, "OSV advisories not updated: {e:#}");
                        tokio::time::sleep(POLL).await;
                    }
                };
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = run => continue,
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("the OSV settings could not be read: {e}"),
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = wake.0.notified() => {}
            _ = tokio::time::sleep(POLL) => {}
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error("{0}")]
    Download(#[from] DownloadError),
    #[error("{0}")]
    Content(String),
    #[error("the data directory: {0}")]
    Disk(#[from] std::io::Error),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// What a run did.
#[derive(Default)]
struct Done {
    /// Advisories looked at, stored (new or changed), withdrawn, unusable.
    read: usize,
    stored: usize,
    withdrawn: usize,
    skipped: usize,
    etag: Option<String>,
    changed_until: Option<DateTime<Utc>>,
}

/// `<base>/<ecosystem>/<file>`.
fn file_url(base: &str, ecosystem: &str, file: &str) -> Result<Url, SyncError> {
    let mut u = ilios_notify::http::parse_service_url("base_url", base).map_err(|e| SyncError::Content(e.to_string()))?;
    u.path_segments_mut()
        .map_err(|()| SyncError::Content("the base address cannot be extended".into()))?
        .pop_if_empty()
        .push(ecosystem)
        .push(file);
    Ok(u)
}

fn request(state: &AppState, url: Url, max_bytes: u64, timeout: Duration) -> DownloadRequest {
    DownloadRequest { url, policy: super::address_policy(state), etag: None, last_modified: None, max_bytes, timeout }
}

/// Update one ecosystem and note the result. `Err` = the database.
pub async fn sync(state: &AppState, eco: &str) -> anyhow::Result<()> {
    let Some(row) = sqlx::query(
        "UPDATE osv_ecosystems e SET last_attempt_at = now() FROM osv_sync s WHERE e.ecosystem = $1
         RETURNING e.revision, e.etag, e.changed_until, e.failures, s.base_url, s.interval_hours",
    )
    .bind(eco)
    .fetch_optional(&state.db_work)
    .await?
    else {
        return Ok(());
    };
    let revision: i32 = row.try_get("revision")?;
    let interval = Duration::from_secs(row.try_get::<i32, _>("interval_hours")?.max(1) as u64 * 3600);
    let base: String = row.try_get("base_url")?;
    let until: Option<DateTime<Utc>> = row.try_get("changed_until")?;
    // Earlier versions may have stored such a time and missed changes since:
    // read everything once more.
    let lost = until.is_some_and(|u| u > latest_credible());
    let etag = row.try_get::<Option<String>, _>("etag")?.filter(|_| !lost);
    let r = update(state, eco, &base, until.filter(|_| !lost), etag).await;
    let _ = tokio::fs::remove_file(archive_path(state)).await;
    match r {
        Ok(d) => {
            let changed = d.stored + d.withdrawn > 0;
            let counts = json!({ "read": d.read, "stored": d.stored, "withdrawn": d.withdrawn, "skipped": d.skipped });
            tracing::info!(ecosystem = eco, %counts, "OSV advisories updated");
            let mut tx = state.db_work.begin().await?;
            sqlx::query(
                "UPDATE osv_ecosystems SET last_success_at = now(), last_error = '', failures = 0, last_counts = $3,
                    last_result = CASE WHEN $4 THEN 'ok' ELSE 'unchanged' END,
                    last_changed_at = CASE WHEN $4 THEN now() ELSE last_changed_at END,
                    etag = COALESCE($5, etag), changed_until = GREATEST(CASE WHEN $8 THEN NULL ELSE changed_until END, $6), next_run_at = now() + make_interval(secs => $7)
                 WHERE ecosystem = $1 AND revision = $2",
            )
            .bind(eco)
            .bind(revision)
            .bind(&counts)
            .bind(changed)
            .bind(d.etag)
            .bind(d.changed_until)
            .bind(interval.as_secs_f64())
            .bind(lost)
            .execute(&mut *tx)
            .await?;
            if changed {
                audit::append(&mut tx, &AuditEntry::new("vulnerability.sync").target("osv_ecosystem", eco).details(counts)).await?;
            }
            tx.commit().await?;
        }
        // The database is away or busy: nothing can be noted, and it is no fault of the source.
        Err(SyncError::Database(e)) if !refused(&e) => return Err(e.into()),
        Err(e) => {
            tracing::warn!(ecosystem = eco, "OSV advisories not updated: {e}");
            let failures = row.try_get::<i32, _>("failures")?.saturating_add(1);
            sqlx::query(
                "UPDATE osv_ecosystems SET last_result = 'failed', last_error = $3, failures = $4, next_run_at = $5
                 WHERE ecosystem = $1 AND revision = $2",
            )
            .bind(eco)
            .bind(revision)
            .bind(e.to_string().chars().take(1000).collect::<String>())
            .bind(failures)
            .bind(super::retry_at(failures, interval))
            .execute(&state.db_work)
            .await?;
        }
    }
    Ok(())
}

async fn update(state: &AppState, eco: &str, base: &str, until: Option<DateTime<Utc>>, etag: Option<String>) -> Result<Done, SyncError> {
    let index = match read_index(state, eco, base, until).await {
        Ok(i) => Some(i),
        // a mirror may offer only the archive
        Err(SyncError::Download(DownloadError::Status(404 | 403))) => None,
        Err(e) => return Err(e),
    };
    let newest = index.as_ref().and_then(|i| i.newest);
    if let (Some(i), Some(until)) = (&index, until)
        && i.ids.len() <= MAX_SINGLE
    {
        let mut store = Store::new(state);
        for id in &i.ids {
            let url = file_url(base, eco, &format!("{id}.json"))?;
            let body = match download(&request(state, url, MAX_ADVISORY, Duration::from_secs(60))).await {
                Ok(Some(d)) => d.bytes().await?,
                Ok(None) => continue,
                // removed since the index was written
                Err(DownloadError::Status(404)) => {
                    store.done.skipped += 1;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            store.add(read_advisory(&body)).await?;
        }
        let mut done = store.finish().await?;
        done.changed_until = newest.or(Some(until));
        return Ok(done);
    }

    // the validator belongs to an archive that was read completely
    let req = request(state, file_url(base, eco, "all.zip")?, MAX_ARCHIVE, ARCHIVE_TIMEOUT);
    let Some(mut d) = download(&DownloadRequest { etag, ..req }).await? else {
        // the index may be ahead of the archive: its changes are still to come
        return Ok(Done::default());
    };
    let new_etag = d.etag.clone();
    let path = archive_path(state);
    let mut file = File::create(&path)?;
    while let Some(c) = d.chunk().await? {
        file.write_all(&c)?;
    }
    file.flush()?;
    drop(file);
    let (tx, mut rx) = mpsc::channel(1);
    let reader = tokio::task::spawn_blocking(move || read_archive(&path, &tx));
    let mut store = Store::new(state);
    while let Some(a) = rx.recv().await {
        store.add(a).await?;
    }
    reader.await.map_err(|_| SyncError::Content("the archive could not be read".into()))?.map_err(|e| SyncError::Content(e.to_string()))?;
    let mut done = store.finish().await?;
    if done.read == 0 {
        return Err(SyncError::Content("the archive contains no advisories".into()));
    }
    (done.etag, done.changed_until) = (new_etag, newest);
    Ok(done)
}

#[derive(Debug, Default, PartialEq)]
struct Index {
    /// Changed since the last run; at most one more than [`MAX_SINGLE`].
    ids: Vec<String>,
    newest: Option<DateTime<Utc>>,
}

/// An id that can be part of an address.
fn is_file_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && !id.starts_with('.') && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

impl Index {
    /// Take one line (`<time>,<id>`, newest first). `false` = the rest is known.
    fn line(&mut self, line: &[u8], until: Option<DateTime<Utc>>) -> bool {
        let line = String::from_utf8_lossy(line);
        let Some((ts, id)) = line.trim().split_once(',') else { return true };
        let Ok(ts) = DateTime::parse_from_rfc3339(ts).map(|t| t.with_timezone(&Utc)) else { return true };
        if ts > latest_credible() || !is_file_id(id) {
            return true;
        }
        self.newest = self.newest.max(Some(ts));
        // the same second may have had more changes than were seen last time
        if until.is_none_or(|u| ts < u) || self.ids.len() > MAX_SINGLE {
            return false;
        }
        self.ids.push(id.to_string());
        true
    }
}

async fn read_index(state: &AppState, eco: &str, base: &str, until: Option<DateTime<Utc>>) -> Result<Index, SyncError> {
    let req = request(state, file_url(base, eco, "modified_id.csv")?, MAX_INDEX, Duration::from_secs(600));
    let mut out = Index::default();
    let Some(mut d) = download(&req).await? else { return Ok(out) };
    let mut rest: Vec<u8> = Vec::new();
    while let Some(c) = d.chunk().await? {
        rest.extend_from_slice(&c);
        while let Some(n) = rest.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = rest.drain(..=n).collect();
            if !out.line(&line, until) {
                return Ok(out);
            }
        }
        if rest.len() > 4096 {
            return Err(SyncError::Content("modified_id.csv is not a list of changes".into()));
        }
    }
    out.line(&rest, until);
    Ok(out)
}

/// An entry of the feed.
enum Item {
    Advisory(Box<Advisory>),
    Withdrawn(String),
    Unusable,
}

/// Longer names of packages and ecosystems do not fit into an index.
const MAX_NAME: usize = 512;

/// Whether the database understood a statement and refused its content, so
/// that repeating it is of no use. Other classes: connection (08), conflict
/// (40), rights and transactions (25, 42), resources (53), operator (57),
/// system (58), internal (XX).
fn refused(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(d) => {
            !d.code().is_some_and(|c| ["08", "25", "40", "42", "53", "55", "57", "58", "XX"].iter().any(|t| c.starts_with(t)))
        }
        sqlx::Error::Encode(_) => true,
        _ => false,
    }
}

/// PostgreSQL stores no NUL characters.
fn without_nul(v: &mut Value) {
    match v {
        Value::String(s) if s.contains('\0') => s.retain(|c| c != '\0'),
        Value::Array(a) => a.iter_mut().for_each(without_nul),
        Value::Object(m) => m.values_mut().for_each(without_nul),
        _ => {}
    }
}

fn read_advisory(body: &[u8]) -> Item {
    let Ok(mut v) = serde_json::from_slice::<Value>(body) else { return Item::Unusable };
    without_nul(&mut v);
    if v.get("withdrawn").is_some_and(|w| !w.is_null()) {
        let id = v.get("id").and_then(Value::as_str).filter(|id| id.len() <= MAX_ID);
        return id.map_or(Item::Unusable, |id| Item::Withdrawn(id.to_string()));
    }
    let Ok(mut a) = parse_osv_value(v) else { return Item::Unusable };
    a.affected.retain(|p| p.name.len() <= MAX_NAME && p.ecosystem.len() <= MAX_NAME);
    if a.id.is_empty() || a.id.len() > MAX_ID {
        return Item::Unusable;
    }
    for p in &mut a.affected {
        // the enumerated versions repeat what the ranges say, at many times the size
        if p.ranges.iter().any(|r| r.kind != RangeKind::Git && !r.events.is_empty()) {
            p.versions.clear();
        }
    }
    a.details.truncate(a.details.char_indices().nth(500).map_or(a.details.len(), |(i, _)| i));
    Item::Advisory(Box::new(a))
}

fn read_archive(path: &Path, tx: &mpsc::Sender<Item>) -> std::io::Result<()> {
    let mut z = Archive::open(File::open(path)?, File::open(path)?)?;
    while let Some(e) = z.next_entry()? {
        if !e.name.ends_with(".json") {
            continue;
        }
        let item = if e.size > MAX_ADVISORY { Item::Unusable } else { read_advisory(&z.read(&e, MAX_ADVISORY)?) };
        if tx.blocking_send(item).is_err() {
            return Ok(()); // nobody wants the rest
        }
    }
    Ok(())
}

/// About the memory an advisory takes.
fn weight(a: &Advisory) -> usize {
    const EACH: usize = 32;
    let texts = |v: &[String]| v.iter().map(|s| s.len() + EACH).sum::<usize>();
    let affected = a.affected.iter().map(|p| {
        let events = p.ranges.iter().flat_map(|r| &r.events).map(|e| EACH + event_text(e).len()).sum::<usize>();
        4 * EACH + p.ecosystem.len() + p.name.len() + texts(&p.versions) + p.ranges.len() * EACH + events
    });
    a.summary.len() + a.details.len() + texts(&a.aliases) + texts(&a.references) + affected.sum::<usize>()
}

fn event_text(e: &RangeEvent) -> &str {
    match e {
        RangeEvent::Introduced(v) | RangeEvent::Fixed(v) | RangeEvent::LastAffected(v) | RangeEvent::Limit(v) => v,
    }
}

/// What is stored in one transaction.
#[derive(Default, Clone)]
struct Batch {
    advisories: Vec<Advisory>,
    withdrawn: Vec<String>,
    bytes: usize,
}

impl Batch {
    fn is_full(&self) -> bool {
        self.advisories.len() + self.withdrawn.len() >= BATCH || self.bytes >= BATCH_BYTES
    }

    fn add(&mut self, a: Advisory) {
        self.bytes += weight(&a);
        self.advisories.push(a);
    }
}

/// Collects advisories and stores them in batches.
struct Store<'a> {
    state: &'a AppState,
    batch: Batch,
    done: Done,
}

impl<'a> Store<'a> {
    fn new(state: &'a AppState) -> Self {
        Store { state, batch: Batch::default(), done: Done::default() }
    }

    async fn add(&mut self, item: Item) -> Result<(), SyncError> {
        self.done.read += 1;
        match item {
            Item::Advisory(a) => self.batch.add(*a),
            Item::Withdrawn(id) => self.batch.withdrawn.push(id),
            Item::Unusable => self.done.skipped += 1,
        }
        if self.batch.is_full() { self.flush().await } else { Ok(()) }
    }

    async fn flush(&mut self) -> Result<(), SyncError> {
        let batch = std::mem::take(&mut self.batch);
        match self.store(batch.clone()).await {
            Err(SyncError::Database(e)) if refused(&e) => tracing::warn!("a batch of advisories was refused, storing them one by one: {e}"),
            r => return r,
        }
        // One of them must not keep all others away. When not one of many can
        // be stored, it is not their content.
        let (all, mut left_out) = (batch.advisories.len(), 0);
        let single = batch.advisories.into_iter().map(|a| Batch { advisories: vec![a], ..Batch::default() });
        let gone = Batch { withdrawn: batch.withdrawn, ..Batch::default() };
        for b in single.chain([gone]) {
            let id = b.advisories.first().map(|a| a.id.clone());
            match (self.store(b).await, id) {
                (Err(SyncError::Database(e)), Some(id)) if refused(&e) => {
                    tracing::warn!("the advisory {id} cannot be stored and is left out: {e}");
                    left_out += 1;
                    if all > 1 && left_out == all {
                        return Err(e.into());
                    }
                    self.done.skipped += 1;
                }
                (r, _) => r?,
            }
        }
        Ok(())
    }

    async fn store(&mut self, batch: Batch) -> Result<(), SyncError> {
        let mut tx = self.state.db_work.begin().await?;
        let (stored, names) = vuln::store_changed(&mut tx, batch.advisories).await?;
        let gone = sqlx::query("DELETE FROM vulnerability_advisories WHERE id = ANY($1)")
            .bind(batch.withdrawn)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        self.done.stored += stored;
        self.done.withdrawn += gone as usize;
        if !names.is_empty() {
            vuln::request_agents_with(self.state, &names).await?;
        }
        Ok(())
    }

    async fn finish(mut self) -> Result<Done, SyncError> {
        self.flush().await?;
        Ok(self.done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> Option<DateTime<Utc>> {
        Some(DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc))
    }

    #[test]
    fn the_index_is_read_up_to_the_last_run() {
        let lines =
            ["2026-03-03T00:00:00Z,B-2", "2026-03-02T00:00:00.5Z,B-1", "garbage", "2026-03-02T00:00:00Z,../x", "2026-03-01T00:00:00Z,A-1"];
        let read = |until| {
            let mut i = Index::default();
            let _ = lines.iter().all(|l| i.line(l.as_bytes(), until));
            i
        };
        let i = read(at("2026-03-02T00:00:00Z"));
        assert_eq!((i.ids, i.newest), (vec!["B-2".to_string(), "B-1".into()], at("2026-03-03T00:00:00Z")));
        // first run: only the newest change matters, the archive follows
        assert_eq!(read(None), Index { ids: vec![], newest: at("2026-03-03T00:00:00Z") });
        let mut many = Index::default();
        let n = (0..5000).take_while(|n| many.line(format!("2026-03-03T00:00:00Z,X-{n}").as_bytes(), at("2026-01-01T00:00:00Z"))).count();
        assert_eq!((n, many.ids.len()), (MAX_SINGLE + 1, MAX_SINGLE + 1));
    }

    #[test]
    fn times_that_cannot_be_true_are_ignored() {
        let soon = (Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
        let lines = ["9999-01-01T00:00:00Z,X-1".to_string(), format!("{soon},../x"), format!("{soon},"), "2026-03-03T00:00:00Z,B-2".into()];
        let mut i = Index::default();
        assert!(lines.iter().all(|l| i.line(l.as_bytes(), at("2026-03-02T00:00:00Z"))));
        assert_eq!(i, Index { ids: vec!["B-2".into()], newest: at("2026-03-03T00:00:00Z") });
        // a clock that is a little ahead is no reason to miss a change
        assert!(i.line(format!("{soon},B-3").as_bytes(), at("2026-03-02T00:00:00Z")));
        assert_eq!((i.ids.len(), i.newest), (2, at(&soon)));
    }

    /// The source decides how large advisories are, not how much memory they
    /// take together.
    #[test]
    fn large_advisories_are_stored_in_small_batches() {
        let of = |versions: usize| {
            let doc = json!({ "id": "D-1", "affected": [
                { "package": { "ecosystem": "PyPI", "name": "b" }, "versions": vec!["1.2.3"; versions] } ] });
            match read_advisory(doc.to_string().as_bytes()) {
                Item::Advisory(a) => *a,
                _ => panic!(),
            }
        };
        let fill = |a: Advisory| {
            let mut b = Batch::default();
            while !b.is_full() {
                b.add(a.clone());
            }
            b.advisories.len()
        };
        assert_eq!(fill(of(10)), BATCH);
        let large = fill(of(200_000)); // 1.6 MB of JSON, over 7 MB of memory
        assert!((2..=5).contains(&large), "{large}");
        let id = "D".repeat(1_000_000);
        assert!(matches!(read_advisory(json!({ "id": id, "withdrawn": "2026-01-01T00:00:00Z" }).to_string().as_bytes()), Item::Unusable));
    }

    #[test]
    fn what_the_database_cannot_store_is_removed() {
        let doc = json!({ "id": "D-1", "summary": "a\u{0}b", "affected": [
            { "package": { "ecosystem": "PyPI", "name": "x".repeat(5000) }, "versions": ["1"] },
            { "package": { "ecosystem": "PyPI", "name": "b\u{0}" }, "versions": ["1"] } ] });
        let Item::Advisory(a) = read_advisory(doc.to_string().as_bytes()) else { panic!() };
        assert_eq!((a.summary.as_str(), a.affected.len(), a.affected[0].name.as_str()), ("ab", 1, "b"));
        assert!(refused(&sqlx::Error::Encode("x".into())) && !refused(&sqlx::Error::PoolTimedOut));
    }

    #[test]
    fn addresses_of_files() {
        let u = file_url("https://mirror.example.net/osv/", "Rocky Linux", "all.zip").unwrap();
        assert_eq!(u.as_str(), "https://mirror.example.net/osv/Rocky%20Linux/all.zip");
        assert!(file_url("ftp://mirror.example.net", "npm", "all.zip").is_err());
    }

    #[test]
    fn advisories_are_reduced_and_withdrawn_ones_recognized() {
        let doc = json!({ "id": "D-1", "details": "ä".repeat(900), "affected": [
            { "package": { "ecosystem": "Debian:12", "name": "a" }, "versions": ["1", "2"],
              "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "3" }] }] },
            { "package": { "ecosystem": "PyPI", "name": "b" }, "versions": ["1"], "ranges": [{ "type": "GIT", "events": [{ "introduced": "0" }] }] } ] });
        let Item::Advisory(a) = read_advisory(doc.to_string().as_bytes()) else { panic!() };
        assert_eq!((a.affected[0].versions.len(), a.affected[1].versions.len(), a.details.chars().count()), (0, 1, 500));
        assert!(matches!(read_advisory(br#"{"id":"D-2","withdrawn":"2026-01-01T00:00:00Z"}"#), Item::Withdrawn(id) if id == "D-2"));
        assert!(matches!(read_advisory(b"{"), Item::Unusable));
    }
}
