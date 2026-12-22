//! Sealed mark of the end of the audit chain.
//!
//! Deleting the newest rows of `audit_log` leaves a shorter chain that is
//! valid in itself. Therefore the server keeps, outside the database in
//! `<data_dir>/audit-chain.tail`, the id, number and hash of a recent last
//! row, authenticated with a key derived from the audit key. [`super::verify`]
//! requires that row to be present at that position.
//!
//! * The mark is written about a second after the chain grew, from committed
//!   rows only. After a crash it is older than the database, never newer, and
//!   older marks stay valid. Rows deleted within that second are the one gap.
//! * A mark that the database does not meet is never overwritten: it is the
//!   evidence. The same happens when the database is restored from a backup;
//!   an administrator then confirms the state with
//!   `ilios-server admin accept-audit-tail` ([`accept`]), which is recorded in
//!   the chain.
//! * A missing mark (first start after an upgrade, or a deleted file) is
//!   created and recorded as `audit.tail_created`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::Notify;

use super::{AuditEntry, AuditKey, HmacSha256, key_for};

/// File in `server.data_dir` holding the mark.
pub const TAIL_FILE: &str = "audit-chain.tail";

/// Rows appended in quick succession share one write of the file.
const COALESCE: Duration = Duration::from_secs(1);
/// A transaction that commits later than [`COALESCE`] is covered by this.
const INTERVAL: Duration = Duration::from_secs(30);

/// Result of comparing the chain with the mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TailState {
    /// The marked row is where it was.
    Ok,
    /// Rows the mark covers are missing: deleted, or an older database was restored.
    Truncated,
    /// The file is damaged or was not written with this server's key.
    InvalidMark,
    /// No mark exists (yet).
    NoMark,
}

impl TailState {
    /// Without a mark nothing contradicts the chain.
    pub fn acceptable(self) -> bool {
        matches!(self, TailState::Ok | TailState::NoMark)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// Id of the last row covered.
    id: i64,
    /// Rows up to and including it.
    entries: i64,
    /// Hash of that row (hex).
    hash: String,
    /// HMAC over the three fields above (hex).
    seal: String,
}

impl Mark {
    fn new(key: &AuditKey, id: i64, entries: i64, hash: &[u8]) -> Mark {
        let mut m = Mark { id, entries, hash: hex::encode(hash), seal: String::new() };
        m.seal = m.compute_seal(key);
        m
    }

    fn compute_seal(&self, key: &AuditKey) -> String {
        // HMAC accepts keys of any length; this cannot fail for a 32-byte key
        let Ok(mut mac) = HmacSha256::new_from_slice(&key.0[..]) else { return String::new() };
        mac.update(format!("ILIOS-AUDIT-TAIL-V1\n{}\n{}\n{}", self.id, self.entries, self.hash).as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

/// The mark as found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Found {
    None,
    Invalid,
    Mark(MarkRef),
}

/// Opaque valid mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MarkRef(Mark);

impl Found {
    /// Whether the row `id`, the `entries`-th of the chain, is the marked one.
    pub(super) fn matches(&self, id: i64, entries: i64, hash: &[u8]) -> bool {
        // An empty chain is marked with id 0, which no row has.
        matches!(self, Found::Mark(m) if m.0.id == id && m.0.entries == entries && m.0.hash == hex::encode(hash))
    }

    pub(super) fn state(&self, met: bool) -> TailState {
        match self {
            Found::None => TailState::NoMark,
            Found::Invalid => TailState::InvalidMark,
            Found::Mark(m) if met || m.0.entries == 0 => TailState::Ok,
            Found::Mark(_) => TailState::Truncated,
        }
    }
}

struct Entry {
    file: PathBuf,
    grew: Arc<Notify>,
    /// Ends the writer of an earlier [`open`] for the same database.
    writer: Option<tokio::task::JoinHandle<()>>,
}

/// Marks by database name, like the audit keys.
static TAILS: LazyLock<Mutex<HashMap<String, Entry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// One writer of mark files at a time in this process.
static WRITING: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

fn file_of(database: &str) -> Option<PathBuf> {
    TAILS.lock().ok()?.get(database).map(|e| e.file.clone())
}

/// Called by [`super::append`]; the transaction may still be open.
pub(super) fn chain_grew(database: &str) {
    if let Ok(t) = TAILS.lock()
        && let Some(e) = t.get(database)
    {
        e.grew.notify_one();
    }
}

pub(super) fn read(database: &str, key: &AuditKey) -> Found {
    file_of(database).map_or(Found::None, |f| read_file(&f, key))
}

fn read_file(file: &Path, key: &AuditKey) -> Found {
    let raw = match std::fs::read(file) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Found::None,
        Err(e) => {
            tracing::error!(path = %file.display(), "cannot read the audit chain mark: {e}");
            return Found::Invalid;
        }
    };
    match serde_json::from_slice::<Mark>(&raw) {
        Ok(m) if crate::crypto::constant_time_eq(m.compute_seal(key).as_bytes(), m.seal.as_bytes()) => Found::Mark(MarkRef(m)),
        _ => Found::Invalid,
    }
}

fn io_error(file: &Path, e: std::io::Error) -> sqlx::Error {
    sqlx::Error::Io(std::io::Error::other(format!("writing {}: {e}", file.display())))
}

async fn database_name(db: &PgPool) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT current_database()").fetch_one(db).await
}

/// Id and hash of the last committed row, and the number of rows after `after`.
async fn head(db: &PgPool, after: i64) -> Result<(i64, i64, Vec<u8>), sqlx::Error> {
    let r = sqlx::query(
        "SELECT (SELECT count(*) FROM audit_log WHERE id > $1) AS n, l.id, l.hash
         FROM (SELECT 1) AS one LEFT JOIN LATERAL (SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1) AS l ON true",
    )
    .bind(after)
    .fetch_one(db)
    .await?;
    Ok((r.try_get("n")?, r.try_get::<Option<i64>, _>("id")?.unwrap_or(0), r.try_get::<Option<Vec<u8>>, _>("hash")?.unwrap_or_default()))
}

/// Compare the database with the mark without walking the chain.
pub async fn check(db: &PgPool) -> Result<TailState, sqlx::Error> {
    let database = database_name(db).await?;
    let found = read(&database, &key_for(&database)?);
    let Found::Mark(MarkRef(m)) = &found else { return Ok(found.state(false)) };
    let row: Option<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM audit_log WHERE id = $1").bind(m.id).fetch_optional(db).await?;
    Ok(found.state(row.is_some_and(|h| hex::encode(h) == m.hash)))
}

/// Move the mark to the current end of the chain. A mark that the database
/// does not meet stays untouched; the returned state says so.
pub async fn advance(db: &PgPool) -> Result<TailState, sqlx::Error> {
    let _one = WRITING.lock().await;
    let database = database_name(db).await?;
    let key = key_for(&database)?;
    let Some(file) = file_of(&database) else { return Ok(TailState::NoMark) };
    let state = check(db).await?;
    let (after, entries) = match (state, read_file(&file, &key)) {
        (TailState::Ok, Found::Mark(MarkRef(m))) => (m.id, m.entries),
        (TailState::NoMark, _) => (0, 0),
        _ => return Ok(state),
    };
    let (new, id, hash) = head(db, after).await?;
    if new > 0 || state == TailState::NoMark {
        write(&file, &Mark::new(&key, id, entries + new, &hash))?;
    }
    Ok(TailState::Ok)
}

fn write(file: &Path, m: &Mark) -> Result<(), sqlx::Error> {
    let text = serde_json::to_vec(m).map_err(|e| sqlx::Error::Encode(e.into()))?;
    crate::fsutil::write_private_file(file, &text).map_err(|e| io_error(file, e))
}

/// Start keeping the mark of the database behind `db` in `data_dir`.
/// `replace` drops an existing mark (the chain was legitimately rewritten).
pub(super) async fn open(db: &PgPool, data_dir: &Path, replace: bool) -> Result<(), sqlx::Error> {
    let database = database_name(db).await?;
    let file = data_dir.join(TAIL_FILE);
    if replace
        && let Err(e) = std::fs::remove_file(&file)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(io_error(&file, e));
    }
    let grew = Arc::new(Notify::new());
    let writer = tokio::spawn(keep(db.clone(), grew.clone()));
    if let Ok(mut t) = TAILS.lock()
        && let Some(old) = t.insert(database, Entry { file, grew, writer: Some(writer) })
        && let Some(w) = old.writer
    {
        w.abort();
    }
    match check(db).await? {
        TailState::NoMark => {
            if head(db, 0).await?.0 > 0 {
                super::record(db, &AuditEntry::new("audit.tail_created").target("audit_log", "tail")).await?;
            }
            advance(db).await?;
        }
        TailState::Ok => {
            advance(db).await?;
        }
        state => tracing::error!(
            ?state,
            "the audit log does not reach the sealed mark of its end: rows were deleted, or an older database was restored. \
             After a restore confirm it with `ilios-server admin accept-audit-tail`"
        ),
    }
    Ok(())
}

async fn keep(db: PgPool, grew: Arc<Notify>) {
    loop {
        if tokio::time::timeout(INTERVAL, grew.notified()).await.is_ok() {
            tokio::time::sleep(COALESCE).await;
        }
        if db.is_closed() {
            return;
        }
        if let Err(e) = advance(&db).await {
            tracing::warn!("cannot move the mark of the audit chain's end: {e}");
        }
    }
}

/// An administrator confirms the present end of the chain (after a restore):
/// records what the old mark said and seals the current state.
pub async fn accept(db: &PgPool, entry: AuditEntry) -> Result<TailState, sqlx::Error> {
    let database = database_name(db).await?;
    let key = key_for(&database)?;
    let before = check(db).await?;
    if before == TailState::Ok {
        return Ok(before);
    }
    let old = match read(&database, &key) {
        Found::Mark(MarkRef(m)) => json!({ "id": m.id, "entries": m.entries }),
        _ => json!(null),
    };
    let (entries, id, _) = head(db, 0).await?;
    super::record(
        db,
        &entry.target("audit_log", "tail").details(json!({
            "state": before, "old_mark": old, "entries": entries, "last_id": id,
            "at": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        })),
    )
    .await?;
    if let Some(f) = file_of(&database) {
        let _one = WRITING.lock().await;
        std::fs::remove_file(&f).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(io_error(&f, e)) })?;
    }
    advance(db).await?;
    Ok(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seal_covers_every_field() {
        let key = AuditKey::from_master(&crate::crypto::MasterKey::generate());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(TAIL_FILE);
        assert_eq!(read_file(&file, &key), Found::None);
        let m = Mark::new(&key, 7, 5, b"abc");
        write(&file, &m).unwrap();
        let found = read_file(&file, &key);
        assert!(found.matches(7, 5, b"abc"));
        assert!(!found.matches(7, 4, b"abc") && !found.matches(7, 5, b"abd") && !found.matches(8, 5, b"abc"));
        assert_eq!((found.state(true), found.state(false)), (TailState::Ok, TailState::Truncated));
        let forged = [Mark { id: 6, ..m.clone() }, Mark { entries: 4, ..m.clone() }, Mark { hash: "00".into(), ..m.clone() }];
        for f in forged {
            write(&file, &f).unwrap();
            assert_eq!(read_file(&file, &key), Found::Invalid);
        }
        write(&file, &m).unwrap();
        let other = AuditKey::from_master(&crate::crypto::MasterKey::generate());
        assert_eq!(read_file(&file, &other), Found::Invalid, "another installation's mark");
        std::fs::write(&file, b"{\"id\":7").unwrap();
        assert_eq!(read_file(&file, &key), Found::Invalid);
        assert!(!TailState::InvalidMark.acceptable() && TailState::NoMark.acceptable());
    }
}
