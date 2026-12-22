//! Keyed, hash-chained audit trail (`audit_log`).
//!
//! `hash = HMAC-SHA256(audit_key, prev_hash || canonical_json(row))` where the
//! canonical JSON covers `ts, actor_type, actor_id, actor_name, action,
//! target_type, target_id, outcome, ip, details` with recursively sorted keys.
//! The audit key is derived from the server master key
//! ([`crate::crypto::MasterKey::derive`] with purpose [`AUDIT_KEY_CONTEXT`])
//! and never stored in the database, so a database writer without the master
//! key cannot recompute a valid chain after changing a row. Appends are
//! serialized with a transaction-scoped PostgreSQL advisory lock, so the chain
//! cannot fork even with several server processes on one database.
//!
//! The key travels with the database, not with every caller: [`install_key`]
//! registers it for the connected database (`current_database()`), and
//! [`append`] / [`verify`] look it up there. Without a registered key they
//! fail; nothing is ever written or verified unkeyed.
//!
//! Releases before the keyed chain used `sha256(prev_hash || canonical_json)`.
//! [`seal_legacy_chain`] converts such a chain once (see its docs); after that,
//! [`verify`] accepts keyed rows only.
//!
//! The chain alone does not show that its newest rows were deleted. A sealed
//! mark of its end lives outside the database (see [`tail`]), and [`verify`]
//! checks it too.
//!
//! Use [`AuditEntry`] + [`append`] (inside an existing transaction, so the
//! audit row commits atomically with the change) or [`record`] (own
//! transaction).

pub mod tail;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

use chrono::{DateTime, SecondsFormat, Utc};
use futures::TryStreamExt;
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use zeroize::Zeroizing;

/// Advisory lock key serializing audit appends ("ILIOSAUD").
const AUDIT_LOCK_KEY: i64 = 0x494C_494F_5341_5544;

/// Purpose label of the audit key derived from the master key.
pub const AUDIT_KEY_CONTEXT: &str = "ILIOS-AUDIT-V1";

/// File in `server.data_dir` recording that this installation's chain is
/// keyed; while it exists the legacy re-seal never runs (see
/// [`seal_legacy_chain`]).
pub const KEYED_MARKER_FILE: &str = "audit-chain.keyed";

/// Rows read and rewritten per round trip during the re-seal.
const RESEAL_PAGE: i64 = 2_000;

type HmacSha256 = Hmac<Sha256>;

/// The audit chain key. Zeroized on drop; `Debug` prints nothing.
#[derive(Clone)]
pub struct AuditKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditKey(<redacted>)")
    }
}

impl AuditKey {
    /// The audit key of this master key.
    pub fn from_master(master: &crate::crypto::MasterKey) -> Self {
        AuditKey(master.derive(AUDIT_KEY_CONTEXT))
    }
}

/// Keys by database name, for [`append`] / [`verify`].
static KEYS: LazyLock<RwLock<HashMap<String, AuditKey>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

fn key_error(msg: String) -> sqlx::Error {
    sqlx::Error::Configuration(msg.into())
}

/// Register `key` for the database `db` is connected to. Registering the same
/// key again is a no-op; a different key for the same database name in one
/// process is refused.
pub async fn install_key(db: &PgPool, key: AuditKey) -> Result<(), sqlx::Error> {
    let name: String = sqlx::query_scalar("SELECT current_database()").fetch_one(db).await?;
    let mut keys = KEYS.write().map_err(|_| key_error("audit key registry poisoned".into()))?;
    if let Some(existing) = keys.get(&name) {
        if crate::crypto::constant_time_eq(&existing.0[..], &key.0[..]) {
            return Ok(());
        }
        return Err(key_error(format!("a different audit key is already loaded for database {name:?} in this process")));
    }
    keys.insert(name, key);
    Ok(())
}

fn key_for(database: &str) -> Result<AuditKey, sqlx::Error> {
    let keys = KEYS.read().map_err(|_| key_error("audit key registry poisoned".into()))?;
    keys.get(database).cloned().ok_or_else(|| key_error(format!("no audit key loaded for database {database:?}")))
}

/// Who performed the action (`audit_log.actor_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    User,
    Agent,
    System,
    Ai,
    ApiToken,
}

impl ActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            ActorType::User => "user",
            ActorType::Agent => "agent",
            ActorType::System => "system",
            ActorType::Ai => "ai",
            ActorType::ApiToken => "api_token",
        }
    }
}

/// `audit_log.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    Failure,
    Denied,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Denied => "denied",
        }
    }
}

/// One audit record to append. Build with [`AuditEntry::new`] or
/// [`crate::auth::AuthContext::audit`].
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub actor_type: ActorType,
    pub actor_id: Option<String>,
    pub actor_name: String,
    /// Dotted action name, e.g. `auth.login`, `user.create`, `agent.revoke`.
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: Outcome,
    pub ip: Option<String>,
    /// Never put secrets here.
    pub details: Value,
}

impl AuditEntry {
    /// A `system` actor entry with outcome `success`.
    pub fn new(action: impl Into<String>) -> Self {
        AuditEntry {
            actor_type: ActorType::System,
            actor_id: None,
            actor_name: "system".into(),
            action: action.into(),
            target_type: None,
            target_id: None,
            outcome: Outcome::Success,
            ip: None,
            details: json!({}),
        }
    }
    pub fn actor(mut self, t: ActorType, id: Option<String>, name: impl Into<String>) -> Self {
        self.actor_type = t;
        self.actor_id = id;
        self.actor_name = name.into();
        self
    }
    pub fn target(mut self, kind: &str, id: impl ToString) -> Self {
        self.target_type = Some(kind.to_string());
        self.target_id = Some(id.to_string());
        self
    }
    pub fn outcome(mut self, o: Outcome) -> Self {
        self.outcome = o;
        self
    }
    pub fn ip(mut self, ip: Option<String>) -> Self {
        self.ip = ip;
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = d;
        self
    }
}

/// Canonical JSON: object keys sorted recursively, no whitespace.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

/// The hashed document of one row.
fn row_document(ts: DateTime<Utc>, e: &RowFields<'_>) -> String {
    canonical_json(&json!({
        "ts": ts.to_rfc3339_opts(SecondsFormat::Micros, true),
        "actor_type": e.actor_type,
        "actor_id": e.actor_id,
        "actor_name": e.actor_name,
        "action": e.action,
        "target_type": e.target_type,
        "target_id": e.target_id,
        "outcome": e.outcome,
        "ip": e.ip,
        "details": e.details,
    }))
}

/// Keyed row hash (current format).
fn row_hash(key: &AuditKey, prev: Option<&[u8]>, ts: DateTime<Utc>, e: &RowFields<'_>) -> Vec<u8> {
    // HMAC accepts keys of any length; this cannot fail for a 32-byte key
    let Ok(mut mac) = HmacSha256::new_from_slice(&key.0[..]) else { return Vec::new() };
    if let Some(p) = prev {
        mac.update(p);
    }
    mac.update(row_document(ts, e).as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Unkeyed row hash of releases before the keyed chain; only used to check
/// a legacy chain before [`seal_legacy_chain`] re-seals it.
fn legacy_row_hash(prev: Option<&[u8]>, ts: DateTime<Utc>, e: &RowFields<'_>) -> Vec<u8> {
    let mut h = Sha256::new();
    if let Some(p) = prev {
        h.update(p);
    }
    h.update(row_document(ts, e).as_bytes());
    h.finalize().to_vec()
}

struct RowFields<'a> {
    actor_type: &'a str,
    actor_id: Option<&'a str>,
    actor_name: &'a str,
    action: &'a str,
    target_type: Option<&'a str>,
    target_id: Option<&'a str>,
    outcome: &'a str,
    ip: Option<&'a str>,
    details: &'a Value,
}

const ROW_COLUMNS: &str = "id, ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details, prev_hash, hash";

/// One stored row.
struct StoredRow {
    id: i64,
    ts: DateTime<Utc>,
    actor_type: String,
    actor_id: Option<String>,
    actor_name: String,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    outcome: String,
    ip: Option<String>,
    details: Value,
    prev_hash: Option<Vec<u8>>,
    hash: Vec<u8>,
}

impl StoredRow {
    fn from_row(r: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(StoredRow {
            id: r.try_get("id")?,
            ts: r.try_get("ts")?,
            actor_type: r.try_get("actor_type")?,
            actor_id: r.try_get("actor_id")?,
            actor_name: r.try_get("actor_name")?,
            action: r.try_get("action")?,
            target_type: r.try_get("target_type")?,
            target_id: r.try_get("target_id")?,
            outcome: r.try_get("outcome")?,
            ip: r.try_get("ip")?,
            details: r.try_get("details")?,
            prev_hash: r.try_get("prev_hash")?,
            hash: r.try_get("hash")?,
        })
    }

    fn fields(&self) -> RowFields<'_> {
        RowFields {
            actor_type: &self.actor_type,
            actor_id: self.actor_id.as_deref(),
            actor_name: &self.actor_name,
            action: &self.action,
            target_type: self.target_type.as_deref(),
            target_id: self.target_id.as_deref(),
            outcome: &self.outcome,
            ip: self.ip.as_deref(),
            details: &self.details,
        }
    }
}

/// Append `e` inside the caller's transaction (commits with it). Returns the
/// new row id.
pub async fn append(conn: &mut PgConnection, e: &AuditEntry) -> Result<i64, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(AUDIT_LOCK_KEY).execute(&mut *conn).await?;
    let head = sqlx::query("SELECT current_database() AS db, (SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1) AS prev")
        .fetch_one(&mut *conn)
        .await?;
    let database: String = head.try_get("db")?;
    let key = key_for(&database)?;
    let prev: Option<Vec<u8>> = head.try_get("prev")?;
    // PostgreSQL stores microseconds; truncate so the hash input round-trips.
    let now = Utc::now();
    let ts = DateTime::<Utc>::from_timestamp_micros(now.timestamp_micros()).unwrap_or(now);
    let fields = RowFields {
        actor_type: e.actor_type.as_str(),
        actor_id: e.actor_id.as_deref(),
        actor_name: &e.actor_name,
        action: &e.action,
        target_type: e.target_type.as_deref(),
        target_id: e.target_id.as_deref(),
        outcome: e.outcome.as_str(),
        ip: e.ip.as_deref(),
        details: &e.details,
    };
    let hash = row_hash(&key, prev.as_deref(), ts, &fields);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_log (ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
    )
    .bind(ts)
    .bind(fields.actor_type)
    .bind(fields.actor_id)
    .bind(fields.actor_name)
    .bind(fields.action)
    .bind(fields.target_type)
    .bind(fields.target_id)
    .bind(fields.outcome)
    .bind(fields.ip)
    .bind(fields.details)
    .bind(prev)
    .bind(hash)
    .fetch_one(&mut *conn)
    .await?;
    tail::chain_grew(&database);
    Ok(id)
}

/// Append `e` in its own transaction.
pub async fn record(db: &PgPool, e: &AuditEntry) -> Result<i64, sqlx::Error> {
    let mut tx = db.begin().await?;
    let id = append(&mut tx, e).await?;
    tx.commit().await?;
    Ok(id)
}

/// Append and only log on failure (for paths where the audit write must not
/// change the response, e.g. failed logins).
pub async fn record_best_effort(db: &PgPool, e: &AuditEntry) {
    if let Err(err) = record(db, e).await {
        tracing::error!(action = %e.action, "audit write failed: {err}");
    }
}

/// Result of [`verify`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VerifyResult {
    pub ok: bool,
    pub entries: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_broken_id: Option<i64>,
    /// Whether the end of the chain is where the sealed mark says.
    pub tail: tail::TailState,
}

/// Walk the whole chain and recompute every keyed hash. Unkeyed (legacy) rows
/// count as broken. `ok` also needs the sealed mark of the chain's end to be
/// met: rows deleted from the end leave a chain that is valid in itself.
pub async fn verify(db: &PgPool) -> Result<VerifyResult, sqlx::Error> {
    let database: String = sqlx::query_scalar("SELECT current_database()").fetch_one(db).await?;
    let key = key_for(&database)?;
    // read before the rows: everything the mark covers is then in the result
    let mark = tail::read(&database, &key);
    let mut mark_met = false;
    let sql = format!("SELECT {ROW_COLUMNS} FROM audit_log ORDER BY id");
    let mut rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch(db);
    let mut prev: Option<Vec<u8>> = None;
    let mut entries = 0i64;
    let mut first_broken: Option<i64> = None;
    while let Some(r) = rows.try_next().await? {
        entries += 1;
        let row = StoredRow::from_row(&r)?;
        mark_met |= mark.matches(row.id, entries, &row.hash);
        if first_broken.is_some() {
            continue;
        }
        let expected = row_hash(&key, prev.as_deref(), row.ts, &row.fields());
        if row.prev_hash != prev || !crate::crypto::constant_time_eq(&expected, &row.hash) {
            first_broken = Some(row.id);
        }
        prev = Some(row.hash);
    }
    let tail = mark.state(mark_met);
    Ok(VerifyResult { ok: first_broken.is_none() && tail.acceptable(), entries, first_broken_id: first_broken, tail })
}

/// What [`seal_legacy_chain`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealOutcome {
    /// The marker file exists: the chain is keyed, nothing was read.
    AlreadyKeyed,
    /// No marker file, but the table is empty or already holds rows with a
    /// valid keyed hash (another server process or an interrupted start
    /// converted it); the marker file was written.
    MarkerWritten,
    /// The legacy chain was re-sealed in one transaction and
    /// `audit.chain_rekeyed` appended.
    Resealed { rows: i64, legacy_verified: bool, legacy_first_broken_id: Option<i64> },
}

async fn read_page(conn: &mut PgConnection, after: i64) -> Result<Vec<StoredRow>, sqlx::Error> {
    let sql = format!("SELECT {ROW_COLUMNS} FROM audit_log WHERE id > $1 ORDER BY id LIMIT $2");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(after).bind(RESEAL_PAGE).fetch_all(&mut *conn).await?;
    rows.iter().map(StoredRow::from_row).collect()
}

fn write_marker(data_dir: &Path) {
    let path = data_dir.join(KEYED_MARKER_FILE);
    let text = format!(
        "The audit chain of this installation is keyed (HMAC, {AUDIT_KEY_CONTEXT}) since {}.\n\
         While this file exists the server never re-seals a legacy chain. Do not delete it.\n",
        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    if let Err(e) = crate::fsutil::write_private_file(&path, text.as_bytes()) {
        // harmless: the next start finds the keyed rows and writes it then
        tracing::warn!(path = %path.display(), "cannot write the audit chain marker: {e}");
    }
}

/// One-time conversion of a legacy (unkeyed) chain; run at every start before
/// anything is appended, after [`install_key`].
///
/// * `<data_dir>/audit-chain.keyed` exists → the chain is keyed; return.
///   Nothing in the database can make a server with this file re-seal.
/// * Otherwise, under the append lock in one transaction: an empty table, or
///   any row whose hash is a valid keyed hash, means the chain is keyed
///   already (a keyed row cannot be produced without the key) → write the
///   marker and return.
/// * Otherwise every row is legacy: verify the legacy chain, rewrite
///   `prev_hash` / `hash` of every row with the keyed function, append
///   `audit.chain_rekeyed` (`details: {resealed_rows, legacy_chain_verified,
///   legacy_first_broken_id}`), commit, then write the marker. A crash before
///   the commit leaves the legacy chain untouched; a crash after it is
///   finished by the keyed-row rule on the next start.
///
/// Afterwards the sealed mark of the chain's end is opened ([`tail::open`]).
pub async fn seal_legacy_chain(db: &PgPool, data_dir: &Path) -> Result<SealOutcome, sqlx::Error> {
    let outcome = convert_legacy_chain(db, data_dir).await?;
    // a re-seal gave every row a new hash, so an older mark means nothing
    tail::open(db, data_dir, matches!(outcome, SealOutcome::Resealed { .. })).await?;
    Ok(outcome)
}

async fn convert_legacy_chain(db: &PgPool, data_dir: &Path) -> Result<SealOutcome, sqlx::Error> {
    if data_dir.join(KEYED_MARKER_FILE).exists() {
        return Ok(SealOutcome::AlreadyKeyed);
    }
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(AUDIT_LOCK_KEY).execute(&mut *tx).await?;
    let database: String = sqlx::query_scalar("SELECT current_database()").fetch_one(&mut *tx).await?;
    let key = key_for(&database)?;

    // pass 1: is any row keyed? does the legacy chain verify?
    let (mut rows, mut keyed_rows, mut last) = (0i64, 0i64, 0i64);
    let mut prev: Option<Vec<u8>> = None;
    let mut first_broken: Option<i64> = None;
    loop {
        let page = read_page(&mut tx, last).await?;
        let Some(tail) = page.last() else { break };
        last = tail.id;
        for row in &page {
            rows += 1;
            let f = row.fields();
            if crate::crypto::constant_time_eq(&row_hash(&key, row.prev_hash.as_deref(), row.ts, &f), &row.hash) {
                keyed_rows += 1;
            }
            if first_broken.is_none() {
                let expected = legacy_row_hash(prev.as_deref(), row.ts, &f);
                if row.prev_hash != prev || !crate::crypto::constant_time_eq(&expected, &row.hash) {
                    first_broken = Some(row.id);
                }
            }
            prev = Some(row.hash.clone());
        }
    }
    if rows == 0 || keyed_rows > 0 {
        tx.commit().await?;
        write_marker(data_dir);
        if keyed_rows > 0 && keyed_rows < rows {
            tracing::warn!(rows, keyed_rows, "audit chain contains unkeyed rows; GET /audit/verify reports the first one");
        }
        return Ok(SealOutcome::MarkerWritten);
    }

    // pass 2: re-seal every row
    tracing::info!(rows, legacy_verified = first_broken.is_none(), "re-sealing the legacy audit chain with the audit key");
    let mut prev: Option<Vec<u8>> = None;
    let mut last = 0i64;
    loop {
        let page = read_page(&mut tx, last).await?;
        let Some(tail) = page.last() else { break };
        last = tail.id;
        let (mut ids, mut prevs, mut hashes) =
            (Vec::with_capacity(page.len()), Vec::with_capacity(page.len()), Vec::with_capacity(page.len()));
        for row in &page {
            let h = row_hash(&key, prev.as_deref(), row.ts, &row.fields());
            ids.push(row.id);
            prevs.push(prev.clone());
            hashes.push(h.clone());
            prev = Some(h);
        }
        sqlx::query(
            "UPDATE audit_log a SET prev_hash = u.p, hash = u.h
             FROM UNNEST($1::bigint[], $2::bytea[], $3::bytea[]) AS u(id, p, h) WHERE a.id = u.id",
        )
        .bind(&ids)
        .bind(&prevs)
        .bind(&hashes)
        .execute(&mut *tx)
        .await?;
    }
    let legacy_verified = first_broken.is_none();
    append(
        &mut tx,
        &AuditEntry::new("audit.chain_rekeyed")
            .target("audit_log", "chain")
            .outcome(if legacy_verified { Outcome::Success } else { Outcome::Failure })
            .details(json!({
                "resealed_rows": rows,
                "legacy_chain_verified": legacy_verified,
                "legacy_first_broken_id": first_broken,
                "key_context": AUDIT_KEY_CONTEXT,
            })),
    )
    .await?;
    tx.commit().await?;
    write_marker(data_dir);
    if legacy_verified {
        tracing::info!(rows, "audit chain re-sealed; the legacy chain verified before the re-seal");
    } else {
        tracing::warn!(rows, first_broken_id = first_broken, "audit chain re-sealed; the legacy chain did NOT verify before the re-seal");
    }
    Ok(SealOutcome::Resealed { rows, legacy_verified, legacy_first_broken_id: first_broken })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_keys_recursively() {
        let v = json!({"b": 1, "a": {"d": [ {"z": 1, "y": 2} ], "c": null}, "s": "x\"y"});
        assert_eq!(canonical_json(&v), r#"{"a":{"c":null,"d":[{"y":2,"z":1}]},"b":1,"s":"x\"y"}"#);
    }

    #[test]
    fn hash_depends_on_prev_content_and_key() {
        let d = json!({"k": "v"});
        let f = RowFields {
            actor_type: "user",
            actor_id: Some("1"),
            actor_name: "a",
            action: "x",
            target_type: None,
            target_id: None,
            outcome: "success",
            ip: None,
            details: &d,
        };
        let ts = Utc::now();
        let key = AuditKey::from_master(&crate::crypto::MasterKey::generate());
        let h1 = row_hash(&key, None, ts, &f);
        let h2 = row_hash(&key, Some(&h1), ts, &f);
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 32);
        assert_eq!(h1, row_hash(&key, None, ts, &f));
        let other = AuditKey::from_master(&crate::crypto::MasterKey::generate());
        assert_ne!(h1, row_hash(&other, None, ts, &f), "another key gives another chain");
        assert_ne!(h1, legacy_row_hash(None, ts, &f), "keyed and plain SHA-256 differ");
        assert_eq!(format!("{key:?}"), "AuditKey(<redacted>)");
    }
}
