//! Hash-chained audit trail (`audit_log`).
//!
//! `hash = sha256(prev_hash || canonical_json(row))` where the canonical JSON
//! covers `ts, actor_type, actor_id, actor_name, action, target_type,
//! target_id, outcome, ip, details` with recursively sorted keys. Appends are
//! serialized with a transaction-scoped PostgreSQL advisory lock, so the chain
//! cannot fork even with several server processes on one database.
//!
//! Use [`AuditEntry`] + [`append`] (inside an existing transaction, so the
//! audit row commits atomically with the change) or [`record`] (own
//! transaction).

use chrono::{DateTime, SecondsFormat, Utc};
use futures::TryStreamExt;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};

/// Advisory lock key serializing audit appends ("ILIOSAUD").
const AUDIT_LOCK_KEY: i64 = 0x494C_494F_5341_5544;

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

fn row_hash(prev: Option<&[u8]>, ts: DateTime<Utc>, e: &RowFields<'_>) -> Vec<u8> {
    let doc = json!({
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
    });
    let mut h = Sha256::new();
    if let Some(p) = prev {
        h.update(p);
    }
    h.update(canonical_json(&doc).as_bytes());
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

/// Append `e` inside the caller's transaction (commits with it). Returns the
/// new row id.
pub async fn append(conn: &mut PgConnection, e: &AuditEntry) -> Result<i64, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(AUDIT_LOCK_KEY).execute(&mut *conn).await?;
    let prev: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetch_optional(&mut *conn).await?;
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
    let hash = row_hash(prev.as_deref(), ts, &fields);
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
}

/// Walk the whole chain and recompute every hash.
pub async fn verify(db: &PgPool) -> Result<VerifyResult, sqlx::Error> {
    let mut rows = sqlx::query(
        "SELECT id, ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details, prev_hash, hash
         FROM audit_log ORDER BY id",
    )
    .fetch(db);
    let mut prev: Option<Vec<u8>> = None;
    let mut entries = 0i64;
    let mut first_broken: Option<i64> = None;
    while let Some(r) = rows.try_next().await? {
        entries += 1;
        if first_broken.is_some() {
            continue;
        }
        let id: i64 = r.try_get("id")?;
        let ts: DateTime<Utc> = r.try_get("ts")?;
        let actor_type: String = r.try_get("actor_type")?;
        let actor_id: Option<String> = r.try_get("actor_id")?;
        let actor_name: String = r.try_get("actor_name")?;
        let action: String = r.try_get("action")?;
        let target_type: Option<String> = r.try_get("target_type")?;
        let target_id: Option<String> = r.try_get("target_id")?;
        let outcome: String = r.try_get("outcome")?;
        let ip: Option<String> = r.try_get("ip")?;
        let details: Value = r.try_get("details")?;
        let prev_hash: Option<Vec<u8>> = r.try_get("prev_hash")?;
        let hash: Vec<u8> = r.try_get("hash")?;
        let fields = RowFields {
            actor_type: &actor_type,
            actor_id: actor_id.as_deref(),
            actor_name: &actor_name,
            action: &action,
            target_type: target_type.as_deref(),
            target_id: target_id.as_deref(),
            outcome: &outcome,
            ip: ip.as_deref(),
            details: &details,
        };
        let expected = row_hash(prev.as_deref(), ts, &fields);
        if prev_hash != prev || !crate::crypto::constant_time_eq(&expected, &hash) {
            first_broken = Some(id);
        }
        prev = Some(hash);
    }
    Ok(VerifyResult { ok: first_broken.is_none(), entries, first_broken_id: first_broken })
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
    fn hash_depends_on_prev_and_content() {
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
        let h1 = row_hash(None, ts, &f);
        let h2 = row_hash(Some(&h1), ts, &f);
        assert_ne!(h1, h2);
        assert_eq!(h1, row_hash(None, ts, &f));
    }
}
