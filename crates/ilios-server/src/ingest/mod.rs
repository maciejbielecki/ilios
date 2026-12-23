//! Event ingestion (ARCHITECTURE.md §6 "Event-to-incident pipeline", steps 2–3).
//!
//! Per event: size cap, JSON must parse as `ilios_core::Event`, envelope id
//! must equal the event id, timestamp sanity (far-future timestamps are
//! clamped and tagged), identity stamped from the agent record. One
//! transaction per batch; bulk inserts with `ON CONFLICT DO NOTHING`, so
//! retries are acknowledged as duplicates. `metric` events go to
//! `metric_samples` only (deduplicated through `metric_event_ids`),
//! `inventory/software_inventory` events upsert `software_inventory` and are
//! stored as a summary event. The same transaction notes the stored events in
//! `detection_queue`, so an acknowledged event is evaluated even when the
//! server stops right after the commit. After commit the new events are
//! published on the bus and handed to the pipeline channel.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::{Event, EventCategory, Severity};
use serde_json::Value;
use sqlx::{PgConnection, QueryBuilder};
use uuid::Uuid;

use crate::agents::registry::AgentIdentity;
use crate::bus::DomainEvent;
use crate::state::AppState;

/// A committed batch handed to the detection pipeline.
#[derive(Debug, Clone, Default)]
pub struct IngestedBatch {
    pub agent_id: Uuid,
    pub system_id: Uuid,
    /// Newly stored events (duplicates excluded), identity stamped.
    pub events: Vec<Event>,
    /// Row of `detection_queue` that stands for this batch until it has been
    /// evaluated. `None`: metric events only (no rule looks at them).
    pub queue_id: Option<i64>,
    /// Size of the events as received (JSON), for the memory budget.
    pub bytes: usize,
}

/// Tag added to events whose timestamp was clamped.
pub const TAG_TS_CLAMPED: &str = "ilios:ts_clamped";
/// Field holding the original timestamp of a clamped event.
pub const FIELD_ORIGINAL_TS: &str = "ilios_original_ts";

/// Outcome of one batch.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    pub accepted: u32,
    pub duplicates: u32,
    /// `(envelope id, reason)` of permanently invalid events.
    pub rejected: Vec<(String, String)>,
}

/// Limits applied during validation.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_event_bytes: usize,
    pub max_future_skew_secs: i64,
    pub retention_days: i64,
}

impl Limits {
    pub fn from_state(state: &AppState) -> Self {
        Limits {
            max_event_bytes: state.settings.get_i64("ingest.max_event_bytes").max(1024) as usize,
            max_future_skew_secs: state.settings.get_i64("ingest.max_future_skew_secs").max(0),
            retention_days: state.settings.get_i64("retention.events_days").max(1),
        }
    }
}

/// A validated event; `clamped` = timestamp was rewritten.
#[derive(Debug, Clone)]
pub struct Validated {
    pub event: Event,
    pub clamped: bool,
    /// Size of the JSON received.
    pub bytes: usize,
}

fn sanitize_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            if s.contains('\0') {
                *s = s.replace('\0', "\u{FFFD}");
            }
        }
        Value::Array(a) => a.iter_mut().for_each(sanitize_value),
        Value::Object(o) => {
            let bad: Vec<String> = o.keys().filter(|k| k.contains('\0')).cloned().collect();
            for k in bad {
                if let Some(x) = o.remove(&k) {
                    o.insert(k.replace('\0', "\u{FFFD}"), x);
                }
            }
            o.values_mut().for_each(sanitize_value);
        }
        _ => {}
    }
}

fn valid_ident(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
}

/// Validate one envelope and stamp identity. `Err(reason)` = permanently invalid.
pub fn validate_one(
    envelope_id: &str,
    json: &[u8],
    agent: &AgentIdentity,
    limits: &Limits,
    now: DateTime<Utc>,
) -> Result<Validated, String> {
    if json.len() > limits.max_event_bytes {
        return Err(format!("event too large ({} bytes, limit {})", json.len(), limits.max_event_bytes));
    }
    let env_id: Uuid = envelope_id.trim().parse().map_err(|_| "envelope id is not a UUID".to_string())?;
    let mut raw: Value = serde_json::from_slice(json).map_err(|e| format!("invalid JSON: {e}"))?;
    sanitize_value(&mut raw);
    let mut ev: Event = serde_json::from_value(raw).map_err(|e| format!("not a valid ilios Event: {e}"))?;
    if ev.id != env_id {
        return Err("envelope id does not match event id".into());
    }
    if ev.id.is_nil() {
        return Err("event id must not be nil".into());
    }
    if !valid_ident(&ev.module, 96) {
        return Err("invalid module id".into());
    }
    if !valid_ident(&ev.action, 64) {
        return Err("invalid action (lowercase snake_case, at most 64 characters)".into());
    }
    if ev.category == EventCategory::Metric {
        if ev.metrics.is_empty() {
            return Err("metric event without metrics".into());
        }
        if ev.metrics.len() > 1000 {
            return Err("too many metric samples in one event (max 1000)".into());
        }
        for m in &ev.metrics {
            if !m.value.is_finite() {
                return Err(format!("metric {} has a non-finite value", m.name));
            }
            if m.name.is_empty() || m.name.len() > 128 {
                return Err("invalid metric name".into());
            }
        }
    }
    let min_ts = now - chrono::Duration::days(limits.retention_days);
    if ev.ts < min_ts {
        return Err(format!("timestamp {} is older than the retention window", ev.ts.to_rfc3339()));
    }
    let mut clamped = false;
    if ev.ts > now + chrono::Duration::seconds(limits.max_future_skew_secs) {
        ev.fields.insert(FIELD_ORIGINAL_TS.into(), Value::String(ev.ts.to_rfc3339()));
        if !ev.tags.iter().any(|t| t == TAG_TS_CLAMPED) {
            ev.tags.push(TAG_TS_CLAMPED.into());
        }
        ev.ts = now;
        clamped = true;
    }
    // identity from the verified agent record, never from the wire
    ev.agent_id = Some(agent.agent_id);
    ev.system_id = Some(agent.system_id);
    ev.os = agent.os;
    if !agent.hostname.is_empty() {
        ev.host = agent.hostname.clone();
    }
    Ok(Validated { event: ev, clamped, bytes: json.len() })
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).collect() }
}

struct Row<'a> {
    ev: &'a Event,
    data: Value,
}

/// Indexed `events` columns projected from an event (truncated to the column sizes).
struct Projections {
    actor_user: Option<String>,
    process_name: Option<String>,
    process_pid: Option<i32>,
    /// Searched by `GET /events?q=` (migration 0012).
    process_cmdline: Option<String>,
    file_path: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    dst_port: Option<i32>,
}

/// Characters of a command line kept in `events.process_cmdline`; the whole
/// text stays in `data`.
const CMDLINE_COLUMN_CHARS: usize = 8192;

fn projections(ev: &Event) -> Projections {
    let actor_user = ev
        .actor
        .as_ref()
        .and_then(|a| a.user.clone())
        .or_else(|| ev.auth.as_ref().and_then(|a| a.user.clone()))
        .or_else(|| ev.process.as_ref().and_then(|p| p.user.clone()));
    let process_name = ev.process.as_ref().and_then(|p| p.name.clone());
    let process_pid = ev.process.as_ref().and_then(|p| p.pid).map(|p| p.min(i32::MAX as u32) as i32);
    let process_cmdline = ev.process.as_ref().and_then(|p| p.cmdline.clone()).filter(|c| !c.is_empty());
    let file_path = ev.file.as_ref().map(|f| f.path.clone()).filter(|p| !p.is_empty());
    let src_ip = ev.network.as_ref().and_then(|n| n.src_ip.clone()).or_else(|| ev.auth.as_ref().and_then(|a| a.src_ip.clone()));
    let dst_ip = ev.network.as_ref().and_then(|n| n.dst_ip.clone());
    let dst_port = ev.network.as_ref().and_then(|n| n.dst_port).map(i32::from);
    Projections {
        actor_user: actor_user.map(|s| truncate(&s, 256)),
        process_name: process_name.map(|s| truncate(&s, 256)),
        process_pid,
        process_cmdline: process_cmdline.map(|s| truncate(&s, CMDLINE_COLUMN_CHARS)),
        file_path: file_path.map(|s| truncate(&s, 4096)),
        src_ip: src_ip.map(|s| truncate(&s, 64)),
        dst_ip: dst_ip.map(|s| truncate(&s, 64)),
        dst_port,
    }
}

/// Package entries of a software inventory event.
fn packages(ev: &Event) -> Vec<(String, String, String, String, String)> {
    let Some(Value::Array(list)) = ev.fields.get("packages") else { return vec![] };
    let s = |v: &Value, k: &str, max: usize| v.get(k).and_then(Value::as_str).map(|x| truncate(x.trim(), max)).unwrap_or_default();
    list.iter()
        .filter_map(|p| {
            let name = s(p, "name", 256);
            if name.is_empty() {
                return None;
            }
            Some((name, s(p, "version", 128), s(p, "vendor", 256), s(p, "source", 64), s(p, "arch", 32)))
        })
        .take(50_000)
        .collect()
}

fn is_software_inventory(ev: &Event) -> bool {
    ev.category == EventCategory::Inventory && ev.action == "software_inventory"
}

async fn insert_events(conn: &mut PgConnection, rows: &[Row<'_>]) -> Result<HashSet<Uuid>, sqlx::Error> {
    let mut inserted = HashSet::new();
    for chunk in rows.chunks(1000) {
        let mut qb: QueryBuilder<sqlx::Postgres> = QueryBuilder::new(
            "INSERT INTO events (id, ts, agent_id, system_id, os, host, module, category, action, outcome, severity, message,
             actor_user, process_name, process_pid, process_cmdline, file_path, src_ip, dst_ip, dst_port, data) ",
        );
        qb.push_values(chunk, |mut b, r| {
            let ev = r.ev;
            let Projections { actor_user, process_name, process_pid, process_cmdline, file_path, src_ip, dst_ip, dst_port } =
                projections(ev);
            b.push_bind(ev.id)
                .push_bind(ev.ts)
                .push_bind(ev.agent_id)
                .push_bind(ev.system_id)
                .push_bind(ev.os.as_str())
                .push_bind(truncate(&ev.host, 255))
                .push_bind(ev.module.clone())
                .push_bind(ev.category.as_str())
                .push_bind(ev.action.clone())
                .push_bind(ev.outcome.as_str())
                .push_bind(ev.severity.as_i16())
                .push_bind(truncate(&ev.message, 2048))
                .push_bind(actor_user)
                .push_bind(process_name)
                .push_bind(process_pid)
                .push_bind(process_cmdline)
                .push_bind(file_path)
                .push_bind(src_ip)
                .push_bind(dst_ip)
                .push_bind(dst_port)
                .push_bind(r.data.clone());
        });
        qb.push(" ON CONFLICT DO NOTHING RETURNING id");
        let ids: Vec<Uuid> = qb.build_query_scalar().fetch_all(&mut *conn).await?;
        inserted.extend(ids);
    }
    Ok(inserted)
}

/// Note stored events for the detection pipeline. Returns the queue row.
async fn enqueue_detection(conn: &mut PgConnection, agent: &AgentIdentity, events: &[Event]) -> Result<Option<i64>, sqlx::Error> {
    let evaluated = || events.iter().filter(|e| e.category != EventCategory::Metric);
    let (Some(from), Some(to)) = (evaluated().map(|e| e.ts).min(), evaluated().map(|e| e.ts).max()) else { return Ok(None) };
    let ids: Vec<Uuid> = evaluated().map(|e| e.id).collect();
    sqlx::query_scalar(
        "INSERT INTO detection_queue (agent_id, system_id, event_ids, event_count, from_ts, to_ts) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(agent.agent_id)
    .bind(agent.system_id)
    .bind(&ids)
    .bind(ids.len() as i32)
    .bind(from)
    .bind(to)
    .fetch_one(conn)
    .await
    .map(Some)
}

/// Store one validated batch. Must run inside a transaction.
async fn store(
    conn: &mut PgConnection,
    agent: &AgentIdentity,
    events: &[Validated],
    retention_days: i64,
) -> Result<Vec<Event>, sqlx::Error> {
    let (metrics, others): (Vec<&Validated>, Vec<&Validated>) = events.iter().partition(|v| v.event.category == EventCategory::Metric);
    let mut stored: Vec<Event> = Vec::new();

    // clamped events got a new ts, so (id, ts) cannot detect their retries:
    // check by id across the retention window first.
    let clamped_ids: Vec<Uuid> = others.iter().filter(|v| v.clamped).map(|v| v.event.id).collect();
    let mut known: HashSet<Uuid> = HashSet::new();
    if !clamped_ids.is_empty() {
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM events WHERE id = ANY($1) AND ts >= now() - make_interval(days => $2)")
            .bind(&clamped_ids)
            .bind(retention_days as i32 + 1)
            .fetch_all(&mut *conn)
            .await?;
        known.extend(ids);
    }

    let mut rows: Vec<Row<'_>> = Vec::with_capacity(others.len());
    for v in others.iter().filter(|v| !known.contains(&v.event.id)) {
        let mut ev_for_data = v.event.clone();
        if is_software_inventory(&ev_for_data) {
            let n = packages(&ev_for_data).len();
            ev_for_data.fields.remove("packages");
            ev_for_data.fields.insert("package_count".into(), Value::from(n));
        }
        let data = serde_json::to_value(&ev_for_data).unwrap_or(Value::Null);
        rows.push(Row { ev: &v.event, data });
    }
    let inserted = insert_events(conn, &rows).await?;
    for v in &others {
        if inserted.contains(&v.event.id) {
            if is_software_inventory(&v.event) {
                upsert_packages(conn, agent.agent_id, &packages(&v.event)).await?;
            }
            stored.push(v.event.clone());
        }
    }

    // metrics: dedup by event id, then samples
    if !metrics.is_empty() {
        let mut new_ids: HashSet<Uuid> = HashSet::new();
        for chunk in metrics.chunks(5000) {
            let mut qb: QueryBuilder<sqlx::Postgres> = QueryBuilder::new("INSERT INTO metric_event_ids (event_id, ts) ");
            qb.push_values(chunk, |mut b, v| {
                b.push_bind(v.event.id).push_bind(v.event.ts);
            });
            qb.push(" ON CONFLICT DO NOTHING RETURNING event_id");
            let ids: Vec<Uuid> = qb.build_query_scalar().fetch_all(&mut *conn).await?;
            new_ids.extend(ids);
        }
        let samples: Vec<(DateTime<Utc>, &str, Value, f64)> = metrics
            .iter()
            .filter(|v| new_ids.contains(&v.event.id))
            .flat_map(|v| {
                v.event
                    .metrics
                    .iter()
                    .map(move |m| (v.event.ts, m.name.as_str(), serde_json::to_value(&m.labels).unwrap_or(Value::Null), m.value))
            })
            .collect();
        for chunk in samples.chunks(5000) {
            let mut qb: QueryBuilder<sqlx::Postgres> =
                QueryBuilder::new("INSERT INTO metric_samples (ts, agent_id, system_id, name, labels, value) ");
            qb.push_values(chunk, |mut b, (ts, name, labels, value)| {
                b.push_bind(*ts)
                    .push_bind(agent.agent_id)
                    .push_bind(agent.system_id)
                    .push_bind(name.to_string())
                    .push_bind(labels.clone())
                    .push_bind(*value);
            });
            qb.build().execute(&mut *conn).await?;
        }
        for v in &metrics {
            if new_ids.contains(&v.event.id) {
                stored.push(v.event.clone());
            }
        }
    }

    if !stored.is_empty() {
        let latest = stored.iter().map(|e| e.ts).max();
        sqlx::query("UPDATE agents SET last_event_at = GREATEST(COALESCE(last_event_at, $2), $2), last_seen_at = now() WHERE id = $1")
            .bind(agent.agent_id)
            .bind(latest)
            .execute(&mut *conn)
            .await?;
    }
    Ok(stored)
}

async fn upsert_packages(
    conn: &mut PgConnection,
    agent_id: Uuid,
    pkgs: &[(String, String, String, String, String)],
) -> Result<(), sqlx::Error> {
    // de-duplicate on the primary key inside one statement
    let mut seen = HashSet::new();
    let unique: Vec<_> = pkgs.iter().filter(|p| seen.insert((p.0.clone(), p.1.clone(), p.3.clone()))).collect();
    for chunk in unique.chunks(5000) {
        let mut qb: QueryBuilder<sqlx::Postgres> =
            QueryBuilder::new("INSERT INTO software_inventory (agent_id, name, version, vendor, source, arch) ");
        qb.push_values(chunk, |mut b, p| {
            b.push_bind(agent_id)
                .push_bind(p.0.clone())
                .push_bind(p.1.clone())
                .push_bind(p.2.clone())
                .push_bind(p.3.clone())
                .push_bind(p.4.clone());
        });
        qb.push(
            " ON CONFLICT (agent_id, name, version, source) DO UPDATE SET last_seen = now(), vendor = EXCLUDED.vendor, arch = EXCLUDED.arch",
        );
        qb.build().execute(&mut *conn).await?;
    }
    Ok(())
}

/// Ingest a batch of `(envelope id, event json)` from `agent`.
pub async fn ingest(state: &AppState, agent: &AgentIdentity, envelopes: Vec<(String, Vec<u8>)>) -> Result<IngestOutcome, sqlx::Error> {
    let limits = Limits::from_state(state);
    let now = Utc::now();
    let mut out = IngestOutcome::default();
    let mut valid: Vec<Validated> = Vec::with_capacity(envelopes.len());
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut in_batch_dups = 0u32;
    for (id, json) in envelopes {
        match validate_one(&id, &json, agent, &limits, now) {
            Ok(v) => {
                if seen.insert(v.event.id) {
                    valid.push(v);
                } else {
                    in_batch_dups += 1;
                }
            }
            Err(reason) => {
                tracing::debug!(agent_id = %agent.agent_id, event_id = %id, "rejected event: {reason}");
                out.rejected.push((truncate(&id, 64), reason));
            }
        }
    }
    let (stored, queue_id, remediations) = if valid.is_empty() {
        (Vec::new(), None, Vec::new())
    } else {
        let mut tx = state.db_work.begin().await?;
        let stored = store(&mut tx, agent, &valid, limits.retention_days).await?;
        let queue_id = enqueue_detection(&mut tx, agent, &stored).await?;
        crate::rollouts::note_reports(&mut tx, agent.agent_id, &stored).await?;
        let remediations = crate::host_actions::note_events(&mut tx, agent.agent_id, &stored).await?;
        tx.commit().await?;
        (stored, queue_id, remediations)
    };
    crate::host_actions::announce(state, &remediations);
    out.accepted = stored.len() as u32;
    out.duplicates = valid.len() as u32 - out.accepted + in_batch_dups;

    if !stored.is_empty() {
        let max_severity = stored.iter().map(|e| e.severity).max().unwrap_or(Severity::Info);
        state.bus.publish(DomainEvent::EventsIngested {
            system_id: agent.system_id,
            agent_id: agent.agent_id,
            count: stored.len() as u32,
            max_severity,
        });
        let bytes = valid.iter().map(|v| v.bytes).sum();
        let batch = Arc::new(IngestedBatch { agent_id: agent.agent_id, system_id: agent.system_id, events: stored, queue_id, bytes });
        match tokio::time::timeout(Duration::from_secs(5), state.ingest_tx.send(batch)).await {
            Ok(Ok(())) => {}
            // the batch is in detection_queue: the pipeline takes it from there
            Ok(Err(_)) => tracing::warn!("pipeline channel closed; the batch is evaluated after the next start"),
            Err(_) => {
                tracing::warn!(agent_id = %agent.agent_id, "pipeline channel full for 5 s; the batch is evaluated later");
                crate::pipeline::catch_up_later(state);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{EventCategory, OsFamily};

    fn agent() -> AgentIdentity {
        AgentIdentity {
            agent_id: Uuid::new_v4(),
            system_id: Uuid::new_v4(),
            os: OsFamily::Linux,
            hostname: "web01".into(),
            name: "web01".into(),
            serial: "01".into(),
            cert_not_before: Utc::now(),
            cert_not_after: Utc::now(),
        }
    }
    fn limits() -> Limits {
        Limits { max_event_bytes: 4096, max_future_skew_secs: 300, retention_days: 30 }
    }

    #[test]
    fn stamps_identity_and_ignores_wire_values() {
        let a = agent();
        let mut ev = Event::new("linux.auth", EventCategory::Authentication, "login_failed");
        ev.agent_id = Some(Uuid::new_v4());
        ev.system_id = Some(Uuid::new_v4());
        ev.os = OsFamily::Windows;
        ev.host = "spoofed".into();
        let json = serde_json::to_vec(&ev).unwrap();
        let v = validate_one(&ev.id.to_string(), &json, &a, &limits(), Utc::now()).unwrap();
        assert_eq!(v.event.agent_id, Some(a.agent_id));
        assert_eq!(v.event.system_id, Some(a.system_id));
        assert_eq!(v.event.os, OsFamily::Linux);
        assert_eq!(v.event.host, "web01");
        assert!(!v.clamped);
    }

    #[test]
    fn command_line_is_projected_for_search() {
        let mut ev = Event::new("linux.process", EventCategory::Process, "process_started");
        assert!(projections(&ev).process_cmdline.is_none(), "no process information");
        ev.process = Some(ilios_core::ProcessInfo { name: Some("curl".into()), ..Default::default() });
        assert!(projections(&ev).process_cmdline.is_none(), "a process without a command line");
        ev.process = Some(ilios_core::ProcessInfo { name: Some("curl".into()), cmdline: Some(String::new()), ..Default::default() });
        assert!(projections(&ev).process_cmdline.is_none(), "an empty command line is stored as NULL");
        ev.process = Some(ilios_core::ProcessInfo { cmdline: Some("curl -fsSL http://x/y.sh".into()), ..Default::default() });
        let p = projections(&ev);
        assert_eq!((p.process_cmdline.as_deref(), p.process_name), (Some("curl -fsSL http://x/y.sh"), None));
        // the column holds a bounded prefix (counted in characters, not bytes); `data` keeps the whole text
        ev.process = Some(ilios_core::ProcessInfo { cmdline: Some("ż".repeat(CMDLINE_COLUMN_CHARS + 10)), ..Default::default() });
        assert_eq!(projections(&ev).process_cmdline.map(|c| c.chars().count()), Some(CMDLINE_COLUMN_CHARS));
    }

    #[test]
    fn rejections() {
        let a = agent();
        let ev = Event::new("linux.auth", EventCategory::Authentication, "login_failed");
        let json = serde_json::to_vec(&ev).unwrap();
        let now = Utc::now();
        assert!(validate_one(&Uuid::new_v4().to_string(), &json, &a, &limits(), now).unwrap_err().contains("does not match"));
        assert!(validate_one("x", &json, &a, &limits(), now).is_err());
        assert!(validate_one(&ev.id.to_string(), b"{not json", &a, &limits(), now).unwrap_err().contains("invalid JSON"));
        assert!(validate_one(&ev.id.to_string(), br#"{"id":1}"#, &a, &limits(), now).unwrap_err().contains("not a valid"));
        let big = vec![b' '; 5000];
        assert!(validate_one(&ev.id.to_string(), &big, &a, &limits(), now).unwrap_err().contains("too large"));
        let old = ev.clone().at(now - chrono::Duration::days(40));
        assert!(
            validate_one(&old.id.to_string(), &serde_json::to_vec(&old).unwrap(), &a, &limits(), now).unwrap_err().contains("retention")
        );
        let mut bad = ev.clone();
        bad.action = "Bad Action".into();
        assert!(validate_one(&bad.id.to_string(), &serde_json::to_vec(&bad).unwrap(), &a, &limits(), now).is_err());
        let m = Event::new("agent.metrics", EventCategory::Metric, "sample");
        assert!(validate_one(&m.id.to_string(), &serde_json::to_vec(&m).unwrap(), &a, &limits(), now).is_err());
    }

    #[test]
    fn future_is_clamped_and_nul_sanitized() {
        let a = agent();
        let now = Utc::now();
        let ev =
            Event::new("linux.auth", EventCategory::Authentication, "login_failed").at(now + chrono::Duration::days(2)).message("a\u{0}b");
        let v = validate_one(&ev.id.to_string(), &serde_json::to_vec(&ev).unwrap(), &a, &limits(), now).unwrap();
        assert!(v.clamped);
        assert_eq!(v.event.ts, now);
        assert!(v.event.tags.contains(&TAG_TS_CLAMPED.to_string()));
        assert!(v.event.fields.contains_key(FIELD_ORIGINAL_TS));
        assert_eq!(v.event.message, "a\u{FFFD}b");
    }

    #[test]
    fn inventory_packages() {
        let ev = Event::new("linux.packages", EventCategory::Inventory, "software_inventory")
            .field("packages", serde_json::json!([{"name": "openssl", "version": "3.0", "source": "dpkg"}, {"version": "no-name"}]));
        let p = packages(&ev);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, "openssl");
        assert!(is_software_inventory(&ev));
    }
}
