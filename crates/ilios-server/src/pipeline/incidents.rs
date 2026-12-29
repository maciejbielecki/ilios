//! Detections → incidents (pipeline steps 4–5 and 8).
//!
//! For every detection: identity fill-in from the batch, suppression check,
//! persistence (`detections`, idempotent on the deterministic detection id),
//! then — unless suppressed — grouping: the detection attaches to the live
//! incident (`open`, `investigating`, `contained`) with the same `group_key`
//! or opens a new one. Creation is race-safe against the partial unique index
//! `incidents_live_group_idx`: `INSERT ... ON CONFLICT DO NOTHING` followed
//! by a `SELECT ... FOR UPDATE` retry, so concurrent batches (or several
//! server processes) never create two live incidents for one key.
//!
//! Every group is one transaction. It also holds the notification intent
//! (`notification_outbox`), so a stored incident is notified even when the
//! server stops right after the commit. Bus events are published as soon as
//! their group is committed. While the database is away the stage waits for
//! it ([`until_stored`]); an error that waiting cannot cure costs only the
//! group concerned.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use chrono::{DateTime, Duration, Utc};
use ilios_core::{Event, Severity};
use ilios_detect::Detection;
use ilios_notify::Trigger;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::Pipeline;
use super::timeline::{self, Actor};
use crate::bus::{DomainEvent, IncidentChange};
use crate::ingest::IngestedBatch;
use crate::notify_service::outbox;
use crate::state::AppState;

/// Statuses of a "live" incident (the partial unique index covers them).
pub const LIVE: [&str; 3] = ["open", "investigating", "contained"];
/// Every incident status.
pub const STATUSES: [&str; 6] = ["open", "investigating", "contained", "resolved", "closed", "false_positive"];

/// Most detection timeline entries written per incident and batch; the rest
/// are summarized in one entry.
const MAX_DETECTION_ENTRIES: usize = 100;

/// A detection entering the incident stage.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub det: Detection,
    /// `rule`, `behavior`, `threat_intel` or `plugin`.
    pub source: &'static str,
    /// Name of the external detector (plugins).
    pub detector: Option<String>,
}

impl Incoming {
    /// A detection produced by the rule engine.
    pub fn engine(det: Detection) -> Incoming {
        let source = det.source.as_str();
        Incoming { det, source, detector: None }
    }

    /// A detection produced by an external detector.
    pub fn external(det: Detection, name: &str) -> Incoming {
        Incoming { det, source: "plugin", detector: Some(name.to_string()) }
    }
}

struct Prepared {
    det: Detection,
    source: &'static str,
    detector: Option<String>,
    system_id: Uuid,
    suppression_id: Option<Uuid>,
}

/// What one call of [`handle`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HandleOutcome {
    pub stored: usize,
    pub suppressed: usize,
    pub duplicates: usize,
    pub dropped: usize,
    pub incidents_created: Vec<Uuid>,
    pub incidents_updated: Vec<Uuid>,
}

/// (rule id, detection time, suppression id, threat indicator id) of a newly stored detection.
type Fresh = (String, DateTime<Utc>, Option<Uuid>, Option<Uuid>);

struct GroupResult {
    fresh: Vec<Fresh>,
    duplicates: usize,
    suppressed: usize,
    incident: Option<(Uuid, IncidentEffect)>,
}

/// What a group did to its incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncidentEffect {
    Created,
    Extended,
    Escalated,
    /// Activity after a quiet period (`pipeline.recurrence_notify_hours`).
    Recurred,
}

/// The server is stopping before everything was stored. What is missing
/// stays in the detection queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the server is stopping")]
pub struct Stopped;

/// Why [`until_stored`] gave up.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the server is stopping")]
    Stopped,
    /// Trying again would not help.
    #[error(transparent)]
    Failed(#[from] sqlx::Error),
}

/// Repeat `f` (one transaction or statement) until the database takes it.
/// Transient errors are waited out for as long as the server runs, a
/// statement that exceeds the time limit is tried three times.
pub async fn until_stored<T, F, Fut>(state: &AppState, mut f: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    let stop = state.tasks.stop_token();
    let mut attempt = 0u32;
    loop {
        let e = match f().await {
            Ok(v) => return Ok(v),
            Err(sqlx::Error::PoolClosed) => return Err(StoreError::Stopped),
            Err(e) => e,
        };
        attempt += 1;
        let too_slow = matches!(&e, sqlx::Error::Database(d) if d.code().as_deref() == Some("57014"));
        if !(crate::db::is_transient(&e) || (too_slow && attempt < 3)) {
            return Err(StoreError::Failed(e));
        }
        // deadlocks and serialization failures are gone at once
        let pause = std::time::Duration::from_millis(if attempt <= 3 {
            20 * u64::from(attempt)
        } else {
            (100u64 << (attempt - 3).min(7)).min(10_000)
        });
        if attempt == 4 || attempt.is_multiple_of(20) {
            tracing::warn!(attempt, "the database does not take the detections, trying again: {e}");
        }
        if stop.is_cancelled() {
            if attempt > 5 {
                return Err(StoreError::Stopped);
            }
            tokio::time::sleep(pause).await;
        } else {
            tokio::select! {
                _ = stop.cancelled() => {}
                _ = tokio::time::sleep(pause) => {}
            }
        }
    }
}

/// Snapshot of an event (`incident_events.snapshot`).
pub fn snapshot(ev: &Event) -> Value {
    serde_json::to_value(ev).unwrap_or(Value::Null)
}

/// Process detections: suppression, persistence, grouping, timeline, bus.
/// `Err` only when the server stops first; calling it again with the same
/// detections is harmless (they are recognized by their ids).
pub async fn handle(
    state: &AppState,
    svc: &Arc<Pipeline>,
    batch: Option<&IngestedBatch>,
    incoming: Vec<Incoming>,
) -> Result<HandleOutcome, Stopped> {
    let mut out = HandleOutcome::default();
    let events: HashMap<Uuid, &Event> = batch.map(|b| b.events.iter().map(|e| (e.id, e)).collect()).unwrap_or_default();
    let suppressions = svc.suppression_set();
    let now = Utc::now();

    // identity, suppression, grouping by key (first-seen order)
    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<Prepared>> = HashMap::new();
    for Incoming { mut det, source, detector } in incoming {
        if let Some(b) = batch {
            det.system_id = det.system_id.or(Some(b.system_id));
            det.agent_id = det.agent_id.or(Some(b.agent_id));
        }
        if det.host.is_empty()
            && let Some(h) = det.event_ids.iter().rev().find_map(|id| events.get(id)).map(|e| e.host.clone())
        {
            det.host = h;
        }
        let Some(system_id) = det.system_id else {
            out.dropped += 1;
            svc.counters.detections_dropped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(rule_id = %det.rule_id, "detection without system id dropped");
            continue;
        };
        if det.group_key.is_empty() {
            det.group_key = format!("{source}:{}:{}:{}", det.rule_id, system_id, det.host);
        }
        let linked: Vec<Event> = det.event_ids.iter().filter_map(|id| events.get(id).map(|e| (*e).clone())).collect();
        let suppression_id = if crate::auth::alerts::is_self(&det) {
            None
        } else {
            suppressions.first_match(&det, &linked, now).map(|s| s.id.unwrap_or_else(Uuid::nil))
        };
        let key = det.group_key.clone();
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(Prepared { det, source, detector, system_id, suppression_id });
    }

    let c = &svc.counters;
    let max_linked = state.settings.get_i64("pipeline.incident_max_linked_events").max(1);
    let quiet_hours = state.settings.get_i64("pipeline.recurrence_notify_hours").max(0);
    let mut fresh_all = Vec::new();
    let mut stopped = false;
    for key in order {
        let Some(items) = groups.remove(&key) else { continue };
        let r = match until_stored(state, || apply_group(state, &key, &items, &events, max_linked, quiet_hours)).await {
            Ok(r) => r,
            Err(StoreError::Stopped) => {
                stopped = true;
                break;
            }
            Err(StoreError::Failed(e)) => {
                c.storage_errors.fetch_add(1, Ordering::Relaxed);
                tracing::error!(group_key = %key, detections = items.len(), "storing detections failed: {e}");
                continue;
            }
        };
        c.detections_total.fetch_add(r.fresh.len() as u64, Ordering::Relaxed);
        c.detections_suppressed.fetch_add(r.suppressed as u64, Ordering::Relaxed);
        c.detections_duplicate.fetch_add(r.duplicates as u64, Ordering::Relaxed);
        out.duplicates += r.duplicates;
        out.suppressed += r.suppressed;
        out.stored += r.fresh.len();
        if let Some((id, effect)) = r.incident {
            if effect != IncidentEffect::Extended {
                crate::notify_service::wake(state);
            }
            if effect == IncidentEffect::Created {
                c.incidents_created.fetch_add(1, Ordering::Relaxed);
                out.incidents_created.push(id);
                state.bus.publish(DomainEvent::IncidentCreated { incident_id: id });
            } else {
                c.incidents_updated.fetch_add(1, Ordering::Relaxed);
                out.incidents_updated.push(id);
                state.bus.publish(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::DetectionAdded });
                if effect == IncidentEffect::Escalated {
                    state.bus.publish(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Escalated });
                }
            }
        }
        fresh_all.extend(r.fresh);
    }

    if let Err(e) = bump_counters(state, &fresh_all).await {
        tracing::warn!("updating hit counters failed: {e}");
    }
    if stopped { Err(Stopped) } else { Ok(out) }
}

/// Hit counters of rules, suppressions and threat indicators (outside the
/// group transactions, in sorted order, to keep lock ordering stable).
async fn bump_counters(state: &AppState, fresh: &[Fresh]) -> Result<(), sqlx::Error> {
    let mut rules: std::collections::BTreeMap<&str, (i64, DateTime<Utc>)> = Default::default();
    let mut sups: std::collections::BTreeMap<Uuid, (i64, DateTime<Utc>)> = Default::default();
    let mut inds: std::collections::BTreeMap<Uuid, (i64, DateTime<Utc>)> = Default::default();
    for (rule, ts, sup, ind) in fresh {
        let e = rules.entry(rule.as_str()).or_insert((0, *ts));
        e.0 += 1;
        e.1 = e.1.max(*ts);
        if let Some(s) = sup {
            let e = sups.entry(*s).or_insert((0, *ts));
            e.0 += 1;
        }
        if let Some(i) = ind {
            let e = inds.entry(*i).or_insert((0, *ts));
            e.0 += 1;
            e.1 = e.1.max(*ts);
        }
    }
    for (id, (n, ts)) in rules {
        sqlx::query(
            "UPDATE detection_rules SET hit_count = hit_count + $2, last_hit_at = GREATEST(COALESCE(last_hit_at, $3), $3) WHERE id = $1",
        )
        .bind(id)
        .bind(n)
        .bind(ts)
        .execute(&state.db_work)
        .await?;
    }
    for (id, (n, _)) in sups {
        sqlx::query("UPDATE suppressions SET hit_count = hit_count + $2, last_hit_at = now() WHERE id = $1")
            .bind(id)
            .bind(n)
            .execute(&state.db_work)
            .await?;
    }
    for (id, (n, ts)) in inds {
        sqlx::query(
            "UPDATE threat_indicators SET hit_count = hit_count + $2, last_hit_at = GREATEST(COALESCE(last_hit_at, $3), $3) WHERE id = $1",
        )
        .bind(id)
        .bind(n)
        .bind(ts)
        .execute(&state.db_work)
        .await?;
    }
    Ok(())
}

fn indicator_id(d: &Detection) -> Option<Uuid> {
    d.context.get("indicator").and_then(|i| i.get("id")).and_then(Value::as_str).and_then(|s| s.parse().ok())
}

fn trunc(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

async fn insert_detection(conn: &mut PgConnection, p: &Prepared) -> Result<bool, sqlx::Error> {
    let d = &p.det;
    let mut ctx = match &d.context {
        Value::Object(m) => Value::Object(m.clone()),
        Value::Null => json!({}),
        other => json!({ "value": other }),
    };
    ctx["meta"] = json!({
        "category": d.category,
        "mitre": d.mitre,
        "tags": d.tags,
        "detector": p.detector,
        "potential_impact": d.potential_impact,
        "recommended_response": d.recommended_response,
    });
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO detections (id, ts, rule_id, rule_name, source, severity, confidence, system_id, agent_id, host, group_key,
            title, summary, event_ids, context, suppressed, suppression_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
         ON CONFLICT (id) DO NOTHING RETURNING id",
    )
    .bind(d.id)
    .bind(d.ts)
    .bind(trunc(&d.rule_id, 200))
    .bind(trunc(&d.rule_name, 500))
    .bind(p.source)
    .bind(d.severity.as_i16())
    .bind(d.confidence.clamp(0.0, 1.0))
    .bind(p.system_id)
    .bind(d.agent_id)
    .bind(trunc(&d.host, 255))
    .bind(trunc(&d.group_key, 1000))
    .bind(trunc(&d.title, 1000))
    .bind(trunc(&d.summary, 4000))
    .bind(&d.event_ids)
    .bind(ctx)
    .bind(p.suppression_id.is_some())
    .bind(p.suppression_id.filter(|u| !u.is_nil()))
    .fetch_optional(&mut *conn)
    .await?;
    Ok(id.is_some())
}

/// Fetch stored events by id (bounded by a time window for partition
/// pruning). Returns `id → (ts, full event JSON)`.
pub async fn fetch_events(
    conn: &mut PgConnection,
    ids: &[Uuid],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<HashMap<Uuid, (DateTime<Utc>, Value)>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query("SELECT id, ts, data FROM events WHERE id = ANY($1) AND ts >= $2 AND ts < $3")
        .bind(ids)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *conn)
        .await?;
    let mut m = HashMap::new();
    for r in rows {
        m.insert(r.try_get("id")?, (r.try_get("ts")?, r.try_get("data")?));
    }
    Ok(m)
}

/// Link events to an incident (snapshots), at most `cap` links in total.
/// Returns `(events not linked before, earliest ts, latest ts)` over the
/// events that were new to the incident (linked or beyond the cap).
pub async fn link_events(
    conn: &mut PgConnection,
    incident_id: Uuid,
    events: &[(Uuid, DateTime<Utc>, Value)],
    cap: i64,
) -> Result<(i64, Option<DateTime<Utc>>, Option<DateTime<Utc>>), sqlx::Error> {
    if events.is_empty() {
        return Ok((0, None, None));
    }
    let ids: Vec<Uuid> = events.iter().map(|e| e.0).collect();
    let already: HashSet<Uuid> =
        sqlx::query_scalar::<_, Uuid>("SELECT event_id FROM incident_events WHERE incident_id = $1 AND event_id = ANY($2)")
            .bind(incident_id)
            .bind(&ids)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .collect();
    let linked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM incident_events WHERE incident_id = $1").bind(incident_id).fetch_one(&mut *conn).await?;
    let mut room = (cap - linked).max(0);
    let (mut new, mut lo, mut hi) = (0i64, None::<DateTime<Utc>>, None::<DateTime<Utc>>);
    let mut seen = HashSet::new();
    for (id, ts, snap) in events {
        if already.contains(id) || !seen.insert(*id) {
            continue;
        }
        new += 1;
        lo = Some(lo.map_or(*ts, |l| l.min(*ts)));
        hi = Some(hi.map_or(*ts, |h| h.max(*ts)));
        if room > 0 {
            sqlx::query(
                "INSERT INTO incident_events (incident_id, event_id, event_ts, snapshot) VALUES ($1, $2, $3, $4)
                 ON CONFLICT DO NOTHING",
            )
            .bind(incident_id)
            .bind(id)
            .bind(ts)
            .bind(snap)
            .execute(&mut *conn)
            .await?;
            room -= 1;
        }
    }
    Ok((new, lo, hi))
}

async fn apply_group(
    state: &AppState,
    key: &str,
    items: &[Prepared],
    events: &HashMap<Uuid, &Event>,
    max_linked: i64,
    quiet_hours: i64,
) -> Result<GroupResult, sqlx::Error> {
    let mut tx = state.db_work.begin().await?;
    let mut res = GroupResult { fresh: Vec::new(), duplicates: 0, suppressed: 0, incident: None };
    let mut active: Vec<&Prepared> = Vec::new();
    for p in items {
        if insert_detection(&mut tx, p).await? {
            res.fresh.push((p.det.rule_id.clone(), p.det.ts, p.suppression_id.filter(|u| !u.is_nil()), indicator_id(&p.det)));
            if p.suppression_id.is_some() {
                res.suppressed += 1;
            } else {
                active.push(p);
            }
        } else {
            res.duplicates += 1;
        }
    }
    if active.is_empty() {
        tx.commit().await?;
        return Ok(res);
    }

    let first = &active[0].det;
    let max_sev = active.iter().map(|p| p.det.severity).max().unwrap_or(Severity::Info);
    let max_conf = active.iter().map(|p| p.det.confidence).fold(0.0f32, f32::max).clamp(0.0, 1.0);
    let first_ts = active.iter().map(|p| p.det.ts).min().unwrap_or_else(Utc::now);
    let last_ts = active.iter().map(|p| p.det.ts).max().unwrap_or_else(Utc::now);

    // find the live incident or create it (race-safe)
    let mut created = false;
    let mut attempts = 0;
    let (incident_id, cur_sev, quiet_since) = loop {
        let row = sqlx::query(
            "SELECT id, severity, COALESCE(last_detection_at, last_event_at) AS quiet_since
             FROM incidents WHERE group_key = $1 AND status IN ('open', 'investigating', 'contained') FOR UPDATE",
        )
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(r) = row {
            break (r.try_get::<Uuid, _>("id")?, Severity::from_i16(r.try_get("severity")?), r.try_get::<DateTime<Utc>, _>("quiet_since")?);
        }
        let id = Uuid::now_v7();
        let ins: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO incidents (id, title, description, severity, confidence, category, system_id, agent_id, host, source,
                rule_id, group_key, mitre, tags, first_event_at, last_event_at, potential_impact, recommended_response)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
             ON CONFLICT (group_key) WHERE status IN ('open', 'investigating', 'contained') DO NOTHING RETURNING id",
        )
        .bind(id)
        .bind(trunc(&first.title, 1000))
        .bind(trunc(if first.summary.is_empty() { &first.title } else { &first.summary }, 8000))
        .bind(max_sev.as_i16())
        .bind(max_conf)
        .bind(trunc(&first.category, 100))
        .bind(active[0].system_id)
        .bind(first.agent_id)
        .bind(trunc(&first.host, 255))
        .bind(active[0].source)
        .bind(&first.rule_id)
        .bind(key)
        .bind(&first.mitre)
        .bind(&first.tags)
        .bind(first_ts)
        .bind(last_ts)
        .bind(trunc(&first.potential_impact, 8000))
        .bind(trunc(&first.recommended_response, 8000))
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(id) = ins {
            created = true;
            break (id, max_sev, Utc::now());
        }
        attempts += 1;
        if attempts > 5 {
            return Err(sqlx::Error::Protocol("could not create or find the live incident for a group key".into()));
        }
    };

    let actor = Actor::system();
    if created {
        timeline::append(
            &mut tx,
            incident_id,
            "created",
            &actor,
            &format!("Incident opened by {} {}", active[0].source, first.rule_id),
            json!({ "detection_id": first.id, "rule_id": first.rule_id, "source": active[0].source, "severity": max_sev.as_str() }),
        )
        .await?;
    }

    // linked events: from the batch, else from storage
    let mut ids: Vec<Uuid> = Vec::new();
    let mut seen = HashSet::new();
    for p in &active {
        for id in &p.det.event_ids {
            if seen.insert(*id) {
                ids.push(*id);
            }
        }
    }
    let missing: Vec<Uuid> = ids.iter().filter(|i| !events.contains_key(i)).copied().collect();
    let stored = fetch_events(&mut tx, &missing, first_ts - Duration::days(31), last_ts + Duration::days(1)).await?;
    let mut snaps: Vec<(Uuid, DateTime<Utc>, Value)> = Vec::with_capacity(ids.len());
    for id in &ids {
        if let Some(e) = events.get(id) {
            snaps.push((*id, e.ts, snapshot(e)));
        } else if let Some((ts, v)) = stored.get(id) {
            snaps.push((*id, *ts, v.clone()));
        }
    }
    let (new_events, lo, hi) = link_events(&mut tx, incident_id, &snaps, max_linked).await?;

    // timeline: detections, escalation
    for p in active.iter().take(MAX_DETECTION_ENTRIES) {
        let d = &p.det;
        timeline::append(
            &mut tx,
            incident_id,
            "detection",
            &actor,
            &d.title,
            json!({ "detection_id": d.id, "rule_id": d.rule_id, "rule_name": d.rule_name, "source": p.source,
                    "severity": d.severity.as_str(), "confidence": d.confidence, "event_count": d.event_ids.len(),
                    "detector": p.detector }),
        )
        .await?;
    }
    if active.len() > MAX_DETECTION_ENTRIES {
        timeline::append(
            &mut tx,
            incident_id,
            "detection",
            &actor,
            &format!("{} further detections attached", active.len() - MAX_DETECTION_ENTRIES),
            json!({ "count": active.len() - MAX_DETECTION_ENTRIES }),
        )
        .await?;
    }
    let escalated = !created && max_sev > cur_sev;
    if escalated {
        timeline::append(
            &mut tx,
            incident_id,
            "severity_change",
            &actor,
            &format!("Severity escalated from {} to {}", cur_sev.as_str(), max_sev.as_str()),
            json!({ "from": cur_sev.as_str(), "to": max_sev.as_str(), "reason": "detection" }),
        )
        .await?;
    }

    let quiet_for = (Utc::now() - quiet_since).num_hours();
    let effect = match (created, escalated) {
        (true, _) => IncidentEffect::Created,
        (_, true) => IncidentEffect::Escalated,
        _ if quiet_hours > 0 && quiet_for >= quiet_hours => IncidentEffect::Recurred,
        _ => IncidentEffect::Extended,
    };
    if effect == IncidentEffect::Recurred {
        timeline::append(
            &mut tx,
            incident_id,
            "detection",
            &actor,
            &format!("Detected again after {quiet_for} hours without activity"),
            json!({ "recurred": true, "quiet_since": quiet_since }),
        )
        .await?;
    }
    match effect {
        IncidentEffect::Created => outbox::enqueue(&mut tx, Trigger::IncidentCreated, incident_id, json!({})).await?,
        IncidentEffect::Escalated => outbox::enqueue(&mut tx, Trigger::IncidentEscalated, incident_id, json!({})).await?,
        IncidentEffect::Recurred => {
            outbox::enqueue(&mut tx, Trigger::IncidentCreated, incident_id, json!({ "recurred_after_hours": quiet_for })).await?;
        }
        IncidentEffect::Extended => {}
    }

    let mut mitre: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();
    for p in &active {
        mitre.extend(p.det.mitre.iter().cloned());
        tags.extend(p.det.tags.iter().cloned());
    }
    let lo = lo.map_or(first_ts, |l| l.min(first_ts));
    let hi = hi.map_or(last_ts, |h| h.max(last_ts));
    sqlx::query(
        "UPDATE incidents SET severity = GREATEST(severity, $2), confidence = GREATEST(confidence, $3),
            detection_count = detection_count + $4, event_count = event_count + $5,
            first_event_at = LEAST(first_event_at, $6), last_event_at = GREATEST(last_event_at, $7),
            mitre = ARRAY(SELECT DISTINCT x FROM unnest(mitre || $8::text[]) AS x ORDER BY 1),
            tags = ARRAY(SELECT DISTINCT x FROM unnest(tags || $9::text[]) AS x ORDER BY 1),
            updated_at = now(), last_detection_at = now()
         WHERE id = $1",
    )
    .bind(incident_id)
    .bind(max_sev.as_i16())
    .bind(max_conf)
    .bind(active.len() as i32)
    .bind(new_events as i32)
    .bind(lo)
    .bind(hi)
    .bind(&mitre)
    .bind(&tags)
    .execute(&mut *tx)
    .await?;
    let det_ids: Vec<Uuid> = active.iter().map(|p| p.det.id).collect();
    sqlx::query("UPDATE detections SET incident_id = $1 WHERE id = ANY($2)").bind(incident_id).bind(&det_ids).execute(&mut *tx).await?;
    tx.commit().await?;
    res.incident = Some((incident_id, effect));
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::EventCategory;

    #[test]
    fn incoming_sources() {
        let ev = Event::new("t", EventCategory::Log, "x");
        let d = Detection {
            id: Uuid::nil(),
            ts: ev.ts,
            rule_id: "r".into(),
            rule_name: "r".into(),
            source: ilios_detect::DetectionSource::ThreatIntel,
            severity: Severity::High,
            confidence: 0.5,
            category: String::new(),
            mitre: vec![],
            tags: vec![],
            system_id: None,
            agent_id: None,
            host: String::new(),
            title: "t".into(),
            summary: String::new(),
            potential_impact: String::new(),
            recommended_response: String::new(),
            group_key: "k".into(),
            event_ids: vec![],
            context: json!({"indicator": {"id": "00000000-0000-0000-0000-000000000001"}}),
        };
        assert_eq!(Incoming::engine(d.clone()).source, "threat_intel");
        let e = Incoming::external(d.clone(), "wasm.x");
        assert_eq!((e.source, e.detector.as_deref()), ("plugin", Some("wasm.x")));
        assert_eq!(indicator_id(&d), Some(Uuid::from_u128(1)));
        assert!(snapshot(&ev).is_object());
        assert_eq!(trunc("abcdef", 3), "abc");
    }
}
