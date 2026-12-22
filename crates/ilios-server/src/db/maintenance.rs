//! Periodic database work: event partitions, retention, settings refresh and
//! the daily server certificate check.
//!
//! Retention consists of independent steps: one that fails does not keep the
//! others from running, and the failed run is repeated after an hour instead
//! of a day. The audit log is never touched.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;

use super::is_transient;
use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;
use crate::system_status;

/// Rows deleted by one statement: keeps locks and WAL bursts small.
const DELETE_BATCH: i64 = 20_000;
/// Attempts to get the short exclusive lock needed to drop a partition.
const DROP_ATTEMPTS: u32 = 10;
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(3600);
/// Days that finished maintenance windows and reports about failed agent
/// updates are kept.
const HISTORY_DAYS: i32 = 90;
const DAY: Duration = Duration::from_secs(24 * 3600);

/// Retention settings of tables that grow with incidents (0 = keep).
pub fn setting_definitions() -> Vec<SettingDef> {
    let days = |key, description| SettingDef { key, description, kind: SettingKind::Int { min: 0, max: 36_500 }, default: json!(0) };
    vec![
        SettingDef {
            key: super::search_index::K_SEARCH_INDEXES,
            description: "Build indexes for the text, host, user and process search on the events of past days. They speed up searches over \
                 several days and take additional disk space.",
            kind: SettingKind::Bool,
            default: json!(true),
        },
        days(
            "retention.closed_incidents_days",
            "Days a resolved, closed or false-positive incident is kept with its timeline, linked events, detections and AI analyses. 0 = keep.",
        ),
        days("retention.detections_days", "Days of detections that belong to no incident (for example suppressed ones). 0 = keep."),
        days("retention.deliveries_days", "Days of the notification delivery log. 0 = keep."),
        days("retention.ai_analyses_days", "Days of AI analyses of incidents that are no longer open. 0 = keep."),
        days("retention.incident_timeline_days", "Days of timeline entries of incidents that are no longer open. 0 = keep."),
        days(
            "retention.software_versions_days",
            "Days a software version stays in the inventory after the computer stopped reporting it. 0 = keep.",
        ),
    ]
}

/// Outcome of one retention step: rows (or partitions) removed.
pub type StepResult = (&'static str, Result<u64, sqlx::Error>);

/// Run every retention step.
pub async fn apply_retention(state: &AppState) -> Vec<StepResult> {
    let db = &state.db_work;
    let days = |key: &str, min: i64| state.settings.get_i64(key).max(min) as i32;
    let events = days("retention.events_days", 1);
    let metrics = days("retention.metrics_days", 1);
    let mut out: Vec<StepResult> = vec![
        ("event partitions", drop_old_partitions(db, events).await),
        (
            "events outside of partitions",
            delete(
                db,
                "events_default",
                "ts < (date_trunc('day', now() AT TIME ZONE 'UTC') - make_interval(days => $1)) AT TIME ZONE 'UTC'",
                events,
            )
            .await,
        ),
        ("metric samples", delete(db, "metric_samples", "ts < now() - make_interval(days => $1)", metrics).await),
        ("metric event ids", delete(db, "metric_event_ids", "ts < now() - make_interval(days => $1)", metrics + 1).await),
        (
            "sessions",
            delete(db, "sessions", "expires_at < now() - make_interval(days => $1) OR revoked_at < now() - make_interval(days => $1)", 7)
                .await,
        ),
    ];
    out.push((
        "maintenance history",
        delete(db, "maintenance_occurrences", "closed_at < now() - make_interval(days => $1)", HISTORY_DAYS).await,
    ));
    out.push((
        "agent update reports",
        delete(db, "agent_update_reports", "received_at < now() - make_interval(days => $1)", HISTORY_DAYS).await,
    ));
    let closed = "(SELECT id FROM incidents WHERE status IN ('resolved', 'closed', 'false_positive'))";
    let optional = [
        (
            "detections",
            "retention.detections_days",
            "detections",
            "incident_id IS NULL AND ts < now() - make_interval(days => $1)".to_string(),
        ),
        (
            "notification deliveries",
            "retention.deliveries_days",
            "notification_deliveries",
            "status <> 'queued' AND ts < now() - make_interval(days => $1)".to_string(),
        ),
        (
            "AI analyses",
            "retention.ai_analyses_days",
            "ai_analyses",
            format!("created_at < now() - make_interval(days => $1) AND incident_id IN {closed}"),
        ),
        (
            "incident timeline",
            "retention.incident_timeline_days",
            "incident_timeline",
            format!("ts < now() - make_interval(days => $1) AND incident_id IN {closed}"),
        ),
        (
            "software versions",
            "retention.software_versions_days",
            "software_inventory",
            // compared with the newest report of the same computer: one that is
            // switched off keeps its last inventory
            "last_seen < (SELECT max(n.last_seen) FROM software_inventory n WHERE n.agent_id = t.agent_id) - make_interval(days => $1)"
                .to_string(),
        ),
    ];
    let keep = days("retention.closed_incidents_days", 0);
    if keep > 0 {
        out.push(("closed incidents", delete_closed_incidents(db, keep).await));
    }
    for (name, key, table, condition) in optional {
        let keep = days(key, 0);
        if keep > 0 {
            out.push((name, delete(db, table, &condition, keep).await));
        }
    }
    out
}

/// Delete rows of `table` (alias `t`) matching `condition` ($1 = days) in batches.
async fn delete(db: &PgPool, table: &str, condition: &str, days: i32) -> Result<u64, sqlx::Error> {
    let mut deleted = 0;
    loop {
        // = ANY(ARRAY(..)): a tid scan, whatever the planner thinks of the table
        let n = sqlx::query(sqlf!(
            "DELETE FROM {table} WHERE ctid = ANY(ARRAY(SELECT t.ctid FROM {table} t WHERE {condition} LIMIT {DELETE_BATCH}))"
        ))
        .bind(days)
        .execute(db)
        .await?
        .rows_affected();
        deleted += n;
        if n < DELETE_BATCH as u64 {
            return Ok(deleted);
        }
    }
}

/// Incidents with everything that belongs to them (the timeline, events, AI
/// analyses and remediation actions follow by foreign key).
async fn delete_closed_incidents(db: &PgPool, days: i32) -> Result<u64, sqlx::Error> {
    let mut deleted = 0;
    loop {
        let mut tx = db.begin().await?;
        let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM incidents WHERE status IN ('resolved', 'closed', 'false_positive')
                AND updated_at < now() - make_interval(days => $1) AND last_event_at < now() - make_interval(days => $1)
             ORDER BY updated_at LIMIT 200 FOR UPDATE SKIP LOCKED",
        )
        .bind(days)
        .fetch_all(&mut *tx)
        .await?;
        if ids.is_empty() {
            return Ok(deleted);
        }
        sqlx::query("DELETE FROM detections WHERE incident_id = ANY($1)").bind(&ids).execute(&mut *tx).await?;
        deleted += sqlx::query("DELETE FROM incidents WHERE id = ANY($1)").bind(&ids).execute(&mut *tx).await?.rows_affected();
        tx.commit().await?;
    }
}

/// Drop the day partitions older than `keep` days.
///
/// Dropping needs an exclusive lock on `events` for a moment, and every
/// insert that arrives while it waits has to wait too. It therefore waits
/// only briefly and tries again. (`DETACH PARTITION CONCURRENTLY` is not
/// available to a table with a default partition.)
async fn drop_old_partitions(db: &PgPool, keep: i32) -> Result<u64, sqlx::Error> {
    let cutoff = super::partition_name(chrono::Utc::now().date_naive() - chrono::Duration::days(i64::from(keep)));
    let old: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'events'::regclass AND c.relname ~ '^events_[0-9]{8}$' AND c.relname < $1 ORDER BY c.relname",
    )
    .bind(cutoff)
    .fetch_all(db)
    .await?;
    let mut dropped = 0;
    let mut failed = None;
    for part in old {
        match drop_partition(db, &part).await {
            Ok(()) => dropped += 1,
            Err(e) => {
                tracing::warn!(partition = part, "old event partition not dropped: {e}");
                failed = Some(e);
            }
        }
    }
    failed.map_or(Ok(dropped), Err)
}

async fn drop_partition(db: &PgPool, part: &str) -> Result<(), sqlx::Error> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let r = async {
            let mut tx = db.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '2s'").execute(&mut *tx).await?;
            sqlx::query(sqlf!("DROP TABLE IF EXISTS {part}")).execute(&mut *tx).await?;
            tx.commit().await
        }
        .await;
        match r {
            Err(e) if attempt < DROP_ATTEMPTS && is_transient(&e) => tokio::time::sleep(Duration::from_secs(3)).await,
            other => return other,
        }
    }
}

/// Retention: first run a minute after start, then daily, after a failure hourly.
pub async fn retention_loop(state: AppState) {
    let stop = state.tasks.stop_token();
    let mut pause = Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(pause) => {}
        }
        let steps = tokio::select! {
            _ = stop.cancelled() => return,
            r = apply_retention(&state) => r,
        };
        let failed: Vec<String> = steps.iter().filter_map(|(n, r)| r.as_ref().err().map(|e| format!("{n}: {e}"))).collect();
        let removed: Vec<String> =
            steps.iter().filter_map(|(n, r)| r.as_ref().ok().filter(|c| **c > 0).map(|c| format!("{n} {c}"))).collect();
        tracing::info!(removed = removed.join(", "), failed = failed.len(), "retention applied");
        if failed.is_empty() {
            pause = DAY;
        } else {
            tracing::error!("retention steps failed, next attempt in an hour: {}", failed.join("; "));
            pause = RETRY_AFTER_FAILURE;
        }
        system_status::facts(&state).retention_ran(failed);
    }
}

/// Partitions every 6 h (after a failure every 10 min), settings refresh and
/// limiter pruning every 30 s, server certificate check daily.
pub async fn run(state: AppState, on_cert_change: impl Fn() + Send + 'static) {
    let stop = state.tasks.stop_token();
    let mut settings = tokio::time::interval(Duration::from_secs(30));
    let mut certificate = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(60), DAY);
    for t in [&mut settings, &mut certificate] {
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }
    let mut partitions_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep_until(partitions_at) => {
                let r = super::ensure_partitions(&state.db_work).await;
                if let Ok(n) = r && n > 0 {
                    tracing::info!(created = n, "event partitions created");
                }
                partitions_at = tokio::time::Instant::now() + Duration::from_secs(if r.is_ok() { 6 * 3600 } else { 600 });
                system_status::facts(&state).partitions_checked(r.err().map(|e| e.to_string()));
            }
            _ = settings.tick() => {
                if let Err(e) = state.settings.reload(&state.db_work).await {
                    tracing::warn!("settings reload failed: {e}");
                }
                state.rate.prune();
                state.tickets.prune();
            }
            _ = certificate.tick() => {
                match state.pki.refresh_server_cert(&state.secrets, &state.config.server.hostnames) {
                    Ok(true) => on_cert_change(),
                    Ok(false) => {}
                    Err(e) => tracing::error!("server certificate refresh failed: {e:#}"),
                }
            }
        }
    }
}
