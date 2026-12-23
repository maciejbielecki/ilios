//! Dashboard aggregates (`dashboard:read`). Reads events, agents, systems
//! and the incident/detection tables (filled by the PIPELINE package).
//!
//! The UI asks again whenever something changes, for every open browser. An
//! answer is therefore computed once and reused for a moment ([`Cache`]).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{bucket_starts, bucket_width, severity_str, time_window};
use crate::auth::{Authorized, perm};
use crate::db::limits::heavy_read;
use crate::error::{ApiError, ApiResult, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/dashboard/overview", get(overview)).route("/dashboard/timeseries", get(timeseries))
}

/// Shortest time an answer is reused.
const REUSE_MIN: std::time::Duration = std::time::Duration::from_secs(2);
/// Longest time an answer is reused.
const REUSE_MAX: std::time::Duration = std::time::Duration::from_secs(60);

type Slot = Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>;

/// Answers by request. Requests for the same answer wait for one computation;
/// an answer that took long is kept longer (ten times its cost), so that the
/// dashboard never occupies the database with more than a tenth of its time.
#[derive(Default)]
struct Cache(Mutex<HashMap<String, Slot>>);

impl Cache {
    async fn get(&self, key: String, compute: impl Future<Output = ApiResult<Value>>) -> ApiResult<Value> {
        let slot = {
            let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
            if m.len() >= 200 {
                let now = Instant::now();
                m.retain(|_, s| s.try_lock().map_or(true, |v| v.as_ref().is_some_and(|(until, _)| *until > now)));
            }
            m.entry(key).or_default().clone()
        };
        let mut slot = slot.lock().await;
        if let Some((until, v)) = &*slot
            && *until > Instant::now()
        {
            return Ok(v.clone());
        }
        let started = Instant::now();
        let v = compute.await?;
        *slot = Some((Instant::now() + (started.elapsed() * 10).clamp(REUSE_MIN, REUSE_MAX), v.clone()));
        Ok(v)
    }
}

/// Incident statuses counted as "open".
pub const LIVE_STATUSES: [&str; 3] = ["open", "investigating", "contained"];

#[derive(Debug, Deserialize)]
struct OverviewQuery {
    system_id: Option<Uuid>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

fn counts(rows: &[sqlx::postgres::PgRow], sev: bool) -> Result<Map<String, Value>, sqlx::Error> {
    let mut m = Map::new();
    for r in rows {
        let n: i64 = r.try_get("n")?;
        let k = if sev { severity_str(r.try_get::<i16, _>("k")?).to_string() } else { r.try_get::<String, _>("k")? };
        m.insert(k, json!(n));
    }
    Ok(m)
}

async fn overview(
    auth: Authorized<perm::DashboardRead>,
    State(st): State<AppState>,
    Query(q): Query<OverviewQuery>,
) -> ApiResult<impl IntoResponse> {
    let cache = st.ext.get_or_insert_with(Cache::default);
    let answer = cache.get(format!("{q:?}"), async {
        let _turn = heavy_read(&st, auth.user_id).await?;
        compute_overview(&st, &q).await
    });
    Ok(axum::Json(answer.await?))
}

async fn compute_overview(st: &AppState, q: &OverviewQuery) -> ApiResult<Value> {
    let (from, to) = time_window(q.range.as_deref(), q.from, q.to, Duration::hours(24))?;
    let sid = q.system_id;
    let db = &st.db;

    let systems: i64 =
        sqlx::query_scalar("SELECT count(*) FROM systems WHERE ($1::uuid IS NULL OR id = $1)").bind(sid).fetch_one(db).await?;

    let agents = sqlx::query(
        "SELECT id, status, last_seen_at, os_family FROM agents WHERE ($1::uuid IS NULL OR system_id = $1) AND status <> 'revoked' AND kind = 'agent'",
    )
    .bind(sid)
    .fetch_all(db)
    .await?;
    let (mut total, mut online) = (0i64, 0i64);
    let mut by_os: BTreeMap<String, (i64, i64)> = BTreeMap::from([("windows".into(), (0, 0)), ("linux".into(), (0, 0))]);
    for r in &agents {
        let id: Uuid = r.try_get("id")?;
        let status: String = r.try_get("status")?;
        let seen: Option<DateTime<Utc>> = r.try_get("last_seen_at")?;
        let os: String = r.try_get("os_family")?;
        let on = crate::agents::is_online(st, id, &status, seen);
        total += 1;
        online += on as i64;
        let e = by_os.entry(os).or_default();
        e.0 += 1;
        e.1 += on as i64;
    }
    let by_os: Map<String, Value> =
        by_os.into_iter().map(|(k, (t, o))| (k, json!({ "total": t, "online": o, "offline": t - o }))).collect();

    let live: Vec<String> = LIVE_STATUSES.iter().map(|s| s.to_string()).collect();
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM incidents WHERE ($1::uuid IS NULL OR system_id = $1) AND status = ANY($2)")
        .bind(sid)
        .bind(&live)
        .fetch_one(db)
        .await?;
    let inc_sev = sqlx::query(
        "SELECT severity AS k, count(*) AS n FROM incidents WHERE ($1::uuid IS NULL OR system_id = $1) AND status = ANY($2) GROUP BY 1",
    )
    .bind(sid)
    .bind(&live)
    .fetch_all(db)
    .await?;
    let inc_status = sqlx::query("SELECT status AS k, count(*) AS n FROM incidents WHERE ($1::uuid IS NULL OR system_id = $1) GROUP BY 1")
        .bind(sid)
        .fetch_all(db)
        .await?;
    let mut by_severity = Map::new();
    for s in ["info", "low", "medium", "high", "critical"] {
        by_severity.insert(s.into(), json!(0));
    }
    by_severity.extend(counts(&inc_sev, true)?);

    let ev_cat = sqlx::query(
        "SELECT category AS k, count(*) AS n FROM events WHERE ts >= $1 AND ts < $2 AND ($3::uuid IS NULL OR system_id = $3) GROUP BY 1",
    )
    .bind(from)
    .bind(to)
    .bind(sid)
    .fetch_all(db)
    .await?;
    let by_category = counts(&ev_cat, false)?;
    let ev_total: i64 = by_category.values().filter_map(Value::as_i64).sum();

    let det_total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM detections WHERE ts >= $1 AND ts < $2 AND ($3::uuid IS NULL OR system_id = $3) AND NOT suppressed",
    )
    .bind(from)
    .bind(to)
    .bind(sid)
    .fetch_one(db)
    .await?;
    let top_rules_rows = sqlx::query(
        "SELECT rule_id, max(rule_name) AS rule_name, count(*) AS n FROM detections
         WHERE ts >= $1 AND ts < $2 AND ($3::uuid IS NULL OR system_id = $3) AND NOT suppressed
         GROUP BY rule_id ORDER BY n DESC, rule_id LIMIT 5",
    )
    .bind(from)
    .bind(to)
    .bind(sid)
    .fetch_all(db)
    .await?;
    let mut top_rules = Vec::new();
    for r in top_rules_rows {
        top_rules.push(json!({
            "rule_id": r.try_get::<String, _>("rule_id")?, "rule_name": r.try_get::<String, _>("rule_name")?, "count": r.try_get::<i64, _>("n")?,
        }));
    }

    let top_hosts_rows = sqlx::query(
        "SELECT t.agent_id, COALESCE(a.hostname, t.host) AS host, COALESCE(a.os_family, t.os) AS os_family, t.n,
            (SELECT count(*) FROM incidents i WHERE i.agent_id = t.agent_id AND i.status = ANY($4)) AS incidents
         FROM (SELECT agent_id, max(host) AS host, max(os) AS os, count(*) AS n FROM events
               WHERE ts >= $1 AND ts < $2 AND ($3::uuid IS NULL OR system_id = $3) GROUP BY agent_id ORDER BY n DESC LIMIT 5) t
         LEFT JOIN agents a ON a.id = t.agent_id ORDER BY t.n DESC",
    )
    .bind(from)
    .bind(to)
    .bind(sid)
    .bind(&live)
    .fetch_all(db)
    .await?;
    let mut top_hosts = Vec::new();
    for r in top_hosts_rows {
        top_hosts.push(json!({
            "agent_id": r.try_get::<Uuid, _>("agent_id")?, "host": r.try_get::<String, _>("host")?,
            "os_family": r.try_get::<String, _>("os_family")?, "events": r.try_get::<i64, _>("n")?,
            "incidents": r.try_get::<i64, _>("incidents")?,
        }));
    }

    let recent = sqlx::query(
        "SELECT i.id, i.number, i.title, i.status, i.severity, i.confidence, i.category, i.system_id, s.name AS system_name,
            i.agent_id, a.name AS agent_name, i.host, a.os_family, i.event_count, i.last_event_at, i.created_at
         FROM incidents i JOIN systems s ON s.id = i.system_id LEFT JOIN agents a ON a.id = i.agent_id
         WHERE ($1::uuid IS NULL OR i.system_id = $1) ORDER BY i.last_event_at DESC LIMIT 10",
    )
    .bind(sid)
    .fetch_all(db)
    .await?;
    let mut recent_incidents = Vec::new();
    for r in recent {
        let number: i64 = r.try_get("number")?;
        recent_incidents.push(json!({
            "id": r.try_get::<Uuid, _>("id")?, "number": number, "ref": format!("INC-{number:06}"),
            "title": r.try_get::<String, _>("title")?, "status": r.try_get::<String, _>("status")?,
            "severity": severity_str(r.try_get::<i16, _>("severity")?), "confidence": r.try_get::<f32, _>("confidence")?,
            "category": r.try_get::<String, _>("category")?, "system_id": r.try_get::<Uuid, _>("system_id")?,
            "system_name": r.try_get::<String, _>("system_name")?, "agent_id": r.try_get::<Option<Uuid>, _>("agent_id")?,
            "agent_name": r.try_get::<Option<String>, _>("agent_name")?, "host": r.try_get::<String, _>("host")?,
            "os_family": r.try_get::<Option<String>, _>("os_family")?, "event_count": r.try_get::<i32, _>("event_count")?,
            "last_event_at": r.try_get::<DateTime<Utc>, _>("last_event_at")?, "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        }));
    }

    Ok(json!({
        "from": from, "to": to,
        "systems": systems,
        "agents": { "total": total, "online": online, "offline": total - online, "by_os": by_os },
        "incidents": { "open": open, "by_severity": by_severity, "by_status": counts(&inc_status, false)? },
        "events": { "total": ev_total, "by_category": by_category },
        "detections": { "total": det_total },
        "top_rules": top_rules,
        "top_hosts": top_hosts,
        "recent_incidents": recent_incidents,
    }))
}

#[derive(Debug, Deserialize)]
struct TsQuery {
    metric: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    bucket: Option<String>,
    group_by: Option<String>,
    system_id: Option<Uuid>,
}

/// (FROM clause, timestamp column, system column, group expression).
fn ts_source(metric: &str, group: &str) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    Some(match (metric, group) {
        ("events", "category") => ("events x", "x.ts", "x.system_id", "x.category"),
        ("events", "severity") => ("events x", "x.ts", "x.system_id", "x.severity::text"),
        ("events", "system") => ("events x JOIN systems s ON s.id = x.system_id", "x.ts", "x.system_id", "s.name"),
        ("events", "os") => ("events x", "x.ts", "x.system_id", "x.os"),
        ("events", "none") => ("events x", "x.ts", "x.system_id", "'events'"),
        ("incidents", "category") => ("incidents x", "x.created_at", "x.system_id", "NULLIF(x.category, '')"),
        ("incidents", "severity") => ("incidents x", "x.created_at", "x.system_id", "x.severity::text"),
        ("incidents", "system") => ("incidents x JOIN systems s ON s.id = x.system_id", "x.created_at", "x.system_id", "s.name"),
        ("incidents", "os") => ("incidents x LEFT JOIN agents a ON a.id = x.agent_id", "x.created_at", "x.system_id", "a.os_family"),
        ("incidents", "none") => ("incidents x", "x.created_at", "x.system_id", "'incidents'"),
        ("detections", "category") => {
            ("detections x LEFT JOIN detection_rules r ON r.id = x.rule_id", "x.ts", "x.system_id", "NULLIF(r.category, '')")
        }
        ("detections", "severity") => ("detections x", "x.ts", "x.system_id", "x.severity::text"),
        ("detections", "system") => ("detections x JOIN systems s ON s.id = x.system_id", "x.ts", "x.system_id", "s.name"),
        ("detections", "os") => ("detections x LEFT JOIN agents a ON a.id = x.agent_id", "x.ts", "x.system_id", "a.os_family"),
        ("detections", "none") => ("detections x", "x.ts", "x.system_id", "'detections'"),
        _ => return None,
    })
}

async fn timeseries(
    auth: Authorized<perm::DashboardRead>,
    State(st): State<AppState>,
    Query(q): Query<TsQuery>,
) -> ApiResult<impl IntoResponse> {
    let cache = st.ext.get_or_insert_with(Cache::default);
    let answer = cache.get(format!("{q:?}"), async {
        let _turn = heavy_read(&st, auth.user_id).await?;
        compute_timeseries(&st, &q).await
    });
    Ok(axum::Json(answer.await?))
}

async fn compute_timeseries(st: &AppState, q: &TsQuery) -> ApiResult<Value> {
    let metric = q.metric.as_deref().unwrap_or("events");
    if !["events", "incidents", "detections"].contains(&metric) {
        return Err(ApiError::validation("metric", "metric must be events, incidents or detections"));
    }
    let group = q.group_by.as_deref().filter(|g| !g.is_empty()).unwrap_or("none");
    let (from_sql, ts_col, sys_col, gexpr) = ts_source(metric, group)
        .ok_or_else(|| ApiError::validation("group_by", "group_by must be category, severity, system, os or none"))?;
    let (from, to) = time_window(q.range.as_deref(), q.from, q.to, Duration::hours(24))?;
    let width = bucket_width(q.bucket.as_deref(), from, to)?;
    let extra = if metric == "detections" { " AND NOT x.suppressed" } else { "" };
    let sql = format!(
        "SELECT ({gexpr})::text AS k, date_bin(make_interval(secs => $1), {ts_col}, TIMESTAMPTZ '1970-01-01 00:00:00+00') AS b, count(*) AS n
         FROM {from_sql} WHERE {ts_col} >= $2 AND {ts_col} < $3 AND ($4::uuid IS NULL OR {sys_col} = $4){extra} GROUP BY 1, 2"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(width.num_seconds() as f64)
        .bind(from)
        .bind(to)
        .bind(q.system_id)
        .fetch_all(&st.db)
        .await?;
    let buckets = bucket_starts(from, to, width);
    let index: BTreeMap<DateTime<Utc>, usize> = buckets.iter().enumerate().map(|(i, b)| (*b, i)).collect();
    let mut series: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for r in rows {
        let k: Option<String> = r.try_get("k")?;
        let key = match k {
            Some(s) if group == "severity" => s.parse::<i16>().map(|v| severity_str(v).to_string()).unwrap_or(s),
            Some(s) => s,
            None => "unknown".into(),
        };
        let b: DateTime<Utc> = r.try_get("b")?;
        if let Some(i) = index.get(&b) {
            series.entry(key).or_insert_with(|| vec![0; buckets.len()])[*i] += r.try_get::<i64, _>("n")?;
        }
    }
    let series: Vec<Value> = series.into_iter().map(|(k, v)| json!({ "key": k, "values": v })).collect();
    Ok(json!({ "buckets": buckets, "series": series, "bucket_secs": width.num_seconds(), "from": from, "to": to }))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[tokio::test]
    async fn concurrent_requests_share_one_computation() {
        let (cache, n) = (Cache::default(), AtomicU32::new(0));
        let ask = |key: &str| {
            cache.get(key.to_string(), async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                Ok(json!(n.fetch_add(1, Ordering::SeqCst)))
            })
        };
        let (a, b) = tokio::join!(ask("x"), ask("x"));
        assert_eq!((a.ok(), b.ok()), (Some(json!(0)), Some(json!(0))));
        assert_eq!(ask("x").await.ok(), Some(json!(0)), "reused for a moment");
        assert_eq!(ask("y").await.ok(), Some(json!(1)), "another question, another answer");
        // an error is not kept
        assert!(cache.get("z".into(), async { Err(ApiError::not_found("x")) }).await.is_err());
        assert_eq!(ask("z").await.ok(), Some(json!(2)));
    }
}
