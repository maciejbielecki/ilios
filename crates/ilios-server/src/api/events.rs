//! Events and telemetry (`events:read`): keyset-paginated list, single
//! event, top-N values and histograms. Every query is bounded by a time
//! window on `ts` so PostgreSQL prunes day partitions.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::{PgRow, Postgres};
use sqlx::{QueryBuilder, Row};
use uuid::Uuid;

use super::common::{bucket_starts, bucket_width, comma_list, like_escape, parse_severity, severity_str, time_window};
use crate::auth::{Authorized, perm};
use crate::db::limits::heavy_read;
use crate::error::{ApiError, ApiResult, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/events", get(list))
        .route("/events/top", get(top))
        .route("/events/histogram", get(histogram))
        .route("/events/{id}", get(get_one))
}

/// Filters shared by list / top / histogram.
#[derive(Deserialize, Default)]
struct Filters {
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    os: Option<String>,
    category: Option<String>,
    action: Option<String>,
    module: Option<String>,
    outcome: Option<String>,
    severity_min: Option<String>,
    host: Option<String>,
    user: Option<String>,
    process: Option<String>,
    ip: Option<String>,
    path: Option<String>,
    q: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

fn nonempty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl Filters {
    fn window(&self, st: &AppState) -> ApiResult<(DateTime<Utc>, DateTime<Utc>)> {
        let hours = st.settings.get_i64("events.default_range_hours").max(1);
        time_window(nonempty(&self.range), self.from, self.to, Duration::hours(hours))
    }

    /// Append ` AND ...` conditions (table alias `e`).
    fn push(&self, qb: &mut QueryBuilder<Postgres>, from: DateTime<Utc>, to: DateTime<Utc>) -> ApiResult<()> {
        qb.push(" e.ts >= ").push_bind(from).push(" AND e.ts < ").push_bind(to);
        if let Some(v) = self.system_id {
            qb.push(" AND e.system_id = ").push_bind(v);
        }
        if let Some(v) = self.agent_id {
            qb.push(" AND e.agent_id = ").push_bind(v);
        }
        if let Some(v) = nonempty(&self.os) {
            if !["windows", "linux"].contains(&v) {
                return Err(ApiError::validation("os", "os must be windows or linux"));
            }
            qb.push(" AND e.os = ").push_bind(v.to_string());
        }
        for (field, col, val) in [
            ("category", "category", &self.category),
            ("action", "action", &self.action),
            ("module", "module", &self.module),
            ("outcome", "outcome", &self.outcome),
        ] {
            let list = comma_list(val.as_deref());
            if list.len() > 50 {
                return Err(ApiError::validation(field, "at most 50 values"));
            }
            if !list.is_empty() {
                qb.push(format!(" AND e.{col} = ANY(")).push_bind(list).push(")");
            }
        }
        if let Some(v) = nonempty(&self.severity_min) {
            qb.push(" AND e.severity >= ").push_bind(parse_severity("severity_min", v)?.as_i16());
        }
        for (field, col, val) in
            [("host", "host", &self.host), ("user", "actor_user", &self.user), ("process", "process_name", &self.process)]
        {
            if let Some(v) = nonempty(val) {
                if v.len() > 512 {
                    return Err(ApiError::validation(field, "value too long"));
                }
                qb.push(format!(" AND lower(e.{col}) = lower(")).push_bind(v.to_string()).push(")");
            }
        }
        if let Some(v) = nonempty(&self.ip) {
            if v.len() > 64 {
                return Err(ApiError::validation("ip", "value too long"));
            }
            qb.push(" AND (e.src_ip = ").push_bind(v.to_string()).push(" OR e.dst_ip = ").push_bind(v.to_string()).push(")");
        }
        if let Some(v) = nonempty(&self.path) {
            if v.len() > 1024 {
                return Err(ApiError::validation("path", "value too long"));
            }
            qb.push(" AND e.file_path ILIKE ").push_bind(format!("%{}%", like_escape(v)));
        }
        if let Some(v) = nonempty(&self.q) {
            if v.len() > 512 {
                return Err(ApiError::validation("q", "value too long"));
            }
            let p = format!("%{}%", like_escape(v));
            // Every searched field is a projected column: the planner has statistics for it and no
            // row's `data` document is read. Rows stored before the `process_cmdline` column existed
            // (migration 0012) have NULL there; for those, and only when the row has process
            // information at all, the command line is read from `data`. Such rows leave with retention.
            qb.push(" AND (e.message ILIKE ")
                .push_bind(p.clone())
                .push(" OR e.process_name ILIKE ")
                .push_bind(p.clone())
                .push(" OR e.file_path ILIKE ")
                .push_bind(p.clone())
                .push(" OR e.process_cmdline ILIKE ")
                .push_bind(p.clone())
                .push(" OR (e.process_cmdline IS NULL AND e.process_name IS NOT NULL AND e.data->'process'->>'cmdline' ILIKE ")
                .push_bind(p)
                .push("))");
        }
        Ok(())
    }
}

/// Columns of an event list row (alias `e`, joined `a` agents, `s` systems).
const ROW_COLS: &str =
    "e.id, e.ts, e.received_at, e.agent_id, a.name AS agent_name, a.kind AS agent_kind, e.system_id, s.name AS system_name, e.os, e.host,
    e.module, e.category, e.action, e.outcome, e.severity, e.message, e.actor_user, e.process_name, e.process_pid, e.file_path,
    e.src_ip, e.dst_ip, e.dst_port, e.data";

fn row_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "ts": r.try_get::<DateTime<Utc>, _>("ts")?,
        "received_at": r.try_get::<DateTime<Utc>, _>("received_at")?,
        "agent_id": r.try_get::<Uuid, _>("agent_id")?,
        "agent_name": r.try_get::<Option<String>, _>("agent_name")?,
        "agent_kind": r.try_get::<Option<String>, _>("agent_kind")?,
        "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<Option<String>, _>("system_name")?,
        "os": r.try_get::<String, _>("os")?,
        "host": r.try_get::<String, _>("host")?,
        "module": r.try_get::<String, _>("module")?,
        "category": r.try_get::<String, _>("category")?,
        "action": r.try_get::<String, _>("action")?,
        "outcome": r.try_get::<String, _>("outcome")?,
        "severity": severity_str(r.try_get::<i16, _>("severity")?),
        "message": r.try_get::<String, _>("message")?,
        "actor_user": r.try_get::<Option<String>, _>("actor_user")?,
        "process_name": r.try_get::<Option<String>, _>("process_name")?,
        "process_pid": r.try_get::<Option<i32>, _>("process_pid")?,
        "file_path": r.try_get::<Option<String>, _>("file_path")?,
        "src_ip": r.try_get::<Option<String>, _>("src_ip")?,
        "dst_ip": r.try_get::<Option<String>, _>("dst_ip")?,
        "dst_port": r.try_get::<Option<i32>, _>("dst_port")?,
        "data": r.try_get::<Value, _>("data")?,
    }))
}

/// Opaque keyset cursor: base64url(`<ts micros>:<uuid>`).
fn encode_cursor(ts: DateTime<Utc>, id: Uuid) -> String {
    URL_SAFE_NO_PAD.encode(format!("{}:{id}", ts.timestamp_micros()))
}

fn decode_cursor(c: &str) -> ApiResult<(DateTime<Utc>, Uuid)> {
    let bad = || ApiError::validation("cursor", "invalid cursor");
    let raw = URL_SAFE_NO_PAD.decode(c.as_bytes()).map_err(|_| bad())?;
    let s = String::from_utf8(raw).map_err(|_| bad())?;
    let (t, id) = s.split_once(':').ok_or_else(bad)?;
    let ts = DateTime::<Utc>::from_timestamp_micros(t.parse().map_err(|_| bad())?).ok_or_else(bad)?;
    Ok((ts, id.parse().map_err(|_| bad())?))
}

#[derive(Deserialize)]
struct ListExtra {
    limit: Option<i64>,
    cursor: Option<String>,
}

async fn list(
    auth: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Query(f): Query<Filters>,
    Query(x): Query<ListExtra>,
) -> ApiResult<impl IntoResponse> {
    let limit = x.limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::validation("limit", "limit must be between 1 and 1000"));
    }
    let (from, to) = f.window(&st)?;
    let mut qb = QueryBuilder::<Postgres>::new(format!(
        "SELECT {ROW_COLS} FROM events e LEFT JOIN agents a ON a.id = e.agent_id LEFT JOIN systems s ON s.id = e.system_id WHERE"
    ));
    f.push(&mut qb, from, to)?;
    if let Some(c) = x.cursor.as_deref().filter(|c| !c.is_empty()) {
        let (cts, cid) = decode_cursor(c)?;
        qb.push(" AND (e.ts, e.id) < (").push_bind(cts).push(", ").push_bind(cid).push(")");
    }
    qb.push(" ORDER BY e.ts DESC, e.id DESC LIMIT ").push_bind(limit + 1);
    let _turn = heavy_read(&st, auth.user_id).await?;
    let rows = qb.build().fetch_all(&st.db).await?;
    let more = rows.len() as i64 > limit;
    let mut items = Vec::with_capacity(rows.len().min(limit as usize));
    let mut last = None;
    for r in rows.iter().take(limit as usize) {
        last = Some((r.try_get::<DateTime<Utc>, _>("ts")?, r.try_get::<Uuid, _>("id")?));
        items.push(row_json(r)?);
    }
    let next = if more { last.map(|(t, i)| encode_cursor(t, i)) } else { None };
    Ok(axum::Json(json!({ "items": items, "next_cursor": next, "from": from, "to": to })))
}

#[derive(Deserialize)]
struct OneQuery {
    ts: Option<DateTime<Utc>>,
}

async fn get_one(
    _a: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<OneQuery>,
) -> ApiResult<impl IntoResponse> {
    let sql = format!(
        "SELECT {ROW_COLS} FROM events e LEFT JOIN agents a ON a.id = e.agent_id LEFT JOIN systems s ON s.id = e.system_id
         WHERE e.id = $1 AND ($2::timestamptz IS NULL OR e.ts = $2) LIMIT 1"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(q.ts)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("event"))?;
    Ok(axum::Json(row_json(&r)?))
}

/// `/events/top?field=` → column.
fn top_column(field: &str) -> Option<&'static str> {
    Some(match field {
        "process_name" => "process_name",
        "dst_ip" => "dst_ip",
        "src_ip" => "src_ip",
        "file_path" => "file_path",
        "actor_user" => "actor_user",
        "action" => "action",
        "module" => "module",
        "host" => "host",
        "category" => "category",
        "outcome" => "outcome",
        "os" => "os",
        _ => return None,
    })
}

#[derive(Deserialize)]
struct TopExtra {
    field: Option<String>,
    limit: Option<i64>,
}

async fn top(
    auth: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Query(f): Query<Filters>,
    Query(x): Query<TopExtra>,
) -> ApiResult<impl IntoResponse> {
    let field = x.field.as_deref().unwrap_or("");
    let col = top_column(field).ok_or_else(|| {
        ApiError::validation(
            "field",
            "field must be one of process_name, dst_ip, src_ip, file_path, actor_user, action, module, host, category, outcome, os",
        )
    })?;
    let limit = x.limit.unwrap_or(10);
    if !(1..=100).contains(&limit) {
        return Err(ApiError::validation("limit", "limit must be between 1 and 100"));
    }
    let (from, to) = f.window(&st)?;
    let mut qb = QueryBuilder::<Postgres>::new(format!("SELECT e.{col} AS value, count(*) AS count FROM events e WHERE"));
    f.push(&mut qb, from, to)?;
    qb.push(format!(" AND e.{col} IS NOT NULL AND e.{col} <> '' GROUP BY e.{col} ORDER BY count(*) DESC, e.{col} LIMIT ")).push_bind(limit);
    let _turn = heavy_read(&st, auth.user_id).await?;
    let rows = qb.build().fetch_all(&st.db).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(json!({ "value": r.try_get::<String, _>("value")?, "count": r.try_get::<i64, _>("count")? }));
    }
    Ok(axum::Json(out))
}

#[derive(Deserialize)]
struct HistExtra {
    bucket: Option<String>,
    group_by: Option<String>,
}

/// `/events/histogram` grouping keys.
fn group_column(g: &str) -> Option<&'static str> {
    Some(match g {
        "category" => "e.category",
        "severity" => "e.severity",
        "os" => "e.os",
        "module" => "e.module",
        "outcome" => "e.outcome",
        "system" => "e.system_id",
        "agent" => "e.agent_id",
        "none" => "NULL",
        _ => return None,
    })
}

async fn histogram(
    auth: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Query(f): Query<Filters>,
    Query(x): Query<HistExtra>,
) -> ApiResult<impl IntoResponse> {
    let (from, to) = f.window(&st)?;
    let width = bucket_width(nonempty(&x.bucket), from, to)?;
    let group = nonempty(&x.group_by).unwrap_or("category");
    let gcol = group_column(group).ok_or_else(|| {
        ApiError::validation("group_by", "group_by must be category, severity, os, module, outcome, system, agent or none")
    })?;
    let mut qb = QueryBuilder::<Postgres>::new(format!("SELECT ({gcol})::text AS k, date_bin(make_interval(secs => "));
    qb.push_bind(width.num_seconds() as f64).push("), e.ts, TIMESTAMPTZ '1970-01-01 00:00:00+00') AS b, count(*) AS n FROM events e WHERE");
    f.push(&mut qb, from, to)?;
    qb.push(" GROUP BY 1, 2");
    let _turn = heavy_read(&st, auth.user_id).await?;
    let rows = qb.build().fetch_all(&st.db).await?;
    let buckets = bucket_starts(from, to, width);
    let index: BTreeMap<DateTime<Utc>, usize> = buckets.iter().enumerate().map(|(i, b)| (*b, i)).collect();
    let mut series: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for r in rows {
        let k: Option<String> = r.try_get("k")?;
        let key = match (group, k) {
            ("severity", Some(s)) => s.parse::<i16>().map(|v| severity_str(v).to_string()).unwrap_or(s),
            ("none", _) => "events".to_string(),
            (_, Some(s)) => s,
            (_, None) => "unknown".to_string(),
        };
        let b: DateTime<Utc> = r.try_get("b")?;
        let n: i64 = r.try_get("n")?;
        if let Some(i) = index.get(&b) {
            series.entry(key).or_insert_with(|| vec![0; buckets.len()])[*i] += n;
        }
    }
    let series: Vec<Value> = series.into_iter().map(|(k, v)| json!({ "key": k, "values": v })).collect();
    Ok(axum::Json(json!({ "buckets": buckets, "series": series, "bucket_secs": width.num_seconds(), "from": from, "to": to })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip_and_rejects_garbage() {
        let ts = DateTime::<Utc>::from_timestamp_micros(1_750_000_000_123_456).unwrap_or_default();
        let id = Uuid::now_v7();
        let c = encode_cursor(ts, id);
        let (t2, i2) = decode_cursor(&c).map_err(|e| e.message).unwrap_or_default();
        assert_eq!((t2, i2), (ts, id));
        assert!(decode_cursor("!!!").is_err());
        assert!(decode_cursor(&URL_SAFE_NO_PAD.encode("x:y")).is_err());
    }

    #[test]
    fn whitelists() {
        assert_eq!(top_column("dst_ip"), Some("dst_ip"));
        assert!(top_column("data; DROP TABLE").is_none());
        assert!(group_column("severity").is_some());
        assert!(group_column("x").is_none());
    }
}
