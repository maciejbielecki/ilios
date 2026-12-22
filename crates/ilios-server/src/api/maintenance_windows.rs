//! Maintenance windows (`/maintenance-windows`, REST.md "Maintenance
//! windows"). What a window does is in [`crate::maintenance_windows`].

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Duration, NaiveTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, check_time_zone, parse_time};
use super::suppressions::double;
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

/// Longest one-off window.
const MAX_DAYS: i64 = 31;
/// Monday first, as `isodow` counts.
pub const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/maintenance-windows", get(list).post(create))
        .route("/maintenance-windows/{id}", get(get_one).patch(update).delete(remove))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ScheduleBody {
    Once { starts_at: DateTime<Utc>, ends_at: DateTime<Utc> },
    Weekly { weekdays: Vec<String>, start_time: String, end_time: String, time_zone: String },
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    name: Option<String>,
    reason: Option<String>,
    enabled: Option<bool>,
    scope_type: Option<String>,
    #[serde(default, deserialize_with = "double")]
    scope_id: Option<Option<Uuid>>,
    schedule: Option<ScheduleBody>,
    hold_critical: Option<bool>,
}

/// Columns of a window. All schedule columns are set together.
#[derive(Default)]
struct Window {
    name: String,
    reason: String,
    enabled: bool,
    scope_type: String,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    hold_critical: bool,
    schedule: Schedule,
}

#[derive(Default)]
struct Schedule {
    starts_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    weekdays: Option<Vec<i16>>,
    start_time: Option<NaiveTime>,
    end_time: Option<NaiveTime>,
    time_zone: Option<String>,
}

impl Schedule {
    fn from_row(r: &PgRow) -> Result<Schedule, sqlx::Error> {
        Ok(Schedule {
            starts_at: r.try_get("starts_at")?,
            ends_at: r.try_get("ends_at")?,
            weekdays: r.try_get("weekdays")?,
            start_time: r.try_get("start_time")?,
            end_time: r.try_get("end_time")?,
            time_zone: r.try_get("time_zone")?,
        })
    }

    async fn check(conn: &mut PgConnection, b: &ScheduleBody) -> ApiResult<Schedule> {
        match b {
            ScheduleBody::Once { starts_at, ends_at } => {
                if ends_at <= starts_at {
                    return Err(ApiError::validation("schedule.ends_at", "the end must be after the start"));
                }
                if *ends_at <= Utc::now() {
                    return Err(ApiError::validation("schedule.ends_at", "the end is in the past"));
                }
                if *ends_at - *starts_at > Duration::days(MAX_DAYS) {
                    return Err(ApiError::validation("schedule.ends_at", format!("a window may last at most {MAX_DAYS} days")));
                }
                Ok(Schedule { starts_at: Some(*starts_at), ends_at: Some(*ends_at), ..Default::default() })
            }
            ScheduleBody::Weekly { weekdays, start_time, end_time, time_zone } => {
                let mut days = Vec::new();
                for d in weekdays {
                    let n = WEEKDAYS.iter().position(|w| w == d).ok_or_else(|| {
                        ApiError::validation("schedule.weekdays", format!("weekdays must be some of {}", WEEKDAYS.join(", ")))
                    })?;
                    days.push(n as i16 + 1);
                }
                days.sort_unstable();
                days.dedup();
                if days.is_empty() {
                    return Err(ApiError::validation("schedule.weekdays", "at least one weekday is required"));
                }
                Ok(Schedule {
                    weekdays: Some(days),
                    start_time: Some(parse_time("schedule.start_time", start_time)?),
                    end_time: Some(parse_time("schedule.end_time", end_time)?),
                    time_zone: Some(check_time_zone(conn, "schedule.time_zone", time_zone).await?),
                    ..Default::default()
                })
            }
        }
    }

    fn json(&self) -> Value {
        let hm = |t: Option<NaiveTime>| t.map(|t| t.format("%H:%M").to_string());
        match &self.weekdays {
            None => json!({ "type": "once", "starts_at": self.starts_at, "ends_at": self.ends_at }),
            Some(days) => json!({
                "type": "weekly",
                "weekdays": days.iter().filter_map(|d| WEEKDAYS.get((*d - 1) as usize)).collect::<Vec<_>>(),
                "start_time": hm(self.start_time), "end_time": hm(self.end_time), "time_zone": self.time_zone,
            }),
        }
    }
}

impl Window {
    /// Overlay what the request names, and check it.
    async fn apply(&mut self, conn: &mut PgConnection, b: &Body) -> ApiResult<()> {
        if let Some(n) = &b.name {
            self.name = bounded("name", n, 200)?;
        }
        if self.name.is_empty() {
            return Err(ApiError::validation("name", "name must not be empty"));
        }
        if let Some(r) = &b.reason {
            self.reason = bounded("reason", r, 2000)?;
        }
        self.enabled = b.enabled.unwrap_or(self.enabled);
        self.hold_critical = b.hold_critical.unwrap_or(self.hold_critical);
        if b.scope_type.is_some() || b.scope_id.is_some() {
            if let Some(t) = &b.scope_type {
                self.scope_type = t.clone();
            }
            let id = b.scope_id.flatten();
            let table = match (self.scope_type.as_str(), id) {
                ("all", None) => None,
                ("all", Some(_)) => return Err(ApiError::validation("scope_id", "scope_id must be null for the scope all")),
                ("system" | "agent", None) => {
                    return Err(ApiError::validation("scope_id", format!("scope_id is required for the scope {}", self.scope_type)));
                }
                ("system", Some(id)) => Some(("systems", id)),
                ("agent", Some(id)) => Some(("agents", id)),
                _ => return Err(ApiError::validation("scope_type", "scope_type must be all, system or agent")),
            };
            if let Some((table, id)) = table {
                let ok: bool =
                    sqlx::query_scalar(sqlf!("SELECT EXISTS (SELECT 1 FROM {table} WHERE id = $1)")).bind(id).fetch_one(&mut *conn).await?;
                if !ok {
                    return Err(ApiError::validation("scope_id", format!("{} does not exist", self.scope_type)));
                }
            }
            self.system_id = id.filter(|_| self.scope_type == "system");
            self.agent_id = id.filter(|_| self.scope_type == "agent");
        }
        if let Some(s) = &b.schedule {
            self.schedule = Schedule::check(conn, s).await?;
        }
        Ok(())
    }

    async fn store(&self, conn: &mut PgConnection, id: Uuid, by: Option<Uuid>) -> Result<(), sqlx::Error> {
        let s = &self.schedule;
        sqlx::query(
            "INSERT INTO maintenance_windows (id, name, reason, enabled, scope_type, system_id, agent_id, hold_critical, starts_at, ends_at,
                                              weekdays, start_time, end_time, time_zone, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, reason = EXCLUDED.reason, enabled = EXCLUDED.enabled,
                scope_type = EXCLUDED.scope_type, system_id = EXCLUDED.system_id, agent_id = EXCLUDED.agent_id,
                hold_critical = EXCLUDED.hold_critical, starts_at = EXCLUDED.starts_at, ends_at = EXCLUDED.ends_at,
                weekdays = EXCLUDED.weekdays, start_time = EXCLUDED.start_time, end_time = EXCLUDED.end_time,
                time_zone = EXCLUDED.time_zone, updated_at = now()",
        )
        .bind(id)
        .bind(&self.name)
        .bind(&self.reason)
        .bind(self.enabled)
        .bind(&self.scope_type)
        .bind(self.system_id)
        .bind(self.agent_id)
        .bind(self.hold_critical)
        .bind(s.starts_at)
        .bind(s.ends_at)
        .bind(&s.weekdays)
        .bind(s.start_time)
        .bind(s.end_time)
        .bind(&s.time_zone)
        .bind(by)
        .execute(conn)
        .await
        .map(|_| ())
    }

    fn details(&self) -> Value {
        json!({
            "name": self.name, "reason": self.reason, "enabled": self.enabled, "scope_type": self.scope_type,
            "scope_id": self.system_id.or(self.agent_id), "hold_critical": self.hold_critical, "schedule": self.schedule.json(),
        })
    }
}

const SELECT: &str = "SELECT w.*, s.name AS system_name, a.name AS agent_name, n.starts_at AS next_start, n.ends_at AS next_end,
        l.starts_at AS last_start, l.ends_at AS last_end, l.closed_at IS NULL AS last_open, l.incidents, l.agents
    FROM maintenance_windows w LEFT JOIN systems s ON s.id = w.system_id LEFT JOIN agents a ON a.id = w.agent_id
    LEFT JOIN LATERAL maintenance_occurrence(w, now()) n ON true
    LEFT JOIN LATERAL (
        SELECT o.starts_at, o.ends_at, o.closed_at, count(DISTINCT h.subject_id) FILTER (WHERE h.trigger <> 'agent_offline') AS incidents,
               count(DISTINCT h.subject_id) FILTER (WHERE h.trigger = 'agent_offline') AS agents
        FROM maintenance_occurrences o LEFT JOIN maintenance_held h ON h.occurrence_id = o.id
        WHERE o.window_id = w.id GROUP BY o.id ORDER BY o.starts_at DESC LIMIT 1) l ON true";
const ACTIVE: &str = "coalesce(w.enabled AND n.starts_at <= now(), false)";

fn row_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let next: Option<DateTime<Utc>> = r.try_get("next_start")?;
    let enabled: bool = r.try_get("enabled")?;
    let state = match next {
        _ if !enabled => "disabled",
        None => "over",
        Some(s) if s <= Utc::now() => "active",
        Some(_) => "scheduled",
    };
    let last = r.try_get::<Option<DateTime<Utc>>, _>("last_start")?.map(|s| -> Result<Value, sqlx::Error> {
        Ok(json!({
            "starts_at": s,
            "ends_at": r.try_get::<DateTime<Utc>, _>("last_end")?,
            "finished": !r.try_get::<bool, _>("last_open")?,
            "held_incidents": r.try_get::<i64, _>("incidents")?,
            "silent_agents": r.try_get::<i64, _>("agents")?,
        }))
    });
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "reason": r.try_get::<String, _>("reason")?,
        "enabled": enabled,
        "state": state,
        "scope_type": r.try_get::<String, _>("scope_type")?,
        "scope_id": r.try_get::<Option<Uuid>, _>("system_id")?.or(r.try_get("agent_id")?),
        "scope_name": r.try_get::<Option<String>, _>("system_name")?.or(r.try_get("agent_name")?),
        "schedule": Schedule::from_row(r)?.json(),
        "hold_critical": r.try_get::<bool, _>("hold_critical")?,
        "next": next.filter(|_| enabled).map(|s| Ok::<_, sqlx::Error>(json!({
            "starts_at": s, "ends_at": r.try_get::<DateTime<Utc>, _>("next_end")?,
        }))).transpose()?,
        "last": last.transpose()?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    active: Option<bool>,
}

async fn list(
    _a: Authorized<perm::RulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let filter = format!("($1::bool IS NULL OR {ACTIVE} = $1)");
    let total: i64 = sqlx::query_scalar(sqlf!(
        "SELECT count(*) FROM maintenance_windows w LEFT JOIN LATERAL maintenance_occurrence(w, now()) n ON true WHERE {filter}"
    ))
    .bind(q.active)
    .fetch_one(&st.db)
    .await?;
    let rows = sqlx::query(sqlf!(
        "{SELECT} WHERE {filter} ORDER BY (w.enabled AND n.ends_at IS NOT NULL) DESC, n.starts_at, w.created_at DESC, w.id LIMIT $2 OFFSET $3"
    ))
    .bind(q.active)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let items = rows.iter().map(row_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn fetch(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{SELECT} WHERE w.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("maintenance window"))?;
    Ok(row_json(&r)?)
}

async fn get_one(_a: Authorized<perm::RulesRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, id).await?))
}

/// Take a change into account at once. When that fails the periodic check
/// does it a few seconds later.
async fn sync(st: &AppState) {
    if let Err(e) = crate::maintenance_windows::sync(st).await {
        tracing::warn!("maintenance windows could not be checked: {e}");
    }
}

async fn create(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<impl IntoResponse> {
    if b.schedule.is_none() {
        return Err(ApiError::validation("schedule", "schedule is required"));
    }
    if b.scope_type.is_none() {
        return Err(ApiError::validation("scope_type", "scope_type is required: all, system or agent"));
    }
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let mut w = Window { enabled: true, ..Default::default() };
    w.apply(&mut tx, &b).await?;
    w.store(&mut tx, id, Some(auth.user_id)).await?;
    audit::append(&mut tx, &auth.audit("maintenance_window.create").target("maintenance_window", id).details(w.details())).await?;
    tx.commit().await?;
    sync(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch(&st, id).await?)))
}

async fn update(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Body>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let r = sqlx::query("SELECT * FROM maintenance_windows WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("maintenance window"))?;
    let mut w = Window {
        name: r.try_get("name")?,
        reason: r.try_get("reason")?,
        enabled: r.try_get("enabled")?,
        scope_type: r.try_get("scope_type")?,
        system_id: r.try_get("system_id")?,
        agent_id: r.try_get("agent_id")?,
        hold_critical: r.try_get("hold_critical")?,
        schedule: Schedule::from_row(&r)?,
    };
    w.apply(&mut tx, &b).await?;
    w.store(&mut tx, id, None).await?;
    audit::append(&mut tx, &auth.audit("maintenance_window.update").target("maintenance_window", id).details(w.details())).await?;
    tx.commit().await?;
    sync(&st).await;
    Ok(axum::Json(fetch(&st, id).await?))
}

async fn remove(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM maintenance_windows WHERE id = $1 RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("maintenance window"))?;
    audit::append(&mut tx, &auth.audit("maintenance_window.delete").target("maintenance_window", id).details(json!({ "name": name })))
        .await?;
    tx.commit().await?;
    sync(&st).await;
    Ok(StatusCode::NO_CONTENT)
}
