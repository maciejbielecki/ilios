//! The periodic summary (`/summary`, REST.md "Summary"); see
//! [`crate::summary`]. Whoever configures notifications configures it.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::Utc;
use ilios_notify::Trigger;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::common::check_time_zone;
use super::maintenance_windows::WEEKDAYS;
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json};
use crate::notify_service::{self, outbox};
use crate::state::AppState;
use crate::summary::Schedule;

pub fn router() -> Router<AppState> {
    Router::new().route("/summary", get(read).put(write)).route("/summary/send", post(send_now))
}

async fn schedule_json(st: &AppState) -> ApiResult<Value> {
    let mut conn = st.db.acquire().await?;
    let s = Schedule::load(&mut *conn).await?;
    let (_, next) = s.due(&mut *conn, Utc::now()).await?;
    // a deleted channel does not count any more
    let channels: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM notification_channels WHERE id = ANY($1) ORDER BY name")
        .bind(&s.channel_ids)
        .fetch_all(&mut *conn)
        .await?;
    Ok(json!({
        "enabled": s.enabled,
        "frequency": s.frequency,
        "weekday": WEEKDAYS.get((s.weekday - 1) as usize),
        "hour": s.hour,
        "time_zone": s.time_zone,
        "channel_ids": channels,
        "next_at": s.enabled.then_some(next),
        "last_period_end": s.period_end,
    }))
}

async fn read(_a: Authorized<perm::IntegrationsRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(schedule_json(&st).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    enabled: bool,
    frequency: String,
    #[serde(default)]
    weekday: Option<String>,
    hour: i16,
    time_zone: String,
    channel_ids: Vec<Uuid>,
}

async fn write(auth: Authorized<perm::IntegrationsWrite>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<impl IntoResponse> {
    if !["daily", "weekly"].contains(&b.frequency.as_str()) {
        return Err(ApiError::validation("frequency", "frequency must be daily or weekly"));
    }
    if !(0..=23).contains(&b.hour) {
        return Err(ApiError::validation("hour", "hour must be between 0 and 23"));
    }
    let weekday = b.weekday.as_deref().unwrap_or("mon");
    let weekday = WEEKDAYS
        .iter()
        .position(|w| *w == weekday)
        .ok_or_else(|| ApiError::validation("weekday", format!("weekday must be one of {}", WEEKDAYS.join(", "))))?
        as i16
        + 1;
    let mut channels = b.channel_ids.clone();
    channels.sort();
    channels.dedup();
    if b.enabled && channels.is_empty() {
        return Err(ApiError::validation("channel_ids", "choose at least one channel"));
    }
    let mut tx = st.db.begin().await?;
    let zone = check_time_zone(&mut tx, "time_zone", &b.time_zone).await?;
    let known: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_channels WHERE id = ANY($1)").bind(&channels).fetch_one(&mut *tx).await?;
    if known != channels.len() as i64 {
        return Err(ApiError::validation("channel_ids", "unknown channel id"));
    }
    // A due time that has passed already is not made up for. A summary that is switched on starts afresh.
    sqlx::query(
        "UPDATE summary_schedule SET settled_until = CASE WHEN enabled AND (frequency, weekday, hour, time_zone) = ($2, $3, $4, $5)
                THEN settled_until ELSE now() END,
            period_end = CASE WHEN enabled THEN period_end END,
            enabled = $1, frequency = $2, weekday = $3, hour = $4, time_zone = $5, channel_ids = $6, updated_by = $7, updated_at = now()",
    )
    .bind(b.enabled)
    .bind(&b.frequency)
    .bind(weekday)
    .bind(b.hour)
    .bind(&zone)
    .bind(&channels)
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("summary.update").details(json!({ "enabled": b.enabled, "frequency": b.frequency, "weekday": weekday, "hour": b.hour,
            "time_zone": zone, "channel_ids": channels })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(schedule_json(&st).await?))
}

/// A summary of the last day or week up to now, outside of the schedule.
async fn send_now(auth: Authorized<perm::IntegrationsWrite>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let s = Schedule::load(&mut *tx).await?;
    let usable: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_channels WHERE enabled AND id = ANY($1)")
        .bind(&s.channel_ids)
        .fetch_one(&mut *tx)
        .await?;
    if usable == 0 {
        return Err(ApiError::conflict("no_channel", "save the summary with at least one enabled channel first"));
    }
    let now = Utc::now();
    outbox::enqueue_for(&mut tx, Trigger::Summary, None, json!({ "from": now - s.period(), "to": now, "manual": true })).await?;
    audit::append(&mut tx, &auth.audit("summary.send").details(json!({ "channel_ids": s.channel_ids }))).await?;
    tx.commit().await?;
    notify_service::wake(&st);
    Ok((StatusCode::ACCEPTED, axum::Json(json!({ "channels": usable }))))
}
