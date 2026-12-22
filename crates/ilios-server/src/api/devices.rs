//! Devices that send syslog messages (`/devices`, see [`crate::intake::syslog`]).

use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::common::bounded;
use super::suppressions::double;
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::intake::syslog::{self, address_text, parse_address};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/devices", get(list).post(create))
        .route("/devices/unknown", get(unknown))
        .route("/devices/{id}", get(get_one).patch(update).delete(remove))
}

const MAX_DEVICES: i64 = 1000;
const SELECT: &str =
    "SELECT d.id, d.address, d.description, d.silence_minutes, d.max_per_minute, a.name, a.system_id, s.name AS system_name,
    a.status, a.last_seen_at, a.created_at, a.updated_at
    FROM devices d JOIN agents a ON a.id = d.id JOIN systems s ON s.id = a.system_id";

fn row_json(st: &AppState, r: &PgRow) -> Result<Value, sqlx::Error> {
    let id: Uuid = r.try_get("id")?;
    let (seen, silence) = (r.try_get::<Option<DateTime<Utc>>, _>("last_seen_at")?, r.try_get::<Option<i32>, _>("silence_minutes")?);
    let device = syslog::of(st).device(id);
    let activity = device.as_ref().map(|d| &d.activity);
    let count = |f: fn(&syslog::Activity) -> u64| activity.map_or(0, |a| f(a));
    Ok(json!({
        "id": id,
        "name": r.try_get::<String, _>("name")?,
        "address": r.try_get::<String, _>("address")?,
        "description": r.try_get::<String, _>("description")?,
        "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<String, _>("system_name")?,
        "enabled": r.try_get::<String, _>("status")? == "active",
        "silence_minutes": silence,
        "max_per_minute": r.try_get::<i32, _>("max_per_minute")?,
        "last_message_at": seen,
        "silent": silence.zip(seen).map(|(m, t)| Utc::now() - t > Duration::minutes(m.into())),
        "received": count(|a| a.received.load(Ordering::Relaxed)),
        "dropped": count(|a| a.dropped.load(Ordering::Relaxed)),
        "last_dropped_at": activity.and_then(|a| a.last_dropped()),
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn list(_a: Authorized<perm::AgentsRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(sqlf!("{SELECT} ORDER BY lower(a.name), d.id")).fetch_all(&st.db).await?;
    let items = rows.iter().map(|r| row_json(&st, r)).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(json!({ "items": items, "listeners": syslog::of(&st).listeners() })))
}

async fn fetch(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{SELECT} WHERE d.id = $1")).bind(id).fetch_optional(&st.db).await?;
    Ok(row_json(st, &r.ok_or_else(|| ApiError::not_found("device"))?)?)
}

async fn get_one(_a: Authorized<perm::AgentsRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, id).await?))
}

/// Only for those who can register them: the samples are parts of messages.
async fn unknown(_a: Authorized<perm::AgentsWrite>, State(st): State<AppState>) -> impl IntoResponse {
    let (items, dropped) = syslog::of(&st).unknown();
    axum::Json(json!({ "items": items, "dropped": dropped }))
}

fn name_of(s: &str) -> ApiResult<String> {
    let name = bounded("name", s, 128)?;
    if name.is_empty() { Err(ApiError::validation("name", "name must not be empty")) } else { Ok(name) }
}

fn address_of(s: &str) -> ApiResult<String> {
    let net = parse_address(s)
        .ok_or_else(|| ApiError::validation("address", "address must be an IP address (192.0.2.1) or a network (192.0.2.0/24)"))?;
    let widest = if net.addr().is_ipv4() { 16 } else { 48 };
    if net.prefix_len() < widest || net.addr().is_unspecified() || net.addr().is_multicast() {
        return Err(ApiError::validation(
            "address",
            "only single addresses and networks of at most /16 (IPv4) or /48 (IPv6) can be registered",
        ));
    }
    Ok(address_text(&net))
}

fn silence_of(v: Option<i32>) -> ApiResult<Option<i32>> {
    match v {
        Some(m) if !(5..=10_080).contains(&m) => {
            Err(ApiError::validation("silence_minutes", "silence_minutes must be between 5 and 10080 (7 days), or null = do not report"))
        }
        v => Ok(v),
    }
}

fn rate_of(v: i32) -> ApiResult<i32> {
    if (1..=60_000).contains(&v) {
        Ok(v)
    } else {
        Err(ApiError::validation("max_per_minute", "max_per_minute must be between 1 and 60000"))
    }
}

async fn system_exists(conn: &mut PgConnection, id: Uuid) -> ApiResult<()> {
    let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(id).fetch_one(conn).await?;
    if ok { Ok(()) } else { Err(ApiError::validation("system_id", "system does not exist")) }
}

async fn address_is_free(conn: &mut PgConnection, address: &str, id: Uuid) -> ApiResult<()> {
    let taken: Option<String> =
        sqlx::query_scalar("SELECT a.name FROM devices d JOIN agents a ON a.id = d.id WHERE d.address = $1 AND d.id <> $2")
            .bind(address)
            .bind(id)
            .fetch_optional(conn)
            .await?;
    match taken {
        Some(name) => Err(ApiError::conflict("address_in_use", format!("{address} is already registered as {name}"))),
        None => Ok(()),
    }
}

/// The listeners must know a change at once; they read the table again every
/// minute anyway.
async fn applied(st: &AppState) {
    if let Err(e) = syslog::reload(st).await {
        tracing::warn!("reading the syslog devices: {e}");
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
    address: String,
    system_id: Uuid,
    description: Option<String>,
    silence_minutes: Option<i32>,
    max_per_minute: Option<i32>,
}

async fn create(
    auth: Authorized<perm::AgentsWrite>,
    State(st): State<AppState>,
    Json(b): Json<CreateBody>,
) -> ApiResult<impl IntoResponse> {
    // from now on the server accepts input from this address
    auth.require_session()?;
    let (name, address) = (name_of(&b.name)?, address_of(&b.address)?);
    let description = bounded("description", b.description.as_deref().unwrap_or(""), 2000)?;
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    system_exists(&mut tx, b.system_id).await?;
    address_is_free(&mut tx, &address, id).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM devices").fetch_one(&mut *tx).await?;
    if count >= MAX_DEVICES {
        return Err(ApiError::conflict("too_many_devices", format!("at most {MAX_DEVICES} devices are possible")));
    }
    // 'linux' only because every event names one of two systems
    sqlx::query("INSERT INTO agents (id, system_id, name, os_family, kind) VALUES ($1, $2, $3, 'linux', 'device')")
        .bind(id)
        .bind(b.system_id)
        .bind(&name)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO devices (id, address, description, silence_minutes, max_per_minute) VALUES ($1, $2, $3, $4, $5)")
        .bind(id)
        .bind(&address)
        .bind(&description)
        .bind(silence_of(b.silence_minutes)?)
        .bind(rate_of(b.max_per_minute.unwrap_or(6000))?)
        .execute(&mut *tx)
        .await?;
    let details = json!({ "name": name, "address": address, "system_id": b.system_id });
    audit::append(&mut tx, &auth.audit("device.create").target("device", id).details(details)).await?;
    tx.commit().await?;
    applied(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch(&st, id).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    name: Option<String>,
    address: Option<String>,
    system_id: Option<Uuid>,
    description: Option<String>,
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "double")]
    silence_minutes: Option<Option<i32>>,
    max_per_minute: Option<i32>,
}

async fn update(
    auth: Authorized<perm::AgentsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let name = b.name.as_deref().map(name_of).transpose()?;
    let address = b.address.as_deref().map(address_of).transpose()?;
    let description = b.description.as_deref().map(|d| bounded("description", d, 2000)).transpose()?;
    let silence = b.silence_minutes.map(silence_of).transpose()?;
    let rate = b.max_per_minute.map(rate_of).transpose()?;
    let mut tx = st.db.begin().await?;
    sqlx::query("SELECT 1 FROM devices d JOIN agents a ON a.id = d.id WHERE d.id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    if let Some(s) = b.system_id {
        system_exists(&mut tx, s).await?;
    }
    if let Some(a) = &address {
        address_is_free(&mut tx, a, id).await?;
    }
    sqlx::query(
        "UPDATE agents SET name = COALESCE($2, name), system_id = COALESCE($3, system_id),
            status = CASE WHEN $4 THEN 'active' WHEN NOT $4 THEN 'disabled' ELSE status END, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(b.system_id)
    .bind(b.enabled)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE devices SET address = COALESCE($2, address), description = COALESCE($3, description),
            silence_minutes = CASE WHEN $4 THEN $5 ELSE silence_minutes END, max_per_minute = COALESCE($6, max_per_minute) WHERE id = $1",
    )
    .bind(id)
    .bind(&address)
    .bind(&description)
    .bind(silence.is_some())
    .bind(silence.flatten())
    .bind(rate)
    .execute(&mut *tx)
    .await?;
    let details = json!({ "name": name, "address": address, "system_id": b.system_id, "enabled": b.enabled,
        "silence_minutes": silence, "max_per_minute": rate });
    audit::append(&mut tx, &auth.audit("device.update").target("device", id).details(details)).await?;
    tx.commit().await?;
    applied(&st).await;
    Ok(axum::Json(fetch(&st, id).await?))
}

async fn remove(auth: Authorized<perm::AgentsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("DELETE FROM agents a USING devices d WHERE d.id = a.id AND a.id = $1 RETURNING a.name, d.address")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("device"))?;
    let details = json!({ "name": row.try_get::<String, _>("name")?, "address": row.try_get::<String, _>("address")? });
    audit::append(&mut tx, &auth.audit("device.delete").target("device", id).details(details)).await?;
    tx.commit().await?;
    applied(&st).await;
    Ok(StatusCode::NO_CONTENT)
}
