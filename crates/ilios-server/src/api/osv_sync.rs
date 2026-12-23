//! Settings and state of the OSV synchronisation (`/vulnerabilities/sync`,
//! see [`crate::intake::osv_sync`]).

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ilios_core::Permission;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use super::common::bounded;
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json};
use crate::intake::osv_sync::{self, ECOSYSTEMS};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/vulnerabilities/sync", get(show).put(set)).route("/vulnerabilities/sync/run", post(run))
}

async fn state_json(st: &AppState, auth: &AuthContext) -> ApiResult<Value> {
    let s = sqlx::query("SELECT enabled, base_url, interval_hours FROM osv_sync").fetch_one(&st.db).await?;
    let enabled: bool = s.try_get("enabled")?;
    let rows = sqlx::query("SELECT * FROM osv_ecosystems ORDER BY lower(ecosystem)").fetch_all(&st.db).await?;
    let mut selected = Vec::new();
    for r in &rows {
        let at = |k: &str| r.try_get::<Option<DateTime<Utc>>, _>(k);
        selected.push(json!({
            "ecosystem": r.try_get::<String, _>("ecosystem")?,
            "last_result": r.try_get::<String, _>("last_result")?,
            "last_error": r.try_get::<String, _>("last_error")?,
            "last_counts": r.try_get::<Value, _>("last_counts")?,
            "failures": r.try_get::<i32, _>("failures")?,
            "next_run_at": enabled.then(|| at("next_run_at")).transpose()?,
            "last_attempt_at": at("last_attempt_at")?,
            "last_success_at": at("last_success_at")?,
            "last_changed_at": at("last_changed_at")?,
        }));
    }
    let base_url = auth.has(Permission::RulesWrite).then(|| s.try_get::<String, _>("base_url")).transpose()?;
    Ok(json!({
        "enabled": enabled,
        "base_url": base_url,
        "interval_hours": s.try_get::<i32, _>("interval_hours")?,
        "ecosystems": selected,
        "available": ECOSYSTEMS.iter().map(|(n, used)| json!({ "ecosystem": n, "in_inventory": used })).collect::<Vec<_>>(),
    }))
}

async fn show(auth: Authorized<perm::RulesRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(state_json(&st, &auth).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    enabled: Option<bool>,
    base_url: Option<String>,
    interval_hours: Option<i32>,
    ecosystems: Option<Vec<String>>,
}

async fn set(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<SetBody>) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let base_url = b.base_url.as_deref().map(|u| bounded("base_url", u, 1024)).transpose()?;
    if let Some(u) = &base_url {
        ilios_notify::http::parse_service_url("base_url", u).map_err(|e| ApiError::validation("base_url", e.to_string()))?;
        if u.contains('?') {
            return Err(ApiError::validation("base_url", "the address must not contain a query"));
        }
    }
    if b.interval_hours.is_some_and(|h| !(1..=168).contains(&h)) {
        return Err(ApiError::validation("interval_hours", "must be between 1 and 168"));
    }
    if let Some(e) = b.ecosystems.iter().flatten().find(|e| !ECOSYSTEMS.iter().any(|(n, _)| n == e)) {
        return Err(ApiError::validation("ecosystems", format!("unknown ecosystem {e:?}")));
    }
    let mut tx = st.db.begin().await?;
    let old = sqlx::query("SELECT enabled, base_url, interval_hours FROM osv_sync FOR UPDATE").fetch_one(&mut *tx).await?;
    let moved = base_url.as_ref().is_some_and(|u| old.try_get::<String, _>("base_url").is_ok_and(|o| o != *u));
    let sooner = b.interval_hours.is_some_and(|h| old.try_get::<i32, _>("interval_hours").is_ok_and(|o| h < o));
    sqlx::query(
        "UPDATE osv_sync SET enabled = COALESCE($1, enabled), base_url = COALESCE($2, base_url),
            interval_hours = COALESCE($3, interval_hours), updated_at = now()",
    )
    .bind(b.enabled)
    .bind(&base_url)
    .bind(b.interval_hours)
    .execute(&mut *tx)
    .await?;
    if let Some(list) = &b.ecosystems {
        sqlx::query("DELETE FROM osv_ecosystems WHERE ecosystem <> ALL($1)").bind(list).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO osv_ecosystems (ecosystem) SELECT DISTINCT unnest($1::text[]) ON CONFLICT DO NOTHING")
            .bind(list)
            .execute(&mut *tx)
            .await?;
    }
    if moved {
        // another source may be older or newer: compare everything once
        sqlx::query(
            "UPDATE osv_ecosystems SET etag = NULL, changed_until = NULL, failures = 0, revision = revision + 1, next_run_at = now()",
        )
        .execute(&mut *tx)
        .await?;
    } else if sooner {
        sqlx::query(
            "UPDATE osv_ecosystems SET next_run_at = LEAST(next_run_at, COALESCE(last_attempt_at, now()) + make_interval(hours => $1))",
        )
        .bind(b.interval_hours)
        .execute(&mut *tx)
        .await?;
    }
    let host = base_url.as_deref().and_then(|u| ilios_notify::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_string));
    let details = json!({ "enabled": b.enabled, "host": host, "interval_hours": b.interval_hours, "ecosystems": b.ecosystems });
    audit::append(&mut tx, &auth.audit("vulnerability.sync_settings").details(details)).await?;
    tx.commit().await?;
    osv_sync::wake(&st);
    Ok(axum::Json(state_json(&st, &auth).await?))
}

/// Update every chosen ecosystem now, in the background.
async fn run(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE osv_ecosystems SET next_run_at = now() WHERE (SELECT enabled FROM osv_sync)")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::conflict("sync_disabled", "switch the synchronisation on and choose an ecosystem first"));
    }
    audit::append(&mut tx, &auth.audit("vulnerability.sync_run")).await?;
    tx.commit().await?;
    osv_sync::wake(&st);
    Ok((StatusCode::ACCEPTED, axum::Json(state_json(&st, &auth).await?)))
}
