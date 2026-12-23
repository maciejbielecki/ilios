//! Scheduled threat lists (`/threat-lists`, see [`crate::intake::threat_lists`]).

use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ilios_core::{Permission, Severity};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::common::{bounded, parse_severity, severity_str};
use super::suppressions::double;
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::intake::list_parse::{ListFormat, ListKind};
use crate::intake::threat_lists::{self as lists, SUGGESTIONS, Source};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/threat-lists", get(list).post(create))
        .route("/threat-lists/suggestions", get(suggestions))
        .route("/threat-lists/preview", post(preview))
        .route("/threat-lists/{id}", get(get_one).patch(update).delete(remove))
        .route("/threat-lists/{id}/run", post(run))
}

const MAX_LISTS: i64 = 50;
/// Must end before the request times out.
const PREVIEW_TIMEOUT: Duration = Duration::from_secs(15);

fn row_json(auth: &AuthContext, r: &PgRow) -> Result<Value, sqlx::Error> {
    let at = |k: &str| r.try_get::<Option<DateTime<Utc>>, _>(k);
    let (enabled, valid_until) = (r.try_get::<bool, _>("enabled")?, at("valid_until")?);
    // somebody may have written an access key into the address
    let url = auth.has(Permission::RulesWrite).then(|| r.try_get::<String, _>("url")).transpose()?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "source": r.try_get::<String, _>("source")?,
        "url": url,
        "has_secret": r.try_get::<Option<Vec<u8>>, _>("secret_enc")?.is_some(),
        "kind": r.try_get::<String, _>("kind")?,
        "format": r.try_get::<String, _>("format")?,
        "csv_column": r.try_get::<Option<i32>, _>("csv_column")?,
        "severity": severity_str(r.try_get("severity")?),
        "description": r.try_get::<String, _>("description")?,
        "enabled": enabled,
        "interval_hours": r.try_get::<i32, _>("interval_hours")?,
        "keep_days": r.try_get::<i32, _>("keep_days")?,
        "max_entries": r.try_get::<i32, _>("max_entries")?,
        "last_result": r.try_get::<String, _>("last_result")?,
        "last_error": r.try_get::<String, _>("last_error")?,
        "last_counts": r.try_get::<Value, _>("last_counts")?,
        "failures": r.try_get::<i32, _>("failures")?,
        "entries": r.try_get::<i32, _>("entries")?,
        "active": enabled && valid_until.is_some_and(|t| t > Utc::now()),
        "valid_until": valid_until,
        "next_run_at": enabled.then(|| at("next_run_at")).transpose()?,
        "last_attempt_at": at("last_attempt_at")?,
        "last_success_at": at("last_success_at")?,
        "last_changed_at": at("last_changed_at")?,
        "created_at": at("created_at")?,
        "updated_at": at("updated_at")?,
    }))
}

async fn list(auth: Authorized<perm::RulesRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query("SELECT * FROM threat_lists ORDER BY lower(name)").fetch_all(&st.db).await?;
    let items = rows.iter().map(|r| row_json(&auth, r)).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(json!({ "items": items })))
}

async fn fetch(st: &AppState, auth: &AuthContext, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query("SELECT * FROM threat_lists WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("threat list"))?;
    Ok(row_json(auth, &r)?)
}

async fn get_one(auth: Authorized<perm::RulesRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, &auth, id).await?))
}

async fn suggestions(_a: Authorized<perm::RulesRead>) -> impl IntoResponse {
    let items: Vec<Value> = SUGGESTIONS
        .iter()
        .map(|s| {
            json!({ "name": s.name, "url": s.url, "kind": s.kind, "format": s.format, "csv_column": s.csv_column,
                "interval_hours": s.interval_hours, "needs_secret": s.needs_secret, "license": s.license,
                "terms_url": s.terms_url, "note": s.note })
        })
        .collect();
    axum::Json(json!({ "items": items }))
}

fn kind_of(s: &str) -> ApiResult<ListKind> {
    ListKind::parse(s).ok_or_else(|| ApiError::validation("kind", format!("kind must be one of {}", ListKind::NAMES.join(", "))))
}

fn format_of(format: &str, column: Option<i32>) -> ApiResult<ListFormat> {
    match format {
        "text" => Ok(ListFormat::Text),
        "csv" => match column {
            Some(c @ 1..=100) => Ok(ListFormat::Csv { column: c as usize }),
            _ => Err(ApiError::validation("csv_column", "a CSV list needs the number of the column with the values (1 to 100)")),
        },
        _ => Err(ApiError::validation("format", "format must be text or csv")),
    }
}

fn url_of(url: &str, secret: Option<&str>) -> ApiResult<String> {
    let url = bounded("url", url, 2048)?;
    lists::resolve_url(&url, secret).map_err(|m| ApiError::validation("url", m))?;
    Ok(url)
}

/// Letters, digits and `-._~`: such a secret fits into a URL as it is.
fn secret_of(s: &str) -> ApiResult<Option<String>> {
    let s = s.trim();
    if s.len() > 256 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
        return Err(ApiError::validation("secret", "the secret may contain only letters, digits and - . _ ~ (at most 256)"));
    }
    Ok((!s.is_empty()).then(|| s.to_string()))
}

fn ranged(field: &str, v: i32, min: i32, max: i32) -> ApiResult<i32> {
    if (min..=max).contains(&v) { Ok(v) } else { Err(ApiError::validation(field, format!("must be between {min} and {max}"))) }
}

fn name_of(s: &str) -> ApiResult<String> {
    let name = bounded("name", s, 100)?;
    if name.is_empty() { Err(ApiError::validation("name", "name must not be empty")) } else { Ok(name) }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
    url: String,
    secret: Option<String>,
    kind: String,
    format: Option<String>,
    csv_column: Option<i32>,
    severity: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
    interval_hours: Option<i32>,
    keep_days: Option<i32>,
    max_entries: Option<i32>,
}

async fn create(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<CreateBody>) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let name = name_of(&b.name)?;
    let secret = b.secret.as_deref().map(secret_of).transpose()?.flatten();
    let url = url_of(&b.url, secret.as_deref())?;
    let kind = kind_of(&b.kind)?;
    let format = b.format.as_deref().unwrap_or("text");
    let csv_column = match format_of(format, b.csv_column)? {
        ListFormat::Csv { column } => Some(column as i32),
        ListFormat::Text => None,
    };
    let severity = b.severity.as_deref().map(|s| parse_severity("severity", s)).transpose()?.unwrap_or(Severity::High);
    let description = bounded("description", b.description.as_deref().unwrap_or(""), 2000)?;
    let id = Uuid::now_v7();
    let sealed =
        secret.map(|s| st.secrets.seal_str("threat_lists", "secret_enc", &id.to_string(), &s)).transpose().map_err(ApiError::internal)?;
    let enabled = b.enabled.unwrap_or(false);
    let mut tx = st.db.begin().await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM threat_lists").fetch_one(&mut *tx).await?;
    if count >= MAX_LISTS {
        return Err(ApiError::conflict("too_many_lists", format!("at most {MAX_LISTS} threat lists are possible")));
    }
    sqlx::query(
        "INSERT INTO threat_lists (id, name, source, url, secret_enc, kind, format, csv_column, severity, description, enabled,
            interval_hours, keep_days, max_entries, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(id)
    .bind(&name)
    .bind(format!("list: {name}"))
    .bind(&url)
    .bind(sealed)
    .bind(kind.as_str())
    .bind(format)
    .bind(csv_column)
    .bind(severity.as_i16())
    .bind(&description)
    .bind(enabled)
    .bind(ranged("interval_hours", b.interval_hours.unwrap_or(24), 1, 168)?)
    .bind(ranged("keep_days", b.keep_days.unwrap_or(14), 1, 365)?)
    .bind(ranged("max_entries", b.max_entries.unwrap_or(200_000), 1, 500_000)?)
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    let details = json!({ "name": name, "host": host(&url), "kind": kind.as_str(), "enabled": enabled });
    audit::append(&mut tx, &auth.audit("threat_list.create").target("threat_list", id).details(details)).await?;
    tx.commit().await?;
    lists::wake(&st);
    Ok((StatusCode::CREATED, axum::Json(fetch(&st, &auth, id).await?)))
}

/// The server of a list address (the rest may contain a key).
fn host(url: &str) -> Option<String> {
    ilios_notify::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string))
}

/// Scheme, server and port: where a secret goes, and whether encrypted.
fn origin(url: &str) -> Option<String> {
    ilios_notify::Url::parse(url).ok().map(|u| u.origin().ascii_serialization())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    name: Option<String>,
    url: Option<String>,
    #[serde(default, deserialize_with = "double")]
    secret: Option<Option<String>>,
    kind: Option<String>,
    format: Option<String>,
    csv_column: Option<i32>,
    severity: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
    interval_hours: Option<i32>,
    keep_days: Option<i32>,
    max_entries: Option<i32>,
}

async fn update(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let mut tx = st.db.begin().await?;
    let r = sqlx::query("SELECT * FROM threat_lists WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("threat list"))?;
    let old_url: String = r.try_get("url")?;
    let old_secret = lists::open_secret(&st, id, r.try_get("secret_enc")?).map_err(ApiError::internal)?;
    let secret = match &b.secret {
        None => old_secret.clone(),
        Some(s) => s.as_deref().map(secret_of).transpose()?.flatten(),
    };
    let url = url_of(b.url.as_deref().unwrap_or(&old_url), secret.as_deref())?;
    // a stored secret stays with the server it was entered for
    if b.secret.is_none() && secret.is_some() && origin(&url) != origin(&old_url) {
        return Err(ApiError::validation("secret", "enter the secret again when the list moves to another server"));
    }
    let name = b.name.as_deref().map(name_of).transpose()?;
    let kind = kind_of(b.kind.as_deref().unwrap_or(&r.try_get::<String, _>("kind")?))?;
    let format = b.format.clone().unwrap_or(r.try_get("format")?);
    let csv_column = match format_of(&format, b.csv_column.or(r.try_get("csv_column")?))? {
        ListFormat::Csv { column } => Some(column as i32),
        ListFormat::Text => None,
    };
    let severity = b.severity.as_deref().map(|s| parse_severity("severity", s)).transpose()?.map(|s| s.as_i16());
    let description = b.description.as_deref().map(|d| bounded("description", d, 2000)).transpose()?;
    let max_entries = b.max_entries.map(|v| ranged("max_entries", v, 1, 500_000)).transpose()?;
    let sealed = secret
        .as_deref()
        .map(|s| st.secrets.seal_str("threat_lists", "secret_enc", &id.to_string(), s))
        .transpose()
        .map_err(ApiError::internal)?;
    // another content is expected: the old validators and the size of the old list mean nothing
    let other_content = url != old_url
        || secret != old_secret
        || kind.as_str() != r.try_get::<String, _>("kind")?
        || format != r.try_get::<String, _>("format")?
        || csv_column != r.try_get::<Option<i32>, _>("csv_column")?;
    let reread = other_content || max_entries.is_some();
    sqlx::query(
        "UPDATE threat_lists SET name = COALESCE($2, name), url = $3, secret_enc = $4, kind = $5, format = $6, csv_column = $7,
            severity = COALESCE($8, severity), description = COALESCE($9, description), enabled = COALESCE($10, enabled),
            interval_hours = COALESCE($11, interval_hours), keep_days = COALESCE($12, keep_days), max_entries = COALESCE($13, max_entries),
            accept_shrink = accept_shrink OR $14, etag = CASE WHEN $15 THEN NULL ELSE etag END,
            last_modified = CASE WHEN $15 THEN NULL ELSE last_modified END, failures = CASE WHEN $15 THEN 0 ELSE failures END,
            next_run_at = CASE WHEN $15 OR ($10 AND NOT enabled) THEN now()
                WHEN $11 IS NOT NULL THEN COALESCE(last_success_at, now()) + make_interval(hours => $11) ELSE next_run_at END,
            revision = revision + 1, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(&url)
    .bind(sealed)
    .bind(kind.as_str())
    .bind(&format)
    .bind(csv_column)
    .bind(severity)
    .bind(&description)
    .bind(b.enabled)
    .bind(b.interval_hours.map(|v| ranged("interval_hours", v, 1, 168)).transpose()?)
    .bind(b.keep_days.map(|v| ranged("keep_days", v, 1, 365)).transpose()?)
    .bind(max_entries)
    .bind(other_content)
    .bind(reread)
    .execute(&mut *tx)
    .await?;
    if severity.is_some() || description.is_some() {
        sqlx::query(
            "UPDATE threat_indicators SET severity = COALESCE($2, severity), description = COALESCE($3, description) WHERE list_id = $1",
        )
        .bind(id)
        .bind(severity)
        .bind(&description)
        .execute(&mut *tx)
        .await?;
    }
    let details = json!({ "name": name, "host": host(&url), "kind": kind.as_str(), "enabled": b.enabled,
        "secret_changed": b.secret.is_some(), "severity": severity.map(severity_str) });
    audit::append(&mut tx, &auth.audit("threat_list.update").target("threat_list", id).details(details)).await?;
    tx.commit().await?;
    super::threat_intel::reload(&st).await;
    lists::wake(&st);
    Ok(axum::Json(fetch(&st, &auth, id).await?))
}

async fn remove(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let r = sqlx::query("DELETE FROM threat_lists WHERE id = $1 RETURNING name, entries")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("threat list"))?;
    let details = json!({ "name": r.try_get::<String, _>("name")?, "entries": r.try_get::<i32, _>("entries")? });
    audit::append(&mut tx, &auth.audit("threat_list.delete").target("threat_list", id).details(details)).await?;
    tx.commit().await?;
    super::threat_intel::reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RunBody {
    /// Take the next answer even when it is much shorter than the stored list.
    accept_shrink: bool,
}

/// Download the list now, in the background.
async fn run(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RunBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let enabled: bool = sqlx::query_scalar(
        "UPDATE threat_lists SET next_run_at = CASE WHEN enabled THEN now() ELSE next_run_at END,
            accept_shrink = accept_shrink OR (enabled AND $2) WHERE id = $1 RETURNING enabled",
    )
    .bind(id)
    .bind(b.accept_shrink)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("threat list"))?;
    if !enabled {
        return Err(ApiError::conflict("list_disabled", "switch the list on first"));
    }
    audit::append(&mut tx, &auth.audit("threat_list.run").target("threat_list", id).details(json!({ "accept_shrink": b.accept_shrink })))
        .await?;
    tx.commit().await?;
    lists::wake(&st);
    Ok((StatusCode::ACCEPTED, axum::Json(fetch(&st, &auth, id).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewBody {
    url: String,
    secret: Option<String>,
    kind: String,
    format: Option<String>,
    csv_column: Option<i32>,
}

struct Previews(Semaphore);

/// Download a list and say what would be taken from it. Stores nothing.
async fn preview(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Json(b): Json<PreviewBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let secret = b.secret.as_deref().map(secret_of).transpose()?.flatten();
    let url = url_of(&b.url, secret.as_deref())?;
    let kind = kind_of(&b.kind)?;
    let format = format_of(b.format.as_deref().unwrap_or("text"), b.csv_column)?;
    let running = st.ext.get_or_insert_with(|| Previews(Semaphore::new(2)));
    let _permit = running.0.try_acquire().map_err(|_| ApiError::rate_limited(10))?;
    let src = Source { url: url.clone(), secret, kind, format, max_entries: 500_000 };
    let r = lists::fetch(&st, &src, (None, None), PREVIEW_TIMEOUT).await;
    audit::record(&st.db, &auth.audit("threat_list.preview").details(json!({ "host": host(&url), "ok": r.is_ok() }))).await?;
    Ok(axum::Json(match r {
        Ok(f) => {
            let p = f.map(|f| f.parsed).unwrap_or_default();
            json!({
                "ok": true,
                "entries": p.entries.len(),
                "invalid": p.invalid,
                "excluded": p.excluded,
                "samples": p.entries.iter().take(20).map(|(k, v)| json!({ "kind": k, "value": v })).collect::<Vec<_>>(),
                "left_out": p.examples.iter().map(|(v, why)| json!({ "value": v, "reason": why })).collect::<Vec<_>>(),
            })
        }
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }))
}
