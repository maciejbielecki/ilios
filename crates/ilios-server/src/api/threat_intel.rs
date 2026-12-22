//! Threat-intelligence indicators (`/threat-indicators`). Every change
//! hot-reloads the engine's indicator set.

use std::collections::{HashMap, HashSet};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ilios_detect::{Indicator, IndicatorKind, ThreatIntel};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, like_escape, parse_severity, severity_str};
use super::suppressions::double;
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/threat-indicators", get(list).post(create_route))
        .route("/threat-indicators/import", post(import))
        .route("/threat-indicators/{id}", get(get_one).patch(update).delete(remove))
}

/// Maximum lines of one bulk import.
pub const MAX_IMPORT_LINES: usize = 100_000;
const MAX_RESULTS: usize = 10_000;

// entries of a threat list expire with it
const COLUMNS: &str = "id, kind, value, severity, source, description, enabled, list_id, hit_count, last_hit_at, created_by, created_at,
    LEAST(expires_at, (SELECT valid_until FROM threat_lists l WHERE l.id = list_id)) AS expires_at";

fn row_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let expires: Option<DateTime<Utc>> = r.try_get("expires_at")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "kind": r.try_get::<String, _>("kind")?,
        "value": r.try_get::<String, _>("value")?,
        "severity": severity_str(r.try_get("severity")?),
        "source": r.try_get::<String, _>("source")?,
        "description": r.try_get::<String, _>("description")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "list_id": r.try_get::<Option<Uuid>, _>("list_id")?,
        "expires_at": expires,
        "expired": expires.is_some_and(|e| e <= Utc::now()),
        "hit_count": r.try_get::<i64, _>("hit_count")?,
        "last_hit_at": r.try_get::<Option<DateTime<Utc>>, _>("last_hit_at")?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
    }))
}

fn parse_kind(s: &str) -> ApiResult<IndicatorKind> {
    serde_json::from_value(json!(s.trim()))
        .map_err(|_| ApiError::validation("kind", "kind must be one of ip, cidr, domain, url, sha256, process_name, file_path"))
}

/// `Err(message)` when the detection library rejects the value.
fn check_value(kind: IndicatorKind, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("value must not be empty".into());
    }
    if value.chars().count() > 2048 {
        return Err("value must be at most 2048 characters".into());
    }
    let (_, errs) = ThreatIntel::new(vec![Indicator::new(kind, value)]);
    match errs.into_iter().next() {
        Some(e) => Err(e.message),
        None => Ok(()),
    }
}

#[derive(Deserialize)]
struct ListQuery {
    kind: Option<String>,
    source: Option<String>,
    enabled: Option<bool>,
    q: Option<String>,
}

async fn list(
    _a: Authorized<perm::RulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let pat = q.q.as_deref().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", like_escape(s.trim())));
    let filter = "($1::text IS NULL OR kind = $1) AND ($2::text IS NULL OR source = $2) AND ($3::bool IS NULL OR enabled = $3)
        AND ($4::text IS NULL OR value ILIKE $4 OR description ILIKE $4)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM threat_indicators WHERE {filter}"))
        .bind(&q.kind)
        .bind(&q.source)
        .bind(q.enabled)
        .bind(&pat)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("SELECT {COLUMNS} FROM threat_indicators WHERE {filter} ORDER BY created_at DESC, id LIMIT $5 OFFSET $6"))
        .bind(&q.kind)
        .bind(&q.source)
        .bind(q.enabled)
        .bind(&pat)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(row_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn fetch(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {COLUMNS} FROM threat_indicators WHERE id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("threat indicator"))?;
    Ok(row_json(&r)?)
}

async fn get_one(_a: Authorized<perm::RulesRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, id).await?))
}

/// Body of `POST /threat-indicators` (also used by the
/// `add_threat_indicator` remediation action).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewIndicator {
    pub kind: String,
    pub value: String,
    pub severity: Option<String>,
    pub source: Option<String>,
    pub description: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub enabled: Option<bool>,
}

fn source_of(s: Option<&str>) -> ApiResult<String> {
    let s = bounded("source", s.unwrap_or("manual"), 128)?;
    Ok(if s.is_empty() { "manual".into() } else { s })
}

pub(super) async fn reload(st: &AppState) {
    if let Err(e) = crate::pipeline::rule_store::reload_threat_intel(st).await {
        tracing::error!("reloading threat indicators failed: {e:#}");
    }
}

/// Create one indicator (validated, audited, hot-reloaded).
pub async fn create(st: &AppState, auth: &AuthContext, b: NewIndicator, remediation_id: Option<Uuid>) -> ApiResult<Value> {
    let kind = parse_kind(&b.kind)?;
    let value = b.value.trim().to_string();
    check_value(kind, &value).map_err(|m| ApiError::validation("value", m))?;
    let severity = b.severity.as_deref().map(|s| parse_severity("severity", s)).transpose()?.unwrap_or(ilios_core::Severity::High);
    let source = source_of(b.source.as_deref())?;
    let description = bounded("description", b.description.as_deref().unwrap_or(""), 2000)?;
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO threat_indicators (id, kind, value, severity, source, description, enabled, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (kind, value, source) DO NOTHING RETURNING id",
    )
    .bind(id)
    .bind(kind.as_str())
    .bind(&value)
    .bind(severity.as_i16())
    .bind(&source)
    .bind(&description)
    .bind(b.enabled.unwrap_or(true))
    .bind(b.expires_at)
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_none() {
        return Err(ApiError::conflict("already_exists", "an indicator with this kind, value and source already exists"));
    }
    audit::append(
        &mut tx,
        &auth.audit("threat_indicator.create").target("threat_indicator", id).details(json!({ "kind": kind.as_str(),
            "value": value, "source": source, "severity": severity.as_str(), "remediation_id": remediation_id })),
    )
    .await?;
    tx.commit().await?;
    reload(st).await;
    fetch(st, id).await
}

async fn create_route(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Json(b): Json<NewIndicator>,
) -> ApiResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, axum::Json(create(&st, &auth, b, None).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportBody {
    kind: String,
    source: String,
    severity: Option<String>,
    description: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    /// One value per line; empty lines and lines starting with `#` are skipped.
    values: String,
}

async fn import(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<ImportBody>) -> ApiResult<impl IntoResponse> {
    let kind = parse_kind(&b.kind)?;
    let source = bounded("source", &b.source, 128)?;
    if source.is_empty() {
        return Err(ApiError::validation("source", "source must not be empty"));
    }
    let severity = b.severity.as_deref().map(|s| parse_severity("severity", s)).transpose()?.unwrap_or(ilios_core::Severity::High);
    let description = bounded("description", b.description.as_deref().unwrap_or(""), 2000)?;

    // per-line validation
    let mut results: Vec<Value> = Vec::new();
    let mut valid: Vec<(usize, String)> = Vec::new();
    let mut seen = HashSet::new();
    let (mut invalid, mut skipped, mut dup_in_input) = (0usize, 0usize, 0usize);
    let mut lines = 0usize;
    for (i, raw) in b.values.lines().enumerate() {
        let line = i + 1;
        let v = raw.trim();
        if v.is_empty() || v.starts_with('#') {
            skipped += 1;
            continue;
        }
        lines += 1;
        if lines > MAX_IMPORT_LINES {
            return Err(ApiError::validation("values", format!("at most {MAX_IMPORT_LINES} values per import")));
        }
        match check_value(kind, v) {
            Err(m) => {
                invalid += 1;
                results.push(json!({ "line": line, "value": v, "status": "invalid", "message": m }));
            }
            Ok(()) => {
                if seen.insert(v.to_string()) {
                    valid.push((line, v.to_string()));
                } else {
                    dup_in_input += 1;
                    results.push(json!({ "line": line, "value": v, "status": "duplicate", "message": "repeated in this import" }));
                }
            }
        }
    }

    let mut tx = st.db.begin().await?;
    let mut created: HashMap<String, Uuid> = HashMap::new();
    for chunk in valid.chunks(5000) {
        let ids: Vec<Uuid> = chunk.iter().map(|_| Uuid::now_v7()).collect();
        let values: Vec<String> = chunk.iter().map(|(_, v)| v.clone()).collect();
        let rows = sqlx::query(
            "INSERT INTO threat_indicators (id, kind, value, severity, source, description, expires_at, created_by)
             SELECT u.id, $3, u.value, $4, $5, $6, $7, $8 FROM unnest($1::uuid[], $2::text[]) AS u(id, value)
             ON CONFLICT (kind, value, source) DO NOTHING RETURNING id, value",
        )
        .bind(&ids)
        .bind(&values)
        .bind(kind.as_str())
        .bind(severity.as_i16())
        .bind(&source)
        .bind(&description)
        .bind(b.expires_at)
        .bind(auth.user_id)
        .fetch_all(&mut *tx)
        .await?;
        for r in rows {
            created.insert(r.try_get("value")?, r.try_get("id")?);
        }
    }
    let mut duplicates = dup_in_input;
    for (line, v) in &valid {
        match created.get(v) {
            Some(id) => results.push(json!({ "line": line, "value": v, "status": "imported", "id": id })),
            None => {
                duplicates += 1;
                results.push(json!({ "line": line, "value": v, "status": "duplicate", "message": "already exists for this source" }));
            }
        }
    }
    results.sort_by_key(|r| r["line"].as_u64().unwrap_or(0));
    let truncated = results.len() > MAX_RESULTS;
    results.truncate(MAX_RESULTS);
    audit::append(
        &mut tx,
        &auth.audit("threat_indicator.import").details(json!({ "kind": kind.as_str(), "source": source,
            "imported": created.len(), "duplicates": duplicates, "invalid": invalid })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(json!({
        "kind": kind.as_str(),
        "source": source,
        "total": lines,
        "imported": created.len(),
        "duplicates": duplicates,
        "invalid": invalid,
        "skipped": skipped,
        "results": results,
        "results_truncated": truncated,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    severity: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "double")]
    expires_at: Option<Option<DateTime<Utc>>>,
}

async fn update(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    let severity = b.severity.as_deref().map(|s| parse_severity("severity", s)).transpose()?;
    let description = b.description.as_deref().map(|d| bounded("description", d, 2000)).transpose()?;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query(
        "UPDATE threat_indicators SET severity = COALESCE($2, severity), description = COALESCE($3, description),
            enabled = COALESCE($4, enabled), expires_at = CASE WHEN $5 THEN $6 ELSE expires_at END WHERE id = $1",
    )
    .bind(id)
    .bind(severity.map(|s| s.as_i16()))
    .bind(&description)
    .bind(b.enabled)
    .bind(b.expires_at.is_some())
    .bind(b.expires_at.flatten())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("threat indicator"));
    }
    audit::append(
        &mut tx,
        &auth.audit("threat_indicator.update").target("threat_indicator", id).details(json!({
            "severity": severity.map(|s| s.as_str()), "description": description, "enabled": b.enabled, "expires_at": b.expires_at })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch(&st, id).await?))
}

async fn remove(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let r = sqlx::query("DELETE FROM threat_indicators WHERE id = $1 RETURNING kind, value, source, list_id")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("threat indicator"))?;
    if r.try_get::<Option<Uuid>, _>("list_id")?.is_some() {
        return Err(ApiError::conflict(
            "managed_by_list",
            "the entry belongs to a threat list and would return with the next download; switch it off instead",
        ));
    }
    audit::append(
        &mut tx,
        &auth.audit("threat_indicator.delete").target("threat_indicator", id).details(json!({
        "kind": r.try_get::<String, _>("kind")?, "value": r.try_get::<String, _>("value")?, "source": r.try_get::<String, _>("source")? })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}
