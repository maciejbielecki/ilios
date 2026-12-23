//! Vulnerability findings and advisories (`/vulnerabilities/*`).

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, like_escape, parse_severity, severity_str};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::pipeline::vuln;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/vulnerabilities/findings", get(findings))
        .route("/vulnerabilities/findings/{id}", patch(update_finding))
        .route("/vulnerabilities/advisories", get(advisories))
        .route("/vulnerabilities/advisories/import", post(import))
}

#[derive(Deserialize)]
struct FindingQuery {
    agent_id: Option<Uuid>,
    system_id: Option<Uuid>,
    status: Option<String>,
    severity_min: Option<String>,
    advisory_id: Option<String>,
    q: Option<String>,
}

async fn findings(
    _a: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Query(q): Query<FindingQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let sev = q.severity_min.as_deref().map(|s| parse_severity("severity_min", s)).transpose()?.map(|s| s.as_i16());
    let statuses = super::common::comma_list(q.status.as_deref());
    for s in &statuses {
        if !vuln::FINDING_STATUSES.contains(&s.as_str()) {
            return Err(ApiError::validation("status", "status must be open, accepted or fixed"));
        }
    }
    let statuses = (!statuses.is_empty()).then_some(statuses);
    let pat = q.q.as_deref().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", like_escape(s.trim())));
    let from = "vulnerability_findings f JOIN vulnerability_advisories v ON v.id = f.advisory_id
        JOIN agents a ON a.id = f.agent_id JOIN systems s ON s.id = a.system_id";
    let filter = "($1::uuid IS NULL OR f.agent_id = $1) AND ($2::uuid IS NULL OR a.system_id = $2)
        AND ($3::text[] IS NULL OR f.status = ANY($3)) AND ($4::smallint IS NULL OR v.severity >= $4)
        AND ($5::text IS NULL OR f.advisory_id = $5)
        AND ($6::text IS NULL OR f.package ILIKE $6 OR v.id ILIKE $6 OR v.summary ILIKE $6)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM {from} WHERE {filter}"))
        .bind(q.agent_id)
        .bind(q.system_id)
        .bind(&statuses)
        .bind(sev)
        .bind(&q.advisory_id)
        .bind(&pat)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!(
        "SELECT f.id, f.agent_id, a.name AS agent_name, a.hostname, a.os_family, a.system_id, s.name AS system_name, f.advisory_id,
            f.package, f.installed_version, f.status, f.first_seen, f.last_seen, v.severity, v.summary, v.fixed_version,
            v.reference, v.ecosystem
         FROM {from} WHERE {filter} ORDER BY v.severity DESC, f.last_seen DESC, f.id LIMIT $7 OFFSET $8"
    ))
    .bind(q.agent_id)
    .bind(q.system_id)
    .bind(&statuses)
    .bind(sev)
    .bind(&q.advisory_id)
    .bind(&pat)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        items.push(json!({
            "id": r.try_get::<Uuid, _>("id")?,
            "agent_id": r.try_get::<Uuid, _>("agent_id")?,
            "agent_name": r.try_get::<String, _>("agent_name")?,
            "hostname": r.try_get::<String, _>("hostname")?,
            "os_family": r.try_get::<String, _>("os_family")?,
            "system_id": r.try_get::<Uuid, _>("system_id")?,
            "system_name": r.try_get::<String, _>("system_name")?,
            "advisory_id": r.try_get::<String, _>("advisory_id")?,
            "package": r.try_get::<String, _>("package")?,
            "installed_version": r.try_get::<String, _>("installed_version")?,
            "fixed_version": r.try_get::<Option<String>, _>("fixed_version")?,
            "ecosystem": r.try_get::<String, _>("ecosystem")?,
            "severity": severity_str(r.try_get("severity")?),
            "summary": r.try_get::<String, _>("summary")?,
            "reference": r.try_get::<String, _>("reference")?,
            "status": r.try_get::<String, _>("status")?,
            "first_seen": r.try_get::<DateTime<Utc>, _>("first_seen")?,
            "last_seen": r.try_get::<DateTime<Utc>, _>("last_seen")?,
        }));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingPatch {
    status: String,
}

async fn update_finding(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<FindingPatch>,
) -> ApiResult<impl IntoResponse> {
    if !vuln::FINDING_STATUSES.contains(&b.status.as_str()) {
        return Err(ApiError::validation("status", "status must be open, accepted or fixed"));
    }
    let mut tx = st.db.begin().await?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT status FROM vulnerability_findings WHERE id = $1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let old = old.ok_or_else(|| ApiError::not_found("finding"))?;
    sqlx::query("UPDATE vulnerability_findings SET status = $2 WHERE id = $1").bind(id).bind(&b.status).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &auth.audit("vulnerability_finding.update").target("vulnerability_finding", id).details(json!({ "from": old, "to": b.status })),
    )
    .await?;
    tx.commit().await?;
    let r = sqlx::query("SELECT id, agent_id, advisory_id, package, installed_version, status, first_seen, last_seen FROM vulnerability_findings WHERE id = $1")
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    Ok(axum::Json(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "agent_id": r.try_get::<Uuid, _>("agent_id")?,
        "advisory_id": r.try_get::<String, _>("advisory_id")?,
        "package": r.try_get::<String, _>("package")?,
        "installed_version": r.try_get::<String, _>("installed_version")?,
        "status": r.try_get::<String, _>("status")?,
        "first_seen": r.try_get::<DateTime<Utc>, _>("first_seen")?,
        "last_seen": r.try_get::<DateTime<Utc>, _>("last_seen")?,
    })))
}

#[derive(Deserialize)]
struct AdvisoryQuery {
    q: Option<String>,
    severity_min: Option<String>,
}

async fn advisories(
    _a: Authorized<perm::EventsRead>,
    State(st): State<AppState>,
    Query(q): Query<AdvisoryQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let sev = q.severity_min.as_deref().map(|s| parse_severity("severity_min", s)).transpose()?.map(|s| s.as_i16());
    let pat = q.q.as_deref().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", like_escape(s.trim())));
    let filter =
        "($1::text IS NULL OR v.id ILIKE $1 OR v.package ILIKE $1 OR v.summary ILIKE $1) AND ($2::smallint IS NULL OR v.severity >= $2)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM vulnerability_advisories v WHERE {filter}"))
        .bind(&pat)
        .bind(sev)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!(
        "SELECT v.id, v.package, v.ecosystem, v.affected, v.fixed_version, v.severity, v.summary, v.reference, v.published_at, v.imported_at,
            (SELECT count(*) FROM vulnerability_findings f WHERE f.advisory_id = v.id AND f.status = 'open') AS open_findings
         FROM vulnerability_advisories v WHERE {filter} ORDER BY v.severity DESC, v.imported_at DESC, v.id LIMIT $3 OFFSET $4"
    ))
    .bind(&pat)
    .bind(sev)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        items.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "package": r.try_get::<String, _>("package")?,
            "ecosystem": r.try_get::<String, _>("ecosystem")?,
            "affected": r.try_get::<Value, _>("affected")?,
            "fixed_version": r.try_get::<Option<String>, _>("fixed_version")?,
            "severity": severity_str(r.try_get("severity")?),
            "summary": r.try_get::<String, _>("summary")?,
            "reference": r.try_get::<String, _>("reference")?,
            "published_at": r.try_get::<Option<DateTime<Utc>>, _>("published_at")?,
            "imported_at": r.try_get::<DateTime<Utc>, _>("imported_at")?,
            "open_findings": r.try_get::<i64, _>("open_findings")?,
        }));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

/// Body: OSV JSON — one advisory object or an array of them.
async fn import(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(body): Json<Value>) -> ApiResult<impl IntoResponse> {
    if !body.is_object() && !body.is_array() {
        return Err(ApiError::validation("body", "expected an OSV advisory object or an array of them"));
    }
    let mut tx = st.db.begin().await?;
    let started: DateTime<Utc> = sqlx::query_scalar("SELECT now()").fetch_one(&mut *tx).await?;
    let (list, errors) = vuln::import(&mut tx, body).await?;
    if list.is_empty() {
        let msg = errors.first().map(|e| e.message.clone()).unwrap_or_else(|| "no advisories in the document".into());
        return Err(ApiError::validation("body", msg).with_details(json!({ "fields": { "body": "no valid advisory" }, "errors": errors })));
    }
    let ids: Vec<&str> = list.iter().map(|a| a.id.as_str()).take(100).collect();
    audit::append(
        &mut tx,
        &auth.audit("vulnerability.import").details(json!({ "imported": list.len(), "invalid": errors.len(),
        "ids": ids })),
    )
    .await?;
    tx.commit().await?;
    let imported = list.len();
    let findings_created = vuln::match_imported(&st, list, started).await?;
    Ok(axum::Json(json!({ "imported": imported, "findings_created": findings_created, "errors": errors })))
}
