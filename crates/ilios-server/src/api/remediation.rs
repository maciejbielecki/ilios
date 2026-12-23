//! Remediation (`/remediations`, `/remediation/catalog`,
//! `/remediation/policies`). Proposals per incident live in
//! `api::incidents` (`/incidents/{id}/remediations`).

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, comma_list};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::host_actions::ORDER_COLUMNS;
use crate::pipeline::remediation::{self as rem, ROW_COLUMNS, ROW_FROM};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/remediations", get(list))
        .route("/remediations/{id}", get(get_one))
        .route("/remediations/{id}/approve", post(approve))
        .route("/remediations/{id}/reject", post(reject))
        .route("/remediations/{id}/result", post(result))
        .route("/remediation/catalog", get(catalog))
        .route("/remediation/settings", get(settings))
        .route("/remediation/policies", get(policies))
        .route("/remediation/policies/{action_type}", get(policy).put(put_policy))
}

const STATUSES: [&str; 8] = ["proposed", "approved", "rejected", "executing", "succeeded", "failed", "expired", "blocked_by_policy"];

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    incident_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    action_type: Option<String>,
}

/// Rows for `/remediations` and `/incidents/{id}/remediations`.
pub async fn list_rows(
    st: &AppState,
    status: Option<&str>,
    incident_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    action_type: Option<&str>,
    p: &PageParams,
) -> ApiResult<Paginated<Value>> {
    let statuses = comma_list(status);
    for s in &statuses {
        if !STATUSES.contains(&s.as_str()) {
            return Err(ApiError::validation("status", format!("unknown status {s:?}")));
        }
    }
    let statuses = (!statuses.is_empty()).then_some(statuses);
    let filter = "($1::text[] IS NULL OR r.status = ANY($1)) AND ($2::uuid IS NULL OR r.incident_id = $2)
        AND ($3::uuid IS NULL OR r.agent_id = $3) AND ($4::text IS NULL OR r.action_type = $4)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM remediation_actions r WHERE {filter}"))
        .bind(&statuses)
        .bind(incident_id)
        .bind(agent_id)
        .bind(action_type)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!(
        "SELECT {ROW_COLUMNS}, {ORDER_COLUMNS} FROM {ROW_FROM} WHERE {filter} ORDER BY r.created_at DESC, r.id LIMIT $5 OFFSET $6"
    ))
    .bind(&statuses)
    .bind(incident_id)
    .bind(agent_id)
    .bind(action_type)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let hours = st.settings.get_i64("remediation.proposal_expiry_hours");
    let items = rows.iter().map(|r| rem::row_json(r, hours)).collect::<Result<Vec<_>, _>>()?;
    Ok(Paginated::new(items, total, p))
}

async fn list(
    _a: Authorized<perm::RemediationRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(list_rows(&st, q.status.as_deref(), q.incident_id, q.agent_id, q.action_type.as_deref(), &p).await?))
}

async fn get_one(_a: Authorized<perm::RemediationRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(rem::fetch(&st, id).await?))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct NoteBody {
    note: Option<String>,
}

/// `{note?}`; an empty body is allowed.
fn note_of(body: &[u8]) -> ApiResult<String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(String::new());
    }
    let b: NoteBody = serde_json::from_slice(body).map_err(|e| ApiError::validation("note", format!("invalid body: {e}")))?;
    Ok(b.note.unwrap_or_default())
}

async fn approve(
    auth: Authorized<perm::RemediationApprove>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> ApiResult<impl IntoResponse> {
    // the approval is a person's decision; a script's token must not stand in for it
    auth.require_session()?;
    let note = note_of(&body)?;
    Ok(axum::Json(rem::approve(&st, &auth, id, &note).await?))
}

async fn reject(
    auth: Authorized<perm::RemediationApprove>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> ApiResult<impl IntoResponse> {
    let note = note_of(&body)?;
    Ok(axum::Json(rem::reject(&st, &auth, id, &note).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    status: String,
    #[serde(default)]
    note: String,
}

/// Outcome of an approved manual task, recorded by the operator who did it.
async fn result(
    auth: Authorized<perm::RemediationPropose>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ResultBody>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(rem::record_result(&st, &auth, id, &b.status, &b.note).await?))
}

async fn catalog(_a: Authorized<perm::RemediationRead>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(json!(rem::catalog())))
}

/// The remediation settings the UI needs without `settings:read` (changed
/// with `PUT /settings/{key}`, admin only).
async fn settings(_a: Authorized<perm::RemediationRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(json!({
        "require_distinct_approver": rem::require_distinct_approver(&st.settings),
        "proposal_expiry_hours": st.settings.get_i64("remediation.proposal_expiry_hours"),
        "host_actions": crate::host_actions::enabled(&st.settings),
    })))
}

fn policy_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    let at: String = r.try_get("action_type")?;
    let def = rem::action(&at);
    Ok(json!({
        "action_type": at,
        "label": def.map(|d| d.label),
        "executor": def.map(|d| d.executor),
        "risk": def.map(|d| d.risk),
        "in_catalog": def.is_some(),
        "enabled": r.try_get::<bool, _>("enabled")?,
        "require_approval": r.try_get::<bool, _>("require_approval")?,
        "allow_ai_proposal": r.try_get::<bool, _>("allow_ai_proposal")?,
        "max_auto_severity": r.try_get::<Option<i16>, _>("max_auto_severity")?,
        "updated_by": r.try_get::<Option<Uuid>, _>("updated_by")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

const POLICY_COLS: &str = "action_type, enabled, require_approval, allow_ai_proposal, max_auto_severity, updated_by, updated_at";

async fn policies(_a: Authorized<perm::RemediationRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(sqlf!("SELECT {POLICY_COLS} FROM remediation_policies ORDER BY action_type")).fetch_all(&st.db).await?;
    let items = rows.iter().map(policy_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::from_vec(items, &PageParams { limit: Some(500), offset: None })))
}

async fn fetch_policy(st: &AppState, action_type: &str) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {POLICY_COLS} FROM remediation_policies WHERE action_type = $1"))
        .bind(action_type)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("remediation policy"))?;
    Ok(policy_json(&r)?)
}

async fn policy(_a: Authorized<perm::RemediationRead>, State(st): State<AppState>, Path(at): Path<String>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch_policy(&st, &at).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    enabled: Option<bool>,
    require_approval: Option<bool>,
    allow_ai_proposal: Option<bool>,
    max_auto_severity: Option<Value>,
}

async fn put_policy(
    auth: Authorized<perm::SettingsWrite>,
    State(st): State<AppState>,
    Path(at): Path<String>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    let def = rem::action(&at).ok_or_else(|| ApiError::not_found("remediation policy"))?;
    if def.executor == "agent" && b.allow_ai_proposal == Some(true) {
        return Err(ApiError::validation("allow_ai_proposal", "a host action can be proposed only by a user"));
    }
    if b.require_approval == Some(false) {
        return Err(ApiError::validation(
            "require_approval",
            "automatic remediation is not supported in this version; every action requires approval",
        ));
    }
    if b.max_auto_severity.as_ref().is_some_and(|v| !v.is_null()) {
        return Err(ApiError::validation("max_auto_severity", "automatic remediation is not supported in this version (must be null)"));
    }
    let mut tx = st.db.begin().await?;
    let old = sqlx::query(sqlf!("SELECT {POLICY_COLS} FROM remediation_policies WHERE action_type = $1 FOR UPDATE"))
        .bind(&at)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("remediation policy"))?;
    let old = policy_json(&old)?;
    sqlx::query(
        "UPDATE remediation_policies SET enabled = COALESCE($2, enabled), allow_ai_proposal = COALESCE($3, allow_ai_proposal),
            require_approval = true, updated_by = $4, updated_at = now() WHERE action_type = $1",
    )
    .bind(&at)
    .bind(b.enabled)
    .bind(b.allow_ai_proposal)
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("remediation_policy.update").target("remediation_policy", &at).details(json!({
        "from": { "enabled": old["enabled"], "allow_ai_proposal": old["allow_ai_proposal"] },
        "to": { "enabled": b.enabled, "allow_ai_proposal": b.allow_ai_proposal } })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(fetch_policy(&st, &at).await?))
}
