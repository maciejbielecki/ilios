//! Suppressions (`/suppressions`, REST.md "Detection rules and suppression").
//! Matching detections are recorded with `suppressed = true` but do not open
//! or update incidents. Every change hot-reloads the pipeline's set.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, like_escape};
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/suppressions", get(list).post(create_route))
        .route("/suppressions/{id}", get(get_one).patch(update).delete(remove))
}

const COLUMNS: &str = "id, name, reason, enabled, rule_id, system_id, agent_id, conditions, expires_at, hit_count, last_hit_at,
    created_by, created_at";

fn row_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let expires: Option<DateTime<Utc>> = r.try_get("expires_at")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "reason": r.try_get::<String, _>("reason")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "rule_id": r.try_get::<Option<String>, _>("rule_id")?,
        "system_id": r.try_get::<Option<Uuid>, _>("system_id")?,
        "agent_id": r.try_get::<Option<Uuid>, _>("agent_id")?,
        "conditions": r.try_get::<Value, _>("conditions")?,
        "expires_at": expires,
        "expired": expires.is_some_and(|e| e <= Utc::now()),
        "hit_count": r.try_get::<i64, _>("hit_count")?,
        "last_hit_at": r.try_get::<Option<DateTime<Utc>>, _>("last_hit_at")?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    enabled: Option<bool>,
    rule_id: Option<String>,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    q: Option<String>,
}

async fn list(
    _a: Authorized<perm::RulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let pat = q.q.as_deref().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", like_escape(s.trim())));
    let filter = "($1::bool IS NULL OR enabled = $1) AND ($2::text IS NULL OR rule_id = $2) AND ($3::uuid IS NULL OR system_id = $3)
        AND ($4::uuid IS NULL OR agent_id = $4) AND ($5::text IS NULL OR name ILIKE $5 OR reason ILIKE $5)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM suppressions WHERE {filter}"))
        .bind(q.enabled)
        .bind(&q.rule_id)
        .bind(q.system_id)
        .bind(q.agent_id)
        .bind(&pat)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("SELECT {COLUMNS} FROM suppressions WHERE {filter} ORDER BY created_at DESC, id LIMIT $6 OFFSET $7"))
        .bind(q.enabled)
        .bind(&q.rule_id)
        .bind(q.system_id)
        .bind(q.agent_id)
        .bind(&pat)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(row_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn fetch(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {COLUMNS} FROM suppressions WHERE id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("suppression"))?;
    Ok(row_json(&r)?)
}

async fn get_one(_a: Authorized<perm::RulesRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, id).await?))
}

/// Body of `POST /suppressions` (also used by the `create_suppression`
/// remediation action).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSuppression {
    pub name: String,
    #[serde(default)]
    pub reason: String,
    pub enabled: Option<bool>,
    pub rule_id: Option<String>,
    pub system_id: Option<Uuid>,
    pub agent_id: Option<Uuid>,
    pub conditions: Option<Value>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Validate conditions with the detection library.
fn check_conditions(conditions: &Value) -> ApiResult<()> {
    let map: std::collections::BTreeMap<String, Value> = serde_json::from_value(conditions.clone())
        .map_err(|_| ApiError::validation("conditions", "conditions must be an object of field → value"))?;
    if map.len() > 50 {
        return Err(ApiError::validation("conditions", "at most 50 conditions"));
    }
    let s = ilios_detect::Suppression {
        id: None,
        name: String::new(),
        rule_id: None,
        system_id: None,
        agent_id: None,
        conditions: map,
        expires_at: None,
        enabled: true,
    };
    s.validate().map_err(|e| ApiError::validation("conditions", e))
}

async fn check_refs(
    conn: &mut sqlx::PgConnection,
    rule_id: Option<&str>,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
) -> ApiResult<()> {
    if let Some(r) = rule_id {
        let ok: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM detection_rules WHERE id = $1)").bind(r).fetch_one(&mut *conn).await?;
        if !ok {
            return Err(ApiError::validation("rule_id", "rule does not exist"));
        }
    }
    if let Some(s) = system_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(s).fetch_one(&mut *conn).await?;
        if !ok {
            return Err(ApiError::validation("system_id", "system does not exist"));
        }
    }
    if let Some(a) = agent_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)").bind(a).fetch_one(&mut *conn).await?;
        if !ok {
            return Err(ApiError::validation("agent_id", "agent does not exist"));
        }
    }
    Ok(())
}

async fn reload(st: &AppState) {
    if let Err(e) = crate::pipeline::rule_store::reload_suppressions(st).await {
        tracing::error!("reloading suppressions failed: {e:#}");
    }
}

/// Create a suppression (validated, audited, hot-reloaded). Returns the record.
pub async fn create(st: &AppState, auth: &AuthContext, b: NewSuppression, remediation_id: Option<Uuid>) -> ApiResult<Value> {
    let name = bounded("name", &b.name, 200)?;
    if name.is_empty() {
        return Err(ApiError::validation("name", "name must not be empty"));
    }
    let reason = bounded("reason", &b.reason, 2000)?;
    let conditions = b.conditions.clone().unwrap_or_else(|| json!({}));
    check_conditions(&conditions)?;
    let rule_id = b.rule_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if rule_id.is_none() && b.system_id.is_none() && b.agent_id.is_none() && conditions.as_object().is_none_or(|m| m.is_empty()) {
        return Err(ApiError::validation("conditions", "a suppression needs at least one of rule_id, system_id, agent_id or conditions"));
    }
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    check_refs(&mut tx, rule_id.as_deref(), b.system_id, b.agent_id).await?;
    sqlx::query(
        "INSERT INTO suppressions (id, name, reason, enabled, rule_id, system_id, agent_id, conditions, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(&name)
    .bind(&reason)
    .bind(b.enabled.unwrap_or(true))
    .bind(&rule_id)
    .bind(b.system_id)
    .bind(b.agent_id)
    .bind(&conditions)
    .bind(b.expires_at)
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("suppression.create").target("suppression", id).details(json!({ "name": name, "rule_id": rule_id,
            "system_id": b.system_id, "agent_id": b.agent_id, "conditions": conditions, "expires_at": b.expires_at,
            "remediation_id": remediation_id })),
    )
    .await?;
    tx.commit().await?;
    reload(st).await;
    fetch(st, id).await
}

async fn create_route(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Json(b): Json<NewSuppression>,
) -> ApiResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, axum::Json(create(&st, &auth, b, None).await?)))
}

/// `Option<Option<T>>` for PATCH: absent = keep, `null` = clear.
pub fn double<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    name: Option<String>,
    reason: Option<String>,
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "double")]
    rule_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "double")]
    system_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "double")]
    agent_id: Option<Option<Uuid>>,
    conditions: Option<Value>,
    #[serde(default, deserialize_with = "double")]
    expires_at: Option<Option<DateTime<Utc>>>,
}

async fn update(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    let name = b.name.as_deref().map(|n| bounded("name", n, 200)).transpose()?;
    if name.as_deref() == Some("") {
        return Err(ApiError::validation("name", "name must not be empty"));
    }
    let reason = b.reason.as_deref().map(|n| bounded("reason", n, 2000)).transpose()?;
    if let Some(c) = &b.conditions {
        check_conditions(c)?;
    }
    let mut tx = st.db.begin().await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM suppressions WHERE id = $1)").bind(id).fetch_one(&mut *tx).await?;
    if !exists {
        return Err(ApiError::not_found("suppression"));
    }
    let rule_id = b.rule_id.clone().map(|r| r.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    check_refs(&mut tx, rule_id.clone().flatten().as_deref(), b.system_id.flatten(), b.agent_id.flatten()).await?;
    sqlx::query(
        "UPDATE suppressions SET name = COALESCE($2, name), reason = COALESCE($3, reason), enabled = COALESCE($4, enabled),
            rule_id = CASE WHEN $5 THEN $6 ELSE rule_id END, system_id = CASE WHEN $7 THEN $8 ELSE system_id END,
            agent_id = CASE WHEN $9 THEN $10 ELSE agent_id END, conditions = COALESCE($11, conditions),
            expires_at = CASE WHEN $12 THEN $13 ELSE expires_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(&reason)
    .bind(b.enabled)
    .bind(rule_id.is_some())
    .bind(rule_id.clone().flatten())
    .bind(b.system_id.is_some())
    .bind(b.system_id.flatten())
    .bind(b.agent_id.is_some())
    .bind(b.agent_id.flatten())
    .bind(&b.conditions)
    .bind(b.expires_at.is_some())
    .bind(b.expires_at.flatten())
    .execute(&mut *tx)
    .await?;
    let matches_all: bool = sqlx::query_scalar(
        "SELECT rule_id IS NULL AND system_id IS NULL AND agent_id IS NULL AND conditions = '{}'::jsonb FROM suppressions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if matches_all {
        return Err(ApiError::validation("conditions", "a suppression needs at least one of rule_id, system_id, agent_id or conditions"));
    }
    audit::append(
        &mut tx,
        &auth.audit("suppression.update").target("suppression", id).details(json!({ "name": name, "reason": reason,
            "enabled": b.enabled, "rule_id": rule_id, "system_id": b.system_id, "agent_id": b.agent_id,
            "conditions": b.conditions, "expires_at": b.expires_at })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch(&st, id).await?))
}

async fn remove(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM suppressions WHERE id = $1 RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("suppression"))?;
    audit::append(&mut tx, &auth.audit("suppression.delete").target("suppression", id).details(json!({ "name": name }))).await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}
