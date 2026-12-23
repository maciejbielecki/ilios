//! Agents: list/detail, rename/move, disable/enable/revoke/delete, effective
//! config, software inventory and metric series.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, bucket_width, comma_list, like_escape, time_window};
use crate::agents::config::{Scope, bump_for_scope};
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::bus::DomainEvent;
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/agents", get(list))
        .route("/agents/{id}", get(get_one).patch(update).delete(remove))
        .route("/agents/{id}/disable", post(disable))
        .route("/agents/{id}/enable", post(enable))
        .route("/agents/{id}/revoke", post(revoke))
        .route("/agents/{id}/config", get(config))
        .route("/agents/{id}/software", get(software))
        .route("/agents/{id}/metrics", get(metrics))
}

const COLUMNS: &str = "a.id, a.system_id, s.name AS system_name, a.name, a.hostname, a.os_family, a.os_name, a.os_version, a.kernel,
    a.arch, a.machine_id, a.ip_addresses, a.agent_version, a.status, a.privilege_level, a.privilege_separated, a.config_version,
    a.applied_config_version, a.remote_addr, a.enrolled_at, a.last_seen_at, a.last_hello_at, a.last_event_at, a.created_at, a.updated_at,
    a.often_off, a.update_package, a.update_enabled AND (a.update_package = 'binary' OR a.update_packages_allowed) AS updates_itself";

/// Summary JSON of an agent row selected with [`COLUMNS`].
pub fn summary_json(st: &AppState, r: &PgRow) -> Result<Value, sqlx::Error> {
    let id: Uuid = r.try_get("id")?;
    let status: String = r.try_get("status")?;
    let last_seen: Option<DateTime<Utc>> = r.try_get("last_seen_at")?;
    Ok(json!({
        "id": id,
        "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<String, _>("system_name")?,
        "name": r.try_get::<String, _>("name")?,
        "hostname": r.try_get::<String, _>("hostname")?,
        "os_family": r.try_get::<String, _>("os_family")?,
        "os_name": r.try_get::<String, _>("os_name")?,
        "os_version": r.try_get::<String, _>("os_version")?,
        "kernel": r.try_get::<String, _>("kernel")?,
        "arch": r.try_get::<String, _>("arch")?,
        "machine_id": r.try_get::<Option<String>, _>("machine_id")?,
        "ip_addresses": r.try_get::<Vec<String>, _>("ip_addresses")?,
        "agent_version": r.try_get::<String, _>("agent_version")?,
        "status": status,
        "online": crate::agents::is_online(st, id, &status, last_seen),
        "privilege_level": r.try_get::<String, _>("privilege_level")?,
        "privilege_separated": r.try_get::<bool, _>("privilege_separated")?,
        "config_version": r.try_get::<i64, _>("config_version")?,
        "applied_config_version": r.try_get::<i64, _>("applied_config_version")?,
        "remote_addr": r.try_get::<Option<String>, _>("remote_addr")?,
        "enrolled_at": r.try_get::<DateTime<Utc>, _>("enrolled_at")?,
        "last_seen_at": last_seen,
        "last_hello_at": r.try_get::<Option<DateTime<Utc>>, _>("last_hello_at")?,
        "last_event_at": r.try_get::<Option<DateTime<Utc>>, _>("last_event_at")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
        "often_off": r.try_get::<bool, _>("often_off")?,
        "update_package": r.try_get::<Option<String>, _>("update_package")?,
        "updates_itself": r.try_get::<Option<bool>, _>("updates_itself")?,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    system_id: Option<Uuid>,
    os: Option<String>,
    online: Option<bool>,
    status: Option<String>,
    q: Option<String>,
}

async fn list(
    _a: Authorized<perm::AgentsRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let pattern = q.q.as_deref().filter(|s| !s.is_empty()).map(|s| format!("%{}%", like_escape(s)));
    let rows = sqlx::query(sqlf!(
        "SELECT {COLUMNS} FROM agents a JOIN systems s ON s.id = a.system_id
         WHERE a.kind = 'agent' AND ($1::uuid IS NULL OR a.system_id = $1) AND ($2::text IS NULL OR a.os_family = $2)
           AND ($3::text IS NULL OR a.status = $3)
           AND ($4::text IS NULL OR a.name ILIKE $4 OR a.hostname ILIKE $4 OR array_to_string(a.ip_addresses, ' ') ILIKE $4)
         ORDER BY lower(a.name), a.id"
    ))
    .bind(q.system_id)
    .bind(&q.os)
    .bind(&q.status)
    .bind(&pattern)
    .fetch_all(&st.db)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in &rows {
        let j = summary_json(&st, r)?;
        if q.online.is_none_or(|o| j["online"] == o) {
            items.push(j);
        }
    }
    Ok(axum::Json(Paginated::from_vec(items, &p)))
}

async fn get_one(_a: Authorized<perm::AgentsRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let r = sqlx::query(sqlf!(
        "SELECT {COLUMNS}, a.host_info, a.modules, a.health FROM agents a JOIN systems s ON s.id = a.system_id WHERE a.id = $1 AND a.kind = 'agent'"
    ))
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| ApiError::not_found("agent"))?;
    let mut j = summary_json(&st, &r)?;
    j["host_info"] = r.try_get("host_info")?;
    j["modules"] = r.try_get("modules")?;
    j["health"] = r.try_get("health")?;
    let certs = sqlx::query(
        "SELECT serial, fingerprint, not_before, not_after, issued_at, revoked_at, revoke_reason FROM agent_certificates
         WHERE agent_id = $1 ORDER BY issued_at DESC",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let mut cl = Vec::new();
    for c in certs {
        cl.push(json!({
            "serial": c.try_get::<String, _>("serial")?,
            "fingerprint": c.try_get::<String, _>("fingerprint")?,
            "not_before": c.try_get::<DateTime<Utc>, _>("not_before")?,
            "not_after": c.try_get::<DateTime<Utc>, _>("not_after")?,
            "issued_at": c.try_get::<DateTime<Utc>, _>("issued_at")?,
            "revoked_at": c.try_get::<Option<DateTime<Utc>>, _>("revoked_at")?,
            "revoke_reason": c.try_get::<Option<String>, _>("revoke_reason")?,
        }));
    }
    j["certificates"] = Value::Array(cl);
    Ok(axum::Json(j))
}

async fn fetch_summary(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {COLUMNS} FROM agents a JOIN systems s ON s.id = a.system_id WHERE a.id = $1 AND a.kind = 'agent'"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("agent"))?;
    Ok(summary_json(st, &r)?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    name: Option<String>,
    system_id: Option<Uuid>,
    /// Often switched off (a laptop): no offline notifications.
    often_off: Option<bool>,
}

async fn update(
    auth: Authorized<perm::AgentsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    let name = b.name.map(|n| bounded("name", &n, 128)).transpose()?;
    if name.as_deref() == Some("") {
        return Err(ApiError::validation("name", "name must not be empty"));
    }
    let mut tx = st.db.begin().await?;
    let cur: Option<Uuid> = sqlx::query_scalar("SELECT system_id FROM agents WHERE id = $1 AND kind = 'agent' FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let cur = cur.ok_or_else(|| ApiError::not_found("agent"))?;
    if let Some(sid) = b.system_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(sid).fetch_one(&mut *tx).await?;
        if !ok {
            return Err(ApiError::validation("system_id", "system does not exist"));
        }
    }
    sqlx::query(
        "UPDATE agents SET name = COALESCE($2, name), system_id = COALESCE($3, system_id), often_off = COALESCE($4, often_off),
            updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(b.system_id)
    .bind(b.often_off)
    .execute(&mut *tx)
    .await?;
    let moved = b.system_id.is_some_and(|s| s != cur);
    if moved {
        bump_for_scope(&mut tx, Scope::Agent, Some(id)).await?;
    }
    audit::append(
        &mut tx,
        &auth.audit("agent.update").target("agent", id).details(json!({
            "name": name, "system_id": b.system_id, "moved": moved, "often_off": b.often_off,
        })),
    )
    .await?;
    tx.commit().await?;
    st.agents.invalidate_agent(id);
    st.bus.publish(DomainEvent::AgentUpdated { agent_id: id });
    Ok(axum::Json(fetch_summary(&st, id).await?))
}

/// Change an agent's status (also used by approved remediation actions).
pub(crate) async fn set_status(st: &AppState, auth: &AuthContext, id: Uuid, to: &str, action: &str) -> ApiResult<Value> {
    let mut tx = st.db.begin().await?;
    let cur: Option<String> = sqlx::query_scalar("SELECT status FROM agents WHERE id = $1 AND kind = 'agent' FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let cur = cur.ok_or_else(|| ApiError::not_found("agent"))?;
    if cur == "revoked" {
        return Err(ApiError::conflict("agent_revoked", "the agent identity has been revoked; it must re-enroll"));
    }
    sqlx::query("UPDATE agents SET status = $2, updated_at = now() WHERE id = $1").bind(id).bind(to).execute(&mut *tx).await?;
    if to == "revoked" {
        sqlx::query(
            "UPDATE agent_certificates SET revoked_at = now(), revoke_reason = 'agent revoked' WHERE agent_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    audit::append(&mut tx, &auth.audit(action).target("agent", id).details(json!({ "from": cur, "to": to }))).await?;
    tx.commit().await?;
    st.agents.invalidate_agent(id);
    st.bus.publish(DomainEvent::AgentUpdated { agent_id: id });
    fetch_summary(st, id).await
}

async fn disable(auth: Authorized<perm::AgentsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(set_status(&st, &auth, id, "disabled", "agent.disable").await?))
}

async fn enable(auth: Authorized<perm::AgentsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(set_status(&st, &auth, id, "active", "agent.enable").await?))
}

async fn revoke(auth: Authorized<perm::AgentsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(set_status(&st, &auth, id, "revoked", "agent.revoke").await?))
}

async fn remove(auth: Authorized<perm::AgentsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("SELECT status, name FROM agents WHERE id = $1 AND kind = 'agent' FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let row = row.ok_or_else(|| ApiError::not_found("agent"))?;
    let status: String = row.try_get("status")?;
    if status != "revoked" {
        return Err(ApiError::conflict("agent_not_revoked", "only revoked agents can be deleted; revoke it first"));
    }
    sqlx::query("DELETE FROM agents WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("agent.delete").target("agent", id).details(json!({ "name": row.try_get::<String, _>("name")? })))
        .await?;
    tx.commit().await?;
    st.agents.invalidate_agent(id);
    Ok(StatusCode::NO_CONTENT)
}

async fn config(auth: Authorized<perm::AgentsRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let mut eff = crate::agents::config::effective(&mut conn, id).await?.ok_or_else(|| ApiError::not_found("agent"))?;
    crate::grpc::link::clamp_config(&st, &mut eff.config);
    if !auth.has(ilios_core::Permission::ModulesWrite) {
        eff.config.modules.values_mut().for_each(|m| m.settings = crate::agents::config::mask_secrets(&m.settings));
    }
    let source = |id: &String| eff.module_sources.get(id).map_or("profile", |s| s.as_str());
    let sources: BTreeMap<String, &str> = eff.config.modules.keys().map(|id| (id.clone(), source(id))).collect();
    let profile = eff.profile.as_ref().map_or_else(|| json!({ "id": crate::agents::profiles::CUSTOM }), |p| json!(p));
    let applied: i64 = sqlx::query_scalar("SELECT applied_config_version FROM agents WHERE id = $1").bind(id).fetch_one(&mut *conn).await?;
    Ok(axum::Json(json!({
        "config": eff.config,
        "source_scope": sources,
        "profile": profile,
        "policy_scopes": eff.policy_sources.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "applied_version": applied,
    })))
}

#[derive(Deserialize)]
struct SoftwareQuery {
    q: Option<String>,
}

async fn software(
    _a: Authorized<perm::AgentsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<SoftwareQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1 AND kind = 'agent')").bind(id).fetch_one(&st.db).await?;
    if !exists {
        return Err(ApiError::not_found("agent"));
    }
    let pattern = q.q.as_deref().filter(|s| !s.is_empty()).map(|s| format!("%{}%", like_escape(s)));
    let where_ = "agent_id = $1 AND ($2::text IS NULL OR name ILIKE $2 OR vendor ILIKE $2)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM software_inventory WHERE {where_}"))
        .bind(id)
        .bind(&pattern)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!(
        "SELECT name, version, vendor, source, arch, first_seen, last_seen FROM software_inventory WHERE {where_}
         ORDER BY lower(name), version LIMIT $3 OFFSET $4"
    ))
    .bind(id)
    .bind(&pattern)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let mut items = Vec::new();
    for r in rows {
        items.push(json!({
            "name": r.try_get::<String, _>("name")?, "version": r.try_get::<String, _>("version")?,
            "vendor": r.try_get::<String, _>("vendor")?, "source": r.try_get::<String, _>("source")?,
            "arch": r.try_get::<String, _>("arch")?, "first_seen": r.try_get::<DateTime<Utc>, _>("first_seen")?,
            "last_seen": r.try_get::<DateTime<Utc>, _>("last_seen")?,
        }));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

#[derive(Deserialize)]
struct MetricsQuery {
    names: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    bucket: Option<String>,
}

/// Maximum number of series returned by `/agents/{id}/metrics`.
const MAX_SERIES: usize = 200;

async fn metrics(
    _a: Authorized<perm::AgentsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<MetricsQuery>,
) -> ApiResult<impl IntoResponse> {
    let (from, to) = time_window(q.range.as_deref(), q.from, q.to, Duration::hours(1))?;
    let width = bucket_width(q.bucket.as_deref(), from, to)?;
    let names = comma_list(q.names.as_deref());
    if names.len() > 50 {
        return Err(ApiError::validation("names", "at most 50 metric names"));
    }
    let names_opt = (!names.is_empty()).then_some(names);
    let rows = sqlx::query(
        "SELECT name, labels, date_bin(make_interval(secs => $5), ts, TIMESTAMPTZ '1970-01-01 00:00:00+00') AS b, avg(value) AS v
         FROM metric_samples
         WHERE agent_id = $1 AND ts >= $2 AND ts < $3 AND ($4::text[] IS NULL OR name = ANY($4))
         GROUP BY name, labels, b ORDER BY name, labels::text, b",
    )
    .bind(id)
    .bind(from)
    .bind(to)
    .bind(&names_opt)
    .bind(width.num_seconds() as f64)
    .fetch_all(&st.db)
    .await?;
    let mut series: Vec<Value> = Vec::new();
    let mut key: Option<(String, String)> = None;
    let mut points: Vec<Value> = Vec::new();
    let mut labels_cur = Value::Null;
    let mut truncated = false;
    for r in rows {
        let name: String = r.try_get("name")?;
        let labels: Value = r.try_get("labels")?;
        let k = (name.clone(), labels.to_string());
        if key.as_ref() != Some(&k) {
            if let Some((n, _)) = key.take() {
                series.push(json!({ "name": n, "labels": labels_cur, "points": std::mem::take(&mut points) }));
            }
            if series.len() >= MAX_SERIES {
                truncated = true;
                break;
            }
            key = Some(k);
            labels_cur = labels;
        }
        let b: DateTime<Utc> = r.try_get("b")?;
        let v: f64 = r.try_get("v")?;
        points.push(json!([b, v]));
    }
    if let Some((n, _)) = key {
        series.push(json!({ "name": n, "labels": labels_cur, "points": points }));
    }
    Ok(axum::Json(json!({
        "from": from, "to": to, "bucket_secs": width.num_seconds(), "series": series, "truncated": truncated,
    })))
}
