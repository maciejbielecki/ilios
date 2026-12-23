//! Staged rollout of an agent build (`/agent-updates/{id}/rollout`, REST.md
//! "Agent updates"); see [`crate::rollouts`].

use std::collections::HashMap;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::rollouts::{self, Plan};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/agent-updates/{id}/rollout", get(read).post(begin))
        .route("/agent-updates/{id}/rollout/pause", post(pause))
        .route("/agent-updates/{id}/rollout/continue", post(resume))
        .route("/agent-updates/{id}/rollout/abort", post(abort))
}

/// Body of `POST /agent-updates/{id}/rollout`, and the `rollout` field of an
/// upload. What is missing has a default.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanBody {
    #[serde(default)]
    test_agents: Vec<Uuid>,
    test_system_id: Option<Uuid>,
    percents: Option<Vec<i16>>,
    soak_minutes: Option<i32>,
    max_failed_percent: Option<i16>,
}

/// The platform a build is for.
pub struct Platform<'a> {
    pub os: &'a str,
    pub arch: &'a str,
    pub package: &'a str,
}

/// Check a plan for a build of `platform`.
pub async fn check(conn: &mut PgConnection, b: PlanBody, platform: Platform<'_>) -> ApiResult<Plan> {
    let d = Plan::default();
    let mut test_agents = b.test_agents;
    test_agents.sort();
    test_agents.dedup();
    let p = Plan {
        test_agents,
        test_system_id: b.test_system_id,
        percents: b.percents.unwrap_or(d.percents),
        soak_minutes: b.soak_minutes.unwrap_or(d.soak_minutes),
        max_failed_percent: b.max_failed_percent.unwrap_or(d.max_failed_percent),
    };
    if p.test_agents.len() > 500 {
        return Err(ApiError::validation("test_agents", "at most 500 computers"));
    }
    if p.percents.len() > 5 || p.percents.iter().any(|n| !(1..=100).contains(n)) || !p.percents.is_sorted_by(|a, b| a < b) {
        return Err(ApiError::validation("percents", "percents must be up to 5 growing numbers from 1 to 100"));
    }
    if !(5..=20_160).contains(&p.soak_minutes) {
        return Err(ApiError::validation("soak_minutes", "soak_minutes must be between 5 and 20160 (two weeks)"));
    }
    if !(0..=50).contains(&p.max_failed_percent) {
        return Err(ApiError::validation("max_failed_percent", "max_failed_percent must be between 0 and 50"));
    }
    if p.has_test_group() {
        let all = crate::agents::computers(&mut *conn).await?;
        if let Some(id) = p.test_agents.iter().find(|id| !all.iter().any(|c| c.id == **id)) {
            return Err(ApiError::validation("test_agents", format!("{id} is not an active agent")));
        }
        let member = |c: &&crate::agents::Computer| p.test_agents.contains(&c.id) || p.test_system_id == Some(c.system_id);
        if !all.iter().filter(member).any(|c| rollouts::fits(c, platform.os, platform.arch, platform.package)) {
            let field = if p.test_agents.is_empty() { "test_system_id" } else { "test_agents" };
            return Err(ApiError::validation(field, "no computer of the test group can install this build"));
        }
    }
    Ok(p)
}

const SELECT: &str = "SELECT r.*, coalesce(c.counts, '{}') AS counts FROM agent_rollouts r
    LEFT JOIN LATERAL (SELECT jsonb_object_agg(x.state, x.n) AS counts
        FROM (SELECT state, count(*) AS n FROM agent_rollout_members WHERE rollout_id = r.id GROUP BY state) x) c ON true";

fn row_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let has_test: bool = r.try_get("has_test_group")?;
    let percents: Vec<i16> = r.try_get("percents")?;
    let mut stages: Vec<Value> = Vec::new();
    if has_test {
        stages.push(json!({ "test_group": true, "percent": null }));
    }
    stages.extend(percents.iter().map(|p| json!({ "test_group": false, "percent": p })));
    let found: Value = r.try_get("counts")?;
    let mut counts = serde_json::Map::new();
    let mut total = 0;
    for s in ["waiting", "installing", "updated", "healthy", "failed", "silent", "manual"] {
        let n = found.get(s).and_then(Value::as_i64).unwrap_or(0);
        total += n;
        counts.insert(s.into(), json!(n));
    }
    counts.insert("total".into(), json!(total));
    let stage: i32 = r.try_get("stage")?;
    let state: String = r.try_get("state")?;
    let waiting_for: Value = if state == "running" { r.try_get("waiting_for")? } else { json!([]) };
    Ok(json!({
        "state": state,
        "reason": r.try_get::<String, _>("reason")?,
        "stage": (stage >= 0).then_some(stage),
        "stages": stages,
        "stage_started_at": r.try_get::<Option<DateTime<Utc>>, _>("stage_started_at")?,
        "counts": counts,
        "waiting_for": waiting_for,
        "test_agents": r.try_get::<Vec<Uuid>, _>("test_agents")?,
        "test_system_id": r.try_get::<Option<Uuid>, _>("test_system_id")?,
        "soak_minutes": r.try_get::<i32, _>("soak_minutes")?,
        "max_failed_percent": r.try_get::<i16, _>("max_failed_percent")?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

/// Rollouts of the given builds.
pub async fn of(db: impl sqlx::PgExecutor<'_>, updates: &[Uuid]) -> Result<HashMap<Uuid, Value>, sqlx::Error> {
    sqlx::query(sqlf!("{SELECT} WHERE r.update_id = ANY($1)"))
        .bind(updates)
        .fetch_all(db)
        .await?
        .iter()
        .map(|r| Ok((r.try_get("update_id")?, row_json(r)?)))
        .collect()
}

async fn detail(st: &AppState, update: Uuid) -> ApiResult<Value> {
    let mut v = of(&st.db, &[update]).await?.remove(&update).ok_or_else(|| ApiError::not_found("rollout"))?;
    let rows = sqlx::query(
        "SELECT m.*, a.name, a.agent_version FROM agent_rollout_members m JOIN agent_rollouts r ON r.id = m.rollout_id
         JOIN agents a ON a.id = m.agent_id WHERE r.update_id = $1
         ORDER BY array_position(ARRAY['failed', 'silent', 'installing', 'updated', 'waiting', 'manual', 'healthy'], m.state), a.name, a.id LIMIT 1000",
    )
    .bind(update)
    .fetch_all(&st.db)
    .await?;
    let agents = rows
        .iter()
        .map(|r| {
            Ok(json!({
                "agent_id": r.try_get::<Uuid, _>("agent_id")?,
                "name": r.try_get::<String, _>("name")?,
                "agent_version": r.try_get::<String, _>("agent_version")?,
                "stage": r.try_get::<i32, _>("stage")?,
                "state": r.try_get::<String, _>("state")?,
                "detail": r.try_get::<String, _>("detail")?,
                "offered_at": r.try_get::<DateTime<Utc>, _>("offered_at")?,
                "started_at": r.try_get::<Option<DateTime<Utc>>, _>("started_at")?,
                "updated_at": r.try_get::<Option<DateTime<Utc>>, _>("updated_at")?,
            }))
        })
        .collect::<Result<Vec<Value>, sqlx::Error>>()?;
    v["agents"] = json!(agents);
    Ok(v)
}

async fn read(_a: Authorized<perm::AgentsRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(detail(&st, id).await?))
}

/// Let the change have its effect now instead of at the next check.
pub async fn check_now(st: &AppState) {
    if let Err(e) = rollouts::tick(st).await {
        tracing::warn!("the rollouts of agent updates could not be checked: {e}");
    }
}

async fn begin(
    auth: Authorized<perm::UpdatesManage>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PlanBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let u = sqlx::query("SELECT version, os, arch, package FROM agent_updates WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("agent update"))?;
    let (os, arch, package): (String, String, String) = (u.try_get("os")?, u.try_get("arch")?, u.try_get("package")?);
    let plan = check(&mut tx, b, Platform { os: &os, arch: &arch, package: &package }).await?;
    sqlx::query("DELETE FROM agent_rollouts WHERE update_id = $1 AND state NOT IN ('running', 'paused')")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agent_rollouts WHERE update_id = $1)").bind(id).fetch_one(&mut *tx).await?;
    if active {
        return Err(ApiError::conflict("rollout_active", "this build is being rolled out already; abort that first"));
    }
    rollouts::create(&mut tx, id, &plan, auth.user_id).await?;
    audit::append(&mut tx, &auth.audit("agent_rollout.start").target("agent_update", id).details(plan_json(&plan))).await?;
    tx.commit().await?;
    check_now(&st).await;
    Ok((StatusCode::CREATED, axum::Json(detail(&st, id).await?)))
}

/// For the audit log.
pub fn plan_json(p: &Plan) -> Value {
    json!({ "test_agents": p.test_agents, "test_system_id": p.test_system_id, "percents": p.percents, "soak_minutes": p.soak_minutes,
            "max_failed_percent": p.max_failed_percent })
}

/// Change the state of a rollout that is in one of `from`.
async fn change(auth: &crate::auth::AuthContext, st: &AppState, update: Uuid, to: &str, from: &[&str], action: &str) -> ApiResult<Value> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("SELECT id, state FROM agent_rollouts WHERE update_id = $1 FOR UPDATE")
        .bind(update)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("rollout"))?;
    let (id, state): (Uuid, String) = (row.try_get("id")?, row.try_get("state")?);
    if !from.contains(&state.as_str()) {
        return Err(ApiError::conflict("rollout_state", format!("the rollout is {state}")));
    }
    sqlx::query(
        "UPDATE agent_rollouts SET state = $2, reason = CASE WHEN $2 = 'running' THEN '' ELSE reason END, updated_at = now(),
            waiting_reported = waiting_reported AND $2 <> 'running' WHERE id = $1",
    )
    .bind(id)
    .bind(to)
    .execute(&mut *tx)
    .await?;
    if to == "running" {
        // what failed so far was accepted; the same computers may try again, and only new failures count
        sqlx::query(
            "UPDATE agent_rollout_members m SET state = 'waiting', detail = '', offered_at = now(), started_at = NULL, updated_at = NULL,
                retried = true, failed_modules_before = greatest(m.failed_modules_before, f.failing)
             FROM (SELECT a.id, (SELECT count(*) FROM jsonb_each(CASE jsonb_typeof(a.health->'modules') WHEN 'object' THEN a.health->'modules'
                       ELSE '{}' END) h WHERE h.value->>'state' = 'failed')::int AS failing FROM agents a) f
             WHERE m.rollout_id = $1 AND m.state IN ('failed', 'silent') AND f.id = m.agent_id",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    audit::append(&mut tx, &auth.audit(action).target("agent_update", update).details(json!({ "from": state, "to": to }))).await?;
    tx.commit().await?;
    check_now(st).await;
    detail(st, update).await
}

async fn pause(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(change(&auth, &st, id, "paused", &["running"], "agent_rollout.pause").await?))
}

async fn resume(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(change(&auth, &st, id, "running", &["paused", "stopped"], "agent_rollout.continue").await?))
}

async fn abort(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(change(&auth, &st, id, "aborted", &["running", "paused", "stopped"], "agent_rollout.abort").await?))
}
