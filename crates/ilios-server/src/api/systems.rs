//! Systems (monitored IT systems / environments).

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, like_escape};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/systems", get(list).post(create)).route("/systems/{id}", get(get_one).patch(update).delete(remove))
}

const SELECT: &str = "SELECT s.id, s.name, s.description, s.environment, s.criticality, s.owner, s.tags, s.created_at, s.updated_at,
    (SELECT count(*) FROM agents a WHERE a.system_id = s.id AND a.kind = 'agent') AS agent_count,
    (SELECT count(*) FROM agents a WHERE a.system_id = s.id AND a.kind = 'device') AS device_count,
    (SELECT count(*) FROM agents a WHERE a.system_id = s.id AND a.kind = 'agent' AND a.status = 'active' AND a.last_seen_at > now() - make_interval(secs => $1)) AS online_count,
    (SELECT count(*) FROM incidents i WHERE i.system_id = s.id AND i.status IN ('open', 'investigating', 'contained')) AS open_incidents
    FROM systems s";

fn to_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<String, _>("description")?,
        "environment": r.try_get::<String, _>("environment")?,
        "criticality": r.try_get::<i16, _>("criticality")?,
        "owner": r.try_get::<String, _>("owner")?,
        "tags": r.try_get::<Vec<String>, _>("tags")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
        "agent_count": r.try_get::<i64, _>("agent_count")?,
        "device_count": r.try_get::<i64, _>("device_count")?,
        "online_count": r.try_get::<i64, _>("online_count")?,
        "open_incidents": r.try_get::<i64, _>("open_incidents")?,
    }))
}

/// Global online threshold used for counters in SQL (seconds).
pub fn online_secs(st: &AppState) -> f64 {
    let s = st.settings.get_i64("agents.offline_after_secs");
    (if s > 0 { s } else { 3 * crate::agents::DEFAULT_HEARTBEAT_SECS as i64 }) as f64
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    environment: Option<String>,
}

async fn list(
    _a: Authorized<perm::SystemsRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let pattern = q.q.as_deref().filter(|s| !s.is_empty()).map(|s| format!("%{}%", like_escape(s)));
    let where_ = "WHERE ($2::text IS NULL OR s.name ILIKE $2 OR s.description ILIKE $2) AND ($3::text IS NULL OR s.environment = $3)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM systems s {}", where_.replace("$2", "$1").replace("$3", "$2")))
        .bind(&pattern)
        .bind(&q.environment)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("{SELECT} {where_} ORDER BY lower(s.name) LIMIT $4 OFFSET $5"))
        .bind(online_secs(&st))
        .bind(&pattern)
        .bind(&q.environment)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(to_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn fetch(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{SELECT} WHERE s.id = $2"))
        .bind(online_secs(st))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("system"))?;
    Ok(to_json(&r)?)
}

async fn get_one(_a: Authorized<perm::SystemsRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    name: Option<String>,
    description: Option<String>,
    environment: Option<String>,
    criticality: Option<i16>,
    owner: Option<String>,
    tags: Option<Vec<String>>,
}

struct Clean {
    name: Option<String>,
    description: Option<String>,
    environment: Option<String>,
    criticality: Option<i16>,
    owner: Option<String>,
    tags: Option<Vec<String>>,
}

fn clean(b: Body) -> ApiResult<Clean> {
    let name = b.name.map(|n| bounded("name", &n, 128)).transpose()?;
    if name.as_deref() == Some("") {
        return Err(ApiError::validation("name", "name must not be empty"));
    }
    let environment = b.environment.map(|e| bounded("environment", &e, 64)).transpose()?;
    if let Some(c) = b.criticality
        && !(0..=4).contains(&c)
    {
        return Err(ApiError::validation("criticality", "criticality must be between 0 and 4"));
    }
    let tags = match b.tags {
        Some(t) => {
            if t.len() > 50 {
                return Err(ApiError::validation("tags", "at most 50 tags"));
            }
            Some(t.iter().map(|x| bounded("tags", x, 64)).collect::<Result<Vec<_>, _>>()?.into_iter().filter(|x| !x.is_empty()).collect())
        }
        None => None,
    };
    Ok(Clean {
        name,
        description: b.description.map(|d| bounded("description", &d, 4000)).transpose()?,
        environment,
        criticality: b.criticality,
        owner: b.owner.map(|o| bounded("owner", &o, 256)).transpose()?,
        tags,
    })
}

async fn create(auth: Authorized<perm::SystemsWrite>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<impl IntoResponse> {
    let c = clean(b)?;
    let name = c.name.ok_or_else(|| ApiError::validation("name", "name is required"))?;
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE name = $1)").bind(&name).fetch_one(&mut *tx).await?;
    if exists {
        return Err(ApiError::conflict("name_taken", "a system with this name already exists"));
    }
    sqlx::query("INSERT INTO systems (id, name, description, environment, criticality, owner, tags) VALUES ($1, $2, $3, $4, $5, $6, $7)")
        .bind(id)
        .bind(&name)
        .bind(c.description.unwrap_or_default())
        .bind(c.environment.filter(|e| !e.is_empty()).unwrap_or_else(|| "production".into()))
        .bind(c.criticality.unwrap_or(2))
        .bind(c.owner.unwrap_or_default())
        .bind(c.tags.unwrap_or_default())
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &auth.audit("system.create").target("system", id).details(json!({ "name": name }))).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, axum::Json(fetch(&st, id).await?)))
}

async fn update(
    auth: Authorized<perm::SystemsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Body>,
) -> ApiResult<impl IntoResponse> {
    let c = clean(b)?;
    let mut tx = st.db.begin().await?;
    if let Some(n) = &c.name {
        let clash: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE name = $1 AND id <> $2)")
            .bind(n)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        if clash {
            return Err(ApiError::conflict("name_taken", "a system with this name already exists"));
        }
    }
    let n = sqlx::query(
        "UPDATE systems SET name = COALESCE($2, name), description = COALESCE($3, description),
            environment = COALESCE($4, environment), criticality = COALESCE($5, criticality),
            owner = COALESCE($6, owner), tags = COALESCE($7, tags), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&c.name)
    .bind(&c.description)
    .bind(c.environment.as_ref().filter(|e| !e.is_empty()))
    .bind(c.criticality)
    .bind(&c.owner)
    .bind(&c.tags)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("system"));
    }
    audit::append(
        &mut tx,
        &auth.audit("system.update").target("system", id).details(json!({
            "name": c.name, "environment": c.environment, "criticality": c.criticality,
            "description_changed": c.description.is_some(), "owner_changed": c.owner.is_some(), "tags": c.tags,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(fetch(&st, id).await?))
}

async fn remove(auth: Authorized<perm::SystemsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("SELECT name FROM systems WHERE id = $1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("system"))?;
    let agents: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE system_id = $1").bind(id).fetch_one(&mut *tx).await?;
    let incidents: i64 = sqlx::query_scalar("SELECT count(*) FROM incidents WHERE system_id = $1").bind(id).fetch_one(&mut *tx).await?;
    if agents > 0 || incidents > 0 {
        return Err(ApiError::conflict("system_in_use", "the system still has agents, devices or incidents; move or remove them first")
            .with_details(json!({ "agents": agents, "incidents": incidents })));
    }
    sqlx::query("DELETE FROM systems WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("system.delete").target("system", id).details(json!({ "name": name }))).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
