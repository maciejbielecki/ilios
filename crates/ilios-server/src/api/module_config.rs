//! Module configuration: catalog of agent modules (from agent Hello
//! reports), layered module overrides and agent policies.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get};
use chrono::{DateTime, Utc};
use ilios_core::ModuleReport;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::common::{PageParams, Paginated};
use crate::agents::config::{Scope, bump_for_scope, mask_secrets, merge_json, validate_against_schema, validate_policy};
use crate::agents::module_health::{HealthCounts, classify};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/module-catalog", get(catalog))
        .route("/module-configs", get(list_configs).put(put_config))
        .route("/module-configs/{id}", delete(delete_config))
        .route("/agent-policies", get(list_policies).put(put_policy))
        .route("/agent-policies/{id}", delete(delete_policy))
}

/// Different manifests of one module that are looked at, at most.
const MAX_VARIANTS: usize = 16;

/// One catalog entry being accumulated.
///
/// Manifests are what agents say about themselves, and an agent may be in
/// hostile hands. So the version number alone decides nothing: the manifest
/// shown (its default settings are offered to operators) is the one most
/// agents report, on a tie the one of the agent enrolled first.
struct CatalogAcc {
    /// Different manifests and how many agents report each, in order of enrolment.
    variants: Vec<(Value, i64)>,
    agents: i64,
    os: BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>,
    /// Per OS: how many agents' reports read as working, limited, needing
    /// attention, not available or switched off (`agents::module_health`).
    health: BTreeMap<String, HealthCounts>,
}

impl CatalogAcc {
    /// Most reported first; the sort is stable, so the earliest agent wins a tie.
    fn ranked(&self) -> Vec<&Value> {
        let mut v: Vec<&(Value, i64)> = self.variants.iter().collect();
        v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        v.into_iter().map(|(m, _)| m).collect()
    }
}

/// Build the module catalog from the latest Hello of every non-revoked agent.
/// `scope` limits it to the agents of one system or to one agent.
async fn build_catalog(
    conn: &mut PgConnection,
    os: Option<&str>,
    scope: Option<(Scope, Option<Uuid>)>,
) -> Result<BTreeMap<String, CatalogAcc>, sqlx::Error> {
    let (system, agent) = match scope {
        Some((Scope::System, id)) => (id, None),
        Some((Scope::Agent, id)) => (None, id),
        _ => (None, None),
    };
    let rows = sqlx::query(
        "SELECT os_family, modules FROM agents WHERE status <> 'revoked' AND kind = 'agent' AND ($1::text IS NULL OR os_family = $1)
         AND ($2::uuid IS NULL OR system_id = $2) AND ($3::uuid IS NULL OR id = $3) ORDER BY created_at, id",
    )
    .bind(os)
    .bind(system)
    .bind(agent)
    .fetch_all(&mut *conn)
    .await?;
    let mut out: BTreeMap<String, CatalogAcc> = BTreeMap::new();
    for r in rows {
        let os: String = r.try_get("os_family")?;
        let modules: Value = r.try_get("modules")?;
        let Ok(reports) = serde_json::from_value::<Vec<ModuleReport>>(modules) else { continue };
        for rep in reports {
            if rep.manifest.validate().is_err() {
                continue;
            }
            let id = rep.manifest.id.clone();
            let manifest = serde_json::to_value(&rep.manifest).unwrap_or(Value::Null);
            let e = out.entry(id).or_insert_with(|| CatalogAcc {
                variants: Vec::new(),
                agents: 0,
                os: BTreeMap::new(),
                health: BTreeMap::new(),
            });
            if let Some((_, n)) = e.variants.iter_mut().find(|(m, _)| *m == manifest) {
                *n += 1;
            } else if e.variants.len() < MAX_VARIANTS {
                e.variants.push((manifest, 1));
            }
            e.agents += 1;
            e.health.entry(os.clone()).or_default().add(classify(&rep));
            let per_os = e.os.entry(os.clone()).or_default();
            for cap in &rep.capabilities {
                let status = serde_json::to_value(cap.status).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
                *per_os.entry(cap.id.clone()).or_default().entry(status).or_default() += 1;
            }
        }
    }
    Ok(out)
}

/// The config schemas + defaults of a module, from the agents the scope covers,
/// else from all agents, else from the server-side `modules` table. Empty =
/// module unknown to the server.
async fn module_schemas(
    conn: &mut PgConnection,
    module_id: &str,
    scope: Scope,
    scope_id: Option<Uuid>,
) -> Result<Vec<(Value, Value)>, sqlx::Error> {
    for sc in [Some((scope, scope_id)), None] {
        if let Some(e) = build_catalog(conn, None, sc).await?.get(module_id) {
            return Ok(e.ranked().iter().map(|m| (m["config_schema"].clone(), m["default_settings"].clone())).collect());
        }
    }
    let m: Option<Value> =
        sqlx::query_scalar("SELECT manifest FROM modules WHERE id = $1").bind(module_id).fetch_optional(&mut *conn).await?;
    Ok(m.map(|m| (m["config_schema"].clone(), m["default_settings"].clone())).into_iter().collect())
}

#[derive(Deserialize)]
struct CatalogQuery {
    os: Option<String>,
}

async fn catalog(
    _a: Authorized<perm::ModulesRead>,
    State(st): State<AppState>,
    Query(q): Query<CatalogQuery>,
) -> ApiResult<impl IntoResponse> {
    let os = q.os.as_deref().filter(|s| !s.is_empty());
    if os.is_some_and(|o| !["windows", "linux"].contains(&o)) {
        return Err(ApiError::validation("os", "os must be windows or linux"));
    }
    let mut conn = st.db.acquire().await?;
    let cat = build_catalog(&mut conn, os, None).await?;
    let items: Vec<Value> = cat
        .into_values()
        .map(|e| json!({ "manifest": e.ranked().first(), "agents_reporting": e.agents, "capability_summary": e.os, "health_summary": e.health }))
        .collect();
    let total = items.len() as i64;
    Ok(axum::Json(json!({ "items": items, "total": total, "limit": total, "offset": 0 })))
}

#[derive(Deserialize)]
struct ScopeQuery {
    scope_type: Option<String>,
    scope_id: Option<Uuid>,
    module_id: Option<String>,
}

pub(super) fn parse_scope(field: &str, s: Option<&str>) -> ApiResult<Option<Scope>> {
    match s.filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => Scope::parse(v).map(Some).ok_or_else(|| ApiError::validation(field, "scope_type must be global, system or agent")),
    }
}

fn config_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?, "scope_type": r.try_get::<String, _>("scope_type")?,
        "scope_id": r.try_get::<Option<Uuid>, _>("scope_id")?, "module_id": r.try_get::<String, _>("module_id")?,
        "enabled": r.try_get::<bool, _>("enabled")?, "settings": r.try_get::<Value, _>("settings")?,
        "updated_by": r.try_get::<Option<Uuid>, _>("updated_by")?, "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn list_configs(
    auth: Authorized<perm::ModulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ScopeQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let scope = parse_scope("scope_type", q.scope_type.as_deref())?.map(|s| s.as_str());
    let rows = sqlx::query(
        "SELECT id, scope_type, scope_id, module_id, enabled, settings, updated_by, updated_at FROM module_configs
         WHERE ($1::text IS NULL OR scope_type = $1) AND ($2::uuid IS NULL OR scope_id = $2) AND ($3::text IS NULL OR module_id = $3)
         ORDER BY scope_type, module_id, scope_id",
    )
    .bind(scope)
    .bind(q.scope_id)
    .bind(q.module_id.as_deref().filter(|s| !s.is_empty()))
    .fetch_all(&st.db)
    .await?;
    let mut items = rows.iter().map(config_json).collect::<Result<Vec<_>, _>>()?;
    if !auth.has(ilios_core::Permission::ModulesWrite) {
        items.iter_mut().for_each(|i| i["settings"] = mask_secrets(&i["settings"]));
    }
    Ok(axum::Json(Paginated::from_vec(items, &p)))
}

/// Check that a scope target exists; returns the normalized scope id.
pub(super) async fn check_scope(conn: &mut PgConnection, scope: Scope, scope_id: Option<Uuid>) -> ApiResult<Option<Uuid>> {
    match (scope, scope_id) {
        (Scope::Global, None) => Ok(None),
        (Scope::Global, Some(_)) => Err(ApiError::validation("scope_id", "scope_id must be null for the global scope")),
        (_, None) => Err(ApiError::validation("scope_id", "scope_id is required for system and agent scopes")),
        (Scope::System, Some(id)) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(id).fetch_one(&mut *conn).await?;
            if ok { Ok(Some(id)) } else { Err(ApiError::validation("scope_id", "system does not exist")) }
        }
        (Scope::Agent, Some(id)) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1 AND kind = 'agent')")
                .bind(id)
                .fetch_one(&mut *conn)
                .await?;
            if ok { Ok(Some(id)) } else { Err(ApiError::validation("scope_id", "agent does not exist")) }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigBody {
    scope_type: String,
    scope_id: Option<Uuid>,
    module_id: String,
    enabled: bool,
    #[serde(default)]
    settings: Option<Value>,
}

fn valid_module_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
}

async fn put_config(
    auth: Authorized<perm::ModulesWrite>,
    State(st): State<AppState>,
    Json(b): Json<ConfigBody>,
) -> ApiResult<impl IntoResponse> {
    let scope =
        parse_scope("scope_type", Some(&b.scope_type))?.ok_or_else(|| ApiError::validation("scope_type", "scope_type is required"))?;
    if !valid_module_id(&b.module_id) {
        return Err(ApiError::validation("module_id", "invalid module id"));
    }
    let settings = b.settings.unwrap_or_else(|| json!({}));
    if !settings.is_object() {
        return Err(ApiError::validation("settings", "settings must be a JSON object"));
    }
    if settings.to_string().len() > 256 * 1024 {
        return Err(ApiError::validation("settings", "settings too large"));
    }
    let mut tx = st.db.begin().await?;
    let scope_id = check_scope(&mut tx, scope, b.scope_id).await?;
    // Valid when one of the reported schemas accepts the settings: a single agent with a
    // made-up schema must not block everybody's changes. Agents check settings themselves too.
    let schemas = module_schemas(&mut tx, &b.module_id, scope, scope_id).await?;
    let validated = !schemas.is_empty();
    let mut first_error = None;
    let mut accepted = !validated;
    for (schema, defaults) in schemas {
        let mut merged = if defaults.is_object() { defaults } else { json!({}) };
        merge_json(&mut merged, &settings);
        match if schema.is_null() { Ok(()) } else { validate_against_schema(&schema, &merged) } {
            Ok(()) => {
                accepted = true;
                break;
            }
            Err(m) => first_error = first_error.or(Some(m)),
        }
    }
    if !accepted {
        let mut f = Map::new();
        f.insert("settings".into(), json!(first_error));
        return Err(ApiError::validation_fields(f));
    }
    let row = sqlx::query(
        "INSERT INTO module_configs (id, scope_type, scope_id, module_id, enabled, settings, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now())
         ON CONFLICT (scope_type, coalesce(scope_id, '00000000-0000-0000-0000-000000000000'::uuid), module_id)
         DO UPDATE SET enabled = EXCLUDED.enabled, settings = EXCLUDED.settings, updated_by = EXCLUDED.updated_by, updated_at = now()
         RETURNING id, scope_type, scope_id, module_id, enabled, settings, updated_by, updated_at",
    )
    .bind(Uuid::now_v7())
    .bind(scope.as_str())
    .bind(scope_id)
    .bind(&b.module_id)
    .bind(b.enabled)
    .bind(&settings)
    .bind(auth.user_id)
    .fetch_one(&mut *tx)
    .await?;
    let bumped = bump_for_scope(&mut tx, scope, scope_id).await?;
    let id: Uuid = row.try_get("id")?;
    audit::append(
        &mut tx,
        &auth.audit("module_config.upsert").target("module_config", id).details(json!({
            "scope_type": scope.as_str(), "scope_id": scope_id, "module_id": b.module_id, "enabled": b.enabled,
            "settings": mask_secrets(&settings), "agents_affected": bumped, "schema_validated": validated,
        })),
    )
    .await?;
    tx.commit().await?;
    let mut j = config_json(&row)?;
    j["validated"] = json!(validated);
    j["agents_affected"] = json!(bumped);
    Ok(axum::Json(j))
}

async fn delete_config(
    auth: Authorized<perm::ModulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("DELETE FROM module_configs WHERE id = $1 RETURNING scope_type, scope_id, module_id")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("module config"))?;
    let scope = Scope::parse(&row.try_get::<String, _>("scope_type")?).unwrap_or(Scope::Global);
    let scope_id: Option<Uuid> = row.try_get("scope_id")?;
    let bumped = bump_for_scope(&mut tx, scope, scope_id).await?;
    audit::append(
        &mut tx,
        &auth.audit("module_config.delete").target("module_config", id).details(json!({
            "scope_type": scope.as_str(), "scope_id": scope_id, "module_id": row.try_get::<String, _>("module_id")?, "agents_affected": bumped,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn policy_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?, "scope_type": r.try_get::<String, _>("scope_type")?,
        "scope_id": r.try_get::<Option<Uuid>, _>("scope_id")?, "policy": r.try_get::<Value, _>("policy")?,
        "updated_by": r.try_get::<Option<Uuid>, _>("updated_by")?, "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn list_policies(
    _a: Authorized<perm::ModulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ScopeQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let scope = parse_scope("scope_type", q.scope_type.as_deref())?.map(|s| s.as_str());
    let rows = sqlx::query(
        "SELECT id, scope_type, scope_id, policy, updated_by, updated_at FROM agent_policies
         WHERE ($1::text IS NULL OR scope_type = $1) AND ($2::uuid IS NULL OR scope_id = $2) ORDER BY scope_type, scope_id",
    )
    .bind(scope)
    .bind(q.scope_id)
    .fetch_all(&st.db)
    .await?;
    let items = rows.iter().map(policy_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::from_vec(items, &p)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    scope_type: String,
    scope_id: Option<Uuid>,
    policy: Value,
}

async fn put_policy(
    auth: Authorized<perm::ModulesWrite>,
    State(st): State<AppState>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<impl IntoResponse> {
    let scope =
        parse_scope("scope_type", Some(&b.scope_type))?.ok_or_else(|| ApiError::validation("scope_type", "scope_type is required"))?;
    validate_policy(&b.policy).map_err(|m| ApiError::validation("policy", m))?;
    let max = st.settings.get_i64("ingest.max_batch_events");
    if b.policy.get("batch_max_events").and_then(Value::as_i64).is_some_and(|n| n > max) {
        return Err(ApiError::validation(
            "policy",
            format!("batch_max_events must not exceed {max}, the largest batch the server accepts (setting ingest.max_batch_events)"),
        ));
    }
    let mut tx = st.db.begin().await?;
    let scope_id = check_scope(&mut tx, scope, b.scope_id).await?;
    let row = sqlx::query(
        "INSERT INTO agent_policies (id, scope_type, scope_id, policy, updated_by, updated_at) VALUES ($1, $2, $3, $4, $5, now())
         ON CONFLICT (scope_type, coalesce(scope_id, '00000000-0000-0000-0000-000000000000'::uuid))
         DO UPDATE SET policy = EXCLUDED.policy, updated_by = EXCLUDED.updated_by, updated_at = now()
         RETURNING id, scope_type, scope_id, policy, updated_by, updated_at",
    )
    .bind(Uuid::now_v7())
    .bind(scope.as_str())
    .bind(scope_id)
    .bind(&b.policy)
    .bind(auth.user_id)
    .fetch_one(&mut *tx)
    .await?;
    let bumped = bump_for_scope(&mut tx, scope, scope_id).await?;
    let id: Uuid = row.try_get("id")?;
    audit::append(
        &mut tx,
        &auth.audit("agent_policy.upsert").target("agent_policy", id).details(json!({
            "scope_type": scope.as_str(), "scope_id": scope_id, "policy": b.policy, "agents_affected": bumped,
        })),
    )
    .await?;
    tx.commit().await?;
    let mut j = policy_json(&row)?;
    j["agents_affected"] = json!(bumped);
    Ok(axum::Json(j))
}

async fn delete_policy(
    auth: Authorized<perm::ModulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("DELETE FROM agent_policies WHERE id = $1 RETURNING scope_type, scope_id")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("agent policy"))?;
    let scope = Scope::parse(&row.try_get::<String, _>("scope_type")?).unwrap_or(Scope::Global);
    let scope_id: Option<Uuid> = row.try_get("scope_id")?;
    let bumped = bump_for_scope(&mut tx, scope, scope_id).await?;
    audit::append(
        &mut tx,
        &auth
            .audit("agent_policy.delete")
            .target("agent_policy", id)
            .details(json!({ "scope_type": scope.as_str(), "scope_id": scope_id, "agents_affected": bumped })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
