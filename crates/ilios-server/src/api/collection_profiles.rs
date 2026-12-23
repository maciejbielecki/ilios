//! Collection profiles (`/collection-profiles`, REST.md "Agent module
//! configuration and policies"); see [`crate::agents::profiles`].

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::module_config::{check_scope, parse_scope};
use crate::agents::config::{Scope, bump_for_scope, mask_secrets};
use crate::agents::profiles::{self, Applied, Diff};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/collection-profiles", get(list))
        .route("/collection-profiles/assignments", get(assignments).put(assign))
        .route("/collection-profiles/diff", post(diff))
}

async fn list(_a: Authorized<perm::ModulesRead>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(json!({ "items": profiles::all() })))
}

async fn assignments(_a: Authorized<perm::ModulesRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(
        "SELECT p.*, coalesce(p.system_id, p.agent_id) AS scope_id, coalesce(s.name, a.name) AS scope_name FROM collection_profiles p
         LEFT JOIN systems s ON s.id = p.system_id LEFT JOIN agents a ON a.id = p.agent_id
         ORDER BY array_position(ARRAY['global', 'system', 'agent'], p.scope_type), scope_name, p.id",
    )
    .fetch_all(&st.db)
    .await?;
    let items = rows
        .iter()
        .map(|r| {
            let (profile, version): (String, i32) = (r.try_get("profile")?, r.try_get("version")?);
            let latest = profiles::find(&profile).map(|p| p.version);
            Ok(json!({
                "scope_type": r.try_get::<String, _>("scope_type")?,
                "scope_id": r.try_get::<Option<Uuid>, _>("scope_id")?,
                "scope_name": r.try_get::<Option<String>, _>("scope_name")?,
                "profile": profile,
                "version": version,
                "newer_version": latest.filter(|l| *l > version),
                "applied_by": r.try_get::<Option<Uuid>, _>("applied_by")?,
                "applied_at": r.try_get::<DateTime<Utc>, _>("applied_at")?,
            }))
        })
        .collect::<Result<Vec<Value>, sqlx::Error>>()?;
    Ok(axum::Json(json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    scope_type: String,
    scope_id: Option<Uuid>,
    /// A profile id or `custom`.
    profile: String,
}

impl Body {
    fn scope(&self) -> ApiResult<Scope> {
        parse_scope("scope_type", Some(&self.scope_type))?.ok_or_else(|| ApiError::validation("scope_type", "scope_type is required"))
    }

    fn wanted(&self, scope: Scope) -> ApiResult<Option<Applied>> {
        if self.profile == profiles::CUSTOM {
            return Ok(None);
        }
        let p = profiles::find(&self.profile).ok_or_else(|| {
            let names: Vec<&str> = profiles::all().iter().map(|p| p.id).collect();
            ApiError::validation("profile", format!("profile must be {} or {}", names.join(", "), profiles::CUSTOM))
        })?;
        Ok(Some(Applied { scope, profile: p.id.into(), version: p.version, contents: p.contents }))
    }
}

fn diff_json(b: &Body, new: Option<&Applied>, d: Diff, may_see_secrets: bool) -> Value {
    let mut v = json!(d);
    if !may_see_secrets {
        for (list, keys) in [("changes", ["from", "to"]), ("kept", ["value", "profile_value"])] {
            for c in v[list].as_array_mut().into_iter().flatten() {
                let field = c["field"].as_str().unwrap_or_default().to_string();
                for k in keys {
                    c[k] = mask_secrets(&json!({ field.as_str(): c[k] }))[field.as_str()].take();
                }
            }
        }
    }
    v["scope_type"] = json!(b.scope_type);
    v["scope_id"] = json!(b.scope_id);
    v["profile"] = json!(b.profile);
    v["version"] = json!(new.map(|p| p.version));
    v
}

async fn diff(auth: Authorized<perm::ModulesRead>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<impl IntoResponse> {
    let scope = b.scope()?;
    let new = b.wanted(scope)?;
    let mut conn = st.db.acquire().await?;
    let scope_id = check_scope(&mut conn, scope, b.scope_id).await?;
    let d = profiles::diff(&mut conn, scope, scope_id, new.as_ref()).await?;
    Ok(axum::Json(diff_json(&b, new.as_ref(), d, auth.has(ilios_core::Permission::ModulesWrite))))
}

async fn assign(auth: Authorized<perm::ModulesWrite>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<impl IntoResponse> {
    let scope = b.scope()?;
    let new = b.wanted(scope)?;
    let mut tx = st.db.begin().await?;
    let scope_id = check_scope(&mut tx, scope, b.scope_id).await?;
    let d = profiles::diff(&mut tx, scope, scope_id, new.as_ref()).await?;
    let (system, agent) = match scope {
        Scope::Global => (None, None),
        Scope::System => (scope_id, None),
        Scope::Agent => (None, scope_id),
    };
    match &new {
        Some(p) => {
            sqlx::query(
                "INSERT INTO collection_profiles (id, scope_type, system_id, agent_id, profile, version, config, applied_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (scope_type, coalesce(system_id, agent_id, '00000000-0000-0000-0000-000000000000'::uuid))
                 DO UPDATE SET profile = EXCLUDED.profile, version = EXCLUDED.version, config = EXCLUDED.config,
                    applied_by = EXCLUDED.applied_by, applied_at = now()",
            )
            .bind(Uuid::now_v7())
            .bind(scope.as_str())
            .bind(system)
            .bind(agent)
            .bind(&p.profile)
            .bind(p.version)
            .bind(json!(p.contents))
            .bind(auth.user_id)
            .execute(&mut *tx)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM collection_profiles WHERE scope_type = $1 AND coalesce(system_id, agent_id) IS NOT DISTINCT FROM $2")
                .bind(scope.as_str())
                .bind(scope_id)
                .execute(&mut *tx)
                .await?;
        }
    }
    bump_for_scope(&mut tx, scope, scope_id).await?;
    let mut entry = auth.audit("collection_profile.apply").details(json!({
        "scope_type": scope.as_str(), "scope_id": scope_id, "profile": b.profile, "version": new.as_ref().map(|p| p.version),
        "agents_affected": d.agents_affected, "agents_changed": d.agents_changed,
    }));
    if let Some(id) = scope_id {
        entry = entry.target(scope.as_str(), id);
    }
    audit::append(&mut tx, &entry).await?;
    tx.commit().await?;
    Ok(axum::Json(diff_json(&b, new.as_ref(), d, true)))
}
