//! Typed runtime settings (`/settings`).

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use ilios_core::Permission;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::settings::SettingsError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/settings", get(list)).route("/settings/{key}", put(set).get(get_one))
}

async fn list(_a: Authorized<perm::SettingsRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(st.settings.list()))
}

async fn get_one(_a: Authorized<perm::SettingsRead>, State(st): State<AppState>, Path(key): Path<String>) -> ApiResult<impl IntoResponse> {
    let all = st.settings.list();
    all.get(&key).cloned().map(axum::Json).ok_or_else(|| ApiError::not_found("setting"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    value: Value,
}

/// Settings a person decides, not a script's token: who must use MFA, whether
/// a second person has to approve, where the server sends data on its own,
/// which addresses it may contact and how long evidence is kept.
const SESSION_ONLY: [&str; 5] = ["security.", "remediation.", "monitoring.", "notifications.", "retention."];

/// AI settings that decide what leaves the server (the ones
/// [`crate::ai_service::policy::AiPolicy::egress_changes`] covers).
fn is_ai_egress(key: &str) -> bool {
    key == crate::ai_service::policy::K_LOCAL_ONLY || key.starts_with("ai.external.") || key.starts_with("ai.local.")
}

/// Requirements beyond `settings:write`. A new setting that opens the server
/// towards the network belongs under one of these prefixes.
fn guard(auth: &AuthContext, key: &str, value: &Value) -> ApiResult<()> {
    if is_ai_egress(key) {
        auth.require(Permission::AiEgress)?;
        return auth.require_session();
    }
    // the first lock of the only feature that changes something on monitored computers
    if key == crate::host_actions::K_HOST_ACTIONS {
        return auth.require_confirmed();
    }
    // without it the holder of one session can approve what they proposed
    if key == crate::pipeline::remediation::K_REQUIRE_DISTINCT_APPROVER && *value != Value::Bool(true) {
        return auth.require_confirmed();
    }
    if SESSION_ONLY.iter().any(|p| key.starts_with(p)) {
        return auth.require_session();
    }
    Ok(())
}

async fn set(
    auth: Authorized<perm::SettingsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<SetBody>,
) -> ApiResult<impl IntoResponse> {
    guard(&auth, &key, &b.value)?;
    let mut tx = st.db.begin().await?;
    let (old, new) = st.settings.set(&mut tx, &key, &b.value, Some(auth.user_id)).await.map_err(|e| match e {
        SettingsError::Unknown(_) => ApiError::not_found("setting"),
        SettingsError::Invalid { message, .. } => ApiError::validation("value", message),
        SettingsError::Db(e) => ApiError::from(e),
    })?;
    let done: ApiResult<()> = async {
        if key == "ingest.max_batch_events" {
            // part of the configuration served to agents
            crate::agents::config::bump_for_scope(&mut tx, crate::agents::config::Scope::Global, None).await?;
        }
        audit::append(&mut tx, &auth.audit("settings.update").target("setting", &key).details(json!({ "old": old, "new": new }))).await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = done {
        // set() already updated the in-memory value; restore it from the database
        if let Err(re) = st.settings.reload(&st.db).await {
            tracing::warn!("settings reload after failed update: {re}");
        }
        return Err(e);
    }
    // make the committed value visible immediately (set() validated it; reload is authoritative)
    st.settings.reload(&st.db).await?;
    if key.starts_with("notifications.") {
        super::notifications::reload(&st).await; // channels are built with these settings
    }
    let all = st.settings.list();
    Ok(axum::Json(all.get(&key).cloned().unwrap_or(json!({ "value": new }))))
}
