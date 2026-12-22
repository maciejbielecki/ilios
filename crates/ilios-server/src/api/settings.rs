//! Typed runtime settings (`/settings`).

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit;
use crate::auth::{Authorized, perm};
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

async fn set(
    auth: Authorized<perm::SettingsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<SetBody>,
) -> ApiResult<impl IntoResponse> {
    if key.starts_with("security.") || key.starts_with("remediation.") {
        // who must use MFA, whether a second person has to approve: decided by a person, not by a script's token
        auth.require_session()?;
    }
    let mut tx = st.db.begin().await?;
    let (old, new) = st.settings.set(&mut tx, &key, &b.value, Some(auth.user_id)).await.map_err(|e| match e {
        SettingsError::Unknown(_) => ApiError::not_found("setting"),
        SettingsError::Invalid { message, .. } => ApiError::validation("value", message),
        SettingsError::Db(e) => ApiError::from(e),
    })?;
    let done: ApiResult<()> = async {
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
    let all = st.settings.list();
    Ok(axum::Json(all.get(&key).cloned().unwrap_or(json!({ "value": new }))))
}
