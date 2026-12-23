//! REST API (`/api/v1`, see `docs/api/REST.md`).
//!
//! Every section is a `fn router() -> Router<AppState>`; this module merges
//! them. Sections owned by other work packages (PIPELINE, AI-NOTIFY) are
//! reserved stubs that those packages fill in.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;

use crate::state::AppState;

pub mod collection_profiles;
pub mod common;

pub mod agent_updates;
pub mod agents;
pub mod artifact;
pub mod audit;
pub mod auth;
pub mod dashboard;
pub mod devices;
pub mod enrollment;
pub mod events;
pub mod health;
pub mod module_config;
pub mod passkeys;
pub mod rollouts;
pub mod settings;
pub mod sso;
pub mod systems;
pub mod users;

// reserved for PIPELINE
pub mod incidents;
pub mod maintenance_windows;
pub mod osv_sync;
pub mod remediation;
pub mod response;
pub mod rules;
pub mod sigma;
pub mod summary;
pub mod suppressions;
pub mod threat_intel;
pub mod threat_lists;
pub mod vulnerabilities;

// reserved for AI-NOTIFY
pub mod ai;
pub mod modules;
pub mod notifications;
pub mod reports;

/// Routes that must not be wrapped in the request timeout (long uploads,
/// WebSocket upgrades).
pub fn untimed_router(max_upload_bytes: usize) -> Router<AppState> {
    Router::new().merge(agent_updates::router(max_upload_bytes)).route("/ws", get(crate::realtime::ws_handler))
}

/// All other `/api/v1` routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .merge(health::router())
        .merge(auth::router())
        .merge(passkeys::router())
        .merge(sso::router())
        .merge(users::router())
        .merge(dashboard::router())
        .merge(systems::router())
        .merge(agents::router())
        .merge(rollouts::router())
        .merge(collection_profiles::router())
        .merge(devices::router())
        .merge(enrollment::router())
        .merge(module_config::router())
        .merge(events::router())
        .merge(audit::router())
        .merge(settings::router())
        // PIPELINE
        .merge(incidents::router())
        .merge(rules::router())
        .merge(sigma::router())
        .merge(suppressions::router())
        .merge(maintenance_windows::router())
        .merge(threat_intel::router())
        .merge(threat_lists::router())
        .merge(vulnerabilities::router())
        .merge(osv_sync::router())
        .merge(remediation::router())
        .merge(response::router())
        // AI-NOTIFY
        .merge(ai::router())
        .merge(notifications::router())
        .merge(summary::router())
        .merge(modules::router())
        .merge(reports::router())
}

/// Unknown API routes answer a bare 404 without the error envelope
/// (REST.md "Shared rules"), so the UI can tell "not available on this
/// server" from "resource not found".
pub async fn unknown_route() -> StatusCode {
    StatusCode::NOT_FOUND
}
