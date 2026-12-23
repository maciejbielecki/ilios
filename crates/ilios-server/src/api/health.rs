//! Health and bootstrap: `/health`, `/health/ready`, `/setup/status`,
//! `/setup`, `/pki/ca`, and the state of the server's components,
//! `/system/status`.
//!
//! The two probes are also served at the root (`/health`, `/health/ready`,
//! see [`probe_router`]) for service managers, container health checks and
//! the install/upgrade scripts. They need no session and write no audit.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::users::{UserRow, validate_email, validate_username};
use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::clientip::ClientIp;
use crate::auth::ratelimit::Class;
use crate::auth::{Audited, Authorized, password, perm};
use crate::error::{ApiError, ApiResult, Json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/health/ready", get(ready))
        .route("/setup/status", get(setup_status))
        .route("/setup", post(setup))
        .route("/pki/ca", get(pki_ca))
        .route("/system/status", get(system_status))
}

/// Liveness and readiness probes for mounting at the root, outside
/// `/api/v1` and its session, rate-limit and audit layers. Same handlers as
/// the `/api/v1` routes: `/health/ready` answers 503 + JSON while the
/// database is unreachable or not migrated.
pub fn probe_router() -> Router<AppState> {
    Router::new().route("/health", get(health)).route("/health/ready", get(ready))
}

async fn health() -> impl IntoResponse {
    axum::Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn ready(State(st): State<AppState>) -> impl IntoResponse {
    let r = crate::system_status::readiness(&st).await;
    let body = json!({ "status": if r.migrated { "ok" } else { "unavailable" }, "database": r.database, "migrated": r.migrated });
    let code = if r.migrated { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (code, axum::Json(body))
}

async fn system_status(_a: Authorized<perm::DashboardRead>, State(st): State<AppState>) -> impl IntoResponse {
    axum::Json(crate::system_status::status_json(&st))
}

async fn setup_status(State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(&st.db).await?;
    Ok(axum::Json(json!({ "needs_setup": n == 0 })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupBody {
    username: String,
    password: String,
    email: Option<String>,
    display_name: Option<String>,
}

/// Advisory lock key serializing first-admin creation ("ILIOSSET").
const SETUP_LOCK: i64 = 0x494C_494F_5353_4554;

async fn setup(State(st): State<AppState>, ip: Option<Extension<ClientIp>>, Json(b): Json<SetupBody>) -> ApiResult<impl IntoResponse> {
    let ip = ip.map(|Extension(c)| c.0);
    if let Some(ip) = ip {
        st.rate.check(Class::Auth, ip).map_err(ApiError::rate_limited)?;
    }
    let username = validate_username(&b.username)?;
    let email = b.email.as_deref().map(validate_email).transpose()?.flatten();
    let display = crate::api::common::bounded("display_name", b.display_name.as_deref().unwrap_or(""), 128)?;
    password::check_policy(&b.password, &username).map_err(|m| ApiError::validation("password", m))?;
    // the hash is expensive and this route is open to everybody: only while it is needed (checked again under the lock)
    let done: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users)").fetch_one(&st.db).await?;
    let hash = if done { String::new() } else { password::hash(&b.password).await? };

    let mut tx = st.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(SETUP_LOCK).execute(&mut *tx).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(&mut *tx).await?;
    if n > 0 {
        drop(tx);
        audit::record_best_effort(
            &st.db,
            &AuditEntry::new("setup.complete")
                .actor(ActorType::User, None, username.clone())
                .outcome(Outcome::Denied)
                .ip(ip.map(|i| i.to_string()))
                .details(json!({ "reason": "users already exist" })),
        )
        .await;
        return Err(ApiError::conflict("setup_completed", "setup has already been completed"));
    }
    let id = Uuid::now_v7();
    let user: UserRow = sqlx::query_as(
        "INSERT INTO users (id, username, email, display_name, password_hash, role)
         VALUES ($1, $2, $3, $4, $5, 'admin') RETURNING *",
    )
    .bind(id)
    .bind(&username)
    .bind(&email)
    .bind(&display)
    .bind(&hash)
    .fetch_one(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &AuditEntry::new("setup.complete")
            .actor(ActorType::User, Some(id.to_string()), username.clone())
            .target("user", id)
            .ip(ip.map(|i| i.to_string()))
            .details(json!({ "role": "admin" })),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(%username, "initial administrator created through /setup");
    Ok((StatusCode::CREATED, Extension(Audited), axum::Json(json!({ "user": user.to_json() }))))
}

async fn pki_ca(State(st): State<AppState>) -> impl IntoResponse {
    axum::Json(json!({
        "ca_pem": st.pki.ca_pem(),
        "fingerprint_sha256": st.pki.ca_fingerprint(),
        "grpc_url": st.config.server.public_grpc_url,
    }))
}
