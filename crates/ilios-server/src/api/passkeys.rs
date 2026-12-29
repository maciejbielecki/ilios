//! Passkeys (`/auth/passkeys…`): registration, management and login. The
//! second factor and the confirmation of a session with a passkey are in
//! `/auth/mfa/verify` and `/auth/confirm`; the options for them come from here.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Extension, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::auth::{client_ip, complete_login, list_envelope, strict_limit, user_agent};
use super::common::bounded;
use super::users::{USER_COLUMNS, UserRow};
use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::clientip::ClientIp;
use crate::auth::passkeys::{self, COLUMNS, Passkey};
use crate::auth::webauthn::challenge::Purpose;
use crate::auth::webauthn::{AssertionCredential, RegistrationCredential};
use crate::auth::{AuthContext, SESSION_COOKIE, alerts, cookie_value, mfa, session};
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/passkeys", get(list).post(register))
        .route("/auth/passkeys/{id}", patch(rename).delete(remove))
        .route("/auth/passkeys/register/options", post(register_options))
        .route("/auth/passkeys/login/options", post(login_options))
        .route("/auth/passkeys/login", post(login))
        .route("/auth/mfa/passkey/options", post(second_factor_options))
        .route("/auth/confirm/passkey/options", post(confirm_options))
}

fn session_of(ctx: &AuthContext) -> ApiResult<Uuid> {
    ctx.require_session()?;
    ctx.session_id().ok_or_else(|| ApiError::unauthenticated("not logged in"))
}

fn checked_name(name: &str) -> ApiResult<String> {
    let name = bounded("name", name, 64)?;
    if name.is_empty() || name.contains(['\n', '\t']) {
        return Err(ApiError::validation("name", "give the passkey a name, for example the device it is on"));
    }
    Ok(name)
}

async fn list(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let rows: Vec<Passkey> = sqlx::query_as(sqlf!("SELECT {COLUMNS} FROM passkeys WHERE user_id = $1 ORDER BY created_at"))
        .bind(ctx.user_id)
        .fetch_all(&st.db)
        .await?;
    let rp = passkeys::relying_party(&st);
    let mut v = list_envelope(rows.iter().map(|p| p.to_json(rp.as_ref().ok())).collect());
    // why the button to add one cannot work, in words
    v["unavailable"] = rp.err().map_or(Value::Null, |e| json!(e.message));
    Ok(axum::Json(v))
}

async fn register_options(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_confirmed()?;
    ctx.mark_audited(); // changes nothing
    Ok(axum::Json(passkeys::creation_options(&st, ctx.user_id, &ctx.username, session_of(&ctx)?).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    name: String,
    credential: RegistrationCredential,
}

async fn register(ctx: AuthContext, State(st): State<AppState>, Json(b): Json<RegisterBody>) -> ApiResult<impl IntoResponse> {
    ctx.require_confirmed()?;
    let name = checked_name(&b.name)?;
    let mut tx = st.db.begin().await?;
    let had_mfa: bool =
        sqlx::query_scalar("SELECT mfa_enabled FROM users WHERE id = $1 FOR UPDATE").bind(ctx.user_id).fetch_one(&mut *tx).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id = $1").bind(ctx.user_id).fetch_one(&mut *tx).await?;
    if n >= passkeys::MAX_PER_USER {
        return Err(ApiError::conflict("too_many_passkeys", format!("at most {} passkeys per user", passkeys::MAX_PER_USER)));
    }
    let p = passkeys::register(&st, &mut tx, ctx.user_id, session_of(&ctx)?, &name, &b.credential).await?;
    // the first second factor of the account: from now on it is asked for, so there must be a way back
    let codes = if had_mfa { Vec::new() } else { mfa::generate_recovery_codes() };
    if !had_mfa {
        let hashes: Vec<String> = codes.iter().map(|c| mfa::recovery_hash(c)).collect();
        sqlx::query("UPDATE users SET mfa_enabled = true, mfa_recovery_hashes = $2, updated_at = now() WHERE id = $1")
            .bind(ctx.user_id)
            .bind(&hashes)
            .execute(&mut *tx)
            .await?;
    }
    let details = json!({ "name": p.name, "mfa_enabled_by_this": !had_mfa });
    audit::append(&mut tx, &ctx.audit("auth.passkey_add").target("passkey", p.id).details(details)).await?;
    tx.commit().await?;
    let body = json!({ "passkey": p.to_json(passkeys::relying_party(&st).ok().as_ref()), "recovery_codes": codes });
    Ok((StatusCode::CREATED, axum::Json(body)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameBody {
    name: String,
}

async fn rename(
    ctx: AuthContext,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RenameBody>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let name = checked_name(&b.name)?;
    let mut tx = st.db.begin().await?;
    let p: Passkey = sqlx::query_as(sqlf!("UPDATE passkeys SET name = $3 WHERE id = $1 AND user_id = $2 RETURNING {COLUMNS}"))
        .bind(id)
        .bind(ctx.user_id)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("passkey"))?;
    audit::append(&mut tx, &ctx.audit("auth.passkey_rename").target("passkey", id).details(json!({ "name": name }))).await?;
    tx.commit().await?;
    Ok(axum::Json(p.to_json(passkeys::relying_party(&st).ok().as_ref())))
}

async fn remove(ctx: AuthContext, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    ctx.require_confirmed()?;
    let mut tx = st.db.begin().await?;
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE").bind(ctx.user_id).execute(&mut *tx).await?;
    let name: String = sqlx::query_scalar("DELETE FROM passkeys WHERE id = $1 AND user_id = $2 RETURNING name")
        .bind(id)
        .bind(ctx.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("passkey"))?;
    let mfa_enabled = passkeys::factor_removed(&mut tx, ctx.user_id).await?;
    let details = json!({ "name": name, "mfa_enabled": mfa_enabled });
    audit::append(&mut tx, &ctx.audit("auth.passkey_remove").target("passkey", id).details(details)).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true, "mfa_enabled": mfa_enabled })))
}

async fn confirm_options(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let sid = session_of(&ctx)?;
    ctx.mark_audited();
    Ok(axum::Json(passkeys::request_options(&st, Purpose::Confirm, sid.as_bytes(), Some(ctx.user_id)).await?))
}

async fn second_factor_options(
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    strict_limit(&st, &ip)?;
    let token = cookie_value(&headers, SESSION_COOKIE).ok_or_else(|| ApiError::unauthenticated("no pending login"))?;
    let (pending, user_id) =
        session::pending(&st, &token).await?.ok_or_else(|| ApiError::unauthenticated("no pending login or it expired"))?;
    Ok(unaudited(passkeys::request_options(&st, Purpose::SecondFactor, pending.as_bytes(), Some(user_id)).await?))
}

async fn login_options(State(st): State<AppState>, ip: Option<Extension<ClientIp>>) -> ApiResult<impl IntoResponse> {
    strict_limit(&st, &ip)?;
    Ok(unaudited(passkeys::request_options(&st, Purpose::Login, b"", None).await?))
}

/// A POST that changes nothing needs no entry in the audit log.
fn unaudited(v: Value) -> Response {
    let mut r = axum::Json(v).into_response();
    r.extensions_mut().insert(crate::auth::Audited);
    r
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    credential: AssertionCredential,
}

/// Login without a password. A lockout after wrong passwords does not apply:
/// it protects the password, and whoever guesses must not lock out the owner.
async fn login(
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> ApiResult<Response> {
    strict_limit(&st, &ip)?;
    let ip_s = client_ip(&ip);
    let result = passkeys::authenticate(&st, Purpose::Login, b"", None, &b.credential, ip_s.as_deref()).await?;
    let known = match &result {
        Ok(u) => Some(u.user_id),
        Err(r) => r.user_id,
    };
    let user: Option<UserRow> = match known {
        Some(id) => sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1")).bind(id).fetch_optional(&st.db).await?,
        None => None,
    };
    let fail = |outcome: Outcome, reason: &str| {
        AuditEntry::new("auth.login")
            .actor(ActorType::User, known.map(|i| i.to_string()), user.as_ref().map(|u| u.username.clone()).unwrap_or_default())
            .outcome(outcome)
            .ip(ip_s.clone())
            .details(json!({ "method": "passkey", "reason": reason }))
    };
    match (result, &user) {
        (Ok(p), Some(u)) if !u.disabled => {
            if let Some((reason, e)) = super::auth::provider_refusal(&st, u.id, &u.role).await? {
                audit::record_best_effort(&st.db, &fail(Outcome::Denied, reason)).await;
                return Err(e);
            }
            let details = json!({ "method": "passkey", "passkey": p.name });
            complete_login(&st, u, None, ip_s, user_agent(&headers), details).await
        }
        (Ok(_), _) => {
            audit::record_best_effort(&st.db, &fail(Outcome::Denied, "account disabled")).await;
            Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled", "this account is disabled"))
        }
        (Err(r), _) => {
            audit::record_best_effort(&st.db, &fail(Outcome::Failure, r.reason)).await;
            alerts::login_failed(&st);
            Err(r.error())
        }
    }
}
