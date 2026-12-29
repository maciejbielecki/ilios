//! Authentication endpoints (`/auth/*`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use chrono::{DateTime, Utc};
use ilios_core::{Permission, Role};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::users::{USER_COLUMNS, UserRow};
use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::alerts::{self, SelfAlert};
use crate::auth::clientip::ClientIp;
use crate::auth::ratelimit::Class;
use crate::auth::unknown::UnknownNames;
use crate::auth::webauthn::AssertionCredential;
use crate::auth::webauthn::challenge::Purpose;
use crate::auth::{
    Audited, AuthContext, AuthVia, CSRF_HEADER, SESSION_COOKIE, cookie_value, mfa, passkeys, password, session, sso_link, tokens,
};
use crate::crypto::sha256;
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/mfa/verify", post(mfa_verify))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/confirm", post(confirm))
        .route("/auth/password", post(change_password))
        .route("/auth/mfa/setup", post(mfa_setup))
        .route("/auth/mfa/enable", post(mfa_enable))
        .route("/auth/mfa/disable", post(mfa_disable))
        .route("/auth/sessions", get(list_sessions))
        .route("/auth/sessions/{id}", delete(revoke_session))
        .route("/auth/tokens", get(list_tokens).post(create_token))
        .route("/auth/tokens/{id}", delete(revoke_token))
        .route("/auth/ws-ticket", post(ws_ticket))
        .route("/auth/methods", get(methods))
}

pub(super) fn client_ip(ip: &Option<Extension<ClientIp>>) -> Option<String> {
    ip.as_ref().map(|Extension(c)| c.0.to_string())
}

pub(super) fn user_agent(h: &HeaderMap) -> Option<String> {
    h.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(512).collect())
}

pub(super) fn strict_limit(st: &AppState, ip: &Option<Extension<ClientIp>>) -> ApiResult<()> {
    if let Some(Extension(c)) = ip {
        st.rate.check(Class::Auth, c.0).map_err(ApiError::rate_limited)?;
    }
    Ok(())
}

fn perms_json(p: &[Permission]) -> Vec<&'static str> {
    p.iter().map(|p| p.as_str()).collect()
}

fn mfa_enrollment_required(st: &AppState, role: &str, mfa_enabled: bool) -> bool {
    role == "admin" && !mfa_enabled && st.settings.get_bool("security.require_mfa_for_admins")
}

/// Last accepted TOTP step per user (replay protection within the window).
fn totp_replay() -> &'static Mutex<HashMap<Uuid, i64>> {
    static M: std::sync::OnceLock<Mutex<HashMap<Uuid, i64>>> = std::sync::OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Check a TOTP for `user_id` against `secret`, rejecting reuse of a step.
fn check_totp(user_id: Uuid, secret: &str, code: &str) -> bool {
    let Some(step) = mfa::verify_at(secret, code, Utc::now().timestamp()) else { return false };
    let Ok(mut m) = totp_replay().lock() else { return false };
    if m.get(&user_id).is_some_and(|last| step <= *last) {
        return false;
    }
    m.insert(user_id, step);
    true
}

/// Verify a TOTP or (consuming) recovery code for `user_id`.
async fn check_second_factor(st: &AppState, user_id: Uuid, code: &str) -> ApiResult<Option<&'static str>> {
    if mfa::looks_like_recovery_code(code) {
        let used = sqlx::query(
            "UPDATE users SET mfa_recovery_hashes = array_remove(mfa_recovery_hashes, $2)
             WHERE id = $1 AND $2 = ANY(mfa_recovery_hashes) RETURNING id",
        )
        .bind(user_id)
        .bind(mfa::recovery_hash(code))
        .fetch_optional(&st.db)
        .await?;
        return Ok(used.map(|_| "recovery_code"));
    }
    let enc: Option<Vec<u8>> = sqlx::query_scalar("SELECT mfa_secret_enc FROM users WHERE id = $1 AND mfa_enabled")
        .bind(user_id)
        .fetch_optional(&st.db)
        .await?
        .flatten();
    let Some(enc) = enc else { return Ok(None) };
    let secret = st.secrets.open_string("users", "mfa_secret_enc", &user_id.to_string(), &enc)?;
    Ok(check_totp(user_id, &secret, code).then_some("totp"))
}

/// Count a failed credential/second-factor check; lock the account when the
/// limit is reached. Returns true when the account got locked.
async fn register_failure(st: &AppState, user_id: Uuid, ip: Option<&str>) -> ApiResult<bool> {
    let sec = &st.config.security;
    let (locked, username, role): (bool, String, String) = sqlx::query_as(
        "UPDATE users SET
            locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END,
            failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END
         WHERE id = $1 RETURNING locked_until IS NOT NULL AND locked_until > now(), username, role",
    )
    .bind(user_id)
    .bind(sec.login_max_failures as i32)
    .bind(sec.login_lockout_minutes as i32)
    .fetch_one(&st.db)
    .await?;
    if locked {
        alerts::raise(st, SelfAlert::AccountLocked { username, role, ip: ip.map(str::to_string) });
    }
    Ok(locked)
}

/// Why the login provider keeps this account from logging in with a password
/// or passkey: the administrator wants linked accounts to use the provider
/// (without a working configuration ILIOS is good enough again, and
/// administrators can always get in), or the provider withdrew the access
/// (until an administrator gives it back, also without the provider).
pub(super) async fn provider_refusal(st: &AppState, user_id: Uuid, role: &str) -> Result<Option<(&'static str, ApiError)>, sqlx::Error> {
    let found: Option<(bool, bool)> = sqlx::query_as(
        "SELECT i.access_lost_at IS NOT NULL, coalesce(NOT p.password_for_linked, false)
         FROM oidc_identities i LEFT JOIN oidc_provider p ON p.issuer = i.issuer AND p.enabled WHERE i.user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(&st.db)
    .await?;
    let refuse = |reason, code, text| Some((reason, ApiError::new(StatusCode::FORBIDDEN, code, text)));
    Ok(match found {
        Some((true, _)) => {
            refuse("the login provider withdrew the access", "sso_access_lost", "the login provider no longer gives this account access")
        }
        Some((_, true)) if role != "admin" => {
            refuse("linked accounts use the login provider", "sso_required", "this account logs in through the login provider")
        }
        _ => None,
    })
}

fn unknown_names(st: &AppState) -> Arc<UnknownNames> {
    st.ext.get::<UnknownNames>().unwrap_or_else(|| {
        let n = Arc::new(UnknownNames::default());
        st.ext.insert(n.clone());
        n
    })
}

fn account_locked(secs: u64) -> ApiError {
    ApiError::new(StatusCode::LOCKED, "account_locked", "too many failed logins; the account is temporarily locked")
        .with_retry_after(secs)
        .with_details(json!({ "retry_after_secs": secs }))
}

/// [`register_failure`] for a wrong password or code typed inside a session
/// (somebody may be trying to take the account over from an unlocked screen):
/// at the limit the account is locked and all its sessions end.
async fn register_session_failure(st: &AppState, ctx: &AuthContext) -> ApiResult<()> {
    let user_id = ctx.user_id;
    if register_failure(st, user_id, ctx.ip.as_deref()).await? {
        let mut conn = st.db.acquire().await?;
        session::revoke_all(&mut conn, user_id, None).await?;
    }
    Ok(())
}

fn with_cookie(mut resp: Response, cookie: axum::http::HeaderValue) -> Response {
    resp.headers_mut().append(header::SET_COOKIE, cookie);
    resp.extensions_mut().insert(Audited);
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> ApiResult<Response> {
    strict_limit(&st, &ip)?;
    let ip_s = client_ip(&ip);
    let ua = user_agent(&headers);
    let uname: String = b.username.trim().chars().take(128).collect();
    let row = sqlx::query(
        "SELECT id, username, password_hash, role, disabled, mfa_enabled, locked_until FROM users WHERE lower(username) = lower($1)",
    )
    .bind(&uname)
    .fetch_optional(&st.db)
    .await?;
    let audit_fail = |outcome: Outcome, id: Option<Uuid>, reason: &str| {
        AuditEntry::new("auth.login")
            .actor(ActorType::User, id.map(|i| i.to_string()), uname.clone())
            .outcome(outcome)
            .ip(ip_s.clone())
            .details(json!({ "reason": reason }))
    };
    let invalid = || ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "invalid username or password");

    let Some(row) = row else {
        let (names, sec) = (unknown_names(&st), &st.config.security);
        if let Some(left) = names.locked(&uname, Instant::now()) {
            audit::record_best_effort(&st.db, &audit_fail(Outcome::Denied, None, "unknown user, locked")).await;
            return Err(account_locked(left.as_secs().max(1)));
        }
        password::verify(&b.password, None).await;
        names.failed(&uname, sec.login_max_failures, Duration::from_secs(u64::from(sec.login_lockout_minutes) * 60), Instant::now());
        audit::record_best_effort(&st.db, &audit_fail(Outcome::Failure, None, "unknown user")).await;
        alerts::login_failed(&st);
        return Err(invalid());
    };
    let user_id: Uuid = row.try_get("id")?;
    let locked_until: Option<DateTime<Utc>> = row.try_get("locked_until")?;
    if let Some(t) = locked_until.filter(|t| *t > Utc::now()) {
        audit::record_best_effort(&st.db, &audit_fail(Outcome::Denied, Some(user_id), "account locked")).await;
        let secs = (t - Utc::now()).num_seconds().max(1) as u64;
        return Err(account_locked(secs));
    }
    let hash: String = row.try_get("password_hash")?;
    if !password::verify(&b.password, Some(hash)).await {
        let locked = register_failure(&st, user_id, ip_s.as_deref()).await?;
        audit::record_best_effort(
            &st.db,
            &audit_fail(Outcome::Failure, Some(user_id), if locked { "bad password; account locked" } else { "bad password" }),
        )
        .await;
        alerts::login_failed(&st);
        return Err(invalid());
    }
    if row.try_get::<bool, _>("disabled")? {
        audit::record_best_effort(&st.db, &audit_fail(Outcome::Denied, Some(user_id), "account disabled")).await;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled", "this account is disabled"));
    }
    let role: String = row.try_get("role")?;
    if let Some((reason, e)) = provider_refusal(&st, user_id, &role).await? {
        audit::record_best_effort(&st.db, &audit_fail(Outcome::Denied, Some(user_id), reason)).await;
        return Err(e);
    }
    let username: String = row.try_get("username")?;
    let mfa_enabled: bool = row.try_get("mfa_enabled")?;
    let mut tx = st.db.begin().await?;
    // With MFA the login is not complete yet: the counter goes on, or whoever knows the
    // password could reset it before every few guesses of the code.
    sqlx::query("UPDATE users SET failed_logins = CASE WHEN $2 THEN failed_logins ELSE 0 END, locked_until = NULL WHERE id = $1")
        .bind(user_id)
        .bind(mfa_enabled)
        .execute(&mut *tx)
        .await?;
    let s = session::create(&mut tx, &st, user_id, !mfa_enabled, ip_s.as_deref(), ua.as_deref()).await?;
    if !mfa_enabled {
        sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
    }
    audit::append(
        &mut tx,
        &AuditEntry::new(if mfa_enabled { "auth.login_password" } else { "auth.login" })
            .actor(ActorType::User, Some(user_id.to_string()), username.clone())
            .target("session", s.id)
            .ip(ip_s.clone())
            .details(json!({ "mfa_pending": mfa_enabled })),
    )
    .await?;
    let user: Option<UserRow> = if mfa_enabled {
        None
    } else {
        Some(sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1")).bind(user_id).fetch_one(&mut *tx).await?)
    };
    tx.commit().await?;
    let cookie = session::cookie(&s.token, s.expires_at, st.http_tls);
    let body = match user {
        None => json!({ "mfa_required": true, "methods": passkeys::second_factors(&st, user_id).await? }),
        Some(u) => {
            let role: Role = u.role.parse().map_err(ApiError::internal)?;
            json!({
                "mfa_required": false,
                "user": u.to_json(),
                "permissions": perms_json(role.permissions()),
                "csrf_token": s.csrf_token,
                "mfa_enrollment_required": mfa_enrollment_required(&st, &u.role, u.mfa_enabled),
            })
        }
    };
    Ok(with_cookie(axum::Json(body).into_response(), cookie))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    code: String,
}

/// One of the two.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    /// TOTP or recovery code.
    code: Option<String>,
    passkey: Option<AssertionCredential>,
}

/// Finish a login whose second factor (or passkey) was accepted: a new
/// session, never the pending one (no fixation).
pub(super) async fn complete_login(
    st: &AppState,
    user: &UserRow,
    pending: Option<Uuid>,
    ip: Option<String>,
    ua: Option<String>,
    details: Value,
) -> ApiResult<Response> {
    let mut tx = st.db.begin().await?;
    if let Some(id) = pending {
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1").bind(id).execute(&mut *tx).await?;
    }
    let s = session::create(&mut tx, st, user.id, true, ip.as_deref(), ua.as_deref()).await?;
    if let Some(id) = pending {
        session::limit_confirmation(&mut tx, s.id, id).await?;
    }
    sqlx::query("UPDATE users SET failed_logins = 0, last_login_at = now() WHERE id = $1").bind(user.id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &AuditEntry::new("auth.login")
            .actor(ActorType::User, Some(user.id.to_string()), user.username.clone())
            .target("session", s.id)
            .ip(ip)
            .details(details),
    )
    .await?;
    tx.commit().await?;
    let role: Role = user.role.parse().map_err(ApiError::internal)?;
    let body = json!({
        "mfa_required": false,
        "user": user.to_json(),
        "permissions": perms_json(role.permissions()),
        "csrf_token": s.csrf_token,
        "mfa_enrollment_required": mfa_enrollment_required(st, &user.role, user.mfa_enabled),
    });
    Ok(with_cookie(axum::Json(body).into_response(), session::cookie(&s.token, s.expires_at, st.http_tls)))
}

/// How one can log in here, for the login page.
async fn methods(State(st): State<AppState>, headers: HeaderMap) -> ApiResult<impl IntoResponse> {
    let sso: Option<String> = sqlx::query_scalar("SELECT name FROM oidc_provider WHERE enabled").fetch_optional(&st.db).await?;
    // after a login at the provider the page has nothing else to learn this from
    let pending = match cookie_value(&headers, SESSION_COOKIE) {
        Some(token) => match session::pending(&st, &token).await? {
            Some((_, user_id)) => passkeys::second_factors(&st, user_id).await?,
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    Ok(axum::Json(json!({
        "password": true, "passkey": passkeys::in_use(&st).await?, "sso": sso.map(|name| json!({ "name": name })),
        "pending_second_factors": pending,
    })))
}

async fn mfa_verify(
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    Json(b): Json<VerifyBody>,
) -> ApiResult<Response> {
    strict_limit(&st, &ip)?;
    let ip_s = client_ip(&ip);
    let token = cookie_value(&headers, SESSION_COOKIE).ok_or_else(|| ApiError::unauthenticated("no pending login"))?;
    let (pending_id, user_id) =
        session::pending(&st, &token).await?.ok_or_else(|| ApiError::unauthenticated("no pending login or it expired"))?;
    let user: UserRow = sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1")).bind(user_id).fetch_one(&st.db).await?;
    let locked: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT locked_until FROM users WHERE id = $1").bind(user_id).fetch_one(&st.db).await?;
    if user.disabled || locked.is_some_and(|t| t > Utc::now()) {
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1").bind(pending_id).execute(&st.db).await?;
        return Err(ApiError::new(StatusCode::LOCKED, "account_locked", "the account is locked or disabled"));
    }
    if let Some(c) = &b.passkey {
        return match passkeys::authenticate(&st, Purpose::SecondFactor, pending_id.as_bytes(), Some(user_id), c, ip_s.as_deref()).await? {
            Ok(p) => {
                let details = json!({ "mfa": "passkey", "passkey": p.name });
                complete_login(&st, &user, Some(pending_id), ip_s, user_agent(&headers), details).await
            }
            // not counted towards the lockout: a passkey cannot be guessed
            Err(r) => {
                audit::record_best_effort(
                    &st.db,
                    &AuditEntry::new("auth.mfa_verify")
                        .actor(ActorType::User, Some(user_id.to_string()), user.username.clone())
                        .outcome(Outcome::Failure)
                        .ip(ip_s)
                        .details(json!({ "method": "passkey", "reason": r.reason })),
                )
                .await;
                Err(r.error())
            }
        };
    }
    let code = b.code.as_deref().ok_or_else(|| ApiError::validation("code", "a verification code or a passkey is required"))?;
    let method = check_second_factor(&st, user_id, code).await?;
    let Some(method) = method else {
        let locked = register_failure(&st, user_id, ip_s.as_deref()).await?;
        if locked {
            sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1").bind(pending_id).execute(&st.db).await?;
        }
        audit::record_best_effort(
            &st.db,
            &AuditEntry::new("auth.mfa_verify")
                .actor(ActorType::User, Some(user_id.to_string()), user.username.clone())
                .outcome(Outcome::Failure)
                .ip(ip_s.clone())
                .details(json!({ "account_locked": locked })),
        )
        .await;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_code", "invalid verification code"));
    };
    complete_login(&st, &user, Some(pending_id), ip_s, user_agent(&headers), json!({ "mfa": method })).await
}

async fn logout(State(st): State<AppState>, ip: Option<Extension<ClientIp>>, headers: HeaderMap) -> ApiResult<Response> {
    let token = cookie_value(&headers, SESSION_COOKIE).ok_or_else(|| ApiError::unauthenticated("not logged in"))?;
    let row = sqlx::query(
        "SELECT s.id, s.user_id, s.csrf_token, s.mfa_verified, u.username FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()",
    )
    .bind(sha256(token.as_bytes()).to_vec())
    .fetch_optional(&st.db)
    .await?;
    let clear = session::clear_cookie(st.http_tls);
    let Some(row) = row else {
        return Ok(with_cookie(StatusCode::NO_CONTENT.into_response(), clear));
    };
    let verified: bool = row.try_get("mfa_verified")?;
    if verified {
        let csrf: String = row.try_get("csrf_token")?;
        let sent = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
        if !crate::crypto::constant_time_eq(sent.as_bytes(), csrf.as_bytes()) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "csrf_failed", "missing or invalid X-CSRF-Token header"));
        }
    }
    let sid: Uuid = row.try_get("id")?;
    let uid: Uuid = row.try_get("user_id")?;
    let uname: String = row.try_get("username")?;
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1").bind(sid).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &AuditEntry::new("auth.logout").actor(ActorType::User, Some(uid.to_string()), uname).target("session", sid).ip(client_ip(&ip)),
    )
    .await?;
    tx.commit().await?;
    Ok(with_cookie(StatusCode::NO_CONTENT.into_response(), clear))
}

async fn me(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let u: UserRow = sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1")).bind(ctx.user_id).fetch_one(&st.db).await?;
    let (csrf, confirmed_until, provider_mfa) = match &ctx.via {
        AuthVia::Session { csrf_token, confirmed_until, provider_mfa, .. } => (Some(csrf_token.clone()), *confirmed_until, *provider_mfa),
        AuthVia::ApiToken { .. } => (None, None, false),
    };
    let link: Option<String> =
        sqlx::query_scalar("SELECT label FROM oidc_identities WHERE user_id = $1").bind(ctx.user_id).fetch_optional(&st.db).await?;
    Ok(axum::Json(json!({
        "user": u.to_json(),
        "permissions": perms_json(&ctx.permissions),
        "csrf_token": csrf,
        "mfa_enabled": u.mfa_enabled,
        "second_factors": passkeys::second_factors(&st, ctx.user_id).await?,
        "mfa_enrollment_required": mfa_enrollment_required(&st, &u.role, u.mfa_enabled || provider_mfa),
        "has_password": has_password(&st, ctx.user_id).await?,
        "sso": { "linked": link.is_some(), "account": link },
        "confirmed_until": confirmed_until,
        "auth_method": if ctx.is_session() { "session" } else { "api_token" },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    password: Option<String>,
    /// TOTP or recovery code; required next to the password when the account has MFA.
    code: Option<String>,
    /// Instead of the code, and instead of the password too when the
    /// authenticator checked a PIN, fingerprint or face.
    passkey: Option<AssertionCredential>,
}

/// Prove again who is sitting there: [`AuthContext::require_confirmed`]
/// accepts this session for [`session::CONFIRM_MINUTES`] afterwards.
async fn confirm(
    ctx: AuthContext,
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    Json(b): Json<ConfirmBody>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let session_id = ctx.session_id().ok_or_else(|| ApiError::unauthenticated("not logged in"))?;
    strict_limit(&st, &ip)?;
    let mut factor = None;
    if let Some(c) = &b.passkey {
        match passkeys::authenticate(&st, Purpose::Confirm, session_id.as_bytes(), Some(ctx.user_id), c, ctx.ip.as_deref()).await? {
            Ok(p) => factor = Some(p),
            Err(r) => {
                let details = json!({ "method": "passkey", "reason": r.reason });
                audit::record(&st.db, &ctx.audit("auth.confirm").outcome(Outcome::Failure).details(details)).await?;
                return Err(r.error());
            }
        }
    }
    let code = b.code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    if !factor.as_ref().is_some_and(|p| p.user_verified) {
        if b.password.is_none() && !sso_fresh(&st, session_id).await? {
            return Err(if has_password(&st, ctx.user_id).await? {
                ApiError::validation("password", "the password is required")
            } else {
                ApiError::conflict("sso_confirm_required", "log in at the login provider again (POST /api/v1/auth/oidc/confirm/start)")
            });
        }
        if ctx.mfa_enabled && code.is_none() && factor.is_none() {
            return Err(ApiError::validation("code", "the verification code of your authenticator app or a passkey is required"));
        }
        let password_ok = match &b.password {
            Some(pw) => own_password(&st, &ctx, pw).await?,
            None => true, // a fresh login at the provider stands in for it
        };
        let ok = password_ok && (factor.is_some() || second_factor_ok(&st, &ctx, code).await?);
        if !ok {
            audit::record(&st.db, &ctx.audit("auth.confirm").outcome(Outcome::Failure)).await?;
            register_session_failure(&st, &ctx).await?;
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "password or verification code is wrong"));
        }
    }
    let mut tx = st.db.begin().await?;
    let until = session::confirm(&mut tx, session_id).await?;
    sqlx::query("UPDATE users SET failed_logins = 0 WHERE id = $1").bind(ctx.user_id).execute(&mut *tx).await?;
    let details = factor.map_or(Value::Null, |p| json!({ "method": "passkey", "passkey": p.name }));
    audit::append(&mut tx, &ctx.audit("auth.confirm").target("session", session_id).details(details)).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true, "confirmed_until": until })))
}

async fn own_password(st: &AppState, ctx: &AuthContext, pw: &str) -> ApiResult<bool> {
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(ctx.user_id).fetch_one(&st.db).await?;
    Ok(password::verify(pw, Some(hash)).await)
}

/// The caller's own password and, with MFA, a second factor. The code is
/// looked at only when the password is right.
async fn check_identity(st: &AppState, ctx: &AuthContext, pw: &str, code: Option<&str>) -> ApiResult<bool> {
    Ok(own_password(st, ctx, pw).await? && second_factor_ok(st, ctx, code).await?)
}

/// False for an account that only logs in through the provider.
async fn has_password(st: &AppState, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT password_hash <> $2 FROM users WHERE id = $1")
        .bind(user_id)
        .bind(password::NO_PASSWORD)
        .fetch_one(&st.db)
        .await
}

/// Whether the user of this session has just logged in at the provider again.
async fn sso_fresh(st: &AppState, session_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT COALESCE(sso_fresh_until > now(), false) FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(&st.db)
        .await
}

/// True without MFA.
async fn second_factor_ok(st: &AppState, ctx: &AuthContext, code: Option<&str>) -> ApiResult<bool> {
    if !ctx.mfa_enabled {
        return Ok(true);
    }
    match code {
        Some(c) => Ok(check_second_factor(st, ctx.user_id, c).await?.is_some()),
        None => Ok(false),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordBody {
    /// Not needed by an account that has no password yet.
    current_password: Option<String>,
    new_password: String,
    /// Ids of the caller's API tokens that go on working; all others are revoked.
    #[serde(default)]
    keep_api_tokens: Vec<Uuid>,
}

async fn change_password(
    ctx: AuthContext,
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    Json(b): Json<PasswordBody>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    strict_limit(&st, &ip)?;
    let current = b.current_password.as_deref().unwrap_or_default();
    if !has_password(&st, ctx.user_id).await? {
        ctx.require_confirmed()?;
    } else if b.current_password.is_none() {
        return Err(ApiError::validation("current_password", "the current password is required"));
    } else if !own_password(&st, &ctx, current).await? {
        audit::record(
            &st.db,
            &ctx.audit("auth.password_change").outcome(Outcome::Failure).details(json!({ "reason": "wrong current password" })),
        )
        .await?;
        register_session_failure(&st, &ctx).await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "the current password is wrong"));
    }
    password::check_policy(&b.new_password, &ctx.username).map_err(|m| ApiError::validation("new_password", m))?;
    if b.new_password == current {
        return Err(ApiError::validation("new_password", "the new password must differ from the current one"));
    }
    let known: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL AND id = ANY($2)")
        .bind(ctx.user_id)
        .bind(&b.keep_api_tokens)
        .fetch_all(&st.db)
        .await?;
    if let Some(id) = b.keep_api_tokens.iter().find(|id| !known.contains(id)) {
        return Err(ApiError::validation("keep_api_tokens", format!("{id} is not an active API token of yours")));
    }
    let new_hash = password::hash(&b.new_password).await?;
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "UPDATE users SET password_hash = $2, password_changed_at = now(), must_change_password = false, updated_at = now() WHERE id = $1",
    )
    .bind(ctx.user_id)
    .bind(&new_hash)
    .execute(&mut *tx)
    .await?;
    let revoked = session::revoke_all(&mut tx, ctx.user_id, ctx.session_id()).await?;
    // One changes a password when somebody may know it: a token that person made must not outlive the change.
    let tokens_revoked = tokens::revoke_all(&mut tx, ctx.user_id, &known).await?;
    let left = passkeys::count(&mut tx, ctx.user_id).await?;
    let link = sso_link::get(&mut tx, ctx.user_id).await?;
    audit::append(
        &mut tx,
        &ctx.audit("auth.password_change").target("user", ctx.user_id).details(json!({
            "other_sessions_revoked": revoked, "api_tokens_revoked": tokens_revoked, "api_tokens_kept": known,
            "passkeys": left, "sso": link.as_ref().map(|l| l.to_json(false)),
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({
        "ok": true, "other_sessions_revoked": revoked, "api_tokens_revoked": tokens_revoked, "api_tokens_kept": known.len(), "passkeys": left,
        "sso": link.map(|l| l.to_json(false)),
    })))
}

/// The first second factor may be added right after the password; it must stay
/// possible for somebody who is sent to do it. Another one, or a code that will
/// be what confirms a session, gives a way in to whoever finds a screen unlocked.
async fn confirmed_for_another_factor(st: &AppState, ctx: &AuthContext) -> ApiResult<()> {
    if ctx.mfa_enabled || !has_password(st, ctx.user_id).await? {
        ctx.require_confirmed()?;
    }
    Ok(())
}

async fn mfa_setup(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let enabled: bool =
        sqlx::query_scalar("SELECT mfa_secret_enc IS NOT NULL FROM users WHERE id = $1").bind(ctx.user_id).fetch_one(&st.db).await?;
    if enabled {
        return Err(ApiError::conflict("mfa_already_enabled", "an authenticator app is already set up; disable it first"));
    }
    confirmed_for_another_factor(&st, &ctx).await?;
    let secret = mfa::generate_secret();
    let enc = st.secrets.seal_str("users", "mfa_pending_secret_enc", &ctx.user_id.to_string(), &secret)?;
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE users SET mfa_pending_secret_enc = $2, updated_at = now() WHERE id = $1")
        .bind(ctx.user_id)
        .bind(enc)
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &ctx.audit("auth.mfa_setup").target("user", ctx.user_id)).await?;
    tx.commit().await?;
    let url = mfa::otpauth_url(&secret, &st.settings.get_string("ui.instance_name"), &ctx.username);
    Ok(axum::Json(json!({ "secret": secret.as_str(), "otpauth_url": url })))
}

async fn mfa_enable(ctx: AuthContext, State(st): State<AppState>, Json(b): Json<CodeBody>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let row = sqlx::query("SELECT mfa_secret_enc IS NOT NULL AS has_app, mfa_pending_secret_enc FROM users WHERE id = $1")
        .bind(ctx.user_id)
        .fetch_one(&st.db)
        .await?;
    if row.try_get::<bool, _>("has_app")? {
        return Err(ApiError::conflict("mfa_already_enabled", "an authenticator app is already set up"));
    }
    confirmed_for_another_factor(&st, &ctx).await?;
    let enc: Option<Vec<u8>> = row.try_get("mfa_pending_secret_enc")?;
    let enc = enc.ok_or_else(|| ApiError::conflict("mfa_setup_required", "call /auth/mfa/setup first"))?;
    let secret = st.secrets.open_string("users", "mfa_pending_secret_enc", &ctx.user_id.to_string(), &enc)?;
    if !check_totp(ctx.user_id, &secret, &b.code) {
        audit::record(&st.db, &ctx.audit("auth.mfa_enable").outcome(Outcome::Failure)).await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_code", "invalid verification code"));
    }
    let sealed = st.secrets.seal_str("users", "mfa_secret_enc", &ctx.user_id.to_string(), &secret)?;
    let mut tx = st.db.begin().await?;
    // the codes somebody has on paper stay valid; new ones only where none is left
    let (had_mfa, mut hashes): (bool, Vec<String>) =
        sqlx::query_as("SELECT mfa_enabled, mfa_recovery_hashes FROM users WHERE id = $1 FOR UPDATE")
            .bind(ctx.user_id)
            .fetch_one(&mut *tx)
            .await?;
    let codes = if had_mfa && !hashes.is_empty() { Vec::new() } else { mfa::generate_recovery_codes() };
    if !codes.is_empty() {
        hashes = codes.iter().map(|c| mfa::recovery_hash(c)).collect();
    }
    sqlx::query(
        "UPDATE users SET mfa_enabled = true, mfa_secret_enc = $2, mfa_pending_secret_enc = NULL, mfa_recovery_hashes = $3, updated_at = now()
         WHERE id = $1",
    )
    .bind(ctx.user_id)
    .bind(sealed)
    .bind(&hashes)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &ctx.audit("auth.mfa_enable").target("user", ctx.user_id)).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaDisableBody {
    /// Not for an account without one: that needs a confirmed session.
    password: Option<String>,
    code: String,
}

async fn mfa_disable(
    ctx: AuthContext,
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    Json(b): Json<MfaDisableBody>,
) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    strict_limit(&st, &ip)?;
    if ctx.mfa_enabled && !passkeys::has_app(&st.db, ctx.user_id).await? {
        return Err(ApiError::conflict("no_authenticator_app", "no authenticator app is set up; passkeys are removed one by one"));
    }
    // with MFA off there is no code to check: nothing to disable, same answer as a wrong code
    let ok = match &b.password {
        _ if !ctx.mfa_enabled => false,
        Some(pw) => check_identity(&st, &ctx, pw, Some(&b.code)).await?,
        None if has_password(&st, ctx.user_id).await? => return Err(ApiError::validation("password", "the password is required")),
        None => {
            ctx.require_confirmed()?;
            second_factor_ok(&st, &ctx, Some(&b.code)).await?
        }
    };
    if !ok {
        audit::record(&st.db, &ctx.audit("auth.mfa_disable").outcome(Outcome::Failure)).await?;
        register_session_failure(&st, &ctx).await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "password or verification code is wrong"));
    }
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE users SET mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL WHERE id = $1")
        .bind(ctx.user_id)
        .execute(&mut *tx)
        .await?;
    let mfa_enabled = passkeys::factor_removed(&mut tx, ctx.user_id).await?;
    let details = json!({ "mfa_enabled": mfa_enabled });
    audit::append(&mut tx, &ctx.audit("auth.mfa_disable").target("user", ctx.user_id).details(details)).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true, "mfa_enabled": mfa_enabled })))
}

async fn list_sessions(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let rows = sqlx::query(
        "SELECT id, ip, user_agent, created_at, last_seen_at, expires_at FROM sessions
         WHERE user_id = $1 AND revoked_at IS NULL AND mfa_verified AND expires_at > now() AND idle_expires_at > now()
         ORDER BY last_seen_at DESC",
    )
    .bind(ctx.user_id)
    .fetch_all(&st.db)
    .await?;
    let cur = ctx.session_id();
    let mut items = Vec::new();
    for r in rows {
        let id: Uuid = r.try_get("id")?;
        items.push(json!({
            "id": id, "ip": r.try_get::<Option<String>, _>("ip")?, "user_agent": r.try_get::<Option<String>, _>("user_agent")?,
            "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?, "last_seen_at": r.try_get::<DateTime<Utc>, _>("last_seen_at")?,
            "expires_at": r.try_get::<DateTime<Utc>, _>("expires_at")?, "current": Some(id) == cur,
        }));
    }
    Ok(axum::Json(list_envelope(items)))
}

/// Full (unpaginated) list in the shared `{items,total,limit,offset}` envelope.
pub(super) fn list_envelope(items: Vec<Value>) -> Value {
    let n = items.len();
    json!({ "items": items, "total": n, "limit": n, "offset": 0 })
}

async fn revoke_session(ctx: AuthContext, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
        .bind(id)
        .bind(ctx.user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("session"));
    }
    audit::append(&mut tx, &ctx.audit("auth.session_revoke").target("session", id)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn token_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "token_prefix": r.try_get::<String, _>("token_prefix")?,
        "scopes": r.try_get::<Vec<String>, _>("scopes")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "expires_at": r.try_get::<Option<DateTime<Utc>>, _>("expires_at")?,
        "last_used_at": r.try_get::<Option<DateTime<Utc>>, _>("last_used_at")?,
        "revoked_at": r.try_get::<Option<DateTime<Utc>>, _>("revoked_at")?,
    }))
}

async fn list_tokens(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_session()?;
    let rows = sqlx::query(
        "SELECT id, name, token_prefix, scopes, created_at, expires_at, last_used_at, revoked_at FROM api_tokens
         WHERE user_id = $1 ORDER BY created_at DESC",
    )
    .bind(ctx.user_id)
    .fetch_all(&st.db)
    .await?;
    let items = rows.iter().map(token_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(list_envelope(items)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenBody {
    name: String,
    scopes: Option<Vec<String>>,
    /// Default: [`tokens::DEFAULT_EXPIRY_DAYS`] from now.
    expires_at: Option<DateTime<Utc>>,
    /// The only way to a token without an end date.
    #[serde(default)]
    never_expires: bool,
}

async fn create_token(ctx: AuthContext, State(st): State<AppState>, Json(b): Json<TokenBody>) -> ApiResult<impl IntoResponse> {
    ctx.require_confirmed()?;
    let name = crate::api::common::bounded("name", &b.name, 128)?;
    if name.is_empty() {
        return Err(ApiError::validation("name", "name is required"));
    }
    let scopes = b.scopes.unwrap_or_default();
    for s in &scopes {
        let p: Permission = s.parse().map_err(|_| ApiError::validation("scopes", format!("unknown permission {s:?}")))?;
        if !ctx.role.has(p) {
            return Err(ApiError::validation("scopes", format!("you do not have the permission {s}")));
        }
    }
    if b.expires_at.is_some_and(|t| t <= Utc::now()) {
        return Err(ApiError::validation("expires_at", "expires_at must be in the future"));
    }
    if b.never_expires && b.expires_at.is_some() {
        return Err(ApiError::validation("never_expires", "give either expires_at or never_expires, not both"));
    }
    let expires_at = match b.never_expires {
        true => None,
        false => Some(b.expires_at.unwrap_or_else(|| Utc::now() + chrono::Duration::days(tokens::DEFAULT_EXPIRY_DAYS))),
    };
    let (token, prefix, hash) = tokens::generate();
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let row = sqlx::query(
        "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, scopes, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, name, token_prefix, scopes, created_at, expires_at, last_used_at, revoked_at",
    )
    .bind(id)
    .bind(ctx.user_id)
    .bind(&name)
    .bind(&prefix)
    .bind(hash)
    .bind(&scopes)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &ctx.audit("auth.token_create")
            .target("api_token", id)
            .details(json!({ "name": name, "scopes": scopes, "expires_at": expires_at })),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, axum::Json(json!({ "token": token, "record": token_json(&row)? }))))
}

async fn revoke_token(ctx: AuthContext, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    // a token may end its own life (a script cleaning up after itself), nobody else's
    if !matches!(&ctx.via, AuthVia::ApiToken { token_id } if *token_id == id) {
        ctx.require_session()?;
    }
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
        .bind(id)
        .bind(ctx.user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("API token"));
    }
    audit::append(&mut tx, &ctx.audit("auth.token_revoke").target("api_token", id)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ws_ticket(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<Response> {
    ctx.mark_audited(); // issuing a short-lived read-only ticket changes no state
    let ticket = st.tickets.issue(ctx);
    Ok(axum::Json(json!({ "ticket": ticket, "expires_in_secs": crate::realtime::TICKET_TTL.as_secs() })).into_response())
}
