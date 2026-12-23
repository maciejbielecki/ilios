//! Opaque session tokens. Only `sha256(token)` is stored; sessions have an
//! absolute and a sliding idle expiry and can be revoked server-side.

use axum::http::HeaderValue;
use chrono::{DateTime, Duration, Utc};
use ilios_core::Role;
use sqlx::{PgConnection, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{random_token, sha256};
use crate::error::ApiError;
use crate::state::AppState;

/// Lifetime of a session that still waits for MFA verification.
pub const PENDING_MFA_MINUTES: i64 = 5;
/// How long a session counts as confirmed after the user proved who they are
/// (login or `POST /auth/confirm`). Not extended by use.
pub const CONFIRM_MINUTES: i32 = 10;

/// A newly created session; `token` goes into the cookie exactly once.
pub struct NewSession {
    pub id: Uuid,
    pub token: Zeroizing<String>,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

/// Create a session. `mfa_verified = false` creates a short-lived pending
/// session; a complete login starts out confirmed ([`CONFIRM_MINUTES`]).
pub async fn create(
    conn: &mut PgConnection,
    state: &AppState,
    user_id: Uuid,
    mfa_verified: bool,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<NewSession, sqlx::Error> {
    let sec = &state.config.security;
    let now = Utc::now();
    let (expires_at, idle) = if mfa_verified {
        (now + Duration::hours(sec.session_absolute_hours as i64), now + Duration::minutes(sec.session_idle_minutes as i64))
    } else {
        let t = now + Duration::minutes(PENDING_MFA_MINUTES);
        (t, t)
    };
    let id = Uuid::now_v7();
    let token = Zeroizing::new(random_token(32));
    let csrf = random_token(24);
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, csrf_token, mfa_verified, ip, user_agent, expires_at, idle_expires_at, confirmed_until)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(mins => $10))",
    )
    .bind(id)
    .bind(user_id)
    .bind(sha256(token.as_bytes()).to_vec())
    .bind(&csrf)
    .bind(mfa_verified)
    .bind(ip)
    .bind(user_agent)
    .bind(expires_at)
    .bind(idle.min(expires_at))
    .bind(CONFIRM_MINUTES)
    .execute(conn)
    .await?;
    Ok(NewSession { id, token, csrf_token: csrf, expires_at })
}

/// `Set-Cookie` value for a session token.
pub fn cookie(token: &str, expires_at: DateTime<Utc>, secure: bool) -> HeaderValue {
    let max_age = (expires_at - Utc::now()).num_seconds().max(0);
    let s = format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        super::SESSION_COOKIE,
        if secure { "; Secure" } else { "" }
    );
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// `Set-Cookie` value that deletes the session cookie.
pub fn clear_cookie(secure: bool) -> HeaderValue {
    let s = format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}", super::SESSION_COOKIE, if secure { "; Secure" } else { "" });
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// A valid session joined with its user.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub csrf_token: String,
    pub mfa_verified: bool,
    pub username: String,
    pub role: Role,
    pub mfa_enabled: bool,
    pub must_change_password: bool,
    /// Set while the session counts as confirmed (see [`confirm`]).
    pub confirmed_until: Option<DateTime<Utc>>,
    /// The login provider checked a second factor and is trusted with that.
    pub provider_mfa: bool,
}

/// Look up a session by token (`None` = unknown/expired/revoked/user disabled)
/// and slide its idle expiry.
pub async fn authenticate(state: &AppState, token: &str) -> Result<Option<SessionInfo>, ApiError> {
    if token.len() > 128 {
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT s.id, s.user_id, s.csrf_token, s.mfa_verified, s.last_seen_at, s.provider_mfa,
                CASE WHEN s.confirmed_until > now() THEN s.confirmed_until END AS confirmed_until,
                u.username, u.role, u.disabled, u.mfa_enabled, u.must_change_password
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND s.idle_expires_at > now()",
    )
    .bind(sha256(token.as_bytes()).to_vec())
    .fetch_optional(&state.db)
    .await?;
    let Some(r) = row else { return Ok(None) };
    if r.try_get::<bool, _>("disabled")? {
        return Ok(None);
    }
    let role: String = r.try_get("role")?;
    let role: Role = role.parse().map_err(ApiError::internal)?;
    let info = SessionInfo {
        session_id: r.try_get("id")?,
        user_id: r.try_get("user_id")?,
        csrf_token: r.try_get("csrf_token")?,
        mfa_verified: r.try_get("mfa_verified")?,
        username: r.try_get("username")?,
        role,
        mfa_enabled: r.try_get("mfa_enabled")?,
        must_change_password: r.try_get("must_change_password")?,
        confirmed_until: r.try_get("confirmed_until")?,
        provider_mfa: r.try_get("provider_mfa")?,
    };
    let last_seen: DateTime<Utc> = r.try_get("last_seen_at")?;
    if info.mfa_verified && Utc::now() - last_seen > Duration::seconds(15) {
        sqlx::query(
            "UPDATE sessions SET last_seen_at = now(),
                    idle_expires_at = LEAST(expires_at, now() + make_interval(mins => $2))
             WHERE id = $1",
        )
        .bind(info.session_id)
        .bind(state.config.security.session_idle_minutes as i32)
        .execute(&state.db)
        .await?;
    }
    Ok(Some(info))
}

/// Look up a pending (not yet MFA-verified) session by token.
pub async fn pending(state: &AppState, token: &str) -> Result<Option<(Uuid, Uuid)>, ApiError> {
    if token.len() > 128 {
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT id, user_id FROM sessions
         WHERE token_hash = $1 AND revoked_at IS NULL AND mfa_verified = false AND expires_at > now()",
    )
    .bind(sha256(token.as_bytes()).to_vec())
    .fetch_optional(&state.db)
    .await?;
    Ok(match row {
        Some(r) => Some((r.try_get("id")?, r.try_get("user_id")?)),
        None => None,
    })
}

/// The session that follows a pending one is confirmed only as long as the first
/// step of the login allows: a second factor does not make an old login at the
/// provider a fresh one.
pub async fn limit_confirmation(conn: &mut PgConnection, session_id: Uuid, pending: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sessions s SET confirmed_until = CASE WHEN p.confirmed_until > now() THEN LEAST(s.confirmed_until, p.confirmed_until) END
         FROM sessions p WHERE s.id = $1 AND p.id = $2",
    )
    .bind(session_id)
    .bind(pending)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mark a session as confirmed for [`CONFIRM_MINUTES`]; returns until when.
pub async fn confirm(conn: &mut PgConnection, session_id: Uuid) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("UPDATE sessions SET confirmed_until = now() + make_interval(mins => $2) WHERE id = $1 RETURNING confirmed_until")
        .bind(session_id)
        .bind(CONFIRM_MINUTES)
        .fetch_one(conn)
        .await
}

/// Revoke every session of `user_id` except `keep`.
pub async fn revoke_all(conn: &mut PgConnection, user_id: Uuid, keep: Option<Uuid>) -> Result<u64, sqlx::Error> {
    let r =
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)")
            .bind(user_id)
            .bind(keep)
            .execute(conn)
            .await?;
    Ok(r.rows_affected())
}
