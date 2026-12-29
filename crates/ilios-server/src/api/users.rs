//! Users (`users:manage`). The last active administrator cannot be deleted,
//! demoted or disabled. `GET /users/assignable` (`incidents:write`) lists
//! the minimal identity of users incidents can be assigned to.
//!
//! Every change needs an interactive session whose user recently confirmed
//! their password ([`crate::auth::AuthContext::require_confirmed`]); scripts
//! use `ilios-server admin` on the server host.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ilios_core::{Permission, Role};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, like_escape};
use crate::audit;
use crate::auth::alerts::{self, SelfAlert};
use crate::auth::{AuthContext, Authorized, passkeys, password, perm, session, sso_link, tokens};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/assignable", get(assignable))
        .route("/users/{id}", get(get_one).patch(update).delete(remove))
        .route("/users/{id}/reset-password", post(reset_password))
        .route("/users/{id}/reset-mfa", post(reset_mfa))
}

/// A `users` row (secrets are never serialized — use [`UserRow::to_json`]).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: String,
    pub mfa_enabled: bool,
    pub disabled: bool,
    pub must_change_password: bool,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// The login provider withdrew the access; nobody can log in.
    #[sqlx(default)]
    pub access_lost: bool,
}

impl UserRow {
    /// REST `user` object.
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id, "username": self.username, "email": self.email, "display_name": self.display_name,
            "role": self.role, "mfa_enabled": self.mfa_enabled, "disabled": self.disabled,
            "must_change_password": self.must_change_password, "last_login_at": self.last_login_at,
            "created_at": self.created_at, "access_lost": self.access_lost,
        })
    }
}

pub const USER_COLUMNS: &str =
    "id, username, email, display_name, role, mfa_enabled, disabled, must_change_password, last_login_at, created_at,
     EXISTS (SELECT 1 FROM oidc_identities i WHERE i.user_id = users.id AND i.access_lost_at IS NOT NULL) AS access_lost";

/// Username rules: 3–64 characters of `[A-Za-z0-9._@-]`.
pub fn validate_username(u: &str) -> Result<String, ApiError> {
    let u = u.trim();
    let ok = (3..=64).contains(&u.chars().count()) && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if !ok {
        return Err(ApiError::validation("username", "username must be 3-64 characters of letters, digits and . _ - @"));
    }
    Ok(u.to_string())
}

/// Empty → `None`; otherwise a plausible address of at most 254 characters.
pub fn validate_email(e: &str) -> Result<Option<String>, ApiError> {
    let e = e.trim();
    if e.is_empty() {
        return Ok(None);
    }
    let ok = e.len() <= 254
        && e.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
        && !e.chars().any(|c| c.is_whitespace() || c.is_control());
    if !ok {
        return Err(ApiError::validation("email", "invalid email address"));
    }
    Ok(Some(e.to_string()))
}

fn parse_role(r: &str) -> Result<Role, ApiError> {
    r.parse::<Role>().map_err(|_| ApiError::validation("role", "role must be admin, operator, analyst or viewer"))
}

/// Advisory lock key serializing admin-count checks ("ILIOSADM").
const ADMIN_LOCK: i64 = 0x494C_494F_5341_444D;

/// Lock and count administrators other than `except` who can still log in.
pub(super) async fn other_active_admins(conn: &mut PgConnection, except: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(ADMIN_LOCK).execute(&mut *conn).await?;
    sqlx::query_scalar(
        "SELECT count(*) FROM users u WHERE role = 'admin' AND NOT disabled AND id <> $1
            AND NOT EXISTS (SELECT 1 FROM oidc_identities i WHERE i.user_id = u.id AND i.access_lost_at IS NOT NULL)",
    )
    .bind(except)
    .fetch_one(&mut *conn)
    .await
}

/// [`load`] for a change that depends on what is there now.
async fn load_locked(conn: &mut PgConnection, id: Uuid) -> ApiResult<UserRow> {
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *conn).await?;
    load(conn, id).await
}

async fn load(conn: &mut PgConnection, id: Uuid) -> ApiResult<UserRow> {
    sqlx::query_as::<_, UserRow>(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1"))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    role: Option<String>,
}

async fn list(
    _auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let pattern = q.q.as_deref().filter(|s| !s.is_empty()).map(|s| format!("%{}%", like_escape(s)));
    let where_ = "($1::text IS NULL OR username ILIKE $1 OR email ILIKE $1 OR display_name ILIKE $1) AND ($2::text IS NULL OR role = $2)";
    let total: i64 =
        sqlx::query_scalar(sqlf!("SELECT count(*) FROM users WHERE {where_}")).bind(&pattern).bind(&q.role).fetch_one(&st.db).await?;
    let rows: Vec<UserRow> =
        sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE {where_} ORDER BY lower(username) LIMIT $3 OFFSET $4"))
            .bind(&pattern)
            .bind(&q.role)
            .bind(p.limit())
            .bind(p.offset())
            .fetch_all(&st.db)
            .await?;
    Ok(axum::Json(Paginated::new(rows.iter().map(UserRow::to_json).collect(), total, &p)))
}

/// Roles whose users may be assigned incidents: the roles that can work on
/// incidents (`incidents:write`). `PATCH /incidents/{id} {assignee_id}`
/// accepts exactly the users `GET /users/assignable` lists.
pub fn assignable_roles() -> Vec<&'static str> {
    Role::ALL.iter().filter(|r| r.has(Permission::IncidentsWrite)).map(|r| r.as_str()).collect()
}

/// Enabled users that incidents may be assigned to, for the assignee picker
/// of analysts and operators (`incidents:write`, the permission that allows
/// changing an assignee). Only id, username and display name are exposed.
async fn assignable(_auth: Authorized<perm::IncidentsWrite>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows: Vec<(Uuid, String, String)> =
        sqlx::query_as("SELECT id, username, display_name FROM users WHERE NOT disabled AND role = ANY($1) ORDER BY lower(username)")
            .bind(assignable_roles())
            .fetch_all(&st.db)
            .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, username, display_name)| json!({ "id": id, "username": username, "display_name": display_name }))
        .collect();
    Ok(axum::Json(items))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    username: String,
    password: String,
    role: String,
    email: Option<String>,
    display_name: Option<String>,
    must_change_password: Option<bool>,
}

async fn create(
    auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    Json(b): Json<CreateBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    let username = validate_username(&b.username)?;
    let role = parse_role(&b.role)?;
    let email = b.email.as_deref().map(validate_email).transpose()?.flatten();
    let display = bounded("display_name", b.display_name.as_deref().unwrap_or(""), 128)?;
    password::check_policy(&b.password, &username).map_err(|m| ApiError::validation("password", m))?;
    let hash = password::hash(&b.password).await?;
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))")
        .bind(&username)
        .fetch_one(&mut *tx)
        .await?;
    if exists {
        return Err(ApiError::conflict("username_taken", "a user with this username already exists"));
    }
    let user: UserRow = sqlx::query_as(sqlf!(
        "INSERT INTO users (id, username, email, display_name, password_hash, role, must_change_password)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {USER_COLUMNS}"
    ))
    .bind(id)
    .bind(&username)
    .bind(&email)
    .bind(&display)
    .bind(&hash)
    .bind(role.as_str())
    .bind(b.must_change_password.unwrap_or(false))
    .fetch_one(&mut *tx)
    .await?;
    audit::append(&mut tx, &auth.audit("user.create").target("user", id).details(json!({ "username": username, "role": role.as_str() })))
        .await?;
    tx.commit().await?;
    if role == Role::Admin {
        alerts::raise(&st, SelfAlert::NewAdmin { username, by: auth.username.clone() });
    }
    Ok((StatusCode::CREATED, axum::Json(user.to_json())))
}

async fn get_one(_auth: Authorized<perm::UsersManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    Ok(axum::Json(load(&mut conn, id).await?.to_json()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    role: Option<String>,
    email: Option<String>,
    display_name: Option<String>,
    disabled: Option<bool>,
    must_change_password: Option<bool>,
    /// `true` lets somebody in again whose access the login provider withdrew.
    restore_access: Option<bool>,
}

async fn update(
    auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PatchBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    let mut tx = st.db.begin().await?;
    let cur = load_locked(&mut tx, id).await?;
    let role = b.role.as_deref().map(parse_role).transpose()?;
    let demote = cur.role == "admin" && role.is_some_and(|r| r != Role::Admin);
    let disable = cur.role == "admin" && b.disabled == Some(true) && !cur.disabled;
    if (demote || disable) && other_active_admins(&mut tx, id).await? == 0 {
        return Err(ApiError::conflict("last_admin", "the last active administrator cannot be demoted or disabled"));
    }
    let mut changes = serde_json::Map::new();
    if let Some(r) = role {
        changes.insert("role".into(), json!({ "from": cur.role, "to": r.as_str() }));
    }
    let email = match &b.email {
        Some(e) => {
            changes.insert("email".into(), json!(true));
            validate_email(e)?
        }
        None => cur.email.clone(),
    };
    let display = match &b.display_name {
        Some(d) => {
            changes.insert("display_name".into(), json!(true));
            bounded("display_name", d, 128)?
        }
        None => cur.display_name.clone(),
    };
    if let Some(d) = b.disabled {
        changes.insert("disabled".into(), json!(d));
    }
    if let Some(m) = b.must_change_password {
        let no_password: bool = sqlx::query_scalar("SELECT password_hash = $2 FROM users WHERE id = $1")
            .bind(id)
            .bind(password::NO_PASSWORD)
            .fetch_one(&mut *tx)
            .await?;
        if m && no_password {
            return Err(ApiError::validation(
                "must_change_password",
                "this account has no password to change; its user logs in through the login provider or with a passkey",
            ));
        }
        changes.insert("must_change_password".into(), json!(m));
    }
    let restore = b.restore_access == Some(true) && cur.access_lost;
    if restore {
        changes.insert("restore_access".into(), json!(true));
    }
    if restore || role.is_some_and(|r| r.as_str() != cur.role) {
        // From now on the groups at the login provider do not change it any
        // more. Another role alone lets nobody in who had to leave.
        sqlx::query(
            "UPDATE oidc_identities SET role_from_provider = false,
                    access_lost_at = CASE WHEN $2 THEN NULL ELSE access_lost_at END WHERE user_id = $1",
        )
        .bind(id)
        .bind(restore)
        .execute(&mut *tx)
        .await?;
    }
    let user: UserRow = sqlx::query_as(sqlf!(
        "UPDATE users SET role = $2, email = $3, display_name = $4, disabled = $5, must_change_password = $6, updated_at = now()
         WHERE id = $1 RETURNING {USER_COLUMNS}"
    ))
    .bind(id)
    .bind(role.map(|r| r.as_str().to_string()).unwrap_or(cur.role.clone()))
    .bind(&email)
    .bind(&display)
    .bind(b.disabled.unwrap_or(cur.disabled))
    .bind(b.must_change_password.unwrap_or(cur.must_change_password))
    .fetch_one(&mut *tx)
    .await?;
    if b.disabled == Some(true) {
        session::revoke_all(&mut tx, id, None).await?;
        tokens::revoke_all(&mut tx, id, &[]).await?;
    }
    audit::append(&mut tx, &auth.audit("user.update").target("user", id).details(Value::Object(changes))).await?;
    tx.commit().await?;
    if cur.role != "admin" && user.role == "admin" {
        alerts::raise(&st, SelfAlert::NewAdmin { username: user.username.clone(), by: auth.username.clone() });
    }
    Ok(axum::Json(user.to_json()))
}

async fn remove(auth: Authorized<perm::UsersManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    let mut tx = st.db.begin().await?;
    let cur = load_locked(&mut tx, id).await?;
    if cur.role == "admin" && !cur.disabled && other_active_admins(&mut tx, id).await? == 0 {
        return Err(ApiError::conflict("last_admin", "the last active administrator cannot be deleted"));
    }
    sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("user.delete").target("user", id).details(json!({ "username": cur.username }))).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The reset routes are for other people's accounts: one's own password and
/// MFA are changed through the routes that ask for the current ones.
fn not_oneself(auth: &AuthContext, id: Uuid, instead: &str) -> ApiResult<()> {
    if auth.user_id == id {
        return Err(ApiError::conflict("own_account", format!("this resets another user's account; for your own use {instead}")));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetPasswordBody {
    new_password: String,
}

async fn reset_password(
    auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ResetPasswordBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    not_oneself(&auth, id, "POST /api/v1/auth/password")?;
    let mut conn = st.db.acquire().await?;
    let cur = load(&mut conn, id).await?;
    drop(conn);
    password::check_policy(&b.new_password, &cur.username).map_err(|m| ApiError::validation("new_password", m))?;
    let hash = password::hash(&b.new_password).await?;
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "UPDATE users SET password_hash = $2, password_changed_at = now(), failed_logins = 0, locked_until = NULL,
                must_change_password = true, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&hash)
    .execute(&mut *tx)
    .await?;
    let revoked = session::revoke_all(&mut tx, id, None).await?;
    // A reset is what one does with a stolen account: tokens made by the thief must go too.
    let tokens = tokens::revoke_all(&mut tx, id, &[]).await?;
    let left = passkeys::count(&mut tx, id).await?;
    let sso = sso_link::remove_for_reset(&mut tx, id).await?;
    let revoked_json = json!({ "sessions_revoked": revoked, "api_tokens_revoked": tokens, "passkeys": left, "sso": sso });
    audit::append(&mut tx, &auth.audit("user.reset_password").target("user", id).details(revoked_json)).await?;
    tx.commit().await?;
    Ok(axum::Json(json!({ "ok": true, "sessions_revoked": revoked, "api_tokens_revoked": tokens, "passkeys": left, "sso": sso })))
}

async fn reset_mfa(auth: Authorized<perm::UsersManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    not_oneself(&auth, id, "POST /api/v1/auth/mfa/disable")?;
    let mut tx = st.db.begin().await?;
    let cur = load_locked(&mut tx, id).await?;
    let n = passkeys::reset_mfa(&mut tx, id).await?;
    // Whoever is logged in could set up a second factor of their own now.
    let revoked = session::revoke_all(&mut tx, id, None).await?;
    let sso = sso_link::get(&mut tx, id).await?.map(|l| l.to_json(false));
    let details = json!({ "was_enabled": cur.mfa_enabled, "passkeys_removed": n, "sessions_revoked": revoked, "sso": sso });
    audit::append(&mut tx, &auth.audit("user.reset_mfa").target("user", id).details(details)).await?;
    tx.commit().await?;
    if cur.mfa_enabled {
        alerts::raise(&st, SelfAlert::MfaReset { username: cur.username, by: auth.username.clone() });
    }
    Ok(axum::Json(json!({ "ok": true, "sessions_revoked": revoked, "sso": sso })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_and_email() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("a b").is_err());
        assert!(validate_username("ab").is_err());
        assert_eq!(validate_email("").unwrap(), None);
        assert!(validate_email("a@b.c").unwrap().is_some());
        assert!(validate_email("nope").is_err());
    }
}
