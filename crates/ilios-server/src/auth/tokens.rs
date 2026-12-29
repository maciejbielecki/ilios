//! Personal API tokens: `ilios_pat_<43 chars>`, SHA-256 at rest, optional
//! scopes (subset of the owner's permissions) and expiry.

use chrono::{DateTime, Duration, Utc};
use ilios_core::{Permission, Role};
use sqlx::Row;
use uuid::Uuid;

use crate::crypto::{random_token, sha256};
use crate::error::ApiError;
use crate::state::AppState;

/// Prefix of every API token.
pub const TOKEN_PREFIX: &str = "ilios_pat_";

/// Lifetime of a token created without `expires_at` or `never_expires`.
pub const DEFAULT_EXPIRY_DAYS: i64 = 90;

/// Generate a token; returns `(token, display_prefix, sha256)`.
pub fn generate() -> (String, String, Vec<u8>) {
    let secret = random_token(32);
    let token = format!("{TOKEN_PREFIX}{secret}");
    let display: String = secret.chars().take(8).collect();
    let hash = sha256(token.as_bytes()).to_vec();
    (token, display, hash)
}

/// An authenticated API token.
#[derive(Debug, Clone)]
pub struct TokenInfo {
    pub token_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub role: Role,
    pub permissions: Vec<Permission>,
    pub mfa_enabled: bool,
    pub must_change_password: bool,
}

/// Effective permissions: the role's permissions, intersected with `scopes`
/// when scopes are set. Publishing agent builds means running programs on every
/// host, so a token must name that scope.
pub fn effective_permissions(role: Role, scopes: &[String]) -> Vec<Permission> {
    let role_perms = role.permissions();
    if scopes.is_empty() {
        return role_perms.iter().copied().filter(|p| *p != Permission::UpdatesManage).collect();
    }
    role_perms.iter().copied().filter(|p| scopes.iter().any(|s| s == p.as_str())).collect()
}

/// Authenticate a bearer token (`None` = unknown/expired/revoked/owner disabled).
pub async fn authenticate(state: &AppState, token: &str) -> Result<Option<TokenInfo>, ApiError> {
    if !token.starts_with(TOKEN_PREFIX) || token.len() > 128 {
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT t.id, t.user_id, t.scopes, t.last_used_at, u.username, u.role, u.disabled, u.mfa_enabled, u.must_change_password
         FROM api_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())",
    )
    .bind(sha256(token.as_bytes()).to_vec())
    .fetch_optional(&state.db)
    .await?;
    let Some(r) = row else { return Ok(None) };
    if r.try_get::<bool, _>("disabled")? {
        return Ok(None);
    }
    let role: Role = r.try_get::<String, _>("role")?.parse().map_err(ApiError::internal)?;
    let scopes: Vec<String> = r.try_get("scopes")?;
    let info = TokenInfo {
        token_id: r.try_get("id")?,
        user_id: r.try_get("user_id")?,
        username: r.try_get("username")?,
        role,
        permissions: effective_permissions(role, &scopes),
        mfa_enabled: r.try_get("mfa_enabled")?,
        must_change_password: r.try_get("must_change_password")?,
    };
    let last_used: Option<DateTime<Utc>> = r.try_get("last_used_at")?;
    if last_used.is_none_or(|t| Utc::now() - t > Duration::seconds(60)) {
        sqlx::query("UPDATE api_tokens SET last_used_at = now() WHERE id = $1").bind(info.token_id).execute(&state.db).await?;
    }
    Ok(Some(info))
}

/// Revoke every API token of a user except `keep`; returns how many were active.
pub async fn revoke_all(conn: &mut sqlx::PgConnection, user_id: Uuid, keep: &[Uuid]) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND NOT (id = ANY($2))")
        .bind(user_id)
        .bind(keep)
        .execute(conn)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format() {
        let (t, p, h) = generate();
        assert!(t.starts_with(TOKEN_PREFIX));
        assert_eq!(t.len(), TOKEN_PREFIX.len() + 43);
        assert_eq!(p.len(), 8);
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn scopes_intersect_role() {
        let all = effective_permissions(Role::Viewer, &[]);
        assert_eq!(all, Role::Viewer.permissions());
        let s = effective_permissions(Role::Viewer, &["events:read".into(), "users:manage".into()]);
        assert_eq!(s, vec![Permission::EventsRead]);
        // admin-only permissions cannot be gained through scopes
        for role in [Role::Operator, Role::Analyst, Role::Viewer] {
            let all: Vec<String> = Permission::ALL.iter().map(|p| p.as_str().to_string()).collect();
            for p in [Permission::UpdatesManage, Permission::AiEgress, Permission::RemediationApprove] {
                assert!(!effective_permissions(role, &all).contains(&p), "{role} gained {p}");
                assert!(!effective_permissions(role, &[]).contains(&p), "{role} holds {p}");
            }
        }
        assert_eq!(effective_permissions(Role::Admin, &["updates:manage".into()]), vec![Permission::UpdatesManage]);
        let all = effective_permissions(Role::Admin, &[]);
        assert!(!all.contains(&Permission::UpdatesManage), "only by name");
        assert_eq!(all.len() + 1, Role::Admin.permissions().len());
    }
}
