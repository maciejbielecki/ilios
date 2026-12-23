//! Authentication and authorization.
//!
//! * [`AuthContext`] — extractor for "any authenticated user" routes. It
//!   accepts the `ilios_session` cookie (with CSRF check on mutating requests)
//!   or `Authorization: Bearer ilios_pat_...`, enforces MFA completion,
//!   forced password change and `require_mfa_for_admins`.
//! * [`Authorized<P>`] — the permission guard every protected route uses:
//!   `async fn h(auth: Authorized<perm::UsersManage>, ...)`. It derefs to
//!   [`AuthContext`].
//!
//! Sub-modules: passwords, sessions, API tokens, TOTP MFA, passkeys, OpenID Connect, rate limiting,
//! client IP resolution, failed logins of unknown names, alerts about attacks
//! on ILIOS itself.

pub mod alerts;
pub mod clientip;
pub mod mfa;
pub mod oidc;
pub mod passkeys;
pub mod password;
pub mod ratelimit;
pub mod session;
pub mod sso_link;
pub mod tokens;
pub mod unknown;
pub mod webauthn;

use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use axum::extract::{FromRequestParts, OriginalUri};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use chrono::{DateTime, Utc};
use ilios_core::{Permission, Role};
use serde_json::json;
use uuid::Uuid;

use crate::audit::{ActorType, AuditEntry};
use crate::error::ApiError;
use crate::state::AppState;
use clientip::ClientIp;

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "ilios_session";
/// Header carrying the CSRF token for cookie-authenticated mutations.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// How the caller authenticated.
#[derive(Debug, Clone)]
pub enum AuthVia {
    Session {
        session_id: Uuid,
        csrf_token: String,
        /// The user proved who they are recently, valid until then.
        confirmed_until: Option<DateTime<Utc>>,
        /// The login provider vouches for a second factor.
        provider_mfa: bool,
    },
    ApiToken {
        token_id: Uuid,
    },
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: Uuid,
    pub username: String,
    pub role: Role,
    /// Effective permissions (role ∩ token scopes).
    pub permissions: Vec<Permission>,
    pub via: AuthVia,
    pub mfa_enabled: bool,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    audit_slot: Option<AuditSlot>,
}

impl AuthContext {
    pub fn has(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }

    /// `Err(403)` unless the caller has `p`.
    pub fn require(&self, p: Permission) -> Result<(), ApiError> {
        if self.has(p) { Ok(()) } else { Err(forbidden(p)) }
    }

    pub fn session_id(&self) -> Option<Uuid> {
        match &self.via {
            AuthVia::Session { session_id, .. } => Some(*session_id),
            AuthVia::ApiToken { .. } => None,
        }
    }

    pub fn is_session(&self) -> bool {
        matches!(self.via, AuthVia::Session { .. })
    }

    /// `Err(403 session_required)` for API-token callers (account security
    /// operations need an interactive session).
    pub fn require_session(&self) -> Result<(), ApiError> {
        if self.is_session() {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "session_required",
                "this operation requires an interactive session, not an API token",
            ))
        }
    }

    /// `Err(403 session_required)` for API tokens, `Err(403 reauth_required)`
    /// for a session whose user has not recently proven who they are (login or
    /// `POST /auth/confirm`): neither a leaked token nor an unlocked screen may
    /// change accounts or create credentials.
    pub fn require_confirmed(&self) -> Result<(), ApiError> {
        self.require_session()?;
        match &self.via {
            AuthVia::Session { confirmed_until: Some(_), .. } => Ok(()),
            _ => Err(ApiError::new(StatusCode::FORBIDDEN, "reauth_required", "confirm that it is you first (POST /api/v1/auth/confirm)")
                .with_details(json!({ "code_required": self.mfa_enabled }))),
        }
    }

    /// Start an audit entry attributed to this caller (actor, IP filled in)
    /// and mark the request as audited, so the generic audit middleware does
    /// not add a second record.
    pub fn audit(&self, action: impl Into<String>) -> AuditEntry {
        self.mark_audited();
        let (t, id) = match &self.via {
            AuthVia::Session { .. } => (ActorType::User, self.user_id.to_string()),
            AuthVia::ApiToken { token_id } => (ActorType::ApiToken, format!("{}:{}", self.user_id, token_id)),
        };
        AuditEntry::new(action).actor(t, Some(id), self.username.clone()).ip(self.ip.clone())
    }

    /// Mark the current request as explicitly audited.
    pub fn mark_audited(&self) {
        if let Some(s) = &self.audit_slot
            && let Ok(mut g) = s.0.lock()
        {
            g.audited = true;
        }
    }
}

fn forbidden(p: Permission) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "forbidden", format!("missing permission {}", p.as_str()))
        .with_details(json!({ "required": p.as_str() }))
}

/// Per-request slot shared between the audit middleware and the extractor.
#[derive(Clone, Default, Debug)]
pub struct AuditSlot(pub Arc<Mutex<AuditSlotInner>>);

#[derive(Default, Debug)]
pub struct AuditSlotInner {
    pub ctx: Option<AuthContext>,
    pub audited: bool,
}

/// Response extension: "this response has been audited by its handler".
#[derive(Clone, Copy, Debug)]
pub struct Audited;

/// Read a cookie value from request headers.
pub fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            if kv.next() == Some(name)
                && let Some(val) = kv.next()
            {
                let val = val.trim().trim_matches('"');
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn header_str(parts: &Parts, name: &str) -> Option<String> {
    parts.headers.get(name).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(512).collect())
}

fn full_path(parts: &Parts) -> String {
    parts.extensions.get::<OriginalUri>().map(|u| u.0.path().to_string()).unwrap_or_else(|| parts.uri.path().to_string())
}

/// Paths a restricted session (password change / MFA enrollment pending) may use.
fn allowed_when_restricted(path: &str, mfa_enrollment: bool) -> bool {
    let p = path.trim_end_matches('/');
    // Setting a first password and adding another factor need a recent
    // confirmation, so that must be possible in every restricted state.
    let base = [
        "/api/v1/auth/me",
        "/api/v1/auth/logout",
        "/api/v1/auth/password",
        "/api/v1/auth/confirm",
        "/api/v1/auth/confirm/passkey/options",
        "/api/v1/auth/oidc/confirm/start",
    ];
    if base.contains(&p) {
        return true;
    }
    let enrollment =
        ["/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable", "/api/v1/auth/passkeys", "/api/v1/auth/passkeys/register/options"];
    mfa_enrollment && enrollment.contains(&p)
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if let Some(ctx) = parts.extensions.get::<AuthContext>() {
            return Ok(ctx.clone());
        }
        let ip = parts.extensions.get::<ClientIp>().map(|c| c.0.to_string());
        let user_agent = header_str(parts, "user-agent");
        let slot = parts.extensions.get::<AuditSlot>().cloned();

        let auth_header = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string);
        let mut ctx = if let Some(h) = auth_header {
            let token = h
                .strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
                .ok_or_else(|| ApiError::unauthenticated("unsupported Authorization scheme (use Bearer)"))?
                .trim();
            let t = tokens::authenticate(state, token)
                .await?
                .ok_or_else(|| ApiError::unauthenticated("invalid, expired or revoked API token"))?;
            // A token is no way around what its owner has to do first.
            if t.must_change_password {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "password_change_required",
                    "the owner of this API token must change the password first",
                ));
            }
            if t.role == Role::Admin && !t.mfa_enabled && state.settings.get_bool("security.require_mfa_for_admins") {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "mfa_enrollment_required",
                    "the owner of this API token is an administrator and must enable MFA first",
                ));
            }
            AuthContext {
                user_id: t.user_id,
                username: t.username,
                role: t.role,
                permissions: t.permissions,
                via: AuthVia::ApiToken { token_id: t.token_id },
                mfa_enabled: t.mfa_enabled,
                ip: ip.clone(),
                user_agent: user_agent.clone(),
                audit_slot: None,
            }
        } else if let Some(cookie) = cookie_value(&parts.headers, SESSION_COOKIE) {
            let s = session::authenticate(state, &cookie)
                .await?
                .ok_or_else(|| ApiError::unauthenticated("not logged in or session expired"))?;
            if !s.mfa_verified {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "mfa_required",
                    "complete MFA verification first (POST /api/v1/auth/mfa/verify)",
                ));
            }
            if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
                let sent = header_str(parts, CSRF_HEADER).unwrap_or_default();
                if !crate::crypto::constant_time_eq(sent.as_bytes(), s.csrf_token.as_bytes()) {
                    return Err(ApiError::new(StatusCode::FORBIDDEN, "csrf_failed", "missing or invalid X-CSRF-Token header"));
                }
            }
            if s.must_change_password && !allowed_when_restricted(&full_path(parts), false) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "password_change_required",
                    "change your password first (POST /api/v1/auth/password)",
                ));
            }
            if s.role == Role::Admin
                && !s.mfa_enabled
                && !s.provider_mfa
                && state.settings.get_bool("security.require_mfa_for_admins")
                && !allowed_when_restricted(&full_path(parts), true)
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "mfa_enrollment_required",
                    "administrators must set up a second factor first: an authenticator app (POST /api/v1/auth/mfa/setup, then /auth/mfa/enable) or a passkey",
                ));
            }
            AuthContext {
                user_id: s.user_id,
                username: s.username,
                role: s.role,
                permissions: s.role.permissions().to_vec(),
                via: AuthVia::Session {
                    session_id: s.session_id,
                    csrf_token: s.csrf_token,
                    confirmed_until: s.confirmed_until,
                    provider_mfa: s.provider_mfa,
                },
                mfa_enabled: s.mfa_enabled,
                ip: ip.clone(),
                user_agent: user_agent.clone(),
                audit_slot: None,
            }
        } else {
            return Err(ApiError::unauthenticated("authentication required"));
        };
        ctx.audit_slot = slot.clone();
        if let Some(s) = slot
            && let Ok(mut g) = s.0.lock()
        {
            g.ctx = Some(ctx.clone());
        }
        parts.extensions.insert(ctx.clone());
        Ok(ctx)
    }
}

/// Compile-time permission markers for [`Authorized`].
pub mod perm {
    use ilios_core::Permission;

    /// Associates a marker type with a [`Permission`].
    pub trait PermissionMarker: Send + Sync + 'static {
        const PERMISSION: Permission;
    }

    macro_rules! markers {
        ($($name:ident),+ $(,)?) => {
            $(
                #[doc = concat!("Marker for `Permission::", stringify!($name), "`.")]
                #[derive(Debug, Clone, Copy)]
                pub struct $name;
                impl PermissionMarker for $name {
                    const PERMISSION: Permission = Permission::$name;
                }
            )+
        };
    }

    markers!(
        DashboardRead,
        SystemsRead,
        SystemsWrite,
        AgentsRead,
        AgentsWrite,
        AgentsEnroll,
        UpdatesManage,
        EventsRead,
        IncidentsRead,
        IncidentsWrite,
        RulesRead,
        RulesWrite,
        AiRead,
        AiWrite,
        AiAnalyze,
        AiEgress,
        IntegrationsRead,
        IntegrationsWrite,
        ModulesRead,
        ModulesWrite,
        ReportsRead,
        ReportsWrite,
        RemediationRead,
        RemediationPropose,
        RemediationApprove,
        AuditRead,
        UsersManage,
        SettingsRead,
        SettingsWrite,
        PkiManage,
    );
}

/// Permission guard: authenticates (like [`AuthContext`]) and requires
/// `P::PERMISSION`, else 403 `forbidden` with `details.required`.
pub struct Authorized<P: perm::PermissionMarker> {
    pub ctx: AuthContext,
    _p: PhantomData<P>,
}

impl<P: perm::PermissionMarker> Deref for Authorized<P> {
    type Target = AuthContext;
    fn deref(&self) -> &AuthContext {
        &self.ctx
    }
}

impl<P: perm::PermissionMarker> FromRequestParts<AppState> for Authorized<P> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ctx = AuthContext::from_request_parts(parts, state).await?;
        ctx.require(P::PERMISSION)?;
        Ok(Authorized { ctx, _p: PhantomData })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; ilios_session=tok123; b=2"));
        assert_eq!(cookie_value(&h, "ilios_session").as_deref(), Some("tok123"));
        assert_eq!(cookie_value(&h, "missing"), None);
    }

    #[test]
    fn restricted_paths() {
        assert!(allowed_when_restricted("/api/v1/auth/password", false));
        assert!(!allowed_when_restricted("/api/v1/auth/mfa/setup", false));
        assert!(
            allowed_when_restricted("/api/v1/auth/confirm", false) && allowed_when_restricted("/api/v1/auth/oidc/confirm/start", false)
        );
        assert!(allowed_when_restricted("/api/v1/auth/mfa/setup", true));
        assert!(allowed_when_restricted("/api/v1/auth/passkeys", true) && !allowed_when_restricted("/api/v1/auth/passkeys", false));
        assert!(!allowed_when_restricted("/api/v1/users", true));
    }
}
