//! Login through an OpenID Connect provider (`/auth/oidc/…`): configuration,
//! the start of a trip to the provider and the way back.

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use chrono::Utc;
use ilios_core::Role;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::auth::{client_ip, strict_limit, user_agent};
use super::common::bounded;
use super::users::{USER_COLUMNS, UserRow, other_active_admins, validate_email, validate_username};
use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::alerts::{self, SelfAlert};
use crate::auth::clientip::ClientIp;
use crate::auth::oidc::token::{CLOCK_SKEW_SECS, Claims};
use crate::auth::oidc::{self, AutoCreate, FLOW_SECS, Flow, FlowKind, Provider, RoleRule, SsoError};
use crate::auth::password::NO_PASSWORD;
use crate::auth::session::{self, CONFIRM_MINUTES};
use crate::auth::{AuthContext, Authorized, cookie_value, perm, tokens};
use crate::crypto::sha256_hex;
use crate::error::{ApiError, ApiResult, Json, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/provider", get(get_provider).put(put_provider).delete(delete_provider))
        .route("/auth/oidc/provider/test", post(test_provider))
        .route("/auth/oidc/login/start", post(login_start))
        .route("/auth/oidc/link/start", post(link_start))
        .route("/auth/oidc/confirm/start", post(confirm_start))
        .route("/auth/oidc/link", axum::routing::delete(unlink))
        .route("/auth/oidc/callback", get(callback))
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const DEFAULT_SCOPES: &str = "openid profile email";

fn provider_json(st: &AppState, p: Option<&Provider>, linked: i64) -> Value {
    let redirect = oidc::redirect_uri(st);
    let mut v = match p {
        None => json!({ "configured": false }),
        Some(p) => json!({
            "configured": true, "enabled": p.enabled, "name": p.name, "issuer": p.issuer, "client_id": p.client_id,
            "has_client_secret": p.client_secret.is_some(), "ca_pem": p.ca_pem, "scopes": p.scopes, "groups_claim": p.groups_claim,
            "role_mapping": p.role_mapping, "auto_create": p.auto_create, "trusted_mfa": p.trusted_mfa,
            "password_for_linked": p.password_for_linked,
        }),
    };
    v["linked_users"] = json!(linked);
    v["redirect_uri"] = json!(redirect.as_ref().ok());
    v["redirect_uri_problem"] = json!(redirect.err());
    v
}

async fn linked_users(st: &AppState) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM oidc_identities i JOIN oidc_provider p ON p.issuer = i.issuer").fetch_one(&st.db).await
}

async fn get_provider(_auth: Authorized<perm::UsersManage>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(provider_json(&st, oidc::load(&st).await?.as_ref(), linked_users(&st).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBody {
    enabled: bool,
    name: String,
    issuer: String,
    client_id: String,
    /// Absent = keep the stored one, empty = none.
    client_secret: Option<String>,
    #[serde(default)]
    ca_pem: Option<String>,
    scopes: Option<String>,
    groups_claim: Option<String>,
    #[serde(default)]
    role_mapping: Vec<RoleRule>,
    #[serde(default)]
    auto_create: AutoCreate,
    #[serde(default)]
    trusted_mfa: Vec<String>,
    password_for_linked: Option<bool>,
}

fn required(field: &str, s: &str, max: usize) -> ApiResult<String> {
    let s = bounded(field, s, max)?;
    if s.is_empty() || s.contains(['\n', '\t']) {
        return Err(ApiError::validation(field, format!("{field} must not be empty")));
    }
    Ok(s)
}

async fn put_provider(
    auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    Json(b): Json<ProviderBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    let before = oidc::load(&st).await?;
    let issuer = required("issuer", &b.issuer, 512)?;
    let url = oidc::checked_url("issuer", &issuer).map_err(|e| ApiError::validation("issuer", e))?;
    if url.query().is_some() {
        return Err(ApiError::validation("issuer", "the issuer is an address without a query"));
    }
    let secret = match b.client_secret.as_deref().map(str::trim) {
        Some("") => None,
        Some(s) => Some(required("client_secret", s, 1024)?),
        // the stored secret goes only to the provider it was entered for
        None => match &before {
            Some(p) if p.client_secret.is_some() && p.issuer != issuer => {
                return Err(ApiError::validation("client_secret", "enter the client secret again after changing the issuer"));
            }
            Some(p) => p.client_secret.as_ref().map(|s| s.to_string()),
            None => None,
        },
    };
    let scopes = required("scopes", b.scopes.as_deref().unwrap_or(DEFAULT_SCOPES), 512)?;
    if !scopes.split_whitespace().any(|s| s == "openid") {
        return Err(ApiError::validation("scopes", "the scopes must contain openid"));
    }
    if b.role_mapping.len() > 100 || b.trusted_mfa.len() > 20 {
        return Err(ApiError::validation("role_mapping", "too many entries"));
    }
    let role_mapping = b
        .role_mapping
        .iter()
        .map(|r| Ok(RoleRule { group: required("role_mapping", &r.group, 256)?, role: r.role }))
        .collect::<ApiResult<Vec<_>>>()?;
    if b.auto_create == AutoCreate::Mapped && role_mapping.is_empty() {
        return Err(ApiError::validation("role_mapping", "enter at least one group, or nobody can get an account"));
    }
    let trusted_mfa = b.trusted_mfa.iter().map(|t| required("trusted_mfa", t, 256)).collect::<ApiResult<Vec<_>>>()?;
    let ca_pem = b.ca_pem.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if ca_pem.as_ref().is_some_and(|c| c.len() > 64 * 1024) {
        return Err(ApiError::validation("ca_pem", "too long"));
    }
    let p = Provider {
        enabled: b.enabled,
        name: required("name", &b.name, 64)?,
        client_id: required("client_id", &b.client_id, 256)?,
        client_secret: secret.map(Into::into),
        ca_pem,
        scopes,
        groups_claim: required("groups_claim", b.groups_claim.as_deref().unwrap_or("groups"), 256)?,
        role_mapping,
        auto_create: b.auto_create,
        trusted_mfa,
        password_for_linked: b.password_for_linked.unwrap_or(true),
        issuer,
    };
    if p.enabled {
        // a typing error is found here and not by the first user
        oidc::redirect_uri(&st).map_err(|e| ApiError::validation("enabled", e))?;
        oidc::probe(&p.issuer, p.ca_pem.as_deref()).await.map_err(|e| ApiError::validation("issuer", e.detail))?;
    }
    let sealed = p.client_secret.as_ref().map(|s| oidc::seal_secret(&st, &p.issuer, s)).transpose()?;
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "INSERT INTO oidc_provider (id, enabled, name, issuer, client_id, client_secret_enc, ca_pem, scopes, groups_claim, role_mapping,
                                    auto_create, trusted_mfa, password_for_linked, updated_at)
         VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now())
         ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, name = EXCLUDED.name, issuer = EXCLUDED.issuer,
                client_id = EXCLUDED.client_id, client_secret_enc = EXCLUDED.client_secret_enc, ca_pem = EXCLUDED.ca_pem,
                scopes = EXCLUDED.scopes, groups_claim = EXCLUDED.groups_claim, role_mapping = EXCLUDED.role_mapping,
                auto_create = EXCLUDED.auto_create, trusted_mfa = EXCLUDED.trusted_mfa,
                password_for_linked = EXCLUDED.password_for_linked, updated_at = now()",
    )
    .bind(p.enabled)
    .bind(&p.name)
    .bind(&p.issuer)
    .bind(&p.client_id)
    .bind(sealed)
    .bind(&p.ca_pem)
    .bind(&p.scopes)
    .bind(&p.groups_claim)
    .bind(serde_json::to_value(&p.role_mapping).map_err(ApiError::internal)?)
    .bind(p.auto_create.as_str())
    .bind(&p.trusted_mfa)
    .bind(p.password_for_linked)
    .execute(&mut *tx)
    .await?;
    let details = json!({
        "enabled": p.enabled, "issuer": p.issuer, "client_id": p.client_id, "auto_create": p.auto_create, "role_mapping": p.role_mapping,
        "trusted_mfa": p.trusted_mfa, "password_for_linked": p.password_for_linked, "client_secret_changed": b.client_secret.is_some(),
        "issuer_before": before.map(|x| x.issuer),
    });
    audit::append(&mut tx, &auth.audit("sso.provider_update").target("oidc_provider", 1).details(details)).await?;
    tx.commit().await?;
    Ok(axum::Json(provider_json(&st, Some(&p), linked_users(&st).await?)))
}

async fn delete_provider(auth: Authorized<perm::UsersManage>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    auth.require_confirmed()?;
    let mut tx = st.db.begin().await?;
    // the links stay: they work again when the same provider is entered again
    if sqlx::query("DELETE FROM oidc_provider").execute(&mut *tx).await?.rows_affected() == 0 {
        return Err(ApiError::not_found("provider"));
    }
    audit::append(&mut tx, &auth.audit("sso.provider_delete").target("oidc_provider", 1)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestBody {
    issuer: String,
    ca_pem: Option<String>,
}

/// Read the provider's description and keys, as the settings page is filled in.
async fn test_provider(
    auth: Authorized<perm::UsersManage>,
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    Json(b): Json<TestBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    strict_limit(&st, &ip)?;
    let r = oidc::probe(b.issuer.trim(), b.ca_pem.as_deref()).await;
    let body = match &r {
        Ok(keys) => json!({ "ok": true, "keys": keys }),
        Err(e) => json!({ "ok": false, "problem": e.detail }),
    };
    audit::record(&st.db, &auth.audit("sso.provider_test").details(json!({ "issuer": b.issuer, "ok": r.is_ok() }))).await?;
    Ok(axum::Json(body))
}

// ---------------------------------------------------------------------------
// To the provider
// ---------------------------------------------------------------------------

/// Name of the cookie that keeps the trip. It must come along when the
/// provider sends the browser back, so it is `Lax`, unlike the session.
/// `__Host-` keeps other hosts of the domain from planting one.
fn flow_cookie(st: &AppState) -> &'static str {
    if st.http_tls { "__Host-ilios_oidc" } else { "ilios_oidc" }
}

fn flow_cookie_header(st: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if st.http_tls { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}", flow_cookie(st)))
        .unwrap_or_else(|_| HeaderValue::from_static(""))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct StartBody {
    /// Page of the web interface to show afterwards.
    return_to: Option<String>,
}

/// A path of this web interface, never another site.
fn local_path(p: Option<String>, default: &str) -> ApiResult<String> {
    let Some(p) = p else { return Ok(default.into()) };
    let ok = p.len() <= 512
        && p.starts_with('/')
        && !p.starts_with("//")
        && !p.starts_with("/api")
        && p.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#' | b'"' | b'<' | b'>'));
    if ok { Ok(p) } else { Err(ApiError::validation("return_to", "return_to must be a path of the web interface")) }
}

async fn start(st: &AppState, kind: FlowKind, session: Option<Uuid>, return_to: String) -> ApiResult<Response> {
    let p = oidc::enabled(st).await.map_err(|e| start_error(&e))?;
    let (url, flow) = oidc::begin(st, &p, kind, session, return_to).await.map_err(|e| start_error(&e))?;
    let mut r = axum::Json(json!({ "redirect_url": url })).into_response();
    r.headers_mut().append(header::SET_COOKIE, flow_cookie_header(st, &flow.seal(st)?, FLOW_SECS));
    r.extensions_mut().insert(crate::auth::Audited); // nothing has happened yet
    Ok(r)
}

fn start_error(e: &SsoError) -> ApiError {
    tracing::warn!("single sign-on: {}", e.detail);
    match e.code {
        "sso_off" => ApiError::conflict("sso_off", "login through a provider is not set up"),
        _ => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sso_unavailable",
            "the login provider does not answer; try again later or use your password",
        ),
    }
}

async fn login_start(State(st): State<AppState>, ip: Option<Extension<ClientIp>>, Json(b): Json<StartBody>) -> ApiResult<Response> {
    strict_limit(&st, &ip)?;
    start(&st, FlowKind::Login, None, local_path(b.return_to, "/")?).await
}

async fn link_start(ctx: AuthContext, State(st): State<AppState>, Json(b): Json<StartBody>) -> ApiResult<Response> {
    ctx.require_confirmed()?;
    start(&st, FlowKind::Link, ctx.session_id(), local_path(b.return_to, "/profile")?).await
}

async fn confirm_start(ctx: AuthContext, State(st): State<AppState>, Json(b): Json<StartBody>) -> ApiResult<Response> {
    ctx.require_session()?;
    let linked: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE user_id = $1)").bind(ctx.user_id).fetch_one(&st.db).await?;
    if !linked {
        return Err(ApiError::conflict("sso_not_linked", "your account is not linked with the login provider"));
    }
    start(&st, FlowKind::Confirm, ctx.session_id(), local_path(b.return_to, "/profile")?).await
}

async fn unlink(ctx: AuthContext, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    ctx.require_confirmed()?;
    let mut tx = st.db.begin().await?;
    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1 FOR UPDATE").bind(ctx.user_id).fetch_one(&mut *tx).await?;
    // The provider decides about this account: with a password of its own it
    // could get around that.
    let bound: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_identities i LEFT JOIN oidc_provider p ON p.issuer = i.issuer AND p.enabled
                        WHERE i.user_id = $1 AND (i.role_from_provider OR i.access_lost_at IS NOT NULL
                              OR ($2 AND NOT coalesce(p.password_for_linked, true))))",
    )
    .bind(ctx.user_id)
    .bind(ctx.role != Role::Admin)
    .fetch_one(&mut *tx)
    .await?;
    if bound {
        return Err(ApiError::conflict(
            "managed_by_provider",
            "the login provider manages this account; only an administrator can change that",
        ));
    }
    if hash == NO_PASSWORD {
        return Err(ApiError::conflict("password_required", "set a password first, or you could not log in any more"));
    }
    if sqlx::query("DELETE FROM oidc_identities WHERE user_id = $1").bind(ctx.user_id).execute(&mut *tx).await?.rows_affected() == 0 {
        return Err(ApiError::not_found("link"));
    }
    audit::append(&mut tx, &ctx.audit("auth.sso_unlink").target("user", ctx.user_id)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Back from the provider
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

/// `path` with `name=value` added; both come from this file.
fn see_other(st: &AppState, path: &str, name: &str, value: &str) -> Response {
    let sep = if path.contains('?') { '&' } else { '?' };
    let location = HeaderValue::from_str(&format!("{path}{sep}{name}={value}")).unwrap_or_else(|_| HeaderValue::from_static("/login"));
    let mut r = (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    r.headers_mut().append(header::SET_COOKIE, flow_cookie_header(st, "", 0));
    r
}

/// The request comes from another site, so the session cookie is not sent
/// with it. The answer is always a redirect into the web interface, which
/// also removes the code from the address bar.
async fn callback(
    State(st): State<AppState>,
    ip: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let ip_s = client_ip(&ip);
    if strict_limit(&st, &ip).is_err() {
        return see_other(&st, "/login", "sso_error", "rate_limited");
    }
    let flow = cookie_value(&headers, flow_cookie(&st)).and_then(|c| Flow::open(&st, &c));
    let Some(flow) = flow else {
        return see_other(&st, "/login", "sso_error", "sso_expired");
    };
    let back = if flow.kind == FlowKind::Login { "/login" } else { flow.return_to.as_str() };
    match arrive(&st, &flow, q, ip_s.clone(), user_agent(&headers)).await {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(code = e.code, "single sign-on refused: {}", e.detail);
            let action = match flow.kind {
                FlowKind::Login => "auth.sso_login",
                FlowKind::Link => "auth.sso_link",
                FlowKind::Confirm => "auth.confirm",
            };
            let entry = AuditEntry::new(action)
                .actor(ActorType::User, None, "")
                .outcome(Outcome::Failure)
                .ip(ip_s)
                .details(json!({ "method": "sso", "code": e.code, "reason": e.detail }));
            audit::record_best_effort(&st.db, &entry).await;
            see_other(&st, back, "sso_error", e.code)
        }
    }
}

async fn arrive(st: &AppState, flow: &Flow, q: CallbackQuery, ip: Option<String>, ua: Option<String>) -> Result<Response, SsoError> {
    if !q.state.as_deref().is_some_and(|s| flow.state_matches(s)) {
        return Err(SsoError::new("sso_failed", "the answer belongs to another login"));
    }
    let p = oidc::enabled(st).await?;
    if q.iss.as_deref().is_some_and(|i| i != p.issuer) {
        return Err(SsoError::new("sso_failed", "the answer comes from another provider"));
    }
    if let Some(e) = q.error.as_deref() {
        let code = if e == "access_denied" { "sso_denied" } else { "sso_failed" };
        return Err(SsoError::new(code, format!("the provider refused: {}", oidc::error_name(e))));
    }
    let code = q.code.filter(|c| !c.is_empty()).ok_or_else(|| SsoError::new("sso_failed", "the answer contains no code"))?;
    let claims = oidc::finish(st, &p, flow, &code).await?;
    match flow.kind {
        FlowKind::Login => login(st, &p, flow, &claims, ip, ua).await,
        FlowKind::Link => link(st, &p, flow, &claims, ip).await,
        FlowKind::Confirm => confirm(st, &p, flow, &claims, ip).await,
    }
}

/// Name shown for the account at the provider.
fn label(c: &Claims) -> String {
    let l = c.text("preferred_username").or(c.text("email")).or(c.text("name")).unwrap_or(&c.subject);
    l.chars().filter(|c| !c.is_control()).take(128).collect()
}

async fn login(
    st: &AppState,
    p: &Provider,
    flow: &Flow,
    claims: &Claims,
    ip: Option<String>,
    ua: Option<String>,
) -> Result<Response, SsoError> {
    let internal = |e: ApiError| SsoError::new("sso_failed", e.to_string());
    let mut tx = st.db.begin().await?;
    // two first logins of the same person at once must not make two accounts
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 60))")
        .bind(format!("{}\n{}", p.issuer, claims.subject))
        .execute(&mut *tx)
        .await?;
    let found: Option<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT user_id, role_from_provider, access_lost_at IS NOT NULL FROM oidc_identities WHERE issuer = $1 AND subject = $2",
    )
    .bind(&p.issuer)
    .bind(&claims.subject)
    .fetch_optional(&mut *tx)
    .await?;
    let created = found.is_none();
    let mut promoted = false;
    let user_id = match found {
        Some((id, follows, lost)) => {
            if (follows || lost) && !p.role_mapping.is_empty() {
                if p.role_for(claims).is_none() {
                    access_lost(&mut tx, id).await?;
                    tx.commit().await?;
                    return Err(SsoError::new("sso_not_allowed", "no group of the role mapping contains this person any more"));
                }
                if follows {
                    promoted = follow_role(&mut tx, p, id, claims).await?;
                }
            }
            id
        }
        None => {
            let (id, role) = create_account(&mut tx, p, claims).await?;
            promoted = role == Role::Admin;
            id
        }
    };
    let user: UserRow = sqlx::query_as(sqlf!("SELECT {USER_COLUMNS} FROM users WHERE id = $1")).bind(user_id).fetch_one(&mut *tx).await?;
    if user.disabled {
        return Err(SsoError::new("account_disabled", format!("the account {} is disabled", user.username)));
    }
    sqlx::query("UPDATE oidc_identities SET last_login_at = now(), label = $2, access_lost_at = NULL WHERE user_id = $1")
        .bind(user_id)
        .bind(label(claims))
        .execute(&mut *tx)
        .await?;
    let provider_mfa = p.mfa_done(claims);
    let pending = user.mfa_enabled && !provider_mfa;
    let s = session::create(&mut tx, st, user_id, !pending, ip.as_deref(), ua.as_deref()).await?;
    // The provider may let somebody in who typed the password yesterday: only a
    // fresh login there counts as a confirmation here. A pending session hands
    // the limit on to the one after the second factor.
    sqlx::query(
        "UPDATE sessions SET provider_mfa = $2,
                confirmed_until = CASE WHEN $3::bigint IS NULL THEN NULL
                    ELSE LEAST(confirmed_until, to_timestamp($3::bigint) + make_interval(mins => $4)) END
         WHERE id = $1",
    )
    .bind(s.id)
    .bind(provider_mfa)
    .bind(claims.auth_time)
    .bind(CONFIRM_MINUTES)
    .execute(&mut *tx)
    .await?;
    if !pending {
        sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
    }
    audit::append(
        &mut tx,
        &AuditEntry::new("auth.login")
            .actor(ActorType::User, Some(user_id.to_string()), user.username.clone())
            .target("session", s.id)
            .ip(ip)
            .details(json!({ "method": "sso", "mfa_pending": pending, "mfa_by_provider": provider_mfa, "account_created": created })),
    )
    .await
    .map_err(|e| internal(e.into()))?;
    tx.commit().await?;
    if promoted {
        alerts::raise(st, SelfAlert::NewAdmin { username: user.username, by: format!("the role mapping of {}", p.name) });
    }
    let mut r = if pending { see_other(st, "/login", "sso", "second_factor") } else { see_other(st, &flow.return_to, "sso", "ok") };
    r.headers_mut().append(header::SET_COOKIE, session::cookie(&s.token, s.expires_at, st.http_tls));
    Ok(r)
}

/// The groups of an account made by the provider give it no role any more:
/// end its sessions and tokens, and refuse every login until they do again.
/// The last active administrator is only refused this login.
async fn access_lost(conn: &mut PgConnection, user_id: Uuid) -> Result<(), SsoError> {
    let (username, role, disabled): (String, String, bool) =
        sqlx::query_as("SELECT username, role, disabled FROM users WHERE id = $1 FOR UPDATE").bind(user_id).fetch_one(&mut *conn).await?;
    if role == "admin" && !disabled && other_active_admins(conn, user_id).await? == 0 {
        tracing::warn!("{username} keeps its access: it is the last active administrator");
        return Ok(());
    }
    let new = sqlx::query("UPDATE oidc_identities SET access_lost_at = now() WHERE user_id = $1 AND access_lost_at IS NULL")
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected()
        > 0;
    let sessions = session::revoke_all(&mut *conn, user_id, None).await?;
    let tokens = tokens::revoke_all(&mut *conn, user_id, &[]).await?;
    if new {
        audit::append(
            conn,
            &AuditEntry::new("user.access_lost")
                .actor(ActorType::System, None, "sso")
                .target("user", user_id)
                .details(json!({ "username": username, "sessions_revoked": sessions, "tokens_revoked": tokens })),
        )
        .await
        .map_err(|e| SsoError::new("sso_failed", e.to_string()))?;
    }
    Ok(())
}

/// Give an account made by the provider the role its groups have now.
/// Returns whether it became an administrator.
async fn follow_role(conn: &mut PgConnection, p: &Provider, user_id: Uuid, claims: &Claims) -> Result<bool, SsoError> {
    let role =
        p.role_for(claims).ok_or_else(|| SsoError::new("sso_not_allowed", "no group of the role mapping contains this person any more"))?;
    let (username, current): (String, String) =
        sqlx::query_as("SELECT username, role FROM users WHERE id = $1 FOR UPDATE").bind(user_id).fetch_one(&mut *conn).await?;
    if current == role.as_str() {
        return Ok(false);
    }
    if current == "admin" && other_active_admins(conn, user_id).await? == 0 {
        tracing::warn!("{username} keeps the administrator role: it is the last active administrator");
        return Ok(false);
    }
    sqlx::query("UPDATE users SET role = $2, updated_at = now() WHERE id = $1")
        .bind(user_id)
        .bind(role.as_str())
        .execute(&mut *conn)
        .await?;
    audit::append(
        conn,
        &AuditEntry::new("user.update")
            .actor(ActorType::System, None, "sso")
            .target("user", user_id)
            .details(json!({ "role": { "from": current, "to": role.as_str() } })),
    )
    .await
    .map_err(|e| SsoError::new("sso_failed", e.to_string()))?;
    Ok(role == Role::Admin)
}

/// Characters of a user name; an address loses nothing.
fn username_from(claims: &Claims) -> String {
    let raw = claims.text("preferred_username").or(claims.text("email")).unwrap_or("");
    let clean: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')).take(56).collect();
    validate_username(&clean).unwrap_or_else(|_| format!("sso-{}", &sha256_hex(claims.subject.as_bytes())[..8]))
}

async fn create_account(conn: &mut PgConnection, p: &Provider, claims: &Claims) -> Result<(Uuid, Role), SsoError> {
    if p.auto_create == AutoCreate::Off {
        return Err(SsoError::new(
            "sso_not_allowed",
            "no ILIOS account is linked with this person, and accounts are not created automatically",
        ));
    }
    let role = p.role_for(claims).ok_or_else(|| SsoError::new("sso_not_allowed", "no group of the role mapping contains this person"))?;
    let base = username_from(claims);
    // Never the existing account of that name: names can be chosen at many providers.
    let suffix = format!("-{}", &sha256_hex(claims.subject.as_bytes())[..6]);
    let id = Uuid::now_v7();
    let mut username = None;
    for candidate in [base.clone(), format!("{base}{suffix}")] {
        let done = sqlx::query(
            "INSERT INTO users (id, username, email, display_name, password_hash, role) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(&candidate)
        .bind(claims.text("email").and_then(|e| validate_email(e).ok().flatten()))
        .bind(claims.text("name").and_then(|n| bounded("name", n, 128).ok()).unwrap_or_default())
        .bind(NO_PASSWORD)
        .bind(role.as_str())
        .execute(&mut *conn)
        .await?;
        if done.rows_affected() == 1 {
            username = Some(candidate);
            break;
        }
    }
    let username = username.ok_or_else(|| SsoError::new("sso_failed", format!("the user name {base} is taken")))?;
    sqlx::query("INSERT INTO oidc_identities (user_id, issuer, subject, label, role_from_provider) VALUES ($1, $2, $3, $4, true)")
        .bind(id)
        .bind(&p.issuer)
        .bind(&claims.subject)
        .bind(label(claims))
        .execute(&mut *conn)
        .await?;
    audit::append(
        conn,
        &AuditEntry::new("user.create")
            .actor(ActorType::System, None, "sso")
            .target("user", id)
            .details(json!({ "username": username, "role": role.as_str(), "by": "sso" })),
    )
    .await
    .map_err(|e| SsoError::new("sso_failed", e.to_string()))?;
    Ok((id, role))
}

/// The user whose still valid session started the trip.
async fn traveller(conn: &mut PgConnection, flow: &Flow) -> Result<(Uuid, UserRow), SsoError> {
    let sid = flow.session.ok_or_else(|| SsoError::new("sso_failed", "no session"))?;
    let user: Option<UserRow> = sqlx::query_as(sqlf!(
        "SELECT {USER_COLUMNS} FROM users WHERE NOT disabled AND id =
            (SELECT user_id FROM sessions WHERE id = $1 AND revoked_at IS NULL AND mfa_verified AND expires_at > now())"
    ))
    .bind(sid)
    .fetch_optional(conn)
    .await?;
    user.map(|u| (sid, u)).ok_or_else(|| SsoError::new("sso_expired", "the session ended meanwhile"))
}

fn traveller_audit(action: &str, u: &UserRow, ip: Option<String>) -> AuditEntry {
    AuditEntry::new(action).actor(ActorType::User, Some(u.id.to_string()), u.username.clone()).ip(ip)
}

async fn link(st: &AppState, p: &Provider, flow: &Flow, claims: &Claims, ip: Option<String>) -> Result<Response, SsoError> {
    let mut tx = st.db.begin().await?;
    let (_, user) = traveller(&mut tx, flow).await?;
    let done = sqlx::query(
        "INSERT INTO oidc_identities (user_id, issuer, subject, label) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(user.id)
    .bind(&p.issuer)
    .bind(&claims.subject)
    .bind(label(claims))
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        return Err(SsoError::new("sso_already_linked", format!("{} or the account at the provider is linked already", user.username)));
    }
    audit::append(
        &mut tx,
        &traveller_audit("auth.sso_link", &user, ip).target("user", user.id).details(json!({ "account": label(claims) })),
    )
    .await
    .map_err(|e| SsoError::new("sso_failed", e.to_string()))?;
    tx.commit().await?;
    Ok(see_other(st, &flow.return_to, "sso", "linked"))
}

/// A fresh login at the provider stands in for the password.
async fn confirm(st: &AppState, p: &Provider, flow: &Flow, claims: &Claims, ip: Option<String>) -> Result<Response, SsoError> {
    let mut tx = st.db.begin().await?;
    let (sid, user) = traveller(&mut tx, flow).await?;
    let same: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE user_id = $1 AND issuer = $2 AND subject = $3)")
            .bind(user.id)
            .bind(&p.issuer)
            .bind(&claims.subject)
            .fetch_one(&mut *tx)
            .await?;
    if !same {
        return Err(SsoError::new("sso_wrong_account", format!("not the provider account linked with {}", user.username)));
    }
    let follows: bool =
        sqlx::query_scalar("SELECT role_from_provider FROM oidc_identities WHERE user_id = $1").bind(user.id).fetch_one(&mut *tx).await?;
    if follows && !p.role_mapping.is_empty() && p.role_for(claims).is_none() {
        access_lost(&mut tx, user.id).await?;
        tx.commit().await?;
        return Err(SsoError::new("sso_not_allowed", "no group of the role mapping contains this person any more"));
    }
    let now = Utc::now().timestamp();
    // `prompt=login` is a request; only `auth_time` proves that it was honoured
    if !claims.auth_time.is_some_and(|t| t >= flow.started - CLOCK_SKEW_SECS && t <= now + CLOCK_SKEW_SECS) {
        return Err(SsoError::new(
            "sso_not_fresh",
            "the provider did not ask for the password again, or does not say when it did (auth_time)",
        ));
    }
    let complete = !user.mfa_enabled || p.mfa_done(claims);
    if complete {
        session::confirm(&mut tx, sid).await?;
    } else {
        sqlx::query("UPDATE sessions SET sso_fresh_until = now() + make_interval(mins => $2) WHERE id = $1")
            .bind(sid)
            .bind(CONFIRM_MINUTES)
            .execute(&mut *tx)
            .await?;
    }
    let details = json!({ "method": "sso", "second_factor_pending": !complete });
    audit::append(&mut tx, &traveller_audit("auth.confirm", &user, ip).target("session", sid).details(details))
        .await
        .map_err(|e| SsoError::new("sso_failed", e.to_string()))?;
    tx.commit().await?;
    Ok(see_other(st, &flow.return_to, "sso", if complete { "confirmed" } else { "second_factor" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_of_the_web_interface() {
        let p = |s: &str| local_path(Some(s.into()), "/");
        assert_eq!(local_path(None, "/profile").unwrap(), "/profile");
        assert_eq!(p("/users?role=admin").unwrap(), "/users?role=admin");
        for bad in
            ["", "users", "//evil.example", "/\\evil.example", "https://evil.example", "/api/v1/auth/logout", "/a b", "/a\r\nX: y", "/a#b"]
        {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
