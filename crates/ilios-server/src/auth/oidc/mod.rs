//! OpenID Connect login (authorization code flow with PKCE) with one provider.
//!
//! What belongs to a login in progress (state, nonce, PKCE verifier) is sealed
//! into a cookie of the browser that started it: the server remembers nothing,
//! and an answer that arrives in another browser is refused. The routes are in
//! `api/sso.rs`.

pub mod token;

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use ilios_core::Role;
use ilios_notify::http::{Url, exchange};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::webauthn::b64;
use crate::crypto::{constant_time_eq, random_token, sha256};
use crate::error::ApiError;
use crate::notify_service::deep_link;
use crate::state::AppState;
use token::{Claims, Expected, Key, TokenError};

/// Path of the redirect URI below the public address.
pub const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";
/// How long the user may take at the provider.
pub const FLOW_SECS: i64 = 600;
/// The provider's description and keys are read again after this time.
const CACHE_FOR: Duration = Duration::from_secs(3600);
/// Not more often than this because of a token with an unknown key.
const REFRESH_AFTER: Duration = Duration::from_secs(5);

/// Who gets an account on the first login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AutoCreate {
    /// Nobody: users link their account on the profile page.
    #[default]
    Off,
    /// Members of a group in the role mapping.
    Mapped,
    /// Everybody the provider lets in.
    All,
}

impl AutoCreate {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoCreate::Off => "off",
            AutoCreate::Mapped => "mapped",
            AutoCreate::All => "all",
        }
    }
}

/// Members of `group` get `role`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRule {
    pub group: String,
    pub role: Role,
}

/// The configured provider (table `oidc_provider`).
#[derive(Debug, Clone)]
pub struct Provider {
    pub enabled: bool,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub ca_pem: Option<String>,
    pub scopes: String,
    pub groups_claim: String,
    pub role_mapping: Vec<RoleRule>,
    pub auto_create: AutoCreate,
    /// Values of `amr` or `acr` that mean "with a second factor".
    pub trusted_mfa: Vec<String>,
    /// Linked users other than administrators may also log in with a password.
    pub password_for_linked: bool,
}

#[derive(sqlx::FromRow)]
struct ProviderRow {
    enabled: bool,
    name: String,
    issuer: String,
    client_id: String,
    client_secret_enc: Option<Vec<u8>>,
    ca_pem: Option<String>,
    scopes: String,
    groups_claim: String,
    role_mapping: Value,
    auto_create: String,
    trusted_mfa: Vec<String>,
    password_for_linked: bool,
}

/// Row id in the seal of the client secret: a secret moved to another issuer
/// in the database cannot be opened, so it is never sent to somebody else.
fn seal_id(issuer: &str) -> String {
    format!("1:{issuer}")
}

pub fn seal_secret(state: &AppState, issuer: &str, secret: &str) -> Result<Vec<u8>, ApiError> {
    Ok(state.secrets.seal_str("oidc_provider", "client_secret_enc", &seal_id(issuer), secret)?)
}

/// The configured provider, enabled or not.
pub async fn load(state: &AppState) -> Result<Option<Provider>, ApiError> {
    let row: Option<ProviderRow> = sqlx::query_as(
        "SELECT enabled, name, issuer, client_id, client_secret_enc, ca_pem, scopes, groups_claim, role_mapping, auto_create,
                trusted_mfa, password_for_linked FROM oidc_provider",
    )
    .fetch_optional(&state.db)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let client_secret = match &r.client_secret_enc {
        Some(e) => Some(state.secrets.open_string("oidc_provider", "client_secret_enc", &seal_id(&r.issuer), e)?),
        None => None,
    };
    Ok(Some(Provider {
        enabled: r.enabled,
        name: r.name,
        issuer: r.issuer,
        client_id: r.client_id,
        client_secret,
        ca_pem: r.ca_pem,
        scopes: r.scopes,
        groups_claim: r.groups_claim,
        role_mapping: serde_json::from_value(r.role_mapping).map_err(ApiError::internal)?,
        auto_create: match r.auto_create.as_str() {
            "mapped" => AutoCreate::Mapped,
            "all" => AutoCreate::All,
            _ => AutoCreate::Off,
        },
        trusted_mfa: r.trusted_mfa,
        password_for_linked: r.password_for_linked,
    }))
}

/// The provider, if logging in with it is switched on.
pub async fn enabled(state: &AppState) -> Result<Provider, SsoError> {
    match load(state).await {
        Ok(Some(p)) if p.enabled => Ok(p),
        Ok(_) => Err(SsoError::new("sso_off", "login through a provider is not set up")),
        Err(e) => Err(SsoError::new("sso_failed", e.to_string())),
    }
}

impl Provider {
    /// Role of an account that follows the provider; `None` = no access.
    /// The highest of all matching rules wins; administrators need a rule.
    pub fn role_for(&self, claims: &Claims) -> Option<Role> {
        let groups = claims.strings(&self.groups_claim);
        // `Role::ALL` starts with the most powerful one
        let mapped = Role::ALL.into_iter().find(|r| self.role_mapping.iter().any(|m| m.role == *r && groups.contains(&m.group.as_str())));
        mapped.or((self.auto_create != AutoCreate::Mapped).then_some(Role::Viewer))
    }

    /// Whether the provider says that a second factor was used, in the words
    /// the administrator chose to believe.
    pub fn mfa_done(&self, claims: &Claims) -> bool {
        let said = [claims.strings("amr"), claims.strings("acr")].concat();
        self.trusted_mfa.iter().any(|t| said.contains(&t.as_str()))
    }
}

/// A failed login through the provider. `code` goes to the browser, `detail`
/// into the audit log: it never contains the code, a token or a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoError {
    pub code: &'static str,
    pub detail: String,
}

impl SsoError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> SsoError {
        SsoError { code, detail: detail.into() }
    }
}

impl From<sqlx::Error> for SsoError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("single sign-on: {e}");
        SsoError::new("sso_failed", "database error")
    }
}

/// https, or http on this computer.
pub fn checked_url(field: &str, raw: &str) -> Result<Url, String> {
    let u = ilios_notify::http::parse_service_url(field, raw).map_err(|e| e.to_string())?;
    let host = u.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if u.scheme() != "https" && !local {
        return Err(format!("{field}: the address must start with https://"));
    }
    Ok(u)
}

/// The redirect URI to register at the provider.
pub fn redirect_uri(state: &AppState) -> Result<String, String> {
    let uri = deep_link(state, CALLBACK_PATH).ok_or_else(|| {
        format!("the public address of the web interface is not set (setting {})", crate::notify_service::K_PUBLIC_BASE_URL)
    })?;
    checked_url("public address", &uri).map(|_| uri)
}

/// What `/.well-known/openid-configuration` says.
#[derive(Debug, Clone)]
struct Endpoints {
    authorization: Url,
    token: Url,
    jwks: Url,
    /// Credentials in the Authorization header (else in the form).
    basic: bool,
}

#[derive(Debug, Clone)]
struct Metadata {
    issuer: String,
    ca_pem: Option<String>,
    endpoints: Endpoints,
    keys: Vec<Key>,
    read_at: Instant,
}

/// Last read [`Metadata`]; the lock makes simultaneous logins share one request.
#[derive(Default)]
struct Cache(tokio::sync::Mutex<Option<Arc<Metadata>>>);

fn unavailable(what: &str, why: impl std::fmt::Display) -> SsoError {
    SsoError::new("sso_unavailable", format!("{what}: {why}"))
}

async fn get_json(what: &str, url: &Url, ca: Option<&str>) -> Result<Value, SsoError> {
    let (status, body) = exchange(url, ca, None).await.map_err(|e| unavailable(what, e))?;
    if status != 200 {
        return Err(unavailable(what, format!("HTTP {status}")));
    }
    serde_json::from_str(&body).map_err(|_| unavailable(what, "the answer is not JSON or too long"))
}

async fn read_metadata(issuer: &str, ca: Option<&str>) -> Result<Metadata, SsoError> {
    let what = "description of the provider";
    let url = checked_url("issuer", &format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')))
        .map_err(|e| unavailable(what, e))?;
    let d = get_json(what, &url, ca).await?;
    let says = d["issuer"].as_str().unwrap_or_default();
    if says != issuer {
        let says: String = says.chars().filter(|c| !c.is_control()).take(200).collect();
        return Err(unavailable(what, format!("the provider calls itself {says:?}; enter exactly that as issuer")));
    }
    let endpoint = |f: &str| checked_url(f, d[f].as_str().unwrap_or_default()).map_err(|e| unavailable(what, e));
    let methods = d["token_endpoint_auth_methods_supported"].as_array();
    let basic = methods.is_none_or(|m| m.iter().any(|x| x == "client_secret_basic"));
    let endpoints = Endpoints {
        authorization: endpoint("authorization_endpoint")?,
        token: endpoint("token_endpoint")?,
        jwks: endpoint("jwks_uri")?,
        basic,
    };
    let keys = token::parse_keys(&get_json("keys of the provider", &endpoints.jwks, ca).await?).unwrap_or_default();
    if keys.is_empty() {
        return Err(unavailable("keys of the provider", "there is no RS256 or ES256 key"));
    }
    Ok(Metadata { issuer: issuer.into(), ca_pem: ca.map(str::to_string), endpoints, keys, read_at: Instant::now() })
}

/// Description and keys of the provider, at most `max_age` old. A provider that
/// does not answer is no reason to forget what is known.
async fn metadata(state: &AppState, p: &Provider, max_age: Duration) -> Result<Arc<Metadata>, SsoError> {
    let cache = state.ext.get_or_insert_with(Cache::default);
    let mut slot = cache.0.lock().await;
    let known = slot.clone().filter(|m| m.issuer == p.issuer && m.ca_pem == p.ca_pem);
    if let Some(m) = &known
        && m.read_at.elapsed() < max_age
    {
        return Ok(m.clone());
    }
    match (read_metadata(&p.issuer, p.ca_pem.as_deref()).await, known) {
        (Ok(m), _) => {
            let m = Arc::new(m);
            *slot = Some(m.clone());
            Ok(m)
        }
        (Err(e), Some(m)) => {
            tracing::warn!("single sign-on: {}; using what is known about the provider", e.detail);
            Ok(m)
        }
        (Err(e), None) => Err(e),
    }
}

/// Ask the provider now, without the cache (settings page).
pub async fn probe(issuer: &str, ca: Option<&str>) -> Result<usize, SsoError> {
    read_metadata(issuer, ca).await.map(|m| m.keys.len())
}

/// What a trip to the provider is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowKind {
    Login,
    Link,
    Confirm,
}

/// A trip in progress; travels sealed in a cookie.
#[derive(Serialize, Deserialize)]
pub struct Flow {
    pub kind: FlowKind,
    state: String,
    nonce: String,
    verifier: String,
    pub started: i64,
    /// Session that started it (link, confirm).
    pub session: Option<Uuid>,
    /// Where the browser goes afterwards.
    pub return_to: String,
}

const FLOW_SEAL: (&str, &str, &str) = ("cookie", "oidc_flow", "");

impl Flow {
    pub fn seal(&self, state: &AppState) -> Result<String, ApiError> {
        let json = serde_json::to_string(self).map_err(ApiError::internal)?;
        Ok(b64(&state.secrets.seal_str(FLOW_SEAL.0, FLOW_SEAL.1, FLOW_SEAL.2, &json)?))
    }

    /// `None` for a cookie that is damaged or too old.
    pub fn open(state: &AppState, cookie: &str) -> Option<Flow> {
        let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cookie).ok()?;
        let json = state.secrets.open_string(FLOW_SEAL.0, FLOW_SEAL.1, FLOW_SEAL.2, &sealed).ok()?;
        let f: Flow = serde_json::from_str(&json).ok()?;
        (0..FLOW_SECS).contains(&(Utc::now().timestamp() - f.started)).then_some(f)
    }

    pub fn state_matches(&self, state: &str) -> bool {
        constant_time_eq(self.state.as_bytes(), state.as_bytes())
    }
}

/// Start a trip: the address to send the browser to, and the flow to keep.
pub async fn begin(
    state: &AppState,
    p: &Provider,
    kind: FlowKind,
    session: Option<Uuid>,
    return_to: String,
) -> Result<(String, Flow), SsoError> {
    let redirect = redirect_uri(state).map_err(|e| SsoError::new("sso_unavailable", e))?;
    let m = metadata(state, p, CACHE_FOR).await?;
    let flow = Flow {
        kind,
        state: random_token(24),
        nonce: random_token(24),
        verifier: random_token(32),
        started: Utc::now().timestamp(),
        session,
        return_to,
    };
    let mut u = m.endpoints.authorization.clone();
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("scope", &p.scopes)
            .append_pair("state", &flow.state)
            .append_pair("nonce", &flow.nonce)
            .append_pair("code_challenge", &b64(&sha256(flow.verifier.as_bytes())))
            .append_pair("code_challenge_method", "S256");
        if kind == FlowKind::Confirm {
            // the password again, not the session the provider still has
            q.append_pair("prompt", "login").append_pair("max_age", "0");
        }
    }
    Ok((u.into(), flow))
}

/// Redeem the code and check the ID token.
pub async fn finish(state: &AppState, p: &Provider, flow: &Flow, code: &str) -> Result<Claims, SsoError> {
    let redirect = redirect_uri(state).map_err(|e| SsoError::new("sso_unavailable", e))?;
    let mut m = metadata(state, p, CACHE_FOR).await?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect.as_str()),
        ("code_verifier", flow.verifier.as_str()),
    ];
    let mut authorization = None;
    match &p.client_secret {
        Some(secret) if m.endpoints.basic => {
            // RFC 6749 2.3.1: both halves form-encoded first
            let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
            let pair = Zeroizing::new(format!("{}:{}", enc(&p.client_id), enc(secret)));
            authorization = Some(Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes()))));
        }
        secret => {
            form.push(("client_id", &p.client_id));
            if let Some(s) = secret {
                form.push(("client_secret", s));
            }
        }
    }
    let what = "exchange of the code";
    let (status, body) = exchange(&m.endpoints.token, p.ca_pem.as_deref(), Some((&form, authorization.as_ref().map(|a| a.as_str()))))
        .await
        .map_err(|e| unavailable(what, e))?;
    let answer: Value = serde_json::from_str(&body).unwrap_or_default();
    if status != 200 {
        // only the error name of the standard: descriptions may repeat the code
        let name = error_name(answer["error"].as_str().unwrap_or_default());
        let code = if status >= 500 { "sso_unavailable" } else { "sso_failed" };
        return Err(SsoError::new(code, format!("{what}: HTTP {status} {name}")));
    }
    let id_token = answer["id_token"].as_str().ok_or_else(|| SsoError::new("sso_failed", "the provider sent no ID token"))?;
    let want = || Expected { issuer: &p.issuer, client_id: &p.client_id, nonce: &flow.nonce, now: Utc::now().timestamp() };
    let mut result = token::verify(id_token, &m.keys, &want());
    if result.as_ref().is_err_and(|e| *e == TokenError::UnknownKey) {
        m = metadata(state, p, REFRESH_AFTER).await?;
        result = token::verify(id_token, &m.keys, &want());
    }
    result.map_err(|e| {
        SsoError::new(
            "sso_failed",
            match e {
                TokenError::UnknownKey => "the ID token is signed with a key the provider does not publish",
                TokenError::Invalid(why) => why,
            },
        )
    })
}

/// An error name as the standards define them, or nothing.
pub fn error_name(s: &str) -> &str {
    let ok = s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok { s } else { "" }
}

#[cfg(test)]
mod tests;
