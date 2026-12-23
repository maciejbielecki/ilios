//! AI configuration and analyses (REST.md "AI"), plus
//! `GET /incidents/{id}/analyses` and `POST /incidents/{id}/analyze`.
//!
//! Provider secrets (API key, extra header values) are encrypted at rest and
//! write-only: responses carry `has_api_key` / `has_extra_headers` and the
//! header *names* only. Every change rebuilds the AI router.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use chrono::{DateTime, Utc};
use ilios_ai::{AiTask, ProviderConfig, ProviderKind};
use ilios_core::Permission;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, comma_list};
use crate::ai_service::policy::{AiPolicy, PolicyPatch, double_option};
use crate::ai_service::{self, AiService, Job, locality};
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::settings::SettingsError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ai/status", get(status))
        .route("/ai/provider-kinds", get(provider_kinds))
        .route("/ai/providers", get(list_providers).post(create_provider))
        .route("/ai/providers/{id}", get(get_provider).patch(update_provider).delete(delete_provider))
        .route("/ai/providers/{id}/test", post(test_provider))
        .route("/ai/providers/{id}/refresh-models", post(refresh_models))
        .route("/ai/models", get(list_models).post(create_model))
        .route("/ai/models/{id}", axum::routing::patch(update_model).delete(delete_model))
        .route("/ai/routes", get(list_routes))
        .route("/ai/routes/{task}", put(put_route))
        .route("/ai/policy", get(get_policy).put(put_policy))
        .route("/ai/analyses", get(list_analyses))
        .route("/ai/analyses/{id}", get(get_analysis))
        .route("/incidents/{id}/analyses", get(incident_analyses))
        .route("/incidents/{id}/analyze", post(analyze))
}

fn svc(st: &AppState) -> ApiResult<std::sync::Arc<AiService>> {
    ai_service::service(st).ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "ai_unavailable", "the AI service is not running"))
}

/// Rebuild the router after a configuration change (errors are logged, the
/// change itself is committed).
async fn rebuild(st: &AppState) {
    if let Some(s) = ai_service::service(st)
        && let Err(e) = s.rebuild(st).await
    {
        tracing::error!("rebuilding the AI router: {e:#}");
    }
}

fn settings_err(e: SettingsError) -> ApiError {
    match e {
        SettingsError::Unknown(k) => ApiError::internal(format!("setting {k} is not registered")),
        SettingsError::Invalid { message, .. } => ApiError::validation("policy", message),
        SettingsError::Db(e) => ApiError::from(e),
    }
}

// ---------------------------------------------------------------- status

async fn status(_a: Authorized<perm::AiRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let policy = AiPolicy::load(&st.settings);
    let p = sqlx::query(
        "SELECT count(*) AS total, count(*) FILTER (WHERE enabled) AS enabled, count(*) FILTER (WHERE enabled AND is_local) AS local
         FROM llm_providers",
    )
    .fetch_one(&st.db)
    .await?;
    let a = sqlx::query(
        "SELECT count(*) FILTER (WHERE status = 'ok') AS ok, count(*) FILTER (WHERE status = 'error') AS error,
                count(*) FILTER (WHERE status = 'blocked_by_policy') AS blocked, count(*) FILTER (WHERE status = 'invalid_output') AS invalid,
                coalesce(sum(coalesce(prompt_tokens, 0) + coalesce(completion_tokens, 0)), 0)::bigint AS tokens
         FROM ai_analyses WHERE created_at > now() - interval '24 hours'",
    )
    .fetch_one(&st.db)
    .await?;
    let s = ai_service::service(&st);
    let routes: Vec<&str> = AiTask::ALL.iter().filter(|t| s.as_ref().is_some_and(|s| s.route_usable(**t))).map(|t| t.as_str()).collect();
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM llm_providers WHERE enabled").fetch_all(&st.db).await?;
    let breakers: serde_json::Map<String, Value> = match &s {
        Some(s) => ids
            .iter()
            .filter(|id| s.router().provider(**id).is_some())
            .map(|id| (id.to_string(), serde_json::to_value(s.router().breaker_status(*id)).unwrap_or(Value::Null)))
            .collect(),
        None => serde_json::Map::new(),
    };
    Ok(axum::Json(json!({
        "enabled": policy.enabled,
        "local_only": policy.local_only,
        "service_running": s.is_some(),
        "providers": { "total": p.try_get::<i64, _>("total")?, "enabled": p.try_get::<i64, _>("enabled")?, "local": p.try_get::<i64, _>("local")? },
        "routes_configured": routes.len(),
        "routed_tasks": routes,
        "analyses_24h": {
            "ok": a.try_get::<i64, _>("ok")?, "error": a.try_get::<i64, _>("error")?,
            "blocked_by_policy": a.try_get::<i64, _>("blocked")?, "invalid_output": a.try_get::<i64, _>("invalid")?,
        },
        "tokens_24h": a.try_get::<i64, _>("tokens")?,
        "budget": {
            "daily_limit": policy.daily_token_budget,
            "used_today": s.as_ref().map(|s| s.budget().used_today()),
        },
        "queue": { "automatic_pending": s.as_ref().map(|s| s.pending_count()), "capacity": ai_service::QUEUE_CAPACITY,
                   "concurrency": ai_service::MAX_CONCURRENT_JOBS },
        "breakers": breakers,
    })))
}

async fn provider_kinds(_a: Authorized<perm::AiRead>) -> impl IntoResponse {
    axum::Json(ilios_ai::provider_kinds())
}

// ---------------------------------------------------------------- providers

const PROVIDER_COLS: &str =
    "p.id, p.name, p.kind, p.base_url, p.is_local, p.trusted_endpoint, p.enabled, p.timeout_secs, p.max_retries, p.settings,
    p.api_key_enc IS NOT NULL AS has_api_key, p.extra_headers_enc, p.last_test_at, p.last_test_ok, p.last_test_detail,
    p.created_at, p.updated_at, (SELECT count(*) FROM llm_models m WHERE m.provider_id = p.id) AS model_count";

fn provider_json(st: &AppState, r: &sqlx::postgres::PgRow) -> ApiResult<Value> {
    let id: Uuid = r.try_get("id")?;
    let kind: String = r.try_get("kind")?;
    let base_url: String = r.try_get("base_url")?;
    let effective = kind
        .parse::<ProviderKind>()
        .map(|k| {
            let mut c = ProviderConfig::new(k, "x");
            c.base_url = base_url.clone();
            c.effective_base_url()
        })
        .unwrap_or_default();
    let headers_enc: Option<Vec<u8>> = r.try_get("extra_headers_enc")?;
    let header_names: Vec<String> = match &headers_enc {
        Some(enc) => st
            .secrets
            .open_string("llm_providers", "extra_headers_enc", &id.to_string(), enc)
            .ok()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
            .map(|m| m.into_keys().collect())
            .unwrap_or_default(),
        None => Vec::new(),
    };
    Ok(json!({
        "id": id,
        "name": r.try_get::<String, _>("name")?,
        "kind": kind,
        "base_url": base_url,
        "effective_base_url": effective,
        "is_local": r.try_get::<bool, _>("is_local")?,
        "trusted_endpoint": r.try_get::<bool, _>("trusted_endpoint")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "timeout_secs": r.try_get::<i32, _>("timeout_secs")?,
        "max_retries": r.try_get::<i32, _>("max_retries")?,
        "settings": r.try_get::<Value, _>("settings")?,
        "has_api_key": r.try_get::<bool, _>("has_api_key")?,
        "has_extra_headers": !header_names.is_empty(),
        "extra_header_names": header_names,
        "last_test_at": r.try_get::<Option<DateTime<Utc>>, _>("last_test_at")?,
        "last_test_ok": r.try_get::<Option<bool>, _>("last_test_ok")?,
        "last_test_detail": r.try_get::<String, _>("last_test_detail")?,
        "model_count": r.try_get::<i64, _>("model_count")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn fetch_provider(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {PROVIDER_COLS} FROM llm_providers p WHERE p.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("provider"))?;
    provider_json(st, &r)
}

async fn list_providers(_a: Authorized<perm::AiRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(sqlf!("SELECT {PROVIDER_COLS} FROM llm_providers p ORDER BY lower(p.name)")).fetch_all(&st.db).await?;
    let items = rows.iter().map(|r| provider_json(&st, r)).collect::<ApiResult<Vec<_>>>()?;
    Ok(axum::Json(items))
}

async fn get_provider(_a: Authorized<perm::AiRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch_provider(&st, id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBody {
    name: Option<String>,
    kind: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
    is_local: Option<bool>,
    /// Admin override (`ai:egress`): trust `is_local` without the address check.
    trusted_endpoint: Option<bool>,
    enabled: Option<bool>,
    timeout_secs: Option<i64>,
    max_retries: Option<i64>,
    extra_headers: Option<BTreeMap<String, String>>,
    settings: Option<Value>,
}

/// Apply a body onto a configuration (validated afterwards).
fn apply_body(cfg: &mut ProviderConfig, b: &ProviderBody) -> ApiResult<()> {
    if let Some(n) = &b.name {
        cfg.name = bounded("name", n, 128)?;
    }
    if let Some(u) = &b.base_url {
        cfg.base_url = bounded("base_url", u, 2048)?;
    }
    if let Some(k) = &b.api_key {
        if k.len() > 4096 {
            return Err(ApiError::validation("api_key", "api_key is too long"));
        }
        // "" clears the stored key
        cfg.api_key = (!k.is_empty()).then(|| ilios_ai::SecretString::new(k.as_str()));
    }
    if let Some(l) = b.is_local {
        cfg.is_local = l;
    }
    if let Some(t) = b.timeout_secs {
        if !(1..=600).contains(&t) {
            return Err(ApiError::validation("timeout_secs", "timeout_secs must be between 1 and 600"));
        }
        cfg.timeout_secs = t as u64;
    }
    if let Some(r) = b.max_retries {
        if !(0..=10).contains(&r) {
            return Err(ApiError::validation("max_retries", "max_retries must be between 0 and 10"));
        }
        cfg.max_retries = r as u32;
    }
    if let Some(h) = &b.extra_headers {
        if h.len() > 20 {
            return Err(ApiError::validation("extra_headers", "at most 20 extra headers"));
        }
        cfg.extra_headers = h.clone();
    }
    if let Some(s) = &b.settings {
        if !s.is_object() || s.to_string().len() > 16 * 1024 {
            return Err(ApiError::validation("settings", "settings must be a JSON object of at most 16 KiB"));
        }
        cfg.settings = s.clone();
    }
    cfg.validate().map_err(|e| ApiError::validation("provider", provider_err(&e)))
}

/// Locality rules for a provider about to be saved (`old` = stored config and
/// `trusted_endpoint` on update):
///
/// * changing `trusted_endpoint` needs the admin-only `ai:egress`;
/// * a changed base URL resets `trusted_endpoint` unless the caller holds
///   `ai:egress`;
/// * a hosted kind on its public default endpoint is never local or trusted;
/// * `is_local = true` without `trusted_endpoint` needs an address inside
///   the operator's network ([`locality::check_local`]), checked on create
///   and whenever `is_local`, `base_url` or `trusted_endpoint` change.
///
/// Returns `(trusted_endpoint, reset)`; `reset` = the override was dropped
/// because the base URL changed.
async fn locality_rules(
    auth: &AuthContext,
    cfg: &ProviderConfig,
    old: Option<(&ProviderConfig, bool)>,
    b: &ProviderBody,
) -> ApiResult<(bool, bool)> {
    let may_trust = auth.has(Permission::AiEgress);
    let old_trusted = old.is_some_and(|(_, t)| t);
    let url = cfg.effective_base_url();
    let url_changed = old.is_some_and(|(o, _)| o.effective_base_url() != url);
    let (mut trusted, mut reset) = (old_trusted, false);
    // where the data goes is a person's decision, whatever the token may do
    if old.is_none_or(|(o, _)| url_changed || o.is_local != cfg.is_local) || b.trusted_endpoint.is_some_and(|t| t != old_trusted) {
        auth.require_session()?;
    }
    match b.trusted_endpoint {
        // trust given to one address is not trust in another
        Some(t) if (t != old_trusted || (t && url_changed)) && !may_trust => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("missing permission {} (needed to change trusted_endpoint)", Permission::AiEgress.as_str()),
            )
            .with_details(json!({ "required": Permission::AiEgress.as_str(), "fields": ["trusted_endpoint"] })));
        }
        Some(t) => trusted = t,
        None if url_changed && old_trusted && !may_trust => (trusted, reset) = (false, true),
        None => {}
    }
    let hosted = locality::is_hosted_default(cfg.kind, &url);
    if trusted && hosted {
        return Err(ApiError::validation(
            "trusted_endpoint",
            format!("{url} is the public endpoint of a hosted service and cannot be trusted"),
        ));
    }
    let relevant = old.is_none() || b.is_local == Some(true) || b.base_url.is_some() || b.trusted_endpoint.is_some();
    if cfg.is_local && relevant {
        if hosted {
            return Err(ApiError::validation(
                "is_local",
                format!("{url} is the public endpoint of a hosted service and can never be local"),
            ));
        }
        if !trusted && let Err(reason) = locality::check_local(cfg.kind, &url).await {
            return Err(ApiError::validation(
                "is_local",
                format!(
                    "is_local is refused: {reason}. Use an address inside your network, set is_local to false, \
                     or ask an administrator to mark the endpoint trusted (trusted_endpoint)"
                ),
            ));
        }
    }
    Ok((trusted, reset))
}

/// Address rules for a provider about to be saved. Link-local and metadata
/// addresses are refused for everybody. A provider that is not local at an
/// address inside the network would let its editor probe internal services
/// with the server's own access, so that needs the admin-only `ai:egress`.
///
/// Returns the new `private_allowed` marker of the row.
async fn address_rules(auth: &AuthContext, cfg: &ProviderConfig, trusted: bool, old: Option<(&ProviderConfig, bool)>) -> ApiResult<bool> {
    let url = cfg.effective_base_url();
    if let Some((o, allowed)) = old
        && o.effective_base_url() == url
        && (o.is_local == cfg.is_local || cfg.is_local)
    {
        return Ok(allowed);
    }
    if let Some(ip) = locality::refused_address(&url, |ip| !ilios_core::net::is_link_local_or_metadata(ip)).await {
        return Err(ApiError::validation(
            "base_url",
            format!("{url} points to {ip}: link-local and cloud metadata addresses are never contacted"),
        ));
    }
    if auth.has(Permission::AiEgress) {
        return Ok(true);
    }
    if !cfg.is_local
        && !trusted
        && let Some(ip) = locality::refused_address(&url, locality::is_public_ip).await
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            format!(
                "{url} points to {ip}, an address inside the network: mark the provider local (is_local), or ask an administrator \
                 (permission {}) to save it",
                Permission::AiEgress.as_str()
            ),
        )
        .with_details(json!({ "required": Permission::AiEgress.as_str(), "fields": ["base_url"] })));
    }
    Ok(false)
}

/// A stored key or header must not follow the provider to another address:
/// whoever may edit a provider could otherwise read what an administrator
/// entered. Changing the address needs the secrets again (or removes them).
fn secrets_stay_put(old: &ProviderConfig, new: &ProviderConfig, b: &ProviderBody) -> ApiResult<()> {
    if old.origin() == new.origin() && old.settings.get("api_key_header") == new.settings.get("api_key_header") {
        return Ok(());
    }
    if old.key().is_some() && b.api_key.is_none() {
        return Err(ApiError::validation(
            "api_key",
            "the address of the provider changes: enter the API key again, or remove the stored one (it is never sent to a new address)",
        ));
    }
    if !old.extra_headers.is_empty() && b.extra_headers.is_none() {
        return Err(ApiError::validation(
            "extra_headers",
            "the address of the provider changes: enter the extra headers again, or remove the stored ones (they are never sent to a new address)",
        ));
    }
    Ok(())
}

/// Error text of a provider error without the `Debug` of the configuration.
fn provider_err(e: &ilios_ai::LlmError) -> String {
    e.to_string().chars().take(1000).collect()
}

struct Sealed {
    key: Option<Vec<u8>>,
    headers: Option<Vec<u8>>,
}

fn seal(st: &AppState, id: Uuid, cfg: &ProviderConfig) -> ApiResult<Sealed> {
    let rid = id.to_string();
    let key = match cfg.key() {
        Some(k) => Some(st.secrets.seal_str("llm_providers", "api_key_enc", &rid, k.expose()).map_err(ApiError::internal)?),
        None => None,
    };
    let headers = if cfg.extra_headers.is_empty() {
        None
    } else {
        let raw = serde_json::to_string(&cfg.extra_headers).map_err(ApiError::internal)?;
        Some(st.secrets.seal_str("llm_providers", "extra_headers_enc", &rid, &raw).map_err(ApiError::internal)?)
    };
    Ok(Sealed { key, headers })
}

async fn create_provider(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Json(b): Json<ProviderBody>,
) -> ApiResult<impl IntoResponse> {
    let name = b.name.clone().ok_or_else(|| ApiError::validation("name", "name is required"))?;
    let kind: ProviderKind = b
        .kind
        .as_deref()
        .ok_or_else(|| ApiError::validation("kind", "kind is required"))?
        .parse()
        .map_err(|e: ilios_ai::LlmError| ApiError::validation("kind", provider_err(&e)))?;
    let mut cfg = ProviderConfig::new(kind, name);
    cfg.is_local = kind.info().is_local_default;
    apply_body(&mut cfg, &b)?;
    let (trusted, _) = locality_rules(&auth, &cfg, None, &b).await?;
    let private_allowed = address_rules(&auth, &cfg, trusted, None).await?;
    let id = Uuid::now_v7();
    let sealed = seal(&st, id, &cfg)?;
    let mut tx = st.db.begin().await?;
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_providers WHERE name = $1)").bind(&cfg.name).fetch_one(&mut *tx).await?;
    if taken {
        return Err(ApiError::conflict("name_taken", "a provider with this name already exists"));
    }
    sqlx::query(
        "INSERT INTO llm_providers (id, name, kind, base_url, api_key_enc, extra_headers_enc, is_local, enabled, timeout_secs, max_retries,
            settings, trusted_endpoint, private_allowed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(id)
    .bind(&cfg.name)
    .bind(kind.as_str())
    .bind(&cfg.base_url)
    .bind(&sealed.key)
    .bind(&sealed.headers)
    .bind(cfg.is_local)
    .bind(b.enabled.unwrap_or(true))
    .bind(cfg.timeout_secs as i32)
    .bind(cfg.max_retries as i32)
    .bind(&cfg.settings)
    .bind(trusted)
    .bind(private_allowed)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("ai.provider.create").target("llm_provider", id).details(json!({
            "name": cfg.name, "kind": kind.as_str(), "base_url": cfg.base_url, "is_local": cfg.is_local, "trusted_endpoint": trusted,
            "has_api_key": sealed.key.is_some(), "extra_header_names": cfg.extra_headers.keys().collect::<Vec<_>>(),
        })),
    )
    .await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch_provider(&st, id).await?)))
}

async fn update_provider(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ProviderBody>,
) -> ApiResult<impl IntoResponse> {
    if b.kind.is_some() {
        return Err(ApiError::validation("kind", "the kind of a provider cannot be changed; create a new provider"));
    }
    let row = ai_service::load_provider(&st, id).await.map_err(ApiError::internal)?.ok_or_else(|| ApiError::not_found("provider"))?;
    let old_cfg = row.config.clone();
    let mut cfg = row.config;
    apply_body(&mut cfg, &b)?;
    secrets_stay_put(&old_cfg, &cfg, &b)?;
    let (trusted, reset) = locality_rules(&auth, &cfg, Some((&old_cfg, row.trusted_endpoint)), &b).await?;
    let private_allowed = address_rules(&auth, &cfg, trusted, Some((&old_cfg, row.private_allowed))).await?;
    let sealed = seal(&st, id, &cfg)?;
    let mut tx = st.db.begin().await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_providers WHERE name = $1 AND id <> $2)")
        .bind(&cfg.name)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(ApiError::conflict("name_taken", "a provider with this name already exists"));
    }
    sqlx::query(
        "UPDATE llm_providers SET name = $2, base_url = $3, api_key_enc = $4, extra_headers_enc = $5, is_local = $6,
            enabled = COALESCE($7, enabled), timeout_secs = $8, max_retries = $9, settings = $10, trusted_endpoint = $11,
            private_allowed = $12, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&cfg.name)
    .bind(&cfg.base_url)
    .bind(&sealed.key)
    .bind(&sealed.headers)
    .bind(cfg.is_local)
    .bind(b.enabled)
    .bind(cfg.timeout_secs as i32)
    .bind(cfg.max_retries as i32)
    .bind(&cfg.settings)
    .bind(trusted)
    .bind(private_allowed)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("ai.provider.update").target("llm_provider", id).details(json!({
            "name": b.name, "base_url": b.base_url, "is_local": b.is_local, "enabled": b.enabled,
            "trusted_endpoint": (trusted != row.trusted_endpoint).then(|| json!({ "from": row.trusted_endpoint, "to": trusted })),
            "trusted_endpoint_reset": reset,
            "timeout_secs": b.timeout_secs, "max_retries": b.max_retries,
            "api_key": b.api_key.as_ref().map(|k| if k.is_empty() { "cleared" } else { "replaced" }),
            "extra_header_names": b.extra_headers.as_ref().map(|h| h.keys().collect::<Vec<_>>()),
            "settings_changed": b.settings.is_some(),
        })),
    )
    .await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok(axum::Json(fetch_provider(&st, id).await?))
}

/// Remove deleted model ids from route fallbacks.
const CLEAN_FALLBACKS: &str = "UPDATE llm_routes SET fallback_model_ids =
    ARRAY(SELECT x FROM unnest(fallback_model_ids) AS x WHERE x IN (SELECT id FROM llm_models)), updated_at = now()
    WHERE NOT (fallback_model_ids <@ ARRAY(SELECT id FROM llm_models))";

async fn delete_provider(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM llm_providers WHERE id = $1 RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("provider"))?;
    sqlx::query(CLEAN_FALLBACKS).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("ai.provider.delete").target("llm_provider", id).details(json!({ "name": name }))).await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Load a provider for a call that contacts it; refuses non-local providers
/// in local-only mode.
async fn provider_for_call(st: &AppState, id: Uuid) -> ApiResult<(ProviderConfig, std::sync::Arc<dyn ilios_ai::LlmProvider>)> {
    let row = ai_service::load_provider(st, id).await.map_err(ApiError::internal)?.ok_or_else(|| ApiError::not_found("provider"))?;
    if AiPolicy::load(&st.settings).local_only && !row.config.is_local {
        return Err(ApiError::conflict(
            "local_only_mode",
            "local-only AI mode is on: non-local providers are never contacted (not even for tests)",
        ));
    }
    let client = ai_service::build(&row).map_err(|e| ApiError::validation("provider", provider_err(&e)))?;
    Ok((row.config, client))
}

async fn test_provider(auth: Authorized<perm::AiWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let (cfg, client) = provider_for_call(&st, id).await?;
    let t = client.test_connection().await;
    let detail: String = t.detail.chars().take(1000).collect();
    let mut tx = st.db.begin().await?;
    sqlx::query("UPDATE llm_providers SET last_test_at = now(), last_test_ok = $2, last_test_detail = $3 WHERE id = $1")
        .bind(id)
        .bind(t.ok)
        .bind(&detail)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &auth
            .audit("ai.provider.test")
            .target("llm_provider", id)
            .outcome(if t.ok { audit::Outcome::Success } else { audit::Outcome::Failure })
            .details(json!({ "name": cfg.name, "ok": t.ok, "latency_ms": t.latency_ms, "error_kind": t.error_kind })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(json!({
        "ok": t.ok, "detail": detail, "latency_ms": t.latency_ms, "models_found": t.models_found, "error_kind": t.error_kind,
    })))
}

const MAX_MODELS: usize = 2000;

async fn refresh_models(auth: Authorized<perm::AiWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let (cfg, client) = provider_for_call(&st, id).await?;
    let models = match client.list_models().await {
        Ok(m) => m,
        Err(e) => {
            audit::record_best_effort(
                &st.db,
                &auth
                    .audit("ai.provider.refresh_models")
                    .target("llm_provider", id)
                    .outcome(audit::Outcome::Failure)
                    .details(json!({ "name": cfg.name, "error_kind": e.kind() })),
            )
            .await;
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, "provider_error", format!("listing models failed: {}", provider_err(&e))));
        }
    };
    let mut tx = st.db.begin().await?;
    let mut added = 0u32;
    let mut seen = Vec::new();
    for m in models.iter().take(MAX_MODELS) {
        let Ok(model) = bounded("model", &m.id, 256) else { continue };
        if model.is_empty() {
            continue;
        }
        let inserted: bool = sqlx::query_scalar(
            "INSERT INTO llm_models (id, provider_id, model, display_name, context_tokens, max_output_tokens, available, last_checked_at)
             VALUES ($1, $2, $3, $4, $5, $6, true, now())
             ON CONFLICT (provider_id, model) DO UPDATE SET available = true, last_checked_at = now(),
                display_name = CASE WHEN llm_models.display_name = '' THEN EXCLUDED.display_name ELSE llm_models.display_name END,
                context_tokens = COALESCE(llm_models.context_tokens, EXCLUDED.context_tokens),
                max_output_tokens = COALESCE(llm_models.max_output_tokens, EXCLUDED.max_output_tokens)
             RETURNING (xmax = 0)",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(&model)
        .bind(m.display_name.clone().unwrap_or_default().chars().take(256).collect::<String>())
        .bind(m.context_tokens.map(|c| c.min(i32::MAX as u32) as i32))
        .bind(m.max_output_tokens.map(|c| c.min(i32::MAX as u32) as i32))
        .fetch_one(&mut *tx)
        .await?;
        if inserted {
            added += 1;
        }
        seen.push(model);
    }
    let unavailable =
        sqlx::query("UPDATE llm_models SET available = false, last_checked_at = now() WHERE provider_id = $1 AND NOT (model = ANY($2))")
            .bind(id)
            .bind(&seen)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    audit::append(
        &mut tx,
        &auth.audit("ai.provider.refresh_models").target("llm_provider", id).details(json!({
            "name": cfg.name, "found": seen.len(), "added": added, "unavailable": unavailable,
        })),
    )
    .await?;
    tx.commit().await?;
    let items = model_rows(&st, Some(id)).await?;
    Ok(axum::Json(json!({ "found": seen.len(), "added": added, "marked_unavailable": unavailable, "models": items })))
}

// ---------------------------------------------------------------- models

const MODEL_SELECT: &str =
    "SELECT m.id, m.provider_id, p.name AS provider_name, p.kind AS provider_kind, p.is_local, m.model, m.display_name,
    m.context_tokens, m.max_output_tokens, m.enabled, m.available, m.last_checked_at, m.created_at
    FROM llm_models m JOIN llm_providers p ON p.id = m.provider_id";

fn model_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "provider_id": r.try_get::<Uuid, _>("provider_id")?,
        "provider_name": r.try_get::<String, _>("provider_name")?,
        "provider_kind": r.try_get::<String, _>("provider_kind")?,
        "is_local": r.try_get::<bool, _>("is_local")?,
        "model": r.try_get::<String, _>("model")?,
        "display_name": r.try_get::<String, _>("display_name")?,
        "context_tokens": r.try_get::<Option<i32>, _>("context_tokens")?,
        "max_output_tokens": r.try_get::<Option<i32>, _>("max_output_tokens")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "available": r.try_get::<Option<bool>, _>("available")?,
        "last_checked_at": r.try_get::<Option<DateTime<Utc>>, _>("last_checked_at")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
    }))
}

async fn model_rows(st: &AppState, provider: Option<Uuid>) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(sqlf!("{MODEL_SELECT} WHERE ($1::uuid IS NULL OR m.provider_id = $1) ORDER BY lower(p.name), m.model"))
        .bind(provider)
        .fetch_all(&st.db)
        .await?;
    Ok(rows.iter().map(model_json).collect::<Result<Vec<_>, _>>()?)
}

async fn fetch_model(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{MODEL_SELECT} WHERE m.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("model"))?;
    Ok(model_json(&r)?)
}

#[derive(Deserialize)]
struct ModelQuery {
    provider_id: Option<Uuid>,
}

async fn list_models(
    _a: Authorized<perm::AiRead>,
    State(st): State<AppState>,
    Query(q): Query<ModelQuery>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(model_rows(&st, q.provider_id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelBody {
    provider_id: Option<Uuid>,
    model: Option<String>,
    display_name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    context_tokens: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    max_output_tokens: Option<Option<i64>>,
    enabled: Option<bool>,
}

fn tokens(field: &'static str, v: Option<Option<i64>>) -> ApiResult<Option<Option<i32>>> {
    match v {
        Some(Some(n)) if !(1..=10_000_000).contains(&n) => {
            Err(ApiError::validation(field, format!("{field} must be between 1 and 10000000")))
        }
        Some(Some(n)) => Ok(Some(Some(n as i32))),
        Some(None) => Ok(Some(None)),
        None => Ok(None),
    }
}

async fn create_model(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Json(b): Json<ModelBody>,
) -> ApiResult<impl IntoResponse> {
    let pid = b.provider_id.ok_or_else(|| ApiError::validation("provider_id", "provider_id is required"))?;
    let model = bounded("model", b.model.as_deref().unwrap_or_default(), 256)?;
    if model.is_empty() {
        return Err(ApiError::validation("model", "model is required"));
    }
    let display = bounded("display_name", b.display_name.as_deref().unwrap_or_default(), 256)?;
    let ctx = tokens("context_tokens", b.context_tokens)?.flatten();
    let out = tokens("max_output_tokens", b.max_output_tokens)?.flatten();
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_providers WHERE id = $1)").bind(pid).fetch_one(&mut *tx).await?;
    if !exists {
        return Err(ApiError::validation("provider_id", "provider does not exist"));
    }
    let dup: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_models WHERE provider_id = $1 AND model = $2)")
        .bind(pid)
        .bind(&model)
        .fetch_one(&mut *tx)
        .await?;
    if dup {
        return Err(ApiError::conflict("already_exists", "this model is already registered for the provider"));
    }
    sqlx::query(
        "INSERT INTO llm_models (id, provider_id, model, display_name, context_tokens, max_output_tokens, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(pid)
    .bind(&model)
    .bind(&display)
    .bind(ctx)
    .bind(out)
    .bind(b.enabled.unwrap_or(true))
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &auth.audit("ai.model.create").target("llm_model", id).details(json!({ "provider_id": pid, "model": model })))
        .await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch_model(&st, id).await?)))
}

async fn update_model(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ModelBody>,
) -> ApiResult<impl IntoResponse> {
    if b.provider_id.is_some() || b.model.is_some() {
        return Err(ApiError::validation("model", "provider_id and model cannot be changed; register a new model"));
    }
    let display = b.display_name.as_deref().map(|d| bounded("display_name", d, 256)).transpose()?;
    let ctx = tokens("context_tokens", b.context_tokens)?;
    let out = tokens("max_output_tokens", b.max_output_tokens)?;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query(
        "UPDATE llm_models SET display_name = COALESCE($2, display_name),
            context_tokens = CASE WHEN $3 THEN $4 ELSE context_tokens END,
            max_output_tokens = CASE WHEN $5 THEN $6 ELSE max_output_tokens END,
            enabled = COALESCE($7, enabled) WHERE id = $1",
    )
    .bind(id)
    .bind(&display)
    .bind(ctx.is_some())
    .bind(ctx.flatten())
    .bind(out.is_some())
    .bind(out.flatten())
    .bind(b.enabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("model"));
    }
    audit::append(
        &mut tx,
        &auth.audit("ai.model.update").target("llm_model", id).details(json!({
            "display_name": display, "context_tokens": ctx, "max_output_tokens": out, "enabled": b.enabled,
        })),
    )
    .await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok(axum::Json(fetch_model(&st, id).await?))
}

async fn delete_model(auth: Authorized<perm::AiWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let model: Option<String> =
        sqlx::query_scalar("DELETE FROM llm_models WHERE id = $1 RETURNING model").bind(id).fetch_optional(&mut *tx).await?;
    let model = model.ok_or_else(|| ApiError::not_found("model"))?;
    sqlx::query(CLEAN_FALLBACKS).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("ai.model.delete").target("llm_model", id).details(json!({ "model": model }))).await?;
    tx.commit().await?;
    rebuild(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- routes

async fn routes_json(st: &AppState) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT r.task, r.enabled, r.model_id, r.fallback_model_ids, r.temperature, r.max_output_tokens, r.updated_at,
                m.model, m.provider_id, p.name AS provider_name, p.is_local
         FROM llm_routes r LEFT JOIN llm_models m ON m.id = r.model_id LEFT JOIN llm_providers p ON p.id = m.provider_id",
    )
    .fetch_all(&st.db)
    .await?;
    let s = ai_service::service(st);
    let mut out = Vec::new();
    for t in AiTask::ALL {
        let usable = s.as_ref().is_some_and(|s| s.route_usable(t));
        let r = rows.iter().find(|r| r.try_get::<String, _>("task").ok().as_deref() == Some(t.as_str()));
        out.push(match r {
            Some(r) => json!({
                "task": t.as_str(),
                "configured": true,
                "enabled": r.try_get::<bool, _>("enabled")?,
                "model_id": r.try_get::<Option<Uuid>, _>("model_id")?,
                "model": r.try_get::<Option<String>, _>("model")?,
                "provider_id": r.try_get::<Option<Uuid>, _>("provider_id")?,
                "provider_name": r.try_get::<Option<String>, _>("provider_name")?,
                "is_local": r.try_get::<Option<bool>, _>("is_local")?,
                "fallback_model_ids": r.try_get::<Vec<Uuid>, _>("fallback_model_ids")?,
                "temperature": r.try_get::<f32, _>("temperature")?,
                "max_output_tokens": r.try_get::<i32, _>("max_output_tokens")?,
                "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
                "usable": usable,
            }),
            None => json!({
                "task": t.as_str(), "configured": false, "enabled": false, "model_id": null, "model": null, "provider_id": null,
                "provider_name": null, "is_local": null, "fallback_model_ids": [], "temperature": 0.1, "max_output_tokens": 1500,
                "updated_at": null, "usable": false,
            }),
        });
    }
    Ok(out)
}

async fn list_routes(_a: Authorized<perm::AiRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(routes_json(&st).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteBody {
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    model_id: Option<Option<Uuid>>,
    fallback_model_ids: Option<Vec<Uuid>>,
    temperature: Option<f32>,
    max_output_tokens: Option<i64>,
}

async fn put_route(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Path(task): Path<String>,
    Json(b): Json<RouteBody>,
) -> ApiResult<impl IntoResponse> {
    let task: AiTask = task.parse().map_err(|_| ApiError::not_found("task"))?;
    if let Some(t) = b.temperature
        && (!(0.0..=2.0).contains(&t) || !t.is_finite())
    {
        return Err(ApiError::validation("temperature", "temperature must be between 0 and 2"));
    }
    if let Some(m) = b.max_output_tokens
        && !(1..=100_000).contains(&m)
    {
        return Err(ApiError::validation("max_output_tokens", "max_output_tokens must be between 1 and 100000"));
    }
    let mut tx = st.db.begin().await?;
    let cur = sqlx::query(
        "SELECT enabled, model_id, fallback_model_ids, temperature, max_output_tokens FROM llm_routes WHERE task = $1 FOR UPDATE",
    )
    .bind(task.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    let (mut enabled, mut model, mut fallbacks, mut temp, mut max_out) = match &cur {
        Some(r) => (
            r.try_get::<bool, _>("enabled")?,
            r.try_get::<Option<Uuid>, _>("model_id")?,
            r.try_get::<Vec<Uuid>, _>("fallback_model_ids")?,
            r.try_get::<f32, _>("temperature")?,
            r.try_get::<i32, _>("max_output_tokens")?,
        ),
        None => (true, None, Vec::new(), 0.1, 1500),
    };
    if let Some(e) = b.enabled {
        enabled = e;
    }
    if let Some(m) = b.model_id {
        model = m;
    }
    if let Some(f) = b.fallback_model_ids {
        fallbacks = f;
    }
    if let Some(t) = b.temperature {
        temp = t;
    }
    if let Some(m) = b.max_output_tokens {
        max_out = m as i32;
    }
    if fallbacks.len() > 5 {
        return Err(ApiError::validation("fallback_model_ids", "at most 5 fallback models"));
    }
    let mut all: Vec<Uuid> = model.into_iter().collect();
    for f in &fallbacks {
        if all.contains(f) {
            return Err(ApiError::validation("fallback_model_ids", "models must not repeat (primary or fallback)"));
        }
        all.push(*f);
    }
    let known: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_models WHERE id = ANY($1)").bind(&all).fetch_one(&mut *tx).await?;
    if known != all.len() as i64 {
        return Err(ApiError::validation("model_id", "unknown model id (see GET /ai/models)"));
    }
    sqlx::query(
        "INSERT INTO llm_routes (task, enabled, model_id, fallback_model_ids, temperature, max_output_tokens, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())
         ON CONFLICT (task) DO UPDATE SET enabled = $2, model_id = $3, fallback_model_ids = $4, temperature = $5,
            max_output_tokens = $6, updated_at = now()",
    )
    .bind(task.as_str())
    .bind(enabled)
    .bind(model)
    .bind(&fallbacks)
    .bind(temp)
    .bind(max_out)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("ai.route.update").target("llm_route", task.as_str()).details(json!({
            "enabled": enabled, "model_id": model, "fallback_model_ids": fallbacks, "temperature": temp, "max_output_tokens": max_out,
        })),
    )
    .await?;
    tx.commit().await?;
    rebuild(&st).await;
    let all = routes_json(&st).await?;
    let one = all.into_iter().find(|r| r["task"] == task.as_str()).unwrap_or(Value::Null);
    Ok(axum::Json(one))
}

// ---------------------------------------------------------------- policy

/// Changing what may leave the server (`local_only`, the data policies)
/// needs the admin-only `ai:egress`; other policy fields need `ai:write`.
pub fn require_egress_for(auth: &AuthContext, old: &AiPolicy, new: &AiPolicy) -> ApiResult<()> {
    let changed = old.egress_changes(new);
    if changed.is_empty() {
        return Ok(());
    }
    if auth.has(Permission::AiEgress) {
        return auth.require_session();
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        format!("missing permission {} (needed to change {})", Permission::AiEgress.as_str(), changed.join(", ")),
    )
    .with_details(json!({ "required": Permission::AiEgress.as_str(), "fields": changed })))
}

async fn get_policy(_a: Authorized<perm::AiRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(AiPolicy::load(&st.settings)))
}

async fn put_policy(
    auth: Authorized<perm::AiWrite>,
    State(st): State<AppState>,
    Json(b): Json<PolicyPatch>,
) -> ApiResult<impl IntoResponse> {
    let old = AiPolicy::load(&st.settings);
    let mut new = old.clone();
    b.apply(&mut new).map_err(|(f, m)| ApiError::validation(f, m))?;
    require_egress_for(&auth, &old, &new)?;
    let mut tx = st.db.begin().await?;
    if let Err(e) = new.store(&st.settings, &mut tx, Some(auth.user_id)).await {
        drop(tx);
        let _ = st.settings.reload(&st.db).await;
        return Err(settings_err(e));
    }
    let r =
        audit::append(&mut tx, &auth.audit("ai.policy.update").target("settings", "ai").details(json!({ "old": old, "new": new }))).await;
    let r = match r {
        Ok(_) => tx.commit().await,
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        let _ = st.settings.reload(&st.db).await;
        return Err(e.into());
    }
    if let Some(s) = ai_service::service(&st) {
        s.sync_policy(&new);
    }
    rebuild(&st).await;
    Ok(axum::Json(new))
}

// ---------------------------------------------------------------- analyses

const ANALYSIS_SELECT: &str = "SELECT a.id, a.incident_id, a.task, a.provider_id, a.provider_name, a.model, a.status, a.result, a.verdict,
    a.severity, a.confidence, a.request_meta, a.error, a.prompt_tokens, a.completion_tokens, a.duration_ms, a.requested_by,
    u.username AS requested_by_name, a.created_at
    FROM ai_analyses a LEFT JOIN users u ON u.id = a.requested_by";

fn analysis_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    let meta: Value = r.try_get("request_meta")?;
    let sev: Option<i16> = r.try_get("severity")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "incident_id": r.try_get::<Option<Uuid>, _>("incident_id")?,
        "task": r.try_get::<String, _>("task")?,
        "provider_id": r.try_get::<Option<Uuid>, _>("provider_id")?,
        "provider_name": r.try_get::<String, _>("provider_name")?,
        "model": r.try_get::<String, _>("model")?,
        "status": r.try_get::<String, _>("status")?,
        "result": r.try_get::<Value, _>("result")?,
        "verdict": r.try_get::<Option<String>, _>("verdict")?,
        "severity": sev.map(super::common::severity_str),
        "confidence": r.try_get::<Option<f32>, _>("confidence")?,
        "injection_suspected": meta.get("injection_suspected").and_then(Value::as_bool).unwrap_or(false),
        "request_meta": meta,
        "error": r.try_get::<String, _>("error")?,
        "prompt_tokens": r.try_get::<Option<i32>, _>("prompt_tokens")?,
        "completion_tokens": r.try_get::<Option<i32>, _>("completion_tokens")?,
        "duration_ms": r.try_get::<Option<i32>, _>("duration_ms")?,
        "requested_by": r.try_get::<Option<Uuid>, _>("requested_by")?,
        "requested_by_name": r.try_get::<Option<String>, _>("requested_by_name")?,
        "automatic": r.try_get::<Option<Uuid>, _>("requested_by")?.is_none() && meta.get("trigger").and_then(Value::as_str) == Some("automatic"),
        "advisory": true,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
    }))
}

#[derive(Deserialize)]
struct AnalysisQuery {
    incident_id: Option<Uuid>,
    status: Option<String>,
    task: Option<String>,
}

async fn list_analyses(
    _a: Authorized<perm::AiRead>,
    State(st): State<AppState>,
    Query(q): Query<AnalysisQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let statuses = comma_list(q.status.as_deref());
    let tasks = comma_list(q.task.as_deref());
    let where_ = "WHERE ($1::uuid IS NULL OR a.incident_id = $1) AND (cardinality($2::text[]) = 0 OR a.status = ANY($2))
        AND (cardinality($3::text[]) = 0 OR a.task = ANY($3))";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM ai_analyses a {where_}"))
        .bind(q.incident_id)
        .bind(&statuses)
        .bind(&tasks)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("{ANALYSIS_SELECT} {where_} ORDER BY a.created_at DESC LIMIT $4 OFFSET $5"))
        .bind(q.incident_id)
        .bind(&statuses)
        .bind(&tasks)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(analysis_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn get_analysis(_a: Authorized<perm::AiRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let r = sqlx::query(sqlf!("{ANALYSIS_SELECT} WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("analysis"))?;
    Ok(axum::Json(analysis_json(&r)?))
}

/// `{id}` of the incident routes: UUID, `INC-000042` or the number (the
/// same resolution as every other `/incidents/{id}/...` route).
async fn resolve_incident(st: &AppState, key: &str) -> ApiResult<Uuid> {
    let mut conn = st.db.acquire().await?;
    super::incidents::resolve(&mut conn, key).await
}

async fn incident_analyses(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Path(key): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let id = resolve_incident(&st, &key).await?;
    let rows = sqlx::query(sqlf!("{ANALYSIS_SELECT} WHERE a.incident_id = $1 ORDER BY a.created_at DESC LIMIT 200"))
        .bind(id)
        .fetch_all(&st.db)
        .await?;
    Ok(axum::Json(rows.iter().map(analysis_json).collect::<Result<Vec<_>, _>>()?))
}

/// Tasks accepted by `POST /incidents/{id}/analyze`.
const ON_DEMAND: [AiTask; 5] =
    [AiTask::Investigation, AiTask::Classification, AiTask::Verification, AiTask::Explanation, AiTask::Recommendation];

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AnalyzeBody {
    task: Option<String>,
    model_id: Option<Uuid>,
}

async fn analyze(
    auth: Authorized<perm::AiAnalyze>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<impl IntoResponse> {
    // the body is optional: empty = defaults
    let b: AnalyzeBody = if body.iter().all(u8::is_ascii_whitespace) {
        AnalyzeBody::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?
    };
    let s = svc(&st)?;
    let id = resolve_incident(&st, &key).await?;
    let policy = AiPolicy::load(&st.settings);
    if !policy.enabled || !ai_service::analysis_module_enabled(&st).await {
        return Err(ApiError::conflict("ai_disabled", "AI analysis is disabled (AI policy or the ai.analysis module)"));
    }
    let task = match b.task.as_deref() {
        None | Some("") => ai_service::auto_task(&s).unwrap_or(AiTask::Investigation),
        Some(t) => {
            let t: AiTask = t.parse().map_err(|_| ApiError::validation("task", format!("unknown task {t:?}")))?;
            if !ON_DEMAND.contains(&t) {
                return Err(ApiError::validation(
                    "task",
                    "task must be investigation, classification, verification, explanation or recommendation",
                ));
            }
            t
        }
    };
    match b.model_id {
        Some(m) => {
            let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_models WHERE id = $1)").bind(m).fetch_one(&st.db).await?;
            if !ok {
                return Err(ApiError::validation("model_id", "unknown model id"));
            }
        }
        None if !s.route_usable(task) => {
            return Err(ApiError::conflict("no_route", format!("no usable model is routed for the {task} task (PUT /ai/routes/{task})")));
        }
        None => {}
    }
    let analysis_id = Uuid::now_v7();
    let job = Job { analysis_id, incident_id: id, task, model_id: b.model_id, requested_by: Some(auth.user_id), automatic: false };
    // the job is sent after the commit, so that its result is not overwritten by 'pending'
    let Some(slot) = s.reserve() else {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "queue_full", "the AI analysis queue is full; try again later")
            .with_retry_after(30));
    };
    let mut tx = st.db.begin().await?;
    if ai_service::worker::is_verdict_task(task) {
        sqlx::query("UPDATE incidents SET ai_status = 'pending' WHERE id = $1").bind(id).execute(&mut *tx).await?;
    }
    audit::append(
        &mut tx,
        &auth.audit("ai.analyze").target("incident", id).details(json!({
            "task": task.as_str(), "model_id": b.model_id, "analysis_id": analysis_id,
        })),
    )
    .await?;
    tx.commit().await?;
    slot.send(job);
    Ok((StatusCode::ACCEPTED, axum::Json(json!({ "analysis_id": analysis_id, "task": task.as_str(), "status": "queued" }))))
}
