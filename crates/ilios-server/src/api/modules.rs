//! Server module registry, plugin installation and trusted signers
//! (REST.md "Modules and plugins").
//!
//! * Built-in modules: `core.server` (cannot be disabled), `ai.*`,
//!   `notify.*` (switches honoured by the AI and notification services) and
//!   the pipeline's detection modules (`detect.*` switches are applied by
//!   `pipeline::reload_modules`; `core.incidents`/`core.remediation` are
//!   always on).
//! * `ai.analysis` settings are the AI policy (`/ai/policy`), validated
//!   against the module's `config_schema`.
//! * Plugins: uploaded packages are parsed, verified against
//!   `trusted_signers`, stored under `<data_dir>/plugins` and always
//!   installed **disabled**. Enabling requires `signature_status = verified`
//!   (re-checked against the stored file) and enabled dependencies.

use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use chrono::{DateTime, Utc};
use ilios_core::{HealthState, ModuleHealth, ModuleManifest};
use ilios_plugin::{Package, PackageLimits, SignatureStatus};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::bounded;
use crate::agents::config::{MASKED, mask_secrets};
use crate::ai_service::policy::{AiPolicy, PolicyPatch};
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::plugins::{self, health};
use crate::state::AppState;

/// Largest accepted upload (package limit plus multipart overhead).
fn max_upload() -> usize {
    PackageLimits::default().max_package_bytes + 1024 * 1024
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/modules", get(list))
        .route("/modules/install", post(install).layer(DefaultBodyLimit::max(max_upload())))
        .route("/modules/signers", get(list_signers).post(add_signer))
        .route("/modules/signers/{id}", delete(revoke_signer))
        .route("/modules/{id}", get(get_one).patch(update).delete(remove))
}

fn is_pipeline_module(id: &str) -> bool {
    !(id == "core.server" || id.starts_with("ai.") || id.starts_with("notify."))
}

/// Why `PATCH /modules/{id} {enabled}` refuses to switch this module, as
/// `(error code, message)`; `None` when the switch is accepted. The single
/// source of both the PATCH check and the `toggle_supported` flag.
fn toggle_refusal(source: &str, id: &str) -> Option<(&'static str, &'static str)> {
    if source != "builtin" {
        return None;
    }
    if id == "core.server" {
        return Some(("cannot_disable", "the server core module cannot be disabled"));
    }
    if is_pipeline_module(id) && !crate::pipeline::SWITCHABLE_MODULES.contains(&id) {
        return Some((
            "toggle_not_supported",
            "this pipeline module is always on; detection is controlled through the detect.* modules, rules (/rules) and settings (/settings)",
        ));
    }
    None
}

const SELECT: &str = "SELECT m.id, m.name, m.version, m.kind, m.description, m.manifest, m.source, m.enabled, m.settings,
    m.signature_status, m.signer_id, s.name AS signer_name, m.sha256, m.storage_path, m.health, m.installed_at, m.updated_at
    FROM modules m LEFT JOIN trusted_signers s ON s.id = m.signer_id";

fn module_json(st: &AppState, facts: Option<&health::Facts>, r: &sqlx::postgres::PgRow, full: bool) -> Result<Value, sqlx::Error> {
    let id: String = r.try_get("id")?;
    let source: String = r.try_get("source")?;
    let enabled: bool = r.try_get("enabled")?;
    let stored: Value = r.try_get("health")?;
    let manifest: Value = r.try_get("manifest")?;
    let mut settings: Value = r.try_get("settings")?;
    let health = if source == "builtin" {
        match facts {
            Some(f) => health::builtin_health(f, &id, enabled, &stored),
            None => serde_json::from_value(stored).unwrap_or_default(),
        }
    } else {
        match plugins::manager(st).and_then(|m| m.loaded(&id)) {
            Some(d) if enabled => d.health_snapshot(),
            _ if !enabled => ModuleHealth { state: HealthState::Disabled, ..serde_json::from_value(stored).unwrap_or_default() },
            _ => serde_json::from_value(stored).unwrap_or_default(),
        }
    };
    if id == "ai.analysis" {
        settings = policy_settings(&AiPolicy::load(&st.settings));
    }
    if source == "plugin" {
        settings = mask_secrets(&settings);
    }
    let loaded = plugins::manager(st).is_some_and(|m| m.is_loaded(&id));
    let mut v = json!({
        "id": id,
        "name": r.try_get::<String, _>("name")?,
        "version": r.try_get::<String, _>("version")?,
        "kind": r.try_get::<String, _>("kind")?,
        "description": r.try_get::<String, _>("description")?,
        "source": source,
        "enabled": enabled,
        "settings": settings,
        "signature_status": r.try_get::<String, _>("signature_status")?,
        "signer_id": r.try_get::<Option<Uuid>, _>("signer_id")?,
        "signer_name": r.try_get::<Option<String>, _>("signer_name")?,
        "sha256": r.try_get::<Option<String>, _>("sha256")?,
        "health": health,
        "running": loaded,
        "plugin": manifest.get("plugin"),
        "settings_supported": source == "plugin" || id == "ai.analysis",
        "toggle_supported": toggle_refusal(&source, &id).is_none(),
        "installed_at": r.try_get::<DateTime<Utc>, _>("installed_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    });
    if full {
        v["manifest"] = manifest;
    } else {
        v["platforms"] = manifest.get("platforms").cloned().unwrap_or(Value::Null);
        v["dependencies"] = manifest.get("dependencies").cloned().unwrap_or(Value::Null);
    }
    Ok(v)
}

/// The AI policy rendered as `ai.analysis` settings.
fn policy_settings(p: &AiPolicy) -> Value {
    let mut v = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
    // the module schema has no "never" threshold; null is shown as-is
    if let Some(o) = v.as_object_mut()
        && o.get("daily_token_budget").is_some_and(Value::is_null)
    {
        o.insert("daily_token_budget".into(), Value::Null);
    }
    v
}

#[derive(Deserialize)]
struct ListQuery {
    kind: Option<String>,
    source: Option<String>,
}

async fn list(_a: Authorized<perm::ModulesRead>, State(st): State<AppState>, Query(q): Query<ListQuery>) -> ApiResult<impl IntoResponse> {
    let facts = health::load_facts(&st).await.ok();
    let rows = sqlx::query(sqlf!(
        "{SELECT} WHERE ($1::text IS NULL OR m.kind = $1) AND ($2::text IS NULL OR m.source = $2) ORDER BY m.source, m.kind, m.id"
    ))
    .bind(&q.kind)
    .bind(&q.source)
    .fetch_all(&st.db)
    .await?;
    let items = rows.iter().map(|r| module_json(&st, facts.as_ref(), r, false)).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(items))
}

async fn fetch(st: &AppState, id: &str) -> ApiResult<Value> {
    let facts = health::load_facts(st).await.ok();
    let r = sqlx::query(sqlf!("{SELECT} WHERE m.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("module"))?;
    Ok(module_json(st, facts.as_ref(), &r, true)?)
}

async fn get_one(_a: Authorized<perm::ModulesRead>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, &id).await?))
}

/// Manifests of every registered module (for dependency checks).
async fn all_manifests(st: &AppState) -> ApiResult<Vec<(ModuleManifest, bool)>> {
    let rows = sqlx::query("SELECT manifest, enabled FROM modules").fetch_all(&st.db).await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let m: Value = r.try_get("manifest").ok()?;
            let manifest: ModuleManifest = serde_json::from_value(module_part(m)).ok()?;
            Some((manifest, r.try_get("enabled").ok()?))
        })
        .collect())
}

/// Strip the plugin section so the value parses as a `ModuleManifest`.
fn module_part(mut m: Value) -> Value {
    if let Some(o) = m.as_object_mut() {
        o.remove("plugin");
        o.remove("$schema");
    }
    m
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    enabled: Option<bool>,
    settings: Option<Value>,
}

/// Put the stored values back where a client returned the masked form it was
/// shown (or the usual `********`). `Err` names a masked value nothing is
/// stored for.
fn keep_masked(new: &mut Value, stored: Option<&Value>, shown: Option<&Value>, path: &str) -> Result<(), String> {
    match new {
        Value::String(s) => {
            let placeholder = s == MASKED || s == ilios_notify::MASK;
            if placeholder || (shown != stored && shown.and_then(Value::as_str) == Some(s)) {
                match stored {
                    Some(v) => *new = v.clone(),
                    None => return Err(path.trim_start_matches('.').to_string()),
                }
            }
            Ok(())
        }
        Value::Object(o) => o
            .iter_mut()
            .try_for_each(|(k, v)| keep_masked(v, stored.and_then(|s| s.get(k)), shown.and_then(|s| s.get(k)), &format!("{path}.{k}"))),
        Value::Array(a) => {
            let old = |v: Option<&Value>| v.and_then(Value::as_array).cloned().unwrap_or_default();
            let (stored, shown) = (old(stored), old(shown));
            let same_length = a.len() == stored.len();
            a.iter_mut().enumerate().try_for_each(|(i, v)| {
                // An unchanged entry is recognised wherever it moved to. A changed one is matched by position, but not in
                // a list that grew or shrank: it could get the secret of its former neighbour.
                let j = shown.iter().position(|s| s == v).or(same_length.then_some(i));
                keep_masked(v, j.and_then(|j| stored.get(j)), j.and_then(|j| shown.get(j)), &format!("{path}.{i}"))
            })
        }
        _ => Ok(()),
    }
}

async fn update(
    auth: Authorized<perm::ModulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(mut b): Json<UpdateBody>,
) -> ApiResult<impl IntoResponse> {
    let row = sqlx::query("SELECT source, enabled, manifest, settings FROM modules WHERE id = $1")
        .bind(&id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("module"))?;
    let source: String = row.try_get("source")?;
    let was_enabled: bool = row.try_get("enabled")?;
    let manifest: ModuleManifest = serde_json::from_value(module_part(row.try_get("manifest")?)).map_err(ApiError::internal)?;

    if source == "builtin" {
        return update_builtin(&auth, &st, &id, was_enabled, &manifest, b).await;
    }

    // ---- plugin
    let stored: Value = row.try_get("settings")?;
    if let Some(s) = &mut b.settings {
        keep_masked(s, Some(&stored), Some(&mask_secrets(&stored)), "")
            .map_err(|p| ApiError::validation("settings", format!("{p}: masked value given but nothing is stored; enter the value")))?;
        ilios_plugin::validate_settings(&manifest, s).map_err(|e| ApiError::validation("settings", e.to_string()))?;
    }
    let mgr = plugins::manager(&st).ok_or_else(|| ApiError::internal("plugin manager not running"))?;
    let all = all_manifests(&st).await?;
    let enabled_ids: Vec<&str> = all.iter().filter(|(_, e)| *e).map(|(m, _)| m.id.as_str()).collect();
    let manifests: Vec<ModuleManifest> = all.iter().map(|(m, _)| m.clone()).collect();
    let want = b.enabled.unwrap_or(was_enabled);
    if want && !was_enabled {
        // dependencies must already be enabled (no implicit enabling)
        let res = ilios_plugin::resolve_enable_order(&manifests, &[id.as_str()])
            .map_err(|e| ApiError::conflict("dependency_error", e.to_string()))?;
        let missing: Vec<&String> = res.order.iter().filter(|m| **m != id && !enabled_ids.contains(&m.as_str())).collect();
        if !missing.is_empty() {
            return Err(ApiError::conflict("dependencies_disabled", "required modules are not enabled; enable them first")
                .with_details(json!({ "missing": missing })));
        }
    }
    if !want && was_enabled {
        let users = ilios_plugin::required_by(&manifests, &enabled_ids, &id);
        if !users.is_empty() {
            return Err(ApiError::conflict("required_by_enabled", "enabled modules depend on this module; disable them first")
                .with_details(json!({ "required_by": users })));
        }
    }
    let mut tx = st.db.begin().await?;
    if let Some(s) = &b.settings {
        sqlx::query("UPDATE modules SET settings = $2, updated_at = now() WHERE id = $1").bind(&id).bind(s).execute(&mut *tx).await?;
    }
    tx.commit().await?;

    if want && !was_enabled {
        if let Err(e) = mgr.load(&st, &id).await {
            let (code, status) = match &e {
                plugins::LoadFailure::NotVerified(_) => ("signature_not_verified", StatusCode::CONFLICT),
                plugins::LoadFailure::Unsupported(_) => ("plugin_kind_unsupported", StatusCode::CONFLICT),
                plugins::LoadFailure::Internal(_) => ("internal", StatusCode::INTERNAL_SERVER_ERROR),
                _ => ("plugin_load_failed", StatusCode::CONFLICT),
            };
            audit::record_best_effort(
                &st.db,
                &auth
                    .audit("module.enable")
                    .target("module", &id)
                    .outcome(audit::Outcome::Denied)
                    .details(json!({ "reason": e.to_string() })),
            )
            .await;
            return Err(ApiError::new(status, code, e.to_string()));
        }
    } else if !want && was_enabled {
        mgr.unload(&st, &id);
    } else if want && b.settings.is_some() {
        let s = plugins::effective_settings(&manifest, b.settings.as_ref().unwrap_or(&Value::Null));
        if let Err(e) = mgr.reconfigure(&id, s).await {
            return Err(ApiError::conflict("plugin_init_failed", format!("settings saved, but the plugin rejected them: {e}")));
        }
    }
    let mut tx = st.db.begin().await?;
    let health = if want { None } else { Some(json!({ "state": "disabled", "detail": "disabled by an operator" })) };
    sqlx::query("UPDATE modules SET enabled = $2, health = COALESCE($3, health), updated_at = now() WHERE id = $1")
        .bind(&id)
        .bind(want)
        .bind(health)
        .execute(&mut *tx)
        .await?;
    let action = match (was_enabled, want) {
        (false, true) => "module.enable",
        (true, false) => "module.disable",
        _ => "module.update",
    };
    audit::append(
        &mut tx,
        &auth.audit(action).target("module", &id).details(json!({
            "enabled": want, "settings": b.settings.as_ref().map(mask_secrets), "source": "plugin",
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(axum::Json(fetch(&st, &id).await?))
}

async fn update_builtin(
    auth: &AuthContext,
    st: &AppState,
    id: &str,
    was_enabled: bool,
    manifest: &ModuleManifest,
    b: UpdateBody,
) -> ApiResult<axum::Json<Value>> {
    if let Some(s) = &b.settings {
        if id != "ai.analysis" {
            return Err(ApiError::conflict(
                "settings_not_supported",
                "this built-in module has no settings here; use /settings, /ai or /notifications",
            ));
        }
        ilios_plugin::validate_settings(manifest, s).map_err(|e| ApiError::validation("settings", e.to_string()))?;
    }
    if let Some(e) = b.enabled
        && e != was_enabled
        && let Some((code, message)) = toggle_refusal("builtin", id)
    {
        return Err(ApiError::conflict(code, message));
    }
    let mut tx = st.db.begin().await?;
    let mut policy_change = None;
    if let Some(s) = &b.settings {
        // ai.analysis settings == AI policy
        let mut s = s.clone();
        if let Some(o) = s.as_object_mut()
            && o.get("daily_token_budget").and_then(Value::as_i64) == Some(0)
        {
            o.insert("daily_token_budget".into(), Value::Null);
        }
        let patch: PolicyPatch = serde_json::from_value(s).map_err(|e| ApiError::validation("settings", e.to_string()))?;
        let old = AiPolicy::load(&st.settings);
        let mut new = old.clone();
        patch.apply(&mut new).map_err(|(f, m)| ApiError::validation(f, m))?;
        super::ai::require_egress_for(auth, &old, &new)?;
        if let Err(e) = new.store(&st.settings, &mut tx, Some(auth.user_id)).await {
            drop(tx);
            let _ = st.settings.reload(&st.db).await;
            return Err(ApiError::validation("settings", e.to_string()));
        }
        policy_change = Some((old, new));
    }
    let enabled = b.enabled.unwrap_or(was_enabled);
    sqlx::query("UPDATE modules SET enabled = $2, updated_at = now() WHERE id = $1").bind(id).bind(enabled).execute(&mut *tx).await?;
    let action = match (was_enabled, enabled) {
        (false, true) => "module.enable",
        (true, false) => "module.disable",
        _ => "module.update",
    };
    let r = audit::append(
        &mut tx,
        &auth.audit(action).target("module", id).details(json!({
            "enabled": enabled, "source": "builtin",
            "ai_policy": policy_change.as_ref().map(|(o, n)| json!({ "old": o, "new": n })),
        })),
    )
    .await;
    let r = match r {
        Ok(_) => tx.commit().await,
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        let _ = st.settings.reload(&st.db).await;
        return Err(e.into());
    }
    if let Some(ai) = crate::ai_service::service(st) {
        if let Some((_, new)) = &policy_change {
            ai.sync_policy(new);
        }
        let _ = ai.rebuild(st).await;
    }
    if let Some(n) = crate::notify_service::service(st) {
        let _ = n.reload(st).await;
    }
    if crate::pipeline::SWITCHABLE_MODULES.contains(&id)
        && let Err(e) = crate::pipeline::reload_modules(st).await
    {
        tracing::error!(module = id, "applying the detection module switch failed: {e:#}");
    }
    health::persist_builtin_health(st).await;
    Ok(axum::Json(fetch(st, id).await?))
}

async fn remove(auth: Authorized<perm::ModulesWrite>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    let row = sqlx::query("SELECT source, storage_path, enabled FROM modules WHERE id = $1")
        .bind(&id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("module"))?;
    if row.try_get::<String, _>("source")? != "plugin" {
        return Err(ApiError::conflict("builtin_module", "built-in modules cannot be deleted"));
    }
    let all = all_manifests(&st).await?;
    let enabled_ids: Vec<&str> = all.iter().filter(|(_, e)| *e).map(|(m, _)| m.id.as_str()).collect();
    let manifests: Vec<ModuleManifest> = all.iter().map(|(m, _)| m.clone()).collect();
    let users = ilios_plugin::required_by(&manifests, &enabled_ids, &id);
    if !users.is_empty() {
        return Err(ApiError::conflict("required_by_enabled", "enabled modules depend on this plugin; disable them first")
            .with_details(json!({ "required_by": users })));
    }
    if let Some(m) = plugins::manager(&st) {
        m.unload(&st, &id);
    }
    let path: Option<String> = row.try_get("storage_path")?;
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM modules WHERE id = $1").bind(&id).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("module.delete").target("module", &id).details(json!({ "storage_path": path }))).await?;
    tx.commit().await?;
    if let Some(p) = path.filter(|p| !p.is_empty() && !p.contains(['/', '\\']) && !p.contains(".."))
        && let Err(e) = tokio::fs::remove_file(plugins::plugin_dir(&st).join(&p)).await
    {
        tracing::warn!(plugin = %id, "removing the plugin package file: {e}");
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn install(auth: Authorized<perm::ModulesWrite>, State(st): State<AppState>, mut mp: Multipart) -> ApiResult<impl IntoResponse> {
    let limit = PackageLimits::default().max_package_bytes;
    let mut bytes: Option<Vec<u8>> = None;
    while let Some(mut field) = mp.next_field().await.map_err(|e| ApiError::bad_request(format!("multipart: {e}")))? {
        if field.name() != Some("file") {
            continue;
        }
        let mut buf = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(|e| ApiError::bad_request(format!("upload: {e}")))? {
            if buf.len() + chunk.len() > limit {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too_large",
                    format!("plugin packages are limited to {limit} bytes"),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        bytes = Some(buf);
    }
    let bytes = bytes.ok_or_else(|| ApiError::validation("file", "multipart field \"file\" (plugin package) is required"))?;
    let pkg = Package::parse(&bytes).map_err(|e| ApiError::validation("file", format!("invalid plugin package: {e}")))?;
    let signers = plugins::trusted_signers(&st.db).await.map_err(ApiError::internal)?;
    let status = pkg.verify(&signers);
    let m = pkg.manifest();
    let id = m.module.id.clone();
    let exists: Option<String> = sqlx::query_scalar("SELECT source FROM modules WHERE id = $1").bind(&id).fetch_optional(&st.db).await?;
    if let Some(src) = exists {
        return Err(if src == "builtin" {
            ApiError::conflict("id_reserved", format!("{id} is a built-in module id"))
        } else {
            ApiError::conflict("already_installed", format!("plugin {id} is already installed; delete it first to replace it"))
        });
    }
    let sha = pkg.sha256().to_string();
    let file = format!("{}-{}-{}.ilpkg", sanitize(&id), sanitize(&m.module.version), &sha[..16.min(sha.len())]);
    let dir = plugins::plugin_dir(&st);
    crate::fsutil::create_private_dir(&dir).map_err(ApiError::internal)?;
    let path = dir.join(&file);
    {
        let (path, bytes) = (path.clone(), bytes.clone());
        tokio::task::spawn_blocking(move || crate::fsutil::write_private_file(&path, &bytes))
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
    }
    let signer_id = match &status {
        SignatureStatus::Verified { signer } => Some(signer.id),
        _ => None,
    };
    let manifest_json = serde_json::to_value(m).map_err(ApiError::internal)?;
    let mut tx = st.db.begin().await?;
    let res = sqlx::query(
        "INSERT INTO modules (id, name, version, kind, description, manifest, source, enabled, settings, signature_status, signer_id,
            sha256, storage_path, health, installed_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'plugin', false, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(&id)
    .bind(&m.module.name)
    .bind(&m.module.version)
    .bind(m.module.kind.as_str())
    .bind(&m.module.description)
    .bind(&manifest_json)
    .bind(&m.module.default_settings)
    .bind(status.as_db_str())
    .bind(signer_id)
    .bind(&sha)
    .bind(&file)
    .bind(json!({ "state": "disabled", "detail": "installed; not enabled" }))
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await;
    if let Err(e) = res {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e.into());
    }
    audit::append(
        &mut tx,
        &auth.audit("module.install").target("module", &id).details(json!({
            "version": m.module.version, "sha256": sha, "signature_status": status.as_db_str(),
            "signer_id": signer_id, "plugin_kind": m.plugin.plugin_kind, "size": bytes.len(),
        })),
    )
    .await?;
    tx.commit().await?;
    let mut v = fetch(&st, &id).await?;
    v["signature"] = serde_json::to_value(&status).unwrap_or(Value::Null);
    Ok((StatusCode::CREATED, axum::Json(v)))
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' { c } else { '_' }).take(96).collect()
}

// ---------------------------------------------------------------- signers

async fn list_signers(_a: Authorized<perm::ModulesRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(
        "SELECT s.id, s.name, s.public_key, s.added_by, u.username AS added_by_name, s.added_at, s.revoked_at,
                (SELECT count(*) FROM modules m WHERE m.signer_id = s.id) AS plugin_count
         FROM trusted_signers s LEFT JOIN users u ON u.id = s.added_by ORDER BY s.added_at",
    )
    .fetch_all(&st.db)
    .await?;
    let items = rows
        .iter()
        .map(|r| {
            let pk: String = r.try_get("public_key")?;
            let key_id = ilios_plugin::signature::decode_public_key(&pk).map(|k| ilios_plugin::signature::key_id(&k)).unwrap_or_default();
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "name": r.try_get::<String, _>("name")?,
                "public_key": pk,
                "key_id": key_id,
                "added_by": r.try_get::<Option<Uuid>, _>("added_by")?,
                "added_by_name": r.try_get::<Option<String>, _>("added_by_name")?,
                "added_at": r.try_get::<DateTime<Utc>, _>("added_at")?,
                "revoked_at": r.try_get::<Option<DateTime<Utc>>, _>("revoked_at")?,
                "plugin_count": r.try_get::<i64, _>("plugin_count")?,
            }))
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(axum::Json(items))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerBody {
    name: String,
    public_key: String,
}

/// Re-verify every installed plugin (after the signer set changed).
async fn reverify_all(st: &AppState) -> Vec<(String, String)> {
    let Ok(signers) = plugins::trusted_signers(&st.db).await else { return Vec::new() };
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM modules WHERE source = 'plugin'").fetch_all(&st.db).await.unwrap_or_default();
    let mut out = Vec::new();
    for id in ids {
        match plugins::reverify(st, &id, &signers).await {
            Ok((_, s)) => out.push((id, s.as_db_str().to_string())),
            Err(e) => tracing::warn!(plugin = %id, "re-verifying plugin: {e:#}"),
        }
    }
    out
}

async fn add_signer(
    auth: Authorized<perm::PkiManage>,
    State(st): State<AppState>,
    Json(b): Json<SignerBody>,
) -> ApiResult<impl IntoResponse> {
    let name = bounded("name", &b.name, 128)?;
    if name.is_empty() {
        return Err(ApiError::validation("name", "name is required"));
    }
    let key = ilios_plugin::signature::decode_public_key(&b.public_key)
        .map_err(|e| ApiError::validation("public_key", format!("not a base64 Ed25519 public key: {e}")))?;
    let pk = ilios_plugin::signature::encode_public_key(&key);
    let key_id = ilios_plugin::signature::key_id(&key);
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let dup: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM trusted_signers WHERE name = $1 OR public_key = $2)")
        .bind(&name)
        .bind(&pk)
        .fetch_one(&mut *tx)
        .await?;
    if dup {
        return Err(ApiError::conflict("already_exists", "a signer with this name or key already exists"));
    }
    sqlx::query("INSERT INTO trusted_signers (id, name, public_key, added_by) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(&name)
        .bind(&pk)
        .bind(auth.user_id)
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &auth.audit("signer.add").target("trusted_signer", id).details(json!({ "name": name, "key_id": key_id })))
        .await?;
    tx.commit().await?;
    let statuses = reverify_all(&st).await;
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({
            "id": id, "name": name, "public_key": pk, "key_id": key_id, "revoked_at": null,
            "plugins": statuses.into_iter().map(|(i, s)| json!({ "id": i, "signature_status": s })).collect::<Vec<_>>(),
        })),
    ))
}

async fn revoke_signer(
    auth: Authorized<perm::PkiManage>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("UPDATE trusted_signers SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let name = name.ok_or_else(|| ApiError::not_found("signer"))?;
    let disabled: Vec<String> = sqlx::query_scalar(
        "UPDATE modules SET enabled = false, signature_status = 'untrusted_signer', updated_at = now(),
            health = '{\"state\": \"disabled\", \"detail\": \"signer revoked\"}'::jsonb
         WHERE source = 'plugin' AND signer_id = $1 AND enabled RETURNING id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("signer.revoke").target("trusted_signer", id).details(json!({ "name": name, "disabled_plugins": disabled })),
    )
    .await?;
    tx.commit().await?;
    if let Some(m) = plugins::manager(&st) {
        for p in &disabled {
            m.unload(&st, p);
        }
    }
    reverify_all(&st).await;
    Ok(axum::Json(json!({ "id": id, "name": name, "revoked": true, "disabled_plugins": disabled })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keep(mut new: Value, stored: &Value) -> Result<Value, String> {
        keep_masked(&mut new, Some(stored), Some(&mask_secrets(stored)), "").map(|()| new)
    }

    #[test]
    fn masked_settings_keep_the_stored_value() {
        let stored = json!({ "api_token": "s3cret", "url": "https://u:pw@h/x", "n": 1 });
        let shown = mask_secrets(&stored);
        assert!(!shown.to_string().contains("s3cret") && !shown.to_string().contains("pw@"), "{shown}");
        assert_eq!(keep(shown, &stored).unwrap(), stored, "saving what was shown changes nothing");
        let edited = json!({ "api_token": "********", "url": "https://other/x", "n": 2 });
        assert_eq!(keep(edited, &stored).unwrap(), json!({ "api_token": "s3cret", "url": "https://other/x", "n": 2 }));
        assert_eq!(keep(json!({ "api_token": "new" }), &stored).unwrap(), json!({ "api_token": "new" }));
        assert_eq!(keep(json!({ "x": { "token": "***" } }), &stored), Err("x.token".into()));
    }

    #[test]
    fn list_entries_never_get_a_neighbours_secret() {
        let stored = json!([{ "url": "https://a", "token": "A" }, { "url": "https://b", "token": "B" }]);
        assert_eq!(keep(json!([{ "url": "https://b", "token": "***" }]), &stored).unwrap(), json!([{ "url": "https://b", "token": "B" }]));
        assert_eq!(keep(json!([{ "url": "https://c", "token": "***" }]), &stored), Err("0.token".into()));
    }
}
