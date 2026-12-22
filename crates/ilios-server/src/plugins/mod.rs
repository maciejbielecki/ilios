//! Module registry and plugin host (ARCHITECTURE.md §4, §7).
//!
//! * At start the `modules` table is seeded with the built-in server modules
//!   (`core.server`, `ai.*`, `notify.*` and the PIPELINE detection modules);
//!   their health is computed from live data ([`health`]) and persisted
//!   periodically.
//! * Plugins (`source = plugin`) are stored under `<data_dir>/plugins`, always
//!   installed disabled, and only executed when their package verifies
//!   against `trusted_signers` (checked again on every load). Enabled
//!   detection plugins run in the `ilios_plugin` WebAssembly sandbox on
//!   blocking threads through the pipeline's external-detector hook; a plugin
//!   that keeps failing is auto-disabled.

pub mod detector;
pub mod health;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ilios_core::{HealthState, ModuleHealth, ModuleKind, ModuleManifest};
use ilios_plugin::{Limits, Package, PluginHost, SignaturePolicy, SignatureStatus, TrustedSigner};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::Notify;

use crate::audit::{self, AuditEntry};
use crate::pipeline::hooks::external_detectors;
use crate::state::AppState;

pub use detector::PluginDetector;

/// Interval of the health persistence loop.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(15);

/// Handle registered in `AppState::ext`.
#[derive(Default)]
pub struct PluginManager {
    loaded: Mutex<HashMap<String, Arc<PluginDetector>>>,
    /// Woken when a plugin fails (auto-disable is then persisted at once).
    pub poke: Arc<Notify>,
    lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for PluginManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PluginManager")
    }
}

/// The plugin manager, if started.
pub fn manager(state: &AppState) -> Option<Arc<PluginManager>> {
    state.ext.get::<PluginManager>()
}

/// `<data_dir>/plugins`.
pub fn plugin_dir(state: &AppState) -> PathBuf {
    state.config.server.data_dir.join("plugins")
}

/// Manifest of the server itself.
pub fn core_manifest() -> ModuleManifest {
    let mut m = ModuleManifest::new(
        "core.server",
        "ILIOS management server",
        env!("CARGO_PKG_VERSION"),
        ModuleKind::Core,
        "Central management server: REST API, agent gRPC, ingestion, incident pipeline, AI, notifications, plugins.",
    );
    m.enabled_by_default = true;
    m.docs = "Always enabled; cannot be disabled.".into();
    m
}

/// Every built-in server module manifest.
pub fn builtin_manifests() -> Vec<ModuleManifest> {
    let mut v = vec![core_manifest()];
    v.extend(ilios_ai::ai_modules());
    v.extend(ilios_notify::notify_modules());
    v.extend(crate::pipeline::module_manifests());
    v
}

/// Upsert built-in modules (keeping `enabled`/`settings`) and remove stale ones.
pub async fn seed_builtins(state: &AppState) -> anyhow::Result<()> {
    let manifests = builtin_manifests();
    let mut tx = state.db.begin().await?;
    let mut ids = Vec::new();
    for m in &manifests {
        // built-ins are checked with the core rules; the stricter plugin
        // validator also requires default_settings to satisfy the schema,
        // which the ai.<kind> manifests do not (their `name` is per provider)
        if let Err(e) = m.validate() {
            tracing::warn!(module = %m.id, "built-in module manifest invalid, not registered: {e}");
            continue;
        }
        ids.push(m.id.clone());
        sqlx::query(
            "INSERT INTO modules (id, name, version, kind, description, manifest, source, enabled, settings, signature_status, health)
             VALUES ($1, $2, $3, $4, $5, $6, 'builtin', true, $7, 'builtin', '{}')
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, version = EXCLUDED.version, kind = EXCLUDED.kind,
                description = EXCLUDED.description, manifest = EXCLUDED.manifest, updated_at = now()
             WHERE modules.source = 'builtin'",
        )
        .bind(&m.id)
        .bind(&m.name)
        .bind(&m.version)
        .bind(m.kind.as_str())
        .bind(&m.description)
        .bind(serde_json::to_value(m)?)
        .bind(&m.default_settings)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM modules WHERE source = 'builtin' AND NOT (id = ANY($1))").bind(&ids).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// All trusted signers (revoked ones included, so verification reports them as untrusted).
pub async fn trusted_signers(db: &sqlx::PgPool) -> anyhow::Result<Vec<TrustedSigner>> {
    let rows = sqlx::query("SELECT id, name, public_key, revoked_at FROM trusted_signers").fetch_all(db).await?;
    rows.into_iter()
        .map(|r| {
            Ok(TrustedSigner {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                public_key: r.try_get("public_key")?,
                revoked_at: r.try_get("revoked_at")?,
            })
        })
        .collect()
}

/// Read and parse a stored plugin package.
pub async fn read_package(state: &AppState, storage_path: &str) -> anyhow::Result<Package> {
    // storage paths are file names we generated; refuse anything else
    if storage_path.contains(['/', '\\']) || storage_path.contains("..") || storage_path.is_empty() {
        anyhow::bail!("invalid plugin storage path");
    }
    let bytes = tokio::fs::read(plugin_dir(state).join(storage_path)).await?;
    Ok(Package::parse(&bytes)?)
}

/// Re-verify one plugin's stored package and persist the signature status.
/// Returns the package and its status.
pub async fn reverify(state: &AppState, id: &str, signers: &[TrustedSigner]) -> anyhow::Result<(Package, SignatureStatus)> {
    let row =
        sqlx::query("SELECT storage_path, sha256 FROM modules WHERE id = $1 AND source = 'plugin'").bind(id).fetch_one(&state.db).await?;
    let path: Option<String> = row.try_get("storage_path")?;
    let pkg = read_package(state, path.as_deref().unwrap_or_default()).await?;
    let mut status = pkg.verify(signers);
    let sha: Option<String> = row.try_get("sha256")?;
    if sha.as_deref() != Some(pkg.sha256()) {
        status = SignatureStatus::Invalid { reason: "stored package does not match the installed sha256".into() };
    }
    let signer = match &status {
        SignatureStatus::Verified { signer } => Some(signer.id),
        _ => None,
    };
    sqlx::query("UPDATE modules SET signature_status = $2, signer_id = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status.as_db_str())
        .bind(signer)
        .execute(&state.db)
        .await?;
    Ok((pkg, status))
}

fn health_json(h: &ModuleHealth) -> Value {
    serde_json::to_value(h).unwrap_or_else(|_| json!({}))
}

/// Settings for `init`: stored settings over the manifest defaults.
pub fn effective_settings(manifest: &ModuleManifest, stored: &Value) -> Value {
    let mut out = manifest.default_settings.clone();
    if let (Some(o), Some(s)) = (out.as_object_mut(), stored.as_object()) {
        for (k, v) in s {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

impl PluginManager {
    pub fn is_loaded(&self, id: &str) -> bool {
        self.loaded.lock().map(|l| l.contains_key(id)).unwrap_or(false)
    }

    pub fn loaded(&self, id: &str) -> Option<Arc<PluginDetector>> {
        self.loaded.lock().ok().and_then(|l| l.get(id).cloned())
    }

    fn loaded_all(&self) -> Vec<Arc<PluginDetector>> {
        self.loaded.lock().map(|l| l.values().cloned().collect()).unwrap_or_default()
    }

    /// Verify, instantiate and initialise a plugin, then register it with the
    /// pipeline. `Err` carries a user-facing reason (never secrets).
    pub async fn load(&self, state: &AppState, id: &str) -> Result<(), LoadFailure> {
        let _g = self.lock.lock().await;
        let signers = trusted_signers(&state.db).await.map_err(LoadFailure::internal)?;
        let (pkg, status) = reverify(state, id, &signers).await.map_err(|e| LoadFailure::Package(format!("{e:#}")))?;
        if !status.is_verified() {
            return Err(LoadFailure::NotVerified(status.as_db_str().to_string()));
        }
        if pkg.manifest().plugin.plugin_kind != ilios_plugin::PluginKind::Detection {
            return Err(LoadFailure::Unsupported("only detection plugins can run on this server".into()));
        }
        let stored: Value = sqlx::query_scalar("SELECT settings FROM modules WHERE id = $1")
            .bind(id)
            .fetch_one(&state.db)
            .await
            .map_err(LoadFailure::internal)?;
        let settings = effective_settings(&pkg.manifest().module, &stored);
        let plugin = tokio::task::spawn_blocking(move || {
            let mut p = PluginHost::load_package(&pkg, &signers, Limits::default(), SignaturePolicy::RequireVerified)
                .map_err(|e| LoadFailure::Load(e.to_string()))?;
            p.init(&settings).map_err(|e| LoadFailure::Load(e.to_string()))?;
            Ok::<_, LoadFailure>(p)
        })
        .await
        .map_err(LoadFailure::internal)??;
        let det = Arc::new(PluginDetector::new(plugin, self.poke.clone()));
        let health = det.health_snapshot();
        if let Ok(mut l) = self.loaded.lock() {
            l.insert(id.to_string(), det.clone());
        }
        external_detectors(state).register(det);
        sqlx::query("UPDATE modules SET health = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(health_json(&health))
            .execute(&state.db)
            .await
            .map_err(LoadFailure::internal)?;
        Ok(())
    }

    /// Unregister and drop a plugin instance.
    pub fn unload(&self, state: &AppState, id: &str) {
        let det = self.loaded.lock().ok().and_then(|mut l| l.remove(id));
        if let Some(d) = det {
            external_detectors(state).unregister(d.detector_name());
            d.disable("disabled");
        }
    }

    /// Re-initialise a loaded plugin with new settings.
    pub async fn reconfigure(&self, id: &str, settings: Value) -> Result<(), String> {
        let Some(det) = self.loaded(id) else { return Ok(()) };
        tokio::task::spawn_blocking(move || det.reinit(&settings)).await.map_err(|e| e.to_string())?
    }

    /// Persist plugin health; auto-disable plugins the sandbox disabled.
    pub async fn sync_health(&self, state: &AppState) {
        for det in self.loaded_all() {
            let d = det.clone();
            let Ok((health, auto_disabled)) = tokio::task::spawn_blocking(move || d.health()).await else { continue };
            let id = det.plugin_id().to_string();
            if auto_disabled {
                self.unload(state, &id);
                let res = async {
                    let mut tx = state.db.begin().await?;
                    sqlx::query("UPDATE modules SET enabled = false, health = $2, updated_at = now() WHERE id = $1")
                        .bind(&id)
                        .bind(health_json(&health))
                        .execute(&mut *tx)
                        .await?;
                    audit::append(
                        &mut tx,
                        &AuditEntry::new("module.auto_disable")
                            .target("module", &id)
                            .outcome(audit::Outcome::Failure)
                            .details(json!({ "reason": health.detail })),
                    )
                    .await?;
                    tx.commit().await?;
                    Ok::<_, sqlx::Error>(())
                }
                .await;
                match res {
                    Ok(()) => tracing::warn!(plugin = %id, reason = %health.detail, "plugin auto-disabled after repeated failures"),
                    Err(e) => tracing::error!(plugin = %id, "persisting plugin auto-disable: {e}"),
                }
                continue;
            }
            let _ =
                sqlx::query("UPDATE modules SET health = $2 WHERE id = $1").bind(&id).bind(health_json(&health)).execute(&state.db).await;
        }
    }
}

/// Why a plugin could not be loaded.
#[derive(Debug)]
pub enum LoadFailure {
    NotVerified(String),
    Unsupported(String),
    Package(String),
    Load(String),
    Internal(String),
}

impl LoadFailure {
    fn internal(e: impl std::fmt::Display) -> Self {
        LoadFailure::Internal(e.to_string())
    }
}

impl std::fmt::Display for LoadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadFailure::NotVerified(s) => write!(f, "plugin signature status is {s}; only verified plugins are executed"),
            LoadFailure::Unsupported(s) => f.write_str(s),
            LoadFailure::Package(s) => write!(f, "plugin package: {s}"),
            LoadFailure::Load(s) => write!(f, "plugin could not be started: {s}"),
            LoadFailure::Internal(s) => write!(f, "internal error: {s}"),
        }
    }
}

/// Start: seed built-ins, load enabled plugins, persist health periodically.
pub async fn start(state: AppState) -> anyhow::Result<()> {
    crate::fsutil::create_private_dir(&plugin_dir(&state))?;
    seed_builtins(&state).await?;
    let mgr = Arc::new(PluginManager::default());
    state.ext.insert(mgr.clone());
    // the AI and notification services read the module switches at start too
    if let Some(ai) = crate::ai_service::service(&state) {
        let _ = ai.rebuild(&state).await;
    }
    if let Some(n) = crate::notify_service::service(&state) {
        let _ = n.reload(&state).await;
    }

    let enabled: Vec<String> =
        sqlx::query_scalar("SELECT id FROM modules WHERE source = 'plugin' AND enabled ORDER BY installed_at").fetch_all(&state.db).await?;
    for id in enabled {
        if let Err(e) = mgr.load(&state, &id).await {
            tracing::warn!(plugin = %id, "enabled plugin not started, disabling it: {e}");
            let health = ModuleHealth { state: HealthState::Disabled, detail: e.to_string(), ..Default::default() };
            let _ = sqlx::query("UPDATE modules SET enabled = false, health = $2, updated_at = now() WHERE id = $1")
                .bind(&id)
                .bind(health_json(&health))
                .execute(&state.db)
                .await;
            audit::record_best_effort(
                &state.db,
                &AuditEntry::new("module.auto_disable")
                    .target("module", &id)
                    .outcome(audit::Outcome::Failure)
                    .details(json!({ "reason": e.to_string() })),
            )
            .await;
        }
    }

    let tasks = state.tasks.clone();
    tasks.spawn("plugins.health", move || {
        let (state, mgr, stop) = (state.clone(), mgr.clone(), state.tasks.stop_token());
        async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(HEALTH_INTERVAL) => {}
                    _ = mgr.poke.notified() => {}
                }
                mgr.sync_health(&state).await;
                health::persist_builtin_health(&state).await;
            }
        }
    });
    Ok(())
}
