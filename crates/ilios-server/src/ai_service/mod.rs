//! AI service (ARCHITECTURE.md §6 pipeline step 6, "AI safety rules").
//!
//! * The `ilios_ai::Router` is built from `llm_providers` / `llm_models` /
//!   `llm_routes` and the AI policy (settings `ai.*`) and is rebuilt after
//!   every configuration change ([`AiService::rebuild`]).
//! * A worker subscribes to the domain bus: `IncidentCreated` and
//!   `IncidentUpdated(Escalated)` enqueue an automatic analysis when the
//!   policy allows it; `POST /incidents/{id}/analyze` enqueues on-demand
//!   analyses. The queue is bounded, runs at most [`MAX_CONCURRENT_JOBS`]
//!   jobs at once and de-duplicates automatic jobs per incident.
//! * Every attempt is stored in `ai_analyses`; results only touch the
//!   advisory incident fields (see [`worker`]).
//!
//! Safety: local-only mode is applied to the router before every job (and
//! re-read from the settings, so a change through `/settings` is honoured
//! too); non-local providers are then never contacted. The token budget is a
//! router hook, so a refused call never reaches the provider.

pub mod locality;
pub mod policy;
pub mod worker;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, NaiveDate, Utc};
use ilios_ai::{
    AiTask, Analyzer, AnalyzerOptions, LlmProvider, ModelRef, ProviderConfig, ProviderKind, Route, Router, RouterConfig, SecretString,
    TokenBudget, TokenUsage,
};
use serde_json::Value;
use sqlx::Row;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::bus::{DomainEvent, IncidentChange};
use crate::state::AppState;

pub use policy::AiPolicy;

/// Maximum queued analysis jobs.
pub const QUEUE_CAPACITY: usize = 256;
/// Analyses running at the same time.
pub const MAX_CONCURRENT_JOBS: usize = 2;

/// Daily token budget hook (UTC day). The limit is refreshed from the policy
/// before every job; usage is seeded from `ai_analyses` at start.
#[derive(Debug, Default)]
pub struct DailyBudget {
    /// 0 = unlimited.
    limit: AtomicU64,
    used: Mutex<(Option<NaiveDate>, u64)>,
}

impl DailyBudget {
    pub fn set_limit(&self, limit: Option<u64>) {
        self.limit.store(limit.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn limit(&self) -> Option<u64> {
        let l = self.limit.load(Ordering::Relaxed);
        (l > 0).then_some(l)
    }

    /// Tokens recorded today (UTC).
    pub fn used_today(&self) -> u64 {
        let today = Utc::now().date_naive();
        match self.used.lock() {
            Ok(g) if g.0 == Some(today) => g.1,
            _ => 0,
        }
    }

    fn add(&self, n: u64) {
        let today = Utc::now().date_naive();
        if let Ok(mut g) = self.used.lock() {
            if g.0 != Some(today) {
                *g = (Some(today), 0);
            }
            g.1 = g.1.saturating_add(n);
        }
    }

    fn seed(&self, n: u64) {
        if let Ok(mut g) = self.used.lock() {
            *g = (Some(Utc::now().date_naive()), n);
        }
    }
}

impl TokenBudget for DailyBudget {
    fn check(&self, _task: AiTask, estimated_tokens: u64) -> Result<(), String> {
        let Some(limit) = self.limit() else { return Ok(()) };
        let used = self.used_today();
        if used.saturating_add(estimated_tokens) > limit {
            return Err(format!(
                "daily token budget of {limit} tokens would be exceeded ({used} used today, about {estimated_tokens} needed)"
            ));
        }
        Ok(())
    }

    fn record(&self, _task: AiTask, _provider_id: Uuid, usage: &TokenUsage) {
        self.add(u64::from(usage.total()));
    }
}

/// One analysis job.
#[derive(Debug, Clone)]
pub struct Job {
    /// Id of the `ai_analyses` row of the primary task (returned by the API).
    pub analysis_id: Uuid,
    pub incident_id: Uuid,
    pub task: AiTask,
    /// Run the primary task on this model instead of the task's route.
    pub model_id: Option<Uuid>,
    pub requested_by: Option<Uuid>,
    pub automatic: bool,
}

/// Handle registered in `AppState::ext`.
pub struct AiService {
    router: Arc<Router>,
    budget: Arc<DailyBudget>,
    /// provider id → `updated_at` of the configuration loaded into the router
    loaded: Mutex<HashMap<Uuid, DateTime<Utc>>>,
    rebuild_lock: tokio::sync::Mutex<()>,
    jobs: mpsc::Sender<Job>,
    /// automatic jobs queued or running: incident id → re-run requested
    pending: Mutex<HashMap<Uuid, bool>>,
}

impl std::fmt::Debug for AiService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AiService")
    }
}

/// The running AI service, if started.
pub fn service(state: &AppState) -> Option<Arc<AiService>> {
    state.ext.get::<AiService>()
}

/// A provider row with decrypted secrets (never logged; `ProviderConfig`'s
/// `Debug` masks them).
pub struct ProviderRow {
    pub id: Uuid,
    pub enabled: bool,
    /// Admin override: `is_local` is trusted without the address check.
    pub trusted_endpoint: bool,
    /// A provider that is not local may be reached at a private address.
    pub private_allowed: bool,
    pub updated_at: DateTime<Utc>,
    pub config: ProviderConfig,
}

/// Load one provider (decrypting its API key and extra headers).
pub async fn load_provider(state: &AppState, id: Uuid) -> anyhow::Result<Option<ProviderRow>> {
    let row = sqlx::query(
        "SELECT id, name, kind, base_url, api_key_enc, extra_headers_enc, is_local, trusted_endpoint, private_allowed, enabled, timeout_secs, max_retries, settings, updated_at
         FROM llm_providers WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    row.map(|r| provider_from_row(state, &r)).transpose()
}

fn provider_from_row(state: &AppState, r: &sqlx::postgres::PgRow) -> anyhow::Result<ProviderRow> {
    let id: Uuid = r.try_get("id")?;
    let kind: String = r.try_get("kind")?;
    let kind: ProviderKind = kind.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut cfg = ProviderConfig::new(kind, r.try_get::<String, _>("name")?);
    cfg.base_url = r.try_get("base_url")?;
    cfg.is_local = r.try_get("is_local")?;
    cfg.timeout_secs = r.try_get::<i32, _>("timeout_secs")?.max(1) as u64;
    cfg.max_retries = r.try_get::<i32, _>("max_retries")?.max(0) as u32;
    cfg.settings = r.try_get::<Value, _>("settings")?;
    let rid = id.to_string();
    if let Some(enc) = r.try_get::<Option<Vec<u8>>, _>("api_key_enc")? {
        let key = state.secrets.open_string("llm_providers", "api_key_enc", &rid, &enc)?;
        if !key.is_empty() {
            cfg.api_key = Some(SecretString::new(key.as_str()));
        }
    }
    if let Some(enc) = r.try_get::<Option<Vec<u8>>, _>("extra_headers_enc")? {
        let raw = state.secrets.open_string("llm_providers", "extra_headers_enc", &rid, &enc)?;
        cfg.extra_headers = serde_json::from_str::<BTreeMap<String, String>>(&raw)?;
    }
    Ok(ProviderRow {
        id,
        enabled: r.try_get("enabled")?,
        trusted_endpoint: r.try_get("trusted_endpoint")?,
        private_allowed: r.try_get("private_allowed")?,
        updated_at: r.try_get("updated_at")?,
        config: cfg,
    })
}

/// Build a provider client from a stored configuration. A provider marked
/// local that is not a trusted endpoint gets the address checks of
/// [`locality`]: before every request, and in its resolver. One that is not
/// local reaches private addresses only when an administrator saved it so.
pub fn build(row: &ProviderRow) -> Result<Arc<dyn LlmProvider>, ilios_ai::LlmError> {
    let cfg = &row.config;
    if !cfg.is_local && !row.private_allowed && !row.trusted_endpoint && !locality::proxy_configured() {
        let opts = ilios_ai::BuildOptions { address_filter: Some(locality::is_public_ip), ..Default::default() };
        return ilios_ai::build_provider_with(cfg, opts);
    }
    if !cfg.is_local || row.trusted_endpoint {
        return ilios_ai::build_provider(cfg);
    }
    let opts = ilios_ai::BuildOptions { address_filter: Some(locality::is_private_ip), ..Default::default() };
    Ok(locality::LocalityGuard::wrap(ilios_ai::build_provider_with(cfg, opts)?, cfg))
}

/// Provider kinds whose built-in module (`ai.<kind>`) is disabled.
async fn disabled_kinds(state: &AppState) -> anyhow::Result<Vec<String>> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM modules WHERE source = 'builtin' AND id LIKE 'ai.%' AND NOT enabled")
        .fetch_all(&state.db)
        .await?;
    Ok(ids.into_iter().filter_map(|i| i.strip_prefix("ai.").map(str::to_string)).collect())
}

/// Whether the built-in `ai.analysis` module is enabled (absent = enabled).
pub async fn analysis_module_enabled(state: &AppState) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT enabled FROM modules WHERE id = 'ai.analysis'")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(true)
}

impl AiService {
    pub fn router(&self) -> &Arc<Router> {
        &self.router
    }

    pub fn budget(&self) -> &Arc<DailyBudget> {
        &self.budget
    }

    /// Apply the current policy to the router (local-only, budget).
    pub fn sync_policy(&self, p: &AiPolicy) {
        self.router.set_local_only(p.local_only);
        self.budget.set_limit(p.daily_token_budget);
    }

    /// An analyzer for the current policy on `router`.
    pub fn analyzer(&self, p: &AiPolicy, router: Arc<Router>) -> Analyzer {
        Analyzer::new(
            router,
            AnalyzerOptions { policies: p.policies(), max_events_per_prompt: p.max_events_per_prompt as usize, ..Default::default() },
        )
    }

    /// Whether `task` has an enabled route in the router.
    pub fn route_usable(&self, task: AiTask) -> bool {
        self.router.route(task).is_some_and(|r| r.enabled)
    }

    /// Jobs queued or running for automatic analysis.
    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|p| p.len()).unwrap_or(0)
    }

    /// Reload providers, models and routes from the database into the router.
    pub async fn rebuild(&self, state: &AppState) -> anyhow::Result<()> {
        let _g = self.rebuild_lock.lock().await;
        let policy = AiPolicy::load(&state.settings);
        self.sync_policy(&policy);
        let disabled = disabled_kinds(state).await?;
        let rows = sqlx::query(
            "SELECT id, name, kind, base_url, api_key_enc, extra_headers_enc, is_local, trusted_endpoint, private_allowed, enabled, timeout_secs, max_retries, settings, updated_at
             FROM llm_providers",
        )
        .fetch_all(&state.db)
        .await?;
        let mut present = Vec::new();
        for r in &rows {
            let p = match provider_from_row(state, r) {
                Ok(p) => p,
                Err(e) => {
                    let id: Option<Uuid> = r.try_get("id").ok();
                    tracing::warn!(provider = ?id, "cannot load LLM provider configuration: {e:#}");
                    continue;
                }
            };
            let usable = p.enabled && !disabled.iter().any(|k| k == p.config.kind.as_str());
            if !usable {
                self.router.remove_provider(p.id);
                if let Ok(mut l) = self.loaded.lock() {
                    l.remove(&p.id);
                }
                continue;
            }
            present.push(p.id);
            let current = self.loaded.lock().ok().and_then(|l| l.get(&p.id).copied());
            if current == Some(p.updated_at) && self.router.provider(p.id).is_some() {
                continue;
            }
            match build(&p) {
                Ok(client) => {
                    self.router.upsert_provider(p.id, client);
                    if let Ok(mut l) = self.loaded.lock() {
                        l.insert(p.id, p.updated_at);
                    }
                }
                Err(e) => {
                    tracing::warn!(provider = %p.config.name, "LLM provider not usable: {e}");
                    self.router.remove_provider(p.id);
                    if let Ok(mut l) = self.loaded.lock() {
                        l.remove(&p.id);
                    }
                }
            }
        }
        let stale: Vec<Uuid> = self.loaded.lock().map(|l| l.keys().filter(|k| !present.contains(k)).copied().collect()).unwrap_or_default();
        for id in stale {
            self.router.remove_provider(id);
            if let Ok(mut l) = self.loaded.lock() {
                l.remove(&id);
            }
        }

        // models (enabled, provider usable) and routes
        let models: HashMap<Uuid, ModelRef> =
            sqlx::query("SELECT m.id, m.provider_id, m.model, m.context_tokens FROM llm_models m WHERE m.enabled")
                .fetch_all(&state.db)
                .await?
                .into_iter()
                .filter_map(|r| {
                    let id: Uuid = r.try_get("id").ok()?;
                    let pid: Uuid = r.try_get("provider_id").ok()?;
                    if !present.contains(&pid) {
                        return None;
                    }
                    let mut m = ModelRef::new(pid, r.try_get::<String, _>("model").ok()?);
                    if let Some(c) = r.try_get::<Option<i32>, _>("context_tokens").ok().flatten().filter(|c| *c > 0) {
                        m = m.with_context(c as u32);
                    }
                    Some((id, m))
                })
                .collect();
        let routes = sqlx::query("SELECT task, enabled, model_id, fallback_model_ids, temperature, max_output_tokens FROM llm_routes")
            .fetch_all(&state.db)
            .await?;
        let mut configured = Vec::new();
        for r in routes {
            let Ok(task) = r.try_get::<String, _>("task")?.parse::<AiTask>() else { continue };
            let mut ids: Vec<Uuid> = r.try_get::<Option<Uuid>, _>("model_id")?.into_iter().collect();
            ids.extend(r.try_get::<Vec<Uuid>, _>("fallback_model_ids")?);
            let mut targets = ids.iter().filter_map(|i| models.get(i).cloned());
            let Some(primary) = targets.next() else { continue };
            let route = Route {
                model: primary,
                fallbacks: targets.collect(),
                temperature: r.try_get::<f32, _>("temperature")?,
                max_output_tokens: r.try_get::<i32, _>("max_output_tokens")?.max(1) as u32,
                enabled: r.try_get("enabled")?,
            };
            self.router.set_route(task, route);
            configured.push(task);
        }
        for t in AiTask::ALL {
            if !configured.contains(&t) {
                self.router.remove_route(t);
            }
        }
        Ok(())
    }

    /// Reserve a place in the job queue; `None` when it is full. Whatever the
    /// job's result must not be overwritten by is stored before `send`.
    pub fn reserve(&self) -> Option<mpsc::Permit<'_, Job>> {
        self.jobs.try_reserve().ok()
    }

    /// Mark an automatic job for `incident` as pending; `false` when one is
    /// already queued or running (a re-run is then requested instead).
    fn claim(&self, incident: Uuid) -> bool {
        let Ok(mut p) = self.pending.lock() else { return false };
        match p.get_mut(&incident) {
            Some(rerun) => {
                *rerun = true;
                false
            }
            None => {
                p.insert(incident, false);
                true
            }
        }
    }

    /// Release an automatic job; returns whether a re-run was requested.
    fn release(&self, incident: Uuid) -> bool {
        self.pending.lock().ok().and_then(|mut p| p.remove(&incident)).unwrap_or(false)
    }
}

/// Start the AI service: settings, router, bus subscriber and job workers.
pub async fn start(state: AppState) -> anyhow::Result<()> {
    state.settings.register(policy::setting_defs());
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    let budget = Arc::new(DailyBudget::default());
    let router = Arc::new(Router::new(RouterConfig::default()));
    router.set_token_budget(Some(budget.clone() as Arc<dyn TokenBudget>));
    let svc = Arc::new(AiService {
        router,
        budget,
        loaded: Mutex::new(HashMap::new()),
        rebuild_lock: tokio::sync::Mutex::new(()),
        jobs: tx,
        pending: Mutex::new(HashMap::new()),
    });
    let used: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(coalesce(prompt_tokens, 0) + coalesce(completion_tokens, 0)), 0)::bigint FROM ai_analyses
         WHERE created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
    )
    .fetch_one(&state.db)
    .await?;
    svc.budget.seed(used.max(0) as u64);
    if let Err(e) = svc.rebuild(&state).await {
        tracing::error!("loading the AI configuration: {e:#}");
    }
    state.ext.insert(svc.clone());

    // incidents whose analysis the previous process did not finish
    let unfinished = worker::unfinished(&state).await?;

    // job workers
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    {
        let (st, svc) = (state.clone(), svc.clone());
        state.tasks.spawn("ai.jobs", move || worker::run_queue(st.clone(), svc.clone(), rx.clone()));
    }
    let (st, sv) = (state.clone(), svc.clone());
    tokio::spawn(async move {
        if let Err(e) = worker::requeue(&st, &sv, unfinished).await {
            tracing::warn!("unfinished AI analyses not queued again: {e:#}");
        }
    });

    // subscribed here: incidents created while the start goes on count as well
    let mut first = Some(state.bus.subscribe());
    let st = state.clone();
    state.tasks.spawn("ai.auto", move || {
        let bus = first.take().unwrap_or_else(|| st.bus.subscribe());
        auto_analysis(st.clone(), svc.clone(), bus)
    });
    Ok(())
}

/// Queue an analysis of new and escalated incidents.
async fn auto_analysis(state: AppState, svc: Arc<AiService>, mut bus: tokio::sync::broadcast::Receiver<DomainEvent>) {
    use tokio::sync::broadcast::error::RecvError;
    let stop = state.tasks.stop_token();
    loop {
        let ev = tokio::select! {
            _ = stop.cancelled() => return,
            ev = bus.recv() => ev,
        };
        let id = match ev {
            Ok(DomainEvent::IncidentCreated { incident_id })
            | Ok(DomainEvent::IncidentUpdated { incident_id, change: IncidentChange::Escalated }) => incident_id,
            Ok(_) => continue,
            Err(RecvError::Lagged(n)) => {
                tracing::warn!(
                    missed = n,
                    "AI service lagged behind the domain bus; some incidents were not considered for automatic analysis"
                );
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        let (st, svc) = (state.clone(), svc.clone());
        tokio::spawn(async move {
            if let Err(e) = maybe_auto_analyze(&st, &svc, id).await {
                tracing::warn!(incident = %id, "automatic AI analysis not queued: {e:#}");
            }
        });
    }
}

/// The task used for automatic analysis: investigation when routed, else
/// classification.
pub fn auto_task(svc: &AiService) -> Option<AiTask> {
    [AiTask::Investigation, AiTask::Classification].into_iter().find(|t| svc.route_usable(*t))
}

async fn maybe_auto_analyze(state: &AppState, svc: &Arc<AiService>, incident: Uuid) -> anyhow::Result<()> {
    let policy = AiPolicy::load(&state.settings);
    if !policy.enabled || !analysis_module_enabled(state).await {
        return Ok(());
    }
    let Some(sev) =
        sqlx::query_scalar::<_, i16>("SELECT severity FROM incidents WHERE id = $1").bind(incident).fetch_optional(&state.db).await?
    else {
        return Ok(());
    };
    if !policy.auto_applies(ilios_core::Severity::from_i16(sev)) {
        return Ok(());
    }
    if crate::intake::syslog::only_from_device(&state.db, incident).await? {
        return Ok(()); // possibly forged: must not spend the token budget unasked
    }
    let Some(task) = auto_task(svc) else {
        tracing::debug!(incident = %incident, "no AI route configured for automatic analysis");
        return Ok(());
    };
    if !svc.claim(incident) {
        return Ok(()); // already queued/running; a re-run was requested
    }
    // Reserve, write the status, then hand the job over: a worker can finish
    // (for example when the policy blocks the request) before a later update
    // would run, and that update would leave the incident at 'pending' for good.
    let Some(slot) = svc.reserve() else {
        svc.release(incident);
        anyhow::bail!("analysis queue full");
    };
    let updated = sqlx::query("UPDATE incidents SET ai_status = 'pending' WHERE id = $1").bind(incident).execute(&state.db).await;
    if let Err(e) = updated {
        svc.release(incident);
        return Err(e.into());
    }
    slot.send(Job { analysis_id: Uuid::now_v7(), incident_id: incident, task, model_id: None, requested_by: None, automatic: true });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_checks_and_records() {
        let b = DailyBudget::default();
        assert!(b.check(AiTask::Classification, 1_000_000).is_ok(), "unlimited");
        b.set_limit(Some(1000));
        assert!(b.check(AiTask::Classification, 900).is_ok());
        b.record(AiTask::Classification, Uuid::nil(), &TokenUsage { prompt_tokens: Some(500), completion_tokens: Some(100) });
        assert_eq!(b.used_today(), 600);
        assert!(b.check(AiTask::Classification, 500).is_err());
        b.set_limit(None);
        assert!(b.check(AiTask::Classification, 500).is_ok());
    }
}
