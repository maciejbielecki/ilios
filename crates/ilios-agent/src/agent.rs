//! The agent runtime: wires collectors → privacy stage → buffer → transport,
//! applies server configuration live, writes the status snapshot and shuts
//! everything down in order.
//!
//! ```text
//!  local modules ─┐                                  ┌─► transport (mTLS gRPC)
//!                 ├─► bounded channel ─► privacy ─► SQLite buffer
//!  helper (IPC) ──┘          ▲                       └─► status.json / AgentHealth
//!                       agent self-events
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Utc};
use ilios_core::{
    AgentHealth, AgentHello, AgentRuntimeConfig, Capability, Event, HealthState, HostInfo, ModuleHealth, ModuleManifest, ModuleReport,
    PrivilegeLevel, Severity,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::buffer::Buffer;
use crate::config::{AgentConfig, PrivilegeMode};
use crate::helper_link::HelperLink;
use crate::privacy::PrivacyFilter;
use crate::runtime::{ApplyReport, ModuleRuntime, Registry, SupervisorPolicy, agent_event, effective_settings};
use crate::status::StatusSnapshot;
use crate::transport::link::LinkTuning;

/// Capacity of the collector → pipeline channel.
pub const EVENT_CHANNEL: usize = 4096;
const CONFIG_CACHE: &str = "config.json";

/// Everything `run` needs; defaults are production values, tests shorten them.
pub struct AgentOptions {
    pub config: AgentConfig,
    /// `None` = the collectors compiled into this binary.
    pub registry: Option<Registry>,
    pub supervisor: SupervisorPolicy,
    pub link: LinkTuning,
    /// Executable replaced by `binary` updates (default: this executable).
    pub update_target: Option<PathBuf>,
    pub status_interval: Duration,
    /// Started by the service manager.
    pub service: bool,
}

impl AgentOptions {
    pub fn new(config: AgentConfig) -> Self {
        AgentOptions {
            config,
            registry: None,
            supervisor: SupervisorPolicy::default(),
            link: LinkTuning::default(),
            update_target: None,
            status_interval: Duration::from_secs(5),
            service: false,
        }
    }
}

/// Connection state shown in status / health.
#[derive(Debug, Clone, Default)]
pub struct LinkState {
    pub connected: bool,
    pub last_contact: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub sent_events: u64,
    pub rejected_events: u64,
    pub clock_skew_ms: Option<i64>,
    pub update_status: Option<String>,
    pub server_url: Option<String>,
    pub batches: u64,
    /// `version:sha256` of an artifact that failed verification (not retried).
    pub rejected_update: Option<String>,
}

/// State shared by the agent's tasks.
pub struct Shared {
    pub cfg: AgentConfig,
    pub state_dir: PathBuf,
    pub buffer: Buffer,
    /// Signalled whenever events were written to the buffer.
    pub buffered: Notify,
    pub events: mpsc::Sender<Event>,
    privacy: watch::Sender<Arc<PrivacyFilter>>,
    salt: [u8; 32],
    runtime: tokio::sync::Mutex<ModuleRuntime>,
    local_caps: Mutex<BTreeMap<String, Vec<Capability>>>,
    pub helper: Option<HelperLink>,
    manifests: BTreeMap<String, ModuleManifest>,
    runtime_config: RwLock<AgentRuntimeConfig>,
    pub link: Mutex<LinkState>,
    /// Signalled when the link connects or disconnects, so `status.json` is
    /// rewritten at once instead of at the next status tick.
    pub link_changed: Notify,
    pub started_at: DateTime<Utc>,
    started: Instant,
    pub host: HostInfo,
    pub privilege: PrivilegeLevel,
    proc: Mutex<crate::sysstat::ProcStats>,
    /// Cancelled when an update was applied and the agent must restart.
    pub restart: CancellationToken,
    pub update_target: PathBuf,
    apply_lock: tokio::sync::Mutex<()>,
}

/// Write `status.json` and tell the service manager the same one-line state.
async fn write_status(shared: &Shared, state_dir: &std::path::Path) {
    let snap = shared.snapshot().await;
    crate::service::notify_status(&format!(
        "{}; buffered {} events; sent {}",
        if snap.connected { "connected" } else { "not connected" },
        snap.buffer.events,
        snap.sent_events
    ));
    if let Err(e) = snap.write(state_dir) {
        tracing::debug!(error = %e, "cannot write status snapshot");
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    pub fn runtime_config(&self) -> AgentRuntimeConfig {
        self.runtime_config.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn applied_version(&self) -> i64 {
        self.runtime_config.read().unwrap_or_else(|e| e.into_inner()).version
    }

    pub fn link_state(&self) -> LinkState {
        lock(&self.link).clone()
    }

    pub fn update_link(&self, f: impl FnOnce(&mut LinkState)) {
        let changed = {
            let mut l = lock(&self.link);
            let before = l.connected;
            f(&mut l);
            l.connected != before
        };
        if changed {
            self.link_changed.notify_one();
        }
    }

    /// Queue an agent self-event (never blocks; dropped only if the
    /// pipeline is saturated).
    pub fn emit(&self, ev: Event) {
        if self.events.try_send(ev).is_err() {
            tracing::warn!("event pipeline saturated; agent event dropped");
        }
    }

    pub fn privilege_separated(&self) -> bool {
        self.helper.as_ref().is_some_and(|h| h.connected())
    }

    /// Module health of local + helper modules.
    pub async fn module_health(&self) -> BTreeMap<String, ModuleHealth> {
        let mut h = self.runtime.lock().await.health();
        if let Some(helper) = &self.helper {
            h.extend(helper.health());
        }
        h
    }

    /// `AgentHello` payload.
    pub async fn hello(&self) -> AgentHello {
        let cfg = self.runtime_config();
        let health = self.module_health().await;
        let mut caps = lock(&self.local_caps).clone();
        let mut privilege = self.privilege;
        if let Some(helper) = &self.helper {
            caps.extend(helper.capabilities());
            if let Some(p) = helper.state().helper_privilege.filter(|_| helper.connected()) {
                privilege = p.max_level(privilege);
            }
        }
        let modules = self
            .manifests
            .iter()
            .map(|(id, m)| ModuleReport {
                manifest: m.clone(),
                enabled: effective_settings(m, cfg.modules.get(id)).enabled,
                capabilities: caps.get(id).cloned().unwrap_or_default(),
                health: health.get(id).cloned().unwrap_or_default(),
            })
            .collect();
        AgentHello {
            agent_version: crate::VERSION.to_string(),
            contract_version: ilios_core::CONTRACT_VERSION,
            host: self.host.clone(),
            privilege,
            privilege_separated: self.privilege_separated(),
            modules,
        }
    }

    /// `AgentHealth` payload.
    pub async fn health(&self) -> AgentHealth {
        let (events, bytes, dropped) = self.buffer.counters();
        let (cpu, rss) = lock(&self.proc).sample();
        let link = self.link_state();
        let mut last_error = link.last_error.clone();
        if let Some(u) = &link.update_status
            && (u.contains("manual installation required") || u.contains("rejected") || u.contains("failed"))
        {
            last_error = Some(u.clone());
        }
        AgentHealth {
            uptime_secs: self.started.elapsed().as_secs(),
            buffered_events: events,
            buffer_bytes: bytes,
            dropped_events: dropped,
            sent_events: link.sent_events,
            cpu_pct: cpu,
            rss_bytes: rss,
            applied_config_version: self.applied_version(),
            last_error,
            modules: self.module_health().await,
        }
    }

    /// Apply a runtime configuration (from the server or the local cache).
    /// Restarts only modules whose settings changed.
    pub async fn apply_config(&self, mut cfg: AgentRuntimeConfig, from_server: bool) -> Result<ApplyReport> {
        let _g = self.apply_lock.lock().await;
        cfg.heartbeat_interval_secs = cfg.heartbeat_interval_secs.clamp(1, 3600);
        cfg.batch_max_events = cfg.batch_max_events.clamp(1, 10_000);
        cfg.batch_max_delay_ms = cfg.batch_max_delay_ms.clamp(10, 600_000);
        cfg.buffer_max_mb = cfg.buffer_max_mb.max(1);
        self.buffer.set_limit(cfg.buffer_max_mb as u64 * 1024 * 1024);
        let filter = Arc::new(PrivacyFilter::new(cfg.privacy.clone(), self.salt));
        if !filter.invalid_patterns.is_empty() {
            self.update_link(|l| l.last_error = Some(format!("invalid redaction patterns ignored: {:?}", filter.invalid_patterns)));
        }
        self.privacy.send_replace(filter);
        let report = self.runtime.lock().await.apply(&cfg.modules, &cfg.privacy).await;
        if let Some(h) = &self.helper {
            h.configure(cfg.modules.clone(), cfg.privacy.clone());
        }
        // Capabilities may depend on settings.
        let caps = self.runtime.lock().await.probe_all().await;
        *lock(&self.local_caps) = caps;
        *self.runtime_config.write().unwrap_or_else(|e| e.into_inner()) = cfg.clone();
        if let Err(e) = crate::fsutil::write_atomic(&self.state_dir.join(CONFIG_CACHE), &serde_json::to_vec_pretty(&cfg)?) {
            tracing::warn!(error = %e, "cannot cache the runtime configuration");
        }
        if from_server {
            tracing::info!(version = cfg.version, started = ?report.started, restarted = ?report.restarted, stopped = ?report.stopped, "configuration applied");
            self.emit(
                agent_event("config_applied", Severity::Info, format!("configuration version {} applied", cfg.version))
                    .field("config_version", cfg.version)
                    .field("started", serde_json::json!(report.started))
                    .field("restarted", serde_json::json!(report.restarted))
                    .field("stopped", serde_json::json!(report.stopped)),
            );
        }
        Ok(report)
    }

    /// Build the status snapshot.
    pub async fn snapshot(&self) -> StatusSnapshot {
        let link = self.link_state();
        let buffer = self.buffer.stats().await.unwrap_or_default();
        let (cpu, rss) = lock(&self.proc).sample();
        StatusSnapshot {
            running: true,
            pid: std::process::id(),
            version: crate::VERSION.to_string(),
            started_at: Some(self.started_at),
            updated_at: Some(Utc::now()),
            privilege_mode: match self.cfg.privilege_mode {
                PrivilegeMode::Single => "single".into(),
                PrivilegeMode::Separated => "separated".into(),
            },
            privilege_separated: self.privilege_separated(),
            enrolled: crate::identity::Identity::exists(&self.state_dir),
            server_url: link.server_url.clone(),
            connected: link.connected,
            last_contact: link.last_contact,
            last_error: link.last_error.clone(),
            applied_config_version: self.applied_version(),
            sent_events: link.sent_events,
            rejected_events: link.rejected_events,
            clock_skew_ms: link.clock_skew_ms,
            update_status: link.update_status.clone(),
            cpu_pct: cpu,
            rss_bytes: rss,
            buffer,
            helper_connected: self.helper.as_ref().map(|h| h.connected()),
            modules: self.module_health().await,
        }
    }
}

trait MaxLevel {
    fn max_level(self, other: Self) -> Self;
}
impl MaxLevel for PrivilegeLevel {
    fn max_level(self, other: Self) -> Self {
        let rank = |p: PrivilegeLevel| match p {
            PrivilegeLevel::Unprivileged => 0,
            PrivilegeLevel::Partial => 1,
            PrivilegeLevel::Full => 2,
        };
        if rank(self) >= rank(other) { self } else { other }
    }
}

/// Privacy stage + buffer writer. Ends when `stop` fires and the channel is drained.
async fn pipeline(
    shared: Arc<Shared>,
    mut rx: mpsc::Receiver<Event>,
    mut privacy: watch::Receiver<Arc<PrivacyFilter>>,
    stop: CancellationToken,
) {
    let mut last_overflow_event: Option<Instant> = None;
    let mut pending_dropped: u64 = 0;
    loop {
        let first = tokio::select! {
            ev = rx.recv() => ev,
            _ = stop.cancelled() => None,
        };
        let mut batch: Vec<Event> = Vec::with_capacity(256);
        match first {
            Some(ev) => batch.push(ev),
            None => {
                // stopping: drain what is left
                while let Ok(ev) = rx.try_recv() {
                    batch.push(ev);
                }
                if batch.is_empty() {
                    break;
                }
            }
        }
        while batch.len() < 256 {
            match rx.try_recv() {
                Ok(ev) => batch.push(ev),
                Err(_) => break,
            }
        }
        let filter = privacy.borrow_and_update().clone();
        for ev in batch.iter_mut() {
            filter.apply(ev);
        }
        match shared.buffer.insert(batch).await {
            Ok(out) => {
                if out.evicted > 0 {
                    pending_dropped += out.evicted;
                    let due = last_overflow_event.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
                    if due {
                        let mut ev = agent_event(
                            "buffer_overflow",
                            Severity::Medium,
                            format!("local event buffer full: {pending_dropped} oldest low-severity events discarded"),
                        )
                        .field("dropped_events", pending_dropped)
                        .field("buffer_max_mb", shared.runtime_config().buffer_max_mb);
                        ev.host = shared.host.hostname.clone();
                        tracing::warn!(dropped = pending_dropped, "buffer limit reached, events evicted");
                        if let Err(e) = shared.buffer.insert(vec![ev]).await {
                            tracing::error!(error = %e, "cannot record buffer_overflow event");
                        }
                        pending_dropped = 0;
                        last_overflow_event = Some(Instant::now());
                    }
                }
                if out.inserted > 0 {
                    shared.buffered.notify_one();
                }
            }
            Err(e) => {
                // Disk full / I/O error: keep running, report it.
                tracing::error!(error = %e, "cannot write events to the buffer");
                shared.update_link(|l| l.last_error = Some(format!("buffer write failed: {e:#}")));
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

/// Load the last applied configuration (if any).
fn load_cached_config(state_dir: &std::path::Path) -> AgentRuntimeConfig {
    match std::fs::read(state_dir.join(CONFIG_CACHE)) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "cached configuration is invalid, using defaults");
            AgentRuntimeConfig::default()
        }),
        Err(_) => AgentRuntimeConfig::default(),
    }
}

/// Run the agent until `cancel` fires (returns 0) or an update requests a
/// restart (returns [`crate::service::EXIT_RESTART`]).
pub async fn run(opts: AgentOptions, cancel: CancellationToken) -> Result<i32> {
    let cfg = opts.config.clone();
    let state_dir = cfg.state_dir.clone();
    crate::secure_state::ensure_state_dir(&state_dir)?;

    let cached = load_cached_config(&state_dir);
    let buffer = Buffer::open(&state_dir.join("buffer.db"), cached.buffer_max_mb.max(1) as u64 * 1024 * 1024)?;
    let salt = crate::privacy::load_or_create_salt(&state_dir.join("privacy.salt"))?;
    let host = crate::platform::host_info();
    let privilege = crate::platform::privilege();

    let registry = opts.registry.unwrap_or_else(Registry::builtin);
    for r in &registry.rejected {
        tracing::error!(problem = %r, "module rejected");
    }
    let manifests: BTreeMap<String, ModuleManifest> = registry.manifests().into_iter().map(|m| (m.id.clone(), m)).collect();
    let (local, helper_reg) = match cfg.privilege_mode {
        PrivilegeMode::Single => (registry, Registry::default()),
        PrivilegeMode::Separated => registry.split(|m| crate::helper::runs_in_helper(m, &cfg)),
    };

    let (tx, rx) = mpsc::channel(EVENT_CHANNEL);
    let runtime = ModuleRuntime::new(local, host.clone(), privilege, state_dir.join("modules"), tx.clone())
        .with_policy(opts.supervisor.clone())
        .with_stop_deadline(Duration::from_secs(cfg.shutdown_timeout_secs));
    let helper_cancel = CancellationToken::new();
    let helper = (cfg.privilege_mode == PrivilegeMode::Separated)
        .then(|| HelperLink::spawn(cfg.ipc_endpoint.clone(), helper_reg.ids().cloned().collect(), tx.clone(), helper_cancel.clone()));
    let (privacy_tx, privacy_rx) = watch::channel(Arc::new(PrivacyFilter::new(cached.privacy.clone(), salt)));
    let server_url = cfg.server_url.clone().or_else(|| crate::identity::Identity::load(&state_dir).ok().map(|i| i.server_url));

    let shared = Arc::new(Shared {
        cfg: cfg.clone(),
        state_dir: state_dir.clone(),
        buffer,
        buffered: Notify::new(),
        events: tx,
        privacy: privacy_tx,
        salt,
        runtime: tokio::sync::Mutex::new(runtime),
        local_caps: Mutex::new(BTreeMap::new()),
        helper,
        manifests,
        runtime_config: RwLock::new(cached.clone()),
        link: Mutex::new(LinkState { server_url, ..Default::default() }),
        link_changed: Notify::new(),
        started_at: Utc::now(),
        started: Instant::now(),
        host,
        privilege,
        proc: Mutex::new(crate::sysstat::ProcStats::new()),
        restart: CancellationToken::new(),
        update_target: opts.update_target.clone().unwrap_or_else(|| std::env::current_exe().unwrap_or_default()),
        apply_lock: tokio::sync::Mutex::new(()),
    });

    let pipeline_stop = CancellationToken::new();
    let pipe = tokio::spawn(pipeline(shared.clone(), rx, privacy_rx, pipeline_stop.clone()));

    tracing::info!(
        version = crate::VERSION,
        mode = ?cfg.privilege_mode,
        privilege = ?shared.privilege,
        modules = shared.manifests.len(),
        state_dir = %state_dir.display(),
        "agent starting"
    );
    shared.apply_config(cached, false).await?;
    shared.emit(
        agent_event("agent_start", Severity::Info, format!("ILIOS agent {} started", crate::VERSION))
            .field("version", crate::VERSION)
            .field("privilege_mode", format!("{:?}", cfg.privilege_mode).to_lowercase())
            .field("pid", std::process::id()),
    );

    let link_cancel = CancellationToken::new();
    let link = tokio::spawn(crate::transport::link::run(shared.clone(), opts.link.clone(), link_cancel.clone()));

    crate::service::notify_ready();
    let watchdog = crate::service::watchdog_interval();
    let mut status_tick = tokio::time::interval(opts.status_interval);
    let mut wd_tick = tokio::time::interval(watchdog.unwrap_or(Duration::from_secs(3600)));
    let exit_code = loop {
        tokio::select! {
            _ = cancel.cancelled() => break 0,
            _ = shared.restart.cancelled() => {
                tracing::info!("restart requested after update");
                break crate::service::EXIT_RESTART;
            }
            _ = status_tick.tick() => write_status(&shared, &state_dir).await,
            // A connect or disconnect is what `ilios-agent status` is asked about: do not make it wait for the tick.
            _ = shared.link_changed.notified() => write_status(&shared, &state_dir).await,
            _ = wd_tick.tick(), if watchdog.is_some() => crate::service::notify_watchdog(),
        }
    };

    // --- orderly shutdown -------------------------------------------------
    crate::service::notify_stopping();
    tracing::info!("agent stopping");
    shared.emit(agent_event("agent_stop", Severity::Info, "ILIOS agent stopping").field("exit_code", exit_code));
    let deadline = Duration::from_secs(cfg.shutdown_timeout_secs);
    let rep = shared.runtime.lock().await.shutdown(deadline).await;
    if !rep.aborted.is_empty() {
        tracing::warn!(aborted = ?rep.aborted, "modules aborted after the shutdown deadline");
    }
    helper_cancel.cancel();
    pipeline_stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), pipe).await;
    // Give the transport a moment to flush the final events, then stop it.
    shared.buffered.notify_one();
    let flush_until = tokio::time::Instant::now() + Duration::from_secs(2);
    while shared.link_state().connected && shared.buffer.counters().0 > 0 && tokio::time::Instant::now() < flush_until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    link_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), link).await;
    let mut snap = shared.snapshot().await;
    snap.connected = false;
    snap.running = false;
    for h in snap.modules.values_mut() {
        h.state = HealthState::Stopped;
    }
    let _ = snap.write(&state_dir);
    tracing::info!(exit_code, buffered = shared.buffer.counters().0, "agent stopped");
    Ok(exit_code)
}
