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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Utc};
use ilios_core::response::{ResponseSettings, ResponseState};
use ilios_core::{
    AgentHealth, AgentHello, AgentRuntimeConfig, Capability, DeliveryTracker, Event, HealthState, HostInfo, ModuleHealth, ModuleManifest,
    ModuleReport, PrivilegeLevel, Severity, UpdateSettings, UpdateState,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::buffer::Buffer;
use crate::config::{AgentConfig, PrivilegeMode};
use crate::helper_link::{HelperBatch, HelperLink, Outputs};
use crate::privacy::PrivacyFilter;
use crate::rollback::{self, REPORT_INTERVAL, ServerContact, Verdict, Watch};
use crate::runtime::{ApplyReport, ModuleRuntime, Registry, SupervisorPolicy, agent_event, backoff_delay, effective_settings};
use crate::state_lock::StateLock;
use crate::status::StatusSnapshot;
use crate::transport::link::LinkTuning;
use crate::update::BinaryCheck;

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
    pub binary_check: BinaryCheck,
    /// The lock on the state directory, if it was taken already.
    pub lock: Option<StateLock>,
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
            binary_check: Arc::new(crate::update::check_binary),
            lock: None,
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
    /// The same for the server.
    pub update: Option<UpdateState>,
    pub server_url: Option<String>,
    pub batches: u64,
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
    /// Events given up because the buffer kept refusing them (since start).
    lost_events: Arc<AtomicU64>,
    /// Cancelled when an update was applied and the agent must restart.
    pub restart: CancellationToken,
    pub update_target: PathBuf,
    pub binary_check: BinaryCheck,
    /// Updates that this process applied itself (without a helper).
    pub rollback: rollback::Store,
    pub contact: Arc<ServerContact>,
    /// Signalled when the helper reports something new about host actions.
    pub response_changed: Arc<Notify>,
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
            update: Some(UpdateSettings {
                package: self.cfg.update.package.clone(),
                enabled: self.cfg.update.enabled,
                allow_package_updates: self.cfg.update.allow_package_updates,
            }),
            response: self.response_settings(),
        }
    }

    /// What is reported about host actions: what the helper says, which is
    /// the one that decides. Nothing while it is not there.
    pub fn response_settings(&self) -> Option<ResponseSettings> {
        match &self.helper {
            Some(h) => h.state().response.filter(|_| h.connected()).map(|r| r.settings),
            None => {
                let why = "host actions need the privileged helper (privilege_mode = \"separated\")";
                let actions: Vec<String> = self.cfg.response.allowed().iter().map(|k| k.to_string()).collect();
                let unavailable = actions.iter().map(|a| (a.clone(), why.to_string())).collect();
                Some(ResponseSettings { enabled: self.cfg.response.enabled, actions, unavailable })
            }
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
            dropped_events: dropped + self.lost_events.load(Ordering::Relaxed),
            sent_events: link.sent_events,
            cpu_pct: cpu,
            rss_bytes: rss,
            applied_config_version: self.applied_version(),
            last_error,
            modules: self.module_health().await,
            update: link.update,
            response: self
                .helper
                .as_ref()
                .filter(|h| h.connected())
                .and_then(|h| h.state().response)
                .filter(|r| r.settings.enabled || r.state != ResponseState::default())
                .map(|r| r.state),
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
        let plan = self.runtime.lock().await.probe_plan();
        let caps = plan.run().await;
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

/// How long a batch that the buffer refuses is kept: with these values about
/// two minutes. Meanwhile the channel fills and the collectors wait, which
/// loses nothing for sources that keep their own records.
const STORE_ATTEMPTS: u32 = 10;
/// Parts of an orderly stop, one after the other: what the helper still
/// delivers, the way into the buffer, the last batch, the connection.
const PIPE_WAIT: Duration = Duration::from_secs(5);
const FLUSH_WAIT: Duration = Duration::from_secs(2);
const LINK_WAIT: Duration = Duration::from_secs(5);

/// The helper stops its modules with the same grace period as this process,
/// and then waits for acknowledgements.
fn helper_drain(cfg: &AgentConfig) -> Duration {
    Duration::from_secs(cfg.shutdown_timeout_secs) + crate::helper::ACK_WAIT + Duration::from_secs(2)
}

/// The service manager must not end the process before this.
pub fn longest_stop(cfg: &AgentConfig) -> Duration {
    helper_drain(cfg) + Duration::from_secs(1) + PIPE_WAIT + FLUSH_WAIT + LINK_WAIT
}

const STORE_BACKOFF: Duration = Duration::from_millis(500);
const STORE_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Repetitions while the agent stops.
const STORE_ATTEMPTS_STOPPING: u32 = 3;
const BUFFER_ERROR: &str = "buffer write failed";

/// Writes batches to the buffer and reports what went wrong with it.
struct Store {
    buffer: Buffer,
    host: String,
    /// Shows a write error in the agent's status, `None` when it is over.
    show_error: Box<dyn Fn(Option<String>) + Send + Sync>,
    buffer_max_mb: Box<dyn Fn() -> u32 + Send + Sync>,
    /// Counts for [`Shared::health`].
    lost_total: Arc<AtomicU64>,
    stop: CancellationToken,
    backoff: Duration,
    /// Evicted / lost events that no event reports yet.
    evicted: u64,
    last_overflow_event: Option<Instant>,
    lost: u64,
    last_error: String,
}

impl Store {
    fn new(shared: &Arc<Shared>, stop: CancellationToken) -> Self {
        let (s, s2) = (shared.clone(), shared.clone());
        Store {
            buffer: shared.buffer.clone(),
            host: shared.host.hostname.clone(),
            show_error: Box::new(move |e| {
                s.update_link(|l| match e {
                    Some(e) => l.last_error = Some(format!("{BUFFER_ERROR}: {e}")),
                    None => drop(l.last_error.take_if(|e| e.starts_with(BUFFER_ERROR))),
                })
            }),
            buffer_max_mb: Box::new(move || s2.runtime_config().buffer_max_mb),
            lost_total: shared.lost_events.clone(),
            stop,
            backoff: STORE_BACKOFF,
            evicted: 0,
            last_overflow_event: None,
            lost: 0,
            last_error: String::new(),
        }
    }

    /// Write one batch, repeating while the buffer refuses it. `false` when
    /// it was given up.
    async fn store(&mut self, batch: Vec<Event>) -> bool {
        let batch = Arc::new(batch);
        let mut attempt = 0u32;
        loop {
            match self.buffer.insert_shared(batch.clone()).await {
                Ok(out) => {
                    if attempt > 0 {
                        tracing::info!(attempt, "the buffer accepts events again");
                        (self.show_error)(None);
                    }
                    self.evicted += out.evicted;
                    self.report().await;
                    return true;
                }
                Err(e) => {
                    // Disk full / I/O error: keep running, report it.
                    self.last_error = format!("{e:#}");
                    attempt += 1;
                    tracing::error!(error = %self.last_error, attempt, events = batch.len(), "cannot write events to the buffer");
                    (self.show_error)(Some(self.last_error.clone()));
                    let limit = if self.stop.is_cancelled() { STORE_ATTEMPTS_STOPPING } else { STORE_ATTEMPTS };
                    if attempt >= limit {
                        self.lost += batch.len() as u64;
                        self.lost_total.fetch_add(batch.len() as u64, Ordering::Relaxed);
                        tracing::error!(events = batch.len(), "events given up: the buffer keeps refusing them");
                        return false;
                    }
                    let delay = backoff_delay(self.backoff, STORE_BACKOFF_MAX, attempt - 1);
                    if self.stop.is_cancelled() {
                        tokio::time::sleep(delay.min(STORE_BACKOFF)).await;
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = self.stop.cancelled() => {}
                        }
                    }
                }
            }
        }
    }

    /// Events about the buffer itself. Only after a successful write: before
    /// it they could not be stored either.
    async fn report(&mut self) {
        if let Some(q) = self.buffer.take_quarantined() {
            let ev = agent_event(
                "buffer_corrupt",
                Severity::High,
                "the local event buffer was damaged and has been replaced by an empty one; events that had not been sent yet are lost",
            )
            .field("moved_to", q.path.display().to_string())
            .field("error", q.error.clone());
            self.record(ev).await;
        }
        if self.lost > 0 {
            let ev = agent_event("events_lost", Severity::High, format!("{} events could not be stored and are lost", self.lost))
                .field("lost_events", self.lost)
                .field("error", self.last_error.clone());
            if self.record(ev).await {
                self.lost = 0;
            }
        }
        if self.evicted > 0 && self.last_overflow_event.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            tracing::warn!(dropped = self.evicted, "buffer limit reached, events evicted");
            let ev = agent_event(
                "buffer_overflow",
                Severity::Medium,
                format!("local event buffer full: {} oldest low-severity events discarded", self.evicted),
            )
            .field("dropped_events", self.evicted)
            .field("buffer_max_mb", (self.buffer_max_mb)());
            if self.record(ev).await {
                self.evicted = 0;
                self.last_overflow_event = Some(Instant::now());
            }
        }
    }

    async fn record(&self, mut ev: Event) -> bool {
        ev.host = self.host.clone();
        let action = ev.action.clone();
        match self.buffer.insert(vec![ev]).await {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), %action, "cannot record an agent event");
                false
            }
        }
    }
}

/// Privacy stage + buffer writer. Ends when `stop` fires and both channels are drained.
async fn pipeline(
    shared: Arc<Shared>,
    stop: CancellationToken,
    mut rx: mpsc::Receiver<Event>,
    mut helper_rx: mpsc::Receiver<HelperBatch>,
    mut privacy: watch::Receiver<Arc<PrivacyFilter>>,
    tracker: DeliveryTracker,
) {
    let mut store = Store::new(&shared, stop.clone());
    let mut helper_open = true;
    loop {
        let (first, from_helper) = tokio::select! {
            ev = rx.recv() => (ev, None),
            b = helper_rx.recv(), if helper_open => {
                helper_open = b.is_some();
                (None, b)
            }
            _ = stop.cancelled() => (rx.try_recv().ok(), helper_rx.try_recv().ok()),
        };
        if first.is_none() && from_helper.is_none() {
            if stop.is_cancelled() {
                break;
            }
            continue;
        }
        let filter = privacy.borrow_and_update().clone();
        if let Some(first) = first {
            let mut batch: Vec<Event> = Vec::with_capacity(256);
            batch.push(first);
            while batch.len() < 256 {
                match rx.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(_) => break,
                }
            }
            batch.iter_mut().for_each(|ev| filter.apply(ev));
            let ids: Vec<_> = batch.iter().map(|e| e.id).collect();
            if store.store(batch).await {
                tracker.stored(ids)
            } else {
                tracker.abandoned(ids)
            }
            shared.buffered.notify_one();
        }
        if let Some(mut b) = from_helper {
            b.events.iter_mut().for_each(|ev| filter.apply(ev));
            // Given up while running: counted and reported, the helper need not keep it.
            // While stopping it stays with the helper for the next session.
            let stored = store.store(b.events).await;
            if stored || !stop.is_cancelled() {
                let _ = b.done.send(stored);
            }
            shared.buffered.notify_one();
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
    // Before anything in the directory is opened, and until everything is closed.
    let _lock = StateLock::or_acquire(opts.lock, &state_dir).await?;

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
    let tracker = DeliveryTracker::default();
    let runtime = ModuleRuntime::new(local, host.clone(), privilege, state_dir.join("modules"), tx.clone())
        .with_tracker(tracker.clone())
        .with_policy(opts.supervisor.clone())
        .with_stop_deadline(Duration::from_secs(cfg.shutdown_timeout_secs));
    let helper_cancel = CancellationToken::new();
    let restart = CancellationToken::new();
    let contact: Arc<ServerContact> = Arc::default();
    let response_changed: Arc<Notify> = Arc::default();
    let (helper_tx, helper_rx) = mpsc::channel(4);
    let helper_drain = helper_drain(&cfg);
    let helper = (cfg.privilege_mode == PrivilegeMode::Separated).then(|| {
        let out = Outputs {
            events: tx.clone(),
            batches: helper_tx,
            restart: restart.clone(),
            contact: contact.clone(),
            response: response_changed.clone(),
        };
        HelperLink::spawn(cfg.ipc_endpoint.clone(), helper_reg.ids().cloned().collect(), out, helper_drain, helper_cancel.clone())
    });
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
        lost_events: Arc::default(),
        restart,
        update_target: opts.update_target.clone().unwrap_or_else(|| std::env::current_exe().unwrap_or_default()),
        binary_check: opts.binary_check.clone(),
        rollback: rollback::Store::new(&state_dir),
        contact,
        response_changed,
        apply_lock: tokio::sync::Mutex::new(()),
    });

    let pipeline_stop = CancellationToken::new();
    let pipe = tokio::spawn(pipeline(shared.clone(), pipeline_stop.clone(), rx, helper_rx, privacy_rx, tracker));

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

    shared.rollback.take_reports().into_iter().for_each(|ev| shared.emit(ev));
    let mut watch = Watch::new(shared.rollback.is_pending(), false);
    let mut watch_tick = tokio::time::interval(rollback::TICK);
    watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut report_tick = tokio::time::interval_at(tokio::time::Instant::now() + 2 * REPORT_INTERVAL, REPORT_INTERVAL);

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
            _ = report_tick.tick() => watch.report(shared.contact.get()),
            _ = watch_tick.tick() => match watch.tick() {
                Verdict::Wait => {}
                Verdict::Stable => shared.rollback.reset_starts(),
                Verdict::Confirm => {
                    shared.rollback.confirm();
                    tracing::info!(version = crate::VERSION, "update confirmed");
                }
                Verdict::RollBack(reason) => {
                    tracing::error!(%reason, "undoing the update");
                    match shared.rollback.roll_back(&shared.update_target, &reason) {
                        Ok(()) => shared.restart.cancel(),
                        Err(e) => tracing::error!(error = %format!("{e:#}"), "the update cannot be undone"),
                    }
                }
            },
            _ = wd_tick.tick(), if watchdog.is_some() => crate::service::notify_watchdog(),
        }
    };

    // --- orderly shutdown -------------------------------------------------
    if exit_code == 0 {
        shared.rollback.reset_starts();
    }
    crate::service::notify_stopping();
    tracing::info!("agent stopping");
    shared.emit(agent_event("agent_stop", Severity::Info, "ILIOS agent stopping").field("exit_code", exit_code));
    // Both stop their modules at the same time.
    helper_cancel.cancel();
    let deadline = Duration::from_secs(cfg.shutdown_timeout_secs);
    let rep = shared.runtime.lock().await.shutdown(deadline).await;
    if !rep.aborted.is_empty() {
        tracing::warn!(aborted = ?rep.aborted, "modules aborted after the shutdown deadline");
    }
    if let Some(h) = &shared.helper {
        let _ = tokio::time::timeout(helper_drain + Duration::from_secs(1), h.ended()).await;
    }
    pipeline_stop.cancel();
    let _ = tokio::time::timeout(PIPE_WAIT, pipe).await;
    // Give the transport a moment to flush the final events, then stop it.
    shared.buffered.notify_one();
    let flush_until = tokio::time::Instant::now() + FLUSH_WAIT;
    while shared.link_state().connected && shared.buffer.counters().0 > 0 && tokio::time::Instant::now() < flush_until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    link_cancel.cancel();
    let _ = tokio::time::timeout(LINK_WAIT, link).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::EventCategory;

    fn store(path: &std::path::Path, backoff: Duration) -> (Store, Arc<Mutex<Vec<Option<String>>>>) {
        let shown: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
        let s = shown.clone();
        let store = Store {
            buffer: Buffer::open(path, 1 << 30).unwrap(),
            host: "h".into(),
            show_error: Box::new(move |e| lock(&s).push(e)),
            buffer_max_mb: Box::new(|| 1),
            lost_total: Arc::default(),
            stop: CancellationToken::new(),
            backoff,
            evicted: 0,
            last_overflow_event: None,
            lost: 0,
            last_error: String::new(),
        };
        store.buffer.set_busy_timeout(Duration::from_millis(1));
        (store, shown)
    }

    fn batch(n: usize) -> Vec<Event> {
        (0..n).map(|_| Event::new("m.x", EventCategory::Log, "log")).collect()
    }

    async fn stored(b: &Buffer, action: &str) -> Vec<Event> {
        let all = b.peek(1000, 1 << 30).await.unwrap();
        all.iter().map(|e| serde_json::from_slice::<Event>(&e.json).unwrap()).filter(|e| e.action == action).collect()
    }

    #[tokio::test]
    async fn refused_batch_is_kept_until_the_buffer_works_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        let (mut st, shown) = store(&path, Duration::from_millis(100));
        let other = rusqlite::Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let writing = tokio::spawn(async move { (st.store(batch(3)).await, st) });
        tokio::time::timeout(Duration::from_secs(20), async {
            while lock(&shown).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the write fails");
        assert!(!writing.is_finished());
        other.execute_batch("ROLLBACK").unwrap();
        let (ok, st) = writing.await.unwrap();
        assert!(ok);
        assert_eq!(stored(&st.buffer, "log").await.len(), 3);
        assert!(stored(&st.buffer, "events_lost").await.is_empty());
        let shown = lock(&shown);
        assert!(shown[0].is_some() && shown.last().unwrap().is_none(), "the error is shown and withdrawn");
    }

    #[tokio::test]
    async fn events_given_up_are_counted_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        let (mut st, _) = store(&path, Duration::from_millis(1));
        let other = rusqlite::Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        // The delays double from 1 ms: about half a second in all.
        assert!(!tokio::time::timeout(Duration::from_secs(20), st.store(batch(5))).await.expect("bounded"));
        assert_eq!(st.lost_total.load(Ordering::Relaxed), 5);
        other.execute_batch("ROLLBACK").unwrap();
        assert!(st.store(batch(1)).await && st.store(batch(1)).await);
        let lost = stored(&st.buffer, "events_lost").await;
        assert_eq!(lost.len(), 1, "reported once");
        assert_eq!((lost[0].severity, lost[0].fields["lost_events"].as_u64()), (Severity::High, Some(5)));
    }

    #[tokio::test]
    async fn damaged_buffer_is_replaced_and_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("buffer.db");
        std::fs::write(&path, vec![0x5a; 8192]).unwrap();
        let (mut st, _) = store(&path, Duration::from_millis(1));
        assert!(st.store(batch(1)).await);
        let ev = stored(&st.buffer, "buffer_corrupt").await;
        assert_eq!((ev.len(), ev[0].severity), (1, Severity::High));
        assert!(ev[0].fields["moved_to"].as_str().unwrap().contains("buffer.db.corrupt-"));
    }
}
