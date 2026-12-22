//! Cross-platform collector interfaces.
//!
//! The agent runtime only knows these traits. `ilios-platform-windows` and
//! `ilios-platform-linux` provide independent native implementations; the
//! shared `ilios-collectors` crate provides platform-neutral ones.
//!
//! Lifecycle of a collector, driven by the agent runtime:
//!
//! 1. `manifest()`  — static description (id, schema, permissions, docs).
//! 2. `probe()`     — inspect the host and report real capabilities.
//! 3. `run(ctx)`    — collect until `ctx.cancel` fires. Returning `Ok(())`
//!    after cancellation is a clean stop; returning early or with `Err` makes
//!    the runtime mark the module `Failed` and restart it with backoff.
//! 4. A configuration change cancels the running instance and calls `run`
//!    again with the new settings.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::agent::PrivacyPolicy;
use crate::delivery::{DeliveryTracker, Progress};
use crate::event::{Event, NetworkInfo, OsFamily, ProcessInfo, ServiceInfo};
use crate::module::{Capability, HealthState, ModuleHealth, ModuleManifest};

// ---------------------------------------------------------------------------
// Host description
// ---------------------------------------------------------------------------

/// Privilege level the collecting process is running with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    /// Ordinary user / dedicated low-privilege service account.
    #[default]
    Unprivileged,
    /// Some elevated rights (Linux capabilities, specific Windows privileges,
    /// membership in `adm`/`systemd-journal`/`Event Log Readers`).
    Partial,
    /// root / Administrator (elevated) / LocalSystem.
    Full,
}

/// Static facts about the monitored host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub os_family: Option<OsFamily>,
    /// e.g. `Windows 10 Home`, `Ubuntu 26.04.1 LTS`.
    #[serde(default)]
    pub os_name: String,
    /// e.g. `10.0.19045`, `26.04`.
    #[serde(default)]
    pub os_version: String,
    /// Kernel version / Windows build.
    #[serde(default)]
    pub kernel: String,
    /// `x86_64`, `aarch64`, ...
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    /// Stable machine identifier when available (machine-id / MachineGuid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// `wsl`, `docker`, `kvm`, `hyperv`, ... when virtualisation is detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtualization: Option<String>,
}

/// Context passed to [`Collector::probe`].
#[derive(Debug, Clone, Default)]
pub struct ProbeEnv {
    pub host: HostInfo,
    pub privilege: PrivilegeLevel,
    /// Settings that would be used for `run` (may influence capabilities).
    pub settings: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Event sink & health
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CollectorError {
    /// The collector cannot run on this host / with these privileges.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Insufficient privileges for the data source.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Invalid settings for this module.
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The event sink was closed (agent is shutting down).
    #[error("event sink closed")]
    SinkClosed,
    #[error("{0}")]
    Other(String),
}

impl CollectorError {
    pub fn other(e: impl std::fmt::Display) -> Self {
        CollectorError::Other(e.to_string())
    }
}

#[derive(Debug, Default)]
struct SinkCounters {
    emitted: AtomicU64,
    dropped: AtomicU64,
}

/// Where collectors put events. Cheap to clone.
///
/// The sink stamps `host` and `module` when the collector left them empty and
/// keeps per-module counters that feed [`ModuleHealth`].
#[derive(Debug, Clone)]
pub struct EventSink {
    tx: mpsc::Sender<Event>,
    module_id: Arc<str>,
    host: Arc<str>,
    counters: Arc<SinkCounters>,
    health: HealthHandle,
    tracker: Option<DeliveryTracker>,
    progress: Arc<Progress>,
}

impl EventSink {
    pub fn new(tx: mpsc::Sender<Event>, module_id: &str, host: &str, health: HealthHandle) -> Self {
        EventSink {
            tx,
            module_id: Arc::from(module_id),
            host: Arc::from(host),
            counters: Arc::new(SinkCounters::default()),
            health,
            tracker: None,
            progress: Arc::default(),
        }
    }

    /// The receiver of the channel reports to `tracker` what became of each
    /// event. Without one an event counts as stored when it is accepted.
    pub fn tracked(mut self, tracker: DeliveryTracker) -> Self {
        self.tracker = Some(tracker);
        self
    }

    pub(crate) fn progress(&self) -> &Arc<Progress> {
        &self.progress
    }

    /// Whether waiting for confirmations is pointless.
    pub(crate) fn is_abandoned(&self) -> bool {
        self.is_closed() || self.tracker.as_ref().is_some_and(DeliveryTracker::is_closed)
    }

    fn accept(&self, ev: &Event) {
        if let Some(t) = &self.tracker {
            t.accept(&self.progress, ev.id);
        }
    }

    fn stamp(&self, ev: &mut Event) {
        if ev.host.is_empty() {
            ev.host = self.host.to_string();
        }
        if ev.module.is_empty() {
            ev.module = self.module_id.to_string();
        }
    }

    /// Emit an event, waiting for capacity (back-pressure). Fails only when the
    /// agent is shutting down.
    pub async fn emit(&self, mut ev: Event) -> Result<(), CollectorError> {
        self.stamp(&mut ev);
        // The room first: a call that is cancelled while it waits has not accepted anything.
        let room = self.tx.reserve().await.map_err(|_| CollectorError::SinkClosed)?;
        self.accept(&ev);
        room.send(ev);
        self.counters.emitted.fetch_add(1, Ordering::Relaxed);
        self.health.note_event();
        Ok(())
    }

    /// Emit without waiting. Returns `false` (and counts a drop) when the
    /// pipeline is saturated. Use from blocking/OS-callback contexts for
    /// high-volume, low-value events only.
    pub fn try_emit(&self, mut ev: Event) -> bool {
        self.stamp(&mut ev);
        match self.tx.try_reserve() {
            Ok(room) => {
                self.accept(&ev);
                room.send(ev);
                self.counters.emitted.fetch_add(1, Ordering::Relaxed);
                self.health.note_event();
                true
            }
            Err(_) => {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
                self.health.note_drop();
                false
            }
        }
    }

    /// Blocking emit for use on dedicated OS threads (not on the async runtime).
    pub fn blocking_emit(&self, mut ev: Event) -> Result<(), CollectorError> {
        self.stamp(&mut ev);
        // Stays unfinished when the channel is closed: the event is lost, its record must be read again.
        self.accept(&ev);
        self.tx.blocking_send(ev).map_err(|_| CollectorError::SinkClosed)?;
        self.counters.emitted.fetch_add(1, Ordering::Relaxed);
        self.health.note_event();
        Ok(())
    }

    pub fn emitted(&self) -> u64 {
        self.counters.emitted.load(Ordering::Relaxed)
    }
    pub fn dropped(&self) -> u64 {
        self.counters.dropped.load(Ordering::Relaxed)
    }
    pub fn module_id(&self) -> &str {
        &self.module_id
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Shared, thread-safe handle a collector uses to report its own health.
#[derive(Debug, Clone, Default)]
pub struct HealthHandle(Arc<RwLock<ModuleHealth>>);

impl HealthHandle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the state with an explanation. `since` is updated on state change.
    pub fn set(&self, state: HealthState, detail: impl Into<String>) {
        let mut h = self.0.write().unwrap_or_else(|e| e.into_inner());
        if h.state != state || h.since.is_none() {
            h.since = Some(Utc::now());
        }
        h.state = state;
        h.detail = detail.into();
    }

    pub fn healthy(&self) {
        self.set(HealthState::Healthy, "");
    }

    pub fn degraded(&self, detail: impl Into<String>) {
        self.set(HealthState::Degraded, detail);
    }

    /// Record a non-fatal error (keeps the current state, remembers the message).
    pub fn error(&self, msg: impl Into<String>) {
        let mut h = self.0.write().unwrap_or_else(|e| e.into_inner());
        h.errors += 1;
        h.last_error_at = Some(Utc::now());
        h.detail = msg.into();
    }

    pub fn note_event(&self) {
        let mut h = self.0.write().unwrap_or_else(|e| e.into_inner());
        h.events_emitted += 1;
        h.last_event_at = Some(Utc::now());
    }

    pub fn note_drop(&self) {
        let mut h = self.0.write().unwrap_or_else(|e| e.into_inner());
        h.events_dropped += 1;
    }

    pub fn note_restart(&self) {
        let mut h = self.0.write().unwrap_or_else(|e| e.into_inner());
        h.restarts += 1;
    }

    pub fn snapshot(&self) -> ModuleHealth {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Everything a collector needs while running.
#[derive(Debug, Clone)]
pub struct CollectorContext {
    /// Module settings (validated against the manifest's `config_schema`).
    pub settings: serde_json::Value,
    /// Effective privacy policy; collectors MUST honour it (e.g. drop or
    /// redact command lines, skip raw records).
    pub privacy: PrivacyPolicy,
    pub sink: EventSink,
    pub health: HealthHandle,
    /// Fires when the collector must stop (shutdown or reconfiguration).
    pub cancel: CancellationToken,
    pub host: HostInfo,
    pub privilege: PrivilegeLevel,
    /// Private, persistent directory for this module (cursors, baselines).
    pub state_dir: PathBuf,
}

impl CollectorContext {
    /// Deserialize the settings into the module's typed configuration.
    pub fn parse_settings<T: serde::de::DeserializeOwned>(&self) -> Result<T, CollectorError> {
        serde_json::from_value(self.settings.clone()).map_err(|e| CollectorError::Config(e.to_string()))
    }

    /// Apply the command-line privacy policy to a process command line.
    pub fn cmdline(&self, cmdline: Option<String>) -> Option<String> {
        self.privacy.apply_cmdline(cmdline)
    }
}

// ---------------------------------------------------------------------------
// Collector traits
// ---------------------------------------------------------------------------

/// A monitoring module running inside the agent.
#[async_trait]
pub trait Collector: Send + Sync + 'static {
    /// Static manifest. Must be cheap and side-effect free.
    fn manifest(&self) -> ModuleManifest;

    /// Inspect the host and report what is really available. Must not claim
    /// `Supported` for anything that is not implemented and usable.
    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability>;

    /// Collect until `ctx.cancel` is cancelled.
    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError>;
}

/// Process creation/termination and process-tree visibility.
#[async_trait]
pub trait ProcessMonitor: Collector {
    /// Point-in-time list of running processes.
    async fn snapshot(&self) -> Result<Vec<ProcessInfo>, CollectorError>;
}

/// File system change monitoring (create/modify/delete/rename/permissions).
pub trait FileSystemMonitor: Collector {
    /// Name of the native mechanism in use, e.g. `inotify`, `fanotify`,
    /// `ReadDirectoryChangesW`.
    fn mechanism(&self) -> &'static str;
}

/// Network connection and listener visibility.
#[async_trait]
pub trait NetworkMonitor: Collector {
    /// Point-in-time list of sockets/connections.
    async fn connections(&self) -> Result<Vec<NetworkInfo>, CollectorError>;
}

/// Authentication activity (logons, SSH, sudo, failed logins).
pub trait AuthenticationMonitor: Collector {
    /// Native sources this monitor reads, e.g. `Security/4624`, `journald:sshd`.
    fn sources(&self) -> Vec<String>;
}

/// Service manager visibility (Windows SCM / systemd).
#[async_trait]
pub trait ServiceMonitor: Collector {
    /// Point-in-time list of services/units.
    async fn list_services(&self) -> Result<Vec<ServiceInfo>, CollectorError>;
}

/// Generic log/event stream collector (Windows Event Log, ETW, journald,
/// syslog, auditd, kernel log).
pub trait EventCollector: Collector {
    /// Native channels/streams this collector reads.
    fn sources(&self) -> Vec<String>;
}

/// The per-OS entry point. Each platform crate exposes
/// `pub fn adapter() -> Box<dyn PlatformAdapter>`.
pub trait PlatformAdapter: Send + Sync {
    fn os(&self) -> OsFamily;
    /// Collect static host facts.
    fn host_info(&self) -> HostInfo;
    /// Privilege level of the current process.
    fn privilege(&self) -> PrivilegeLevel;
    /// All native collectors this platform provides.
    fn collectors(&self) -> Vec<Arc<dyn Collector>>;

    // Typed access to the primary monitor of each domain. `None` means the
    // platform does not implement that interface (it must then also not
    // report the corresponding capabilities).
    fn process_monitor(&self) -> Option<Arc<dyn ProcessMonitor>> {
        None
    }
    fn file_system_monitor(&self) -> Option<Arc<dyn FileSystemMonitor>> {
        None
    }
    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        None
    }
    fn authentication_monitor(&self) -> Option<Arc<dyn AuthenticationMonitor>> {
        None
    }
    fn service_monitor(&self) -> Option<Arc<dyn ServiceMonitor>> {
        None
    }
    fn event_collectors(&self) -> Vec<Arc<dyn EventCollector>> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventCategory;

    #[tokio::test]
    async fn sink_stamps_and_counts() {
        let (tx, mut rx) = mpsc::channel(1);
        let health = HealthHandle::new();
        let sink = EventSink::new(tx, "test.module", "host-1", health.clone());
        sink.emit(Event::new("", EventCategory::Agent, "agent_start")).await.unwrap();
        // channel (capacity 1) is now full → try_emit must drop
        assert!(!sink.try_emit(Event::new("x.y", EventCategory::Agent, "agent_start")));
        let ev = rx.recv().await.unwrap();
        assert_eq!(ev.host, "host-1");
        assert_eq!(ev.module, "test.module");
        assert_eq!(sink.emitted(), 1);
        assert_eq!(sink.dropped(), 1);
        let h = health.snapshot();
        assert_eq!((h.events_emitted, h.events_dropped), (1, 1));
        drop(rx);
        assert!(matches!(sink.emit(Event::new("", EventCategory::Agent, "agent_stop")).await, Err(CollectorError::SinkClosed)));
    }

    #[test]
    fn health_handle_tracks_state() {
        let h = HealthHandle::new();
        h.set(HealthState::Starting, "");
        h.error("boom");
        h.degraded("partial");
        let s = h.snapshot();
        assert_eq!(s.state, HealthState::Degraded);
        assert_eq!(s.errors, 1);
        assert!(s.since.is_some());
    }
}
