//! Module runtime: registry, capability probing, supervision, hot
//! reconfiguration and orderly shutdown of collectors.
//!
//! Each enabled module runs in its own supervisor task:
//!
//! * the collector's `run` future is spawned as a separate Tokio task, so a
//!   panic inside it is caught as a `JoinError` and never unwinds into the
//!   agent (with `panic = "unwind"`; see the status file for release builds);
//! * returning (without cancellation) or failing marks the module `Failed`
//!   with the error, emits a `module_failed` agent event and restarts it with
//!   exponential backoff + jitter;
//! * a module still `Starting` after a grace period is promoted to `Healthy`
//!   unless the collector reported something else itself.
//!
//! [`ModuleRuntime::apply`] compares the desired configuration with what is
//! running and restarts **only** the modules whose enabled flag, settings or
//! privacy policy changed.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{FutureExt as _, StreamExt as _};
use ilios_core::{
    Capability, Collector, CollectorContext, DeliveryTracker, Event, EventCategory, EventSink, HealthHandle, HealthState, HostInfo,
    ModuleHealth, ModuleManifest, ModuleSettings, PrivacyPolicy, PrivilegeLevel, ProbeEnv, Severity,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Module id used for the agent's own events.
pub const AGENT_MODULE: &str = "agent.core";

/// Build an agent self-event (`category = agent`).
pub fn agent_event(action: &str, severity: Severity, message: impl Into<String>) -> Event {
    Event::new(AGENT_MODULE, EventCategory::Agent, action).severity(severity).message(message)
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Validated set of available collectors.
#[derive(Clone, Default)]
pub struct Registry {
    modules: BTreeMap<String, Arc<dyn Collector>>,
    /// Problems found while building the registry (invalid manifest, duplicate id).
    pub rejected: Vec<String>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry").field("modules", &self.modules.keys().collect::<Vec<_>>()).finish()
    }
}

impl Registry {
    /// Validate manifests; invalid ones and duplicate ids are rejected (the
    /// first module with an id wins, later ones are refused and reported).
    pub fn build(collectors: Vec<Arc<dyn Collector>>) -> Registry {
        let mut r = Registry::default();
        for c in collectors {
            let m = c.manifest();
            if let Err(e) = m.validate() {
                tracing::error!(module = %m.id, error = %e, "module rejected: invalid manifest");
                r.rejected.push(format!("{}: invalid manifest: {e}", m.id));
                continue;
            }
            if r.modules.contains_key(&m.id) {
                tracing::error!(module = %m.id, "module rejected: duplicate module id");
                r.rejected.push(format!("{}: duplicate module id", m.id));
                continue;
            }
            r.modules.insert(m.id.clone(), c);
        }
        r
    }

    /// All collectors compiled into this binary for the current OS.
    pub fn builtin() -> Registry {
        #[allow(unused_mut)]
        let mut all: Vec<Arc<dyn Collector>> = Vec::new();
        all.extend(crate::platform::adapter_collectors());
        #[cfg(feature = "collectors")]
        all.extend(ilios_collectors::collectors());
        Registry::build(all)
    }

    pub fn ids(&self) -> impl Iterator<Item = &String> {
        self.modules.keys()
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn Collector>> {
        self.modules.get(id)
    }

    pub fn manifests(&self) -> Vec<ModuleManifest> {
        self.modules.values().map(|c| c.manifest()).collect()
    }

    pub fn len(&self) -> usize {
        self.modules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Split into (modules for this process, modules for the privileged helper).
    pub fn split(self, to_helper: impl Fn(&ModuleManifest) -> bool) -> (Registry, Registry) {
        let mut local = Registry { rejected: self.rejected, ..Default::default() };
        let mut helper = Registry::default();
        for (id, c) in self.modules {
            if to_helper(&c.manifest()) {
                helper.modules.insert(id, c);
            } else {
                local.modules.insert(id, c);
            }
        }
        (local, helper)
    }
}

/// Whether a manifest's permissions demand an elevated process.
///
/// Manifest permissions are free text ("root (read /var/spool/cron)",
/// "group:systemd-journal or root", "root or CAP_NET_ADMIN"), so each entry
/// is split into words; an entry that names root/Administrator/LocalSystem,
/// a Linux capability, ETW, audit, eBPF or the Security event log puts the
/// module into the privileged helper. Entries that explicitly say root is
/// not needed ("no root needed") are ignored.
pub fn needs_elevation(m: &ModuleManifest) -> bool {
    m.permissions.iter().any(|p| {
        let p = p.trim().to_ascii_lowercase();
        if ["no root", "not root", "without root", "unprivileged"].iter().any(|n| p.contains(n)) {
            return false;
        }
        if p.contains("eventlog:security") || p.starts_with("read:/var/log/audit") || p.starts_with("cap:") {
            return true;
        }
        p.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| {
            matches!(w, "root" | "administrator" | "administrators" | "admin" | "localsystem" | "elevated" | "privileged")
                || w.starts_with("cap_")
                || w.starts_with("etw")
                || w.starts_with("audit")
                || w == "ebpf"
        })
    })
}

/// Effective settings of a module: explicit configuration (with the
/// manifest defaults filled in for missing keys) or the manifest defaults.
pub fn effective_settings(m: &ModuleManifest, cfg: Option<&ModuleSettings>) -> ModuleSettings {
    match cfg {
        None => ModuleSettings { enabled: m.enabled_by_default, settings: m.default_settings.clone() },
        Some(s) => {
            let mut merged = m.default_settings.clone();
            match (merged.as_object_mut(), s.settings.as_object()) {
                (Some(base), Some(over)) => {
                    for (k, v) in over {
                        base.insert(k.clone(), v.clone());
                    }
                }
                _ => merged = s.settings.clone(),
            }
            ModuleSettings { enabled: s.enabled, settings: merged }
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/// How often a collector that reported `CollectorError::Unavailable` is tried again.
const UNAVAILABLE_RECHECK: Duration = Duration::from_secs(15 * 60);

/// Tunables of the supervisor (shortened in tests).
#[derive(Debug, Clone)]
pub struct SupervisorPolicy {
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// A run longer than this resets the backoff.
    pub stable_after: Duration,
    /// `Starting` is promoted to `Healthy` after this long.
    pub healthy_after: Duration,
}

impl Default for SupervisorPolicy {
    fn default() -> Self {
        SupervisorPolicy {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            stable_after: Duration::from_secs(60),
            healthy_after: Duration::from_secs(3),
        }
    }
}

/// Exponential backoff with ±20 % jitter.
pub fn backoff_delay(base: Duration, max: Duration, attempt: u32) -> Duration {
    let exp = base.saturating_mul(1u32 << attempt.min(20)).min(max);
    let jitter: f64 = rand::random_range(0.8..1.2);
    exp.mul_f64(jitter).min(max)
}

struct Instance {
    settings: ModuleSettings,
    privacy: PrivacyPolicy,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// Result of [`ModuleRuntime::apply`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub started: Vec<String>,
    pub stopped: Vec<String>,
    pub restarted: Vec<String>,
    pub unchanged: Vec<String>,
}

/// Result of [`ModuleRuntime::shutdown`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    pub stopped: Vec<String>,
    /// Modules that did not stop before the deadline and were aborted.
    pub aborted: Vec<String>,
}

/// A capability probe that takes longer is reported as unavailable.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// Probes running at the same time.
const PROBE_PARALLEL: usize = 8;

/// Capability probes of all modules (see [`ModuleRuntime::probe_plan`]).
pub struct ProbePlan {
    probes: Vec<(String, Arc<dyn Collector>, ProbeEnv)>,
    timeout: Duration,
}

impl ProbePlan {
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    pub async fn run(self) -> BTreeMap<String, Vec<Capability>> {
        let limit = self.timeout;
        // Boxed: the compiler cannot prove otherwise that the stream is `Send`.
        let probes = self.probes.into_iter().map(|(id, c, env)| {
            async move {
                let caps = probe(&id, c, env, limit).await;
                (id, caps)
            }
            .boxed()
        });
        let probes: Vec<_> = probes.collect();
        futures::stream::iter(probes).buffer_unordered(PROBE_PARALLEL).collect().await
    }
}

/// Probe one module; a panicking or hanging probe becomes a capability report.
pub async fn probe(id: &str, c: Arc<dyn Collector>, env: ProbeEnv, limit: Duration) -> Vec<Capability> {
    let mut task = AbortOnDrop(tokio::spawn(async move { c.probe(&env).await }));
    match tokio::time::timeout(limit, &mut task.0).await {
        Ok(Ok(caps)) => caps,
        Ok(Err(e)) => {
            tracing::error!(module = %id, error = %e, "probe panicked");
            vec![Capability::unavailable("probe", format!("probe failed: {}", panic_message(e)))]
        }
        Err(_) => {
            tracing::error!(module = %id, limit_s = limit.as_secs(), "probe did not finish");
            vec![Capability::unavailable("probe", format!("the capability check did not finish within {} s", limit.as_secs()))]
        }
    }
}

/// Supervises the collectors hosted by this process.
pub struct ModuleRuntime {
    registry: Registry,
    host: HostInfo,
    privilege: PrivilegeLevel,
    state_root: PathBuf,
    events: mpsc::Sender<Event>,
    policy: SupervisorPolicy,
    health: BTreeMap<String, HealthHandle>,
    desired: BTreeMap<String, ModuleSettings>,
    instances: HashMap<String, Instance>,
    stop_deadline: Duration,
    tracker: Option<DeliveryTracker>,
}

impl ModuleRuntime {
    pub fn new(
        registry: Registry,
        host: HostInfo,
        privilege: PrivilegeLevel,
        state_root: PathBuf,
        events: mpsc::Sender<Event>,
    ) -> ModuleRuntime {
        let health = registry.ids().map(|id| (id.clone(), HealthHandle::new())).collect();
        let desired = registry.modules.iter().map(|(id, c)| (id.clone(), effective_settings(&c.manifest(), None))).collect();
        ModuleRuntime {
            registry,
            host,
            privilege,
            state_root,
            events,
            policy: SupervisorPolicy::default(),
            health,
            desired,
            instances: HashMap::new(),
            stop_deadline: Duration::from_secs(10),
            tracker: None,
        }
    }

    /// What the receiver of the events reports to. Without one, events count as
    /// stored as soon as they are in the channel.
    pub fn with_tracker(mut self, t: DeliveryTracker) -> Self {
        self.tracker = Some(t);
        self
    }

    pub fn with_policy(mut self, p: SupervisorPolicy) -> Self {
        self.policy = p;
        self
    }

    /// Deadline for a module to stop when it is reconfigured.
    pub fn with_stop_deadline(mut self, d: Duration) -> Self {
        self.stop_deadline = d;
        self
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// What to probe, for [`ProbePlan::run`]. Probing itself does not need the
    /// runtime, so a caller that keeps it behind a lock can release it first.
    pub fn probe_plan(&self) -> ProbePlan {
        ProbePlan {
            probes: self
                .registry
                .modules
                .iter()
                .map(|(id, c)| {
                    let env = ProbeEnv {
                        host: self.host.clone(),
                        privilege: self.privilege,
                        settings: self.desired.get(id).map(|s| s.settings.clone()).unwrap_or_default(),
                    };
                    (id.clone(), c.clone(), env)
                })
                .collect(),
            timeout: PROBE_TIMEOUT,
        }
    }

    /// Current health of all hosted modules.
    pub fn health(&self) -> BTreeMap<String, ModuleHealth> {
        self.health.iter().map(|(k, v)| (k.clone(), v.snapshot())).collect()
    }

    /// Whether a module is enabled in the currently applied configuration.
    pub fn enabled(&self, id: &str) -> bool {
        self.desired.get(id).is_some_and(|s| s.enabled)
    }

    /// Apply a configuration: start, stop or restart exactly the modules
    /// whose effective settings, enabled flag or privacy policy changed.
    pub async fn apply(&mut self, modules: &BTreeMap<String, ModuleSettings>, privacy: &PrivacyPolicy) -> ApplyReport {
        let mut report = ApplyReport::default();
        for (id, c) in self.registry.modules.clone() {
            let manifest = c.manifest();
            let want = effective_settings(&manifest, modules.get(&id));
            self.desired.insert(id.clone(), want.clone());
            let running = self.instances.get(&id);
            let same = running.is_some_and(|i| i.settings == want && &i.privacy == privacy && !i.handle.is_finished());
            if want.enabled && same {
                report.unchanged.push(id.clone());
                continue;
            }
            let had = self.instances.contains_key(&id);
            if had {
                self.stop_instance(&id).await;
            }
            let health = self.health.entry(id.clone()).or_default().clone();
            if want.enabled {
                let inst = self.spawn_instance(&id, c, want, privacy.clone(), health);
                self.instances.insert(id.clone(), inst);
                if had { report.restarted.push(id) } else { report.started.push(id) }
            } else {
                health.set(HealthState::Disabled, "disabled by configuration");
                if had {
                    report.stopped.push(id);
                } else {
                    report.unchanged.push(id);
                }
            }
        }
        report
    }

    async fn stop_instance(&mut self, id: &str) {
        if let Some(inst) = self.instances.remove(id) {
            inst.cancel.cancel();
            let mut handle = inst.handle;
            if tokio::time::timeout(self.stop_deadline, &mut handle).await.is_err() {
                tracing::warn!(module = %id, "module did not stop within the deadline, aborting");
                handle.abort();
            }
        }
    }

    fn spawn_instance(
        &self,
        id: &str,
        collector: Arc<dyn Collector>,
        settings: ModuleSettings,
        privacy: PrivacyPolicy,
        health: HealthHandle,
    ) -> Instance {
        let cancel = CancellationToken::new();
        let sup = Supervisor {
            id: id.to_string(),
            collector,
            settings: settings.settings.clone(),
            privacy: privacy.clone(),
            host: self.host.clone(),
            privilege: self.privilege,
            state_dir: self.state_root.join(sanitize(id)),
            events: self.events.clone(),
            tracker: self.tracker.clone(),
            health,
            policy: self.policy.clone(),
            cancel: cancel.clone(),
        };
        let handle = tokio::spawn(sup.run());
        Instance { settings, privacy, cancel, handle }
    }

    /// Stop every module; modules still running after `deadline` are aborted.
    pub async fn shutdown(&mut self, deadline: Duration) -> ShutdownReport {
        let mut report = ShutdownReport::default();
        for inst in self.instances.values() {
            inst.cancel.cancel();
        }
        let until = tokio::time::Instant::now() + deadline;
        for (id, inst) in self.instances.drain() {
            let mut handle = inst.handle;
            match tokio::time::timeout_at(until, &mut handle).await {
                Ok(_) => report.stopped.push(id.clone()),
                Err(_) => {
                    tracing::warn!(module = %id, "module did not stop before the shutdown deadline, aborting");
                    handle.abort();
                    report.aborted.push(id.clone());
                }
            }
            if let Some(h) = self.health.get(&id) {
                h.set(HealthState::Stopped, "agent shutting down");
            }
        }
        report.stopped.sort();
        report.aborted.sort();
        report
    }
}

impl Drop for ModuleRuntime {
    fn drop(&mut self) {
        for inst in self.instances.values() {
            inst.cancel.cancel();
            inst.handle.abort();
        }
    }
}

fn sanitize(id: &str) -> String {
    id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect()
}

/// Extract a readable message from a task `JoinError`.
pub fn panic_message(e: tokio::task::JoinError) -> String {
    if e.is_panic() {
        let p = e.into_panic();
        if let Some(s) = p.downcast_ref::<&str>() {
            return format!("panicked: {s}");
        }
        if let Some(s) = p.downcast_ref::<String>() {
            return format!("panicked: {s}");
        }
        "panicked".to_string()
    } else {
        "task cancelled".to_string()
    }
}

/// Aborts the wrapped task when dropped.
pub(crate) struct AbortOnDrop<T>(pub(crate) JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Supervisor {
    id: String,
    collector: Arc<dyn Collector>,
    settings: serde_json::Value,
    privacy: PrivacyPolicy,
    host: HostInfo,
    privilege: PrivilegeLevel,
    state_dir: PathBuf,
    events: mpsc::Sender<Event>,
    tracker: Option<DeliveryTracker>,
    health: HealthHandle,
    policy: SupervisorPolicy,
    cancel: CancellationToken,
}

impl Supervisor {
    async fn run(self) {
        let mut attempt: u32 = 0;
        let mut unavailable_reported = false;
        if let Err(e) = std::fs::create_dir_all(&self.state_dir) {
            tracing::warn!(module = %self.id, error = %e, "cannot create module state directory");
        }
        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            self.health.set(HealthState::Starting, "");
            let mut sink = EventSink::new(self.events.clone(), &self.id, &self.host.hostname, self.health.clone());
            if let Some(t) = &self.tracker {
                sink = sink.tracked(t.clone());
            }
            let ctx = CollectorContext {
                settings: self.settings.clone(),
                privacy: self.privacy.clone(),
                sink,
                health: self.health.clone(),
                cancel: self.cancel.child_token(),
                host: self.host.clone(),
                privilege: self.privilege,
                state_dir: self.state_dir.clone(),
            };
            let collector = self.collector.clone();
            let started = Instant::now();
            // Aborts the collector task if this supervisor is itself aborted
            // (stop/shutdown deadline exceeded).
            let mut task = AbortOnDrop(tokio::spawn(async move { collector.run(ctx).await }));
            tracing::info!(module = %self.id, "module started");
            let promote = tokio::time::sleep(self.policy.healthy_after);
            tokio::pin!(promote);
            let mut promoted = false;
            let result = loop {
                tokio::select! {
                    r = &mut task.0 => break r,
                    _ = &mut promote, if !promoted => {
                        promoted = true;
                        if self.health.snapshot().state == HealthState::Starting {
                            self.health.healthy();
                        }
                    }
                }
            };
            if self.cancel.is_cancelled() {
                match &result {
                    Ok(Err(e)) => tracing::info!(module = %self.id, error = %e, "module stopped with error during shutdown"),
                    Err(e) if e.is_panic() => tracing::warn!(module = %self.id, "module panicked while stopping"),
                    _ => tracing::info!(module = %self.id, "module stopped"),
                }
                self.health.set(HealthState::Stopped, "");
                break;
            }
            // "Cannot run on this host" is a statement about the host, not a crash:
            // report it once, do not count restarts, and only re-check occasionally
            // (the data source may appear later, e.g. a daemon gets installed).
            if let Ok(Err(ilios_core::CollectorError::Unavailable(reason))) = &result {
                if !unavailable_reported {
                    unavailable_reported = true;
                    tracing::warn!(module = %self.id, reason = %reason, recheck_in_s = UNAVAILABLE_RECHECK.as_secs(), "module unavailable on this host");
                    let ev = agent_event("module_unavailable", Severity::Low, format!("module {} is unavailable: {reason}", self.id))
                        .field("module_id", self.id.clone())
                        .field("reason", reason.clone());
                    let _ = self.events.try_send(ev);
                }
                self.health.set(HealthState::Unavailable, reason.clone());
                tokio::select! {
                    _ = tokio::time::sleep(UNAVAILABLE_RECHECK) => continue,
                    _ = self.cancel.cancelled() => {
                        self.health.set(HealthState::Stopped, "");
                        break;
                    }
                }
            }
            unavailable_reported = false;
            let msg = match result {
                Ok(Ok(())) => "collector returned unexpectedly".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(e) => panic_message(e),
            };
            if started.elapsed() >= self.policy.stable_after {
                attempt = 0;
            }
            let delay = backoff_delay(self.policy.backoff_base, self.policy.backoff_max, attempt);
            attempt = attempt.saturating_add(1);
            tracing::error!(module = %self.id, error = %msg, retry_in_ms = delay.as_millis() as u64, "module failed");
            self.health.error(msg.clone());
            self.health.set(HealthState::Failed, format!("{msg} (restart in {}s)", delay.as_secs_f32().ceil()));
            self.health.note_restart();
            let ev = agent_event("module_failed", Severity::Medium, format!("module {} failed: {msg}", self.id))
                .field("module_id", self.id.clone())
                .field("error", msg.clone())
                .field("restart_in_ms", delay.as_millis() as u64);
            // Never block supervision on a saturated pipeline.
            let _ = self.events.try_send(ev);
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = self.cancel.cancelled() => {
                    self.health.set(HealthState::Stopped, "");
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use async_trait::async_trait;
    use ilios_core::{CollectorError, ModuleKind};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Configurable fake collector.
    pub struct Fake {
        pub id: String,
        pub mode: FakeMode,
        pub runs: Arc<AtomicU32>,
        pub enabled_by_default: bool,
        pub permissions: Vec<String>,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum FakeMode {
        /// Emit one event per 10 ms until cancelled.
        Ticker,
        /// Fail immediately.
        Fail,
        /// Panic immediately.
        Panic,
        /// Return Ok immediately.
        Return,
        /// Ignore cancellation forever.
        Stubborn,
        /// Report that the data source does not exist on this host.
        Unavailable,
        /// The capability probe never returns.
        ProbeHangs,
    }

    impl Fake {
        pub fn new(id: &str, mode: FakeMode) -> Arc<Fake> {
            Arc::new(Fake { id: id.into(), mode, runs: Arc::new(AtomicU32::new(0)), enabled_by_default: true, permissions: vec![] })
        }
    }

    #[async_trait]
    impl Collector for Fake {
        fn manifest(&self) -> ModuleManifest {
            let mut m = ModuleManifest::new(&self.id, "fake", "0.1.0", ModuleKind::Agent, "fake");
            m.enabled_by_default = self.enabled_by_default;
            m.default_settings = serde_json::json!({"interval": 1});
            m.permissions = self.permissions.clone();
            m
        }
        async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
            if self.mode == FakeMode::Panic {
                panic!("probe boom");
            }
            if self.mode == FakeMode::ProbeHangs {
                std::future::pending::<()>().await;
            }
            vec![Capability::supported("fake.cap", "test")]
        }
        async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            match self.mode {
                FakeMode::Fail => Err(CollectorError::Other("boom".into())),
                FakeMode::Panic => panic!("collector boom"),
                FakeMode::Return => Ok(()),
                FakeMode::Unavailable => Err(CollectorError::Unavailable("no such source".into())),
                FakeMode::Stubborn | FakeMode::ProbeHangs => loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                },
                FakeMode::Ticker => {
                    let mut n = 0u64;
                    loop {
                        tokio::select! {
                            _ = ctx.cancel.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                                n += 1;
                                let ev = Event::new("", EventCategory::Log, "tick")
                                    .field("n", n)
                                    .field("settings", ctx.settings.clone());
                                if ctx.sink.emit(ev).await.is_err() { return Ok(()); }
                            }
                        }
                    }
                }
            }
        }
    }

    fn fast() -> SupervisorPolicy {
        SupervisorPolicy {
            backoff_base: Duration::from_millis(20),
            backoff_max: Duration::from_millis(80),
            stable_after: Duration::from_secs(60),
            healthy_after: Duration::from_millis(30),
        }
    }

    fn runtime(cols: Vec<Arc<dyn Collector>>) -> (ModuleRuntime, mpsc::Receiver<Event>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::channel(10_000);
        let rt = ModuleRuntime::new(
            Registry::build(cols),
            HostInfo { hostname: "h".into(), ..Default::default() },
            PrivilegeLevel::Unprivileged,
            dir.path().to_path_buf(),
            tx,
        )
        .with_policy(fast())
        .with_stop_deadline(Duration::from_millis(200));
        (rt, rx, dir)
    }

    #[test]
    fn registry_rejects_duplicates_and_invalid() {
        let r = Registry::build(vec![
            Fake::new("a.one", FakeMode::Return),
            Fake::new("a.one", FakeMode::Return),
            Fake::new("Bad Id", FakeMode::Return),
        ]);
        assert_eq!(r.len(), 1);
        assert_eq!(r.rejected.len(), 2);
    }

    #[test]
    fn elevation_and_effective_settings() {
        let mut m = ModuleManifest::new("x.y", "n", "1.0.0", ModuleKind::Linux, "d");
        assert!(!needs_elevation(&m));
        m.permissions = vec!["net:outbound".into()];
        assert!(!needs_elevation(&m));
        m.permissions.push("root".into());
        assert!(needs_elevation(&m));
        // Free-text permissions as the platform crates write them.
        for (text, elevated) in [
            ("group:systemd-journal or root", true),
            ("root (read /var/spool/cron, /var/spool/at)", true),
            ("root or CAP_NET_ADMIN (netlink connector)", true),
            ("read:/dev/kmsg (root or CAP_SYSLOG when kernel.dmesg_restrict=1)", true),
            ("read:configured paths (root/Administrator for e.g. /etc/sudoers)", true),
            ("eventlog:Security", true),
            ("auditd running", true),
            ("exec:dpkg-query / rpm (no root needed)", false),
            ("exec:systemctl", false),
            ("read:configured log files", false),
            ("group:systemd-journal", false),
        ] {
            m.permissions = vec![text.into()];
            assert_eq!(needs_elevation(&m), elevated, "{text}");
        }
        m.default_settings = serde_json::json!({"a": 1, "b": 2});
        m.enabled_by_default = true;
        assert!(effective_settings(&m, None).enabled);
        let s = effective_settings(&m, Some(&ModuleSettings { enabled: false, settings: serde_json::json!({"b": 3}) }));
        assert_eq!(s.settings, serde_json::json!({"a": 1, "b": 3}));
        assert!(!s.enabled);
    }

    #[tokio::test]
    async fn unavailable_collector_is_reported_once_and_not_restarted() {
        let una = Fake::new("t.una", FakeMode::Unavailable);
        let (mut rt, mut rx, _d) = runtime(vec![una.clone() as Arc<dyn Collector>]);
        rt.probe_plan().run().await;
        rt.apply(&BTreeMap::new(), &PrivacyPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(una.runs.load(Ordering::SeqCst), 1, "no restart loop");
        let h = rt.health();
        assert_eq!(h["t.una"].state, HealthState::Unavailable);
        assert!(h["t.una"].detail.contains("no such source"));
        assert_eq!(h["t.una"].restarts, 0);
        let mut unavailable = 0;
        while let Ok(ev) = rx.try_recv() {
            assert_ne!(ev.action, "module_failed");
            if ev.action == "module_unavailable" {
                unavailable += 1;
            }
        }
        assert_eq!(unavailable, 1);
        rt.shutdown(Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn failing_panicking_returning_collectors_are_restarted() {
        let fail = Fake::new("t.fail", FakeMode::Fail);
        let panic = Fake::new("t.panic", FakeMode::Panic);
        let ret = Fake::new("t.return", FakeMode::Return);
        let ok = Fake::new("t.ok", FakeMode::Ticker);
        let (mut rt, mut rx, _d) = runtime(vec![fail.clone(), panic.clone(), ret.clone(), ok.clone() as Arc<dyn Collector>]);
        let caps = rt.probe_plan().run().await;
        assert_eq!(caps["t.ok"][0].id, "fake.cap");
        assert_eq!(caps["t.panic"][0].status, ilios_core::CapabilityStatus::Unavailable, "panicking probe isolated");
        let rep = rt.apply(&BTreeMap::new(), &PrivacyPolicy::default()).await;
        assert_eq!(rep.started.len(), 4);
        tokio::time::sleep(Duration::from_millis(600)).await;
        for f in [&fail, &panic, &ret] {
            assert!(f.runs.load(Ordering::SeqCst) >= 3, "{} restarted: {}", f.id, f.runs.load(Ordering::SeqCst));
        }
        let h = rt.health();
        assert!(matches!(h["t.fail"].state, HealthState::Failed | HealthState::Starting));
        assert!(h["t.fail"].errors >= 2);
        assert!(h["t.fail"].restarts >= 2);
        assert!(h["t.panic"].detail.contains("panicked") || h["t.panic"].state == HealthState::Starting);
        assert_eq!(h["t.ok"].state, HealthState::Healthy);
        assert!(h["t.ok"].events_emitted > 5);
        assert_eq!(ok.runs.load(Ordering::SeqCst), 1, "healthy module untouched");
        // module_failed events were emitted
        let mut failed = 0;
        let mut ticks = 0;
        while let Ok(ev) = rx.try_recv() {
            if ev.action == "module_failed" {
                failed += 1;
                assert_eq!(ev.category, EventCategory::Agent);
            }
            if ev.action == "tick" {
                assert_eq!(ev.module, "t.ok");
                assert_eq!(ev.host, "h");
                ticks += 1;
            }
        }
        assert!(failed >= 6 && ticks > 5);
        let s = rt.shutdown(Duration::from_secs(2)).await;
        assert_eq!(s.aborted, Vec::<String>::new());
        assert_eq!(s.stopped.len(), 4);
    }

    #[tokio::test]
    async fn hanging_probe_is_reported_and_others_finish() {
        let (rt, _rx, _d) =
            runtime(vec![Fake::new("t.hang", FakeMode::ProbeHangs), Fake::new("t.ok", FakeMode::Ticker) as Arc<dyn Collector>]);
        let plan = rt.probe_plan().with_timeout(Duration::from_millis(200));
        let caps = tokio::time::timeout(Duration::from_secs(10), plan.run()).await.expect("bounded");
        assert_eq!(caps["t.hang"][0].status, ilios_core::CapabilityStatus::Unavailable);
        assert!(caps["t.hang"][0].detail.contains("did not finish"), "{}", caps["t.hang"][0].detail);
        assert_eq!(caps["t.ok"][0].id, "fake.cap");
    }

    #[tokio::test]
    async fn hot_reconfigure_touches_only_changed_modules() {
        let a = Fake::new("t.a", FakeMode::Ticker);
        let b = Fake::new("t.b", FakeMode::Ticker);
        let c = Fake::new("t.c", FakeMode::Ticker);
        let (mut rt, _rx, _d) = runtime(vec![a.clone(), b.clone(), c.clone() as Arc<dyn Collector>]);
        let p = PrivacyPolicy::default();
        rt.apply(&BTreeMap::new(), &p).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut cfg = BTreeMap::new();
        // a: same as defaults (explicitly), b: new settings, c: disabled
        cfg.insert("t.a".into(), ModuleSettings { enabled: true, settings: serde_json::json!({"interval": 1}) });
        cfg.insert("t.b".into(), ModuleSettings { enabled: true, settings: serde_json::json!({"interval": 5}) });
        cfg.insert("t.c".into(), ModuleSettings { enabled: false, settings: serde_json::json!({}) });
        let rep = rt.apply(&cfg, &p).await;
        assert_eq!(rep.unchanged, vec!["t.a".to_string()]);
        assert_eq!(rep.restarted, vec!["t.b".to_string()]);
        assert_eq!(rep.stopped, vec!["t.c".to_string()]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(a.runs.load(Ordering::SeqCst), 1);
        assert_eq!(b.runs.load(Ordering::SeqCst), 2);
        assert_eq!(c.runs.load(Ordering::SeqCst), 1);
        assert_eq!(rt.health()["t.c"].state, HealthState::Disabled);
        // re-applying the same config changes nothing
        let rep = rt.apply(&cfg, &p).await;
        assert_eq!(rep.unchanged.len(), 3);
        // re-enable c
        cfg.remove("t.c");
        let rep = rt.apply(&cfg, &p).await;
        assert_eq!(rep.started, vec!["t.c".to_string()]);
        rt.shutdown(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn shutdown_deadline_aborts_stubborn_modules() {
        let s = Fake::new("t.stubborn", FakeMode::Stubborn);
        let ok = Fake::new("t.ok", FakeMode::Ticker);
        let (mut rt, _rx, _d) = runtime(vec![s.clone(), ok.clone() as Arc<dyn Collector>]);
        rt.apply(&BTreeMap::new(), &PrivacyPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t = Instant::now();
        let rep = rt.shutdown(Duration::from_millis(300)).await;
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(rep.aborted, vec!["t.stubborn".to_string()]);
        assert_eq!(rep.stopped, vec!["t.ok".to_string()]);
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        let b = Duration::from_secs(1);
        let m = Duration::from_secs(300);
        assert!(backoff_delay(b, m, 0) <= Duration::from_millis(1200));
        assert!(backoff_delay(b, m, 5) >= Duration::from_millis(25_600));
        assert!(backoff_delay(b, m, 40) <= m);
    }
}
