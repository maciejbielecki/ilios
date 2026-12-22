//! Standalone runner for a single collector outside the agent runtime.
//!
//! Used by `examples/collect.rs` and by the integration tests: it builds a
//! [`CollectorContext`] with a bounded channel, runs the collector on a task
//! and exposes the received events.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ilios_core::{
    Collector, CollectorContext, CollectorError, DeliveryTracker, Event, EventSink, HealthHandle, HostInfo, ModuleHealth, OsFamily,
    PrivacyPolicy, PrivilegeLevel,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// A collector running on its own task.
pub struct Running {
    pub rx: mpsc::Receiver<Event>,
    pub health: HealthHandle,
    pub cancel: CancellationToken,
    pub task: JoinHandle<Result<(), CollectorError>>,
}

/// Minimal host facts for standalone runs.
pub fn local_host() -> HostInfo {
    HostInfo {
        hostname: sysinfo::System::host_name().unwrap_or_else(|| "localhost".into()),
        os_family: Some(OsFamily::current()),
        os_name: sysinfo::System::long_os_version().unwrap_or_default(),
        os_version: sysinfo::System::os_version().unwrap_or_default(),
        kernel: sysinfo::System::kernel_version().unwrap_or_default(),
        arch: sysinfo::System::cpu_arch(),
        ..Default::default()
    }
}

/// Start `collector` with `settings`, persisting state under `state_dir`.
/// Received events count as stored.
pub fn start(collector: Arc<dyn Collector>, settings: serde_json::Value, state_dir: PathBuf, privacy: PrivacyPolicy) -> Running {
    start_with(collector, settings, state_dir, privacy, None)
}

/// [`start`], with a `tracker` the caller reports the stored events to.
pub fn start_with(
    collector: Arc<dyn Collector>,
    settings: serde_json::Value,
    state_dir: PathBuf,
    privacy: PrivacyPolicy,
    tracker: Option<DeliveryTracker>,
) -> Running {
    let (tx, rx) = mpsc::channel(1024);
    let health = HealthHandle::new();
    let id = collector.manifest().id;
    let host = local_host();
    let mut sink = EventSink::new(tx, &id, &host.hostname, health.clone());
    if let Some(t) = tracker {
        sink = sink.tracked(t);
    }
    let cancel = CancellationToken::new();
    let ctx = CollectorContext {
        settings,
        privacy,
        sink,
        health: health.clone(),
        cancel: cancel.clone(),
        host,
        privilege: PrivilegeLevel::Unprivileged,
        state_dir,
    };
    let task = tokio::spawn(async move { collector.run(ctx).await });
    Running { rx, health, cancel, task }
}

impl Running {
    /// Receive events until `pred` matches one or `timeout` elapses. Returns
    /// all events received so far (the matching one last) and whether it matched.
    pub async fn wait_for(&mut self, timeout: Duration, mut pred: impl FnMut(&Event) -> bool) -> (Vec<Event>, bool) {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut got = Vec::new();
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(ev)) => {
                    let hit = pred(&ev);
                    got.push(ev);
                    if hit {
                        return (got, true);
                    }
                }
                Ok(None) | Err(_) => return (got, false),
            }
        }
    }

    /// Drain whatever is queued right now.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut v = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            v.push(ev);
        }
        v
    }

    /// Cancel and wait for the collector to return; yields its result and
    /// the final health.
    pub async fn stop(self) -> (Result<(), CollectorError>, ModuleHealth, Vec<Event>) {
        self.cancel.cancel();
        let mut rx = self.rx;
        let mut rest = Vec::new();
        let task = self.task;
        let res = match tokio::time::timeout(Duration::from_secs(10), async {
            // keep draining so a collector blocked on emit() can observe cancellation
            let mut task = task;
            loop {
                tokio::select! {
                    r = &mut task => break r,
                    Some(ev) = rx.recv() => rest.push(ev),
                }
            }
        })
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => Err(CollectorError::Other(format!("collector task panicked: {e}"))),
            Err(_) => Err(CollectorError::Other("collector did not stop within 10 s of cancellation".into())),
        };
        while let Ok(ev) = rx.try_recv() {
            rest.push(ev);
        }
        (res, self.health.snapshot(), rest)
    }
}
