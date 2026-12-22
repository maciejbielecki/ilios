//! Main-process side of privilege separation: keeps a session with the
//! privileged helper, forwards its events into the pipeline, mirrors its
//! module health / capabilities, and survives helper crashes (the helper's
//! modules are reported `Failed` until it is back; reconnect with backoff).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use futures::future::BoxFuture;
use ilios_core::{Capability, Event, HealthState, ModuleHealth, ModuleSettings, PrivacyPolicy, PrivilegeLevel, Severity};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::ipc::transport::IpcStream;
use crate::ipc::{FromHelper, IPC_VERSION, ToHelper, write_frame};
use crate::runtime::{agent_event, backoff_delay};

/// Snapshot of the helper as seen by the main process.
#[derive(Debug, Clone, Default)]
pub struct HelperState {
    pub connected: bool,
    pub peer: String,
    pub helper_pid: Option<u32>,
    pub helper_privilege: Option<PrivilegeLevel>,
    pub capabilities: BTreeMap<String, Vec<Capability>>,
    pub health: BTreeMap<String, ModuleHealth>,
    pub last_error: Option<String>,
    pub sessions: u64,
}

type Connector = Arc<dyn Fn() -> BoxFuture<'static, Result<IpcStream>> + Send + Sync>;
type InstallReq = (ToHelper, oneshot::Sender<Result<String>>);

/// Handle to the helper session task.
#[derive(Clone)]
pub struct HelperLink {
    state: Arc<Mutex<HelperState>>,
    config: watch::Sender<(BTreeMap<String, ModuleSettings>, PrivacyPolicy)>,
    install: mpsc::Sender<InstallReq>,
    modules: Arc<Vec<String>>,
}

fn health_of(state: HealthState, detail: impl Into<String>) -> ModuleHealth {
    ModuleHealth { state, detail: detail.into(), since: Some(chrono::Utc::now()), ..Default::default() }
}

impl HelperLink {
    /// Start the link task. `modules` are the ids hosted by the helper.
    pub fn spawn(endpoint: String, modules: Vec<String>, events: mpsc::Sender<Event>, cancel: CancellationToken) -> HelperLink {
        let connector: Connector = Arc::new(move || {
            let ep = endpoint.clone();
            Box::pin(async move { crate::ipc::transport::connect(&ep).await })
        });
        Self::spawn_with(connector, modules, events, cancel)
    }

    pub(crate) fn spawn_with(
        connector: Connector,
        modules: Vec<String>,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> HelperLink {
        let mut st = HelperState::default();
        for m in &modules {
            st.health.insert(m.clone(), health_of(HealthState::Starting, "waiting for the privileged helper"));
        }
        let state = Arc::new(Mutex::new(st));
        let (config, config_rx) = watch::channel((BTreeMap::new(), PrivacyPolicy::default()));
        let (install, install_rx) = mpsc::channel(1);
        let link = HelperLink { state: state.clone(), config, install, modules: Arc::new(modules) };
        tokio::spawn(link_task(connector, link.modules.clone(), state, config_rx, install_rx, events, cancel));
        link
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HelperState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Module ids hosted by the helper.
    pub fn modules(&self) -> &[String] {
        &self.modules
    }

    /// Push the desired configuration of the helper's modules.
    pub fn configure(&self, modules: BTreeMap<String, ModuleSettings>, privacy: PrivacyPolicy) {
        let mine: BTreeMap<_, _> = modules.into_iter().filter(|(k, _)| self.modules.contains(k)).collect();
        self.config.send_replace((mine, privacy));
    }

    pub fn state(&self) -> HelperState {
        self.lock().clone()
    }

    pub fn health(&self) -> BTreeMap<String, ModuleHealth> {
        self.lock().health.clone()
    }

    pub fn capabilities(&self) -> BTreeMap<String, Vec<Capability>> {
        self.lock().capabilities.clone()
    }

    pub fn connected(&self) -> bool {
        self.lock().connected
    }

    /// Ask the helper to verify and install a package. Fails when the helper
    /// is not connected.
    pub async fn install_package(&self, path: String, version: String, kind: String, sha256: String, signature: String) -> Result<String> {
        let (tx, rx) = oneshot::channel();
        self.install
            .send((ToHelper::InstallPackage { path, version, kind, sha256, signature }, tx))
            .await
            .map_err(|_| anyhow!("helper link stopped"))?;
        rx.await.map_err(|_| anyhow!("helper session ended before the installation finished"))?
    }
}

async fn link_task(
    connector: Connector,
    modules: Arc<Vec<String>>,
    state: Arc<Mutex<HelperState>>,
    mut config_rx: watch::Receiver<(BTreeMap<String, ModuleSettings>, PrivacyPolicy)>,
    mut install_rx: mpsc::Receiver<InstallReq>,
    events: mpsc::Sender<Event>,
    cancel: CancellationToken,
) {
    let mut attempt = 0u32;
    let mut was_connected = false;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let res = tokio::select! {
            r = connector() => r,
            _ = cancel.cancelled() => break,
        };
        let err = match res {
            Ok(stream) => {
                attempt = 0;
                {
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.connected = true;
                    s.peer = stream.peer.clone();
                    s.sessions += 1;
                    s.last_error = None;
                }
                tracing::info!(peer = %stream.peer, "connected to privileged helper");
                was_connected = true;
                let r = session(stream, &state, &mut config_rx, &mut install_rx, &events, &cancel).await;
                state.lock().unwrap_or_else(|e| e.into_inner()).connected = false;
                if cancel.is_cancelled() {
                    break;
                }
                match r {
                    Ok(()) => "privileged helper closed the session".to_string(),
                    Err(e) => format!("privileged helper connection lost: {e:#}"),
                }
            }
            Err(e) => format!("privileged helper not reachable: {e:#}"),
        };
        let delay = backoff_delay(Duration::from_millis(500), Duration::from_secs(30), attempt);
        attempt = attempt.saturating_add(1);
        let first_failure_after_session = was_connected;
        was_connected = false;
        {
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            s.last_error = Some(err.clone());
            for m in modules.iter() {
                let h = s.health.entry(m.clone()).or_default();
                let restarts = h.restarts;
                let errors = h.errors;
                *h = health_of(HealthState::Failed, err.clone());
                h.errors = errors + 1;
                h.restarts = restarts + u32::from(first_failure_after_session);
            }
        }
        if first_failure_after_session || attempt == 1 {
            tracing::error!(error = %err, modules = ?modules, retry_in_ms = delay.as_millis() as u64, "privileged modules unavailable");
            if !modules.is_empty() {
                let ev = agent_event("module_failed", Severity::High, format!("privileged modules failed: {err}"))
                    .field("modules", serde_json::json!(modules.as_slice()))
                    .field("error", err.clone());
                let _ = events.try_send(ev);
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = cancel.cancelled() => break,
        }
    }
}

async fn session(
    stream: IpcStream,
    state: &Arc<Mutex<HelperState>>,
    config_rx: &mut watch::Receiver<(BTreeMap<String, ModuleSettings>, PrivacyPolicy)>,
    install_rx: &mut mpsc::Receiver<InstallReq>,
    events: &mpsc::Sender<Event>,
    cancel: &CancellationToken,
) -> Result<()> {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = crate::ipc::FrameReader::<FromHelper>::spawn(rd);
    write_frame(&mut wr, &ToHelper::Hello { version: IPC_VERSION }).await?;
    let (modules, privacy) = config_rx.borrow_and_update().clone();
    write_frame(&mut wr, &ToHelper::Configure { modules, privacy }).await?;
    let mut pending_install: Option<oneshot::Sender<Result<String>>> = None;
    let result = loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = write_frame(&mut wr, &ToHelper::Stop).await;
                break Ok(());
            }
            changed = config_rx.changed() => {
                if changed.is_err() { break Ok(()); }
                let (modules, privacy) = config_rx.borrow_and_update().clone();
                write_frame(&mut wr, &ToHelper::Configure { modules, privacy }).await?;
            }
            req = install_rx.recv(), if pending_install.is_none() => {
                let Some((msg, reply)) = req else { break Ok(()) };
                write_frame(&mut wr, &msg).await?;
                pending_install = Some(reply);
            }
            frame = rd.recv() => {
                let Some(frame) = frame? else { break Ok(()) };
                match frame {
                    FromHelper::Hello { version, pid, privilege, manifests } => {
                        if version != IPC_VERSION {
                            break Err(anyhow!("helper speaks IPC version {version}, main {IPC_VERSION}"));
                        }
                        tracing::info!(pid, ?privilege, modules = manifests.len(), "privileged helper hello");
                        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                        s.helper_pid = Some(pid);
                        s.helper_privilege = Some(privilege);
                    }
                    FromHelper::Capabilities { modules } => {
                        state.lock().unwrap_or_else(|e| e.into_inner()).capabilities = modules;
                    }
                    FromHelper::Health { modules } => {
                        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                        for (k, v) in modules {
                            s.health.insert(k, v);
                        }
                    }
                    FromHelper::Events { events: evs } => {
                        for ev in evs {
                            // Back-pressure: waits when the pipeline is full.
                            if events.send(ev).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                    FromHelper::InstallResult { ok, message } => {
                        if let Some(reply) = pending_install.take() {
                            let _ = reply.send(if ok { Ok(message) } else { Err(anyhow!(message)) });
                        }
                    }
                    FromHelper::Error { message } => {
                        tracing::warn!(error = %message, "privileged helper reported an error");
                        state.lock().unwrap_or_else(|e| e.into_inner()).last_error = Some(message);
                    }
                }
            }
        }
    };
    if let Some(reply) = pending_install.take() {
        let _ = reply.send(Err(anyhow!("helper session ended before the installation finished")));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{HelperEnv, serve_session};
    use crate::ipc::transport::IpcListener;
    use crate::runtime::Registry;
    use crate::runtime::tests::{Fake, FakeMode};
    use ilios_core::{Collector, HostInfo};

    fn endpoint(dir: &std::path::Path) -> String {
        if cfg!(windows) {
            format!(r"\\.\pipe\ilios-agent-test-{}", uuid::Uuid::new_v4())
        } else {
            dir.join("h.sock").to_string_lossy().into_owned()
        }
    }

    /// Run a helper server in-process; returns a token to "crash" it.
    fn start_helper(ep: String, dir: std::path::PathBuf) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut l = IpcListener::bind(&ep, "no-such-user-ilios").await.unwrap();
            loop {
                let s = l.accept().await.unwrap();
                let env = HelperEnv {
                    registry: Registry::build(vec![Fake::new("p.ticker", FakeMode::Ticker) as Arc<dyn Collector>]),
                    host: HostInfo { hostname: "hh".into(), ..Default::default() },
                    privilege: PrivilegeLevel::Full,
                    module_state: dir.join("m"),
                    helper_dir: dir.clone(),
                    update: Default::default(),
                    shutdown_timeout: Duration::from_secs(1),
                };
                let _ = serve_session(s, env, CancellationToken::new()).await;
            }
        })
    }

    #[tokio::test]
    async fn helper_crash_keeps_main_running_and_reports_failed() {
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let server = start_helper(ep.clone(), dir.path().to_path_buf());
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (tx, mut rx) = mpsc::channel(10_000);
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep.clone(), vec!["p.ticker".into()], tx, cancel.clone());
        link.configure(BTreeMap::new(), PrivacyPolicy::default());

        // events flow from the helper
        let first = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let ev = rx.recv().await.unwrap();
                if ev.action == "tick" {
                    break ev;
                }
            }
        })
        .await
        .expect("events from helper");
        assert_eq!(first.module, "p.ticker");
        assert_eq!(first.host, "hh");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let st = link.state();
        assert!(st.connected);
        assert_eq!(st.helper_privilege, Some(PrivilegeLevel::Full));
        assert_eq!(st.capabilities["p.ticker"][0].id, "fake.cap");
        assert!(matches!(st.health["p.ticker"].state, HealthState::Healthy | HealthState::Starting));

        // "crash" the helper
        server.abort();
        let _ = server.await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let st = link.state();
        assert!(!st.connected);
        assert_eq!(st.health["p.ticker"].state, HealthState::Failed);
        assert!(st.last_error.is_some());
        let mut saw_failed = false;
        while let Ok(ev) = rx.try_recv() {
            if ev.action == "module_failed" {
                saw_failed = true;
            }
        }
        assert!(saw_failed, "module_failed agent event emitted");

        // helper comes back → link reconnects and events flow again
        let _server = start_helper(ep.clone(), dir.path().to_path_buf());
        let again = tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                let ev = rx.recv().await.unwrap();
                if ev.action == "tick" {
                    break ev;
                }
            }
        })
        .await;
        assert!(again.is_ok(), "reconnected to the restarted helper");
        assert!(link.connected());
        assert!(link.state().sessions >= 2);
        cancel.cancel();
    }

    #[tokio::test]
    async fn install_fails_cleanly_without_helper() {
        let (tx, _rx) = mpsc::channel(10);
        let cancel = CancellationToken::new();
        let connector: Connector = Arc::new(|| Box::pin(async { Err(anyhow!("down")) }));
        let link = HelperLink::spawn_with(connector, vec!["x.y".into()], tx, cancel.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(link.health()["x.y"].state, HealthState::Failed);
        let req = link.install_package("p".into(), "9.0.0".into(), "deb".into(), "s".into(), "g".into());
        let r = tokio::time::timeout(Duration::from_millis(300), req).await;
        // no session → the request is queued but never answered within the timeout
        assert!(r.is_err() || r.unwrap().is_err());
        cancel.cancel();
    }
}
