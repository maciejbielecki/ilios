//! Main-process side of privilege separation: keeps a session with the
//! privileged helper, forwards its events into the pipeline, mirrors its
//! module health / capabilities, and survives helper crashes (the helper's
//! modules are reported `Failed` until it is back; reconnect with backoff).
//!
//! A batch of events is acknowledged once the pipeline has written it to the
//! buffer. On shutdown the link asks the helper to stop and keeps reading
//! until the helper has delivered everything and closed the session.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use futures::StreamExt as _;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use ilios_core::{Capability, Event, HealthState, ModuleHealth, ModuleSettings, PrivacyPolicy, PrivilegeLevel, Severity};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::ipc::transport::IpcStream;
use crate::ipc::{FromHelper, IPC_VERSION, ToHelper, write_frame};
use crate::response::Report;
use crate::rollback::{Contact, REPORT_INTERVAL, ServerContact};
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
    /// `version:sha256` of updates the helper has undone.
    pub refused_updates: Vec<String>,
    /// Host actions, from the current or the last session.
    pub response: Option<Report>,
}

type Connector = Arc<dyn Fn() -> BoxFuture<'static, Result<IpcStream>> + Send + Sync>;
/// Events of the helper on their way into the buffer.
pub struct HelperBatch {
    pub events: Vec<Event>,
    /// Told when the pipeline is done with the batch: whether it was stored.
    /// Dropped when the helper has to send it again.
    pub done: oneshot::Sender<bool>,
}

/// Where the link delivers to.
#[derive(Clone)]
pub struct Outputs {
    /// Events of the agent about the helper.
    pub events: mpsc::Sender<Event>,
    pub batches: mpsc::Sender<HelperBatch>,
    /// Cancelled when the helper has replaced the executable.
    pub restart: CancellationToken,
    /// Reported to the helper, which decides about a pending update.
    pub contact: Arc<ServerContact>,
    /// Signalled when the helper reports something new about host actions.
    pub response: Arc<Notify>,
}

type InstallReq = (ToHelper, oneshot::Sender<Result<String>>);

/// Handle to the helper session task.
#[derive(Clone)]
pub struct HelperLink {
    state: Arc<Mutex<HelperState>>,
    config: watch::Sender<(BTreeMap<String, ModuleSettings>, PrivacyPolicy)>,
    install: mpsc::Sender<InstallReq>,
    /// Messages without an answer.
    notes: mpsc::Sender<ToHelper>,
    modules: Arc<Vec<String>>,
    ended: CancellationToken,
}

fn health_of(state: HealthState, detail: impl Into<String>) -> ModuleHealth {
    ModuleHealth { state, detail: detail.into(), since: Some(chrono::Utc::now()), ..Default::default() }
}

impl HelperLink {
    /// Start the link task. `modules` are the ids hosted by the helper; after
    /// `cancel` the helper has `drain` to deliver what is left.
    pub fn spawn(endpoint: String, modules: Vec<String>, out: Outputs, drain: Duration, cancel: CancellationToken) -> HelperLink {
        let connector: Connector = Arc::new(move || {
            let ep = endpoint.clone();
            Box::pin(async move { crate::ipc::transport::connect(&ep).await })
        });
        Self::spawn_with(connector, modules, out, drain, cancel)
    }

    pub(crate) fn spawn_with(
        connector: Connector,
        modules: Vec<String>,
        out: Outputs,
        drain: Duration,
        cancel: CancellationToken,
    ) -> HelperLink {
        let mut st = HelperState::default();
        for m in &modules {
            st.health.insert(m.clone(), health_of(HealthState::Starting, "waiting for the privileged helper"));
        }
        let state = Arc::new(Mutex::new(st));
        let (config, config_rx) = watch::channel((BTreeMap::new(), PrivacyPolicy::default()));
        let (install, install_rx) = mpsc::channel(1);
        let (notes, notes_rx) = mpsc::channel(16);
        let ended = CancellationToken::new();
        let link = HelperLink { state: state.clone(), config, install, notes, modules: Arc::new(modules), ended: ended.clone() };
        let modules = link.modules.clone();
        tokio::spawn(async move {
            let _ended = ended.drop_guard();
            link_task(connector, modules, state, config_rx, (install_rx, notes_rx), out, drain, cancel).await;
        });
        link
    }

    /// Wait until the link task has ended after its `cancel`.
    pub async fn ended(&self) {
        self.ended.cancelled().await;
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

    /// Pass on an order of the server. It is dropped when the helper is not
    /// there: the server repeats it while it is valid.
    pub fn order(&self, document: String, signature: String) {
        self.note(ToHelper::Order { document, signature });
    }

    /// The isolation in force that waits for an answer of the server.
    pub fn unconfirmed_isolation(&self) -> Option<uuid::Uuid> {
        let s = self.lock();
        let i = s.response.as_ref()?.state.isolation.as_ref()?;
        (s.connected && !i.confirmed).then_some(i.order_id)
    }

    /// The server has answered a request that was sent after
    /// [`HelperLink::unconfirmed_isolation`] had named `order`.
    pub fn answered(&self, order: uuid::Uuid) {
        self.note(ToHelper::Answered { order });
    }

    fn note(&self, m: ToHelper) {
        if !self.connected() || self.notes.try_send(m).is_err() {
            tracing::warn!("the privileged helper is not available for a message about a host action");
        }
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

#[allow(clippy::too_many_arguments)]
async fn link_task(
    connector: Connector,
    modules: Arc<Vec<String>>,
    state: Arc<Mutex<HelperState>>,
    mut config_rx: watch::Receiver<(BTreeMap<String, ModuleSettings>, PrivacyPolicy)>,
    mut requests: (mpsc::Receiver<InstallReq>, mpsc::Receiver<ToHelper>),
    out: Outputs,
    drain: Duration,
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
                let r = session(stream, &state, &mut config_rx, &mut requests, &out, drain, &cancel).await;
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
                let _ = out.events.try_send(ev);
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
    (install_rx, notes_rx): &mut (mpsc::Receiver<InstallReq>, mpsc::Receiver<ToHelper>),
    out: &Outputs,
    drain: Duration,
    cancel: &CancellationToken,
) -> Result<()> {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = crate::ipc::FrameReader::<FromHelper>::spawn(rd);
    write_frame(&mut wr, &ToHelper::Hello { version: IPC_VERSION }).await?;
    let (modules, privacy) = config_rx.borrow_and_update().clone();
    write_frame(&mut wr, &ToHelper::Configure { modules, privacy }).await?;
    let mut pending_install: Option<oneshot::Sender<Result<String>>> = None;
    // Batch that waits for room in the pipeline; nothing else is read meanwhile.
    let mut held: Option<HelperBatch> = None;
    let mut unstored = FuturesUnordered::new();
    // The first report after two intervals: a process that ends soon after its start has not proved anything.
    let mut report = tokio::time::interval_at(tokio::time::Instant::now() + 2 * REPORT_INTERVAL, REPORT_INTERVAL);
    let mut reporting = true;
    let mut stop_by: Option<tokio::time::Instant> = None;
    let result = loop {
        let stopping = stop_by.is_some();
        tokio::select! {
            _ = cancel.cancelled(), if !stopping => {
                stop_by = Some(tokio::time::Instant::now() + drain);
                if write_frame(&mut wr, &ToHelper::Stop).await.is_err() {
                    break Ok(());
                }
            }
            _ = async { tokio::time::sleep_until(stop_by.unwrap_or_else(tokio::time::Instant::now)).await }, if stopping => {
                tracing::warn!("the privileged helper did not deliver its last events in time");
                break Ok(());
            }
            Some((seq, done)) = unstored.next(), if !unstored.is_empty() => {
                if let Ok(stored) = done {
                    // An error means that the helper is gone; what it sent before is still read.
                    let _ = write_frame(&mut wr, &ToHelper::Ack { seq, stored }).await;
                }
            }
            _ = report.tick(), if reporting && !stopping => {
                let contact = out.contact.get();
                reporting = contact != Contact::Answered;
                let _ = write_frame(&mut wr, &ToHelper::Contact { contact }).await;
            }
            permit = out.batches.reserve(), if held.is_some() => {
                let Ok(permit) = permit else { break Ok(()) };
                if let Some(b) = held.take() {
                    permit.send(b);
                }
            }
            changed = config_rx.changed(), if !stopping => {
                if changed.is_err() { break Ok(()); }
                let (modules, privacy) = config_rx.borrow_and_update().clone();
                write_frame(&mut wr, &ToHelper::Configure { modules, privacy }).await?;
            }
            req = install_rx.recv(), if pending_install.is_none() && !stopping => {
                let Some((msg, reply)) = req else { break Ok(()) };
                write_frame(&mut wr, &msg).await?;
                pending_install = Some(reply);
            }
            Some(note) = notes_rx.recv(), if !stopping => {
                write_frame(&mut wr, &note).await?;
            }
            frame = rd.recv(), if held.is_none() => {
                let Some(frame) = frame? else { break Ok(()) };
                match frame {
                    FromHelper::Hello { version, pid, privilege, manifests, refused_updates } => {
                        if version != IPC_VERSION {
                            break Err(anyhow!("helper speaks IPC version {version}, main {IPC_VERSION}"));
                        }
                        tracing::info!(pid, ?privilege, modules = manifests.len(), "privileged helper hello");
                        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                        s.helper_pid = Some(pid);
                        s.helper_privilege = Some(privilege);
                        s.refused_updates = refused_updates;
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
                    FromHelper::Response { settings, state: now } => {
                        state.lock().unwrap_or_else(|e| e.into_inner()).response = Some(Report { settings, state: now });
                        out.response.notify_one();
                    }
                    FromHelper::Events { seq, events } => {
                        let (done, stored) = oneshot::channel();
                        unstored.push(async move { (seq, stored.await) });
                        held = Some(HelperBatch { events, done });
                    }
                    FromHelper::InstallResult { ok, message } => {
                        if let Some(reply) = pending_install.take() {
                            let _ = reply.send(if ok { Ok(message) } else { Err(anyhow!(message)) });
                        }
                    }
                    FromHelper::Restart => {
                        tracing::info!("the privileged helper has replaced the executable");
                        out.restart.cancel();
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
    use crate::runtime::tests::{Fake, FakeMode};
    use crate::runtime::{AbortOnDrop, Registry};
    use ilios_core::{Collector, HostInfo};

    fn endpoint(dir: &std::path::Path) -> String {
        if cfg!(windows) {
            format!(r"\\.\pipe\ilios-agent-test-{}", uuid::Uuid::new_v4())
        } else {
            dir.join("h.sock").to_string_lossy().into_owned()
        }
    }

    /// Outputs whose batches are confirmed at once.
    fn outputs(events: mpsc::Sender<Event>) -> Outputs {
        let (batches, mut rx) = mpsc::channel::<HelperBatch>(4);
        let tx = events.clone();
        tokio::spawn(async move {
            while let Some(b) = rx.recv().await {
                for ev in b.events {
                    let _ = tx.send(ev).await;
                }
                let _ = b.done.send(true);
            }
        });
        to(events, batches)
    }

    fn to(events: mpsc::Sender<Event>, batches: mpsc::Sender<HelperBatch>) -> Outputs {
        Outputs { events, batches, restart: CancellationToken::new(), contact: Arc::default(), response: Arc::default() }
    }

    const DRAIN: Duration = Duration::from_secs(5);

    /// Run a helper server in-process; returns a token to "crash" it.
    fn start_helper(ep: String, dir: std::path::PathBuf) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut l = IpcListener::bind(&ep, "no-such-user-ilios").await.unwrap();
            let outbox = Arc::new(crate::outbox::Outbox::default());
            loop {
                let s = l.accept().await.unwrap();
                let registry = Registry::build(vec![Fake::new("p.ticker", FakeMode::Ticker) as Arc<dyn Collector>]);
                let env = HelperEnv {
                    host: HostInfo { hostname: "hh".into(), ..Default::default() },
                    privilege: PrivilegeLevel::Full,
                    outbox: outbox.clone(),
                    ..HelperEnv::new(registry, dir.clone(), Default::default(), Duration::from_secs(1))
                };
                let _ = serve_session(s, env, CancellationToken::new()).await;
            }
        })
    }

    /// An order travels to the helper unchanged, and what comes of it back.
    #[tokio::test]
    async fn orders_are_passed_on_and_reported_back() {
        use crate::response::tests::Computer;
        use ilios_core::response::OrderState;
        let c = Computer::new();
        let (responder, _) = c.start();
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let mut l = IpcListener::bind(&ep, "no-such-user-ilios").await.unwrap();
        let env = HelperEnv {
            response: Arc::new(responder),
            ..HelperEnv::new(Registry::build(vec![]), dir.path().to_path_buf(), Default::default(), Duration::from_secs(1))
        };
        let _helper = AbortOnDrop(tokio::spawn(async move {
            let s = l.accept().await.unwrap();
            let _ = serve_session(s, env, CancellationToken::new()).await;
        }));
        let (tx, mut rx) = mpsc::channel(100);
        let out = outputs(tx);
        let changed = out.response.clone();
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep, vec![], out, DRAIN, cancel.clone());
        let wait = async |what: &dyn Fn(&HelperState) -> bool| {
            tokio::time::timeout(Duration::from_secs(20), async {
                while !what(&link.state()) {
                    changed.notified().await;
                }
            })
            .await
            .unwrap();
        };
        wait(&|s| s.response.as_ref().is_some_and(|r| r.settings.enabled && r.settings.actions.len() == 3)).await;
        assert_eq!(link.unconfirmed_isolation(), None);
        let (id, document, signature) = c.signed_isolation(2);
        link.order(document.clone(), signature.clone());
        wait(&|s| s.response.as_ref().is_some_and(|r| r.state.isolation.is_some())).await;
        assert_eq!(link.unconfirmed_isolation(), Some(id));
        link.order(document, signature);
        link.answered(id);
        wait(&|s| s.response.as_ref().is_some_and(|r| r.state.orders.iter().any(|o| o.id == id && o.state == OrderState::Executed))).await;
        assert_eq!(link.unconfirmed_isolation(), None);
        let ev = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let ev = rx.recv().await.unwrap();
                if ev.action.starts_with("response_") {
                    break ev;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(ev.action, "response_isolated");
        cancel.cancel();
        link.ended().await;
    }

    #[tokio::test]
    async fn helper_crash_keeps_main_running_and_reports_failed() {
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let server = start_helper(ep.clone(), dir.path().to_path_buf());
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (tx, mut rx) = mpsc::channel(10_000);
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep.clone(), vec!["p.ticker".into()], outputs(tx), DRAIN, cancel.clone());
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
        // The ticker never pauses for BATCH_DELAY; its events must not wait for a full batch.
        assert_eq!(first.fields["n"], 1);
        assert!((chrono::Utc::now() - first.ts).num_seconds() < 5, "events are passed on without delay");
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

    fn ticks(events: &[Event]) -> Vec<u64> {
        events.iter().filter_map(|e| e.fields.get("n")?.as_u64()).collect()
    }

    /// A main process that dies with events in memory, and one that stops in
    /// order: nothing the helper emitted is missing afterwards.
    #[tokio::test]
    async fn unconfirmed_events_reach_the_next_session_and_stop_drains() {
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let _server = AbortOnDrop(start_helper(ep.clone(), dir.path().to_path_buf()));
        tokio::time::sleep(Duration::from_millis(100)).await;

        // First main: receives batches but never stores one, then goes away.
        let (events, _events_rx) = mpsc::channel(100);
        let (batches, mut rx) = mpsc::channel::<HelperBatch>(4);
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep.clone(), vec!["p.ticker".into()], to(events, batches), Duration::ZERO, cancel.clone());
        let first = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
        let first = ticks(&first.events);
        assert_eq!(first[0], 1);
        cancel.cancel();
        link.ended().await;
        drop(rx);

        // Second main: gets the first batch again.
        let (events, _events_rx) = mpsc::channel(100);
        let (batches, mut rx) = mpsc::channel::<HelperBatch>(4);
        let stored = tokio::spawn(async move {
            let mut all = Vec::new();
            while let Some(b) = rx.recv().await {
                all.push(ticks(&b.events));
                let _ = b.done.send(true);
            }
            all
        });
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep.clone(), vec!["p.ticker".into()], to(events, batches), DRAIN, cancel.clone());
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let t = std::time::Instant::now();
        cancel.cancel();
        link.ended().await;
        assert!(t.elapsed() < DRAIN, "ends when the helper is done, not at the deadline");
        drop(link);
        let all = stored.await.unwrap();
        assert_eq!(all[0], first, "sent again");
        // Two runs of the module, each without a gap.
        let flat: Vec<u64> = all.concat();
        let second_run = flat.iter().rposition(|n| *n == 1).unwrap();
        assert!(second_run > 0 && second_run + 1 < flat.len());
        for run in [&flat[..second_run], &flat[second_run..]] {
            assert!(run.iter().copied().eq(1..=run.len() as u64), "{run:?}");
        }
    }

    /// A helper that replaced the executable takes the main process with it.
    #[tokio::test]
    async fn replaced_executable_restarts_both_processes() {
        let dir = tempfile::tempdir().unwrap();
        let ep = endpoint(dir.path());
        let mut l = IpcListener::bind(&ep, "no-such-user-ilios").await.unwrap();
        let env = HelperEnv::new(Registry::default(), dir.path().to_path_buf(), Default::default(), Duration::from_secs(1));
        let helper_restart = env.restart.clone();
        let served = tokio::spawn(async move { serve_session(l.accept().await.unwrap(), env, CancellationToken::new()).await });
        let (tx, _rx) = mpsc::channel(10);
        let out = outputs(tx);
        let main_restart = out.restart.clone();
        let cancel = CancellationToken::new();
        let link = HelperLink::spawn(ep, vec![], out, DRAIN, cancel.clone());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(link.connected() && !main_restart.is_cancelled());
        helper_restart.cancel();
        tokio::time::timeout(Duration::from_secs(5), main_restart.cancelled()).await.expect("main is told");
        tokio::time::timeout(Duration::from_secs(5), served).await.expect("the session ends").unwrap().unwrap();
        cancel.cancel();
    }

    #[tokio::test]
    async fn install_fails_cleanly_without_helper() {
        let (tx, _rx) = mpsc::channel(10);
        let cancel = CancellationToken::new();
        let connector: Connector = Arc::new(|| Box::pin(async { Err(anyhow!("down")) }));
        let link = HelperLink::spawn_with(connector, vec!["x.y".into()], outputs(tx), DRAIN, cancel.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(link.health()["x.y"].state, HealthState::Failed);
        let req = link.install_package("p".into(), "9.0.0".into(), "deb".into(), "s".into(), "g".into());
        let r = tokio::time::timeout(Duration::from_millis(300), req).await;
        // no session → the request is queued but never answered within the timeout
        assert!(r.is_err() || r.unwrap().is_err());
        cancel.cancel();
    }
}
