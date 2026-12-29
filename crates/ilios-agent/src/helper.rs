//! The privileged collector helper (`ilios-agent helper`).
//!
//! Runs as root / LocalSystem, has no network access (enforced by the
//! service definition) and no identity material (it never reads the agent
//! key or certificate). It hosts only the modules whose manifest permissions
//! require elevation (plus `helper_modules` from `agent.toml`) and streams
//! their events, health and capability reports to the main process over the
//! local IPC channel. Package updates (deb/rpm/msi) are executed here after
//! the helper has verified its own copy of the artifact (SHA-256, Ed25519
//! signature over content, version and platform) against the update key pinned
//! in its own directory (see [`crate::trust`]).
//!
//! The main process is not trusted: it faces the network and may be
//! compromised. Nothing it sends or stores decides what is executed here.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ilios_core::{DeliveryTracker, Event, HostInfo, ModuleManifest, PrivilegeLevel, Severity};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::AgentConfig;
use crate::ipc::transport::IpcListener;
use crate::ipc::{FromHelper, IPC_VERSION, ToHelper, write_frame};
use crate::outbox::Outbox;
use crate::response::{self, Now, Responder};
use crate::rollback::{self, Verdict, Watch};
use crate::runtime::{AbortOnDrop, ModuleRuntime, Registry, agent_event, needs_elevation};
use crate::state_lock::StateLock;
use crate::worker::Worker;

/// Largest event batch sent in one frame.
const BATCH_EVENTS: usize = 500;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Longest time an event waits for others.
const BATCH_DELAY: Duration = Duration::from_millis(200);
const HEALTH_INTERVAL: Duration = Duration::from_secs(2);
/// Messages about host actions waiting; the server repeats its orders.
const ORDER_QUEUE: usize = 8;
/// How long the end of a session waits for outstanding acknowledgements.
pub(crate) const ACK_WAIT: Duration = Duration::from_secs(5);

/// Whether a module runs in the helper under this configuration.
pub fn runs_in_helper(m: &ModuleManifest, cfg: &AgentConfig) -> bool {
    needs_elevation(m) || cfg.helper_modules.iter().any(|id| id == &m.id)
}

/// Everything a helper session needs.
#[derive(Clone)]
pub struct HelperEnv {
    pub registry: Registry,
    pub host: HostInfo,
    pub privilege: PrivilegeLevel,
    /// Root for module state directories.
    pub module_state: PathBuf,
    /// The helper's own directory (pinned update key, staged packages).
    pub helper_dir: PathBuf,
    /// Local update policy from `agent.toml`.
    pub update: crate::config::UpdatePolicy,
    pub shutdown_timeout: Duration,
    /// Events the main process has not confirmed; outlives the sessions.
    pub outbox: Arc<Outbox>,
    /// Watches an update that is not confirmed yet.
    pub watch: Arc<Mutex<Watch>>,
    pub binary_check: crate::update::BinaryCheck,
    /// Cancelled when the executable was replaced and the helper must restart.
    pub restart: CancellationToken,
    /// Host actions; [`HelperEnv::new`] sets one that refuses everything.
    pub response: Arc<Responder>,
    /// Their thread: ending an isolation must not wait for a collector.
    pub response_thread: Option<Worker>,
}

impl HelperEnv {
    /// `helper_dir` must have been prepared.
    pub fn new(registry: Registry, helper_dir: PathBuf, update: crate::config::UpdatePolicy, shutdown_timeout: Duration) -> HelperEnv {
        HelperEnv {
            registry,
            host: crate::platform::host_info(),
            privilege: crate::platform::privilege(),
            module_state: helper_dir.join("modules"),
            response: Arc::new(Responder::new(&AgentConfig::default(), &helper_dir, response::Tools::system())),
            watch: Arc::new(Mutex::new(Watch::new(rollback::Store::new(&helper_dir).is_pending(), true))),
            response_thread: Worker::start("ilios-response").inspect_err(|e| tracing::error!("{e:#}")).ok(),
            helper_dir,
            update,
            shutdown_timeout,
            outbox: Arc::default(),
            binary_check: Arc::new(crate::update::check_binary),
            restart: CancellationToken::new(),
        }
    }

    fn watch(&self) -> std::sync::MutexGuard<'_, Watch> {
        self.watch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue an event of the helper itself.
    fn emit(&self, mut ev: Event) {
        ev.host = self.host.hostname.clone();
        // What does not fit is counted there.
        let _ = self.outbox.push(vec![ev], 1024);
    }

    /// Run something of the [`Responder`], which may block, and emit its events.
    async fn respond(&self, f: impl FnOnce(&Responder) -> Vec<Event> + Send + 'static) {
        let r = self.response.clone();
        let job = move || f(&r);
        let done = match &self.response_thread {
            Some(t) => t.run(job).await,
            None => tokio::task::spawn_blocking(job).await.map_err(anyhow::Error::from),
        };
        match done {
            Ok(events) => events.into_iter().for_each(|ev| self.emit(ev)),
            Err(e) => tracing::error!(error = %e, "a host action was interrupted"),
        }
    }
}

/// Entry point of `ilios-agent helper`.
///
/// Returns the exit code: [`crate::service::EXIT_RESTART`] when the executable
/// was replaced. `service`: started by the service manager. `lock`: the one on
/// the helper's directory, if it was taken already.
pub async fn run_helper(cfg: AgentConfig, service: bool, lock: Option<StateLock>, cancel: CancellationToken) -> Result<i32> {
    let (_, registry) = Registry::builtin().split(|m| runs_in_helper(m, &cfg));
    let helper_dir = cfg.helper_dir();
    crate::trust::prepare(&helper_dir)?;
    let _lock = StateLock::or_acquire(lock, &helper_dir).await?;
    crate::trust::adopt_key_once(&helper_dir, &cfg.state_dir)?;
    #[cfg(windows)]
    if service && let Err(e) = crate::service::windows::restrict_main() {
        tracing::warn!("the main service keeps rights it does not need: {e:#}");
    }
    crate::trust::migrate_module_state(&cfg.state_dir.join("helper-modules"), &helper_dir.join("modules"));
    let mut env = HelperEnv::new(registry, helper_dir, cfg.update.clone(), Duration::from_secs(cfg.shutdown_timeout_secs));
    env.response = Arc::new(Responder::new(&cfg, &env.helper_dir, response::Tools::system()));
    tracing::info!(
        modules = ?env.registry.ids().collect::<Vec<_>>(),
        privilege = ?env.privilege,
        endpoint = %cfg.ipc_endpoint,
        "privileged collector helper starting"
    );
    if env.privilege != PrivilegeLevel::Full {
        tracing::warn!("helper is not running with full privileges; privileged modules will report reduced capabilities");
    }
    // Before anything that can fail: an isolation must not stay longer than ordered.
    env.respond(|r| r.start(Now::get())).await;
    let _host_actions = (!env.response.is_idle()).then(|| {
        let env = env.clone();
        AbortOnDrop(tokio::spawn(async move {
            loop {
                tokio::time::sleep(response::TICK).await;
                env.respond(|r| r.tick(Now::get())).await;
            }
        }))
    });
    let mut listener = IpcListener::bind(&cfg.ipc_endpoint, &cfg.agent_user).await?;
    crate::service::notify_ready();
    let _housekeeping = AbortOnDrop(tokio::spawn(housekeeping(env.clone(), service)));
    loop {
        let stream = tokio::select! {
            s = listener.accept() => s,
            _ = cancel.cancelled() => break,
            _ = env.restart.cancelled() => break,
        };
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "IPC accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        tracing::info!(peer = %stream.peer, "main process connected");
        match serve_session(stream, env.clone(), cancel.clone()).await {
            Ok(()) => tracing::info!("main process session ended"),
            Err(e) => tracing::warn!(error = %e, "main process session ended with error"),
        }
    }
    crate::service::notify_stopping();
    if env.restart.is_cancelled() {
        tracing::info!("exiting for a restart with the replaced executable");
        return Ok(crate::service::EXIT_RESTART);
    }
    rollback::Store::new(&env.helper_dir).reset_starts();
    tracing::info!("privileged collector helper stopped");
    Ok(0)
}

/// Follows a pending update and picks up the results of package installers.
async fn housekeeping(env: HelperEnv, service: bool) {
    let store = rollback::Store::new(&env.helper_dir);
    store.take_reports().into_iter().for_each(|ev| env.emit(ev));
    let mut tick = tokio::time::interval(rollback::TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(ev) = crate::installer::take_result(&env.helper_dir) {
            tracing::info!(result = %ev.message, "package installer finished");
            env.emit(ev);
        }
        let (verdict, silent) = {
            let mut w = env.watch();
            (w.tick(), w.main_silent())
        };
        match verdict {
            Verdict::Wait => {}
            Verdict::Stable => store.reset_starts(),
            Verdict::Confirm => {
                store.confirm();
                tracing::info!(version = crate::VERSION, "update confirmed");
            }
            Verdict::RollBack(reason) => {
                tracing::error!(%reason, "undoing the update");
                let r = std::env::current_exe().context("cannot locate own executable").and_then(|exe| store.roll_back(&exe, &reason));
                match r {
                    Ok(()) => {
                        // A main process that reports is told by the session; a silent one may hang.
                        // Only as a service: a helper started by hand has nothing to do with the installed agent.
                        if silent && service {
                            restart_main().await;
                        }
                        env.restart.cancel();
                    }
                    Err(e) => tracing::error!(error = %format!("{e:#}"), "the update cannot be undone"),
                }
            }
        }
    }
}

async fn restart_main() {
    if let Err(e) = tokio::task::spawn_blocking(crate::service::restart_main).await.unwrap_or(Ok(())) {
        tracing::warn!(error = %format!("{e:#}"), "cannot restart the main process");
    }
}

/// Serve one main-process session until it ends, `Stop` arrives or
/// `cancel` fires. All hosted modules are stopped when the session ends.
pub async fn serve_session<S>(stream: S, env: HelperEnv, cancel: CancellationToken) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = crate::ipc::FrameReader::<ToHelper>::spawn(rd);
    let (out_tx, mut out_rx) = mpsc::channel::<FromHelper>(64);
    let session = cancel.child_token();

    // Writer task: serialises every outgoing frame.
    let writer_cancel = session.clone();
    let mut writer = AbortOnDrop(tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Err(e) = write_frame(&mut wr, &msg).await {
                tracing::warn!(error = %e, "IPC write failed");
                writer_cancel.cancel();
                break;
            }
        }
    }));

    let (ev_tx, mut ev_rx) = mpsc::channel::<Event>(4096);
    // Of this session, like the modules. A batch of an earlier session does not
    // concern them: they have read its records again.
    let tracker = DeliveryTracker::default();
    let ack = |seq: u64, stored: bool| {
        if let Some(b) = env.outbox.ack(seq) {
            let ids = b.events.iter().map(|e| e.id);
            if stored { tracker.stored(ids) } else { tracker.abandoned(ids) }
        }
    };
    let mut runtime = ModuleRuntime::new(env.registry.clone(), env.host.clone(), env.privilege, env.module_state.clone(), ev_tx)
        .with_tracker(tracker.clone());

    out_tx
        .send(FromHelper::Hello {
            version: IPC_VERSION,
            pid: std::process::id(),
            privilege: env.privilege,
            manifests: env.registry.manifests(),
            refused_updates: rollback::Store::new(&env.helper_dir).refused(),
        })
        .await
        .ok();

    let mut report = env.response.subscribe();
    report.mark_changed();
    // One after the other, and beside the session: stopping a process or resolving a name takes a moment.
    // Not aborted with the session, so that no result is lost.
    let (order_tx, mut order_rx) = mpsc::channel::<ToHelper>(ORDER_QUEUE);
    let orders = env.clone();
    tokio::spawn(async move {
        while let Some(m) = order_rx.recv().await {
            orders
                .respond(move |r| match m {
                    ToHelper::Order { document, signature } => r.order(document.as_bytes(), &signature, Now::get()),
                    ToHelper::Answered { order } => r.answered(order, Now::get()),
                    _ => Vec::new(),
                })
                .await;
        }
    });

    env.watch().main_connected();
    let lost = env.outbox.take_lost();
    if lost > 0 {
        let msg = format!("{lost} events of privileged modules could not be handed over and are lost");
        env.emit(agent_event("events_lost", Severity::High, msg).field("lost_events", lost));
    }

    // Event forwarder: batches by count / bytes / delay.
    let outbox = env.outbox.clone();
    let ending = CancellationToken::new();
    let no_wait = ending.clone();
    let fwd_tracker = tracker.clone();
    let mut forwarder = AbortOnDrop(tokio::spawn(async move {
        let flush = async |batch: &mut Vec<Event>, bytes: &mut usize| {
            tokio::select! {
                _ = outbox.wait_for_room() => {}
                _ = no_wait.cancelled() => {}
            }
            if let Err(lost) = outbox.push(std::mem::take(batch), std::mem::take(bytes)) {
                fwd_tracker.abandoned(lost.iter().map(|e| e.id));
            }
        };
        let mut batch: Vec<Event> = Vec::new();
        let mut bytes = 0usize;
        // Counted from the first event: with a pause of BATCH_DELAY instead, a
        // steady trickle of events would be held back until a batch is full.
        let mut due = tokio::time::Instant::now();
        loop {
            let ev = if batch.is_empty() {
                let ev = ev_rx.recv().await;
                due = tokio::time::Instant::now() + BATCH_DELAY;
                ev
            } else {
                match tokio::time::timeout_at(due, ev_rx.recv()).await {
                    Ok(e) => e,
                    Err(_) => {
                        flush(&mut batch, &mut bytes).await;
                        continue;
                    }
                }
            };
            let Some(ev) = ev else { break };
            let size = serde_json::to_vec(&ev).map(|v| v.len()).unwrap_or(usize::MAX);
            if size > crate::buffer::MAX_EVENT_BYTES {
                tracing::warn!(module = %ev.module, size, "oversized event dropped in helper");
                fwd_tracker.stored([ev.id]);
                continue;
            }
            if bytes + size > BATCH_BYTES && !batch.is_empty() {
                flush(&mut batch, &mut bytes).await;
            }
            bytes += size;
            batch.push(ev);
            if batch.len() >= BATCH_EVENTS {
                flush(&mut batch, &mut bytes).await;
            }
        }
        flush(&mut batch, &mut bytes).await;
    }));

    // Sender: everything unconfirmed, beginning with what earlier sessions left.
    let (outbox, ev_out) = (env.outbox.clone(), out_tx.clone());
    let sender = AbortOnDrop(tokio::spawn(async move {
        let mut sent = 0;
        loop {
            let b = outbox.next_after(sent).await;
            sent = b.seq;
            if ev_out.send(FromHelper::Events { seq: b.seq, events: b.events.to_vec() }).await.is_err() {
                break;
            }
        }
    }));

    let mut _probing: Option<AbortOnDrop<()>> = None;
    let mut health_tick = tokio::time::interval(HEALTH_INTERVAL);
    // Whether the main process still listens when the loop ends.
    let mut main_gone = false;
    // Messages that arrived while a configuration was applied. With this many
    // the main process has to wait: each can be large.
    const MAX_LATER: usize = 16;
    let mut later: VecDeque<Result<Option<ToHelper>>> = VecDeque::new();
    let result: Result<()> = loop {
        tokio::select! {
            _ = session.cancelled() => break Ok(()),
            _ = env.restart.cancelled() => {
                let _ = out_tx.send(FromHelper::Restart).await;
                break Ok(());
            }
            Ok(()) = report.changed() => {
                let r = report.borrow_and_update().clone();
                let _ = out_tx.send(FromHelper::Response { settings: r.settings, state: r.state }).await;
            }
            _ = health_tick.tick() => {
                let _ = out_tx.try_send(FromHelper::Health { modules: runtime.health() });
            }
            msg = async {
                match later.pop_front() {
                    Some(m) => m,
                    None => rd.recv().await,
                }
            } => {
                let msg = match msg {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        main_gone = true;
                        break Ok(());
                    }
                    Err(e) => {
                        main_gone = true;
                        break Err(e);
                    }
                };
                match msg {
                    ToHelper::Hello { version } if version != IPC_VERSION => {
                        let _ = out_tx.send(FromHelper::Error { message: format!("IPC version {version} not supported (helper speaks {IPC_VERSION})") }).await;
                        break Err(anyhow::anyhow!("IPC version mismatch: main {version}, helper {IPC_VERSION}"));
                    }
                    ToHelper::Hello { .. } => {}
                    ToHelper::Configure { modules, privacy } => {
                        let rep = {
                            let apply = runtime.apply(&modules, &privacy);
                            tokio::pin!(apply);
                            // A module that stops waits for the acknowledgement of its last events.
                            loop {
                                let open = later.len() < MAX_LATER && !matches!(later.back(), Some(Ok(None) | Err(_)));
                                tokio::select! {
                                    rep = &mut apply => break rep,
                                    msg = rd.recv(), if open => match msg {
                                        Ok(Some(ToHelper::Ack { seq, stored })) => ack(seq, stored),
                                        other => {
                                            if !matches!(other, Ok(Some(_))) {
                                                tracker.close();
                                            }
                                            later.push_back(other);
                                        }
                                    }
                                }
                            }
                        };
                        tracing::info!(started = ?rep.started, restarted = ?rep.restarted, stopped = ?rep.stopped, "helper modules configured");
                        let _ = out_tx.send(FromHelper::Health { modules: runtime.health() }).await;
                        // Capabilities may depend on settings.
                        _probing = Some(start_probe(&runtime, &out_tx));
                    }
                    ToHelper::Probe => _probing = Some(start_probe(&runtime, &out_tx)),
                    ToHelper::InstallPackage { path, version, kind, sha256, signature } => {
                        let r = install_package(&env, &path, &version, &kind, &sha256, &signature).await;
                        let (ok, message) = match r {
                            Ok(m) => (true, m),
                            Err(e) => (false, format!("{e:#}")),
                        };
                        let _ = out_tx.send(FromHelper::InstallResult { ok, message }).await;
                    }
                    ToHelper::Ack { seq, stored } => ack(seq, stored),
                    ToHelper::Contact { contact } => env.watch().report(contact),
                    m @ (ToHelper::Order { .. } | ToHelper::Answered { .. }) => {
                        if order_tx.try_send(m).is_err() {
                            tracing::warn!("too many orders at once; one is left out until the server repeats it");
                        }
                    }
                    ToHelper::Stop => {
                        env.watch().main_stopped();
                        break Ok(());
                    }
                }
            }
        }
    };
    drop(_probing);
    let gone = CancellationToken::new();
    if main_gone {
        gone.cancel();
        tracker.close();
    }
    let finish = async {
        let rep = runtime.shutdown(env.shutdown_timeout).await;
        if !rep.aborted.is_empty() {
            tracing::warn!(aborted = ?rep.aborted, "helper modules aborted after the shutdown deadline");
        }
        drop(runtime);
        ending.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut forwarder.0).await;
        tokio::select! {
            _ = env.outbox.wait_until_empty() => {}
            _ = gone.cancelled() => {}
            _ = tokio::time::sleep(ACK_WAIT) => {}
        }
    };
    tokio::pin!(finish);
    // Acknowledgements keep coming while the modules stop.
    loop {
        tokio::select! {
            _ = &mut finish => break,
            msg = rd.recv(), if !gone.is_cancelled() => match msg {
                Ok(Some(ToHelper::Ack { seq, stored })) => ack(seq, stored),
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => {
                    gone.cancel();
                    tracker.close();
                }
            }
        }
    }
    let kept = env.outbox.pending();
    if kept > 0 {
        tracing::warn!(events = kept, "events not confirmed by the main process; they are sent again to its next session");
    }
    drop(sender);
    let _ = out_tx.send(FromHelper::Health { modules: BTreeMap::new() }).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), &mut writer.0).await;
    result
}

/// Probe the modules without keeping the session waiting: a slow probe must
/// not delay the start of the modules.
fn start_probe(runtime: &ModuleRuntime, out: &mpsc::Sender<FromHelper>) -> AbortOnDrop<()> {
    let (plan, out) = (runtime.probe_plan(), out.clone());
    AbortOnDrop(tokio::spawn(async move {
        let modules = plan.run().await;
        let _ = out.send(FromHelper::Capabilities { modules }).await;
    }))
}

/// Verify and install an update: the agent executable or a package.
async fn install_package(env: &HelperEnv, path: &str, version: &str, kind: &str, sha256: &str, signature: &str) -> Result<String> {
    // The policy of agent.toml is checked here too: the main process only claims to have done so.
    if !env.update.enabled {
        bail!("updates are disabled in agent.toml (update.enabled)");
    }
    if !matches!(kind, "binary" | "deb" | "rpm" | "msi") {
        bail!("unsupported package type");
    }
    if kind != "binary" && !env.update.allow_package_updates {
        bail!("package updates are not allowed in agent.toml (update.allow_package_updates)");
    }
    let key = crate::trust::pinned_key(&env.helper_dir)?
        .context("no update key is pinned for the helper; run `ilios-agent pin-update-key` as administrator")?;
    let (dir, src, ext) = (env.helper_dir.clone(), PathBuf::from(path), kind.to_string());
    let staged = tokio::task::spawn_blocking(move || crate::trust::stage(&dir, &src, &ext)).await.context("staging failed")??;
    if let Err(e) = crate::update::verify_artifact(staged.path(), version, kind, sha256, signature, &key).await {
        // The reason (e.g. the hash of the file) stays in the helper's log:
        // the caller chose the path and could not necessarily read the file.
        tracing::error!(error = %format!("{e:#}"), kind, version, "package refused");
        bail!("package verification failed in the helper; nothing was executed (see the helper log)");
    }
    if kind == "binary" {
        let target = std::env::current_exe().context("cannot locate own executable")?;
        let store = rollback::Store::new(&env.helper_dir);
        let (check, version, sha256) = (env.binary_check.clone(), version.to_string(), sha256.to_string());
        let replaced = format!("executable {} replaced", target.display());
        tokio::task::spawn_blocking(move || crate::update::apply_binary(staged.path(), &target, &version, &sha256, &store, &check))
            .await
            .context("the replacement was interrupted")??;
        // Restart the helper on the new binary (the service manager restarts it),
        // a moment after the main process has got the answer and does the same.
        let restart = env.restart.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            restart.cancel();
        });
        return Ok(replaced);
    }
    let (dir, v, k) = (env.helper_dir.clone(), version.to_string(), kind.to_string());
    tokio::task::spawn_blocking(move || crate::installer::start(&dir, staged, &v, &k)).await.context("the installer was not started")??;
    Ok(format!("{kind} installer started"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_pki::signing::{UpdateInfo, generate_keypair, sha256_reader, sign_update};

    /// What a compromised main process can do: write anything into the state
    /// directory and send any request. `Err` text of the refusal.
    async fn attempt(env: &HelperEnv, sk: &str, version: &str, dir: &std::path::Path) -> String {
        let pkg = dir.join("evil.bin");
        std::fs::write(&pkg, b"payload").unwrap();
        let d = sha256_reader(&b"payload"[..]).unwrap();
        let os = ilios_core::OsFamily::current().as_str();
        let sig = sign_update(sk, &UpdateInfo { version, os, arch: std::env::consts::ARCH, package: "deb" }, &d).unwrap();
        install_package(env, &pkg.to_string_lossy(), version, "deb", &hex::encode(d), &sig).await.unwrap_err().to_string()
    }

    /// Collectors that hang may occupy the whole blocking pool.
    #[test]
    fn host_actions_do_not_wait_for_collectors() {
        let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let env = HelperEnv::new(Registry::default(), dir.path().to_path_buf(), Default::default(), Duration::from_secs(1));
        let (release, wait) = std::sync::mpsc::channel::<()>();
        rt.block_on(async {
            let _busy = tokio::task::spawn_blocking(move || wait.recv());
            let ran = tokio::time::timeout(Duration::from_secs(5), env.respond(|r| r.tick(Now::get()))).await;
            release.send(()).unwrap();
            ran.expect("not blocked by the pool");
        });
    }

    #[tokio::test]
    async fn only_the_pinned_key_and_the_local_policy_count() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let helper_dir = dir.path().join("state-helper");
        crate::trust::prepare(&helper_dir).unwrap();
        let mut env = HelperEnv::new(Registry::build(vec![]), helper_dir.clone(), Default::default(), Duration::from_secs(1));
        let (attacker, _) = generate_keypair();
        let (server, server_pub) = generate_keypair();
        assert!(attempt(&env, &attacker, "99.0.0", &state).await.contains("not allowed in agent.toml"));
        env.update.allow_package_updates = true;
        assert!(attempt(&env, &attacker, "99.0.0", &state).await.contains("no update key is pinned"));
        crate::trust::pin_key(&helper_dir, &server_pub).unwrap();
        let refused = attempt(&env, &attacker, "99.0.0", &state).await;
        assert!(refused.contains("verification failed") && !refused.contains("SHA"), "{refused}");
        // A genuine but old build is not installed either.
        assert!(attempt(&env, &server, "0.0.1", &state).await.contains("verification failed"));
        env.update.enabled = false;
        assert!(attempt(&env, &server, "99.0.0", &state).await.contains("disabled"));
        assert!(std::fs::read_dir(helper_dir.join("staging")).unwrap().next().is_none(), "no staged copy is left behind");
    }
}
