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

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ilios_core::{Event, HostInfo, ModuleManifest, PrivilegeLevel};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::AgentConfig;
use crate::ipc::transport::IpcListener;
use crate::ipc::{FromHelper, IPC_VERSION, ToHelper, write_frame};
use crate::runtime::{AbortOnDrop, ModuleRuntime, Registry, needs_elevation};

/// Largest event batch sent in one frame.
const BATCH_EVENTS: usize = 500;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
const BATCH_DELAY: Duration = Duration::from_millis(200);
const HEALTH_INTERVAL: Duration = Duration::from_secs(2);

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
}

/// Entry point of `ilios-agent helper`.
pub async fn run_helper(cfg: AgentConfig, cancel: CancellationToken) -> Result<()> {
    let (_, registry) = Registry::builtin().split(|m| runs_in_helper(m, &cfg));
    let helper_dir = cfg.helper_dir();
    crate::trust::prepare(&helper_dir)?;
    crate::trust::adopt_key_once(&helper_dir, &cfg.state_dir)?;
    let module_state = helper_dir.join("modules");
    crate::trust::migrate_module_state(&cfg.state_dir.join("helper-modules"), &module_state);
    let env = HelperEnv {
        registry,
        host: crate::platform::host_info(),
        privilege: crate::platform::privilege(),
        module_state,
        helper_dir,
        update: cfg.update.clone(),
        shutdown_timeout: Duration::from_secs(cfg.shutdown_timeout_secs),
    };
    tracing::info!(
        modules = ?env.registry.ids().collect::<Vec<_>>(),
        privilege = ?env.privilege,
        endpoint = %cfg.ipc_endpoint,
        "privileged collector helper starting"
    );
    if env.privilege != PrivilegeLevel::Full {
        tracing::warn!("helper is not running with full privileges; privileged modules will report reduced capabilities");
    }
    let mut listener = IpcListener::bind(&cfg.ipc_endpoint, &cfg.agent_user).await?;
    crate::service::notify_ready();
    loop {
        let stream = tokio::select! {
            s = listener.accept() => s,
            _ = cancel.cancelled() => break,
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
    tracing::info!("privileged collector helper stopped");
    Ok(())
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
    let mut runtime = ModuleRuntime::new(env.registry.clone(), env.host.clone(), env.privilege, env.module_state.clone(), ev_tx);

    out_tx
        .send(FromHelper::Hello {
            version: IPC_VERSION,
            pid: std::process::id(),
            privilege: env.privilege,
            manifests: env.registry.manifests(),
        })
        .await
        .ok();
    out_tx.send(FromHelper::Capabilities { modules: runtime.probe_all().await }).await.ok();

    // Event forwarder: batches by count / bytes / delay.
    let fwd_tx = out_tx.clone();
    let mut forwarder = AbortOnDrop(tokio::spawn(async move {
        let mut batch: Vec<Event> = Vec::new();
        let mut bytes = 0usize;
        loop {
            let ev = if batch.is_empty() {
                ev_rx.recv().await
            } else {
                match tokio::time::timeout(BATCH_DELAY, ev_rx.recv()).await {
                    Ok(e) => e,
                    Err(_) => {
                        let events = std::mem::take(&mut batch);
                        bytes = 0;
                        if fwd_tx.send(FromHelper::Events { events }).await.is_err() {
                            break;
                        }
                        continue;
                    }
                }
            };
            let Some(ev) = ev else { break };
            let size = serde_json::to_vec(&ev).map(|v| v.len()).unwrap_or(usize::MAX);
            if size > crate::buffer::MAX_EVENT_BYTES {
                tracing::warn!(module = %ev.module, size, "oversized event dropped in helper");
                continue;
            }
            if bytes + size > BATCH_BYTES && !batch.is_empty() {
                let events = std::mem::take(&mut batch);
                bytes = 0;
                if fwd_tx.send(FromHelper::Events { events }).await.is_err() {
                    break;
                }
            }
            bytes += size;
            batch.push(ev);
            if batch.len() >= BATCH_EVENTS {
                let events = std::mem::take(&mut batch);
                bytes = 0;
                if fwd_tx.send(FromHelper::Events { events }).await.is_err() {
                    break;
                }
            }
        }
        if !batch.is_empty() {
            let _ = fwd_tx.send(FromHelper::Events { events: batch }).await;
        }
    }));

    let mut health_tick = tokio::time::interval(HEALTH_INTERVAL);
    let result: Result<()> = loop {
        tokio::select! {
            _ = session.cancelled() => break Ok(()),
            _ = health_tick.tick() => {
                let _ = out_tx.try_send(FromHelper::Health { modules: runtime.health() });
            }
            msg = rd.recv() => {
                let msg = match msg {
                    Ok(Some(m)) => m,
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                };
                match msg {
                    ToHelper::Hello { version } if version != IPC_VERSION => {
                        let _ = out_tx.send(FromHelper::Error { message: format!("IPC version {version} not supported (helper speaks {IPC_VERSION})") }).await;
                        break Err(anyhow::anyhow!("IPC version mismatch: main {version}, helper {IPC_VERSION}"));
                    }
                    ToHelper::Hello { .. } => {}
                    ToHelper::Configure { modules, privacy } => {
                        let rep = runtime.apply(&modules, &privacy).await;
                        tracing::info!(started = ?rep.started, restarted = ?rep.restarted, stopped = ?rep.stopped, "helper modules configured");
                        let _ = out_tx.send(FromHelper::Health { modules: runtime.health() }).await;
                    }
                    ToHelper::Probe => {
                        let _ = out_tx.send(FromHelper::Capabilities { modules: runtime.probe_all().await }).await;
                    }
                    ToHelper::InstallPackage { path, version, kind, sha256, signature } => {
                        let r = install_package(&env, &path, &version, &kind, &sha256, &signature).await;
                        let (ok, message) = match r {
                            Ok(m) => (true, m),
                            Err(e) => (false, format!("{e:#}")),
                        };
                        let _ = out_tx.send(FromHelper::InstallResult { ok, message }).await;
                    }
                    ToHelper::Stop => break Ok(()),
                }
            }
        }
    };
    let rep = runtime.shutdown(env.shutdown_timeout).await;
    if !rep.aborted.is_empty() {
        tracing::warn!(aborted = ?rep.aborted, "helper modules aborted after the shutdown deadline");
    }
    drop(runtime);
    let _ = tokio::time::timeout(Duration::from_secs(2), &mut forwarder.0).await;
    let _ = out_tx.send(FromHelper::Health { modules: BTreeMap::new() }).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), &mut writer.0).await;
    result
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
        crate::update::replace_executable(staged.path(), &target)?;
        // Restart the helper on the new binary (the service manager restarts it).
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tracing::info!("exiting for restart after binary update");
            std::process::exit(crate::service::EXIT_RESTART);
        });
        return Ok(format!("executable {} replaced", target.display()));
    }
    // Absolute paths: never whatever PATH or the current directory offers.
    let mut cmd = match kind {
        "deb" => {
            let mut c = tokio::process::Command::new("/usr/bin/dpkg");
            c.arg("-i").arg(staged.path());
            c
        }
        "rpm" => {
            let mut c = tokio::process::Command::new("/usr/bin/rpm");
            c.arg("-U").arg("--replacepkgs").arg(staged.path());
            c
        }
        _ => {
            let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let mut c = tokio::process::Command::new(root.join("System32").join("msiexec.exe"));
            c.arg("/i").arg(staged.path()).arg("/qn").arg("/norestart");
            c
        }
    };
    let out = cmd.output().await.with_context(|| format!("cannot run the {kind} installer"))?;
    if out.status.success() {
        Ok(format!("{kind} package installed"))
    } else {
        bail!("{kind} installer failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).chars().take(2000).collect::<String>())
    }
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

    #[tokio::test]
    async fn only_the_pinned_key_and_the_local_policy_count() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let helper_dir = dir.path().join("state-helper");
        crate::trust::prepare(&helper_dir).unwrap();
        let mut env = HelperEnv {
            registry: Registry::build(vec![]),
            host: HostInfo::default(),
            privilege: PrivilegeLevel::Full,
            module_state: helper_dir.join("modules"),
            helper_dir: helper_dir.clone(),
            update: Default::default(),
            shutdown_timeout: Duration::from_secs(1),
        };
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
