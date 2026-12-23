//! Operating-system service integration.
//!
//! * Linux: `SIGTERM`/`SIGINT` trigger a graceful shutdown; `READY=1` /
//!   `STOPPING=1` are sent to systemd via `$NOTIFY_SOCKET` (plain datagram,
//!   no libsystemd) so `Type=notify` units work.
//! * Windows: the binary can run under the Service Control Manager
//!   (`ilios-server service run`, used by `service install`) and offers
//!   `service install | uninstall | start | stop`.

/// Service name (Windows SCM, systemd unit `ilios-server.service`).
pub const SERVICE_NAME: &str = "ilios-server";
/// Display name of the Windows service.
pub const DISPLAY_NAME: &str = "ILIOS Management Server";

/// How long a starting server waits for a database that does not answer yet:
/// after a reboot PostgreSQL may well start later.
pub const DATABASE_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Longest start-up that the service managers wait for (migrating a large database).
const MAX_START: std::time::Duration = std::time::Duration::from_secs(2 * 3600);

/// Keep systemd from giving up on a start that takes long but goes on, until
/// the returned guard is dropped.
pub fn extend_start_timeout() -> tokio_util::task::AbortOnDropHandle<()> {
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async {
        let started = std::time::Instant::now();
        while started.elapsed() < MAX_START {
            // the start may take another 90 s from now
            sd_notify("EXTEND_TIMEOUT_USEC=90000000");
            tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        }
    }))
}

/// Tell the service manager that start-up is complete.
pub fn notify_ready() {
    sd_notify("READY=1\nSTATUS=running");
}

/// Tell the service manager that shutdown has begun.
pub fn notify_stopping() {
    sd_notify("STOPPING=1");
}

#[cfg(target_os = "linux")]
fn sd_notify(msg: &str) {
    use std::os::unix::net::UnixDatagram;
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = UnixDatagram::unbound() else { return };
    let bytes = path.as_encoded_bytes();
    let res = if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(name).and_then(|a| sock.send_to_addr(msg.as_bytes(), &a))
    } else {
        sock.send_to(msg.as_bytes(), std::path::Path::new(&path))
    };
    if let Err(e) = res {
        tracing::debug!("sd_notify failed: {e}");
    }
}

#[cfg(not(target_os = "linux"))]
fn sd_notify(_msg: &str) {}

/// Resolves on SIGTERM or SIGINT (Unix) / Ctrl+C or Ctrl+Break (Windows).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => tracing::info!("SIGTERM received"),
                    _ = int.recv() => tracing::info!("SIGINT received"),
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        let brk = async {
            match tokio::signal::windows::ctrl_break() {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => tracing::info!("Ctrl+C received"),
            _ = brk => tracing::info!("Ctrl+Break received"),
        }
    }
}

/// Windows Service Control Manager integration.
#[cfg(windows)]
#[allow(unsafe_code)] // the `define_windows_service!` expansion contains the FFI entry point
pub mod windows {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use anyhow::Context;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{DISPLAY_NAME, SERVICE_NAME};

    static CONFIG_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    /// Hand the current thread to the SCM dispatcher (blocks until the
    /// service stops). Only works when started by the SCM.
    pub fn run_dispatcher(config: Option<PathBuf>) -> anyhow::Result<()> {
        let _ = CONFIG_PATH.set(config);
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("starting the service dispatcher (this command is meant to be run by the Windows Service Control Manager)")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::error!("service failed: {e:#}");
        }
    }

    fn status(state: ServiceState, accept: ServiceControlAccept, exit: u32, wait: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn run_service() -> anyhow::Result<()> {
        let cancel = tokio_util::sync::CancellationToken::new();
        let c2 = cancel.clone();
        let handle = service_control_handler::register(SERVICE_NAME, move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                c2.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        handle.set_service_status(status(ServiceState::StartPending, ServiceControlAccept::empty(), 0, Duration::from_secs(60)))?;
        let config_path = CONFIG_PATH.get().cloned().flatten();
        let started = Instant::now();
        let running = std::cell::Cell::new(false);
        let result = (|| -> anyhow::Result<()> {
            let cfg = crate::Config::load(config_path.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))?;
            crate::init_logging(&cfg.logging)?;
            ilios_pki::tls::install_default_provider();
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            rt.block_on(async {
                let build = crate::App::build_waiting(cfg, super::DATABASE_WAIT);
                tokio::pin!(build);
                let mut checkpoint = 1;
                let app = loop {
                    tokio::select! {
                        app = &mut build => break app?,
                        _ = tokio::time::sleep(Duration::from_secs(10)) => {
                            // still starting: the SCM wants to see progress
                            checkpoint += 1;
                            let mut st = status(ServiceState::StartPending, ServiceControlAccept::empty(), 0, Duration::from_secs(60));
                            st.checkpoint = checkpoint;
                            handle.set_service_status(st)?;
                        }
                    }
                };
                running.set(true);
                handle.set_service_status(status(
                    ServiceState::Running,
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    0,
                    Duration::ZERO,
                ))?;
                let c3 = cancel.clone();
                app.run(async move { c3.cancelled().await }).await
            })
        })();
        if let Err(e) = &result
            && (running.get() || started.elapsed() > Duration::from_secs(60))
        {
            // The recovery actions of the SCM (restart) apply to a process that
            // ends without saying "stopped", not to one that reports an error.
            // An error right at the start, like a wrong configuration, is
            // reported instead: restarting would not help, and the installer
            // wants to know.
            tracing::error!("service failed, leaving it to Windows to restart it: {e:#}");
            std::thread::sleep(Duration::from_millis(500));
            std::process::exit(1);
        }
        let code = if result.is_ok() { 0 } else { 1 };
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code, Duration::ZERO))?;
        result
    }

    /// Register the service (automatic start, LocalSystem) running
    /// `<this exe> service run [--config <path>]`. Needs Administrator.
    pub fn install(config: Option<&Path>) -> anyhow::Result<()> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
            .context("opening the Service Control Manager (run as Administrator)")?;
        let exe = std::env::current_exe().context("locating the executable")?;
        let mut launch_arguments: Vec<OsString> = Vec::new();
        if let Some(c) = config {
            let abs = std::fs::canonicalize(c).with_context(|| format!("config file {}", c.display()))?;
            launch_arguments.push("--config".into());
            launch_arguments.push(abs.into_os_string());
        }
        launch_arguments.push("service".into());
        launch_arguments.push("run".into());
        let info = ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: DISPLAY_NAME.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START).context("creating the service")?;
        let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) };
        svc.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })
        .context("setting the recovery actions")?;
        svc.set_description("ILIOS infrastructure security monitoring - management server").context("setting the description")?;
        Ok(())
    }

    fn open(access: ServiceAccess) -> anyhow::Result<windows_service::service::Service> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .context("opening the Service Control Manager (run as Administrator)")?;
        mgr.open_service(SERVICE_NAME, access).with_context(|| format!("opening service {SERVICE_NAME}"))
    }

    /// Stop (if running) and remove the service.
    pub fn uninstall() -> anyhow::Result<()> {
        let svc = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)?;
        if svc.query_status()?.current_state != ServiceState::Stopped {
            let _ = svc.stop();
        }
        svc.delete().context("deleting the service")?;
        Ok(())
    }

    /// Start the installed service.
    pub fn start() -> anyhow::Result<()> {
        open(ServiceAccess::START)?.start(&[] as &[&str]).context("starting the service")?;
        Ok(())
    }

    /// How long a start may take: `idle` after the last sign of progress, and
    /// [`super::MAX_START`] in total.
    struct StartWatch {
        begun: Instant,
        progress: Instant,
        checkpoint: u32,
        idle: Duration,
    }

    impl StartWatch {
        fn new(now: Instant, idle: Duration) -> Self {
            StartWatch { begun: now, progress: now, checkpoint: 0, idle }
        }

        /// Note the checkpoint the service reports; an error when it is time to give up.
        fn observe(&mut self, now: Instant, checkpoint: u32) -> anyhow::Result<()> {
            if checkpoint != self.checkpoint {
                self.checkpoint = checkpoint;
                self.progress = now;
            }
            if now.duration_since(self.progress) >= self.idle {
                anyhow::bail!("the service is still starting and has reported no progress for {} seconds", self.idle.as_secs());
            }
            if now.duration_since(self.begun) >= super::MAX_START {
                anyhow::bail!("the service did not start within {} minutes", super::MAX_START.as_secs() / 60);
            }
            Ok(())
        }
    }

    /// Start the installed service and wait until it reports Running and
    /// still does a moment later. A service that stops again is an error
    /// that names its exit code: an installer must not report success for a
    /// server that is not running.
    ///
    /// While the service reports progress it is waited for, longer than `idle`:
    /// it may be waiting for the database or migrating it, and an installer that
    /// gave up then would put the previous version back onto a migrated database.
    pub fn start_and_wait(idle: Duration) -> anyhow::Result<()> {
        let svc = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
        if svc.query_status()?.current_state == ServiceState::Stopped {
            svc.start(&[] as &[&str]).context("starting the service")?;
        }
        let mut watch = StartWatch::new(Instant::now(), idle);
        let mut running_since: Option<Instant> = None;
        loop {
            let st = svc.query_status()?;
            match st.current_state {
                ServiceState::Running => {
                    let since = *running_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_secs(3) {
                        return Ok(());
                    }
                }
                ServiceState::Stopped => anyhow::bail!("the service stopped while starting (exit code {:?})", st.exit_code),
                _ => watch.observe(Instant::now(), st.checkpoint)?,
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Stop the installed service.
    pub fn stop() -> anyhow::Result<()> {
        open(ServiceAccess::STOP)?.stop().context("stopping the service")?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_start_is_waited_for_while_it_reports_progress() {
            let t0 = Instant::now();
            let s = Duration::from_secs;
            let mut w = StartWatch::new(t0, s(60));
            // a checkpoint every 10 s, as the service reports them: far beyond 60 s
            for i in 0..100u32 {
                w.observe(t0 + s(u64::from(i) * 10), i + 1).unwrap();
            }
            // the last one was at 990 s
            w.observe(t0 + s(1049), 100).unwrap();
            assert!(w.observe(t0 + s(1050), 100).unwrap_err().to_string().contains("no progress for 60 seconds"));

            let mut silent = StartWatch::new(t0, s(60));
            silent.observe(t0 + s(59), 0).unwrap();
            assert!(silent.observe(t0 + s(60), 0).is_err());

            let mut endless = StartWatch::new(t0, s(60));
            let end = super::super::MAX_START.as_secs() / 10;
            let gave_up = (0..=end).find(|i| endless.observe(t0 + s(i * 10), *i as u32 + 1).is_err());
            assert_eq!(gave_up, Some(end));
        }
    }
}
