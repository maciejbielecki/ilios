//! Windows Service Control Manager integration (`windows-service` crate).
//!
//! Two services are installed from the same executable:
//!
//! * `ilios-agent` — main process, runs as the virtual account
//!   `NT SERVICE\ilios-agent` (low privilege; owns identity, buffer, network),
//!   launched as `ilios-agent.exe run --service --privilege-mode separated`;
//! * `ilios-agent-helper` — privileged collector helper as LocalSystem,
//!   launched as `ilios-agent.exe helper --service`.
//!
//! Both are auto-start with failure actions (restart after 5 s / 10 s / 30 s,
//! counter reset after one day, also on non-crash failures so that the
//! "restart after update" exit code triggers a restart).

use std::ffi::OsString;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use super::{HELPER_SERVICE, MAIN_SERVICE};

/// What the service process runs once the SCM has called `service_main`.
pub type ServiceBody = Box<dyn FnOnce(CancellationToken) -> i32 + Send>;

static BODY: OnceLock<std::sync::Mutex<Option<(String, ServiceBody)>>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hand control to the SCM dispatcher. Blocks until the service stopped.
/// `body` receives a token that is cancelled on Stop/Shutdown and returns
/// the process exit code.
pub fn run_as_service(name: &str, body: ServiceBody) -> Result<()> {
    let _ = BODY.set(std::sync::Mutex::new(Some((name.to_string(), body))));
    service_dispatcher::start(name, ffi_service_main)
        .context("cannot connect to the Service Control Manager (was this started as a service?)")?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    let Some((name, body)) = BODY.get().and_then(|m| m.lock().ok()?.take()) else { return };
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            c2.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(&name, handler) else { return };
    let set = |state, code: u32, wait: Duration| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        });
    };
    set(ServiceState::Running, 0, Duration::ZERO);
    let code = body(cancel);
    set(ServiceState::StopPending, 0, Duration::from_secs(5));
    set(ServiceState::Stopped, code.max(0) as u32, Duration::ZERO);
}

fn failure_actions() -> ServiceFailureActions {
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) },
        ]),
    }
}

/// Create both services, configure failure actions, descriptions and the
/// state-directory ACL. Requires Administrator.
pub fn install(agent_user: &str, state_dir: &Path) -> Result<Vec<String>> {
    let mut done = Vec::new();
    let exe = std::env::current_exe().context("cannot locate own executable")?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .context("cannot open the Service Control Manager (run as Administrator)")?;
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;

    let helper = ServiceInfo {
        name: HELPER_SERVICE.into(),
        display_name: "ILIOS Agent Privileged Collector Helper".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec!["helper".into(), "--service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = mgr.create_service(&helper, access).with_context(|| format!("cannot create service {HELPER_SERVICE}"))?;
    svc.set_description(
        "ILIOS privileged collector helper: hosts the collectors that need LocalSystem; no network access, no identity material.",
    )?;
    svc.update_failure_actions(failure_actions())?;
    svc.set_failure_actions_on_non_crash_failures(true)?;
    done.push(format!("created service {HELPER_SERVICE} (LocalSystem)"));

    let account = if agent_user.contains('\\') { agent_user.to_string() } else { format!("NT SERVICE\\{MAIN_SERVICE}") };
    let main = ServiceInfo {
        name: MAIN_SERVICE.into(),
        display_name: "ILIOS Agent".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["run".into(), "--service".into(), "--privilege-mode".into(), "separated".into()],
        dependencies: vec![],
        account_name: Some(account.clone().into()),
        account_password: None,
    };
    let svc = mgr.create_service(&main, access).with_context(|| format!("cannot create service {MAIN_SERVICE}"))?;
    svc.set_description("ILIOS monitoring agent: buffers events locally and delivers them to the ILIOS server over mutual TLS.")?;
    svc.update_failure_actions(failure_actions())?;
    svc.set_failure_actions_on_non_crash_failures(true)?;
    done.push(format!("created service {MAIN_SERVICE} ({account})"));

    // State directory: SYSTEM + Administrators full, the agent account modify, nobody else
    // (protected DACL, replacing any owner-only DACL an earlier enrollment set); an existing
    // agent.key is handed to the agent account too (see crate::secure_state).
    let sid = crate::winsec::lookup_account_sid(&account).with_context(|| format!("cannot resolve the SID of {account}"))?;
    done.extend(crate::secure_state::apply_service_acl(state_dir, &sid)?);
    done.push(format!("restricted {} to SYSTEM, Administrators and {account} ({sid})", state_dir.display()));
    Ok(done)
}

/// Stop and delete both services (state and binary are kept).
pub fn uninstall() -> Result<Vec<String>> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("cannot open the Service Control Manager (run as Administrator)")?;
    let mut done = Vec::new();
    for name in [MAIN_SERVICE, HELPER_SERVICE] {
        let svc = match mgr.open_service(name, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(e) => {
                done.push(format!("{name}: not removed ({e})"));
                continue;
            }
        };
        if let Ok(st) = svc.query_status()
            && st.current_state != ServiceState::Stopped
        {
            let _ = svc.stop();
        }
        svc.delete().with_context(|| format!("cannot delete service {name}"))?;
        done.push(format!("deleted service {name}"));
    }
    Ok(done)
}

pub fn start() -> Result<()> {
    let mgr =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context("cannot open the Service Control Manager")?;
    for name in [HELPER_SERVICE, MAIN_SERVICE] {
        let svc = mgr.open_service(name, ServiceAccess::START).with_context(|| format!("cannot open service {name}"))?;
        svc.start::<&str>(&[]).with_context(|| format!("cannot start service {name}"))?;
    }
    Ok(())
}

/// Start both services and wait until each reports Running. A service that
/// stops again while starting is an error that names its exit code: an
/// installer must not report success for an agent that is not running.
pub fn start_and_wait(timeout: Duration) -> Result<()> {
    use std::time::Instant;
    let mgr =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context("cannot open the Service Control Manager")?;
    let mut opened = Vec::new();
    for name in [HELPER_SERVICE, MAIN_SERVICE] {
        let svc = mgr
            .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
            .with_context(|| format!("cannot open service {name}"))?;
        if svc.query_status()?.current_state == ServiceState::Stopped {
            svc.start::<&str>(&[]).with_context(|| format!("cannot start service {name}"))?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let st = svc.query_status()?;
            match st.current_state {
                ServiceState::Running => break,
                ServiceState::Stopped => anyhow::bail!("service {name} stopped while starting (exit code {:?})", st.exit_code),
                _ if Instant::now() >= deadline => anyhow::bail!("service {name} did not start within {} seconds", timeout.as_secs()),
                _ => std::thread::sleep(Duration::from_millis(250)),
            }
        }
        opened.push((name, svc));
    }
    // A service that fails during initialisation reports Running first: look again a moment later.
    std::thread::sleep(Duration::from_secs(2));
    for (name, svc) in &opened {
        let st = svc.query_status()?;
        if st.current_state != ServiceState::Running {
            anyhow::bail!("service {name} stopped right after starting (exit code {:?})", st.exit_code);
        }
    }
    Ok(())
}

pub fn stop() -> Result<()> {
    let mgr =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context("cannot open the Service Control Manager")?;
    for name in [MAIN_SERVICE, HELPER_SERVICE] {
        let svc = mgr.open_service(name, ServiceAccess::STOP).with_context(|| format!("cannot open service {name}"))?;
        svc.stop().with_context(|| format!("cannot stop service {name}"))?;
    }
    Ok(())
}
