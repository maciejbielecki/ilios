//! Service-manager integration.
//!
//! * Linux: systemd `sd_notify` (READY / WATCHDOG / STOPPING / STATUS) by
//!   writing datagrams to `$NOTIFY_SOCKET` — no libsystemd — and
//!   `service install|uninstall|start|stop` managing the two hardened units
//!   from `dist/` (embedded with `include_str!`).
//! * Windows: Service Control Manager integration through the
//!   `windows-service` crate (see [`windows`]).

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod startup_error;
#[cfg(windows)]
pub mod windows;

/// Unit/service name of the main process.
pub const MAIN_SERVICE: &str = "ilios-agent";
/// Unit/service name of the privileged helper.
pub const HELPER_SERVICE: &str = "ilios-agent-helper";

/// Systemd unit of the main process (also shipped by packages).
pub const MAIN_UNIT: &str = include_str!("../../dist/ilios-agent.service");
/// Systemd unit of the helper (also shipped by packages).
pub const HELPER_UNIT: &str = include_str!("../../dist/ilios-agent-helper.service");

/// Process exit code that asks the service manager for a restart (used
/// after an update was applied).
pub const EXIT_RESTART: i32 = 75;

/// Restart the main process from the helper (best effort, blocking).
pub fn restart_main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::restart_main();
    #[cfg(windows)]
    return windows::restart_main();
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(())
}

/// Tell the service manager we are ready.
pub fn notify_ready() {
    #[cfg(target_os = "linux")]
    linux::sd_notify("READY=1");
}

/// Watchdog keep-alive.
pub fn notify_watchdog() {
    #[cfg(target_os = "linux")]
    linux::sd_notify("WATCHDOG=1");
}

/// Tell the service manager we are stopping.
pub fn notify_stopping() {
    #[cfg(target_os = "linux")]
    linux::sd_notify("STOPPING=1");
}

/// Free-form status line (shown by `systemctl status`).
pub fn notify_status(_status: &str) {
    #[cfg(target_os = "linux")]
    linux::sd_notify(&format!("STATUS={}", _status.replace('\n', " ")));
}

/// Watchdog interval requested by the service manager, if any (half of
/// `WATCHDOG_USEC`).
pub fn watchdog_interval() -> Option<std::time::Duration> {
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    if let Ok(pid) = std::env::var("WATCHDOG_PID")
        && pid.parse::<u32>().ok()? != std::process::id()
    {
        return None;
    }
    Some(std::time::Duration::from_micros(usec / 2))
}

/// Wait for SIGTERM / SIGINT (Unix) or Ctrl-C / Ctrl-Break (Windows console).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cannot install SIGTERM handler");
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = term.recv() => tracing::info!("SIGTERM received"),
            _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received"),
        }
    }
    #[cfg(windows)]
    {
        let mut brk = tokio::signal::windows::ctrl_break().ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => tracing::info!("Ctrl-C received"),
            _ = async { match brk.as_mut() { Some(b) => { b.recv().await; } None => std::future::pending::<()>().await } } => tracing::info!("Ctrl-Break received"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_orderly_stop_is_not_cut_off() {
        let value = MAIN_UNIT.lines().find_map(|l| l.strip_prefix("TimeoutStopSec=")).unwrap();
        let limit = std::time::Duration::from_secs(value.parse().unwrap());
        assert!(limit > crate::agent::longest_stop(&Default::default()) + std::time::Duration::from_secs(5));
        #[cfg(windows)]
        assert_eq!(limit, windows::STOP_WAIT);
    }
}
