//! Linux platform adapter for the ILIOS agent.
//!
//! Everything in this crate is self-contained: it talks to the kernel through
//! procfs, sysfs, netlink and inotify, and to userspace through the standard
//! tools (`journalctl`, `systemctl`, `dpkg-query`/`rpm`, `auditctl`) and the
//! Docker/Podman unix socket. No system library (libsystemd, libaudit …) is
//! linked. On non-Linux targets the crate compiles to nothing.
#![cfg(target_os = "linux")]

pub mod audit;
pub mod host;
pub mod messages;
pub mod modules;
pub mod netlink;
pub mod procfs;
pub mod record;
pub mod sources;
pub mod util;

use std::sync::Arc;

use ilios_core::{
    AuthenticationMonitor, Collector, EventCollector, FileSystemMonitor, HostInfo, NetworkMonitor, OsFamily, PlatformAdapter,
    PrivilegeLevel, ProcessMonitor, ServiceMonitor,
};

use modules::*;

struct Adapter {
    journald: Arc<journald::Journald>,
    auth: Arc<auth::Auth>,
    syslog: Arc<syslog::Syslog>,
    auditd: Arc<auditd::Auditd>,
    process: Arc<process::Process>,
    filesystem: Arc<filesystem::FileSystem>,
    network: Arc<network::Network>,
    systemd: Arc<systemd::Systemd>,
}

impl Adapter {
    fn new() -> Self {
        Adapter {
            journald: Arc::new(journald::Journald),
            auth: Arc::new(auth::Auth),
            syslog: Arc::new(syslog::Syslog),
            auditd: Arc::new(auditd::Auditd),
            process: Arc::new(process::Process),
            filesystem: Arc::new(filesystem::FileSystem),
            network: Arc::new(network::Network),
            systemd: Arc::new(systemd::Systemd),
        }
    }
}

impl PlatformAdapter for Adapter {
    fn os(&self) -> OsFamily {
        OsFamily::Linux
    }

    fn host_info(&self) -> HostInfo {
        host::host_info()
    }

    fn privilege(&self) -> PrivilegeLevel {
        host::privilege()
    }

    fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        vec![
            self.journald.clone(),
            self.auth.clone(),
            self.syslog.clone(),
            self.auditd.clone(),
            self.process.clone(),
            Arc::new(ebpf::Ebpf),
            self.filesystem.clone(),
            self.network.clone(),
            self.systemd.clone(),
            Arc::new(cron::Cron),
            Arc::new(kernel::Kernel),
            Arc::new(containers::Containers),
            Arc::new(security_config::SecurityConfig),
            Arc::new(packages::Packages),
        ]
    }

    fn process_monitor(&self) -> Option<Arc<dyn ProcessMonitor>> {
        Some(self.process.clone())
    }

    fn file_system_monitor(&self) -> Option<Arc<dyn FileSystemMonitor>> {
        Some(self.filesystem.clone())
    }

    fn network_monitor(&self) -> Option<Arc<dyn NetworkMonitor>> {
        Some(self.network.clone())
    }

    fn authentication_monitor(&self) -> Option<Arc<dyn AuthenticationMonitor>> {
        Some(self.auth.clone())
    }

    fn service_monitor(&self) -> Option<Arc<dyn ServiceMonitor>> {
        Some(self.systemd.clone())
    }

    fn event_collectors(&self) -> Vec<Arc<dyn EventCollector>> {
        vec![self.journald.clone(), self.syslog.clone(), self.auditd.clone()]
    }
}

/// Entry point used by the agent runtime.
pub fn adapter() -> Box<dyn PlatformAdapter> {
    Box::new(Adapter::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_are_valid_and_unique() {
        let a = adapter();
        let mut ids = std::collections::HashSet::new();
        for c in a.collectors() {
            let m = c.manifest();
            m.validate().unwrap_or_else(|e| panic!("{}: {e}", m.id));
            assert!(m.id.starts_with("linux."), "{}", m.id);
            assert!(ids.insert(m.id.clone()), "duplicate id {}", m.id);
            assert!(!m.docs.is_empty(), "{} has no docs", m.id);
            assert!(!m.capabilities.is_empty(), "{} lists no capabilities", m.id);
            assert!(m.default_settings.is_object());
        }
    }

    #[tokio::test]
    async fn probes_cover_declared_capabilities() {
        let a = adapter();
        let env = ilios_core::ProbeEnv { host: a.host_info(), privilege: a.privilege(), settings: serde_json::Value::Null };
        for c in a.collectors() {
            let m = c.manifest();
            let env = ilios_core::ProbeEnv { settings: m.default_settings.clone(), ..env.clone() };
            let caps = c.probe(&env).await;
            for id in &m.capabilities {
                assert!(caps.iter().any(|c| &c.id == id), "{}: probe does not report {id}", m.id);
            }
            for cap in &caps {
                assert!(
                    cap.status == ilios_core::CapabilityStatus::Supported || !cap.detail.is_empty(),
                    "{}: {} needs a detail",
                    m.id,
                    cap.id
                );
            }
        }
    }
}
