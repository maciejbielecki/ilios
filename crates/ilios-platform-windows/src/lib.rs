//! ILIOS native Windows monitoring adapters.
//!
//! Modules (ids): `windows.eventlog`, `windows.etw` (not implemented),
//! `windows.process`, `windows.services`, `windows.network`,
//! `windows.filesystem`, `windows.registry`, `windows.scheduled_tasks`,
//! `windows.accounts`, `windows.firewall`, `windows.defender`,
//! `windows.powershell`, `windows.software`. See
//! `docs/status/platform-windows.md` for what is verified.
#![cfg(windows)]

mod accounts;
mod com;
mod defender;
mod etw;
mod eventlog;
mod filesystem;
mod firewall;
mod host;
mod network;
mod powershell;
mod process;
mod reg;
mod registry;
mod services;
mod software;
mod tasks;
mod util;

use std::sync::Arc;

use ilios_core::{
    AuthenticationMonitor, Collector, EventCollector, FileSystemMonitor, HostInfo, NetworkMonitor, OsFamily, PlatformAdapter,
    PrivilegeLevel, ProcessMonitor, ServiceMonitor,
};

pub use host::{PrivilegeInfo, privileges};

/// The Windows platform adapter. Collectors are created once and shared by
/// the generic list and the typed accessors.
struct Adapter {
    eventlog: Arc<eventlog::EventLogCollector>,
    process: Arc<process::ProcessCollector>,
    services: Arc<services::ServicesCollector>,
    network: Arc<network::NetworkCollector>,
    filesystem: Arc<filesystem::FsCollector>,
}

impl PlatformAdapter for Adapter {
    fn os(&self) -> OsFamily {
        OsFamily::Windows
    }
    fn host_info(&self) -> HostInfo {
        host::host_info()
    }
    fn privilege(&self) -> PrivilegeLevel {
        host::privileges().level
    }
    fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        vec![
            self.eventlog.clone(),
            Arc::new(etw::EtwCollector),
            self.process.clone(),
            self.services.clone(),
            self.network.clone(),
            self.filesystem.clone(),
            Arc::new(registry::RegistryCollector),
            Arc::new(tasks::TasksCollector),
            Arc::new(accounts::AccountsCollector),
            Arc::new(firewall::FirewallCollector),
            Arc::new(defender::DefenderCollector),
            Arc::new(powershell::PowerShellCollector),
            Arc::new(software::SoftwareCollector),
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
        Some(self.eventlog.clone())
    }
    fn service_monitor(&self) -> Option<Arc<dyn ServiceMonitor>> {
        Some(self.services.clone())
    }
    fn event_collectors(&self) -> Vec<Arc<dyn EventCollector>> {
        vec![self.eventlog.clone()]
    }
}

/// Entry point used by the agent runtime.
pub fn adapter() -> Box<dyn PlatformAdapter> {
    Box::new(Adapter {
        eventlog: Arc::new(eventlog::EventLogCollector),
        process: Arc::new(process::ProcessCollector),
        services: Arc::new(services::ServicesCollector),
        network: Arc::new(network::NetworkCollector),
        filesystem: Arc::new(filesystem::FsCollector),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn adapter_lists_all_modules_with_valid_manifests() {
        let a = super::adapter();
        let ids: Vec<String> = a.collectors().iter().map(|c| c.manifest().id).collect();
        let expected = [
            "windows.eventlog",
            "windows.etw",
            "windows.process",
            "windows.services",
            "windows.network",
            "windows.filesystem",
            "windows.registry",
            "windows.scheduled_tasks",
            "windows.accounts",
            "windows.firewall",
            "windows.defender",
            "windows.powershell",
            "windows.software",
        ];
        assert_eq!(ids, expected);
        assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
        for c in a.collectors() {
            let m = c.manifest();
            m.validate().unwrap_or_else(|e| panic!("{}: {e}", m.id));
            assert!(!m.docs.is_empty(), "{} has docs", m.id);
        }
        assert!(a.process_monitor().is_some() && a.network_monitor().is_some() && a.service_monitor().is_some());
        assert_eq!(a.event_collectors().len(), 1);
    }
}
