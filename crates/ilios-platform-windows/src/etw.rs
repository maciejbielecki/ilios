//! `windows.etw` — placeholder that reports honestly that the real-time ETW
//! consumer is not implemented in this version.
//!
//! A kernel-provider real-time session (Kernel-Process, Kernel-Network,
//! DNS-Client) can only be created by Administrators / LocalSystem /
//! Performance Log Users. The development host for this version had none of
//! those rights, so the consumer could not be run, and code that was never
//! run is not shipped as working. Process, network and DNS visibility comes
//! from `windows.process`, `windows.network` and `windows.eventlog` instead.

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, ModuleManifest, ProbeEnv};
use serde_json::json;

use crate::util;

pub(crate) const ID: &str = "windows.etw";

const NOT_IMPL: &str = "real-time ETW consumer (Kernel-Process / Kernel-Network / DNS-Client) is not implemented in this version; use windows.process, windows.network and Security 4688 / 5156 / DNS-Client 3008 via windows.eventlog";

const DOCS: &str = r#"# windows.etw (not implemented)

Planned: a real-time ETW session consuming
`Microsoft-Windows-Kernel-Process` (process start/stop with command line),
`Microsoft-Windows-Kernel-Network` (TCP connect/accept/disconnect with PID)
and `Microsoft-Windows-DNS-Client` (queries), removing the polling gaps of
`windows.process` and `windows.network`.

**Status: not implemented.** Creating such a session needs Administrator,
LocalSystem or membership in *Performance Log Users*; it could not be
exercised on the development host, so no consumer is shipped. `probe()`
reports every capability as `not_implemented` and states whether this
account could create a trace session. `run()` fails immediately with
`unavailable` instead of pretending to collect. Disabled by default.
"#;

/// ETW module stub (honest `not_implemented`).
#[derive(Debug, Default)]
pub struct EtwCollector;

/// Capabilities for a given ability to create trace sessions (pure).
pub(crate) fn capabilities(can_trace: bool) -> Vec<Capability> {
    let who = if can_trace {
        "this account could create trace sessions"
    } else {
        "this account also could not create trace sessions (needs Administrator, LocalSystem or Performance Log Users)"
    };
    ["process.creation", "network.connections", "dns.queries"]
        .iter()
        .map(|id| {
            let c = Capability::not_implemented(format!("etw.{id}"), format!("{NOT_IMPL}; {who}"));
            if can_trace { c } else { c.privileged() }
        })
        .collect()
}

#[async_trait]
impl Collector for EtwCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows ETW (not implemented)",
            description: "Reserved for a real-time ETW consumer (Kernel-Process, Kernel-Network, DNS-Client). Not implemented in this version.",
            schema: json!({ "type": "object", "additionalProperties": false, "properties": {} }),
            defaults: json!({}),
            enabled_by_default: false,
            capabilities: &["etw.process.creation", "etw.network.connections", "etw.dns.queries"],
            permissions: &["Administrator, LocalSystem or Performance Log Users (when implemented)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
        capabilities(crate::host::privileges().can_trace())
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        ctx.health.error(NOT_IMPL);
        Err(CollectorError::Unavailable(NOT_IMPL.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::CapabilityStatus;

    #[test]
    fn reports_not_implemented() {
        for can in [true, false] {
            let caps = capabilities(can);
            assert_eq!(caps.len(), 3);
            assert!(caps.iter().all(|c| c.status == CapabilityStatus::NotImplemented && c.requires_privilege != can));
        }
        assert!(!EtwCollector.manifest().enabled_by_default);
    }
}
