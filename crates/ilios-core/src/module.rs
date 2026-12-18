//! Module contract: manifests, capabilities and health.
//!
//! Every ILIOS module — a built-in agent collector, a server-side detection
//! or integration module, or a third-party plugin — describes itself with a
//! [`ModuleManifest`] and reports what it can *actually* do on the current
//! host with [`Capability`] records. A module must never report a capability
//! as [`CapabilityStatus::Supported`] unless it is implemented and usable.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::event::OsFamily;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// Server core functionality.
    Core,
    /// Cross-platform agent collector.
    Agent,
    /// Windows-only agent collector.
    Windows,
    /// Linux-only agent collector.
    Linux,
    /// Detection / correlation / behavioural analysis.
    Detection,
    /// Notification channels and external integrations.
    Integration,
    /// LLM providers and AI analysis tasks.
    Ai,
    /// Report generators.
    Reporting,
}

impl ModuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ModuleKind::Core => "core",
            ModuleKind::Agent => "agent",
            ModuleKind::Windows => "windows",
            ModuleKind::Linux => "linux",
            ModuleKind::Detection => "detection",
            ModuleKind::Integration => "integration",
            ModuleKind::Ai => "ai",
            ModuleKind::Reporting => "reporting",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDependency {
    /// Id of the required module.
    pub id: String,
    /// Semver requirement, e.g. `>=0.1.0`. Empty means any version.
    #[serde(default)]
    pub version: String,
    /// Optional dependencies only enable extra behaviour.
    #[serde(default)]
    pub optional: bool,
}

/// Static self-description of a module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleManifest {
    /// Unique, stable, dotted lowercase id: `linux.journald`, `windows.eventlog`,
    /// `agent.metrics`, `detect.rules`, `notify.telegram`, `ai.ollama`.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Semantic version of the module.
    pub version: String,
    pub description: String,
    pub kind: ModuleKind,
    /// Operating systems the module can run on. Empty = platform independent
    /// (server-side modules).
    #[serde(default)]
    pub platforms: Vec<OsFamily>,
    #[serde(default)]
    pub dependencies: Vec<ModuleDependency>,
    /// JSON Schema (draft 2020-12 subset) describing the module's `settings`
    /// object. The UI renders its configuration form from this schema and the
    /// server validates settings against it.
    #[serde(default = "empty_object_schema")]
    pub config_schema: serde_json::Value,
    /// Default `settings` value (must validate against `config_schema`).
    #[serde(default = "empty_object")]
    pub default_settings: serde_json::Value,
    /// Whether the module is enabled when no explicit configuration exists.
    #[serde(default)]
    pub enabled_by_default: bool,
    /// Capability ids the module can provide in the best case, e.g.
    /// `process.creation`, `auth.ssh`, `file.integrity`. What is *actually*
    /// available on a host is reported separately via [`Capability`].
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Privileges/permissions the module needs, e.g. `root`, `administrator`,
    /// `read:/var/log/audit`, `eventlog:Security`, `net:outbound`.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Short Markdown documentation (what is collected, requirements, privacy).
    #[serde(default)]
    pub docs: String,
}

fn empty_object_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object", "properties": {}, "additionalProperties": true })
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

impl ModuleManifest {
    /// Convenience constructor with empty schema/defaults.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        kind: ModuleKind,
        description: impl Into<String>,
    ) -> Self {
        ModuleManifest {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            description: description.into(),
            kind,
            platforms: Vec::new(),
            dependencies: Vec::new(),
            config_schema: empty_object_schema(),
            default_settings: empty_object(),
            enabled_by_default: false,
            capabilities: Vec::new(),
            permissions: Vec::new(),
            docs: String::new(),
        }
    }

    /// Validate the structural rules every manifest must satisfy.
    pub fn validate(&self) -> Result<(), String> {
        let id_ok = !self.id.is_empty()
            && self.id.len() <= 96
            && self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
            && !self.id.starts_with('.')
            && !self.id.ends_with('.');
        if !id_ok {
            return Err(format!("invalid module id {:?}: use lowercase [a-z0-9._-]", self.id));
        }
        if self.name.trim().is_empty() {
            return Err(format!("module {}: name is empty", self.id));
        }
        let mut parts = self.version.split(['-', '+']).next().unwrap_or("").split('.');
        let semver_ok =
            (0..3).all(|_| parts.next().is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))) && parts.next().is_none();
        if !semver_ok {
            return Err(format!("module {}: version {:?} is not semver (x.y.z)", self.id, self.version));
        }
        if !self.config_schema.is_object() {
            return Err(format!("module {}: config_schema must be a JSON object", self.id));
        }
        if !self.default_settings.is_object() {
            return Err(format!("module {}: default_settings must be a JSON object", self.id));
        }
        Ok(())
    }
}

/// What a module can actually do on the host it is running on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    /// Implemented and working on this host.
    Supported,
    /// Working with reduced fidelity (see `detail`), e.g. polling fallback
    /// instead of kernel tracing, or missing privileges for part of the data.
    Limited,
    /// Implemented, but not available on this host (missing privilege, kernel
    /// feature, service, or the data source does not exist).
    Unavailable,
    /// Part of the documented interface but not implemented in this version.
    NotImplemented,
}

/// Runtime capability report for one capability of one module on one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Capability id, e.g. `process.creation`.
    pub id: String,
    pub status: CapabilityStatus,
    /// Mechanism in use: `etw`, `eventlog`, `polling`, `inotify`, `auditd`,
    /// `ebpf`, `procfs`, `netlink`, ...
    #[serde(default)]
    pub mechanism: String,
    /// Human-readable explanation, mandatory unless status is `Supported`
    /// (why limited/unavailable, and what would make it fully available).
    #[serde(default)]
    pub detail: String,
    /// True when full support requires root / Administrator / SYSTEM.
    #[serde(default)]
    pub requires_privilege: bool,
}

impl Capability {
    pub fn supported(id: impl Into<String>, mechanism: impl Into<String>) -> Self {
        Capability {
            id: id.into(),
            status: CapabilityStatus::Supported,
            mechanism: mechanism.into(),
            detail: String::new(),
            requires_privilege: false,
        }
    }
    pub fn limited(id: impl Into<String>, mechanism: impl Into<String>, detail: impl Into<String>) -> Self {
        Capability {
            id: id.into(),
            status: CapabilityStatus::Limited,
            mechanism: mechanism.into(),
            detail: detail.into(),
            requires_privilege: false,
        }
    }
    pub fn unavailable(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Capability {
            id: id.into(),
            status: CapabilityStatus::Unavailable,
            mechanism: String::new(),
            detail: detail.into(),
            requires_privilege: false,
        }
    }
    pub fn not_implemented(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Capability {
            id: id.into(),
            status: CapabilityStatus::NotImplemented,
            mechanism: String::new(),
            detail: detail.into(),
            requires_privilege: false,
        }
    }
    pub fn privileged(mut self) -> Self {
        self.requires_privilege = true;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// Not started yet.
    #[default]
    Stopped,
    Starting,
    /// Running normally.
    Healthy,
    /// Running, but with reduced functionality or recurring errors.
    Degraded,
    /// Crashed or could not start; the runtime will retry with backoff.
    Failed,
    /// Disabled by configuration.
    Disabled,
    /// Cannot run on this host at all (no capability available).
    Unavailable,
}

/// Health of one module instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ModuleHealth {
    pub state: HealthState,
    /// Explanation of the current state; last error for `Degraded`/`Failed`.
    #[serde(default)]
    pub detail: String,
    /// When the module entered the current state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub events_emitted: u64,
    #[serde(default)]
    pub events_dropped: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub restarts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_validation() {
        let mut m = ModuleManifest::new("linux.journald", "journald", "0.1.0", ModuleKind::Linux, "d");
        assert!(m.validate().is_ok());
        m.id = "Linux Journald".into();
        assert!(m.validate().is_err());
        m.id = "linux.journald".into();
        m.version = "1.0".into();
        assert!(m.validate().is_err());
        m.version = "1.2.3-beta.1".into();
        assert!(m.validate().is_ok());
    }

    #[test]
    fn capability_serde() {
        let c = Capability::limited("process.creation", "polling", "no ETW without admin").privileged();
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["status"], "limited");
        assert_eq!(j["requires_privilege"], true);
    }
}
