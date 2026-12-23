//! Agent ⇄ server payloads.
//!
//! These structs are serialized to JSON and carried inside the `*_json` bytes
//! fields of the gRPC messages in `ilios-proto` (see `agent.proto`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::module::{Capability, ModuleHealth, ModuleManifest};
use crate::platform::{HostInfo, PrivilegeLevel};

/// Privacy policy enforced **on the agent**, before data leaves the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    /// Collect process command lines at all.
    #[serde(default = "yes")]
    pub collect_cmdline: bool,
    /// Collect raw source records (`Event.raw`).
    #[serde(default)]
    pub collect_raw: bool,
    /// Collect user names. When false, user fields are replaced by a stable
    /// salted hash so correlation still works without exposing identities.
    #[serde(default = "yes")]
    pub collect_usernames: bool,
    /// Case-insensitive regular expressions; every match inside command lines,
    /// messages and raw records is replaced by `[REDACTED]`.
    #[serde(default = "default_redactions")]
    pub redact_patterns: Vec<String>,
    /// Maximum stored length of command lines / messages / raw records.
    #[serde(default = "default_max_len")]
    pub max_field_len: usize,
}

fn yes() -> bool {
    true
}

fn default_max_len() -> usize {
    8192
}

/// The built-in redaction patterns. Agents always apply them; a policy can only add to them.
pub fn default_redactions() -> Vec<String> {
    vec![
        // key=value / --flag value style secrets
        r#"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|\S+)"#
            .to_string(),
        // URL credentials
        r"(?i)://[^/\s:@]+:[^/\s@]+@".to_string(),
        // Bearer tokens
        r"(?i)bearer\s+[a-z0-9._~+/=-]{16,}".to_string(),
    ]
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        PrivacyPolicy {
            collect_cmdline: true,
            collect_raw: false,
            collect_usernames: true,
            redact_patterns: default_redactions(),
            max_field_len: default_max_len(),
        }
    }
}

impl PrivacyPolicy {
    /// Apply the `collect_cmdline` switch and the length limit. Pattern
    /// redaction is applied centrally by the agent pipeline (which owns the
    /// compiled regexes), not here.
    pub fn apply_cmdline(&self, cmdline: Option<String>) -> Option<String> {
        if !self.collect_cmdline {
            return None;
        }
        cmdline.map(|c| truncate_chars(c, self.max_field_len))
    }
}

/// Truncate a string to at most `max` characters, on a char boundary.
pub fn truncate_chars(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        return s;
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// Per-module configuration as delivered to an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleSettings {
    pub enabled: bool,
    /// Module settings; validated against the module's `config_schema`.
    #[serde(default = "empty_object")]
    pub settings: serde_json::Value,
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

/// The complete, server-managed runtime configuration of one agent.
///
/// The server computes it by layering `global → system → agent` module
/// configuration scopes; the agent applies it without restart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRuntimeConfig {
    /// Monotonic version; the agent re-fetches when the heartbeat response
    /// carries a different number.
    pub version: i64,
    #[serde(default = "d_heartbeat")]
    pub heartbeat_interval_secs: u32,
    /// Maximum events per `SendEvents` batch.
    #[serde(default = "d_batch_events")]
    pub batch_max_events: u32,
    /// Maximum time an event waits in the buffer before a batch is sent.
    #[serde(default = "d_batch_delay")]
    pub batch_max_delay_ms: u32,
    /// Upper bound for the local SQLite buffer. Oldest low-severity events are
    /// discarded first when the limit is reached (and a `buffer_overflow`
    /// agent event is recorded).
    #[serde(default = "d_buffer_mb")]
    pub buffer_max_mb: u32,
    #[serde(default)]
    pub privacy: PrivacyPolicy,
    /// Module id → settings. Modules not listed use their manifest defaults.
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleSettings>,
}

fn d_heartbeat() -> u32 {
    30
}
fn d_batch_events() -> u32 {
    500
}
fn d_batch_delay() -> u32 {
    2000
}
fn d_buffer_mb() -> u32 {
    512
}

impl Default for AgentRuntimeConfig {
    fn default() -> Self {
        AgentRuntimeConfig {
            version: 0,
            heartbeat_interval_secs: d_heartbeat(),
            batch_max_events: d_batch_events(),
            batch_max_delay_ms: d_batch_delay(),
            buffer_max_mb: d_buffer_mb(),
            privacy: PrivacyPolicy::default(),
            modules: BTreeMap::new(),
        }
    }
}

/// One module as reported by an agent: what it is, what it can do here, and
/// how it is doing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleReport {
    pub manifest: ModuleManifest,
    pub enabled: bool,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    pub health: ModuleHealth,
}

/// What the local configuration of an agent says about updates. The server
/// cannot change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettings {
    /// `binary`, `msi`, `deb` or `rpm`.
    pub package: String,
    pub enabled: bool,
    /// Package installers may be started (needed for all but `binary`).
    pub allow_package_updates: bool,
}

impl UpdateSettings {
    /// Whether the agent installs updates without somebody at the computer.
    pub fn updates_itself(&self) -> bool {
        self.enabled && (self.package == "binary" || self.allow_package_updates)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Downloading,
    /// Being installed, or the agent restarts with it.
    Installing,
    /// The last attempt did not succeed, there will be another one.
    Delayed,
    /// Not installed again: undone on this computer, or not what the server announced.
    Refused,
    /// Has to be installed by hand.
    Manual,
    /// Of a newer agent.
    #[serde(other)]
    Other,
}

/// The update an agent is busy with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    pub version: String,
    pub phase: UpdatePhase,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Sent by the agent in `Hello` after every (re)connect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentHello {
    pub agent_version: String,
    pub contract_version: u32,
    pub host: HostInfo,
    pub privilege: PrivilegeLevel,
    /// True when privileged collection runs in a separate helper process.
    #[serde(default)]
    pub privilege_separated: bool,
    pub modules: Vec<ModuleReport>,
    /// Absent: an agent before 0.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateSettings>,
    /// Host actions allowed on the computer. Absent: an older agent, or its
    /// helper is not running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<crate::response::ResponseSettings>,
}

/// Sent by the agent with every heartbeat.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AgentHealth {
    pub uptime_secs: u64,
    /// Events waiting in the local buffer.
    pub buffered_events: u64,
    pub buffer_bytes: u64,
    /// Events discarded because the buffer limit was reached.
    pub dropped_events: u64,
    /// Total events acknowledged by the server since agent start.
    pub sent_events: u64,
    /// Agent process CPU usage in percent of one core.
    #[serde(default)]
    pub cpu_pct: f32,
    /// Agent process resident memory in bytes.
    #[serde(default)]
    pub rss_bytes: u64,
    /// Version of the runtime configuration currently applied.
    #[serde(default)]
    pub applied_config_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Module id → health.
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleHealth>,
    /// Present while an update is known that is not installed yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateState>,
    /// Host actions: isolation in force, results of the latest orders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<crate::response::ResponseState>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_from_empty_json() {
        let c: AgentRuntimeConfig = serde_json::from_str(r#"{"version":3}"#).unwrap();
        assert_eq!(c.version, 3);
        assert_eq!(c.heartbeat_interval_secs, 30);
        assert!(c.privacy.collect_cmdline);
        assert!(!c.privacy.collect_raw);
        assert!(!c.privacy.redact_patterns.is_empty());
    }

    #[test]
    fn update_reports_are_optional_and_open() {
        let h: AgentHealth =
            serde_json::from_str(r#"{"uptime_secs":1,"buffered_events":0,"buffer_bytes":0,"dropped_events":0,"sent_events":0}"#).unwrap();
        assert_eq!(h.update, None);
        let json = serde_json::to_string(&h).unwrap();
        assert!(!json.contains("update\"") && !json.contains("response"), "nothing new for an old server");
        let s: UpdateState = serde_json::from_str(r#"{"version":"9","phase":"of_a_newer_agent"}"#).unwrap();
        assert_eq!(s.phase, UpdatePhase::Other);
        let u = |package: &str, enabled, allow_package_updates| {
            UpdateSettings { package: package.into(), enabled, allow_package_updates }.updates_itself()
        };
        assert!(u("binary", true, false) && u("deb", true, true));
        assert!(!u("deb", true, false) && !u("binary", false, false) && !u("msi", false, true));
    }

    #[test]
    fn cmdline_policy() {
        let mut p = PrivacyPolicy { max_field_len: 4, ..Default::default() };
        assert_eq!(p.apply_cmdline(Some("abcdefg".into())).unwrap(), "abcd…");
        p.collect_cmdline = false;
        assert!(p.apply_cmdline(Some("x".into())).is_none());
    }
}
