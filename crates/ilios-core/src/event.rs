//! Normalized event model.
//!
//! Every collector — Windows or Linux — emits [`Event`] values. The JSON
//! serialization of this struct is the single source of truth: it is what the
//! agent buffers in SQLite, what travels inside the gRPC envelope, what the
//! server stores in `events.data`, and what the detection engine, the AI layer
//! and the UI read. Field names are part of the public contract (detection
//! rules reference them by dotted path, e.g. `process.cmdline`).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------

/// Operating system family of the monitored host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Windows,
    Linux,
}

impl OsFamily {
    /// The OS family this binary was compiled for.
    pub const fn current() -> Self {
        if cfg!(windows) { OsFamily::Windows } else { OsFamily::Linux }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            OsFamily::Windows => "windows",
            OsFamily::Linux => "linux",
        }
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OsFamily {
    type Err = ParseEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "windows" => Ok(OsFamily::Windows),
            "linux" => Ok(OsFamily::Linux),
            _ => Err(ParseEnumError { kind: "os_family", value: s.to_string() }),
        }
    }
}

/// Severity scale used for events, detections and incidents. Ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub const ALL: [Severity; 5] = [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical];

    pub const fn as_i16(self) -> i16 {
        self as i16
    }

    pub const fn from_i16(v: i16) -> Severity {
        match v {
            i16::MIN..=0 => Severity::Info,
            1 => Severity::Low,
            2 => Severity::Medium,
            3 => Severity::High,
            _ => Severity::Critical,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = ParseEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" | "informational" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "moderate" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(ParseEnumError { kind: "severity", value: s.to_string() }),
        }
    }
}

/// High-level event category. Drives UI grouping (Network / Processes / Files /
/// Databases / Applications / Logs pages) and rule pre-filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    /// Process start/stop, privilege change, script/shell execution.
    Process,
    /// File create/modify/delete/rename/permission change, integrity violations.
    File,
    /// Connections, listeners, DNS, traffic metadata, firewall decisions.
    Network,
    /// Logon/logoff, SSH, sudo, Kerberos, failed authentication.
    Authentication,
    /// User/group creation, deletion, membership or privilege changes.
    Account,
    /// Windows services / systemd units: state and configuration changes.
    Service,
    /// Windows Scheduled Tasks, cron, systemd timers.
    ScheduledTask,
    /// Windows registry changes.
    Registry,
    /// Database audit events (queries, permission/schema changes, admin ops).
    Database,
    /// Application availability, health checks, restarts, application errors.
    Application,
    /// Generic log records that did not map to a more specific category.
    Log,
    /// Numeric samples (CPU, RAM, disk, network utilisation ...). Stored as
    /// metric samples by the server rather than as searchable events.
    Metric,
    /// Container lifecycle and container security events.
    Container,
    /// Kernel messages, module loads, driver loads.
    Kernel,
    /// Security-relevant configuration changes and configuration drift.
    Configuration,
    /// Anti-malware findings (e.g. Windows Defender detections).
    Malware,
    /// Vulnerability findings.
    Vulnerability,
    /// Software / asset inventory records.
    Inventory,
    /// Events about the ILIOS agent itself (started, module failed, tamper).
    Agent,
}

impl EventCategory {
    pub const ALL: [EventCategory; 19] = [
        EventCategory::Process,
        EventCategory::File,
        EventCategory::Network,
        EventCategory::Authentication,
        EventCategory::Account,
        EventCategory::Service,
        EventCategory::ScheduledTask,
        EventCategory::Registry,
        EventCategory::Database,
        EventCategory::Application,
        EventCategory::Log,
        EventCategory::Metric,
        EventCategory::Container,
        EventCategory::Kernel,
        EventCategory::Configuration,
        EventCategory::Malware,
        EventCategory::Vulnerability,
        EventCategory::Inventory,
        EventCategory::Agent,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            EventCategory::Process => "process",
            EventCategory::File => "file",
            EventCategory::Network => "network",
            EventCategory::Authentication => "authentication",
            EventCategory::Account => "account",
            EventCategory::Service => "service",
            EventCategory::ScheduledTask => "scheduled_task",
            EventCategory::Registry => "registry",
            EventCategory::Database => "database",
            EventCategory::Application => "application",
            EventCategory::Log => "log",
            EventCategory::Metric => "metric",
            EventCategory::Container => "container",
            EventCategory::Kernel => "kernel",
            EventCategory::Configuration => "configuration",
            EventCategory::Malware => "malware",
            EventCategory::Vulnerability => "vulnerability",
            EventCategory::Inventory => "inventory",
            EventCategory::Agent => "agent",
        }
    }
}

impl fmt::Display for EventCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EventCategory {
    type Err = ParseEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let l = s.to_ascii_lowercase();
        EventCategory::ALL.iter().copied().find(|c| c.as_str() == l).ok_or(ParseEnumError { kind: "event_category", value: s.to_string() })
    }
}

/// Result of the action the event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Failure,
    #[default]
    Unknown,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {value:?}")]
pub struct ParseEnumError {
    pub kind: &'static str,
    pub value: String,
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

/// A single normalized event.
///
/// ## Well-known `action` values (non-exhaustive, lowercase snake_case)
///
/// | category        | actions                                                                 |
/// |-----------------|-------------------------------------------------------------------------|
/// | process         | `process_start`, `process_stop`, `privilege_change`, `script_execution`, `shell_execution` |
/// | file            | `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_permission_change`, `integrity_violation` |
/// | network         | `connection_open`, `connection_close`, `listen_start`, `listen_stop`, `dns_query`, `firewall_allow`, `firewall_block`, `firewall_rule_change` |
/// | authentication  | `login_success`, `login_failed`, `logout`, `sudo`, `privilege_escalation`, `session_open`, `session_close`, `account_locked` |
/// | account         | `user_create`, `user_delete`, `user_modify`, `group_create`, `group_delete`, `group_member_add`, `group_member_remove`, `password_change` |
/// | service         | `service_start`, `service_stop`, `service_install`, `service_delete`, `service_config_change`, `service_failed` |
/// | scheduled_task  | `task_create`, `task_delete`, `task_modify`, `task_run` |
/// | registry        | `registry_set`, `registry_delete`, `registry_key_create` |
/// | database        | `db_query`, `db_bulk_read`, `db_permission_change`, `db_user_create`, `db_user_delete`, `db_schema_change`, `db_admin_operation`, `db_login_failed` |
/// | application     | `health_ok`, `health_failed`, `app_restart`, `app_error`, `api_unavailable`, `performance_anomaly` |
/// | configuration   | `config_change`, `config_drift`, `secret_detected`, `audit_policy_change`, `log_cleared` |
/// | malware         | `malware_detected`, `malware_action`, `protection_disabled` |
/// | log             | `log_record`, `log_rate_limited` |
/// | metric          | `metrics_sample` |
/// | kernel          | `module_load`, `module_unload`, `oom_kill`, `segfault`, `kernel_taint` |
/// | container       | `container_create`, `container_start`, `container_stop`, `container_exec`, `container_destroy` |
/// | inventory       | `software_inventory`, `package_install`, `package_remove`, `package_upgrade` |
/// | agent           | `agent_start`, `agent_stop`, `module_failed`, `buffer_overflow`, `config_applied` |
///
/// ## Well-known `fields` keys
///
/// * health checks (`health_ok`, `health_failed`, `api_unavailable`,
///   `performance_anomaly`): `fields.check` = check name, `fields.target`,
///   `fields.latency_ms`; `app_restart`: `fields.app` = application/process name.
/// * `container_start`: `fields.container_id`, `fields.image`, `fields.name`,
///   `fields.privileged` (bool), `fields.host_pid` (bool), `fields.host_network`
///   (bool), `fields.cap_add` (array), `fields.mounts` (array of host paths).
/// * `module_load` / `module_unload`: `fields.module` = kernel module name.
/// * database events: `fields.db.engine`, `fields.db.database`,
///   `fields.db.statement`, `fields.db.statement_class`, `fields.db.rows`.
/// * `software_inventory`: `fields.packages = [{name, version, vendor, source, arch}]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Globally unique id (UUIDv7) assigned by the producer. Ingestion is
    /// idempotent on this id, which is what makes at-least-once delivery safe.
    pub id: Uuid,
    /// When the event occurred on the monitored host.
    pub ts: DateTime<Utc>,
    /// When the agent observed/collected it (may be later than `ts`).
    pub observed_at: DateTime<Utc>,
    /// Set by the server at ingestion from the authenticated mTLS identity.
    /// Never trusted from the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// Set by the server at ingestion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_id: Option<Uuid>,
    pub os: OsFamily,
    /// Hostname of the monitored machine.
    #[serde(default)]
    pub host: String,
    /// Id of the module that produced the event, e.g. `windows.eventlog`.
    pub module: String,
    pub category: EventCategory,
    /// Normalized verb, see the table on [`Event`].
    pub action: String,
    #[serde(default)]
    pub outcome: Outcome,
    /// Producer-suggested severity. Detections may raise the effective one.
    #[serde(default)]
    pub severity: Severity,
    /// Human-readable one-line summary.
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryInfo>,
    /// Numeric samples; only meaningful for `category == Metric`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<MetricSample>,
    /// Where the record came from inside the host (channel, provider, record id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<EventSource>,
    /// Source-specific extra fields that have no normalized home.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, serde_json::Value>,
    /// Free-form labels (e.g. `persistence`, `lolbin`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Original raw record. Only collected when the privacy policy allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

impl Event {
    /// Create an event with a fresh UUIDv7, timestamps set to now and the
    /// compile-time OS family. `host` is filled in by the agent runtime.
    pub fn new(module: impl Into<String>, category: EventCategory, action: impl Into<String>) -> Self {
        let now = Utc::now();
        Event {
            id: Uuid::now_v7(),
            ts: now,
            observed_at: now,
            agent_id: None,
            system_id: None,
            os: OsFamily::current(),
            host: String::new(),
            module: module.into(),
            category,
            action: action.into(),
            outcome: Outcome::Unknown,
            severity: Severity::Info,
            message: String::new(),
            actor: None,
            process: None,
            file: None,
            network: None,
            auth: None,
            service: None,
            registry: None,
            metrics: Vec::new(),
            source: None,
            fields: BTreeMap::new(),
            tags: Vec::new(),
            raw: None,
        }
    }

    pub fn at(mut self, ts: DateTime<Utc>) -> Self {
        self.ts = ts;
        self
    }
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn outcome(mut self, o: Outcome) -> Self {
        self.outcome = o;
        self
    }
    pub fn message(mut self, m: impl Into<String>) -> Self {
        self.message = m.into();
        self
    }
    pub fn actor(mut self, a: Actor) -> Self {
        self.actor = Some(a);
        self
    }
    pub fn process(mut self, p: ProcessInfo) -> Self {
        self.process = Some(p);
        self
    }
    pub fn file(mut self, f: FileInfo) -> Self {
        self.file = Some(f);
        self
    }
    pub fn network(mut self, n: NetworkInfo) -> Self {
        self.network = Some(n);
        self
    }
    pub fn auth(mut self, a: AuthInfo) -> Self {
        self.auth = Some(a);
        self
    }
    pub fn service(mut self, s: ServiceInfo) -> Self {
        self.service = Some(s);
        self
    }
    pub fn registry(mut self, r: RegistryInfo) -> Self {
        self.registry = Some(r);
        self
    }
    pub fn source(mut self, s: EventSource) -> Self {
        self.source = Some(s);
        self
    }
    pub fn field(mut self, k: impl Into<String>, v: impl Into<serde_json::Value>) -> Self {
        self.fields.insert(k.into(), v.into());
        self
    }
    pub fn tag(mut self, t: impl Into<String>) -> Self {
        self.tags.push(t.into());
        self
    }
    pub fn metric(mut self, name: impl Into<String>, value: f64, unit: impl Into<String>) -> Self {
        self.metrics.push(MetricSample { name: name.into(), value, unit: unit.into(), labels: BTreeMap::new() });
        self
    }
    pub fn raw(mut self, r: impl Into<String>) -> Self {
        self.raw = Some(r.into());
        self
    }

    /// Resolve a dotted field path (as used by detection rules) against the
    /// JSON form of this event, e.g. `process.cmdline` or `fields.EventID`.
    /// Returns `None` when the path does not exist or is `null`.
    pub fn lookup(&self, path: &str) -> Option<serde_json::Value> {
        let root = serde_json::to_value(self).ok()?;
        lookup_path(&root, path).cloned()
    }
}

/// Resolve a dotted path inside a JSON value. Array indices are not supported.
pub fn lookup_path<'a>(root: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = root;
    for part in path.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    if cur.is_null() { None } else { Some(cur) }
}

/// The identity that performed the action.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Actor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Windows domain / Linux realm, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Linux uid or Windows SID as a string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Effective uid / elevated token indication, when different from `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_id: Option<String>,
    /// Logon/session identifier (Windows LogonId, Linux audit session id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    /// Image / comm name, e.g. `powershell.exe`, `sshd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Full executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Full command line. Omitted or redacted according to the privacy policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_cmdline: Option<String>,
    /// Lowercase hex SHA-256 of the executable, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Windows integrity level / Linux capability summary, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    /// True when the process runs elevated (admin token / euid 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// Container id the process belongs to, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    /// Previous path for renames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Hash before the change (file integrity monitoring).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Linux mode in octal (`0644`) or a Windows attribute/ACL summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_mode: Option<String>,
    /// True when the file is (or looks like) an executable or script.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// `inbound`, `outbound` or `listen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// `tcp`, `udp`, `icmp`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_answers: Option<Vec<String>>,
    /// TCP state (`ESTABLISHED`, `LISTEN`, ...), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthInfo {
    /// Account that was authenticated (target), as opposed to `actor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// `password`, `publickey`, `kerberos`, `ntlm`, `sudo`, `token`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Service that authenticated: `sshd`, `sudo`, `winlogon`, `rdp`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Windows logon type (`2` interactive, `3` network, `10` remote, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_host: Option<String>,
    /// Failure reason / status code, when the outcome is a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// For sudo / runas: the account that was switched to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_user: Option<String>,
    /// For sudo: the command that was run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `running`, `stopped`, `failed`, `starting`, `stopping`, `paused`, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,
    /// `auto`, `manual`, `disabled` / `enabled`, `static`, `masked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<String>,
    /// Binary path / ExecStart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Account the service runs as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistryInfo {
    /// Full key path, e.g. `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value_data: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct MetricSample {
    /// Dotted metric name, e.g. `cpu.usage_pct`, `mem.used_bytes`,
    /// `disk.used_pct`, `net.rx_bytes_per_sec`.
    pub name: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    /// e.g. `{"mount": "/"}`, `{"iface": "eth0"}`, `{"core": "3"}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EventSource {
    /// Mechanism: `eventlog`, `etw`, `journald`, `auditd`, `syslog`, `inotify`,
    /// `procfs`, `polling`, `file`, ...
    pub kind: String,
    /// Channel / unit / file: `Security`, `sshd.service`, `/var/log/auth.log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Provider name (Windows) or syslog identifier (Linux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Native event code: Windows Event ID, audit record type, ...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Native record id / cursor, for traceability back to the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered_and_roundtrips() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
        for s in Severity::ALL {
            assert_eq!(Severity::from_i16(s.as_i16()), s);
            assert_eq!(s.as_str().parse::<Severity>().unwrap(), s);
            assert_eq!(serde_json::to_string(&s).unwrap(), format!("\"{}\"", s.as_str()));
        }
    }

    #[test]
    fn category_serde_matches_as_str() {
        for c in EventCategory::ALL {
            assert_eq!(serde_json::to_string(&c).unwrap(), format!("\"{}\"", c.as_str()));
            assert_eq!(c.as_str().parse::<EventCategory>().unwrap(), c);
        }
    }

    #[test]
    fn event_roundtrip_and_lookup() {
        let ev = Event::new("linux.procfs", EventCategory::Process, "process_start")
            .severity(Severity::Medium)
            .message("bash started")
            .process(ProcessInfo { pid: Some(42), name: Some("bash".into()), cmdline: Some("bash -c id".into()), ..Default::default() })
            .field("EventID", 4688)
            .tag("shell");
        let json = serde_json::to_string(&ev).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(ev, back);
        assert_eq!(ev.lookup("process.cmdline").unwrap(), "bash -c id");
        assert_eq!(ev.lookup("fields.EventID").unwrap(), 4688);
        assert_eq!(ev.lookup("severity").unwrap(), "medium");
        assert!(ev.lookup("file.path").is_none());
        assert!(!json.contains("\"file\""), "None sections must be omitted");
    }

    #[test]
    fn minimal_json_deserializes_with_defaults() {
        let json = r#"{"id":"01939a6e-0000-7000-8000-000000000000","ts":"2026-01-01T00:00:00Z",
            "observed_at":"2026-01-01T00:00:01Z","os":"windows","module":"windows.eventlog",
            "category":"authentication","action":"login_failed"}"#;
        let ev: Event = serde_json::from_str(json).unwrap();
        assert_eq!(ev.os, OsFamily::Windows);
        assert_eq!(ev.severity, Severity::Info);
        assert_eq!(ev.outcome, Outcome::Unknown);
        assert!(ev.agent_id.is_none());
    }
}
