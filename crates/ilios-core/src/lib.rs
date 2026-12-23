//! # ilios-core
//!
//! The shared contract of the ILIOS platform. Everything that crosses a crate
//! or process boundary is defined here:
//!
//! * [`event`] — the normalized security/telemetry event model.
//! * [`module`] — module manifests, capabilities and health reporting.
//! * [`platform`] — the cross-platform collector interfaces implemented by the
//!   Windows and Linux adapters (`ProcessMonitor`, `FileSystemMonitor`, ...).
//! * [`agent`] — agent ⇄ server payloads (hello, heartbeat, runtime config).
//! * [`net`] — address classes the outgoing clients must refuse.
//! * [`rbac`] — roles and permissions shared by the server and the UI.
//!
//! This crate contains **no** operating-system specific code and performs no I/O.

pub mod agent;
pub mod delivery;
pub mod event;
pub mod module;
pub mod net;
pub mod platform;
pub mod rbac;
pub mod redact;
pub mod response;
pub mod version;

pub use agent::{
    AgentHealth, AgentHello, AgentRuntimeConfig, ModuleReport, ModuleSettings, PrivacyPolicy, UpdatePhase, UpdateSettings, UpdateState,
};
pub use delivery::{CursorKeeper, DeliveryTracker, Mark, record_event_id};
pub use event::{
    Actor, AuthInfo, Event, EventCategory, EventSource, FileInfo, MetricSample, NetworkInfo, OsFamily, Outcome, ProcessInfo, RegistryInfo,
    ServiceInfo, Severity,
};
pub use module::{Capability, CapabilityStatus, HealthState, ModuleDependency, ModuleHealth, ModuleKind, ModuleManifest};
pub use platform::{
    AuthenticationMonitor, Collector, CollectorContext, CollectorError, EventCollector, EventSink, FileSystemMonitor, HealthHandle,
    HostInfo, NetworkMonitor, PlatformAdapter, PrivilegeLevel, ProbeEnv, ProcessMonitor, ServiceMonitor,
};
pub use rbac::{Permission, Role};

/// Wire/API version of the contracts in this crate. Bumped on breaking changes.
pub const CONTRACT_VERSION: u32 = 1;
