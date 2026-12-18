//! Module lifecycle state machine.
//!
//! ```text
//!              enable            start
//! Installed ─────────▶ Enabled ─────────▶ Running ◀──┐ success
//!     ▲                 ▲  ▲    stop        │  ▲      │
//!     │                 │  └────────────────┤  │ success
//!     │           start │ (restart)  failure▼  │
//!     │               Failed ◀──── fail ── Degraded ── N consecutive failures ─▶ Disabled
//!     │                                                                          (auto)
//!     └── any state ── disable ──▶ Disabled ── enable ──▶ Enabled
//! ```
//!
//! * `Running`/`Degraded` process events. A failure (trap, limit exceeded,
//!   invalid output) moves to `Degraded`; a success moves back to `Running`.
//! * After `max_consecutive_failures` failures in a row the module is
//!   disabled automatically ([`Lifecycle::auto_disabled`] is set so the
//!   server can persist `enabled = false` and tell the operator why).
//! * `fail` is for fatal errors (initialisation failed); a later `start`
//!   counts as a restart.
//!
//! [`Lifecycle::health`] renders the state as an [`ilios_core::ModuleHealth`].

use chrono::{DateTime, Utc};
use ilios_core::{HealthState, ModuleHealth};
use serde::{Deserialize, Serialize};

/// Default number of consecutive failures after which a module is auto-disabled.
pub const DEFAULT_MAX_CONSECUTIVE_FAILURES: u32 = 5;

/// Lifecycle state of a module instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    /// Installed, never enabled.
    Installed,
    /// Enabled by configuration but not (yet) running.
    Enabled,
    /// Running normally.
    Running,
    /// Running, but recent calls failed.
    Degraded,
    /// Could not start or crashed; may be restarted.
    Failed,
    /// Disabled by an operator or automatically after repeated failures.
    Disabled,
}

impl LifecycleState {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            LifecycleState::Installed => "installed",
            LifecycleState::Enabled => "enabled",
            LifecycleState::Running => "running",
            LifecycleState::Degraded => "degraded",
            LifecycleState::Failed => "failed",
            LifecycleState::Disabled => "disabled",
        }
    }
}

/// An action that is not allowed in the current state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot {action} a module that is {}", from.as_str())]
pub struct LifecycleError {
    /// State the module was in.
    pub from: LifecycleState,
    /// Attempted action.
    pub action: &'static str,
}

/// What a recorded failure did to the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// The module is degraded and keeps running.
    Degraded {
        /// Failures in a row so far.
        consecutive: u32,
    },
    /// The failure limit was reached; the module is now disabled.
    AutoDisabled,
}

/// Lifecycle tracker for one module instance.
#[derive(Debug, Clone)]
pub struct Lifecycle {
    state: LifecycleState,
    detail: String,
    since: DateTime<Utc>,
    max_consecutive_failures: u32,
    consecutive_failures: u32,
    auto_disabled: bool,
    processed: u64,
    errors: u64,
    restarts: u32,
    has_started: bool,
    last_event_at: Option<DateTime<Utc>>,
    last_error_at: Option<DateTime<Utc>>,
}

impl Lifecycle {
    /// A freshly installed module. `max_consecutive_failures` of 0 is treated as 1.
    pub fn new(max_consecutive_failures: u32) -> Self {
        Lifecycle {
            state: LifecycleState::Installed,
            detail: String::new(),
            since: Utc::now(),
            max_consecutive_failures: max_consecutive_failures.max(1),
            consecutive_failures: 0,
            auto_disabled: false,
            processed: 0,
            errors: 0,
            restarts: 0,
            has_started: false,
            last_event_at: None,
            last_error_at: None,
        }
    }

    fn goto(&mut self, s: LifecycleState, detail: impl Into<String>) {
        if s != self.state {
            self.since = Utc::now();
        }
        self.state = s;
        self.detail = detail.into();
    }

    fn err(&self, action: &'static str) -> LifecycleError {
        LifecycleError { from: self.state, action }
    }

    /// Current state.
    pub fn state(&self) -> LifecycleState {
        self.state
    }

    /// Explanation of the current state (last error when degraded/failed).
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// True when the module was disabled because of repeated failures.
    pub fn auto_disabled(&self) -> bool {
        self.auto_disabled
    }

    /// Failures in a row since the last success.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// True in `Running` and `Degraded` (the module accepts work).
    pub fn is_active(&self) -> bool {
        matches!(self.state, LifecycleState::Running | LifecycleState::Degraded)
    }

    /// `Installed`/`Disabled` → `Enabled`. Idempotent for already enabled states.
    pub fn enable(&mut self) -> Result<(), LifecycleError> {
        match self.state {
            LifecycleState::Installed | LifecycleState::Disabled => {
                self.auto_disabled = false;
                self.consecutive_failures = 0;
                self.goto(LifecycleState::Enabled, "");
                Ok(())
            }
            LifecycleState::Enabled | LifecycleState::Running | LifecycleState::Degraded | LifecycleState::Failed => Ok(()),
        }
    }

    /// `Enabled`/`Failed` → `Running`. Starting from `Failed` (or starting
    /// again after a stop) counts as a restart.
    pub fn start(&mut self) -> Result<(), LifecycleError> {
        match self.state {
            LifecycleState::Enabled | LifecycleState::Failed => {
                if self.has_started {
                    self.restarts = self.restarts.saturating_add(1);
                }
                self.has_started = true;
                self.consecutive_failures = 0;
                self.goto(LifecycleState::Running, "");
                Ok(())
            }
            _ => Err(self.err("start")),
        }
    }

    /// Count an in-place restart (e.g. the sandbox re-created a crashed
    /// instance) without changing the state or the failure streak.
    pub fn note_restart(&mut self) {
        self.restarts = self.restarts.saturating_add(1);
    }

    /// `Running`/`Degraded`/`Failed` → `Enabled` (clean stop).
    pub fn stop(&mut self) -> Result<(), LifecycleError> {
        match self.state {
            LifecycleState::Running | LifecycleState::Degraded | LifecycleState::Failed => {
                self.goto(LifecycleState::Enabled, "stopped");
                Ok(())
            }
            LifecycleState::Enabled => Ok(()),
            _ => Err(self.err("stop")),
        }
    }

    /// A unit of work succeeded: resets the failure streak, `Degraded` → `Running`.
    pub fn record_success(&mut self) -> Result<(), LifecycleError> {
        if !self.is_active() {
            return Err(self.err("record success for"));
        }
        self.processed = self.processed.saturating_add(1);
        self.last_event_at = Some(Utc::now());
        self.consecutive_failures = 0;
        if self.state == LifecycleState::Degraded {
            self.goto(LifecycleState::Running, "");
        }
        Ok(())
    }

    /// A unit of work failed. Degrades the module, or disables it once the
    /// consecutive-failure limit is reached.
    pub fn record_failure(&mut self, error: &str) -> Result<FailureOutcome, LifecycleError> {
        if !self.is_active() {
            return Err(self.err("record failure for"));
        }
        self.errors = self.errors.saturating_add(1);
        self.last_error_at = Some(Utc::now());
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.max_consecutive_failures {
            self.auto_disabled = true;
            self.goto(
                LifecycleState::Disabled,
                format!("auto-disabled after {} consecutive failures; last error: {error}", self.consecutive_failures),
            );
            Ok(FailureOutcome::AutoDisabled)
        } else {
            self.goto(LifecycleState::Degraded, error);
            Ok(FailureOutcome::Degraded { consecutive: self.consecutive_failures })
        }
    }

    /// Fatal error (e.g. initialisation failed): `Enabled`/`Running`/`Degraded` → `Failed`.
    pub fn fail(&mut self, error: &str) -> Result<(), LifecycleError> {
        match self.state {
            LifecycleState::Enabled | LifecycleState::Running | LifecycleState::Degraded | LifecycleState::Failed => {
                self.errors = self.errors.saturating_add(1);
                self.last_error_at = Some(Utc::now());
                self.goto(LifecycleState::Failed, error);
                Ok(())
            }
            _ => Err(self.err("fail")),
        }
    }

    /// Any state → `Disabled` (operator action).
    pub fn disable(&mut self, reason: &str) {
        self.auto_disabled = false;
        self.goto(LifecycleState::Disabled, reason);
    }

    /// Render as [`ModuleHealth`]. For plugins `events_emitted` counts events
    /// processed successfully.
    pub fn health(&self) -> ModuleHealth {
        let (state, default_detail) = match self.state {
            LifecycleState::Installed => (HealthState::Stopped, "installed, not enabled"),
            LifecycleState::Enabled => (HealthState::Stopped, "enabled, not running"),
            LifecycleState::Running => (HealthState::Healthy, ""),
            LifecycleState::Degraded => (HealthState::Degraded, ""),
            LifecycleState::Failed => (HealthState::Failed, ""),
            LifecycleState::Disabled => (HealthState::Disabled, ""),
        };
        ModuleHealth {
            state,
            detail: if self.detail.is_empty() { default_detail.to_string() } else { self.detail.clone() },
            since: Some(self.since),
            events_emitted: self.processed,
            events_dropped: 0,
            errors: self.errors,
            restarts: self.restarts,
            last_event_at: self.last_event_at,
            last_error_at: self.last_error_at,
        }
    }
}

impl Default for Lifecycle {
    fn default() -> Self {
        Lifecycle::new(DEFAULT_MAX_CONSECUTIVE_FAILURES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path() {
        let mut l = Lifecycle::new(3);
        assert_eq!(l.health().state, HealthState::Stopped);
        assert!(l.start().is_err(), "installed modules cannot start");
        l.enable().unwrap();
        l.start().unwrap();
        assert_eq!(l.state(), LifecycleState::Running);
        l.record_success().unwrap();
        let h = l.health();
        assert_eq!(h.state, HealthState::Healthy);
        assert_eq!(h.events_emitted, 1);
        assert_eq!(h.restarts, 0);
        l.stop().unwrap();
        l.start().unwrap();
        assert_eq!(l.health().restarts, 1);
    }

    #[test]
    fn degrade_recover_and_auto_disable() {
        let mut l = Lifecycle::new(3);
        l.enable().unwrap();
        l.start().unwrap();
        assert_eq!(l.record_failure("trap").unwrap(), FailureOutcome::Degraded { consecutive: 1 });
        assert_eq!(l.health().state, HealthState::Degraded);
        assert_eq!(l.health().detail, "trap");
        l.record_success().unwrap();
        assert_eq!(l.state(), LifecycleState::Running);
        assert_eq!(l.consecutive_failures(), 0);
        l.record_failure("a").unwrap();
        l.record_failure("b").unwrap();
        assert_eq!(l.record_failure("c").unwrap(), FailureOutcome::AutoDisabled);
        assert_eq!(l.state(), LifecycleState::Disabled);
        assert!(l.auto_disabled());
        let h = l.health();
        assert_eq!(h.state, HealthState::Disabled);
        assert_eq!(h.errors, 4);
        assert!(h.detail.contains("auto-disabled after 3"), "{}", h.detail);
        assert!(l.record_success().is_err());
        assert!(l.record_failure("x").is_err());
        // operator re-enables
        l.enable().unwrap();
        assert!(!l.auto_disabled());
        l.start().unwrap();
        assert_eq!(l.health().restarts, 1);
    }

    #[test]
    fn fail_and_restart() {
        let mut l = Lifecycle::default();
        l.enable().unwrap();
        l.start().unwrap();
        l.fail("init failed").unwrap();
        assert_eq!(l.health().state, HealthState::Failed);
        l.start().unwrap();
        assert_eq!(l.health().restarts, 1);
        l.disable("operator");
        assert_eq!(l.health().state, HealthState::Disabled);
        assert!(l.fail("x").is_err());
        assert!(l.stop().is_err());
        assert!(LifecycleError { from: LifecycleState::Disabled, action: "start" }.to_string().contains("disabled"));
    }
}
