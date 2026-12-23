//! Notification model shared by all providers.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use ilios_core::{OsFamily, Severity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What happened that caused a notification.
///
/// The string forms (`incident_created`, ...) are the values stored in
/// `notification_policies.triggers` and `notification_deliveries.trigger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    IncidentCreated,
    IncidentEscalated,
    IncidentStatusChanged,
    IncidentAiAnalyzed,
    AgentOffline,
    AgentOnline,
    RemediationPending,
    SystemHealth,
    /// A test message sent from the channel settings page. Never matched by policies.
    Test,
    /// A flood-protection digest produced by [`crate::Throttle`]. Never matched by
    /// policies; emitted by the [`crate::Dispatcher`] itself.
    ThrottleDigest,
    /// What was held back during a maintenance window. Not chosen in a policy:
    /// it goes where the held back notifications would have gone.
    MaintenanceSummary,
    /// The periodic summary. Not chosen in a policy, it has its own channels.
    Summary,
}

impl Trigger {
    /// Triggers a policy may subscribe to.
    pub const POLICY_TRIGGERS: [Trigger; 8] = [
        Trigger::IncidentCreated,
        Trigger::IncidentEscalated,
        Trigger::IncidentStatusChanged,
        Trigger::IncidentAiAnalyzed,
        Trigger::AgentOffline,
        Trigger::AgentOnline,
        Trigger::RemediationPending,
        Trigger::SystemHealth,
    ];

    /// Triggers that no policy can name.
    pub const OTHER_TRIGGERS: [Trigger; 4] = [Trigger::Test, Trigger::ThrottleDigest, Trigger::MaintenanceSummary, Trigger::Summary];

    /// Stable snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Trigger::IncidentCreated => "incident_created",
            Trigger::IncidentEscalated => "incident_escalated",
            Trigger::IncidentStatusChanged => "incident_status_changed",
            Trigger::IncidentAiAnalyzed => "incident_ai_analyzed",
            Trigger::AgentOffline => "agent_offline",
            Trigger::AgentOnline => "agent_online",
            Trigger::RemediationPending => "remediation_pending",
            Trigger::SystemHealth => "system_health",
            Trigger::Test => "test",
            Trigger::ThrottleDigest => "throttle_digest",
            Trigger::MaintenanceSummary => "maintenance_summary",
            Trigger::Summary => "summary",
        }
    }

    /// Short human-readable label used in rendered messages.
    pub const fn label(self) -> &'static str {
        match self {
            Trigger::IncidentCreated => "New incident",
            Trigger::IncidentEscalated => "Incident escalated",
            Trigger::IncidentStatusChanged => "Incident status changed",
            Trigger::IncidentAiAnalyzed => "AI analysis completed",
            Trigger::AgentOffline => "Agent offline",
            Trigger::AgentOnline => "Agent back online",
            Trigger::RemediationPending => "Remediation awaiting approval",
            Trigger::SystemHealth => "System health",
            Trigger::Test => "Test notification",
            Trigger::ThrottleDigest => "Alerts suppressed",
            Trigger::MaintenanceSummary => "Maintenance finished",
            Trigger::Summary => "Summary",
        }
    }
}

impl fmt::Display for Trigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Trigger {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Trigger::POLICY_TRIGGERS
            .iter()
            .chain(&Trigger::OTHER_TRIGGERS)
            .copied()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| format!("unknown notification trigger {s:?}"))
    }
}

/// One labelled value shown with a notification (e.g. `Rule` → `ssh-bruteforce`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub label: String,
    pub value: String,
}

impl Field {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Field { label: label.into(), value: value.into() }
    }
}

/// A rendered-agnostic notification. Providers turn it into their medium's
/// format (HTML, Block Kit, embeds, MIME, ...).
///
/// All text fields are **untrusted** (they may contain telemetry such as
/// host names or command lines) and are escaped by every provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub id: Uuid,
    pub trigger: Trigger,
    pub severity: Severity,
    /// One-line headline.
    pub title: String,
    /// Plain-text body (newlines allowed).
    #[serde(default)]
    pub body: String,
    /// Additional labelled values.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// Deep link into the ILIOS UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Human incident reference, e.g. `INC-000042`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_ref: Option<String>,
    /// System (logical group) name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<OsFamily>,
    pub ts: DateTime<Utc>,
}

impl Notification {
    /// A new notification with a fresh v7 id and the current time.
    pub fn new(trigger: Trigger, severity: Severity, title: impl Into<String>, body: impl Into<String>) -> Self {
        Notification {
            id: Uuid::now_v7(),
            trigger,
            severity,
            title: title.into(),
            body: body.into(),
            fields: Vec::new(),
            url: None,
            incident_ref: None,
            system: None,
            host: None,
            os: None,
            ts: Utc::now(),
        }
    }

    /// Builder helper: add a field.
    pub fn with_field(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push(Field::new(label, value));
        self
    }

    /// The message sent by [`crate::Channel::test`].
    pub fn test_message() -> Self {
        Notification::new(
            Trigger::Test,
            Severity::Info,
            "ILIOS test notification",
            "This is a test message from ILIOS. If you can read it, the notification channel is configured correctly.",
        )
    }

    /// Fields to display: the explicit fields followed by system/host/os.
    pub fn display_fields(&self) -> Vec<Field> {
        let mut out = self.fields.clone();
        if let Some(s) = self.system.as_deref().filter(|s| !s.is_empty()) {
            out.push(Field::new("System", s));
        }
        if let Some(h) = self.host.as_deref().filter(|s| !s.is_empty()) {
            out.push(Field::new("Host", h));
        }
        if let Some(os) = self.os {
            out.push(Field::new("OS", os.as_str()));
        }
        out
    }

    /// Headline used as subject/title: `[HIGH] INC-000042 · title`.
    pub fn subject(&self) -> String {
        let sev = self.severity.as_str().to_ascii_uppercase();
        match self.incident_ref.as_deref().filter(|s| !s.is_empty()) {
            Some(r) => format!("[{sev}] {r} · {}", self.title),
            None => format!("[{sev}] {}", self.title),
        }
    }
}

/// Result of a successful delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DeliveryReceipt {
    /// Number of attempts made (1 = first try succeeded).
    pub attempts: u32,
    /// Provider-side id of the created message, when the provider returns one
    /// (Telegram message_id, Discord message id, Slack ts, Matrix event_id, SMTP queue reply, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_message_id: Option<String>,
    /// Short human-readable confirmation (secrets redacted).
    #[serde(default)]
    pub detail: String,
    /// Who did not get the message, for a channel with several recipients.
    #[serde(default)]
    pub refusals: Refusals,
}

/// A recipient that the provider did not accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub recipient: String,
    /// Answer of the provider (secrets redacted).
    pub reply: String,
    /// Refused for now only: worth another attempt later.
    pub temporary: bool,
}

/// The recipients without the message, out of `total`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Refusals {
    pub total: usize,
    pub list: Vec<Refusal>,
}

impl Refusals {
    /// Recipients that a later attempt is for.
    pub fn open(&self) -> Vec<String> {
        self.list.iter().filter(|r| r.temporary).map(|r| r.recipient.clone()).collect()
    }

    /// Take in what became of an attempt for [`Refusals::open`]. Recipients
    /// removed from the channel meanwhile are missing there and count no longer.
    pub fn retried(&mut self, later: Refusals) {
        let asked = self.open().len();
        self.total = self.total.saturating_sub(asked.saturating_sub(later.total));
        self.list.retain(|r| !r.temporary);
        self.list.extend(later.list);
    }
}

impl std::fmt::Display for Refusals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "accepted for {} of {} recipient(s)", self.total.saturating_sub(self.list.len()), self.total)?;
        if !self.list.is_empty() {
            let list = self.list.iter().map(|r| format!("{} ({})", r.recipient, r.reply)).collect::<Vec<_>>().join(", ");
            write!(f, "; refused: {}", crate::format::truncate_chars(&list, 1000))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigger_round_trip() {
        for t in Trigger::POLICY_TRIGGERS.iter().chain(&Trigger::OTHER_TRIGGERS) {
            assert_eq!(t.as_str().parse::<Trigger>().unwrap(), *t);
            assert_eq!(serde_json::to_value(t).unwrap(), serde_json::json!(t.as_str()));
        }
        assert!("nope".parse::<Trigger>().is_err());
    }

    #[test]
    fn refusals_are_settled_one_by_one() {
        let one = |name: &str, temporary| Refusal { recipient: name.into(), reply: "no".into(), temporary };
        let mut r = Refusals { total: 5, list: vec![one("a", false), one("b", true), one("c", true), one("d", true)] };
        assert_eq!(r.open(), ["b", "c", "d"]);
        // b has it now, c does not, d is no longer a recipient
        r.retried(Refusals { total: 2, list: vec![one("c", false)] });
        assert!(r.open().is_empty());
        assert_eq!(r.to_string(), "accepted for 2 of 4 recipient(s); refused: a (no), c (no)");
    }

    #[test]
    fn subject_and_fields() {
        let mut n = Notification::new(Trigger::IncidentCreated, Severity::High, "SSH brute force", "b");
        n.incident_ref = Some("INC-000042".into());
        n.host = Some("web-1".into());
        n.os = Some(OsFamily::Linux);
        assert_eq!(n.subject(), "[HIGH] INC-000042 · SSH brute force");
        let f = n.display_fields();
        assert_eq!(f.len(), 2);
        assert_eq!(f[1], Field::new("OS", "linux"));
    }
}
