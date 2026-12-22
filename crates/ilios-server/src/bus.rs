//! Domain event bus (ARCHITECTURE.md §6): the only coupling between
//! ingestion, the incident pipeline, AI, notifications and the WebSocket hub.
//!
//! Publishing never blocks and never fails: when nobody listens the event is
//! dropped; slow subscribers observe `RecvError::Lagged` and must re-sync
//! through the database. What must not get lost does not depend on it: the
//! notifier has its own unbounded [`Bus::tap`] for events published with
//! [`Bus::publish`], and code that stores the notification intent itself uses
//! [`Bus::publish_stored`].

use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use ilios_core::{Permission, Severity};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

/// What changed on an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentChange {
    StatusChanged,
    Escalated,
    DetectionAdded,
    Assigned,
    Commented,
    Edited,
}

/// A domain happening. Variant names are part of the WebSocket contract
/// (`type` = snake_case variant name).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum DomainEvent {
    EventsIngested { system_id: Uuid, agent_id: Uuid, count: u32, max_severity: Severity },
    AgentOnline { agent_id: Uuid },
    AgentOffline { agent_id: Uuid },
    AgentEnrolled { agent_id: Uuid },
    AgentUpdated { agent_id: Uuid },
    IncidentCreated { incident_id: Uuid },
    IncidentUpdated { incident_id: Uuid, change: IncidentChange },
    AiAnalysisCompleted { incident_id: Uuid, analysis_id: Uuid },
    RemediationProposed { remediation_id: Uuid, incident_id: Option<Uuid> },
    RemediationDecided { remediation_id: Uuid },
    NotificationDelivery { delivery_id: Uuid },
}

impl DomainEvent {
    /// The snake_case name used as WebSocket frame `type`.
    pub fn type_name(&self) -> &'static str {
        match self {
            DomainEvent::EventsIngested { .. } => "events_ingested",
            DomainEvent::AgentOnline { .. } => "agent_online",
            DomainEvent::AgentOffline { .. } => "agent_offline",
            DomainEvent::AgentEnrolled { .. } => "agent_enrolled",
            DomainEvent::AgentUpdated { .. } => "agent_updated",
            DomainEvent::IncidentCreated { .. } => "incident_created",
            DomainEvent::IncidentUpdated { .. } => "incident_updated",
            DomainEvent::AiAnalysisCompleted { .. } => "ai_analysis_completed",
            DomainEvent::RemediationProposed { .. } => "remediation_proposed",
            DomainEvent::RemediationDecided { .. } => "remediation_decided",
            DomainEvent::NotificationDelivery { .. } => "notification_delivery",
        }
    }

    /// Permission a WebSocket client needs to receive this event.
    pub fn required_permission(&self) -> Permission {
        match self {
            DomainEvent::EventsIngested { .. } => Permission::EventsRead,
            DomainEvent::AgentOnline { .. }
            | DomainEvent::AgentOffline { .. }
            | DomainEvent::AgentEnrolled { .. }
            | DomainEvent::AgentUpdated { .. } => Permission::AgentsRead,
            DomainEvent::IncidentCreated { .. } | DomainEvent::IncidentUpdated { .. } => Permission::IncidentsRead,
            DomainEvent::AiAnalysisCompleted { .. } => Permission::AiRead,
            DomainEvent::RemediationProposed { .. } | DomainEvent::RemediationDecided { .. } => Permission::RemediationRead,
            DomainEvent::NotificationDelivery { .. } => Permission::IntegrationsRead,
        }
    }

    /// WebSocket frame `{"type", "ts", "data"}`.
    pub fn to_frame(&self, ts: DateTime<Utc>) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({ "type": self.type_name() }));
        if let Some(o) = v.as_object_mut() {
            o.insert("ts".into(), serde_json::Value::String(ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)));
            o.entry("data").or_insert_with(|| serde_json::json!({}));
        }
        v
    }
}

type Tap = (mpsc::UnboundedSender<DomainEvent>, fn(&DomainEvent) -> bool);

/// Broadcast bus handle (cheap to clone).
#[derive(Clone, Debug)]
pub struct Bus {
    tx: broadcast::Sender<DomainEvent>,
    tap: Arc<OnceLock<Tap>>,
}

impl Bus {
    /// `capacity` = events buffered per subscriber before it lags.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Bus { tx, tap: Arc::default() }
    }

    /// Publish (fire and forget).
    pub fn publish(&self, ev: DomainEvent) {
        if let Some((tap, wanted)) = self.tap.get()
            && wanted(&ev)
        {
            let _ = tap.send(ev.clone());
        }
        self.publish_stored(ev);
    }

    /// Publish an event whose notification intent is already in
    /// `notification_outbox` (or which has none).
    pub fn publish_stored(&self, ev: DomainEvent) {
        tracing::trace!(event = ev.type_name(), "bus publish");
        let _ = self.tx.send(ev);
    }

    /// Receive every event of [`Bus::publish`] that `wanted` accepts, however
    /// slow the receiver is. There is one tap (the notifier's); `None` when it
    /// is taken.
    pub fn tap(&self, wanted: fn(&DomainEvent) -> bool) -> Option<mpsc::UnboundedReceiver<DomainEvent>> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.tap.set((tx, wanted)).ok().map(|()| rx)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        self.tx.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_shape() {
        let id = Uuid::nil();
        let ev = DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Escalated };
        let f = ev.to_frame(Utc::now());
        assert_eq!(f["type"], "incident_updated");
        assert_eq!(f["data"]["change"], "escalated");
        assert!(f["ts"].is_string());
        let f = DomainEvent::EventsIngested { system_id: id, agent_id: id, count: 3, max_severity: Severity::High }.to_frame(Utc::now());
        assert_eq!(f["type"], ev_type(&f));
        assert_eq!(f["data"]["max_severity"], "high");
    }

    fn ev_type(f: &serde_json::Value) -> String {
        f["type"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn publish_subscribe() {
        let bus = Bus::new(16);
        let mut rx = bus.subscribe();
        bus.publish(DomainEvent::AgentOnline { agent_id: Uuid::nil() });
        assert_eq!(rx.recv().await.unwrap().type_name(), "agent_online");
    }

    #[tokio::test]
    async fn the_tap_never_lags() {
        let bus = Bus::new(16);
        let mut tap = bus.tap(|e| matches!(e, DomainEvent::AgentOnline { .. })).unwrap();
        assert!(bus.tap(|_| true).is_none(), "only one");
        let ev = DomainEvent::AgentOnline { agent_id: Uuid::nil() };
        for _ in 0..1000 {
            bus.publish(ev.clone());
        }
        bus.publish_stored(ev);
        bus.publish(DomainEvent::AgentOffline { agent_id: Uuid::nil() });
        let mut n = 0;
        while tap.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 1000);
    }
}
