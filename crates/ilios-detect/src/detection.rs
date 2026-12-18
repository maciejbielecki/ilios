//! Detection output.

use chrono::{DateTime, Utc};
use ilios_core::{Event, Severity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What produced a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    Rule,
    Behavior,
    ThreatIntel,
}

impl DetectionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionSource::Rule => "rule",
            DetectionSource::Behavior => "behavior",
            DetectionSource::ThreatIntel => "threat_intel",
        }
    }
}

/// One hit of a rule, behavioural analyzer or threat-intelligence indicator.
///
/// `group_key` is the incident deduplication fingerprint: it is stable for
/// "the same ongoing thing" (by default rule id + system + host + the rule's
/// `group_by` values, plus the threshold/sequence correlation values), so
/// repeated hits attach to one live incident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// Deterministic id (derived from rule, group key and triggering event).
    pub id: Uuid,
    /// Timestamp of the triggering event (event time, not wall clock).
    pub ts: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub source: DetectionSource,
    pub severity: Severity,
    /// 0..1
    pub confidence: f32,
    /// Incident category, e.g. `credential_access`.
    pub category: String,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    #[serde(default)]
    pub host: String,
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub potential_impact: String,
    #[serde(default)]
    pub recommended_response: String,
    pub group_key: String,
    /// Events that contributed (bounded; the triggering event is last).
    #[serde(default)]
    pub event_ids: Vec<Uuid>,
    /// Matched values, counters, thresholds, indicator data ... (JSON object).
    #[serde(default)]
    pub context: serde_json::Value,
}

impl Detection {
    /// Base detection carrying the identity fields of `ev`.
    pub(crate) fn skeleton(ev: &Event, source: DetectionSource) -> Detection {
        Detection {
            id: Uuid::nil(),
            ts: ev.ts,
            rule_id: String::new(),
            rule_name: String::new(),
            source,
            severity: Severity::Info,
            confidence: 0.5,
            category: String::new(),
            mitre: Vec::new(),
            tags: Vec::new(),
            system_id: ev.system_id,
            agent_id: ev.agent_id,
            host: ev.host.clone(),
            title: String::new(),
            summary: String::new(),
            potential_impact: String::new(),
            recommended_response: String::new(),
            group_key: String::new(),
            event_ids: vec![ev.id],
            context: serde_json::Value::Object(serde_json::Map::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::EventCategory;

    #[test]
    fn serde_shape() {
        let ev = Event::new("t", EventCategory::Log, "x");
        let mut d = Detection::skeleton(&ev, DetectionSource::ThreatIntel);
        d.rule_id = "r".into();
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["source"], "threat_intel");
        assert_eq!(j["severity"], "info");
        let back: Detection = serde_json::from_value(j).unwrap();
        assert_eq!(back, d);
    }
}
