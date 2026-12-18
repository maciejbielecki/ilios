//! Module manifests of the server-side detection modules.

use ilios_core::{ModuleKind, ModuleManifest};
use serde_json::json;

use crate::behavior::BehaviorConfig;
use crate::engine::EngineLimits;

fn severity_schema() -> serde_json::Value {
    json!({"type": "string", "enum": ["info", "low", "medium", "high", "critical"]})
}

fn novelty_schema(title: &str) -> serde_json::Value {
    json!({
        "type": "object",
        "title": title,
        "properties": {
            "enabled": {"type": "boolean"},
            "severity": severity_schema(),
            "confidence": {"type": "number", "minimum": 0, "maximum": 1}
        },
        "additionalProperties": false
    })
}

/// Manifests for `detect.rules`, `detect.behavior`, `detect.threat_intel`
/// and `detect.vuln`, with configuration JSON Schemas and defaults.
pub fn detection_modules() -> Vec<ModuleManifest> {
    let version = env!("CARGO_PKG_VERSION");
    let limits = EngineLimits::default();

    let mut rules = ModuleManifest::new(
        "detect.rules",
        "Detection rules",
        version,
        ModuleKind::Detection,
        "Deterministic YAML detection rules: stateless matches, thresholds, ordered sequences and absence checks.",
    );
    rules.config_schema = json!({
        "type": "object",
        "properties": {
            "max_groups_per_rule": {"type": "integer", "minimum": 100, "maximum": 1000000,
                "description": "Live threshold groups / sequence runs / pending absences per rule (LRU-evicted beyond)."},
            "max_events_per_group": {"type": "integer", "minimum": 10, "maximum": 100000},
            "max_event_ids_per_detection": {"type": "integer", "minimum": 1, "maximum": 1000},
            "out_of_order_tolerance_secs": {"type": "integer", "minimum": 0, "maximum": 86400},
            "disabled_builtin_rules": {"type": "array", "items": {"type": "string"},
                "description": "Ids of built-in rules to disable."}
        },
        "additionalProperties": false
    });
    rules.default_settings = json!({
        "max_groups_per_rule": limits.max_groups_per_rule,
        "max_events_per_group": limits.max_events_per_group,
        "max_event_ids_per_detection": limits.max_event_ids_per_detection,
        "out_of_order_tolerance_secs": limits.out_of_order_tolerance_secs,
        "disabled_builtin_rules": []
    });
    rules.enabled_by_default = true;
    rules.capabilities = vec![
        "detect.match".into(),
        "detect.threshold".into(),
        "detect.sequence".into(),
        "detect.absence".into(),
        "detect.builtin_rules".into(),
    ];
    rules.docs = "Rules are written in YAML (see the rule language reference). Every rule carries a severity, \
        incident category, MITRE ATT&CK mapping, response guidance and embedded test cases. Detections are \
        grouped into incidents by `group_key`."
        .into();

    let b = BehaviorConfig::default();
    let mut behavior = ModuleManifest::new(
        "detect.behavior",
        "Behavioural analysis",
        version,
        ModuleKind::Detection,
        "Per-entity baselines: first-seen processes, new login sources, new listening ports, new outbound \
         destinations, unusual login hours and event-volume spikes.",
    );
    behavior.config_schema = json!({
        "type": "object",
        "properties": {
            "learning_period_secs": {"type": "integer", "minimum": 0, "maximum": 7776000},
            "max_entities": {"type": "integer", "minimum": 100, "maximum": 10000000},
            "max_values_per_entity": {"type": "integer", "minimum": 10, "maximum": 1000000},
            "first_seen_process": novelty_schema("First-seen process"),
            "new_login_source": novelty_schema("New login source"),
            "new_listening_port": novelty_schema("New listening port"),
            "new_outbound_destination": {
                "type": "object",
                "properties": {
                    "enabled": {"type": "boolean"},
                    "severity": severity_schema(),
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "track_remote": {"type": "boolean"}
                },
                "additionalProperties": false
            },
            "unusual_login_hours": {
                "type": "object",
                "properties": {
                    "enabled": {"type": "boolean"},
                    "severity": severity_schema(),
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "min_logins": {"type": "integer", "minimum": 1},
                    "utc_offset_minutes": {"type": "integer", "minimum": -1440, "maximum": 1440},
                    "rare_share": {"type": "number", "minimum": 0, "maximum": 1}
                },
                "additionalProperties": false
            },
            "volume_spike": {
                "type": "object",
                "properties": {
                    "enabled": {"type": "boolean"},
                    "severity": severity_schema(),
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "bucket_secs": {"type": "integer", "minimum": 10, "maximum": 86400},
                    "alpha": {"type": "number", "exclusiveMinimum": 0, "maximum": 1},
                    "sigma": {"type": "number", "minimum": 0},
                    "min_count": {"type": "integer", "minimum": 1},
                    "min_buckets": {"type": "integer", "minimum": 1}
                },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    });
    behavior.default_settings = serde_json::to_value(&b).unwrap_or_else(|_| json!({}));
    behavior.enabled_by_default = true;
    behavior.capabilities = vec![
        "behavior.first_seen_process".into(),
        "behavior.new_login_source".into(),
        "behavior.new_listening_port".into(),
        "behavior.new_outbound_destination".into(),
        "behavior.unusual_login_hours".into(),
        "behavior.volume_spike".into(),
    ];
    behavior.docs = "Alerts only after a per-entity learning period. Detections have low confidence by design and \
        are meant to be correlated with rule detections. Learned state is exported and persisted by the server."
        .into();

    let mut ti = ModuleManifest::new(
        "detect.threat_intel",
        "Threat intelligence matching",
        version,
        ModuleKind::Detection,
        "Matches events against indicators: IP, CIDR, domain (with subdomains), URL, SHA-256, process name, \
         file-path glob.",
    );
    ti.config_schema = json!({
        "type": "object",
        "properties": {
            "enabled_kinds": {"type": "array",
                "items": {"type": "string", "enum": ["ip", "cidr", "domain", "url", "sha256", "process_name", "file_path"]}}
        },
        "additionalProperties": false
    });
    ti.default_settings = json!({"enabled_kinds": ["ip", "cidr", "domain", "url", "sha256", "process_name", "file_path"]});
    ti.enabled_by_default = true;
    ti.capabilities = vec!["threat_intel.match".into()];
    ti.docs = "Indicators are managed in the threat-indicator list or imported from feeds. Matching fields: \
        network src/dst IPs, DNS queries/answers, destination hosts, URLs in command lines and `fields.url`, \
        process/file SHA-256, process names, file/executable/service paths."
        .into();

    let mut vuln = ModuleManifest::new(
        "detect.vuln",
        "Vulnerability matching",
        version,
        ModuleKind::Detection,
        "Matches software inventory against imported OSV advisories (Debian/Ubuntu, RPM-family and SemVer \
         ordering, CVSS v3/v2 severity).",
    );
    vuln.config_schema = json!({
        "type": "object",
        "properties": {
            "min_severity": severity_schema(),
            "match_without_ecosystem": {"type": "boolean",
                "description": "Match packages that report no ecosystem/source by name only."}
        },
        "additionalProperties": false
    });
    vuln.default_settings = json!({"min_severity": "low", "match_without_ecosystem": true});
    vuln.enabled_by_default = true;
    vuln.capabilities = vec!["vuln.osv".into(), "vuln.match".into()];
    vuln.docs = "Advisories are imported offline from OSV JSON. GIT ranges and CVSS v4 scoring are not supported.".into();

    vec![rules, behavior, ti, vuln]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_are_valid() {
        let m = detection_modules();
        assert_eq!(m.len(), 4);
        for x in &m {
            x.validate().unwrap_or_else(|e| panic!("{e}"));
            assert!(x.default_settings.is_object());
        }
        let ids: Vec<&str> = m.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["detect.rules", "detect.behavior", "detect.threat_intel", "detect.vuln"]);
        // Defaults of the behaviour module use exactly the schema's properties.
        let props = m[1].config_schema["properties"].as_object().unwrap();
        for k in m[1].default_settings.as_object().unwrap().keys() {
            assert!(props.contains_key(k), "{k}");
        }
    }
}
