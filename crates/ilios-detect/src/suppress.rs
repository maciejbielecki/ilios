//! Alert suppression matching.
//!
//! A [`Suppression`] matches a detection when it is enabled and not expired,
//! its optional `rule_id` / `system_id` / `agent_id` equal the detection's,
//! and every entry of `conditions` holds:
//!
//! * keys starting with `detection.` are resolved against the detection
//!   (`detection.host`, `detection.severity`, `detection.context.matched.process.cmdline` ...);
//! * all other keys are event field paths (as in rules) and must all hold for
//!   **the same** event among the events linked to the detection;
//! * values are compared case-insensitively; a value containing `*` or `?`
//!   is a glob (`*` any sequence, `?` one character), otherwise it must be
//!   equal. For list-valued fields any element may match.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ilios_core::Event;
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cond::{build_regex, glob_to_regex};
use crate::detection::Detection;
use crate::field::FieldPath;

/// A suppression (mirrors the `suppressions` table).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suppression {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    /// dotted field -> exact value or glob.
    #[serde(default)]
    pub conditions: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

enum Pattern {
    Exact(String),
    Glob(Regex),
}

impl Pattern {
    fn new(v: &serde_json::Value) -> Result<Pattern, String> {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            _ => return Err("condition values must be strings, numbers or booleans".into()),
        };
        if s.len() > 4096 {
            return Err("condition value too long".into());
        }
        if s.contains(['*', '?']) {
            Ok(Pattern::Glob(build_regex(&format!(r"(?s)\A{}\z", glob_to_regex(&s)), true)?))
        } else {
            Ok(Pattern::Exact(s.to_lowercase()))
        }
    }

    fn is_match(&self, s: &str) -> bool {
        match self {
            Pattern::Exact(e) => s.to_lowercase() == *e,
            Pattern::Glob(r) => r.is_match(s),
        }
    }
}

enum Target {
    Detection(String),
    Event(FieldPath),
}

struct Compiled {
    det: Vec<(String, Pattern)>,
    ev: Vec<(FieldPath, Pattern)>,
}

impl Compiled {
    fn new(s: &Suppression) -> Result<Compiled, String> {
        let mut c = Compiled { det: Vec::new(), ev: Vec::new() };
        for (k, v) in &s.conditions {
            let p = Pattern::new(v).map_err(|e| format!("{k}: {e}"))?;
            match target(k)? {
                Target::Detection(path) => c.det.push((path, p)),
                Target::Event(f) => c.ev.push((f, p)),
            }
        }
        Ok(c)
    }
}

fn target(key: &str) -> Result<Target, String> {
    if let Some(rest) = key.strip_prefix("detection.") {
        if rest.is_empty() {
            return Err("empty detection field".into());
        }
        return Ok(Target::Detection(rest.to_string()));
    }
    FieldPath::parse(key).map(Target::Event)
}

fn json_any(v: &serde_json::Value, p: &Pattern) -> bool {
    match v {
        serde_json::Value::String(s) => p.is_match(s),
        serde_json::Value::Number(n) => p.is_match(&n.to_string()),
        serde_json::Value::Bool(b) => p.is_match(if *b { "true" } else { "false" }),
        serde_json::Value::Array(a) => a.iter().any(|x| json_any(x, p)),
        serde_json::Value::Object(_) => p.is_match(&v.to_string()),
        serde_json::Value::Null => false,
    }
}

impl Suppression {
    /// Check that all condition keys and values are valid.
    pub fn validate(&self) -> Result<(), String> {
        Compiled::new(self).map(|_| ())
    }

    /// Whether this suppression applies to `det` (with its linked `events`)
    /// at time `now`. Invalid suppressions never match.
    pub fn matches(&self, det: &Detection, events: &[Event], now: DateTime<Utc>) -> bool {
        match Compiled::new(self) {
            Ok(c) => self.matches_compiled(&c, det, events, now),
            Err(_) => false,
        }
    }

    fn matches_compiled(&self, c: &Compiled, det: &Detection, events: &[Event], now: DateTime<Utc>) -> bool {
        if !self.enabled || self.expires_at.is_some_and(|e| e <= now) {
            return false;
        }
        if self.rule_id.as_ref().is_some_and(|r| *r != det.rule_id)
            || self.system_id.is_some_and(|s| Some(s) != det.system_id)
            || self.agent_id.is_some_and(|a| Some(a) != det.agent_id)
        {
            return false;
        }
        if !c.det.is_empty() {
            let Ok(dj) = serde_json::to_value(det) else { return false };
            for (path, p) in &c.det {
                match ilios_core::event::lookup_path(&dj, path) {
                    Some(v) if json_any(v, p) => {}
                    _ => return false,
                }
            }
        }
        if c.ev.is_empty() {
            return true;
        }
        events
            .iter()
            .filter(|e| det.event_ids.is_empty() || det.event_ids.contains(&e.id))
            .any(|ev| c.ev.iter().all(|(f, p)| f.visit(ev, &mut |s| p.is_match(&s.to_text())) == Some(true)))
    }
}

/// A compiled list of suppressions.
pub struct SuppressionSet {
    items: Vec<(Suppression, Compiled)>,
}

impl SuppressionSet {
    /// Compile; invalid suppressions are returned with their position and
    /// skipped.
    pub fn new(list: Vec<Suppression>) -> (SuppressionSet, Vec<(usize, String)>) {
        let mut errors = Vec::new();
        let mut items = Vec::new();
        for (i, s) in list.into_iter().enumerate() {
            match Compiled::new(&s) {
                Ok(c) => items.push((s, c)),
                Err(e) => errors.push((i, e)),
            }
        }
        (SuppressionSet { items }, errors)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// First matching suppression, in input order.
    pub fn first_match(&self, det: &Detection, events: &[Event], now: DateTime<Utc>) -> Option<&Suppression> {
        self.items.iter().find(|(s, c)| s.matches_compiled(c, det, events, now)).map(|(s, _)| s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionSource;
    use ilios_core::{EventCategory, ProcessInfo};
    use serde_json::json;

    fn setup() -> (Detection, Vec<Event>) {
        let mut ev = Event::new("t", EventCategory::Process, "process_start").process(ProcessInfo {
            name: Some("Backup.exe".into()),
            cmdline: Some(r"C:\Tools\backup.exe --full".into()),
            ..Default::default()
        });
        ev.system_id = Some(Uuid::from_u128(1));
        ev.host = "srv1".into();
        let other = Event::new("t", EventCategory::Process, "process_start")
            .process(ProcessInfo { name: Some("cmd.exe".into()), ..Default::default() });
        let mut d = Detection::skeleton(&ev, DetectionSource::Rule);
        d.rule_id = "r1".into();
        d.event_ids.push(other.id);
        (d, vec![other, ev])
    }

    fn sup(conditions: serde_json::Value) -> Suppression {
        Suppression {
            id: None,
            name: "s".into(),
            rule_id: Some("r1".into()),
            system_id: None,
            agent_id: None,
            conditions: serde_json::from_value(conditions).unwrap(),
            expires_at: None,
            enabled: true,
        }
    }

    #[test]
    fn exact_glob_and_scopes() {
        let (d, evs) = setup();
        let now = Utc::now();
        assert!(sup(json!({})).matches(&d, &evs, now));
        assert!(sup(json!({"process.name": "backup.exe"})).matches(&d, &evs, now));
        assert!(sup(json!({"process.cmdline": "c:\\tools\\*"})).matches(&d, &evs, now));
        assert!(!sup(json!({"process.name": "backup"})).matches(&d, &evs, now));
        // Both conditions must hold on the same event.
        assert!(!sup(json!({"process.name": "cmd.exe", "process.cmdline": "*backup*"})).matches(&d, &evs, now));
        assert!(sup(json!({"detection.host": "SRV?"})).matches(&d, &evs, now));
        let mut s = sup(json!({}));
        s.rule_id = Some("other".into());
        assert!(!s.matches(&d, &evs, now));
        let mut s = sup(json!({}));
        s.system_id = Some(Uuid::from_u128(1));
        assert!(s.matches(&d, &evs, now));
        s.system_id = Some(Uuid::from_u128(2));
        assert!(!s.matches(&d, &evs, now));
    }

    #[test]
    fn expiry_disabled_and_invalid() {
        let (d, evs) = setup();
        let now = Utc::now();
        let mut s = sup(json!({}));
        s.expires_at = Some(now);
        assert!(!s.matches(&d, &evs, now));
        s.expires_at = Some(now + chrono::Duration::hours(1));
        assert!(s.matches(&d, &evs, now));
        s.enabled = false;
        assert!(!s.matches(&d, &evs, now));
        let bad = sup(json!({"process.bogus": "x"}));
        assert!(bad.validate().is_err());
        assert!(!bad.matches(&d, &evs, now));
        let (set, errs) = SuppressionSet::new(vec![bad, sup(json!({"process.name": "*.exe"}))]);
        assert_eq!(errs.len(), 1);
        assert_eq!(set.len(), 1);
        assert!(set.first_match(&d, &evs, now).is_some());
    }

    #[test]
    fn no_events_means_event_conditions_fail() {
        let (d, _) = setup();
        assert!(!sup(json!({"process.name": "backup.exe"})).matches(&d, &[], Utc::now()));
    }
}
