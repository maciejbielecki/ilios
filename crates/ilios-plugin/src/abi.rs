//! Plugin ABI v1: the JSON documents exchanged with the guest and their
//! strict validation.
//!
//! Guest exports (all integers are wasm `i32`/`i64`):
//!
//! | export | signature | purpose |
//! |--------|-----------|---------|
//! | `memory` | memory | the guest's linear memory |
//! | `ilios_abi_version` | `() -> i32` | must return `1` |
//! | `ilios_alloc` | `(len) -> ptr` | allocate `len` bytes for host input; `0` = failure |
//! | `ilios_dealloc` | `(ptr, len)` | free a block returned by `ilios_alloc` or as output |
//! | `ilios_init` | `(ptr, len) -> i64` | settings JSON in, [`InitResult`] out |
//! | `ilios_on_event` | `(ptr, len) -> i64` | one `ilios_core::Event` JSON in, [`PluginOutput`] out |
//! | `ilios_health` (optional) | `() -> i64` | [`GuestHealth`] out |
//!
//! Results are packed as `(ptr << 32) | len`. The host frees both the input
//! block (after the call returns) and the output block (after copying it) with
//! `ilios_dealloc`. The only import is `ilios.log(level, ptr, len)`.

use std::collections::BTreeMap;

use ilios_core::Severity;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::PluginKind;

/// Maximum detections per event.
pub const MAX_DETECTIONS: usize = 32;
/// Maximum `rule_id` length.
pub const MAX_RULE_ID_LEN: usize = 128;
/// Maximum `title` length.
pub const MAX_TITLE_LEN: usize = 256;
/// Maximum `summary` length.
pub const MAX_SUMMARY_LEN: usize = 4096;
/// Maximum `group_key` length.
pub const MAX_GROUP_KEY_LEN: usize = 256;
/// Maximum serialized size of a detection `context`.
pub const MAX_CONTEXT_BYTES: usize = 16 * 1024;
/// Maximum number of enrichment tags.
pub const MAX_TAGS: usize = 32;
/// Maximum tag length.
pub const MAX_TAG_LEN: usize = 64;
/// Maximum number of enrichment fields.
pub const MAX_FIELDS: usize = 32;
/// Maximum enrichment field name length.
pub const MAX_FIELD_NAME_LEN: usize = 64;
/// Maximum serialized size of all enrichment fields.
pub const MAX_FIELDS_BYTES: usize = 32 * 1024;
/// Maximum length of an error/detail string returned by the guest.
pub const MAX_DETAIL_LEN: usize = 1024;

/// One detection raised by a plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDetection {
    /// Plugin-local rule id, `[A-Za-z0-9._:-]{1,128}`.
    pub rule_id: String,
    /// Short title, 1..=256 characters, no control characters.
    pub title: String,
    /// One of `info`, `low`, `medium`, `high`, `critical`.
    pub severity: Severity,
    /// 0.0 ..= 1.0.
    pub confidence: f64,
    /// Explanation, at most 4096 bytes.
    pub summary: String,
    /// Optional correlation key used to group detections into incidents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    /// Optional JSON object with supporting facts (≤ 16 KiB serialized).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
}

/// Enrichment of the input event.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrichment {
    /// Tags to add to `event.tags`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Fields to merge into `event.fields`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

impl Enrichment {
    /// True when nothing is added.
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.fields.is_empty()
    }
}

/// Validated result of `ilios_on_event`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginOutput {
    /// Detections (detection plugins only).
    #[serde(default)]
    pub detections: Vec<PluginDetection>,
    /// Enrichment (enrichment plugins only).
    #[serde(default)]
    pub enrich: Enrichment,
}

/// Result of `ilios_init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitResult {
    /// Whether initialisation succeeded.
    pub ok: bool,
    /// Error message when `ok` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Guest-reported health state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestHealthState {
    /// Working normally.
    Healthy,
    /// Working with reduced functionality.
    Degraded,
}

/// Result of the optional `ilios_health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestHealth {
    /// State.
    pub state: GuestHealthState,
    /// Explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn has_control(s: &str, allow_newlines: bool) -> bool {
    s.chars().any(|c| c.is_control() && !(allow_newlines && matches!(c, '\n' | '\t')))
}

fn ident_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

fn json_len(v: &impl Serialize) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX)
}

/// Parse and validate `ilios_on_event` output for a plugin of `kind`.
pub fn parse_output(bytes: &[u8], kind: PluginKind) -> Result<PluginOutput, String> {
    let out: PluginOutput = serde_json::from_slice(bytes).map_err(|e| format!("output is not valid ABI JSON: {e}"))?;
    validate_output(&out, kind)?;
    Ok(out)
}

/// Validate a [`PluginOutput`] (see the limits in this module).
pub fn validate_output(out: &PluginOutput, kind: PluginKind) -> Result<(), String> {
    if out.detections.len() > MAX_DETECTIONS {
        return Err(format!("{} detections returned, limit is {MAX_DETECTIONS}", out.detections.len()));
    }
    if kind == PluginKind::Enrichment && !out.detections.is_empty() {
        return Err("enrichment plugins may not return detections".into());
    }
    if kind == PluginKind::Detection && !out.enrich.is_empty() {
        return Err("detection plugins may not return enrichment".into());
    }
    for (i, d) in out.detections.iter().enumerate() {
        let p = |m: String| format!("detections[{i}]: {m}");
        if !ident_ok(&d.rule_id, MAX_RULE_ID_LEN) {
            return Err(p(format!("rule_id must match [A-Za-z0-9._:-]{{1,{MAX_RULE_ID_LEN}}}")));
        }
        if d.title.trim().is_empty() || d.title.chars().count() > MAX_TITLE_LEN || has_control(&d.title, false) {
            return Err(p(format!("title must be 1..={MAX_TITLE_LEN} characters without control characters")));
        }
        if !d.confidence.is_finite() || !(0.0..=1.0).contains(&d.confidence) {
            return Err(p(format!("confidence {} is outside 0.0..=1.0", d.confidence)));
        }
        if d.summary.len() > MAX_SUMMARY_LEN || has_control(&d.summary, true) {
            return Err(p(format!("summary must be at most {MAX_SUMMARY_LEN} bytes without control characters")));
        }
        if let Some(g) = &d.group_key
            && (g.is_empty() || g.len() > MAX_GROUP_KEY_LEN || has_control(g, false))
        {
            return Err(p(format!("group_key must be 1..={MAX_GROUP_KEY_LEN} bytes without control characters")));
        }
        if let Some(c) = &d.context {
            if !c.is_object() {
                return Err(p("context must be a JSON object".into()));
            }
            if json_len(c) > MAX_CONTEXT_BYTES {
                return Err(p(format!("context exceeds {MAX_CONTEXT_BYTES} bytes")));
            }
        }
    }
    if out.enrich.tags.len() > MAX_TAGS {
        return Err(format!("{} tags returned, limit is {MAX_TAGS}", out.enrich.tags.len()));
    }
    if let Some(t) = out.enrich.tags.iter().find(|t| !ident_ok(t, MAX_TAG_LEN)) {
        return Err(format!("tag {t:?} must match [A-Za-z0-9._:-]{{1,{MAX_TAG_LEN}}}"));
    }
    if out.enrich.fields.len() > MAX_FIELDS {
        return Err(format!("{} fields returned, limit is {MAX_FIELDS}", out.enrich.fields.len()));
    }
    if let Some(k) = out.enrich.fields.keys().find(|k| !ident_ok(k, MAX_FIELD_NAME_LEN) || k.contains(':')) {
        return Err(format!("field name {k:?} must match [A-Za-z0-9._-]{{1,{MAX_FIELD_NAME_LEN}}}"));
    }
    if json_len(&out.enrich.fields) > MAX_FIELDS_BYTES {
        return Err(format!("enrichment fields exceed {MAX_FIELDS_BYTES} bytes"));
    }
    Ok(())
}

/// Parse `ilios_init` output.
pub fn parse_init_result(bytes: &[u8]) -> Result<InitResult, String> {
    let r: InitResult = serde_json::from_slice(bytes).map_err(|e| format!("init result is not valid ABI JSON: {e}"))?;
    if r.error.as_ref().is_some_and(|e| e.len() > MAX_DETAIL_LEN) {
        return Err(format!("init error message exceeds {MAX_DETAIL_LEN} bytes"));
    }
    Ok(r)
}

/// Parse `ilios_health` output.
pub fn parse_health(bytes: &[u8]) -> Result<GuestHealth, String> {
    let h: GuestHealth = serde_json::from_slice(bytes).map_err(|e| format!("health result is not valid ABI JSON: {e}"))?;
    if h.detail.as_ref().is_some_and(|d| d.len() > MAX_DETAIL_LEN || has_control(d, false)) {
        return Err(format!("health detail must be at most {MAX_DETAIL_LEN} bytes without control characters"));
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn det() -> Value {
        json!({"rule_id": "r.1", "title": "T", "severity": "high", "confidence": 0.5, "summary": "s"})
    }

    fn parse(v: Value, kind: PluginKind) -> Result<PluginOutput, String> {
        parse_output(&serde_json::to_vec(&v).unwrap(), kind)
    }

    #[test]
    fn accepts_valid_outputs() {
        let o = parse(json!({"detections": [det()]}), PluginKind::Detection).unwrap();
        assert_eq!(o.detections[0].severity, Severity::High);
        assert!(parse(json!({}), PluginKind::Detection).unwrap().detections.is_empty());
        let e = parse(json!({"enrich": {"tags": ["geo"], "fields": {"geo.country": "DE"}}}), PluginKind::Enrichment).unwrap();
        assert_eq!(e.enrich.tags, vec!["geo"]);
    }

    #[test]
    fn rejects_invalid_outputs() {
        let mut bad: Vec<Value> = Vec::new();
        for (k, v) in [
            ("severity", json!("catastrophic")),
            ("severity", json!("HIGH")),
            ("confidence", json!(1.5)),
            ("confidence", json!(-0.1)),
            ("rule_id", json!("")),
            ("rule_id", json!("has space")),
            ("title", json!("x".repeat(MAX_TITLE_LEN + 1))),
            ("title", json!("a\u{1b}[31m")),
            ("summary", json!("s".repeat(MAX_SUMMARY_LEN + 1))),
            ("context", json!([1, 2])),
            ("context", json!({"big": "x".repeat(MAX_CONTEXT_BYTES)})),
            ("group_key", json!("")),
            ("unexpected", json!(1)),
        ] {
            let mut d = det();
            d[k] = v;
            bad.push(json!({"detections": [d]}));
        }
        bad.push(json!({"detections": vec![det(); MAX_DETECTIONS + 1]}));
        bad.push(json!({"detections": [det()], "extra": true}));
        bad.push(json!({"detections": [{"rule_id": "r"}]}));
        bad.push(json!({"enrich": {"tags": ["x"]}}));
        bad.push(json!("not an object"));
        for b in bad {
            assert!(parse(b.clone(), PluginKind::Detection).is_err(), "{b}");
        }
        assert!(parse(json!({"detections": [det()]}), PluginKind::Enrichment).is_err());
        assert!(parse(json!({"enrich": {"tags": ["bad tag"]}}), PluginKind::Enrichment).is_err());
        assert!(parse(json!({"enrich": {"fields": {"a:b": 1}}}), PluginKind::Enrichment).is_err());
        assert!(parse_output(b"{not json", PluginKind::Detection).is_err());
    }

    #[test]
    fn init_and_health() {
        assert!(parse_init_result(br#"{"ok":true}"#).unwrap().ok);
        assert_eq!(parse_init_result(br#"{"ok":false,"error":"bad"}"#).unwrap().error.as_deref(), Some("bad"));
        assert!(parse_init_result(br#"{"ok":true,"x":1}"#).is_err());
        assert_eq!(parse_health(br#"{"state":"degraded","detail":"d"}"#).unwrap().state, GuestHealthState::Degraded);
        assert!(parse_health(br#"{"state":"failed"}"#).is_err());
    }
}
