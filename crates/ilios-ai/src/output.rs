//! Strict extraction and validation of model output.
//!
//! The model must answer with one JSON object. [`extract_json_object`]
//! tolerates the usual wrapping (code fences, leading/trailing prose) but
//! rejects ambiguous answers (several different JSON objects). The task
//! parsers then validate required fields, enum values and numeric ranges.
//! Nothing is guessed: a missing or invalid field is an error.

use std::sync::LazyLock;

use ilios_core::Severity;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Compile a literal pattern. Proven invariant: all callers pass constant
/// patterns that are compiled by the unit tests of their modules.
#[allow(clippy::expect_used)]
pub(crate) fn static_re(p: &str) -> Regex {
    Regex::new(p).expect("static regex must compile")
}

static FENCE_RE: LazyLock<Regex> = LazyLock::new(|| static_re(r"(?s)```[A-Za-z0-9_-]*[ \t]*\r?\n?(.*?)```"));

/// Maximum accepted answer size.
pub const MAX_ANSWER_CHARS: usize = 400_000;

/// Extract exactly one JSON object from a model answer.
pub fn extract_json_object(text: &str) -> Result<Map<String, Value>, String> {
    if text.len() > MAX_ANSWER_CHARS {
        return Err(format!("answer longer than {MAX_ANSWER_CHARS} characters"));
    }
    let t = text.trim().trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Err("empty answer".into());
    }
    if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(t) {
        return Ok(o);
    }
    // Fenced blocks.
    let fenced: Vec<Map<String, Value>> = FENCE_RE
        .captures_iter(t)
        .filter_map(|c| c.get(1))
        .filter_map(|m| match serde_json::from_str::<Value>(m.as_str().trim()) {
            Ok(Value::Object(o)) => Some(o),
            _ => None,
        })
        .collect();
    if let Some(o) = unique(fenced)? {
        return Ok(o);
    }
    // Balanced top-level objects inside prose.
    let found: Vec<Map<String, Value>> = top_level_objects(t)
        .into_iter()
        .filter_map(|s| match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(o)) => Some(o),
            _ => None,
        })
        .collect();
    match unique(found)? {
        Some(o) => Ok(o),
        None => Err("no JSON object found in the answer".into()),
    }
}

fn unique(mut v: Vec<Map<String, Value>>) -> Result<Option<Map<String, Value>>, String> {
    v.dedup();
    match v.len() {
        0 => Ok(None),
        1 => Ok(v.pop()),
        n => Err(format!("answer contains {n} different JSON objects; exactly one is required")),
    }
}

/// Find balanced `{…}` spans at nesting level 0, string/escape aware.
fn top_level_objects(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in bytes.iter().enumerate() {
        if depth > 0 && in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' if depth > 0 => in_str = true,
            b'{' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Output types
// ---------------------------------------------------------------------------

/// Model verdict on an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    Benign,
    NeedsReview,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::TruePositive => "true_positive",
            Verdict::FalsePositive => "false_positive",
            Verdict::Benign => "benign",
            Verdict::NeedsReview => "needs_review",
        }
    }
    pub fn parse(s: &str) -> Option<Verdict> {
        match s.trim().to_ascii_lowercase().as_str() {
            "true_positive" => Some(Verdict::TruePositive),
            "false_positive" => Some(Verdict::FalsePositive),
            "benign" => Some(Verdict::Benign),
            "needs_review" => Some(Verdict::NeedsReview),
            _ => None,
        }
    }
}

/// A remediation proposal (advisory; the server applies its remediation
/// policies and approval flow). `params` may contain pseudonyms — restore
/// them with the [`crate::privacy::PseudonymMap`] before use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposedRemediation {
    pub action_type: String,
    pub params: Map<String, Value>,
    pub rationale: String,
}

/// Validated analysis output (classification, investigation, correlation,
/// risk assessment, false-positive, explanation, recommendation tasks).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisOutput {
    pub verdict: Verdict,
    pub severity: Severity,
    /// 0..=1
    pub confidence: f32,
    pub summary: String,
    pub potential_impact: String,
    pub recommended_actions: Vec<String>,
    pub reasoning: String,
    /// MITRE ATT&CK ids (`T1059`, `T1059.001`, `TA0002`).
    pub mitre: Vec<String>,
    /// 0..=1
    pub false_positive_likelihood: f32,
    pub proposed_remediations: Vec<ProposedRemediation>,
    /// Investigation / correlation: key findings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_findings: Vec<String>,
    /// Correlation: ordered attack chain steps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_chain: Vec<String>,
    /// Risk assessment: 0..=100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u8>,
    /// Remediations dropped because their action type is not allowed (or malformed).
    pub dropped_remediations: u32,
    /// Malformed MITRE ids dropped.
    pub dropped_mitre: u32,
}

/// Verifier opinion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Agreement {
    Agree,
    Disagree,
}

/// Validated verification output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationOutput {
    pub agreement: Agreement,
    pub verdict: Verdict,
    pub severity: Option<Severity>,
    pub confidence: f32,
    pub reasoning: String,
}

/// Validated report output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportOutput {
    pub title: String,
    /// Markdown body. Untrusted model text: render with raw HTML disabled.
    pub markdown: String,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

struct Fields<'a> {
    o: &'a Map<String, Value>,
    errors: Vec<String>,
}

impl<'a> Fields<'a> {
    fn new(o: &'a Map<String, Value>) -> Self {
        Fields { o, errors: Vec::new() }
    }

    fn string(&mut self, k: &str, required: bool, max: usize) -> String {
        match self.o.get(k) {
            Some(Value::String(s)) => {
                let s = s.trim();
                if required && s.is_empty() {
                    self.errors.push(format!("`{k}` must not be empty"));
                }
                if s.chars().count() > max {
                    self.errors.push(format!("`{k}` longer than {max} characters"));
                }
                s.to_string()
            }
            None | Some(Value::Null) if !required => String::new(),
            None => {
                self.errors.push(format!("missing required field `{k}`"));
                String::new()
            }
            Some(_) => {
                self.errors.push(format!("`{k}` must be a string"));
                String::new()
            }
        }
    }

    fn string_list(&mut self, k: &str, required: bool, max_items: usize, max_len: usize) -> Vec<String> {
        match self.o.get(k) {
            Some(Value::Array(a)) => {
                if a.len() > max_items {
                    self.errors.push(format!("`{k}` has more than {max_items} items"));
                }
                let mut out = Vec::new();
                for x in a {
                    match x.as_str() {
                        Some(s) if s.chars().count() <= max_len => {
                            if !s.trim().is_empty() {
                                out.push(s.trim().to_string());
                            }
                        }
                        Some(_) => self.errors.push(format!("an item of `{k}` is longer than {max_len} characters")),
                        None => self.errors.push(format!("`{k}` must be an array of strings")),
                    }
                }
                out
            }
            None | Some(Value::Null) if !required => Vec::new(),
            None => {
                self.errors.push(format!("missing required field `{k}`"));
                Vec::new()
            }
            Some(_) => {
                self.errors.push(format!("`{k}` must be an array of strings"));
                Vec::new()
            }
        }
    }

    fn unit(&mut self, k: &str, required: bool) -> f32 {
        match self.o.get(k) {
            Some(Value::Number(n)) => match n.as_f64() {
                Some(f) if (0.0..=1.0).contains(&f) => f as f32,
                _ => {
                    self.errors.push(format!("`{k}` must be a number between 0 and 1"));
                    0.0
                }
            },
            None | Some(Value::Null) if !required => 0.0,
            None => {
                self.errors.push(format!("missing required field `{k}`"));
                0.0
            }
            Some(_) => {
                self.errors.push(format!("`{k}` must be a number between 0 and 1"));
                0.0
            }
        }
    }

    fn verdict(&mut self, k: &str) -> Verdict {
        match self.o.get(k).and_then(|v| v.as_str()).map(Verdict::parse) {
            Some(Some(v)) => v,
            Some(None) => {
                self.errors.push(format!("`{k}` must be one of true_positive, false_positive, benign, needs_review"));
                Verdict::NeedsReview
            }
            None => {
                self.errors.push(format!("missing required field `{k}` (string)"));
                Verdict::NeedsReview
            }
        }
    }

    fn severity(&mut self, k: &str, required: bool) -> Option<Severity> {
        match self.o.get(k) {
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "info" => Some(Severity::Info),
                "low" => Some(Severity::Low),
                "medium" => Some(Severity::Medium),
                "high" => Some(Severity::High),
                "critical" => Some(Severity::Critical),
                _ => {
                    self.errors.push(format!("`{k}` must be one of info, low, medium, high, critical"));
                    None
                }
            },
            None | Some(Value::Null) if !required => None,
            _ => {
                self.errors.push(format!("`{k}` must be one of info, low, medium, high, critical"));
                None
            }
        }
    }

    fn finish(self) -> Result<(), String> {
        if self.errors.is_empty() { Ok(()) } else { Err(self.errors.join("; ")) }
    }
}

static MITRE_RE: LazyLock<Regex> = LazyLock::new(|| static_re(r"^(?:T[0-9]{4}(?:\.[0-9]{3})?|TA[0-9]{4})$"));

/// Which task-specific fields to require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnalysisRequirements {
    pub key_findings: bool,
    pub attack_chain: bool,
    pub risk_score: bool,
}

/// Maximum remediation proposals kept.
pub const MAX_REMEDIATIONS: usize = 10;

/// Parse and validate an analysis answer.
pub fn parse_analysis(text: &str, allowed_actions: &[String], req: AnalysisRequirements) -> Result<AnalysisOutput, String> {
    let o = extract_json_object(text)?;
    let mut f = Fields::new(&o);
    let verdict = f.verdict("verdict");
    let severity = f.severity("severity", true).unwrap_or(Severity::Info);
    let confidence = f.unit("confidence", true);
    let summary = f.string("summary", true, 4000);
    let potential_impact = f.string("potential_impact", true, 4000);
    let recommended_actions = f.string_list("recommended_actions", true, 20, 1000);
    let reasoning = f.string("reasoning", true, 12000);
    let false_positive_likelihood = f.unit("false_positive_likelihood", true);
    let mitre_raw = f.string_list("mitre", false, 30, 64);
    let key_findings = f.string_list("key_findings", req.key_findings, 30, 1000);
    let attack_chain = f.string_list("attack_chain", req.attack_chain, 30, 1000);
    let risk_score = match o.get("risk_score") {
        Some(Value::Number(n)) => match n.as_f64() {
            Some(x) if (0.0..=100.0).contains(&x) => Some(x.round() as u8),
            _ => {
                f.errors.push("`risk_score` must be a number between 0 and 100".into());
                None
            }
        },
        None | Some(Value::Null) => {
            if req.risk_score {
                f.errors.push("missing required field `risk_score`".into());
            }
            None
        }
        Some(_) => {
            f.errors.push("`risk_score` must be a number between 0 and 100".into());
            None
        }
    };
    let mut proposed = Vec::new();
    let mut dropped = 0u32;
    match o.get("proposed_remediations") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for it in items {
                let Some(obj) = it.as_object() else {
                    dropped += 1;
                    continue;
                };
                let at = obj.get("action_type").and_then(|v| v.as_str()).unwrap_or("").trim();
                if at.is_empty() || !allowed_actions.iter().any(|a| a == at) || proposed.len() >= MAX_REMEDIATIONS {
                    dropped += 1;
                    continue;
                }
                let params = match obj.get("params") {
                    Some(Value::Object(p)) => p.clone(),
                    None | Some(Value::Null) => Map::new(),
                    Some(_) => {
                        dropped += 1;
                        continue;
                    }
                };
                let rationale: String = obj.get("rationale").and_then(|v| v.as_str()).unwrap_or("").trim().chars().take(2000).collect();
                proposed.push(ProposedRemediation { action_type: at.to_string(), params, rationale });
            }
        }
        Some(_) => f.errors.push("`proposed_remediations` must be an array".into()),
    }
    f.finish()?;
    let mut mitre = Vec::new();
    let mut dropped_mitre = 0u32;
    for m in mitre_raw {
        let id = m.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
        if MITRE_RE.is_match(&id) {
            if !mitre.contains(&id) {
                mitre.push(id);
            }
        } else {
            dropped_mitre += 1;
        }
    }
    Ok(AnalysisOutput {
        verdict,
        severity,
        confidence,
        summary,
        potential_impact,
        recommended_actions,
        reasoning,
        mitre,
        false_positive_likelihood,
        proposed_remediations: proposed,
        key_findings,
        attack_chain,
        risk_score,
        dropped_remediations: dropped,
        dropped_mitre,
    })
}

/// Parse and validate a verification answer.
pub fn parse_verification(text: &str) -> Result<VerificationOutput, String> {
    let o = extract_json_object(text)?;
    let mut f = Fields::new(&o);
    let agreement = match o.get("agreement").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) if s == "agree" => Agreement::Agree,
        Some(s) if s == "disagree" => Agreement::Disagree,
        _ => {
            f.errors.push("`agreement` must be \"agree\" or \"disagree\"".into());
            Agreement::Disagree
        }
    };
    let verdict = f.verdict("verdict");
    let severity = f.severity("severity", false);
    let confidence = f.unit("confidence", true);
    let reasoning = f.string("reasoning", true, 12000);
    f.finish()?;
    Ok(VerificationOutput { agreement, verdict, severity, confidence, reasoning })
}

/// Parse and validate a report answer.
pub fn parse_report(text: &str) -> Result<ReportOutput, String> {
    let o = extract_json_object(text)?;
    let mut f = Fields::new(&o);
    let title = f.string("title", true, 300);
    let markdown = f.string("markdown", true, 200_000);
    f.finish()?;
    Ok(ReportOutput { title, markdown })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_plain_fenced_and_prose() {
        assert!(extract_json_object(r#"{"a":1}"#).is_ok());
        assert!(extract_json_object("```json\n{\"a\":1}\n```").is_ok());
        assert!(extract_json_object("Here you go:\n{\"a\": {\"b\": \"}\"}}\nThanks!").is_ok());
        assert!(extract_json_object("no json here").is_err());
        assert!(extract_json_object(r#"{"a":1} and also {"b":2}"#).is_err());
        // duplicate identical objects are not ambiguous
        assert!(extract_json_object("```json\n{\"a\":1}\n```\n{\"a\":1}").is_ok());
        assert!(MITRE_RE.is_match("T1059.001"));
    }
}
