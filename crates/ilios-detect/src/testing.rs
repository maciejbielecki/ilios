//! Rule dry-runs and the embedded rule test harness.

use chrono::Duration;
use ilios_core::Event;
use serde::{Deserialize, Serialize};

use crate::detection::Detection;
use crate::diag::Diagnostic;
use crate::engine::{Engine, EngineConfig};
use crate::rule::{MAX_WINDOW_SECS, Rule};

/// Run one rule (even if disabled) against `events` in a fresh engine and
/// return its detections. Events are evaluated in timestamp order; pending
/// absence windows are flushed at the end, as if time had moved on.
///
/// This is what the server's "dry-run a rule against stored events" API
/// calls. Fails only when the rule does not compile (possible for rules that
/// were deserialized rather than produced by [`crate::validate`]).
pub fn test_rule(rule: &Rule, events: &[Event]) -> Result<Vec<Detection>, Vec<Diagnostic>> {
    let cfg = EngineConfig { behavior: None, threat_intel_enabled: false, ..EngineConfig::default() };
    let tolerance = Duration::seconds(cfg.limits.out_of_order_tolerance_secs as i64);
    let mut r = rule.clone();
    r.enabled = true;
    r.tests = Vec::new();
    let mut eng = Engine::new(cfg);
    if let Some(e) = eng.set_rules(vec![r]).into_iter().next() {
        return Err(e.diagnostics);
    }
    let mut out = eng.process_batch(events);
    if let Some(last) = events.iter().map(|e| e.ts).max() {
        out.extend(eng.tick(last + Duration::seconds(MAX_WINDOW_SECS as i64) + tolerance + Duration::seconds(1)));
    }
    Ok(out)
}

/// A failed embedded test case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestFailure {
    pub rule_id: String,
    pub test: String,
    pub expected: u32,
    pub actual: usize,
    /// Titles of the detections that were produced (for diagnosis).
    pub titles: Vec<String>,
}

/// Execute the `tests:` block of a rule. Each case runs in a fresh engine.
pub fn run_rule_tests(rule: &Rule) -> Result<(), Vec<TestFailure>> {
    let mut failures = Vec::new();
    for t in &rule.tests {
        let (actual, titles) = match test_rule(rule, &t.events) {
            Ok(d) => (d.len(), d.into_iter().map(|d| d.title).collect()),
            Err(diags) => (0, diags.into_iter().map(|d| format!("compile error: {d}")).collect()),
        };
        if actual != t.expect as usize {
            failures.push(TestFailure { rule_id: rule.id.clone(), test: t.name.clone(), expected: t.expect, actual, titles });
        }
    }
    if failures.is_empty() { Ok(()) } else { Err(failures) }
}
