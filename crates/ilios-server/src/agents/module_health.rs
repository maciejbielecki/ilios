//! How one agent's report of a module reads for an administrator, and the
//! per-module counts of that over many agents (`GET /module-catalog`,
//! `health_summary`).
//!
//! This is the server-side copy of the rule the web UI applies to the reports
//! of the agents in view (`capabilityImpact` and `reportFindings` in
//! `web/src/pages/modules/ModulesPage.tsx`). The UI loads every agent's report
//! only for small fleets; above that it shows these counts, so both must give
//! the same verdict for the same report. Change the rule in both places; the
//! test cases below are the ones the UI tests use.
//!
//! One principle: a report **needs attention** when the module's main source
//! is completely unavailable on the host for a reason an administrator can fix
//! (access denied to a whole log, a disabled channel, a missing policy or
//! service) or the module itself is degraded or failed; it is **limited** when
//! the module still delivers its main data with partial coverage (some paths
//! or processes unreadable, polling, a platform that lacks a feature, a setting
//! switched off on purpose).

use std::sync::LazyLock;

use ilios_core::{Capability, CapabilityStatus, HealthState, ModuleReport};
use regex::Regex;
use serde::Serialize;

/// What a capability's status means on its host; `None`: nothing to say
/// (`supported`, and `not_implemented`, which is a documented gap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Impact {
    /// Cannot do its job here for a reason an administrator can fix.
    Problem,
    /// Works with partial coverage, or is unavailable by design.
    Limit,
}

/// The verdict for one agent's report of one module. Every report has
/// exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportClass {
    /// The module is switched off on this agent.
    Off,
    /// At least one problem (see [`Impact::Problem`]).
    NeedsAttention,
    /// No capability works and nothing is wrong: the platform lacks it.
    NotAvailable,
    /// Works, with at least one limit and no problem.
    Limited,
    /// Works with nothing to report.
    Working,
}

/// Number of agents per [`ReportClass`]; the classes add up to `agents`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct HealthCounts {
    /// Agents that report the module.
    pub agents: i64,
    pub off: i64,
    pub working: i64,
    pub limited: i64,
    pub needs_attention: i64,
    pub not_available: i64,
}

impl HealthCounts {
    pub fn add(&mut self, class: ReportClass) {
        self.agents += 1;
        match class {
            ReportClass::Off => self.off += 1,
            ReportClass::NeedsAttention => self.needs_attention += 1,
            ReportClass::NotAvailable => self.not_available += 1,
            ReportClass::Limited => self.limited += 1,
            ReportClass::Working => self.working += 1,
        }
    }
}

// ASCII-only classes and case folding (`-u`), like the UI's regular expressions.
fn re(pattern: &str) -> Regex {
    Regex::new(&format!("(?i-u){pattern}")).expect("static pattern")
}

/// An explicit denial or missing privilege in the text.
static DENIAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"privilege|permission|denied|access is|unreadable|not readable|administrator|elevat|\broot\b|sudo|odmowa"));
/// The platform lacks it, it is switched off on purpose, nothing is configured, or it is optional.
static BY_DESIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"\bhas no\b|does not have|not supported|not available on|no such|by design|disabled by (?:settings|configuration)",
        r"|\bpolling\b|fall(?:s|ing)? ?back|reduced fidelity|only file attributes|no exec bit|\boptional\b|not implemented",
        r"|no [\w ]*configured|none of the configured|no file matches|no check of this type|no network interfaces",
        r"|no mounted disks|reported no\b|sysmon is not installed",
    ))
});
/// A prerequisite an administrator can put right.
static FIXABLE: LazyLock<Regex> =
    LazyLock::new(|| re(r"not enabled|is disabled|turned off|not installed|not running|missing|dependency|probe failed|failed to"));
static STAY_UNREADABLE: LazyLock<Regex> = LazyLock::new(|| re("stay unreadable"));
static POLLING_PREFIX: LazyLock<Regex> = LazyLock::new(|| re(r"^polling\b"));
static ACCESS: LazyLock<Regex> = LazyLock::new(|| re("unreadable|not readable|denied|access is"));
static UNAVAILABLE_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"\bunavailable\b"));
/// Health text parts that describe partial coverage, not a module that cannot work.
static PARTIAL: LazyLock<Regex> = LazyLock::new(|| re("unreadable|not readable|denied|access is|rescan only|max_files|not tracked"));
/// A degraded module joins its reasons with " | ".
static HEALTH_PARTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+\|\s+").expect("static pattern"));

/// What a capability's status means, decided from the status and the
/// structured `requires_privilege` flag first; the detail text is only the
/// fallback for `unavailable`.
pub fn capability_impact(c: &Capability) -> Option<Impact> {
    match c.status {
        CapabilityStatus::Supported | CapabilityStatus::NotImplemented => return None,
        CapabilityStatus::Limited => return Some(Impact::Limit),
        CapabilityStatus::Unavailable => {}
    }
    if c.requires_privilege {
        return Some(Impact::Problem);
    }
    let d = c.detail.as_str();
    // a fidelity limit that stays even when everything is allowed
    if STAY_UNREADABLE.is_match(d) {
        return Some(Impact::Limit);
    }
    if c.mechanism == "polling" || POLLING_PREFIX.is_match(d.trim_start()) {
        return Some(if ACCESS.is_match(d) { Impact::Problem } else { Impact::Limit });
    }
    if DENIAL.is_match(d) {
        return Some(Impact::Problem);
    }
    if BY_DESIGN.is_match(d) {
        return Some(Impact::Limit);
    }
    Some(if FIXABLE.is_match(d) { Impact::Problem } else { Impact::Limit })
}

/// Classify one agent's report of one module.
pub fn classify(r: &ModuleReport) -> ReportClass {
    if !r.enabled {
        return ReportClass::Off;
    }
    let caps = &r.capabilities;
    let supported = |c: &Capability| c.status == CapabilityStatus::Supported;
    let working = caps.iter().any(|c| matches!(c.status, CapabilityStatus::Supported | CapabilityStatus::Limited));
    // one denied directory of several watched ones: the module still reports on the others
    let watch_ok = caps.iter().any(|c| c.id.starts_with("file.watch:") && supported(c))
        || caps.iter().any(|c| c.id == "file.changes" && matches!(c.status, CapabilityStatus::Supported | CapabilityStatus::Limited));
    let (mut problem, mut limit) = (false, false);
    for c in caps {
        match capability_impact(c) {
            Some(Impact::Problem) if c.id.starts_with("file.watch:") && watch_ok => limit = true,
            Some(Impact::Problem) => problem = true,
            Some(Impact::Limit) => limit = true,
            None => {}
        }
    }
    match r.health.state {
        // nothing is known beyond "it does not run": always a problem
        HealthState::Failed => problem = true,
        HealthState::Degraded => {
            for part in HEALTH_PARTS.split(&r.health.detail) {
                // partial coverage (some paths unreadable ...) of a module that still works
                if working && !UNAVAILABLE_WORD.is_match(part) && PARTIAL.is_match(part) {
                    limit = true;
                } else {
                    problem = true;
                }
            }
        }
        _ => {}
    }
    if problem {
        ReportClass::NeedsAttention
    } else if !working {
        ReportClass::NotAvailable
    } else if limit {
        ReportClass::Limited
    } else {
        ReportClass::Working
    }
}

#[cfg(test)]
mod tests {
    use ilios_core::ModuleHealth;
    use serde_json::json;

    use super::*;

    fn cap(id: &str, status: &str, detail: &str, mechanism: &str, requires_privilege: bool) -> Capability {
        serde_json::from_value(
            json!({ "id": id, "status": status, "detail": detail, "mechanism": mechanism, "requires_privilege": requires_privilege }),
        )
        .expect("capability")
    }

    fn report(caps: Vec<Capability>, enabled: bool, state: &str, detail: &str) -> ModuleReport {
        let manifest = json!({
            "id": "m", "name": "M", "version": "1.0.0", "description": "", "kind": "agent", "platforms": ["windows", "linux"],
            "config_schema": { "type": "object" }, "default_settings": {}, "enabled_by_default": true, "capabilities": []
        });
        let health: ModuleHealth = serde_json::from_value(json!({ "state": state, "detail": detail })).expect("health");
        ModuleReport { manifest: serde_json::from_value(manifest).expect("manifest"), enabled, capabilities: caps, health }
    }

    fn healthy(caps: Vec<Capability>) -> ModuleReport {
        report(caps, true, "healthy", "")
    }

    const POLL: &str = "polling every 2000 ms (with or without elevation): connections shorter than the interval are missed; to record \
        every connection use Security 5156 via windows.eventlog (needs the Filtering Platform Connection audit policy and an \
        Administrator/LocalSystem agent) or Sysmon event 3; kernel ETW tracing is not implemented in this version";
    const DENIED: &str = "Access is denied. (os error 5)";

    /// The table of `capabilityImpact` cases in `ModulesPage.test.tsx`.
    #[test]
    fn capability_impact_matches_the_ui_rule() {
        use Impact::{Limit, Problem};
        let cases: Vec<(Capability, Option<Impact>)> = vec![
            // by design, or no statement about this host
            (cap("metrics.load", "unavailable", "Windows has no load average", "", false), Some(Limit)),
            (cap("network.connections", "limited", POLL, "polling", false), Some(Limit)),
            (cap("etw.process", "not_implemented", "real-time ETW consumer is not implemented in this version", "", true), None),
            (cap("x", "supported", "", "", false), None),
            (cap("file.realtime", "unavailable", "disabled by settings (realtime = false); rescans only", "", false), Some(Limit)),
            (cap("kernel.log", "unavailable", "disabled by configuration", "", false), Some(Limit)),
            (cap("log.file_tail", "unavailable", "no log sources configured", "", false), Some(Limit)),
            (
                cap(
                    "powershell.transcription",
                    "unavailable",
                    "policy 'Turn on PowerShell Transcription' not enabled (optional; transcripts are files)",
                    "",
                    false,
                ),
                Some(Limit),
            ),
            (cap("eventlog.channel:Sysmon", "unavailable", "Sysmon is not installed (channel not found)", "", false), Some(Limit)),
            (
                cap("process.cmdline", "limited", "3 of 9 command lines readable now (protected processes stay unreadable)", "", false),
                Some(Limit),
            ),
            (cap("process.cmdline", "unavailable", "protected processes stay unreadable", "", false), Some(Limit)),
            (cap("network.connections", "unavailable", "Polling is all this kernel offers", "", false), Some(Limit)),
            (cap("network.connections", "unavailable", "/proc/net is not readable", "polling", false), Some(Problem)),
            // partial coverage is a limit, whatever the privilege flag says
            (cap("x", "limited", "reduced", "", true), Some(Limit)),
            (cap("file.integrity", "limited", "unreadable without elevated privileges: /etc/shadow", "", false), Some(Limit)),
            (
                cap(
                    "powershell.script_block_logging",
                    "limited",
                    "policy not enabled: only script blocks PowerShell itself flags as suspicious are logged",
                    "auto-logging",
                    false,
                ),
                Some(Limit),
            ),
            // cannot do its job for a fixable reason
            (cap("registry.changes", "unavailable", DENIED, "", true), Some(Problem)),
            (cap("registry.changes", "unavailable", DENIED, "", false), Some(Problem)),
            (
                cap(
                    "eventlog.channel:Security",
                    "unavailable",
                    "ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it",
                    "",
                    true,
                ),
                Some(Problem),
            ),
            (
                cap(
                    "eventlog.security",
                    "unavailable",
                    "channel is disabled; enable it from an elevated shell: wevtutil sl \"Security\" /e:true",
                    "",
                    false,
                ),
                Some(Problem),
            ),
            (cap("powershell.module_logging", "unavailable", "policy not enabled (no 4103 events)", "", false), Some(Problem)),
            (cap("audit.exec", "unavailable", "auditd is not running", "", false), Some(Problem)),
            // no reason at all says nothing an administrator could fix
            (cap("x", "unavailable", "", "", false), Some(Limit)),
        ];
        for (c, want) in cases {
            assert_eq!(capability_impact(&c), want, "{} / {:?} / {}", c.id, c.status, c.detail);
        }
    }

    /// The measured Windows reports of `ModulesPage.test.tsx` (`WIN_E2E`) and its "one tone principle" cases.
    #[test]
    fn reports_classify_like_the_ui() {
        use ReportClass::*;
        let c = |id: &str, status: &str, detail: &str| cap(id, status, detail, "", false);
        let p = |id: &str, status: &str, detail: &str| cap(id, status, detail, "", true);
        let security = "ERROR_ACCESS_DENIED: the channel ACL does not allow this account to read it; run as LocalSystem or add the \
            account to 'Event Log Readers'";
        let cases: Vec<(&str, ModuleReport, ReportClass)> = vec![
            ("all supported", healthy(vec![c("a", "supported", ""), c("b", "supported", "")]), Working),
            ("a documented gap says nothing", healthy(vec![c("a", "supported", ""), c("b", "not_implemented", "later")]), Working),
            ("switched off wins over everything", report(vec![c("a", "unavailable", DENIED)], false, "failed", "boom"), Off),
            (
                "network: polling and partial attribution",
                healthy(vec![
                    cap("network.connections", "limited", POLL, "polling", false),
                    c("network.listeners", "supported", ""),
                    c(
                        "network.process_attribution",
                        "limited",
                        "image path readable for 21 of 45 owning processes (others need elevation)",
                    ),
                ]),
                Limited,
            ),
            (
                "file integrity: some paths unreadable",
                healthy(vec![
                    p("file.integrity", "limited", "unreadable without elevated privileges: C:\\Windows\\System32\\config\\SAM"),
                    c("file.realtime", "supported", ""),
                ]),
                Limited,
            ),
            (
                "event log: the Security log cannot be read at all",
                healthy(vec![c("eventlog.channel:Application", "supported", ""), p("eventlog.channel:Security", "unavailable", security)]),
                NeedsAttention,
            ),
            (
                "file changes: one denied directory of two",
                healthy(vec![
                    c("file.watch:C:\\Data", "supported", ""),
                    p("file.watch:C:\\Secure", "unavailable", "Access is denied. (os error 5) — run the agent elevated"),
                    c("file.changes", "limited", "1 of 2 configured directories can be watched"),
                ]),
                Limited,
            ),
            (
                "file changes: no directory can be watched",
                healthy(vec![
                    p("file.watch:C:\\Secure", "unavailable", "Access is denied. (os error 5) — run the agent elevated"),
                    c("file.changes", "unavailable", "none of the configured directories can be watched"),
                ]),
                NeedsAttention,
            ),
            (
                "powershell: the module-logging policy is missing",
                healthy(vec![
                    cap(
                        "powershell.script_block_logging",
                        "limited",
                        "policy not enabled: only flagged script blocks are logged",
                        "",
                        false,
                    ),
                    c("powershell.module_logging", "unavailable", "policy not enabled (no 4103 events); enable Module Logging"),
                ]),
                NeedsAttention,
            ),
            (
                "host metrics: Windows has no load average",
                healthy(vec![c("metrics.cpu", "supported", ""), c("metrics.load", "unavailable", "Windows has no load average")]),
                Limited,
            ),
            ("nothing works here, nothing is wrong", healthy(vec![c("a", "unavailable", "not supported on this kernel")]), NotAvailable),
            ("only documented gaps", healthy(vec![c("a", "not_implemented", "Not built yet.")]), NotAvailable),
            (
                "nothing readable at all",
                healthy(vec![c("file.integrity", "unavailable", "no configured path is readable; denied: [C:\\a], missing: []")]),
                NeedsAttention,
            ),
            (
                "degraded although its capabilities are fine",
                report(vec![c("a", "supported", "")], true, "degraded", "watcher lost events"),
                NeedsAttention,
            ),
            ("degraded without a reason", report(vec![c("a", "supported", "")], true, "degraded", ""), NeedsAttention),
            ("failed", report(vec![c("a", "supported", "")], true, "failed", "2 path(s) unreadable"), NeedsAttention),
            (
                "degraded by partial coverage only",
                report(
                    vec![c("file.integrity", "supported", "")],
                    true,
                    "degraded",
                    "2 path(s) unreadable (e.g. C:\\x: Access is denied.)",
                ),
                Limited,
            ),
            (
                "degraded: one part is partial coverage, the other is not",
                report(vec![c("file.integrity", "supported", "")], true, "degraded", "2 path(s) unreadable | watcher lost events"),
                NeedsAttention,
            ),
            (
                "degraded: partial coverage of a module with nothing working is a problem",
                report(vec![c("file.integrity", "unavailable", "by design")], true, "degraded", "2 path(s) unreadable"),
                NeedsAttention,
            ),
            (
                "degraded: the source is unavailable",
                report(vec![c("a", "supported", "")], true, "degraded", "journal unavailable: access is denied"),
                NeedsAttention,
            ),
            ("errors alone change nothing", report(vec![c("a", "supported", "")], true, "healthy", "3 errors"), Working),
        ];
        for (name, r, want) in cases {
            assert_eq!(classify(&r), want, "{name}");
        }
    }

    #[test]
    fn counts_add_up() {
        let mut n = HealthCounts::default();
        for c in [ReportClass::Off, ReportClass::Working, ReportClass::Working, ReportClass::Limited, ReportClass::NeedsAttention] {
            n.add(c);
        }
        n.add(ReportClass::NotAvailable);
        assert_eq!(n, HealthCounts { agents: 6, off: 1, working: 2, limited: 1, needs_attention: 1, not_available: 1 });
        assert_eq!(n.off + n.working + n.limited + n.needs_attention + n.not_available, n.agents);
        assert_eq!(serde_json::to_value(n).expect("json")["needs_attention"], json!(1));
    }
}
