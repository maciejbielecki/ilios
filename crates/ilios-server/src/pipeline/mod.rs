//! Event → detection → incident pipeline (ARCHITECTURE.md §6, steps 3–5 and 8).
//!
//! * [`rule_store`] seeds the built-in rule pack into `detection_rules` and
//!   loads enabled rules, threat indicators and suppressions into the engine.
//! * [`runner`] consumes [`IngestedBatch`]es: a forwarder moves them from the
//!   ingestion channel into an internal queue bounded by event count and size
//!   (`pipeline.max_queue_events`, `pipeline.max_queue_mb`); a worker runs
//!   `ilios_detect::Engine` and the [`hooks::ExternalDetector`]s on a blocking
//!   thread and hands the detections to [`incidents`]. A ticker calls
//!   `Engine::tick` every `pipeline.tick_secs`, persists behaviour baselines
//!   and expires remediation proposals.
//! * [`backlog`] is the durable side of that queue: every batch has a row in
//!   `detection_queue` from the ingest transaction until its detections are
//!   stored.
//! * [`incidents`] fills identity, evaluates suppressions, persists every
//!   detection and groups detections into incidents (race-safe against the
//!   partial unique index on live `group_key`s), links event snapshots,
//!   writes the timeline and the notification intent, and publishes bus events.
//! * [`remediation`] is the fixed, typed action catalog with policies.
//! * [`vuln`] stores OSV advisories and matches them against inventory.
//!
//! **Overload behaviour.** Ingestion never waits on detection: the forwarder
//! always drains the ingestion channel. When the internal queue is full,
//! further batches are *deferred*: they stay in `detection_queue` and are
//! evaluated in order as soon as the queue in memory is empty. Only a backlog
//! beyond `pipeline.backlog_max_hours` or `pipeline.backlog_max_events` is
//! given up: those events stay stored and searchable, but are not evaluated.
//! That is counted (`batches_shed`, `events_shed`), logged as an error and
//! visible in `GET /pipeline/stats` and `GET /system/status`.
//!
//! **Restart.** Batches without a finished evaluation are evaluated after the
//! start. The open windows of the engine (counters of thresholds, partial
//! sequences) live in memory only and start empty.

pub mod backlog;
pub mod hooks;
pub mod incidents;
pub mod remediation;
pub mod rule_store;
pub mod runner;
pub mod timeline;
pub mod vuln;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use ilios_core::{ModuleKind, ModuleManifest};
use ilios_detect::{Engine, RuleLoadError, SuppressionSet};
use serde_json::{Value, json};

use crate::ingest::IngestedBatch;
use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;

pub use hooks::{ExternalDetector, ExternalDetectors, external_detectors};

/// Settings owned by PIPELINE (registered at start, listed in `/settings`).
pub fn setting_definitions() -> Vec<SettingDef> {
    vec![
        SettingDef {
            key: "pipeline.max_queue_events",
            description: "Events waiting for detection in memory. Further events wait in the database and are evaluated later.",
            kind: SettingKind::Int { min: 1_000, max: 50_000_000 },
            default: json!(500_000),
        },
        SettingDef {
            key: "pipeline.max_queue_mb",
            description: "Size (MB of JSON) of the events waiting for detection in memory. Further events wait in the database.",
            kind: SettingKind::Int { min: 8, max: 65_536 },
            default: json!(256),
        },
        SettingDef {
            key: backlog::K_MAX_HOURS,
            description: "Events that wait for detection in the database longer than this are given up (stored, but not evaluated).",
            kind: SettingKind::Int { min: 1, max: 8_760 },
            default: json!(168),
        },
        SettingDef {
            key: backlog::K_MAX_EVENTS,
            description: "Events that may wait for detection in the database; the oldest above this number are given up.",
            kind: SettingKind::Int { min: 10_000, max: 1_000_000_000 },
            default: json!(5_000_000),
        },
        SettingDef {
            key: "pipeline.recurrence_notify_hours",
            description: "An open incident that is detected again after this many hours without activity is notified again. 0 = never.",
            kind: SettingKind::Int { min: 0, max: 8_760 },
            default: json!(24),
        },
        SettingDef {
            key: "pipeline.tick_secs",
            description: "Interval of the detection clock tick (absence rules, state expiry).",
            kind: SettingKind::Int { min: 5, max: 600 },
            default: json!(30),
        },
        SettingDef {
            key: "pipeline.incident_max_linked_events",
            description: "Maximum number of event snapshots linked to one incident.",
            kind: SettingKind::Int { min: 10, max: 100_000 },
            default: json!(500),
        },
        SettingDef {
            key: "pipeline.behavior_enabled",
            description: "Behavioural analysis (baselines). Takes effect after a restart.",
            kind: SettingKind::Bool,
            default: json!(true),
        },
        SettingDef {
            key: "pipeline.behavior_persist_secs",
            description: "How often behavioural baselines are saved to the database.",
            kind: SettingKind::Int { min: 30, max: 86_400 },
            default: json!(300),
        },
        SettingDef {
            key: "rules.test_max_events",
            description: "Maximum number of stored events scanned by one rule dry-run (POST /rules/test).",
            kind: SettingKind::Int { min: 100, max: 1_000_000 },
            default: json!(50_000),
        },
        SettingDef {
            key: "rules.test_max_range_days",
            description: "Maximum time window of a rule dry-run.",
            kind: SettingKind::Int { min: 1, max: 30 },
            default: json!(7),
        },
        SettingDef {
            key: "remediation.proposal_expiry_hours",
            description: "Remediation proposals not decided within this time expire.",
            kind: SettingKind::Int { min: 1, max: 8_760 },
            default: json!(72),
        },
        SettingDef {
            key: remediation::K_REQUIRE_DISTINCT_APPROVER,
            description: "Four-eyes rule: a user cannot approve a remediation they proposed themselves (AI and rule proposals are not affected).",
            kind: SettingKind::Bool,
            default: json!(true),
        },
    ]
}

/// Server-side module manifests of the detection pipeline: the detection
/// modules of `ilios-detect` plus `core.incidents` and `core.remediation`.
pub fn module_manifests() -> Vec<ModuleManifest> {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = ilios_detect::detection_modules();
    let mut inc = ModuleManifest::new(
        "core.incidents",
        "Incident pipeline",
        version,
        ModuleKind::Core,
        "Suppression, deduplication/grouping of detections into incidents, event snapshots and the incident timeline.",
    );
    inc.enabled_by_default = true;
    inc.capabilities = vec!["incidents.grouping".into(), "incidents.suppression".into(), "incidents.timeline".into()];
    inc.docs = "Detections with the same `group_key` attach to the live incident (open, investigating, contained); \
        severity only escalates automatically. Settings: `pipeline.*` in /settings."
        .into();
    out.push(inc);
    let mut rem = ModuleManifest::new(
        "core.remediation",
        "Remediation",
        version,
        ModuleKind::Core,
        "Fixed catalog of typed remediation actions, policy controlled; every action needs approval and is never executed automatically.",
    );
    rem.enabled_by_default = true;
    rem.capabilities = remediation::catalog().iter().map(|a| format!("remediation.{}", a.action_type)).collect();
    rem.docs = "Server actions (disable/revoke agent, suppression, threat indicator, false positive) are executed by the \
        server after approval; most actions on a computer are tracked manual tasks with operator instructions. Three of them \
        (isolate, release, stop a process) can be ordered from the agent when the server setting `remediation.host_actions` \
        and `[response]` in agent.toml on that computer allow it."
        .into();
    out.push(rem);
    out
}

/// Counters of the pipeline (exposed by `GET /pipeline/stats`).
#[derive(Debug, Default)]
pub struct Counters {
    pub batches_received: AtomicU64,
    pub events_received: AtomicU64,
    pub batches_processed: AtomicU64,
    pub events_processed: AtomicU64,
    /// Batches left to `detection_queue` because of an overload.
    pub batches_deferred: AtomicU64,
    pub events_deferred: AtomicU64,
    /// Batches given up: never evaluated.
    pub batches_shed: AtomicU64,
    pub events_shed: AtomicU64,
    pub queued_batches: AtomicI64,
    pub queued_events: AtomicI64,
    pub queued_bytes: AtomicI64,
    pub lag_ms_last: AtomicU64,
    pub lag_ms_max: AtomicU64,
    pub engine_ms_last: AtomicU64,
    pub engine_panics: AtomicU64,
    pub detections_total: AtomicU64,
    pub detections_suppressed: AtomicU64,
    pub detections_duplicate: AtomicU64,
    pub detections_dropped: AtomicU64,
    pub external_detections: AtomicU64,
    pub incidents_created: AtomicU64,
    pub incidents_updated: AtomicU64,
    pub storage_errors: AtomicU64,
    pub ticks: AtomicU64,
    pub last_batch_at: AtomicI64,
}

/// Detection modules that an administrator can switch off in the module
/// registry (`modules.enabled`). `core.incidents` and `core.remediation`
/// are always on.
pub const SWITCHABLE_MODULES: [&str; 4] = ["detect.rules", "detect.behavior", "detect.threat_intel", "detect.vuln"];

/// Live `modules.enabled` flags of the detection modules.
#[derive(Debug)]
pub struct ModuleSwitches {
    /// `detect.rules`: rule engine (an empty rule set while off).
    pub rules: AtomicBool,
    /// `detect.behavior`: behaviour detections are discarded while off
    /// (baselines keep learning).
    pub behavior: AtomicBool,
    /// `detect.threat_intel`: an empty indicator set while off.
    pub threat_intel: AtomicBool,
    /// `detect.vuln`: no matching on import / inventory while off; a full
    /// re-match runs when switched back on.
    pub vuln: AtomicBool,
}

impl Default for ModuleSwitches {
    fn default() -> Self {
        ModuleSwitches {
            rules: AtomicBool::new(true),
            behavior: AtomicBool::new(true),
            threat_intel: AtomicBool::new(true),
            vuln: AtomicBool::new(true),
        }
    }
}

impl ModuleSwitches {
    fn flag(&self, id: &str) -> Option<&AtomicBool> {
        match id {
            "detect.rules" => Some(&self.rules),
            "detect.behavior" => Some(&self.behavior),
            "detect.threat_intel" => Some(&self.threat_intel),
            "detect.vuln" => Some(&self.vuln),
            _ => None,
        }
    }

    pub fn is_on(&self, id: &str) -> bool {
        self.flag(id).is_none_or(|f| f.load(Ordering::Relaxed))
    }
}

/// Is the detection module `id` enabled (true when the pipeline is not running)?
pub fn module_enabled(state: &AppState, id: &str) -> bool {
    service(state).is_none_or(|s| s.switches.is_on(id))
}

/// Re-read `modules.enabled` of the switchable detection modules and apply
/// changes without a restart. A module without a registry row counts as
/// enabled.
pub async fn reload_modules(state: &AppState) -> anyhow::Result<()> {
    let Some(svc) = service(state) else { return Ok(()) };
    let rows: Vec<(String, bool)> = sqlx::query_as("SELECT id, enabled FROM modules WHERE id = ANY($1)")
        .bind(SWITCHABLE_MODULES.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        .fetch_all(&state.db_work)
        .await?;
    let mut changed = Vec::new();
    for id in SWITCHABLE_MODULES {
        let on = rows.iter().find(|(r, _)| r == id).is_none_or(|(_, e)| *e);
        if let Some(f) = svc.switches.flag(id)
            && f.swap(on, Ordering::Relaxed) != on
        {
            tracing::info!(module = id, enabled = on, "detection module switched");
            changed.push((id, on));
        }
    }
    for (id, on) in changed {
        match id {
            "detect.rules" => rule_store::reload_rules(state).await?,
            "detect.threat_intel" => rule_store::reload_threat_intel(state).await?,
            "detect.vuln" if on => {
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = vuln::match_all_agents(&st).await {
                        tracing::warn!("vulnerability re-matching failed: {e:#}");
                    }
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// The pipeline service registered in `state.ext`.
pub struct Pipeline {
    /// `modules.enabled` of the detection modules.
    pub switches: ModuleSwitches,
    /// The detection engine; locked only on blocking threads.
    pub engine: Arc<Mutex<Engine>>,
    pub suppressions: RwLock<Arc<SuppressionSet>>,
    pub counters: Counters,
    /// Memory or table: where the next batch comes from.
    pub gate: backlog::Gate,
    /// Agents may not have been able to deliver since the last clock tick.
    pub interrupted: AtomicBool,
    pub vuln: vuln::MatchQueue,
    pub rule_errors: RwLock<Vec<RuleLoadError>>,
    pub indicator_errors: AtomicU64,
    pub suppression_errors: AtomicU64,
    /// Serializes reloads (rules, indicators, suppressions).
    pub reload_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pipeline")
    }
}

impl Pipeline {
    pub fn suppression_set(&self) -> Arc<SuppressionSet> {
        self.suppressions.read().map(|s| s.clone()).unwrap_or_else(|_| Arc::new(SuppressionSet::new(Vec::new()).0))
    }

    /// Statistics document for `GET /pipeline/stats`.
    pub fn stats_json(&self, state: &AppState) -> Value {
        let c = &self.counters;
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let (engine, rules_loaded, ti_loaded) = match self.engine.try_lock() {
            Ok(e) => (serde_json::to_value(e.stats()).unwrap_or(Value::Null), json!(e.rule_ids().len()), json!(e.threat_intel().len())),
            // the worker holds the engine; report what is cheap to know
            Err(_) => (Value::Null, Value::Null, Value::Null),
        };
        let last_batch = c.last_batch_at.load(Ordering::Relaxed);
        let rule_errors = self.rule_errors.read().map(|e| serde_json::to_value(&*e).unwrap_or(Value::Null)).unwrap_or(Value::Null);
        json!({
            "queue": {
                "queued_batches": c.queued_batches.load(Ordering::Relaxed).max(0),
                "queued_events": c.queued_events.load(Ordering::Relaxed).max(0),
                "queued_bytes": c.queued_bytes.load(Ordering::Relaxed).max(0),
                "catching_up": self.gate.is_catching_up(),
                "max_queue_events": state.settings.get_i64("pipeline.max_queue_events"),
                "lag_ms_last": ld(&c.lag_ms_last),
                "lag_ms_max": ld(&c.lag_ms_max),
                "engine_ms_last": ld(&c.engine_ms_last),
                "batches_received": ld(&c.batches_received),
                "events_received": ld(&c.events_received),
                "batches_processed": ld(&c.batches_processed),
                "events_processed": ld(&c.events_processed),
                "batches_deferred": ld(&c.batches_deferred),
                "events_deferred": ld(&c.events_deferred),
                "engine_panics": ld(&c.engine_panics),
                "batches_shed": ld(&c.batches_shed),
                "events_shed": ld(&c.events_shed),
                "last_batch_at": (last_batch > 0).then(|| chrono::DateTime::from_timestamp_millis(last_batch)).flatten(),
            },
            "detections": {
                "total": ld(&c.detections_total),
                "suppressed": ld(&c.detections_suppressed),
                "duplicates": ld(&c.detections_duplicate),
                "dropped_no_system": ld(&c.detections_dropped),
                "external": ld(&c.external_detections),
                "incidents_created": ld(&c.incidents_created),
                "incidents_updated": ld(&c.incidents_updated),
                "storage_errors": ld(&c.storage_errors),
            },
            "ticks": ld(&c.ticks),
            "engine": engine,
            "rules": { "loaded": rules_loaded, "rejected": rule_errors },
            "threat_indicators": { "loaded": ti_loaded, "rejected": self.indicator_errors.load(Ordering::Relaxed) },
            "suppressions": { "loaded": self.suppression_set().len(), "rejected": self.suppression_errors.load(Ordering::Relaxed) },
            "external_detectors": external_detectors(state).names(),
            "modules": SWITCHABLE_MODULES.iter().map(|m| (m.to_string(), json!(self.switches.is_on(m)))).collect::<serde_json::Map<_, _>>(),
        })
    }
}

/// A committed batch could not be handed over: take it from the table.
pub fn catch_up_later(state: &AppState) {
    if let Some(svc) = service(state) {
        svc.gate.catch_up();
    }
}

/// The pipeline service, when started.
pub fn service(state: &AppState) -> Option<Arc<Pipeline>> {
    state.ext.get::<Pipeline>()
}

/// Start the pipeline consuming `rx` (one [`IngestedBatch`] per committed
/// `SendEvents` batch). Seeds the rule pack and remediation policies, loads
/// the engine, then spawns the forwarder, worker, ticker and remediation
/// watcher. Returns once everything is running.
pub async fn start(state: AppState, rx: tokio::sync::mpsc::Receiver<Arc<IngestedBatch>>) -> anyhow::Result<()> {
    state.settings.register(setting_definitions());
    let _ = external_detectors(&state);
    rule_store::seed_builtin_rules(&state.db).await?;
    remediation::seed_policies(&state.db).await?;

    let cfg = ilios_detect::EngineConfig {
        behavior: state.settings.get_bool("pipeline.behavior_enabled").then(ilios_detect::BehaviorConfig::default),
        ..Default::default()
    };
    let svc = Arc::new(Pipeline {
        engine: Arc::new(Mutex::new(Engine::new(cfg))),
        switches: ModuleSwitches::default(),
        suppressions: RwLock::new(Arc::new(SuppressionSet::new(Vec::new()).0)),
        counters: Counters::default(),
        gate: backlog::Gate::default(),
        interrupted: AtomicBool::new(false),
        vuln: vuln::MatchQueue::default(),
        rule_errors: RwLock::new(Vec::new()),
        indicator_errors: AtomicU64::new(0),
        suppression_errors: AtomicU64::new(0),
        reload_lock: tokio::sync::Mutex::new(()),
    });
    state.ext.insert(svc.clone());
    reload_modules(&state).await?;
    rule_store::reload_rules(&state).await?;
    rule_store::reload_threat_intel(&state).await?;
    rule_store::reload_suppressions(&state).await?;
    runner::restore_behavior(&state, &svc).await;
    runner::spawn(state.clone(), svc, rx);
    remediation::spawn_watcher(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_and_settings() {
        let m = module_manifests();
        for id in ["detect.rules", "detect.behavior", "detect.threat_intel", "detect.vuln", "core.incidents", "core.remediation"] {
            assert!(m.iter().any(|x| x.id == id), "{id}");
        }
        for d in setting_definitions() {
            assert!(d.validate(&d.default).is_ok(), "{}", d.key);
        }
    }
}
