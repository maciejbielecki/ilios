//! The detection engine: rule pre-indexing, stateless and stateful
//! evaluation, bounded state, hot reload.

use std::collections::{BTreeMap, HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use ilios_core::{Event, Severity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::behavior::{BehaviorConfig, BehaviorEngine};
use crate::cond::{CCond, Condition};
use crate::detection::{Detection, DetectionSource};
use crate::diag::Diagnostic;
use crate::field::FieldPath;
use crate::rule::{Detect, Rule, format_duration};
use crate::template::Template;
use crate::ti::ThreatIntel;
use crate::util::{fingerprint, uuid_from};

/// Memory and tolerance limits of the engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineLimits {
    /// Live groups (threshold groups, sequence runs, pending absences) per rule.
    /// When full, the least recently updated 10 % are evicted.
    pub max_groups_per_rule: usize,
    /// Events remembered per threshold group (oldest dropped first).
    /// A rule whose `count` needs more gets as many as it needs.
    pub max_events_per_group: usize,
    /// Upper bound of `event_ids` in one detection.
    pub max_event_ids_per_detection: usize,
    /// How late an event may arrive (relative to the newest event seen)
    /// before absence deadlines are evaluated and stale state is dropped.
    pub out_of_order_tolerance_secs: u64,
    /// Run time-based expiry every N processed events.
    pub sweep_every_events: u64,
}

impl Default for EngineLimits {
    fn default() -> Self {
        EngineLimits {
            max_groups_per_rule: 10_000,
            max_events_per_group: 2_000,
            max_event_ids_per_detection: 50,
            out_of_order_tolerance_secs: 300,
            sweep_every_events: 20_000,
        }
    }
}

/// Engine configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    pub limits: EngineLimits,
    pub rules_enabled: bool,
    pub threat_intel_enabled: bool,
    /// `None` disables behavioural analysis.
    pub behavior: Option<BehaviorConfig>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            limits: EngineLimits::default(),
            rules_enabled: true,
            threat_intel_enabled: true,
            behavior: Some(BehaviorConfig::default()),
        }
    }
}

/// Counters exposed for health reporting.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EngineStats {
    pub rules_loaded: usize,
    pub rules_rejected: usize,
    pub events_processed: u64,
    /// Condition evaluations performed (after pre-indexing).
    pub rule_evaluations: u64,
    pub detections_rule: u64,
    pub detections_behavior: u64,
    pub detections_threat_intel: u64,
    /// Currently live state.
    pub threshold_groups: usize,
    pub sequence_runs: usize,
    pub absence_pending: usize,
    pub groups_evicted_lru: u64,
    pub groups_expired: u64,
    /// Events older than the current window of their group (not counted).
    pub late_events_dropped: u64,
    /// Completed threshold/sequence matches that were folded into an earlier
    /// detection instead of producing a new one.
    pub folded_hits: u64,
}

/// A rule that could not be loaded by [`Engine::set_rules`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleLoadError {
    pub rule_id: String,
    pub diagnostics: Vec<Diagnostic>,
}

// ---------------------------------------------------------------------------
// Compiled rules
// ---------------------------------------------------------------------------

struct CStep {
    name: String,
    cond: CCond,
    count: u32,
    by: Vec<FieldPath>,
}

enum Kind {
    Match(CCond),
    Threshold {
        cond: CCond,
        group_by: Vec<FieldPath>,
        count: u32,
        window: Duration,
        distinct: Option<FieldPath>,
        cooldown: Duration,
        across_hosts: bool,
    },
    Sequence {
        steps: Vec<CStep>,
        window: Duration,
        across_hosts: bool,
        cooldown: Duration,
    },
    Absence {
        trigger: CCond,
        expected: CCond,
        within: Duration,
        by: Vec<FieldPath>,
    },
}

/// A rule compiled for evaluation.
pub(crate) struct CompiledRule {
    rule: Rule,
    fp: String,
    title: Template,
    summary: Template,
    group_by: Vec<FieldPath>,
    kind: Kind,
}

fn secs(s: u64) -> Duration {
    Duration::seconds(s.min(i64::MAX as u64 / 1000) as i64)
}

impl CompiledRule {
    pub(crate) fn new(rule: &Rule) -> Result<CompiledRule, Vec<Diagnostic>> {
        let mut errs = Vec::new();
        let mut e = |m: String| errs.push(Diagnostic::general(m));
        let cond = |c: &Condition, e: &mut dyn FnMut(String)| match c.compile() {
            Ok(c) => Some(c),
            Err(m) => {
                e(m);
                None
            }
        };
        let paths = |p: &[String], e: &mut dyn FnMut(String)| -> Vec<FieldPath> {
            p.iter()
                .filter_map(|f| match FieldPath::parse(f) {
                    Ok(fp) => Some(fp),
                    Err(m) => {
                        e(m);
                        None
                    }
                })
                .collect()
        };
        let title = Template::parse(&rule.title).map_err(|m| format!("title: {m}"));
        let summary = Template::parse(&rule.summary).map_err(|m| format!("summary: {m}"));
        let group_by = paths(&rule.group_by, &mut e);
        let kind = match &rule.detect {
            Detect::Match { condition } => cond(condition, &mut e).map(Kind::Match),
            Detect::Threshold(t) => {
                let c = cond(&t.condition, &mut e);
                let g = paths(&t.group_by, &mut e);
                let d = t.distinct.as_ref().map(|d| paths(std::slice::from_ref(d), &mut e));
                if t.count == 0 || t.window_secs == 0 {
                    e("threshold count and window must be positive".into());
                }
                c.map(|cond| Kind::Threshold {
                    cond,
                    group_by: g,
                    count: t.count.max(1),
                    window: secs(t.window_secs.max(1)),
                    distinct: d.and_then(|mut v| v.pop()),
                    cooldown: secs(t.cooldown_secs.unwrap_or(t.window_secs).max(1)),
                    across_hosts: t.across_hosts,
                })
            }
            Detect::Sequence(s) => {
                if s.steps.len() < 2 {
                    e("a sequence needs at least 2 steps".into());
                }
                let by = paths(&s.by, &mut e);
                let mut steps = Vec::new();
                for st in &s.steps {
                    let sb = match &st.by {
                        Some(b) => {
                            if b.len() != s.by.len() {
                                e(format!("step {:?}: 'by' must have {} field(s)", st.name, s.by.len()));
                            }
                            paths(b, &mut e)
                        }
                        None => by.clone(),
                    };
                    if let Some(c) = cond(&st.condition, &mut e) {
                        steps.push(CStep { name: st.name.clone(), cond: c, count: st.count.max(1), by: sb });
                    }
                }
                Some(Kind::Sequence {
                    steps,
                    window: secs(s.window_secs.max(1)),
                    across_hosts: s.across_hosts,
                    cooldown: secs(s.cooldown_secs.unwrap_or(s.window_secs).max(1)),
                })
            }
            Detect::Absence(a) => {
                let t = cond(&a.trigger, &mut e);
                let x = cond(&a.expected, &mut e);
                let by = paths(&a.by, &mut e);
                match (t, x) {
                    (Some(trigger), Some(expected)) => Some(Kind::Absence { trigger, expected, within: secs(a.within_secs.max(1)), by }),
                    _ => None,
                }
            }
        };
        let (title, summary) = match (title, summary) {
            (Ok(t), Ok(s)) => (t, s),
            (t, s) => {
                if let Err(m) = t {
                    e(m);
                }
                if let Err(m) = s {
                    e(m);
                }
                return Err(errs);
            }
        };
        match kind {
            Some(kind) if errs.is_empty() => {
                let def = serde_json::to_string(&(&rule.detect, &rule.group_by, &rule.os)).unwrap_or_default();
                let mut stored = rule.clone();
                stored.tests = Vec::new();
                Ok(CompiledRule { rule: stored, fp: fingerprint(&[&def]), title, summary, group_by, kind })
            }
            _ => {
                if errs.is_empty() {
                    errs.push(Diagnostic::general("rule could not be compiled"));
                }
                Err(errs)
            }
        }
    }

    /// Conditions to index: (slot, condition).
    fn index_conditions(&self) -> Vec<(u16, &Condition)> {
        match &self.rule.detect {
            Detect::Match { condition } => vec![(0, condition)],
            Detect::Threshold(t) => vec![(0, &t.condition)],
            Detect::Sequence(s) => s.steps.iter().enumerate().map(|(i, st)| (i as u16, &st.condition)).collect(),
            Detect::Absence(a) => vec![(0, &a.trigger), (1, &a.expected)],
        }
    }

    fn slot_cond(&self, slot: u16) -> Option<&CCond> {
        match &self.kind {
            Kind::Match(c) => Some(c),
            Kind::Threshold { cond, .. } => Some(cond),
            Kind::Sequence { steps, .. } => steps.get(slot as usize).map(|s| &s.cond),
            Kind::Absence { trigger, expected, .. } => Some(if slot == 0 { trigger } else { expected }),
        }
    }

    fn max_window(&self) -> Duration {
        match &self.kind {
            Kind::Match(_) => Duration::zero(),
            Kind::Threshold { window, cooldown, .. } | Kind::Sequence { window, cooldown, .. } => *window + *cooldown,
            Kind::Absence { within, .. } => *within,
        }
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct Entry {
    ts: DateTime<Utc>,
    id: Uuid,
    val: Option<String>,
}

struct Fired {
    total: u64,
    next: u64,
    ids: Vec<Uuid>,
    /// Time of the event that was reported last.
    told: DateTime<Utc>,
}

/// An attack that goes on is reported again after this time at the latest,
/// also when it has not doubled: its incident may be closed by now.
const REPEAT_HOURS: i64 = 1;

struct TGroup {
    /// The host whose event opened the group.
    host: String,
    corr: Vec<(String, String)>,
    entries: VecDeque<Entry>,
    distinct: HashMap<String, u32>,
    last_ts: DateTime<Utc>,
    fired: Option<Fired>,
    touch: u64,
    /// [`Engine::clock`] at the latest event. Expiry goes by this and not by
    /// the event time, so that windows of events that arrive late (a computer
    /// that was offline, a backlog) are not dropped while they fill.
    seen: DateTime<Utc>,
}

struct Run {
    step: usize,
    count: u32,
    /// Timestamps of step-0 hits (sliding window for counted first steps).
    first_hits: VecDeque<DateTime<Utc>>,
    start: DateTime<Utc>,
    last_step_ts: DateTime<Utc>,
    ids: Vec<Uuid>,
    step_counts: Vec<u32>,
    corr: Vec<(String, String)>,
    touch: u64,
    /// See [`TGroup::seen`].
    seen: DateTime<Utc>,
}

/// Repeats of a completed sequence are folded until `until` (event time).
struct Cooldown {
    until: DateTime<Utc>,
    /// See [`TGroup::seen`].
    seen: DateTime<Utc>,
}

struct Pending {
    deadline: DateTime<Utc>,
    /// Key in [`Engine::hosts`].
    host: String,
    trigger: Box<Event>,
    corr: Vec<(String, String)>,
    touch: u64,
}

enum RuleState {
    Stateless,
    Threshold(HashMap<String, TGroup>),
    Sequence { runs: HashMap<String, Run>, cooldowns: HashMap<String, Cooldown> },
    Absence { pending: HashMap<String, Pending>, order: BTreeMap<(DateTime<Utc>, String), ()> },
}

impl RuleState {
    fn for_rule(r: &CompiledRule) -> RuleState {
        match r.kind {
            Kind::Match(_) => RuleState::Stateless,
            Kind::Threshold { .. } => RuleState::Threshold(HashMap::new()),
            Kind::Sequence { .. } => RuleState::Sequence { runs: HashMap::new(), cooldowns: HashMap::new() },
            Kind::Absence { .. } => RuleState::Absence { pending: HashMap::new(), order: BTreeMap::new() },
        }
    }
}

type Slot = (u32, u16);

/// How far the events of a host have come. Kept for hosts with a pending
/// absence: what a host was expected to report may still be on its way when
/// the host delivers events late.
struct HostProgress {
    /// Time of its newest event.
    latest: DateTime<Utc>,
    /// When its last event arrived (clock of the server).
    heard: DateTime<Utc>,
    /// No pending absence of the host ends before this.
    next_deadline: DateTime<Utc>,
}

/// The deterministic detection engine. See the crate documentation.
pub struct Engine {
    cfg: EngineConfig,
    rules: Vec<CompiledRule>,
    states: Vec<RuleState>,
    index: HashMap<String, HashMap<String, Vec<Slot>>>,
    ti: ThreatIntel,
    behavior: Option<BehaviorEngine>,
    stats: EngineStats,
    watermark: Option<DateTime<Utc>>,
    /// Latest time passed to [`Engine::tick`] or [`Engine::expire`].
    ticked: Option<DateTime<Utc>>,
    /// Latest time passed to [`Engine::arriving`].
    arrival: Option<DateTime<Utc>>,
    hosts: HashMap<String, HostProgress>,
    touch: u64,
    since_sweep: u64,
    buf: Vec<Slot>,
}

const ANY: &str = "*";

fn corr_values(fields: &[FieldPath], ev: &Event) -> Vec<(String, String)> {
    fields.iter().map(|f| (f.as_str().to_string(), crate::util::kept(&f.text(ev).unwrap_or_default()).into_owned())).collect()
}

fn corr_key(corr: &[(String, String)], ev: &Event, across_hosts: bool) -> String {
    let mut k = String::new();
    if !across_hosts {
        if let Some(s) = ev.system_id {
            k.push_str(&s.to_string());
        }
        k.push('\u{1e}');
        k.push_str(&ev.host);
    }
    for (_, v) in corr {
        k.push('\u{1f}');
        k.push_str(v);
    }
    k
}

fn evict_lru<V>(map: &mut HashMap<String, V>, touch: impl Fn(&V) -> u64, max: usize) -> u64 {
    if map.len() < max.max(1) {
        return 0;
    }
    let n = (max / 10).max(1);
    let mut v: Vec<(u64, String)> = map.iter().map(|(k, g)| (touch(g), k.clone())).collect();
    v.sort();
    for (_, k) in v.iter().take(n) {
        map.remove(k);
    }
    n as u64
}

/// [`evict_lru`] for threshold groups. One host must not be able to push out
/// the windows of the others: when one has many, only its own go.
fn evict_groups(map: &mut HashMap<String, TGroup>, max: usize) -> u64 {
    if map.len() < max.max(1) {
        return 0;
    }
    let mut per_host: HashMap<&str, usize> = HashMap::new();
    for g in map.values() {
        *per_host.entry(&g.host).or_insert(0) += 1;
    }
    let share = (max / 10).max(1);
    let Some(host) = per_host.into_iter().filter(|(_, n)| *n > share).max_by_key(|(h, n)| (*n, *h)).map(|(h, _)| h.to_string()) else {
        return evict_lru(map, |g| g.touch, max);
    };
    let mut v: Vec<(u64, String)> = map.iter().filter(|(_, g)| g.host == host).map(|(k, g)| (g.touch, k.clone())).collect();
    v.sort();
    v.truncate(share);
    for (_, k) in &v {
        map.remove(k);
    }
    v.len() as u64
}

fn push_capped(ids: &mut Vec<Uuid>, id: Uuid, cap: usize) {
    if ids.last() == Some(&id) {
        return;
    }
    ids.push(id);
    if ids.len() > cap.max(1) {
        let excess = ids.len() - cap.max(1);
        ids.drain(..excess);
    }
}

/// Entries a threshold group must be able to hold to reach `count`. Distinct
/// values repeat, so more events than values are needed.
fn needed_entries(count: u32, distinct: bool) -> usize {
    (count as usize).saturating_mul(if distinct { 4 } else { 1 }).max(1)
}

struct Emit<'a> {
    corr: &'a [(String, String)],
    across_hosts: bool,
    event_ids: Vec<Uuid>,
    ctx: serde_json::Map<String, serde_json::Value>,
    nonce: String,
}

fn build_detection(cr: &CompiledRule, ev: &Event, e: Emit<'_>) -> Detection {
    let rule = &cr.rule;
    let mut d = Detection::skeleton(ev, DetectionSource::Rule);
    let gb = corr_values(&cr.group_by, ev);
    let sys = ev.system_id.map(|u| u.to_string()).unwrap_or_default();
    let mut parts: Vec<&str> = vec!["rule", &rule.id];
    if !e.across_hosts {
        parts.push(&sys);
        parts.push(&ev.host);
    }
    for (k, v) in e.corr.iter().chain(gb.iter()) {
        parts.push(k);
        parts.push(v);
    }
    d.group_key = format!("rule:{}:{}", rule.id, fingerprint(&parts));
    let mut ctx = e.ctx;
    ctx.insert("kind".into(), rule.detect.kind().into());
    if !e.corr.is_empty() {
        let text: Vec<String> = e.corr.iter().map(|(k, v)| format!("{k}={v}")).collect();
        ctx.insert("group".into(), text.join(", ").into());
        let obj: serde_json::Map<String, serde_json::Value> = e.corr.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
        ctx.insert("group_values".into(), obj.into());
    }
    if !gb.is_empty() {
        let obj: serde_json::Map<String, serde_json::Value> = gb.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
        ctx.insert("group_by".into(), obj.into());
    }
    let ctx = serde_json::Value::Object(ctx);
    d.rule_id = rule.id.clone();
    d.rule_name = rule.name.clone();
    d.severity = rule.severity;
    d.confidence = rule.confidence;
    d.category = rule.category.clone();
    d.mitre = rule.mitre.clone();
    d.tags = rule.tags.clone();
    d.title = cr.title.render(ev, &ctx, &rule.id, &rule.name);
    d.summary = if rule.summary.is_empty() { rule.description.clone() } else { cr.summary.render(ev, &ctx, &rule.id, &rule.name) };
    d.potential_impact = rule.potential_impact.clone();
    d.recommended_response = rule.recommended_response.clone();
    d.id = uuid_from(&[b"rule", rule.id.as_bytes(), d.group_key.as_bytes(), ev.id.as_bytes(), e.nonce.as_bytes()]);
    d.event_ids = e.event_ids;
    if d.event_ids.last() != Some(&ev.id) {
        d.event_ids.retain(|i| *i != ev.id);
        d.event_ids.push(ev.id);
    }
    d.context = ctx;
    d
}

impl Engine {
    /// Create an engine without rules.
    pub fn new(cfg: EngineConfig) -> Engine {
        let behavior = cfg.behavior.clone().map(BehaviorEngine::new);
        Engine {
            cfg,
            rules: Vec::new(),
            states: Vec::new(),
            index: HashMap::new(),
            ti: ThreatIntel::default(),
            behavior,
            stats: EngineStats::default(),
            watermark: None,
            ticked: None,
            arrival: None,
            hosts: HashMap::new(),
            touch: 0,
            since_sweep: 0,
            buf: Vec::new(),
        }
    }

    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// Replace the rule set (hot reload). Disabled rules are skipped. The
    /// state (open windows, partial sequences, pending absences) of rules
    /// whose id and detection logic are unchanged is kept; everything else
    /// starts fresh. Returns the rules that could not be compiled (they are
    /// not loaded); duplicate ids keep the first occurrence.
    pub fn set_rules(&mut self, rules: Vec<Rule>) -> Vec<RuleLoadError> {
        let mut errors = Vec::new();
        let mut compiled: Vec<CompiledRule> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in rules {
            if !seen.insert(r.id.clone()) {
                errors.push(RuleLoadError {
                    rule_id: r.id.clone(),
                    diagnostics: vec![Diagnostic::general(format!("duplicate rule id {:?}", r.id))],
                });
                continue;
            }
            if !r.enabled {
                continue;
            }
            match CompiledRule::new(&r) {
                Ok(c) => compiled.push(c),
                Err(d) => errors.push(RuleLoadError { rule_id: r.id.clone(), diagnostics: d }),
            }
        }
        compiled.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));

        let mut old: HashMap<String, (String, RuleState)> = HashMap::new();
        for (r, s) in std::mem::take(&mut self.rules).into_iter().zip(std::mem::take(&mut self.states)) {
            old.insert(r.rule.id.clone(), (r.fp, s));
        }
        let mut states = Vec::with_capacity(compiled.len());
        for c in &compiled {
            match old.remove(&c.rule.id) {
                Some((fp, s)) if fp == c.fp => states.push(s),
                _ => states.push(RuleState::for_rule(c)),
            }
        }

        let mut index: HashMap<String, HashMap<String, Vec<Slot>>> = HashMap::new();
        for (ri, c) in compiled.iter().enumerate() {
            for (slot, cond) in c.index_conditions() {
                let cats = cond.index_hint("category").unwrap_or_else(|| vec![ANY.to_string()]);
                let acts = cond.index_hint("action").unwrap_or_else(|| vec![ANY.to_string()]);
                for cat in &cats {
                    for act in &acts {
                        index.entry(cat.clone()).or_default().entry(act.clone()).or_default().push((ri as u32, slot));
                    }
                }
            }
        }
        self.stats.rules_loaded = compiled.len();
        self.stats.rules_rejected = errors.len();
        self.rules = compiled;
        self.states = states;
        self.index = index;
        self.refresh_gauges();
        errors
    }

    /// Ids of the loaded (enabled, compiled) rules, sorted.
    pub fn rule_ids(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.rule.id.as_str()).collect()
    }

    /// Hot-swap the threat-intelligence indicator set.
    pub fn set_threat_intel(&mut self, ti: ThreatIntel) {
        self.ti = ti;
    }

    pub fn threat_intel(&self) -> &ThreatIntel {
        &self.ti
    }

    /// Behavioural analysis (for state export/import), when enabled.
    pub fn behavior(&self) -> Option<&BehaviorEngine> {
        self.behavior.as_ref()
    }

    pub fn behavior_mut(&mut self) -> Option<&mut BehaviorEngine> {
        self.behavior.as_mut()
    }

    pub fn stats(&self) -> EngineStats {
        let mut s = self.stats.clone();
        if let Some(b) = &self.behavior {
            s.detections_behavior = b.detections_emitted();
        }
        s
    }

    /// Process a batch: events are evaluated in timestamp order (stable).
    pub fn process_batch(&mut self, events: &[Event]) -> Vec<Detection> {
        let mut order: Vec<&Event> = events.iter().collect();
        order.sort_by_key(|e| e.ts);
        let mut out = Vec::new();
        for e in order {
            out.extend(self.process(e));
        }
        out
    }

    /// Evaluate one event. Output order: rule detections (by rule id), then
    /// threat-intel matches, then behavioural detections.
    pub fn process(&mut self, ev: &Event) -> Vec<Detection> {
        self.stats.events_processed += 1;
        if self.watermark.is_none_or(|w| ev.ts > w) {
            self.watermark = Some(ev.ts);
        }
        let mut out = Vec::new();
        if self.cfg.rules_enabled && !self.rules.is_empty() {
            self.eval_rules(ev, &mut out);
        }
        if self.cfg.threat_intel_enabled {
            let ti = self.ti.match_event(ev);
            self.stats.detections_threat_intel += ti.len() as u64;
            out.extend(ti);
        }
        if let Some(b) = &mut self.behavior {
            out.extend(b.process(ev));
        }
        self.since_sweep += 1;
        if self.since_sweep >= self.cfg.limits.sweep_every_events.max(1) {
            self.since_sweep = 0;
            if let Some(w) = self.watermark {
                self.sweep(w);
            }
        }
        out
    }

    /// The events processed from here on arrived at `now`. Without it they
    /// count as having arrived when they happened.
    pub fn arriving(&mut self, now: DateTime<Utc>) {
        self.arrival = self.arrival.max(Some(now));
    }

    /// Events could not arrive for a while until `now` (the server was
    /// suspended, the database was away): every host gets the out-of-order
    /// tolerance once more before something counts as absent.
    pub fn resumed(&mut self, now: DateTime<Utc>) {
        for h in self.hosts.values_mut() {
            h.heard = h.heard.max(now);
        }
    }

    /// Advance time without an event: expire state and emit absence
    /// detections whose deadline (plus the out-of-order tolerance) passed.
    /// A host that is still delivering older events is waited for until it
    /// has been quiet for the tolerance.
    pub fn tick(&mut self, now: DateTime<Utc>) -> Vec<Detection> {
        let mut out = Vec::new();
        if self.cfg.rules_enabled {
            let until = now - self.tolerance();
            self.emit_absences(until, &mut out, |_, h| h.is_none_or(|h| h.heard <= until));
            self.stats.detections_rule += out.len() as u64;
        }
        self.expire(now);
        out
    }

    /// Expire state without emitting absence detections: for a caller that
    /// knows of events still waiting to be processed.
    pub fn expire(&mut self, now: DateTime<Utc>) {
        self.ticked = self.ticked.max(Some(now));
        self.sweep(now);
    }

    /// Forget all open windows, partial sequences and pending absences. The
    /// rules, indicators and behavioural baselines stay.
    pub fn reset_state(&mut self) {
        self.states = self.rules.iter().map(RuleState::for_rule).collect();
        self.hosts.clear();
        self.refresh_gauges();
    }

    /// Start the behavioural baselines afresh.
    pub fn reset_behavior(&mut self) {
        self.behavior = self.cfg.behavior.clone().map(BehaviorEngine::new);
    }

    /// Latest point in time the engine knows of.
    fn clock(&self, ev: &Event) -> DateTime<Utc> {
        self.watermark.max(self.ticked).unwrap_or(ev.ts)
    }

    /// When `ev` arrived.
    fn heard(&self, ev: &Event) -> DateTime<Utc> {
        self.arrival.max(self.ticked).unwrap_or(ev.ts)
    }

    fn tolerance(&self) -> Duration {
        secs(self.cfg.limits.out_of_order_tolerance_secs)
    }

    fn eval_rules(&mut self, ev: &Event, out: &mut Vec<Detection>) {
        let heard = self.heard(ev);
        let host = (!self.hosts.is_empty()).then(|| corr_key(&[], ev, false));
        if let Some(h) = host.as_ref().and_then(|h| self.hosts.get_mut(h)) {
            h.latest = h.latest.max(ev.ts);
            h.heard = h.heard.max(heard);
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        let cat = ev.category.as_str();
        let action_l;
        let action: &str = if ev.action.bytes().any(|b| b.is_ascii_uppercase()) {
            action_l = ev.action.to_ascii_lowercase();
            &action_l
        } else {
            &ev.action
        };
        for c in [cat, ANY] {
            if let Some(m) = self.index.get(c) {
                for a in [action, ANY] {
                    if let Some(v) = m.get(a) {
                        buf.extend_from_slice(v);
                    }
                }
            }
        }
        buf.sort_unstable();
        buf.dedup();

        let mut i = 0;
        let mut matched: Vec<u16> = Vec::new();
        while i < buf.len() {
            let ri = buf[i].0;
            matched.clear();
            let rule = &self.rules[ri as usize];
            let os_ok = rule.rule.os.is_none_or(|o| o == ev.os);
            while i < buf.len() && buf[i].0 == ri {
                if os_ok && let Some(c) = rule.slot_cond(buf[i].1) {
                    self.stats.rule_evaluations += 1;
                    if c.eval(ev) {
                        matched.push(buf[i].1);
                    }
                }
                i += 1;
            }
            if !matched.is_empty() {
                let before = out.len();
                self.on_match(ri as usize, &matched, ev, out);
                self.stats.detections_rule += (out.len() - before) as u64;
            }
        }
        self.buf = buf;
        // the host's own events are past the deadline: nothing is on its way any more
        if let Some(host) = host
            && let Some(h) = self.hosts.get(&host)
            && h.next_deadline < h.latest - self.tolerance()
        {
            let before = out.len();
            self.emit_absences(h.latest - self.tolerance(), out, |k, _| *k == host);
            self.stats.detections_rule += (out.len() - before) as u64;
        }
        self.refresh_gauges();
    }

    fn on_match(&mut self, ri: usize, slots: &[u16], ev: &Event, out: &mut Vec<Detection>) {
        self.touch += 1;
        let touch = self.touch;
        let seen = self.clock(ev);
        let heard = self.heard(ev);
        let limits = self.cfg.limits.clone();
        let hosts = &mut self.hosts;
        let cr = &self.rules[ri];
        let state = &mut self.states[ri];
        let stats = &mut self.stats;
        match (&cr.kind, state) {
            (Kind::Match(cond), _) => {
                let mut fields = Vec::new();
                cond.matched_fields(ev, &mut fields);
                let mut ctx = serde_json::Map::new();
                let mut mv = serde_json::Map::new();
                for f in fields {
                    if let Ok(fp) = FieldPath::parse(&f)
                        && let Some(v) = fp.text(ev)
                    {
                        mv.insert(f, crate::template::truncate_chars(&v, 1000).into());
                    }
                }
                ctx.insert("matched".into(), mv.into());
                out.push(build_detection(
                    cr,
                    ev,
                    Emit { corr: &[], across_hosts: false, event_ids: vec![ev.id], ctx, nonce: String::new() },
                ));
            }
            (Kind::Threshold { group_by, count, window, distinct, cooldown, across_hosts, .. }, RuleState::Threshold(groups)) => {
                let corr = corr_values(group_by, ev);
                let key = corr_key(&corr, ev, *across_hosts);
                if !groups.contains_key(&key) {
                    stats.groups_evicted_lru += evict_groups(groups, limits.max_groups_per_rule);
                    groups.insert(
                        key.clone(),
                        TGroup {
                            host: ev.host.clone(),
                            corr: corr.clone(),
                            entries: VecDeque::new(),
                            distinct: HashMap::new(),
                            last_ts: ev.ts,
                            fired: None,
                            touch,
                            seen,
                        },
                    );
                }
                let Some(g) = groups.get_mut(&key) else { return };
                g.touch = touch;
                g.seen = seen;
                if g.fired.is_some() && ev.ts - g.last_ts > *cooldown {
                    g.fired = None;
                }
                if ev.ts > g.last_ts {
                    g.last_ts = ev.ts;
                }
                let lower = g.last_ts - *window;
                if ev.ts < lower {
                    stats.late_events_dropped += 1;
                    return;
                }
                let val = distinct.as_ref().map(|d| crate::util::kept(&d.text(ev).unwrap_or_default()).into_owned());
                let pos = g.entries.partition_point(|e| e.ts <= ev.ts);
                if let Some(v) = &val {
                    *g.distinct.entry(v.clone()).or_insert(0) += 1;
                }
                g.entries.insert(pos, Entry { ts: ev.ts, id: ev.id, val });
                let keep = limits.max_events_per_group.max(needed_entries(*count, distinct.is_some()));
                while g.entries.front().is_some_and(|e| e.ts < lower) || g.entries.len() > keep {
                    if let Some(old) = g.entries.pop_front()
                        && let Some(v) = old.val
                        && let Some(c) = g.distinct.get_mut(&v)
                    {
                        *c -= 1;
                        if *c == 0 {
                            g.distinct.remove(&v);
                        }
                    }
                }
                let n = if distinct.is_some() { g.distinct.len() } else { g.entries.len() } as u64;
                let first_ts = g.entries.front().map(|e| e.ts).unwrap_or(ev.ts);
                let mut ctx = serde_json::Map::new();
                ctx.insert("threshold".into(), (*count).into());
                ctx.insert("window".into(), format_duration(window.num_seconds() as u64).into());
                ctx.insert("first_ts".into(), first_ts.to_rfc3339().into());
                ctx.insert("last_ts".into(), ev.ts.to_rfc3339().into());
                if let Some(d) = distinct {
                    ctx.insert("distinct_field".into(), d.as_str().into());
                    ctx.insert("distinct_count".into(), n.into());
                    let mut vals: Vec<&String> = g.distinct.keys().collect();
                    vals.sort();
                    let sample: Vec<serde_json::Value> = vals.into_iter().take(20).map(|s| s.clone().into()).collect();
                    ctx.insert("distinct_sample".into(), sample.into());
                }
                match &mut g.fired {
                    Some(f) => {
                        f.total += 1;
                        push_capped(&mut f.ids, ev.id, limits.max_event_ids_per_detection);
                        if f.total >= f.next || n >= u64::from(*count) && ev.ts - f.told >= Duration::hours(REPEAT_HOURS) {
                            f.told = ev.ts;
                            ctx.insert("count".into(), f.total.into());
                            ctx.insert("in_window".into(), n.into());
                            ctx.insert("extension".into(), true.into());
                            let ids = std::mem::take(&mut f.ids);
                            let nonce = format!("ext{}", f.total);
                            f.next = f.total.max(f.next / 2).saturating_mul(2);
                            out.push(build_detection(
                                cr,
                                ev,
                                Emit { corr: &g.corr, across_hosts: *across_hosts, event_ids: ids, ctx, nonce },
                            ));
                        } else {
                            stats.folded_hits += 1;
                        }
                    }
                    None if n >= u64::from(*count) => {
                        let total = g.entries.len() as u64;
                        let mut ids: Vec<Uuid> = Vec::new();
                        let cap = limits.max_event_ids_per_detection;
                        for e in g.entries.iter().rev().take(cap) {
                            ids.push(e.id);
                        }
                        ids.reverse();
                        ctx.insert("count".into(), n.into());
                        ctx.insert("extension".into(), false.into());
                        g.fired = Some(Fired { total, next: total.max(u64::from(*count)).saturating_mul(2), ids: Vec::new(), told: ev.ts });
                        out.push(build_detection(
                            cr,
                            ev,
                            Emit { corr: &g.corr, across_hosts: *across_hosts, event_ids: ids, ctx, nonce: String::new() },
                        ));
                    }
                    None => {}
                }
            }
            (Kind::Sequence { steps, window, across_hosts, cooldown }, RuleState::Sequence { runs, cooldowns }) => {
                let mut desc: Vec<u16> = slots.to_vec();
                desc.sort_unstable_by(|a, b| b.cmp(a));
                for s in desc {
                    let si = s as usize;
                    let Some(step) = steps.get(si) else { continue };
                    let corr = corr_values(&step.by, ev);
                    if corr.iter().any(|(_, v)| v.is_empty()) {
                        continue;
                    }
                    let key = corr_key(&corr, ev, *across_hosts);
                    if let Some(r) = runs.get(&key)
                        && ev.ts - r.start > *window
                        && r.step > 0
                    {
                        runs.remove(&key);
                        stats.groups_expired += 1;
                    }
                    if si == 0 {
                        if !runs.contains_key(&key) {
                            stats.groups_evicted_lru += evict_lru(runs, |r| r.touch, limits.max_groups_per_rule);
                            runs.insert(
                                key.clone(),
                                Run {
                                    step: 0,
                                    count: 0,
                                    first_hits: VecDeque::new(),
                                    start: ev.ts,
                                    last_step_ts: ev.ts,
                                    ids: Vec::new(),
                                    step_counts: vec![0; steps.len()],
                                    corr: corr.clone(),
                                    touch,
                                    seen,
                                },
                            );
                        }
                        let Some(r) = runs.get_mut(&key) else { break };
                        r.touch = touch;
                        r.seen = seen;
                        push_capped(&mut r.ids, ev.id, limits.max_event_ids_per_detection);
                        if r.step == 0 {
                            let pos = r.first_hits.partition_point(|t| *t <= ev.ts);
                            r.first_hits.insert(pos, ev.ts);
                            let newest = r.first_hits.back().copied().unwrap_or(ev.ts);
                            while r.first_hits.front().is_some_and(|t| newest - *t > *window) || r.first_hits.len() > step.count as usize {
                                r.first_hits.pop_front();
                            }
                            r.start = r.first_hits.front().copied().unwrap_or(ev.ts);
                            r.count = r.first_hits.len() as u32;
                            r.step_counts[0] += 1;
                            if r.count >= step.count {
                                r.step = 1;
                                r.count = 0;
                                r.last_step_ts = newest;
                            }
                        } else {
                            r.step_counts[0] += 1;
                        }
                        break;
                    }
                    let Some(r) = runs.get_mut(&key) else { continue };
                    if r.step != si || ev.ts < r.last_step_ts {
                        continue;
                    }
                    r.touch = touch;
                    r.seen = seen;
                    r.count += 1;
                    r.step_counts[si] += 1;
                    push_capped(&mut r.ids, ev.id, limits.max_event_ids_per_detection);
                    if r.count < step.count {
                        break;
                    }
                    if si + 1 < steps.len() {
                        r.step = si + 1;
                        r.count = 0;
                        r.last_step_ts = ev.ts;
                        break;
                    }
                    // Completed.
                    let Some(run) = runs.remove(&key) else { break };
                    if cooldowns.get(&key).is_some_and(|c| ev.ts < c.until) {
                        stats.folded_hits += 1;
                        break;
                    }
                    cooldowns.insert(key.clone(), Cooldown { until: ev.ts + *cooldown, seen });
                    let mut ctx = serde_json::Map::new();
                    ctx.insert("window".into(), format_duration(window.num_seconds() as u64).into());
                    ctx.insert("first_ts".into(), run.start.to_rfc3339().into());
                    ctx.insert("last_ts".into(), ev.ts.to_rfc3339().into());
                    ctx.insert("steps".into(), steps.len().into());
                    ctx.insert("count".into(), run.step_counts.iter().map(|c| u64::from(*c)).sum::<u64>().into());
                    let detail: Vec<serde_json::Value> = steps
                        .iter()
                        .zip(&run.step_counts)
                        .map(|(s, c)| serde_json::json!({"name": s.name, "required": s.count, "matched": c}))
                        .collect();
                    ctx.insert("step_detail".into(), detail.into());
                    out.push(build_detection(
                        cr,
                        ev,
                        Emit { corr: &run.corr, across_hosts: *across_hosts, event_ids: run.ids, ctx, nonce: String::new() },
                    ));
                    break;
                }
            }
            (Kind::Absence { within, by, .. }, RuleState::Absence { pending, order }) => {
                let corr = corr_values(by, ev);
                let key = corr_key(&corr, ev, false);
                // Expected first: an event matching both clears and re-arms.
                if slots.contains(&1)
                    && let Some(p) = pending.get(&key)
                    && ev.ts >= p.trigger.ts
                    && ev.ts <= p.deadline
                {
                    order.remove(&(p.deadline, key.clone()));
                    pending.remove(&key);
                }
                if slots.contains(&0) && !pending.contains_key(&key) {
                    if pending.len() >= limits.max_groups_per_rule.max(1) {
                        let before = pending.len();
                        stats.groups_evicted_lru += evict_lru(pending, |p| p.touch, limits.max_groups_per_rule);
                        if pending.len() != before {
                            order.retain(|(_, k), _| pending.contains_key(k));
                        }
                    }
                    let deadline = ev.ts + *within;
                    let host = corr_key(&[], ev, false);
                    let h = hosts.entry(host.clone()).or_insert(HostProgress { latest: ev.ts, heard, next_deadline: deadline });
                    h.next_deadline = h.next_deadline.min(deadline);
                    order.insert((deadline, key.clone()), ());
                    pending.insert(key, Pending { deadline, host, trigger: Box::new(ev.clone()), corr, touch });
                }
            }
            _ => {}
        }
    }

    /// Emit the absences whose deadline is before `until` and whose host is
    /// `settled`; hosts without pending absences are forgotten.
    fn emit_absences(&mut self, until: DateTime<Utc>, out: &mut Vec<Detection>, settled: impl Fn(&String, Option<&HostProgress>) -> bool) {
        for (cr, state) in self.rules.iter().zip(self.states.iter_mut()) {
            let (Kind::Absence { within, .. }, RuleState::Absence { pending, order }) = (&cr.kind, state) else {
                continue;
            };
            let due: Vec<(DateTime<Utc>, String)> = order
                .range(..(until, String::new()))
                .map(|(k, _)| k)
                .filter(|(_, key)| pending.get(key).is_none_or(|p| settled(&p.host, self.hosts.get(&p.host))))
                .cloned()
                .collect();
            for at in due {
                order.remove(&at);
                let (deadline, key) = at;
                let Some(p) = pending.remove(&key) else { continue };
                let mut ctx = serde_json::Map::new();
                ctx.insert("within".into(), format_duration(within.num_seconds() as u64).into());
                ctx.insert("first_ts".into(), p.trigger.ts.to_rfc3339().into());
                ctx.insert("deadline".into(), deadline.to_rfc3339().into());
                let mut d = build_detection(
                    cr,
                    &p.trigger,
                    Emit { corr: &p.corr, across_hosts: false, event_ids: vec![p.trigger.id], ctx, nonce: "absence".into() },
                );
                d.ts = deadline;
                out.push(d);
            }
        }
        self.refresh_hosts();
    }

    /// Recompute [`HostProgress::next_deadline`] and drop the hosts that
    /// nothing is pending for.
    fn refresh_hosts(&mut self) {
        let mut next: HashMap<&String, DateTime<Utc>> = HashMap::new();
        for st in &self.states {
            let RuleState::Absence { pending, .. } = st else { continue };
            for p in pending.values() {
                next.entry(&p.host).and_modify(|d| *d = (*d).min(p.deadline)).or_insert(p.deadline);
            }
        }
        self.hosts.retain(|k, h| match next.get(k) {
            Some(d) => {
                h.next_deadline = *d;
                true
            }
            None => false,
        });
    }

    fn sweep(&mut self, now: DateTime<Utc>) {
        let tol = self.tolerance();
        for (cr, st) in self.rules.iter().zip(self.states.iter_mut()) {
            let horizon = now - cr.max_window() - tol;
            match st {
                RuleState::Threshold(groups) => {
                    let before = groups.len();
                    groups.retain(|_, g| g.last_ts.max(g.seen) >= horizon);
                    self.stats.groups_expired += (before - groups.len()) as u64;
                }
                RuleState::Sequence { runs, cooldowns } => {
                    let before = runs.len();
                    runs.retain(|_, r| r.start.max(r.seen) >= horizon);
                    self.stats.groups_expired += (before - runs.len()) as u64;
                    cooldowns.retain(|_, c| c.until >= now - tol || c.seen >= horizon);
                }
                RuleState::Absence { .. } | RuleState::Stateless => {}
            }
        }
        self.refresh_gauges();
    }

    fn refresh_gauges(&mut self) {
        let (mut t, mut s, mut a) = (0, 0, 0);
        for st in &self.states {
            match st {
                RuleState::Threshold(g) => t += g.len(),
                RuleState::Sequence { runs, .. } => s += runs.len(),
                RuleState::Absence { pending, .. } => a += pending.len(),
                RuleState::Stateless => {}
            }
        }
        self.stats.threshold_groups = t;
        self.stats.sequence_runs = s;
        self.stats.absence_pending = a;
    }

    /// Highest severity among loaded rules (useful for UI summaries).
    pub fn max_rule_severity(&self) -> Option<Severity> {
        self.rules.iter().map(|r| r.rule.severity).max()
    }
}

#[cfg(test)]
mod tests;
