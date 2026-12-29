//! Behavioural analysis: per-entity baselines that complement rules.
//!
//! Every analyzer learns per entity (host, user, process ...) during a
//! learning period that starts with the first event seen for that entity and
//! only alerts afterwards. All time comes from event timestamps. State can be
//! exported/imported ([`BehaviorState`], serde) so the server can persist it.
//!
//! Analyzers (each switchable and configurable in [`BehaviorConfig`]):
//!
//! | id | entity | alerts on |
//! |----|--------|-----------|
//! | `first_seen_process` | system/host | an executable never seen on the host |
//! | `new_login_source` | system/host + user | a successful login from a source IP never seen for the user |
//! | `new_listening_port` | system/host | a new listening protocol/port |
//! | `new_outbound_destination` | system/host + process | a new outbound destination port (optionally remote) for the process |
//! | `unusual_login_hours` | system/host + user | a successful login in an hour (±1 h) the user rarely logs in |
//! | `volume_spike` | system/host + category | an event-count bucket far above the EWMA baseline |

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Timelike, Utc};
use ilios_core::{Event, EventCategory, Severity};
use serde::{Deserialize, Serialize};

use crate::detection::{Detection, DetectionSource};
use crate::util::{fingerprint, kept, uuid_from};

/// Settings shared by the "never seen before" analyzers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NoveltyConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub confidence: f32,
}

impl NoveltyConfig {
    fn new(severity: Severity, confidence: f32) -> Self {
        NoveltyConfig { enabled: true, severity, confidence }
    }
}

impl Default for NoveltyConfig {
    fn default() -> Self {
        NoveltyConfig::new(Severity::Low, 0.3)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub confidence: f32,
    /// Also learn remote hosts/IPs (`dst_host` or `dst_ip`), not only ports.
    /// Noisy for browsers and updaters; off by default.
    pub track_remote: bool,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        OutboundConfig { enabled: true, severity: Severity::Low, confidence: 0.25, track_remote: false }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginHoursConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub confidence: f32,
    /// Logins needed before the histogram is trusted.
    pub min_logins: u32,
    /// Local time offset used to bucket hours (minutes east of UTC).
    pub utc_offset_minutes: i32,
    /// Alert when the share of past logins in this hour ±1 h is below this.
    pub rare_share: f64,
}

impl Default for LoginHoursConfig {
    fn default() -> Self {
        LoginHoursConfig {
            enabled: true,
            severity: Severity::Low,
            confidence: 0.3,
            min_logins: 20,
            utc_offset_minutes: 0,
            rare_share: 0.02,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VolumeSpikeConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub confidence: f32,
    pub bucket_secs: u64,
    /// EWMA smoothing factor (0..1).
    pub alpha: f64,
    /// Alert when count > mean + sigma × std.
    pub sigma: f64,
    /// Minimum events in a bucket before alerting.
    pub min_count: u64,
    /// Closed buckets needed before alerting.
    pub min_buckets: u32,
}

impl Default for VolumeSpikeConfig {
    fn default() -> Self {
        VolumeSpikeConfig {
            enabled: true,
            severity: Severity::Low,
            confidence: 0.3,
            bucket_secs: 300,
            alpha: 0.1,
            sigma: 4.0,
            min_count: 100,
            min_buckets: 24,
        }
    }
}

/// Configuration of the behavioural analyzers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BehaviorConfig {
    /// Learning period per entity (no alerts before it elapsed).
    pub learning_period_secs: u64,
    /// Entities tracked per analyzer (least recently seen are evicted).
    pub max_entities: usize,
    /// Distinct values remembered per entity (least recently seen evicted).
    pub max_values_per_entity: usize,
    pub first_seen_process: NoveltyConfig,
    pub new_login_source: NoveltyConfig,
    pub new_listening_port: NoveltyConfig,
    pub new_outbound_destination: OutboundConfig,
    pub unusual_login_hours: LoginHoursConfig,
    pub volume_spike: VolumeSpikeConfig,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        BehaviorConfig {
            learning_period_secs: 7 * 86400,
            max_entities: 50_000,
            max_values_per_entity: 5_000,
            first_seen_process: NoveltyConfig::new(Severity::Low, 0.3),
            new_login_source: NoveltyConfig::new(Severity::Medium, 0.4),
            new_listening_port: NoveltyConfig::new(Severity::Medium, 0.4),
            new_outbound_destination: OutboundConfig::default(),
            unusual_login_hours: LoginHoursConfig::default(),
            volume_spike: VolumeSpikeConfig::default(),
        }
    }
}

/// Learned values of one entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityValues {
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// value -> last seen
    pub values: BTreeMap<String, DateTime<Utc>>,
}

/// Login-hour histogram of one user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HourHistogram {
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub hours: Vec<u32>,
    pub total: u32,
}

/// EWMA statistics of one host/category event volume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeStat {
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Index of the current bucket (unix seconds / bucket_secs).
    pub bucket: i64,
    pub count: u64,
    pub mean: f64,
    pub var: f64,
    pub buckets: u32,
    pub alerted: bool,
}

/// Exportable state of all analyzers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BehaviorState {
    pub version: u32,
    /// analyzer id -> entity -> values
    pub novelty: BTreeMap<String, BTreeMap<String, EntityValues>>,
    pub login_hours: BTreeMap<String, HourHistogram>,
    pub volume: BTreeMap<String, VolumeStat>,
}

const STATE_VERSION: u32 = 1;

const FIRST_PROC: &str = "first_seen_process";
const LOGIN_SRC: &str = "new_login_source";
const LISTEN: &str = "new_listening_port";
const OUTBOUND: &str = "new_outbound_destination";
const HOURS: &str = "unusual_login_hours";
const VOLUME: &str = "volume_spike";

/// Behavioural analysis engine.
pub struct BehaviorEngine {
    cfg: BehaviorConfig,
    novelty: HashMap<&'static str, HashMap<String, EntityValues>>,
    hours: HashMap<String, HourHistogram>,
    volume: HashMap<String, VolumeStat>,
    emitted: u64,
    evicted: u64,
    /// Bytes added to `novelty` for each [`owner`] since its size was last
    /// brought below the limit.
    sizes: HashMap<String, usize>,
}

/// What the values remembered for one system (or host without a system) may
/// take. Its agents decide how many they send; the limit is about 100,000
/// paths. When it is reached the values seen longest ago go.
const MAX_BYTES_PER_OWNER: usize = 8 * 1024 * 1024;
/// About what an entry takes besides its text.
const ENTRY_BYTES: usize = 64;

/// The [`scope`] an entity begins with.
fn owner(entity: &str) -> &str {
    entity.split('|').next().unwrap_or(entity)
}

fn scope(ev: &Event) -> String {
    match ev.system_id {
        Some(s) => s.to_string(),
        None => format!("host:{}", kept(&ev.host.to_lowercase())),
    }
}

fn is_local_ip(s: &str) -> bool {
    match crate::cond::parse_ip(s) {
        Some(ip) => ip.is_loopback() || ip.is_unspecified(),
        None => true, // "-", empty, garbage: not a usable source
    }
}

fn evict_oldest<V>(map: &mut HashMap<String, V>, last: impl Fn(&V) -> DateTime<Utc>, max: usize) -> u64 {
    if map.len() <= max.max(1) {
        return 0;
    }
    let n = (max / 10).max(1).max(map.len() - max);
    let mut v: Vec<(DateTime<Utc>, String)> = map.iter().map(|(k, x)| (last(x), k.clone())).collect();
    v.sort();
    for (_, k) in v.iter().take(n) {
        map.remove(k);
    }
    n as u64
}

fn entity_bytes(name: &str, e: &EntityValues) -> usize {
    name.len() + ENTRY_BYTES + e.values.keys().map(|v| v.len() + ENTRY_BYTES).sum::<usize>()
}

struct Finding<'a> {
    analyzer: &'static str,
    name: &'a str,
    category: &'a str,
    mitre: &'a [&'a str],
    severity: Severity,
    confidence: f32,
    entity: String,
    value: String,
    title: String,
    summary: String,
    context: serde_json::Value,
}

impl BehaviorEngine {
    pub fn new(cfg: BehaviorConfig) -> BehaviorEngine {
        BehaviorEngine {
            cfg,
            novelty: HashMap::new(),
            hours: HashMap::new(),
            volume: HashMap::new(),
            emitted: 0,
            evicted: 0,
            sizes: HashMap::new(),
        }
    }

    pub fn config(&self) -> &BehaviorConfig {
        &self.cfg
    }

    /// Replace the configuration; learned state is kept.
    pub fn set_config(&mut self, cfg: BehaviorConfig) {
        self.cfg = cfg;
    }

    pub fn detections_emitted(&self) -> u64 {
        self.emitted
    }

    /// Entities evicted because of the configured bounds.
    pub fn entities_evicted(&self) -> u64 {
        self.evicted
    }

    /// Number of tracked entities over all analyzers.
    pub fn entity_count(&self) -> usize {
        self.novelty.values().map(HashMap::len).sum::<usize>() + self.hours.len() + self.volume.len()
    }

    /// Export the learned state (deterministic ordering).
    pub fn export_state(&self) -> BehaviorState {
        BehaviorState {
            version: STATE_VERSION,
            novelty: self.novelty.iter().map(|(k, v)| (k.to_string(), v.iter().map(|(a, b)| (a.clone(), b.clone())).collect())).collect(),
            login_hours: self.hours.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            volume: self.volume.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }
    }

    /// Replace the learned state. Unknown analyzer ids and malformed
    /// histograms are ignored; bounds are enforced.
    pub fn import_state(&mut self, state: BehaviorState) {
        self.novelty.clear();
        self.sizes.clear();
        for (k, v) in state.novelty {
            let Some(id) = [FIRST_PROC, LOGIN_SRC, LISTEN, OUTBOUND].into_iter().find(|x| *x == k) else { continue };
            let mut map: HashMap<String, EntityValues> = v.into_iter().collect();
            for (name, e) in &mut map {
                while e.values.len() > self.cfg.max_values_per_entity.max(1) {
                    let oldest = e.values.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone());
                    match oldest {
                        Some(o) => {
                            e.values.remove(&o);
                        }
                        None => break,
                    }
                }
                *self.sizes.entry(owner(name).to_string()).or_insert(0) += entity_bytes(name, e);
            }
            evict_oldest(&mut map, |e| e.last_seen, self.cfg.max_entities);
            self.novelty.insert(id, map);
        }
        self.hours = state.login_hours.into_iter().filter(|(_, h)| h.hours.len() == 24).collect();
        evict_oldest(&mut self.hours, |h| h.last_seen, self.cfg.max_entities);
        self.volume = state.volume.into_iter().collect();
        evict_oldest(&mut self.volume, |v| v.last_seen, self.cfg.max_entities);
    }

    fn learned(&self, first_seen: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        now - first_seen >= Duration::seconds(self.cfg.learning_period_secs.min(i64::MAX as u64 / 1000) as i64)
    }

    /// Observe a value for an entity. Returns true when the value is new and
    /// the entity is past its learning period.
    fn observe(&mut self, analyzer: &'static str, entity: &str, value: &str, ts: DateTime<Utc>) -> bool {
        let (entity, value) = (&*kept(entity), &*kept(value));
        let (new, added) = self.remember(analyzer, entity, value, ts);
        if added > 0 {
            let owner = owner(entity);
            let size = self.sizes.entry(owner.to_string()).or_insert(0);
            *size += added;
            if *size > MAX_BYTES_PER_OWNER {
                self.shrink(owner);
            }
        }
        new
    }

    /// Drop the values of `whose` that were seen longest ago until a tenth of
    /// the limit is free.
    fn shrink(&mut self, whose: &str) {
        let mut size = 0;
        let mut all: Vec<(DateTime<Utc>, &'static str, String, String)> = Vec::new();
        for (analyzer, map) in &self.novelty {
            for (name, e) in map.iter().filter(|(n, _)| owner(n) == whose) {
                size += entity_bytes(name, e);
                all.extend(e.values.iter().map(|(v, t)| (*t, *analyzer, name.clone(), v.clone())));
            }
        }
        all.sort();
        for (_, analyzer, name, value) in all {
            if size <= MAX_BYTES_PER_OWNER / 10 * 9 {
                break;
            }
            let Some(map) = self.novelty.get_mut(analyzer) else { continue };
            let Some(e) = map.get_mut(&name) else { continue };
            e.values.remove(&value);
            size = size.saturating_sub(value.len() + ENTRY_BYTES);
            if e.values.is_empty() {
                map.remove(&name);
                size = size.saturating_sub(name.len() + ENTRY_BYTES);
                self.evicted += 1;
            }
        }
        self.sizes.insert(whose.to_string(), size);
    }

    /// Returns whether the value is new for an entity that is known long
    /// enough, and the bytes added.
    fn remember(&mut self, analyzer: &'static str, entity: &str, value: &str, ts: DateTime<Utc>) -> (bool, usize) {
        let mut added = 0;
        let max_values = self.cfg.max_values_per_entity.max(1);
        let max_entities = self.cfg.max_entities;
        let learning = Duration::seconds(self.cfg.learning_period_secs.min(i64::MAX as u64 / 1000) as i64);
        let map = self.novelty.entry(analyzer).or_default();
        if !map.contains_key(entity) {
            map.insert(entity.to_string(), EntityValues { first_seen: ts, last_seen: ts, values: BTreeMap::new() });
            added += entity.len() + ENTRY_BYTES;
            self.evicted += evict_oldest(map, |e| e.last_seen, max_entities);
        }
        let Some(e) = map.get_mut(entity) else { return (false, added) };
        if ts < e.first_seen {
            e.first_seen = ts;
        }
        if ts > e.last_seen {
            e.last_seen = ts;
        }
        let learned = ts - e.first_seen >= learning;
        match e.values.get_mut(value) {
            Some(t) => {
                if ts > *t {
                    *t = ts;
                }
                (false, added)
            }
            None => {
                if e.values.len() >= max_values {
                    let n = (max_values / 10).max(1);
                    let mut v: Vec<(DateTime<Utc>, String)> = e.values.iter().map(|(k, t)| (*t, k.clone())).collect();
                    v.sort();
                    for (_, k) in v.into_iter().take(n) {
                        e.values.remove(&k);
                    }
                }
                e.values.insert(value.to_string(), ts);
                (learned, added + value.len() + ENTRY_BYTES)
            }
        }
    }

    /// Analyze one event.
    pub fn process(&mut self, ev: &Event) -> Vec<Detection> {
        let mut found: Vec<Finding<'_>> = Vec::new();
        let sc = scope(ev);
        let host = if ev.host.is_empty() { "unknown host".to_string() } else { ev.host.clone() };

        match (ev.category, ev.action.as_str()) {
            (EventCategory::Process, "process_start") if self.cfg.first_seen_process.enabled => {
                let p = ev.process.as_ref();
                let exe = p.and_then(|p| p.exe.as_deref().or(p.name.as_deref()));
                if let Some(exe) = exe.filter(|e| !e.is_empty()) {
                    let value = exe.to_lowercase();
                    if self.observe(FIRST_PROC, &sc, &value, ev.ts) {
                        let c = &self.cfg.first_seen_process;
                        found.push(Finding {
                            analyzer: FIRST_PROC,
                            name: "First-seen process on host",
                            category: "execution",
                            mitre: &[],
                            severity: c.severity,
                            confidence: c.confidence,
                            entity: sc.clone(),
                            value: value.clone(),
                            title: format!("First execution of {exe} on {host}"),
                            summary: format!(
                                "{exe} has not been executed on {host} since baselining started. New software \
                                 or tools are common, but unexpected binaries can indicate attacker tooling."
                            ),
                            context: serde_json::json!({"executable": exe,
                                "cmdline": p.and_then(|p| p.cmdline.as_deref()),
                                "user": p.and_then(|p| p.user.as_deref())}),
                        });
                    }
                }
            }
            (EventCategory::Authentication, "login_success") => {
                let a = ev.auth.as_ref();
                let user = a.and_then(|a| a.user.as_deref()).filter(|u| !u.is_empty()).map(str::to_lowercase);
                if let Some(user) = user {
                    let entity = format!("{sc}|{user}");
                    if self.cfg.new_login_source.enabled
                        && let Some(ip) = a.and_then(|a| a.src_ip.as_deref()).filter(|ip| !is_local_ip(ip))
                        && self.observe(LOGIN_SRC, &entity, ip, ev.ts)
                    {
                        let c = &self.cfg.new_login_source;
                        found.push(Finding {
                            analyzer: LOGIN_SRC,
                            name: "Login from a new source",
                            category: "initial_access",
                            mitre: &["T1078"],
                            severity: c.severity,
                            confidence: c.confidence,
                            entity: entity.clone(),
                            value: ip.to_string(),
                            title: format!("{user} logged in to {host} from new source {ip}"),
                            summary: format!(
                                "Successful login for {user} on {host} from {ip}, an address not seen for this \
                                 user during baselining."
                            ),
                            context: serde_json::json!({"user": user, "src_ip": ip,
                                "service": a.and_then(|a| a.service.as_deref())}),
                        });
                    }
                    if self.cfg.unusual_login_hours.enabled
                        && let Some(f) = self.login_hour(&entity, &user, &host, ev)
                    {
                        found.push(f);
                    }
                }
            }
            (EventCategory::Network, "listen_start") if self.cfg.new_listening_port.enabled => {
                let n = ev.network.as_ref();
                if let Some(port) = n.and_then(|n| n.dst_port.or(n.src_port)) {
                    let proto = n.and_then(|n| n.protocol.as_deref()).unwrap_or("tcp").to_lowercase();
                    let value = format!("{proto}/{port}");
                    if self.observe(LISTEN, &sc, &value, ev.ts) {
                        let c = &self.cfg.new_listening_port;
                        let pname = ev.process.as_ref().and_then(|p| p.name.as_deref()).unwrap_or("unknown process");
                        found.push(Finding {
                            analyzer: LISTEN,
                            name: "New listening port",
                            category: "persistence",
                            mitre: &["T1571"],
                            severity: c.severity,
                            confidence: c.confidence,
                            entity: sc.clone(),
                            value: value.clone(),
                            title: format!("New listening port {value} on {host} ({pname})"),
                            summary: format!(
                                "{pname} started listening on {value} on {host}; this port was not seen during \
                                 baselining. Unexpected listeners can be backdoors or misconfigurations."
                            ),
                            context: serde_json::json!({"port": port, "protocol": proto, "process": pname}),
                        });
                    }
                }
            }
            (EventCategory::Network, "connection_open") if self.cfg.new_outbound_destination.enabled => {
                let n = ev.network.as_ref();
                let outbound = n.and_then(|n| n.direction.as_deref()).is_none_or(|d| d.eq_ignore_ascii_case("outbound"));
                let pname = ev.process.as_ref().and_then(|p| p.name.as_deref().or(p.exe.as_deref()));
                if let (true, Some(n), Some(pname)) = (outbound, n, pname) {
                    let entity = format!("{sc}|{}", pname.to_lowercase());
                    let mut values = Vec::new();
                    if let Some(p) = n.dst_port {
                        values.push(format!("port:{p}"));
                    }
                    if self.cfg.new_outbound_destination.track_remote
                        && let Some(r) = n.dst_host.as_deref().or(n.dst_ip.as_deref())
                    {
                        values.push(format!("remote:{}", r.to_lowercase()));
                    }
                    for value in values {
                        if self.observe(OUTBOUND, &entity, &value, ev.ts) {
                            let c = &self.cfg.new_outbound_destination;
                            let remote = n.dst_host.as_deref().or(n.dst_ip.as_deref()).unwrap_or("?");
                            found.push(Finding {
                                analyzer: OUTBOUND,
                                name: "New outbound destination for process",
                                category: "command_and_control",
                                mitre: &["T1071"],
                                severity: c.severity,
                                confidence: c.confidence,
                                entity: entity.clone(),
                                value: value.clone(),
                                title: format!("{pname} on {host} connected to new destination ({value})"),
                                summary: format!(
                                    "{pname} on {host} opened an outbound connection to {remote} ({value}), \
                                     which was not seen for this process during baselining."
                                ),
                                context: serde_json::json!({"process": pname, "dst": remote, "dst_port": n.dst_port, "value": value}),
                            });
                        }
                    }
                }
            }
            _ => {}
        }

        if self.cfg.volume_spike.enabled
            && ev.category != EventCategory::Metric
            && let Some(f) = self.volume(&sc, &host, ev)
        {
            found.push(f);
        }

        let out: Vec<Detection> = found.into_iter().map(|f| finding_to_detection(f, ev)).collect();
        self.emitted += out.len() as u64;
        out
    }

    fn login_hour(&mut self, entity: &str, user: &str, host: &str, ev: &Event) -> Option<Finding<'static>> {
        let c = self.cfg.unusual_login_hours.clone();
        let local = ev.ts + Duration::minutes(i64::from(c.utc_offset_minutes.clamp(-24 * 60, 24 * 60)));
        let hour = local.hour() as usize;
        let entity = &*kept(entity);
        if !self.hours.contains_key(entity) {
            self.hours.insert(entity.to_string(), HourHistogram { first_seen: ev.ts, last_seen: ev.ts, hours: vec![0; 24], total: 0 });
            self.evicted += evict_oldest(&mut self.hours, |h| h.last_seen, self.cfg.max_entities);
        }
        let learned_ok = self.hours.get(entity).is_some_and(|h| self.learned(h.first_seen, ev.ts));
        let h = self.hours.get_mut(entity)?;
        if h.hours.len() != 24 {
            h.hours = vec![0; 24];
            h.total = 0;
        }
        let near = h.hours[(hour + 23) % 24] + h.hours[hour] + h.hours[(hour + 1) % 24];
        let share = if h.total == 0 { 1.0 } else { f64::from(near) / f64::from(h.total) };
        let alert = learned_ok && h.total >= c.min_logins && share < c.rare_share;
        let total = h.total;
        h.hours[hour] = h.hours[hour].saturating_add(1);
        h.total = h.total.saturating_add(1);
        if ev.ts > h.last_seen {
            h.last_seen = ev.ts;
        }
        if !alert {
            return None;
        }
        Some(Finding {
            analyzer: HOURS,
            name: "Login at unusual hour",
            category: "initial_access",
            mitre: &["T1078"],
            severity: c.severity,
            confidence: c.confidence,
            entity: entity.to_string(),
            value: format!("hour:{hour:02}"),
            title: format!("{user} logged in to {host} at an unusual hour ({hour:02}:00)"),
            summary: format!(
                "Only {near} of {total} previous logins of {user} on {host} happened within an hour of \
                 {hour:02}:00 (local offset {} min).",
                c.utc_offset_minutes
            ),
            context: serde_json::json!({"user": user, "hour": hour, "logins_near_hour": near, "logins_total": total,
                "share": share, "rare_share": c.rare_share}),
        })
    }

    fn volume(&mut self, sc: &str, host: &str, ev: &Event) -> Option<Finding<'static>> {
        let c = self.cfg.volume_spike.clone();
        let bucket_secs = c.bucket_secs.clamp(10, 86400) as i64;
        let b = ev.ts.timestamp().div_euclid(bucket_secs);
        let key = format!("{sc}|{}", ev.category.as_str());
        if !self.volume.contains_key(&key) {
            self.volume.insert(
                key.clone(),
                VolumeStat { first_seen: ev.ts, last_seen: ev.ts, bucket: b, count: 0, mean: 0.0, var: 0.0, buckets: 0, alerted: false },
            );
            self.evicted += evict_oldest(&mut self.volume, |v| v.last_seen, self.cfg.max_entities);
        }
        let learned = self.volume.get(&key).is_some_and(|v| self.learned(v.first_seen, ev.ts));
        let v = self.volume.get_mut(&key)?;
        let alpha = c.alpha.clamp(0.001, 1.0);
        if b > v.bucket {
            let mut update = |x: f64| {
                let diff = x - v.mean;
                let incr = alpha * diff;
                v.mean += incr;
                v.var = (1.0 - alpha) * (v.var + diff * incr);
                v.buckets = v.buckets.saturating_add(1);
            };
            update(v.count as f64);
            let gap = b - v.bucket - 1;
            // Empty buckets in between; after a long gap the EWMA has decayed
            // to ~0 anyway, so cap the work.
            for _ in 0..gap.min(500) {
                update(0.0);
            }
            v.bucket = b;
            v.count = 0;
            v.alerted = false;
        } else if b < v.bucket {
            return None; // late event from an already closed bucket
        }
        v.count += 1;
        if ev.ts > v.last_seen {
            v.last_seen = ev.ts;
        }
        let std = v.var.max(0.0).sqrt().max(v.mean.sqrt()).max(1.0);
        let limit = v.mean + c.sigma * std;
        if v.alerted || !learned || v.buckets < c.min_buckets || v.count < c.min_count || (v.count as f64) <= limit {
            return None;
        }
        v.alerted = true;
        let cat = ev.category.as_str();
        Some(Finding {
            analyzer: VOLUME,
            name: "Event volume spike",
            category: "anomaly",
            mitre: &[],
            severity: c.severity,
            confidence: c.confidence,
            entity: key.clone(),
            value: format!("bucket:{b}"),
            title: format!("Spike of {cat} events on {host}"),
            summary: format!(
                "{} {cat} events on {host} in the current {}-second interval, baseline {:.1} ± {:.1}.",
                v.count, bucket_secs, v.mean, std
            ),
            context: serde_json::json!({"category": cat, "count": v.count, "mean": v.mean, "std": std,
                "limit": limit, "bucket_secs": bucket_secs}),
        })
    }
}

fn finding_to_detection(f: Finding<'_>, ev: &Event) -> Detection {
    let mut d = Detection::skeleton(ev, DetectionSource::Behavior);
    d.rule_id = format!("behavior.{}", f.analyzer);
    d.rule_name = f.name.to_string();
    d.severity = f.severity;
    d.confidence = f.confidence.clamp(0.0, 1.0);
    d.category = f.category.to_string();
    d.mitre = f.mitre.iter().map(|s| s.to_string()).collect();
    d.tags = vec!["behavior".into(), "anomaly".into()];
    d.group_key = format!("behavior:{}:{}", f.analyzer, fingerprint(&[f.analyzer, &f.entity, &f.value]));
    d.title = crate::template::truncate_chars(&f.title.replace(|c: char| c.is_control(), " "), 1000);
    d.summary = crate::template::truncate_chars(&f.summary.replace(|c: char| c.is_control(), " "), 2000);
    d.potential_impact = "Deviation from the learned baseline. Behavioural detections are hints with low \
        confidence; they become significant when correlated with rule detections on the same host or user."
        .into();
    d.recommended_response = "Confirm with the system owner whether the change is expected. If not, investigate \
        the process/user involved and related detections."
        .into();
    let mut ctx = f.context;
    if let Some(o) = ctx.as_object_mut() {
        o.insert("analyzer".into(), f.analyzer.into());
        o.insert("entity".into(), f.entity.clone().into());
    }
    d.context = ctx;
    d.id = uuid_from(&[b"behavior", f.analyzer.as_bytes(), f.entity.as_bytes(), f.value.as_bytes(), ev.id.as_bytes()]);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_system_cannot_fill_the_memory() {
        let t0 = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().with_timezone(&Utc);
        let at = |n: i64| t0 + Duration::seconds(n);
        let mut e = BehaviorEngine::new(BehaviorConfig::default());
        e.observe(FIRST_PROC, "good", "/bin/ls", at(0));
        let long = "x".repeat(1000);
        for n in 0..60_000 {
            e.observe(OUTBOUND, &format!("evil|{}", n / 50), &format!("{n}{long}"), at(n));
        }
        let bytes = |e: &BehaviorEngine, whose: &str| -> usize {
            e.novelty.values().flatten().filter(|(n, _)| owner(n) == whose).map(|(n, v)| entity_bytes(n, v)).sum()
        };
        let evil = bytes(&e, "evil");
        assert!((MAX_BYTES_PER_OWNER / 2..=MAX_BYTES_PER_OWNER).contains(&evil), "{evil}");
        assert!(e.novelty[FIRST_PROC].contains_key("good"), "others keep what was learned");
        let week = at(8 * 86_400);
        assert!(!e.observe(FIRST_PROC, "good", "/bin/ls", week) && e.observe(FIRST_PROC, "good", "/bin/new", week));
        // Long values are cut, and still told apart.
        assert!(e.observe(FIRST_PROC, "good", &format!("{long}a"), week) && e.observe(FIRST_PROC, "good", &format!("{long}b"), week));
        assert!(!e.observe(FIRST_PROC, "good", &format!("{long}a"), week));
    }
    use ilios_core::{AuthInfo, NetworkInfo, ProcessInfo};

    fn t0() -> DateTime<Utc> {
        crate::rule::test_epoch()
    }

    fn proc_ev(exe: &str, ts: DateTime<Utc>) -> Event {
        let mut e = Event::new("t", EventCategory::Process, "process_start")
            .at(ts)
            .process(ProcessInfo { exe: Some(exe.into()), ..Default::default() });
        e.host = "h1".into();
        e
    }

    fn quiet_cfg() -> BehaviorConfig {
        let mut c = BehaviorConfig { learning_period_secs: 3600, ..Default::default() };
        c.volume_spike.enabled = false;
        c
    }

    #[test]
    fn first_seen_process_respects_learning() {
        let mut b = BehaviorEngine::new(quiet_cfg());
        assert!(b.process(&proc_ev("/usr/bin/a", t0())).is_empty());
        assert!(b.process(&proc_ev("/usr/bin/b", t0() + Duration::minutes(30))).is_empty());
        let d = b.process(&proc_ev("/tmp/x", t0() + Duration::hours(2)));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].source, DetectionSource::Behavior);
        assert_eq!(d[0].rule_id, "behavior.first_seen_process");
        assert!(d[0].confidence < 0.5);
        assert!(b.process(&proc_ev("/tmp/x", t0() + Duration::hours(3))).is_empty());
        assert!(b.process(&proc_ev("/usr/bin/a", t0() + Duration::hours(3))).is_empty());
    }

    #[test]
    fn disabled_analyzer_is_silent() {
        let mut c = quiet_cfg();
        c.first_seen_process.enabled = false;
        let mut b = BehaviorEngine::new(c);
        b.process(&proc_ev("/usr/bin/a", t0()));
        assert!(b.process(&proc_ev("/tmp/x", t0() + Duration::hours(2))).is_empty());
    }

    fn login(user: &str, ip: &str, ts: DateTime<Utc>) -> Event {
        let mut e = Event::new("t", EventCategory::Authentication, "login_success").at(ts).auth(AuthInfo {
            user: Some(user.into()),
            src_ip: Some(ip.into()),
            ..Default::default()
        });
        e.host = "h1".into();
        e
    }

    #[test]
    fn login_source_and_hours() {
        let mut c = quiet_cfg();
        c.learning_period_secs = 86400;
        c.unusual_login_hours.min_logins = 10;
        let mut b = BehaviorEngine::new(c);
        // Two weeks of 09:00-10:00 logins from the office.
        for day in 0..14 {
            let ts = t0() - Duration::hours(1) + Duration::days(day);
            assert!(b.process(&login("alice", "10.0.0.5", ts)).is_empty(), "day {day}");
        }
        let night = t0() + Duration::days(14) + Duration::hours(13); // 23:00
        let d = b.process(&login("alice", "203.0.113.9", night));
        let ids: Vec<&str> = d.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["behavior.new_login_source", "behavior.unusual_login_hours"]);
        // Localhost logins are not sources.
        assert!(b.process(&login("alice", "127.0.0.1", t0() + Duration::days(14) - Duration::minutes(30))).is_empty());
    }

    #[test]
    fn listening_and_outbound() {
        let mut b = BehaviorEngine::new(quiet_cfg());
        let listen = |port: u16, ts| {
            let mut e = Event::new("t", EventCategory::Network, "listen_start").at(ts).network(NetworkInfo {
                dst_port: Some(port),
                protocol: Some("tcp".into()),
                ..Default::default()
            });
            e.host = "h1".into();
            e
        };
        assert!(b.process(&listen(22, t0())).is_empty());
        assert_eq!(b.process(&listen(4444, t0() + Duration::hours(2))).len(), 1);
        let conn = |port: u16, ts| {
            let mut e = Event::new("t", EventCategory::Network, "connection_open")
                .at(ts)
                .process(ProcessInfo { name: Some("nginx".into()), ..Default::default() })
                .network(NetworkInfo {
                    direction: Some("outbound".into()),
                    dst_ip: Some("10.0.0.1".into()),
                    dst_port: Some(port),
                    ..Default::default()
                });
            e.host = "h1".into();
            e
        };
        assert!(b.process(&conn(5432, t0())).is_empty());
        assert!(b.process(&conn(5432, t0() + Duration::hours(2))).is_empty());
        let d = b.process(&conn(6667, t0() + Duration::hours(2)));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].rule_id, "behavior.new_outbound_destination");
    }

    #[test]
    fn volume_spike_ewma() {
        let mut c = quiet_cfg();
        c.first_seen_process.enabled = false;
        c.volume_spike = VolumeSpikeConfig { min_buckets: 10, min_count: 50, ..Default::default() };
        let mut b = BehaviorEngine::new(c);
        let mk = |ts| {
            let mut e = Event::new("t", EventCategory::Log, "x").at(ts);
            e.host = "h1".into();
            e
        };
        // 20 buckets of 10 events each.
        for bucket in 0..20 {
            for i in 0..10 {
                let ts = t0() + Duration::seconds(bucket * 300 + i);
                assert!(b.process(&mk(ts)).is_empty());
            }
        }
        // Bucket 21: a burst of 200 events -> exactly one detection.
        let mut hits = 0;
        for i in 0..200 {
            hits += b.process(&mk(t0() + Duration::seconds(20 * 300 + i))).len();
        }
        assert_eq!(hits, 1);
    }

    #[test]
    fn state_roundtrip_and_bounds() {
        let mut c = quiet_cfg();
        c.max_entities = 5;
        c.max_values_per_entity = 3;
        let mut b = BehaviorEngine::new(c.clone());
        for i in 0..10 {
            let mut e = proc_ev(&format!("/bin/p{i}"), t0() + Duration::seconds(i));
            e.host = format!("h{}", i % 7);
            b.process(&e);
        }
        for i in 0..10 {
            b.process(&proc_ev(&format!("/bin/q{i}"), t0() + Duration::seconds(100 + i)));
        }
        let st = b.export_state();
        assert!(st.novelty[FIRST_PROC].len() <= 5);
        assert!(st.novelty[FIRST_PROC].values().all(|e| e.values.len() <= 3));
        let json = serde_json::to_string(&st).unwrap();
        let back: BehaviorState = serde_json::from_str(&json).unwrap();
        let mut b2 = BehaviorEngine::new(c);
        b2.import_state(back);
        assert_eq!(b2.export_state(), st);
        // Learned state carries over: a known binary after learning is silent.
        assert!(b2.process(&proc_ev("/bin/q9", t0() + Duration::hours(5))).is_empty());
    }
}
