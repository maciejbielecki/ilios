//! Flood protection: a sliding-window [`Throttle`] with suppression digests,
//! and a [`Deduper`] for repeated incident notifications.
//!
//! Both are pure in-memory state machines. Every method takes the current
//! time explicitly, so they are deterministic and testable without sleeping;
//! [`Clock`] lets the [`crate::Dispatcher`] use a manual clock in tests.
//! Both can be serialized, so that a restart neither repeats a notification
//! nor forgets a pending digest ([`crate::Dispatcher::export_state`]).

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use serde::{Deserialize, Serialize};

use crate::model::{Field, Notification, Trigger};

/// Source of the current time.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Manually advanced clock for tests and simulations.
#[derive(Debug)]
pub struct ManualClock(Mutex<DateTime<Utc>>);

impl ManualClock {
    pub fn new(start: DateTime<Utc>) -> Self {
        ManualClock(Mutex::new(start))
    }
    pub fn set(&self, t: DateTime<Utc>) {
        if let Ok(mut g) = self.0.lock() {
            *g = t;
        }
    }
    pub fn advance(&self, d: Duration) {
        if let Ok(mut g) = self.0.lock() {
            *g += chrono::Duration::from_std(d).unwrap_or(chrono::Duration::zero());
        }
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        self.0.lock().map(|g| *g).unwrap_or_else(|p| *p.into_inner())
    }
}

/// Maps with structured keys as a list of pairs (JSON objects need text keys).
mod pairs {
    use std::collections::HashMap;
    use std::hash::Hash;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &HashMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m)
    }

    pub fn deserialize<'de, K, V, D>(d: D) -> Result<HashMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Eq + Hash,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
    }
}

fn chrono_dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

/// Counts of suppressed alerts per severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SeverityCounts([u32; 5]);

impl SeverityCounts {
    pub fn add(&mut self, s: Severity) {
        self.0[s as usize] = self.0[s as usize].saturating_add(1);
    }
    pub fn get(&self, s: Severity) -> u32 {
        self.0[s as usize]
    }
    pub fn total(&self) -> u32 {
        self.0.iter().sum()
    }
    /// Highest severity with a non-zero count.
    pub fn max(&self) -> Option<Severity> {
        Severity::ALL.iter().rev().copied().find(|s| self.get(*s) > 0)
    }
    /// `critical 1, high 3` (highest first, zeros omitted).
    pub fn breakdown(&self) -> String {
        Severity::ALL.iter().rev().filter(|s| self.get(**s) > 0).map(|s| format!("{s} {}", self.get(*s))).collect::<Vec<_>>().join(", ")
    }
}

/// Summary of alerts suppressed by the throttle, emitted once the window reopens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Digest<K> {
    pub key: K,
    pub suppressed: u32,
    pub by_severity: SeverityCounts,
    pub first_suppressed_at: DateTime<Utc>,
    pub last_suppressed_at: DateTime<Utc>,
    pub emitted_at: DateTime<Utc>,
    pub window: Duration,
    pub max: u32,
}

impl<K> Digest<K> {
    /// Minutes covered by the digest (since the first suppressed alert, at least 1).
    pub fn minutes(&self) -> i64 {
        let secs = (self.emitted_at - self.first_suppressed_at).num_seconds().max(1);
        (secs + 59) / 60
    }

    /// The digest as a notification ("N further alerts suppressed in the last M minutes").
    pub fn to_notification(&self) -> Notification {
        let sev = self.by_severity.max().unwrap_or(Severity::Info);
        let title = format!(
            "{} further alert{} suppressed in the last {} minute{}",
            self.suppressed,
            if self.suppressed == 1 { "" } else { "s" },
            self.minutes(),
            if self.minutes() == 1 { "" } else { "s" }
        );
        let body = format!(
            "Flood protection held back {} notification{} for this channel (limit: {} per {} s). \
             Breakdown by severity: {}. See the ILIOS incident list for details.",
            self.suppressed,
            if self.suppressed == 1 { "" } else { "s" },
            self.max,
            self.window.as_secs(),
            self.by_severity.breakdown()
        );
        let mut n = Notification::new(Trigger::ThrottleDigest, sev, title, body);
        n.ts = self.emitted_at;
        for s in Severity::ALL.iter().rev() {
            let c = self.by_severity.get(*s);
            if c > 0 {
                n.fields.push(Field::new(s.as_str(), c.to_string()));
            }
        }
        n
    }
}

/// Outcome of [`Throttle::admit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission<K> {
    /// Whether the current alert may be delivered now.
    pub allowed: bool,
    /// A digest that must be delivered before the current alert (the window
    /// reopened while suppressed alerts were pending). It already used a slot.
    pub digest: Option<Digest<K>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Lane {
    sent: VecDeque<DateTime<Utc>>,
    suppressed: SeverityCounts,
    first_suppressed: Option<DateTime<Utc>>,
    last_suppressed: Option<DateTime<Utc>>,
    window: Duration,
    max: u32,
}

impl Lane {
    fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now - chrono_dur(self.window);
        while self.sent.front().is_some_and(|t| *t <= cutoff) {
            self.sent.pop_front();
        }
    }
    fn has_slot(&self) -> bool {
        (self.sent.len() as u64) < u64::from(self.max)
    }
}

/// Inspectable state of one throttle key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThrottleState {
    pub sent_in_window: u32,
    pub suppressed_pending: u32,
    pub window: Duration,
    pub max: u32,
    /// When the next slot frees up (None if a slot is free now).
    pub next_slot_at: Option<DateTime<Utc>>,
}

/// At most `max` deliveries per key per sliding `window`; excess alerts are
/// counted and summarised in one [`Digest`] when the window reopens.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "K: Serialize", deserialize = "K: Deserialize<'de> + Eq + Hash"))]
pub struct Throttle<K> {
    #[serde(with = "pairs")]
    lanes: HashMap<K, Lane>,
}

impl<K> Default for Throttle<K> {
    fn default() -> Self {
        Throttle { lanes: HashMap::new() }
    }
}

impl<K: Eq + Hash + Clone> Throttle<K> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide whether an alert of `severity` for `key` may be sent at `now`,
    /// under a limit of `max` per `window`. `max == 0` or a zero window
    /// disables throttling for the call. Allowed alerts consume a slot.
    pub fn admit(&mut self, key: &K, now: DateTime<Utc>, severity: Severity, window: Duration, max: u32) -> Admission<K> {
        if max == 0 || window.is_zero() {
            return Admission { allowed: true, digest: None };
        }
        let lane = self.lanes.entry(key.clone()).or_insert_with(|| Lane {
            sent: VecDeque::new(),
            suppressed: SeverityCounts::default(),
            first_suppressed: None,
            last_suppressed: None,
            window,
            max,
        });
        lane.window = window;
        lane.max = max;
        lane.prune(now);
        let digest = Self::emit_if_due(key, lane, now);
        if lane.has_slot() {
            lane.sent.push_back(now);
            Admission { allowed: true, digest }
        } else {
            lane.suppressed.add(severity);
            lane.first_suppressed.get_or_insert(now);
            lane.last_suppressed = Some(now);
            Admission { allowed: false, digest }
        }
    }

    fn emit_if_due(key: &K, lane: &mut Lane, now: DateTime<Utc>) -> Option<Digest<K>> {
        if lane.suppressed.total() == 0 || !lane.has_slot() {
            return None;
        }
        let d = Digest {
            key: key.clone(),
            suppressed: lane.suppressed.total(),
            by_severity: lane.suppressed,
            first_suppressed_at: lane.first_suppressed.unwrap_or(now),
            last_suppressed_at: lane.last_suppressed.unwrap_or(now),
            emitted_at: now,
            window: lane.window,
            max: lane.max,
        };
        lane.suppressed = SeverityCounts::default();
        lane.first_suppressed = None;
        lane.last_suppressed = None;
        lane.sent.push_back(now);
        Some(d)
    }

    /// Digests whose window has reopened (call periodically, e.g. every 30 s).
    /// Also forgets idle keys.
    pub fn take_due_digests(&mut self, now: DateTime<Utc>) -> Vec<Digest<K>> {
        let mut out = Vec::new();
        for (k, lane) in self.lanes.iter_mut() {
            lane.prune(now);
            if let Some(d) = Self::emit_if_due(k, lane, now) {
                out.push(d);
            }
        }
        self.lanes.retain(|_, l| !l.sent.is_empty() || l.suppressed.total() > 0);
        out
    }

    /// Current state of a key (after pruning at `now`).
    pub fn state(&self, key: &K, now: DateTime<Utc>) -> Option<ThrottleState> {
        let mut lane = self.lanes.get(key)?.clone();
        lane.prune(now);
        Some(ThrottleState {
            sent_in_window: lane.sent.len() as u32,
            suppressed_pending: lane.suppressed.total(),
            window: lane.window,
            max: lane.max,
            next_slot_at: if lane.has_slot() { None } else { lane.sent.front().map(|t| *t + chrono_dur(lane.window)) },
        })
    }

    /// Number of tracked keys.
    pub fn len(&self) -> usize {
        self.lanes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lanes.is_empty()
    }
}

/// Outcome of [`Deduper::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupDecision {
    /// Not seen within the window: send (recorded).
    Send,
    /// Seen within the window but with a higher severity now: send (recorded).
    Escalated { previous: Severity },
    /// Seen within the window with the same or higher severity: hold back.
    Duplicate { last_sent_at: DateTime<Utc>, severity: Severity },
}

impl DedupDecision {
    pub fn should_send(&self) -> bool {
        !matches!(self, DedupDecision::Duplicate { .. })
    }
}

/// Inspectable dedup entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupEntry {
    pub last_sent_at: DateTime<Utc>,
    pub severity: Severity,
    pub window: Duration,
}

/// Suppresses repeats of the same key (e.g. channel + incident + trigger)
/// within a window, unless the severity escalated.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "K: Serialize", deserialize = "K: Deserialize<'de> + Eq + Hash"))]
pub struct Deduper<K> {
    #[serde(with = "pairs")]
    entries: HashMap<K, DedupEntry>,
}

impl<K> Default for Deduper<K> {
    fn default() -> Self {
        Deduper { entries: HashMap::new() }
    }
}

impl<K: Eq + Hash + Clone> Deduper<K> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check and (when sending) record. A zero window disables deduplication.
    pub fn check(&mut self, key: &K, now: DateTime<Utc>, severity: Severity, window: Duration) -> DedupDecision {
        if window.is_zero() {
            return DedupDecision::Send;
        }
        let decision = match self.entries.get(key) {
            Some(e) if now - e.last_sent_at < chrono_dur(window) => {
                if severity > e.severity {
                    DedupDecision::Escalated { previous: e.severity }
                } else {
                    DedupDecision::Duplicate { last_sent_at: e.last_sent_at, severity: e.severity }
                }
            }
            _ => DedupDecision::Send,
        };
        if decision.should_send() {
            self.entries.insert(key.clone(), DedupEntry { last_sent_at: now, severity, window });
        }
        decision
    }

    /// Forget a key (e.g. after a failed delivery, so the next attempt is not
    /// treated as a duplicate).
    pub fn forget(&mut self, key: &K) {
        self.entries.remove(key);
    }

    /// Drop entries whose window has passed.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        self.entries.retain(|_, e| now - e.last_sent_at < chrono_dur(e.window));
    }

    pub fn state(&self, key: &K) -> Option<DedupEntry> {
        self.entries.get(key).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().with_timezone(&Utc)
    }
    fn at(secs: i64) -> DateTime<Utc> {
        t0() + chrono::Duration::seconds(secs)
    }
    const W: Duration = Duration::from_secs(300);

    #[test]
    fn throttle_allows_max_then_suppresses_then_digests() {
        let mut th = Throttle::new();
        let k = "chan";
        for i in 0..3 {
            let a = th.admit(&k, at(i), Severity::Medium, W, 3);
            assert!(a.allowed && a.digest.is_none(), "alert {i}");
        }
        assert!(!th.admit(&k, at(10), Severity::High, W, 3).allowed);
        assert!(!th.admit(&k, at(20), Severity::Critical, W, 3).allowed);
        assert!(!th.admit(&k, at(30), Severity::High, W, 3).allowed);
        let st = th.state(&k, at(30)).unwrap();
        assert_eq!(st.sent_in_window, 3);
        assert_eq!(st.suppressed_pending, 3);
        assert_eq!(st.next_slot_at, Some(at(300)));
        // Still closed just before the first slot expires.
        assert!(th.take_due_digests(at(299)).is_empty());
        // Window reopens: one digest, which uses the freed slot.
        let d = th.take_due_digests(at(300));
        assert_eq!(d.len(), 1);
        let d = &d[0];
        assert_eq!(d.suppressed, 3);
        assert_eq!(d.by_severity.get(Severity::High), 2);
        assert_eq!(d.by_severity.get(Severity::Critical), 1);
        assert_eq!(d.by_severity.breakdown(), "critical 1, high 2");
        assert_eq!(d.minutes(), 5);
        let n = d.to_notification();
        assert_eq!(n.trigger, Trigger::ThrottleDigest);
        assert_eq!(n.severity, Severity::Critical);
        assert_eq!(n.title, "3 further alerts suppressed in the last 5 minutes");
        // No second digest.
        assert!(th.take_due_digests(at(301)).is_empty());
        assert_eq!(th.state(&k, at(301)).unwrap().suppressed_pending, 0);
    }

    #[test]
    fn digest_is_emitted_inline_when_next_alert_arrives() {
        let mut th = Throttle::new();
        let k = 1u32;
        assert!(th.admit(&k, at(0), Severity::Low, W, 1).allowed);
        assert!(!th.admit(&k, at(1), Severity::Low, W, 1).allowed);
        // At 300 the only slot frees; the digest takes it, so the new alert is suppressed.
        let a = th.admit(&k, at(300), Severity::High, W, 1);
        assert!(!a.allowed);
        assert_eq!(a.digest.as_ref().unwrap().suppressed, 1);
        // With max 2 both digest and alert fit.
        let mut th2 = Throttle::new();
        assert!(th2.admit(&k, at(0), Severity::Low, W, 2).allowed);
        assert!(th2.admit(&k, at(1), Severity::Low, W, 2).allowed);
        assert!(!th2.admit(&k, at(2), Severity::Low, W, 2).allowed);
        let a = th2.admit(&k, at(301), Severity::Low, W, 2);
        assert!(a.allowed);
        assert!(a.digest.is_some());
    }

    #[test]
    fn sliding_window_and_disable() {
        let mut th = Throttle::new();
        let k = "c";
        assert!(th.admit(&k, at(0), Severity::Info, W, 2).allowed);
        assert!(th.admit(&k, at(200), Severity::Info, W, 2).allowed);
        assert!(!th.admit(&k, at(299), Severity::Info, W, 2).allowed);
        assert!(th.admit(&k, at(301), Severity::Info, W, 2).digest.is_some()); // slot of t=0 freed
        for i in 0..100 {
            assert!(th.admit(&"other", at(i), Severity::Info, W, 0).allowed);
        }
        assert!(th.state(&"other", at(0)).is_none());
        // the alert suppressed at 301 still yields a digest, then the idle key is forgotten
        assert_eq!(th.take_due_digests(at(10_000)).len(), 1);
        assert!(th.take_due_digests(at(20_000)).is_empty());
        assert!(th.is_empty());
    }

    #[test]
    fn dedup_window_and_escalation() {
        let mut d = Deduper::new();
        let k = ("chan", "INC-1", Trigger::IncidentCreated);
        assert_eq!(d.check(&k, at(0), Severity::Medium, W), DedupDecision::Send);
        assert!(matches!(d.check(&k, at(10), Severity::Medium, W), DedupDecision::Duplicate { .. }));
        assert!(matches!(d.check(&k, at(20), Severity::Low, W), DedupDecision::Duplicate { .. }));
        assert_eq!(d.check(&k, at(30), Severity::High, W), DedupDecision::Escalated { previous: Severity::Medium });
        assert_eq!(d.state(&k).unwrap().severity, Severity::High);
        // window restarts at the escalated send (t=30)
        assert!(matches!(d.check(&k, at(329), Severity::High, W), DedupDecision::Duplicate { .. }));
        assert_eq!(d.check(&k, at(330), Severity::High, W), DedupDecision::Send);
        d.forget(&k);
        assert_eq!(d.check(&k, at(331), Severity::High, W), DedupDecision::Send);
        assert_eq!(d.check(&k, at(332), Severity::High, Duration::ZERO), DedupDecision::Send);
        d.prune(at(10_000));
        assert!(d.is_empty());
    }

    #[test]
    fn manual_clock() {
        let c = ManualClock::new(t0());
        c.advance(Duration::from_secs(90));
        assert_eq!(c.now(), at(90));
    }
}
