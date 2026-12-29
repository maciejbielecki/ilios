//! Notification policies and the [`Dispatcher`] (pipeline step 7: policy
//! matching → deduplication → throttling → delivery with status tracking).
//!
//! The dispatcher keeps the flood-protection state in memory. The server
//! plans with [`Dispatcher::plan`], stores the plan together with
//! [`Dispatcher::export_state`], and sends from its own queue;
//! [`Dispatcher::dispatch`] does both at once and returns one
//! [`DeliveryRecord`] per planned delivery.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Notification, Trigger};
use crate::providers::Channel;
use crate::throttle::{Clock, DedupDecision, DedupEntry, Deduper, SystemClock, Throttle, ThrottleState};

/// A notification policy (row of `notification_policies`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub id: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub triggers: Vec<Trigger>,
    pub min_severity: Severity,
    /// Empty = all systems.
    #[serde(default)]
    pub system_ids: Vec<Uuid>,
    /// Empty = all categories (case-insensitive match).
    #[serde(default)]
    pub categories: Vec<String>,
    pub channel_ids: Vec<Uuid>,
    /// 0 disables throttling.
    pub throttle_window_secs: u32,
    /// 0 disables throttling.
    pub throttle_max: u32,
    /// 0 disables deduplication.
    pub dedup_window_secs: u32,
}

fn yes() -> bool {
    true
}

impl Policy {
    /// A policy with the database defaults (incident_created, medium+, 10 per 300 s, dedup 900 s).
    pub fn new(id: Uuid, channel_ids: Vec<Uuid>) -> Self {
        Policy {
            id,
            name: String::new(),
            enabled: true,
            triggers: vec![Trigger::IncidentCreated],
            min_severity: Severity::Medium,
            system_ids: Vec::new(),
            categories: Vec::new(),
            channel_ids,
            throttle_window_secs: 300,
            throttle_max: 10,
            dedup_window_secs: 900,
        }
    }

    /// Whether the policy applies to the context. [`Trigger::OTHER_TRIGGERS`]
    /// never match. `min_severity` ranks incidents and the work
    /// they cause; it does not apply to `agent_offline` and `system_health`,
    /// which are chosen by naming them: a computer has no severity, only the
    /// criticality of its system (medium unless changed), and a filter on that
    /// would silently keep the alert back. To follow only some computers, set
    /// `system_ids`. When `system_ids` / `categories` are set, a
    /// context without a system / category does not match.
    pub fn matches(&self, ctx: &NotificationContext) -> bool {
        let n = &ctx.notification;
        if !self.enabled || Trigger::OTHER_TRIGGERS.contains(&n.trigger) {
            return false;
        }
        let ranked = !matches!(n.trigger, Trigger::AgentOffline | Trigger::SystemHealth);
        if !self.triggers.contains(&n.trigger) || (ranked && n.severity < self.min_severity) {
            return false;
        }
        if !self.system_ids.is_empty() && !ctx.system_id.is_some_and(|s| self.system_ids.contains(&s)) {
            return false;
        }
        if !self.categories.is_empty()
            && !ctx.category.as_deref().is_some_and(|c| self.categories.iter().any(|p| p.trim().eq_ignore_ascii_case(c.trim())))
        {
            return false;
        }
        true
    }
}

/// A notification plus the routing facts policies match on.
#[derive(Debug, Clone, PartialEq)]
pub struct NotificationContext {
    pub notification: Notification,
    pub incident_id: Option<Uuid>,
    pub system_id: Option<Uuid>,
    /// Incident category (e.g. `authentication`); `None` for non-incident triggers.
    pub category: Option<String>,
    /// Extra deduplication discriminator, e.g. the new status for
    /// `incident_status_changed`, so distinct transitions are not merged.
    pub dedup_discriminator: Option<String>,
}

impl NotificationContext {
    pub fn new(notification: Notification) -> Self {
        NotificationContext { notification, incident_id: None, system_id: None, category: None, dedup_discriminator: None }
    }

    /// What is being deduplicated: the incident, else the system (agent
    /// offline/online), else nothing (no deduplication).
    fn dedup_subject(&self) -> Option<Uuid> {
        self.incident_id.or(self.system_id)
    }
}

/// A configured channel known to the dispatcher.
#[derive(Clone)]
pub struct ChannelHandle {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub channel: Arc<dyn Channel>,
}

/// Value of `notification_deliveries.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Sent,
    Failed,
    Throttled,
    Deduplicated,
}

impl DeliveryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            DeliveryStatus::Sent => "sent",
            DeliveryStatus::Failed => "failed",
            DeliveryStatus::Throttled => "throttled",
            DeliveryStatus::Deduplicated => "deduplicated",
        }
    }
}

/// What the dispatcher decided for one (policy, channel) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanDecision {
    Send,
    Throttled,
    Deduplicated,
}

/// A planned delivery (before sending).
#[derive(Debug, Clone)]
pub struct PlannedDelivery {
    pub policy_id: Option<Uuid>,
    pub channel_id: Uuid,
    pub channel_name: String,
    pub channel_kind: String,
    pub incident_id: Option<Uuid>,
    pub notification: Notification,
    pub decision: PlanDecision,
    /// To be passed to [`Dispatcher::forget`] when the delivery fails for good.
    pub dedup_key: Option<DedupKey>,
}

/// One row for `notification_deliveries`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeliveryRecord {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub policy_id: Option<Uuid>,
    pub channel_id: Uuid,
    pub channel_name: String,
    pub channel_kind: String,
    pub incident_id: Option<Uuid>,
    /// Trigger string (`incident_created`, …, `throttle_digest`).
    pub trigger: String,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub subject: String,
    /// Redacted error text; empty unless failed.
    pub error: String,
    /// [`crate::NotifyError::code`] when failed.
    pub error_code: Option<&'static str>,
    pub provider_message_id: Option<String>,
    pub sent_at: Option<DateTime<Utc>>,
}

/// What a notification is a repeat of.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DedupKey {
    channel: Uuid,
    subject: Uuid,
    trigger: Trigger,
    discriminator: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct FloodState {
    throttle: Throttle<Uuid>,
    dedup: Deduper<DedupKey>,
}

/// Policy evaluation + flood protection + delivery.
pub struct Dispatcher {
    throttle: Mutex<Throttle<Uuid>>,
    dedup: Mutex<Deduper<DedupKey>>,
    clock: Arc<dyn Clock>,
}

impl Default for Dispatcher {
    fn default() -> Self {
        Dispatcher::new()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Dispatcher {
    pub fn new() -> Self {
        Dispatcher::with_clock(Arc::new(SystemClock))
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Dispatcher { throttle: Mutex::new(Throttle::new()), dedup: Mutex::new(Deduper::new()), clock }
    }

    /// The flood-protection state, for storage.
    pub fn export_state(&self) -> serde_json::Value {
        let s = FloodState { throttle: lock(&self.throttle).clone(), dedup: lock(&self.dedup).clone() };
        serde_json::to_value(s).unwrap_or_default()
    }

    /// Replace the flood-protection state by an exported one.
    pub fn import_state(&self, v: serde_json::Value) -> Result<(), serde_json::Error> {
        let s: FloodState = serde_json::from_value(v)?;
        *lock(&self.throttle) = s.throttle;
        *lock(&self.dedup) = s.dedup;
        Ok(())
    }

    /// A planned notification was not delivered: the next one like it is not
    /// a repeat.
    pub fn forget(&self, key: &DedupKey) {
        lock(&self.dedup).forget(key);
    }

    /// Evaluate policies and flood protection for a context. Records the
    /// decisions in the in-memory state (a planned `Send` uses a throttle slot
    /// and a dedup entry). Each channel receives the notification at most once
    /// per call, via the first matching policy that lists it; disabled or
    /// unknown channels are skipped. Pending throttle digests that became due
    /// for a channel are planned before the alert.
    pub fn plan(&self, policies: &[Policy], channels: &[ChannelHandle], ctx: &NotificationContext) -> Vec<PlannedDelivery> {
        let now = self.clock.now();
        let n = &ctx.notification;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut throttle = lock(&self.throttle);
        let mut dedup = lock(&self.dedup);
        for p in policies.iter().filter(|p| p.matches(ctx)) {
            for cid in &p.channel_ids {
                let Some(ch) = channels.iter().find(|c| c.id == *cid) else {
                    tracing::warn!(policy = %p.id, channel = %cid, "notification policy references an unknown channel");
                    continue;
                };
                if !ch.enabled || !seen.insert(*cid) {
                    continue;
                }
                let mk = |notification: Notification, decision, dedup_key| PlannedDelivery {
                    policy_id: Some(p.id),
                    channel_id: ch.id,
                    channel_name: ch.name.clone(),
                    channel_kind: ch.kind.clone(),
                    incident_id: ctx.incident_id,
                    notification,
                    decision,
                    dedup_key,
                };
                let key = ctx.dedup_subject().map(|subject| DedupKey {
                    channel: ch.id,
                    subject,
                    trigger: n.trigger,
                    discriminator: ctx.dedup_discriminator.clone(),
                });
                if let Some(k) = &key {
                    let d = dedup.check(k, now, n.severity, Duration::from_secs(u64::from(p.dedup_window_secs)));
                    if let DedupDecision::Duplicate { .. } = d {
                        out.push(mk(n.clone(), PlanDecision::Deduplicated, None));
                        continue;
                    }
                }
                let adm =
                    throttle.admit_notification(&ch.id, now, n, Duration::from_secs(u64::from(p.throttle_window_secs)), p.throttle_max);
                if let Some(d) = adm.digest {
                    let mut dp = mk(d.to_notification(), PlanDecision::Send, None);
                    dp.incident_id = None;
                    out.push(dp);
                }
                if adm.allowed {
                    out.push(mk(n.clone(), PlanDecision::Send, key));
                } else {
                    // A throttled alert was not delivered: do not let it block a later repeat.
                    if let Some(k) = &key {
                        dedup.forget(k);
                    }
                    out.push(mk(n.clone(), PlanDecision::Throttled, None));
                }
            }
        }
        out
    }

    /// Plan a message that does not depend on policies for the channels `to`.
    /// Flood protection does not apply. Disabled and unknown channels are
    /// skipped.
    pub fn plan_direct(&self, channels: &[ChannelHandle], to: &[Uuid], ctx: &NotificationContext) -> Vec<PlannedDelivery> {
        channels
            .iter()
            .filter(|c| c.enabled && to.contains(&c.id))
            .map(|c| PlannedDelivery {
                policy_id: None,
                channel_id: c.id,
                channel_name: c.name.clone(),
                channel_kind: c.kind.clone(),
                incident_id: ctx.incident_id,
                notification: ctx.notification.clone(),
                decision: PlanDecision::Send,
                dedup_key: None,
            })
            .collect()
    }

    /// [`Dispatcher::plan`], then deliver all `Send` entries concurrently.
    /// Returns one record per planned entry, in plan order.
    pub async fn dispatch(&self, policies: &[Policy], channels: &[ChannelHandle], ctx: &NotificationContext) -> Vec<DeliveryRecord> {
        let plan = self.plan(policies, channels, ctx);
        self.execute(plan, channels).await
    }

    /// Deliver digests whose throttle window has reopened (call periodically).
    pub async fn flush_digests(&self, channels: &[ChannelHandle]) -> Vec<DeliveryRecord> {
        let plan = self.plan_due_digests(channels);
        self.execute(plan, channels).await
    }

    /// Plan the digests whose throttle window has reopened.
    pub fn plan_due_digests(&self, channels: &[ChannelHandle]) -> Vec<PlannedDelivery> {
        let now = self.clock.now();
        let digests = lock(&self.throttle).take_due_digests(now);
        digests
            .into_iter()
            .filter_map(|d| {
                let ch = channels.iter().find(|c| c.id == d.key)?;
                Some(PlannedDelivery {
                    policy_id: None,
                    channel_id: ch.id,
                    channel_name: ch.name.clone(),
                    channel_kind: ch.kind.clone(),
                    incident_id: None,
                    notification: d.to_notification(),
                    decision: PlanDecision::Send,
                    dedup_key: None,
                })
            })
            .collect()
    }

    /// Deliver a plan (from [`Dispatcher::plan`]).
    pub async fn execute(&self, plan: Vec<PlannedDelivery>, channels: &[ChannelHandle]) -> Vec<DeliveryRecord> {
        let futs = plan.into_iter().map(|p| {
            let ch = channels.iter().find(|c| c.id == p.channel_id).map(|c| c.channel.clone());
            async move {
                let base = |status, attempts, error: String, code, pid, sent_at| DeliveryRecord {
                    id: Uuid::now_v7(),
                    ts: Utc::now(),
                    policy_id: p.policy_id,
                    channel_id: p.channel_id,
                    channel_name: p.channel_name.clone(),
                    channel_kind: p.channel_kind.clone(),
                    incident_id: p.incident_id,
                    trigger: p.notification.trigger.as_str().to_string(),
                    status,
                    attempts,
                    subject: p.notification.subject(),
                    error,
                    error_code: code,
                    provider_message_id: pid,
                    sent_at,
                };
                match (p.decision, ch) {
                    (PlanDecision::Throttled, _) => (base(DeliveryStatus::Throttled, 0, String::new(), None, None, None), None),
                    (PlanDecision::Deduplicated, _) => {
                        (base(DeliveryStatus::Deduplicated, 0, String::new(), None, None, None), None)
                    }
                    (PlanDecision::Send, None) => (
                        base(DeliveryStatus::Failed, 0, "channel not available".into(), Some("invalid_config"), None, None),
                        p.dedup_key.clone(),
                    ),
                    (PlanDecision::Send, Some(c)) => match c.deliver(&p.notification).await {
                        Ok(r) => (
                            base(DeliveryStatus::Sent, r.attempts, String::new(), None, r.provider_message_id, Some(Utc::now())),
                            None,
                        ),
                        Err(f) => {
                            tracing::warn!(channel = %p.channel_name, kind = %p.channel_kind, error = %f.error, "notification delivery failed");
                            (
                                base(DeliveryStatus::Failed, f.attempts, f.error.to_string(), Some(f.error.code()), None, None),
                                p.dedup_key.clone(),
                            )
                        }
                    },
                }
            }
        });
        let results = futures::future::join_all(futs).await;
        let mut dedup = lock(&self.dedup);
        results
            .into_iter()
            .map(|(rec, forget)| {
                if let Some(k) = forget {
                    dedup.forget(&k);
                }
                rec
            })
            .collect()
    }

    /// Throttle state of a channel.
    pub fn throttle_state(&self, channel_id: Uuid) -> Option<ThrottleState> {
        lock(&self.throttle).state(&channel_id, self.clock.now())
    }

    /// Dedup state for (channel, incident/system, trigger, discriminator).
    pub fn dedup_state(&self, channel_id: Uuid, subject: Uuid, trigger: Trigger, discriminator: Option<&str>) -> Option<DedupEntry> {
        lock(&self.dedup).state(&DedupKey { channel: channel_id, subject, trigger, discriminator: discriminator.map(str::to_string) })
    }

    /// Drop expired dedup entries (call periodically together with [`Dispatcher::flush_digests`]).
    pub fn prune(&self) {
        lock(&self.dedup).prune(self.clock.now());
    }
}
