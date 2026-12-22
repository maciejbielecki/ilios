//! Notification service (ARCHITECTURE.md §6 pipeline step 7).
//!
//! * Channels (`notification_channels`, full config encrypted in
//!   `config_enc`) and policies are loaded into an `ilios_notify::Dispatcher`
//!   and reloaded after every change ([`NotifyService::reload`]).
//! * A dispatcher task subscribes to the domain bus and maps events to
//!   triggers; each notification is planned and delivered in its own task
//!   (bounded by [`MAX_CONCURRENT_DISPATCHES`]) so the bus is never blocked.
//! * Every outcome (`sent | failed | throttled | deduplicated`) is stored in
//!   `notification_deliveries`, an incident gets one `notification` timeline
//!   entry per dispatch, and `NotificationDelivery` is published per row.
//! * Digests of throttled alerts are flushed and dedup state pruned every
//!   [`FLUSH_INTERVAL`] (digest rows have no policy and no incident).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use ilios_core::Severity;
use ilios_notify::{
    AddressPolicy, ChannelHandle, ChannelOptions, DeliveryRecord, Dispatcher, Notification, NotificationContext, Policy, Trigger,
};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::bus::{DomainEvent, IncidentChange};
use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;

/// Concurrent dispatches (each may wait for provider retries).
pub const MAX_CONCURRENT_DISPATCHES: usize = 16;
/// Interval of digest flushing and dedup pruning.
pub const FLUSH_INTERVAL: Duration = Duration::from_secs(2);
/// Setting holding the UI base URL used for deep links.
pub const K_PUBLIC_BASE_URL: &str = "notifications.public_base_url";
/// Setting: channels may point at loopback and private addresses.
pub const K_ALLOW_PRIVATE: &str = "notifications.allow_private_addresses";

/// Handle registered in `AppState::ext`.
pub struct NotifyService {
    pub dispatcher: Dispatcher,
    channels: RwLock<Vec<ChannelHandle>>,
    policies: RwLock<Vec<Policy>>,
    reload_lock: tokio::sync::Mutex<()>,
    permits: Arc<Semaphore>,
}

impl std::fmt::Debug for NotifyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotifyService")
    }
}

/// The running notification service, if started.
pub fn service(state: &AppState) -> Option<Arc<NotifyService>> {
    state.ext.get::<NotifyService>()
}

/// Decrypt a channel's full configuration.
pub fn open_config(state: &AppState, id: Uuid, enc: &[u8]) -> anyhow::Result<Value> {
    let raw = state.secrets.open_string("notification_channels", "config_enc", &id.to_string(), enc)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Encrypt a channel's full configuration.
pub fn seal_config(state: &AppState, id: Uuid, cfg: &Value) -> anyhow::Result<Vec<u8>> {
    Ok(state.secrets.seal_str("notification_channels", "config_enc", &id.to_string(), &cfg.to_string())?)
}

/// Options every channel is built with.
pub fn channel_options(state: &AppState) -> ChannelOptions {
    let allow_private_addresses = state.settings.get_bool(K_ALLOW_PRIVATE);
    ChannelOptions { address_policy: AddressPolicy { allow_private_addresses }, ..Default::default() }
}

/// Map a `notification_policies` row to the library type.
pub fn policy_from_row(r: &sqlx::postgres::PgRow) -> Result<Policy, sqlx::Error> {
    let triggers: Vec<String> = r.try_get("triggers")?;
    Ok(Policy {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        enabled: r.try_get("enabled")?,
        triggers: triggers.iter().filter_map(|t| t.parse::<Trigger>().ok()).collect(),
        min_severity: Severity::from_i16(r.try_get("min_severity")?),
        system_ids: r.try_get("system_ids")?,
        categories: r.try_get("categories")?,
        channel_ids: r.try_get("channel_ids")?,
        throttle_window_secs: r.try_get::<i32, _>("throttle_window_secs")?.max(0) as u32,
        throttle_max: r.try_get::<i32, _>("throttle_max")?.max(0) as u32,
        dedup_window_secs: r.try_get::<i32, _>("dedup_window_secs")?.max(0) as u32,
    })
}

impl NotifyService {
    /// Reload channels and policies from the database.
    pub async fn reload(&self, state: &AppState) -> anyhow::Result<()> {
        let _g = self.reload_lock.lock().await;
        let disabled: Vec<String> =
            sqlx::query_scalar("SELECT id FROM modules WHERE source = 'builtin' AND id LIKE 'notify.%' AND NOT enabled")
                .fetch_all(&state.db)
                .await?;
        let rows = sqlx::query("SELECT id, name, kind, enabled, config_enc FROM notification_channels").fetch_all(&state.db).await?;
        let mut channels = Vec::new();
        for r in rows {
            let id: Uuid = r.try_get("id")?;
            let name: String = r.try_get("name")?;
            let kind: String = r.try_get("kind")?;
            let enabled: bool = r.try_get("enabled")?;
            let module_off = disabled.iter().any(|m| m.strip_prefix("notify.") == Some(kind.as_str()));
            let cfg = match open_config(state, id, &r.try_get::<Vec<u8>, _>("config_enc")?) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(channel = %name, "cannot decrypt notification channel configuration: {e:#}");
                    continue;
                }
            };
            match ilios_notify::build_channel_with(&kind, &cfg, &channel_options(state)) {
                Ok(ch) => channels.push(ChannelHandle { id, name, kind, enabled: enabled && !module_off, channel: Arc::from(ch) }),
                Err(e) => tracing::warn!(channel = %name, "notification channel not usable: {e}"),
            }
        }
        let policies = sqlx::query(
            "SELECT id, name, enabled, triggers, min_severity, system_ids, categories, channel_ids, throttle_window_secs,
                    throttle_max, dedup_window_secs FROM notification_policies",
        )
        .fetch_all(&state.db)
        .await?
        .iter()
        .map(policy_from_row)
        .collect::<Result<Vec<_>, _>>()?;
        if let Ok(mut c) = self.channels.write() {
            *c = channels;
        }
        if let Ok(mut p) = self.policies.write() {
            *p = policies;
        }
        Ok(())
    }

    pub fn channels(&self) -> Vec<ChannelHandle> {
        self.channels.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn policies(&self) -> Vec<Policy> {
        self.policies.read().map(|p| p.clone()).unwrap_or_default()
    }

    /// Plan + deliver `ctx`, then persist the outcomes.
    pub async fn dispatch(&self, state: &AppState, ctx: NotificationContext) {
        let records = self.dispatcher.dispatch(&self.policies(), &self.channels(), &ctx).await;
        persist(state, &records, ctx.incident_id).await;
    }
}

/// Store delivery records, write the incident timeline, publish bus events.
pub async fn persist(state: &AppState, records: &[DeliveryRecord], incident: Option<Uuid>) {
    let mut stored = Vec::new();
    for r in records {
        let res = sqlx::query(
            "INSERT INTO notification_deliveries (id, ts, policy_id, channel_id, channel_name, channel_kind, incident_id, trigger,
                                                  status, attempts, subject, error, sent_at)
             VALUES ($1, $2, (SELECT id FROM notification_policies WHERE id = $3), (SELECT id FROM notification_channels WHERE id = $4),
                     $5, $6, (SELECT id FROM incidents WHERE id = $7), $8, $9, $10, $11, $12, $13)",
        )
        .bind(r.id)
        .bind(r.ts)
        .bind(r.policy_id)
        .bind(r.channel_id)
        .bind(&r.channel_name)
        .bind(&r.channel_kind)
        .bind(r.incident_id)
        .bind(&r.trigger)
        .bind(r.status.as_str())
        .bind(i32::try_from(r.attempts).unwrap_or(i32::MAX))
        .bind(r.subject.chars().take(500).collect::<String>())
        .bind(error_text(r))
        .bind(r.sent_at)
        .execute(&state.db)
        .await;
        match res {
            Ok(_) => {
                state.bus.publish(DomainEvent::NotificationDelivery { delivery_id: r.id });
                stored.push(r);
            }
            Err(e) => tracing::error!(channel = %r.channel_name, "notification delivery record not stored: {e}"),
        }
    }
    let Some(incident) = incident else { return };
    let for_incident: Vec<&&DeliveryRecord> = stored.iter().filter(|r| r.incident_id == Some(incident)).collect();
    if for_incident.is_empty() {
        return;
    }
    let parts: Vec<String> = for_incident.iter().map(|r| format!("{} ({})", r.channel_name, r.status.as_str())).collect();
    let data = json!({
        "trigger": for_incident[0].trigger,
        "deliveries": for_incident.iter().map(|r| json!({
            "id": r.id, "channel_id": r.channel_id, "channel": r.channel_name, "kind": r.channel_kind,
            "status": r.status.as_str(), "attempts": r.attempts,
        })).collect::<Vec<_>>(),
    });
    crate::ai_service::worker::timeline(
        &state.db,
        incident,
        "notification",
        "system",
        None,
        "notifications",
        &format!("Notification {}: {}", for_incident[0].trigger, parts.join(", ")),
        data,
    )
    .await;
}

/// Stored error text: redacted message plus the classified error code.
fn error_text(r: &DeliveryRecord) -> String {
    let t = match r.error_code {
        Some(code) if !r.error.is_empty() => format!("[{code}] {}", r.error),
        _ => r.error.clone(),
    };
    t.chars().take(2000).collect()
}

/// Deep link `<public_base_url><path>` when the setting holds an http(s) URL.
pub fn deep_link(state: &AppState, path: &str) -> Option<String> {
    let base = state.settings.get_string(K_PUBLIC_BASE_URL);
    let base = base.trim().trim_end_matches('/');
    if base.is_empty() || !(base.starts_with("https://") || base.starts_with("http://")) {
        return None;
    }
    Some(format!("{base}{path}"))
}

/// `INC-000042`.
pub fn incident_ref(number: i64) -> String {
    format!("INC-{number:06}")
}

fn os_of(s: Option<&str>) -> Option<ilios_core::OsFamily> {
    match s {
        Some("windows") => Some(ilios_core::OsFamily::Windows),
        Some("linux") => Some(ilios_core::OsFamily::Linux),
        _ => None,
    }
}

fn clip(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= n { t.to_string() } else { format!("{}…", t.chars().take(n).collect::<String>()) }
}

/// Build the context for an incident trigger from real incident data.
pub async fn incident_context(state: &AppState, id: Uuid, trigger: Trigger) -> anyhow::Result<Option<NotificationContext>> {
    let Some(r) = sqlx::query(
        "SELECT i.number, i.title, i.description, i.severity, i.confidence, i.category, i.status, i.system_id, i.host, i.rule_id,
                i.event_count, i.ai_status, i.ai_summary, s.name AS system_name, a.hostname, a.os_family
         FROM incidents i JOIN systems s ON s.id = i.system_id LEFT JOIN agents a ON a.id = i.agent_id WHERE i.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Ok(None);
    };
    let severity = Severity::from_i16(r.try_get("severity")?);
    let status: String = r.try_get("status")?;
    let category: String = r.try_get("category")?;
    let ai_status: String = r.try_get("ai_status")?;
    let description: String = r.try_get("description")?;
    let ai_summary: String = r.try_get("ai_summary")?;
    let body = match trigger {
        Trigger::IncidentAiAnalyzed => format!("AI analysis ({ai_status}, advisory): {}", clip(&ai_summary, 1200)),
        Trigger::IncidentStatusChanged => format!("Status is now {status}.\n{}", clip(&description, 800)),
        _ => clip(&description, 1200),
    };
    let mut n = Notification::new(trigger, severity, r.try_get::<String, _>("title")?, body);
    n.incident_ref = Some(incident_ref(r.try_get("number")?));
    n.system = Some(r.try_get("system_name")?);
    let hostname: Option<String> = r.try_get("hostname")?;
    let host: String = r.try_get("host")?;
    n.host = hostname.filter(|h| !h.is_empty()).or(Some(host)).filter(|h| !h.is_empty());
    n.os = os_of(r.try_get::<Option<String>, _>("os_family")?.as_deref());
    n.url = deep_link(state, &format!("/incidents/{id}"));
    if let Some(rule) = r.try_get::<Option<String>, _>("rule_id")?.filter(|s| !s.is_empty()) {
        n = n.with_field("Rule", rule);
    }
    if !category.is_empty() {
        n = n.with_field("Category", category.clone());
    }
    n = n
        .with_field("Status", status.clone())
        .with_field("Confidence", format!("{:.2}", r.try_get::<f32, _>("confidence")?))
        .with_field("Events", r.try_get::<i32, _>("event_count")?.to_string());
    let mut ctx = NotificationContext::new(n);
    ctx.incident_id = Some(id);
    ctx.system_id = Some(r.try_get("system_id")?);
    ctx.category = (!category.is_empty()).then_some(category);
    ctx.dedup_discriminator = match trigger {
        Trigger::IncidentStatusChanged => Some(status),
        Trigger::IncidentAiAnalyzed => Some(ai_status),
        // each escalation is a new severity level; the library lets escalations through anyway
        Trigger::IncidentEscalated => Some(severity.as_str().to_string()),
        _ => None,
    };
    Ok(Some(ctx))
}

/// Context for agent online/offline. Offline severity follows the system's
/// criticality; back-online is `low`.
pub async fn agent_context(state: &AppState, id: Uuid, trigger: Trigger) -> anyhow::Result<Option<NotificationContext>> {
    let Some(r) = sqlx::query(
        "SELECT a.name, a.hostname, a.os_family, a.system_id, a.last_seen_at, s.name AS system_name, s.criticality
         FROM agents a JOIN systems s ON s.id = a.system_id WHERE a.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Ok(None);
    };
    let name: String = r.try_get("name")?;
    let severity = if trigger == Trigger::AgentOffline { Severity::from_i16(r.try_get("criticality")?) } else { Severity::Low };
    let last_seen: Option<chrono::DateTime<chrono::Utc>> = r.try_get("last_seen_at")?;
    let (title, body) = if trigger == Trigger::AgentOffline {
        (
            format!("Agent {name} is offline"),
            match last_seen {
                Some(t) => format!("No heartbeat since {}.", t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                None => "The agent has not reported a heartbeat.".to_string(),
            },
        )
    } else {
        (format!("Agent {name} is back online"), "The agent is reporting again.".to_string())
    };
    let mut n = Notification::new(trigger, severity, title, body);
    n.system = Some(r.try_get("system_name")?);
    n.host = Some(r.try_get::<String, _>("hostname")?).filter(|h| !h.is_empty());
    n.os = os_of(Some(r.try_get::<String, _>("os_family")?.as_str()));
    n.url = deep_link(state, &format!("/agents/{id}"));
    let mut ctx = NotificationContext::new(n);
    ctx.system_id = Some(r.try_get("system_id")?);
    // dedup per agent, not per system
    ctx.dedup_discriminator = Some(id.to_string());
    Ok(Some(ctx))
}

/// Context for a remediation awaiting approval.
pub async fn remediation_context(state: &AppState, id: Uuid) -> anyhow::Result<Option<NotificationContext>> {
    let Some(r) = sqlx::query(
        "SELECT r.action_type, r.status, r.rationale, r.proposed_by_type, r.proposed_by, r.incident_id,
                i.number, i.title, i.severity, i.category, i.system_id, s.name AS system_name
         FROM remediation_actions r LEFT JOIN incidents i ON i.id = r.incident_id LEFT JOIN systems s ON s.id = i.system_id
         WHERE r.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Ok(None);
    };
    let status: String = r.try_get("status")?;
    if status != "proposed" {
        return Ok(None);
    }
    let action: String = r.try_get("action_type")?;
    let severity = r.try_get::<Option<i16>, _>("severity")?.map(Severity::from_i16).unwrap_or(Severity::Medium);
    let by_type: String = r.try_get("proposed_by_type")?;
    let by: Option<String> = r.try_get("proposed_by")?;
    let mut n = Notification::new(
        Trigger::RemediationPending,
        severity,
        format!("Remediation awaiting approval: {action}"),
        format!(
            "Proposed by {}{}.\n{}",
            by_type,
            by.map(|b| format!(" ({b})")).unwrap_or_default(),
            clip(&r.try_get::<String, _>("rationale")?, 800)
        ),
    );
    let incident: Option<Uuid> = r.try_get("incident_id")?;
    if let Some(num) = r.try_get::<Option<i64>, _>("number")? {
        n.incident_ref = Some(incident_ref(num));
    }
    n.system = r.try_get("system_name")?;
    if let Some(title) = r.try_get::<Option<String>, _>("title")? {
        n = n.with_field("Incident", title);
    }
    n = n.with_field("Action", action);
    n.url = incident.and_then(|i| deep_link(state, &format!("/incidents/{i}")));
    let category: Option<String> = r.try_get("category")?;
    let mut ctx = NotificationContext::new(n);
    ctx.incident_id = incident;
    ctx.system_id = r.try_get("system_id")?;
    ctx.category = category.filter(|c| !c.is_empty());
    ctx.dedup_discriminator = Some(id.to_string());
    Ok(Some(ctx))
}

/// Map a bus event to a notification context.
pub async fn context_for(state: &AppState, ev: &DomainEvent) -> anyhow::Result<Option<NotificationContext>> {
    match ev {
        DomainEvent::IncidentCreated { incident_id } => incident_context(state, *incident_id, Trigger::IncidentCreated).await,
        DomainEvent::IncidentUpdated { incident_id, change: IncidentChange::Escalated } => {
            incident_context(state, *incident_id, Trigger::IncidentEscalated).await
        }
        DomainEvent::IncidentUpdated { incident_id, change: IncidentChange::StatusChanged } => {
            incident_context(state, *incident_id, Trigger::IncidentStatusChanged).await
        }
        DomainEvent::AiAnalysisCompleted { incident_id, .. } => incident_context(state, *incident_id, Trigger::IncidentAiAnalyzed).await,
        DomainEvent::AgentOffline { agent_id } => agent_context(state, *agent_id, Trigger::AgentOffline).await,
        DomainEvent::AgentOnline { agent_id } => agent_context(state, *agent_id, Trigger::AgentOnline).await,
        DomainEvent::RemediationProposed { remediation_id, .. } => remediation_context(state, *remediation_id).await,
        _ => Ok(None),
    }
}

/// Settings owned by this service.
pub fn setting_defs() -> Vec<SettingDef> {
    vec![
        SettingDef {
            key: K_PUBLIC_BASE_URL,
            description: "Base URL of the ILIOS UI used for links in notifications (e.g. https://ilios.example.org); empty = no links.",
            kind: SettingKind::Str { max_len: 256 },
            default: json!(""),
        },
        SettingDef {
            key: K_ALLOW_PRIVATE,
            description: "Notification channels may send to loopback and private addresses (a relay, Gotify or ntfy in your own network). \
                          Turn it off when people who edit channels must not reach internal services. Link-local and cloud metadata \
                          addresses are always refused.",
            kind: SettingKind::Bool,
            default: json!(true),
        },
    ]
}

/// Start the notification service.
pub async fn start(state: AppState) -> anyhow::Result<()> {
    state.settings.register(setting_defs());
    ilios_notify::ensure_crypto_provider();
    let svc = Arc::new(NotifyService {
        dispatcher: Dispatcher::new(),
        channels: RwLock::new(Vec::new()),
        policies: RwLock::new(Vec::new()),
        reload_lock: tokio::sync::Mutex::new(()),
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DISPATCHES)),
    });
    if let Err(e) = svc.reload(&state).await {
        tracing::error!("loading notification channels and policies: {e:#}");
    }
    state.ext.insert(svc.clone());

    // bus → dispatch
    let mut bus = state.bus.subscribe();
    {
        let (st, svc) = (state.clone(), svc.clone());
        tokio::spawn(async move {
            loop {
                match bus.recv().await {
                    Ok(ev) => {
                        let relevant = matches!(
                            ev,
                            DomainEvent::IncidentCreated { .. }
                                | DomainEvent::IncidentUpdated { change: IncidentChange::Escalated | IncidentChange::StatusChanged, .. }
                                | DomainEvent::AiAnalysisCompleted { .. }
                                | DomainEvent::AgentOffline { .. }
                                | DomainEvent::AgentOnline { .. }
                                | DomainEvent::RemediationProposed { .. }
                        );
                        if !relevant || svc.policies().is_empty() {
                            continue;
                        }
                        let Ok(permit) = svc.permits.clone().acquire_owned().await else { break };
                        let (st, svc) = (st.clone(), svc.clone());
                        tokio::spawn(async move {
                            match context_for(&st, &ev).await {
                                Ok(Some(ctx)) => svc.dispatch(&st, ctx).await,
                                Ok(None) => {}
                                Err(e) => tracing::warn!(event = ev.type_name(), "notification not built: {e:#}"),
                            }
                            drop(permit);
                        });
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(missed = n, "notification dispatcher lagged behind the domain bus; some notifications were skipped");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
                if st.db.is_closed() {
                    break;
                }
            }
        });
    }

    // digests + pruning
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(FLUSH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if state.db.is_closed() {
                break;
            }
            let records = svc.dispatcher.flush_digests(&svc.channels()).await;
            if !records.is_empty() {
                persist(&state, &records, None).await;
            }
            svc.dispatcher.prune();
        }
    });
    Ok(())
}
