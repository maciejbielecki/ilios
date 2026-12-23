//! Notification service (ARCHITECTURE.md §6 pipeline step 7).
//!
//! * Channels (`notification_channels`, full config encrypted in
//!   `config_enc`) and policies are loaded into an `ilios_notify::Dispatcher`
//!   and reloaded after every change ([`NotifyService::reload`]).
//! * What deserves a notification is noted in `notification_outbox`, planned
//!   (policies, deduplication, throttling) into `notification_deliveries` and
//!   sent from there: see [`outbox`]. Nothing depends on the domain bus or on
//!   this process staying alive.
//! * Every outcome (`queued | sent | failed | throttled | deduplicated`) is
//!   stored in `notification_deliveries`, an incident gets one `notification`
//!   timeline entry per notification (and one when a later attempt settles
//!   it), and `NotificationDelivery` is published per row and change.
//! * Digests of throttled alerts have no policy and no incident.

pub mod outbox;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ilios_core::Severity;
use ilios_notify::{AddressPolicy, ChannelHandle, ChannelOptions, Dispatcher, Notification, NotificationContext, Policy, Trigger};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;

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
    /// Channels and policies have been read at least once.
    loaded: AtomicBool,
    /// Held while the flood-protection state changes together with its copy
    /// in the database; true once that copy has been read.
    flood: tokio::sync::Mutex<bool>,
    wake_planner: Notify,
    wake_sender: Notify,
    /// Intents given up because no message could be built from them.
    pub plan_failures: AtomicU64,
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
                .fetch_all(&state.db_work)
                .await?;
        let rows = sqlx::query("SELECT id, name, kind, enabled, config_enc FROM notification_channels").fetch_all(&state.db_work).await?;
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
        .fetch_all(&state.db_work)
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
        self.loaded.store(true, Ordering::Release);
        Ok(())
    }

    pub fn channels(&self) -> Vec<ChannelHandle> {
        self.channels.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn policies(&self) -> Vec<Policy> {
        self.policies.read().map(|p| p.clone()).unwrap_or_default()
    }
}

/// Something was added to `notification_outbox`.
pub fn wake(state: &AppState) {
    if let Some(svc) = service(state) {
        svc.wake_planner.notify_one();
    }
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

/// Trimmed, at most `n` characters.
pub fn clip(s: &str, n: usize) -> String {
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
    .fetch_optional(&state.db_work)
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
        "SELECT a.name, a.hostname, a.os_family, a.kind, a.system_id, a.last_seen_at, s.name AS system_name, s.criticality
         FROM agents a JOIN systems s ON s.id = a.system_id WHERE a.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db_work)
    .await?
    else {
        return Ok(None);
    };
    let name: String = r.try_get("name")?;
    let severity = if trigger == Trigger::AgentOffline { Severity::from_i16(r.try_get("criticality")?) } else { Severity::Low };
    let last_seen: Option<chrono::DateTime<chrono::Utc>> = r.try_get("last_seen_at")?;
    let device = r.try_get::<String, _>("kind")? == "device";
    let since =
        |t: Option<chrono::DateTime<chrono::Utc>>| t.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default();
    let (title, body) = if device && trigger == Trigger::AgentOffline {
        (format!("Device {name} is silent"), format!("No syslog message since {}.", since(last_seen)))
    } else if device {
        (format!("Device {name} is back"), "Syslog messages are arriving again.".to_string())
    } else if trigger == Trigger::AgentOffline {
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
    if !device {
        n.os = os_of(Some(r.try_get::<String, _>("os_family")?.as_str()));
    }
    n.url = deep_link(state, &if device { "/devices".to_string() } else { format!("/agents/{id}") });
    let mut ctx = NotificationContext::new(n);
    ctx.system_id = Some(r.try_get("system_id")?);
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
    .fetch_optional(&state.db_work)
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

/// Context for a component of the server that went bad or recovered. The
/// text is part of the intent (`crate::system_status`).
fn system_health_context(state: &AppState, data: &Value) -> NotificationContext {
    let text = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let recovered = data.get("recovered").and_then(Value::as_bool).unwrap_or(false);
    let severity = if recovered { Severity::Low } else { text("severity").parse().unwrap_or(Severity::High) };
    let mut n = Notification::new(Trigger::SystemHealth, severity, text("title"), text("detail"));
    n = n.with_field("Component", text("component"));
    n.url = deep_link(state, "/");
    NotificationContext::new(n)
}

/// Build the message for an intent; `None` when there is nothing to say any
/// more (the incident was deleted, the remediation is decided).
///
/// Every outage, return, recurrence and change of status has an `intent` of
/// its own, stored once with the change. It is news even when the same words
/// were sent a minute ago: dropped as a duplicate, the last message somebody
/// got would say the opposite of what is true.
pub async fn context_for(
    state: &AppState,
    trigger: Trigger,
    subject: Option<Uuid>,
    data: &Value,
    intent: i64,
) -> anyhow::Result<Option<NotificationContext>> {
    if trigger == Trigger::SystemHealth {
        return Ok(Some(system_health_context(state, data)));
    }
    let Some(id) = subject else { return Ok(None) };
    match trigger {
        Trigger::IncidentCreated => {
            let mut ctx = incident_context(state, id, trigger).await?;
            if let (Some(c), Some(hours)) = (&mut ctx, data.get("recurred_after_hours").and_then(Value::as_i64)) {
                c.notification.title = format!("Recurred: {}", c.notification.title);
                c.notification.body = format!("Detected again after {hours} hours without activity.\n{}", c.notification.body);
                c.dedup_discriminator = Some(format!("recurred {intent}"));
            }
            Ok(ctx)
        }
        Trigger::IncidentEscalated | Trigger::IncidentAiAnalyzed => incident_context(state, id, trigger).await,
        Trigger::IncidentStatusChanged => Ok(incident_context(state, id, trigger)
            .await?
            .map(|c| NotificationContext { dedup_discriminator: Some(intent.to_string()), ..c })),
        Trigger::AgentOffline | Trigger::AgentOnline => {
            // per agent, not per system
            let own = Some(format!("{id} {intent}"));
            Ok(agent_context(state, id, trigger).await?.map(|c| NotificationContext { dedup_discriminator: own, ..c }))
        }
        Trigger::RemediationPending => remediation_context(state, id).await,
        Trigger::SystemHealth | Trigger::Test | Trigger::ThrottleDigest | Trigger::MaintenanceSummary | Trigger::Summary => Ok(None),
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
        SettingDef {
            key: outbox::K_RETRY_HOURS,
            description: "Hours a notification is tried again while its channel does not answer. 0 = only the immediate attempts.",
            kind: SettingKind::Int { min: 0, max: 168 },
            default: json!(24),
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
        loaded: AtomicBool::new(false),
        flood: tokio::sync::Mutex::new(false),
        wake_planner: Notify::new(),
        wake_sender: Notify::new(),
        plan_failures: AtomicU64::new(0),
    });
    if let Err(e) = svc.reload(&state).await {
        tracing::error!("loading notification channels and policies: {e:#}");
    }
    state.ext.insert(svc.clone());

    {
        let (st, svc) = (state.clone(), svc.clone());
        state.tasks.spawn("notify.planner", move || outbox::planner(st.clone(), svc.clone()));
    }
    {
        let st = state.clone();
        state.tasks.spawn("notify.sender", move || outbox::sender(st.clone(), svc.clone()));
    }
    Ok(())
}
