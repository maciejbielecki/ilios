//! Health of built-in server modules, computed from live data.
//!
//! * `core.server`: healthy while the server runs (it answers the request).
//! * `ai.<kind>`: from the last connection test of the enabled providers of
//!   that kind (failed test → degraded, never tested → stopped "not tested").
//! * `ai.analysis`: healthy when AI is enabled and a classification or
//!   investigation route is usable, otherwise stopped/degraded with the reason.
//! * `notify.<kind>`: degraded when the latest delivery of an enabled channel
//!   of that kind failed; stopped when no channel of that kind is configured.
//! * other built-ins (pipeline modules): their stored health, else healthy
//!   when enabled (they run inside the server process).
//! * disabled modules: `disabled`.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use ilios_ai::AiTask;
use ilios_core::{HealthState, ModuleHealth};
use serde_json::Value;
use sqlx::Row;

use crate::state::AppState;

fn h(state: HealthState, detail: impl Into<String>, since: Option<DateTime<Utc>>) -> ModuleHealth {
    ModuleHealth { state, detail: detail.into(), since, ..Default::default() }
}

/// Facts the computation needs, loaded once per call.
#[derive(Default)]
pub struct Facts {
    /// kind → (ok, failed, untested) counts of enabled providers + latest test time/error
    providers: HashMap<String, ProviderFacts>,
    /// kind → (channels, latest delivery status per channel)
    channels: HashMap<String, ChannelFacts>,
    ai_enabled: bool,
    ai_route: bool,
}

#[derive(Default)]
struct ProviderFacts {
    ok: u32,
    failed: u32,
    untested: u32,
    last_error: String,
    last_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct ChannelFacts {
    enabled: u32,
    failing: Vec<String>,
    last_error: String,
    last_at: Option<DateTime<Utc>>,
    delivered: u32,
}

pub async fn load_facts(state: &AppState) -> anyhow::Result<Facts> {
    let mut f = Facts::default();
    for r in sqlx::query("SELECT kind, last_test_at, last_test_ok, last_test_detail FROM llm_providers WHERE enabled")
        .fetch_all(&state.db)
        .await?
    {
        let kind: String = r.try_get("kind")?;
        let e = f.providers.entry(kind).or_default();
        let at: Option<DateTime<Utc>> = r.try_get("last_test_at")?;
        match r.try_get::<Option<bool>, _>("last_test_ok")? {
            Some(true) => e.ok += 1,
            Some(false) => {
                e.failed += 1;
                e.last_error = r.try_get("last_test_detail")?;
            }
            None => e.untested += 1,
        }
        if at > e.last_at {
            e.last_at = at;
        }
    }
    let rows = sqlx::query(
        "SELECT c.name, c.kind, d.status, d.error, d.ts FROM notification_channels c
         LEFT JOIN LATERAL (SELECT status, error, ts FROM notification_deliveries
                            WHERE channel_id = c.id AND (status IN ('sent', 'failed') OR (status = 'queued' AND attempts > 0))
                            ORDER BY ts DESC LIMIT 1) d ON true
         WHERE c.enabled",
    )
    .fetch_all(&state.db)
    .await?;
    for r in rows {
        let kind: String = r.try_get("kind")?;
        let e = f.channels.entry(kind).or_default();
        e.enabled += 1;
        let at: Option<DateTime<Utc>> = r.try_get("ts")?;
        match r.try_get::<Option<String>, _>("status")?.as_deref() {
            // 'queued' after an attempt: it failed and is tried again
            Some("failed" | "queued") => {
                e.failing.push(r.try_get("name")?);
                e.last_error = r.try_get::<Option<String>, _>("error")?.unwrap_or_default();
            }
            Some(_) => e.delivered += 1,
            None => {}
        }
        if at > e.last_at {
            e.last_at = at;
        }
    }
    let policy = crate::ai_service::policy::AiPolicy::load(&state.settings);
    f.ai_enabled = policy.enabled;
    f.ai_route =
        crate::ai_service::service(state).is_some_and(|s| s.route_usable(AiTask::Investigation) || s.route_usable(AiTask::Classification));
    Ok(f)
}

/// Health of one built-in module.
pub fn builtin_health(f: &Facts, id: &str, enabled: bool, stored: &Value) -> ModuleHealth {
    if !enabled {
        return h(HealthState::Disabled, "disabled by an operator", None);
    }
    if id == "core.server" {
        return h(HealthState::Healthy, "running", None);
    }
    if id == "ai.analysis" {
        return match (f.ai_enabled, f.ai_route) {
            (false, _) => h(HealthState::Stopped, "AI analysis is disabled in the AI policy", None),
            (true, false) => h(HealthState::Degraded, "no usable model is routed for classification or investigation", None),
            (true, true) => h(HealthState::Healthy, "analysis route configured", None),
        };
    }
    if let Some(kind) = id.strip_prefix("ai.") {
        let Some(p) = f.providers.get(kind) else {
            return h(HealthState::Stopped, "no enabled provider of this kind is configured", None);
        };
        return if p.failed > 0 {
            h(HealthState::Degraded, format!("{} provider(s) failed the last connection test: {}", p.failed, p.last_error), p.last_at)
        } else if p.ok > 0 {
            h(HealthState::Healthy, format!("{} provider(s) passed the last connection test", p.ok), p.last_at)
        } else {
            h(HealthState::Stopped, format!("{} provider(s) not tested yet", p.untested), None)
        };
    }
    if let Some(kind) = id.strip_prefix("notify.") {
        let Some(c) = f.channels.get(kind) else {
            return h(HealthState::Stopped, "no enabled channel of this kind is configured", None);
        };
        return if !c.failing.is_empty() {
            h(HealthState::Degraded, format!("latest delivery failed on: {} ({})", c.failing.join(", "), c.last_error), c.last_at)
        } else if c.delivered > 0 {
            h(HealthState::Healthy, format!("{} channel(s), latest deliveries succeeded", c.enabled), c.last_at)
        } else {
            h(HealthState::Healthy, format!("{} channel(s) configured, nothing delivered yet", c.enabled), None)
        };
    }
    match serde_json::from_value::<ModuleHealth>(stored.clone()) {
        Ok(mh) if stored.as_object().is_some_and(|o| !o.is_empty()) => mh,
        _ => h(HealthState::Healthy, "running in the server process", None),
    }
}

/// Persist computed health of the built-in modules.
pub async fn persist_builtin_health(state: &AppState) {
    let facts = match load_facts(state).await {
        Ok(f) => f,
        Err(e) => {
            tracing::debug!("module health facts: {e:#}");
            return;
        }
    };
    let rows = match sqlx::query("SELECT id, enabled, health FROM modules WHERE source = 'builtin'").fetch_all(&state.db).await {
        Ok(r) => r,
        Err(_) => return,
    };
    for r in rows {
        let (Ok(id), Ok(enabled), Ok(stored)) =
            (r.try_get::<String, _>("id"), r.try_get::<bool, _>("enabled"), r.try_get::<Value, _>("health"))
        else {
            continue;
        };
        let is_pipeline = !(id == "core.server" || id.starts_with("ai.") || id.starts_with("notify."));
        if is_pipeline {
            continue; // owned by the pipeline
        }
        let mut new = builtin_health(&facts, &id, enabled, &stored);
        // keep `since` stable while the state does not change
        if let Ok(old) = serde_json::from_value::<ModuleHealth>(stored.clone()) {
            if old.state == new.state && old.detail == new.detail {
                continue;
            }
            if new.since.is_none() {
                new.since = Some(Utc::now());
            }
        }
        let v = serde_json::to_value(&new).unwrap_or(Value::Null);
        let _ = sqlx::query("UPDATE modules SET health = $2 WHERE id = $1").bind(&id).bind(v).execute(&state.db).await;
    }
}
