//! Agent management: identity cache, configuration layering, liveness.

pub mod config;
pub mod module_health;
pub mod registry;

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::Row;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::bus::DomainEvent;
use crate::state::AppState;

/// Default heartbeat interval when nothing else is known.
pub const DEFAULT_HEARTBEAT_SECS: u32 = 30;

/// Seconds without a heartbeat after which `agent_id` counts as offline:
/// the `agents.offline_after_secs` setting when > 0, else 3 × the agent's
/// heartbeat interval (last served effective config, default 30 s).
pub fn offline_threshold_secs(state: &AppState, agent_id: Uuid) -> i64 {
    let s = state.settings.get_i64("agents.offline_after_secs");
    if s > 0 {
        return s;
    }
    3 * state.agents.heartbeat_interval(agent_id).unwrap_or(DEFAULT_HEARTBEAT_SECS) as i64
}

/// Derived online flag.
pub fn is_online(state: &AppState, agent_id: Uuid, status: &str, last_seen: Option<DateTime<Utc>>) -> bool {
    status == "active" && last_seen.is_some_and(|t| (Utc::now() - t).num_seconds() <= offline_threshold_secs(state, agent_id))
}

/// Liveness loop: publishes `AgentOnline` / `AgentOffline` on transitions.
pub async fn liveness_loop(state: AppState, cancel: CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tick.tick() => {}
        }
        match sqlx::query("SELECT id, status, last_seen_at FROM agents WHERE status = 'active'").fetch_all(&state.db).await {
            Ok(rows) => {
                let mut online = HashSet::new();
                for r in rows {
                    let (Ok(id), Ok(status), Ok(seen)) = (
                        r.try_get::<Uuid, _>("id"),
                        r.try_get::<String, _>("status"),
                        r.try_get::<Option<DateTime<Utc>>, _>("last_seen_at"),
                    ) else {
                        continue;
                    };
                    if is_online(&state, id, &status, seen) {
                        online.insert(id);
                    }
                }
                let (up, down) = state.agents.update_online(online);
                for a in up {
                    state.bus.publish(DomainEvent::AgentOnline { agent_id: a });
                }
                for a in down {
                    tracing::info!(agent_id = %a, "agent went offline");
                    state.bus.publish(DomainEvent::AgentOffline { agent_id: a });
                }
            }
            Err(e) => tracing::warn!("liveness check failed: {e}"),
        }
    }
}

pub use ilios_core::version::compare_versions;
