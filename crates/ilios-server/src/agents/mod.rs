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

/// Compare dotted versions (`1.2.10 > 1.2.9`); a pre-release (`-rc1`) sorts
/// before the release. Non-numeric parts compare lexically.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let split = |v: &str| -> (Vec<String>, Option<String>) {
        let v = v.trim().trim_start_matches('v');
        let v = v.split('+').next().unwrap_or("");
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (v, None),
        };
        (core.split('.').map(str::to_string).collect(), pre)
    };
    let (ca, pa) = split(a);
    let (cb, pb) = split(b);
    for i in 0..ca.len().max(cb.len()) {
        let x = ca.get(i).map(String::as_str).unwrap_or("0");
        let y = cb.get(i).map(String::as_str).unwrap_or("0");
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn versions() {
        assert_eq!(compare_versions("1.2.10", "1.2.9"), Greater);
        assert_eq!(compare_versions("0.1.0", "0.1.0"), Equal);
        assert_eq!(compare_versions("0.2.0-rc1", "0.2.0"), Less);
        assert_eq!(compare_versions("v1.0", "1.0.0"), Equal);
        assert_eq!(compare_versions("1.0.0", "0.9.9"), Greater);
    }
}
