//! Agent management: identity cache, configuration layering, liveness.

pub mod config;
pub mod module_health;
pub mod registry;

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_notify::Trigger;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::bus::DomainEvent;
use crate::notify_service::{self, outbox};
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

const LIVENESS_INTERVAL: Duration = Duration::from_secs(5);
/// A pause this long between two checks means that the server itself was not
/// running (suspended computer): heartbeats could not arrive.
const LIVENESS_GAP_SECS: i64 = 60;

struct Liveness {
    id: Uuid,
    last_seen: DateTime<Utc>,
    online: bool,
    /// Reported offline and not yet back.
    reported: bool,
    often_off: bool,
}

/// Publishes `AgentOnline` / `AgentOffline` on transitions and stores the
/// notifications about them.
///
/// The two are independent. The bus event is for the UI and follows the
/// clock. The notification follows `agents.offline_notified_at`: an agent
/// that dies while the server is down is reported after the start, and "back
/// online" is said only of an agent that was reported offline. After a start,
/// a database outage or a suspended server the agents first get the time to
/// send a heartbeat.
pub async fn liveness_loop(state: AppState) {
    let stop = state.tasks.stop_token();
    let mut tick = tokio::time::interval(LIVENESS_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut observing_since = Utc::now();
    let mut checked_at = observing_since;
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        let now = Utc::now();
        if (now - checked_at).num_seconds() > LIVENESS_GAP_SECS {
            tracing::info!("the server was suspended; agents get time to report before they count as offline");
            observing_since = now;
        }
        if let Err(e) = check_liveness(&state, (now - observing_since).num_seconds()).await {
            tracing::warn!("liveness check failed: {e}");
            observing_since = Utc::now();
        }
        checked_at = Utc::now();
    }
}

/// One check; `observed` = seconds during which heartbeats could arrive.
async fn check_liveness(state: &AppState, observed: i64) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, status, last_seen_at, offline_notified_at, often_off FROM agents WHERE status = 'active' AND kind = 'agent'",
    )
    .fetch_all(&state.db_work)
    .await?;
    let mut agents = Vec::with_capacity(rows.len());
    for r in rows {
        let id: Uuid = r.try_get("id")?;
        // an agent that never reported cannot have gone offline
        let Some(last_seen) = r.try_get::<Option<DateTime<Utc>>, _>("last_seen_at")? else { continue };
        agents.push(Liveness {
            id,
            last_seen,
            online: is_online(state, id, &r.try_get::<String, _>("status")?, Some(last_seen)),
            reported: r.try_get::<Option<DateTime<Utc>>, _>("offline_notified_at")?.is_some(),
            often_off: r.try_get("often_off")?,
        });
    }
    let online: HashSet<Uuid> = agents.iter().filter(|a| a.online).map(|a| a.id).collect();
    let (up, down) = state.agents.update_online(online);
    for a in up {
        state.bus.publish(DomainEvent::AgentOnline { agent_id: a });
    }
    for a in down {
        tracing::info!(agent_id = %a, "agent went offline");
        state.bus.publish(DomainEvent::AgentOffline { agent_id: a });
    }

    let grace = state.settings.get_i64("agents.offline_grace_secs");
    let mut stored = false;
    for a in &agents {
        let may_report = observed >= grace.max(offline_threshold_secs(state, a.id));
        if a.online && a.reported {
            stored |= report_online(state, a).await?;
        } else if !a.online && !a.reported && !a.often_off && may_report {
            stored |= report_offline(state, a).await?;
        }
    }
    if stored {
        notify_service::wake(state);
    }
    Ok(())
}

async fn report_offline(state: &AppState, a: &Liveness) -> Result<bool, sqlx::Error> {
    let mut tx = state.db_work.begin().await?;
    // a heartbeat may have arrived since the check
    let n = sqlx::query(
        "UPDATE agents SET offline_notified_at = now()
         WHERE id = $1 AND offline_notified_at IS NULL AND last_seen_at = $2 AND status = 'active' AND NOT often_off",
    )
    .bind(a.id)
    .bind(a.last_seen)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Ok(false);
    }
    outbox::enqueue(&mut tx, Trigger::AgentOffline, a.id, json!({})).await?;
    tx.commit().await?;
    Ok(true)
}

async fn report_online(state: &AppState, a: &Liveness) -> Result<bool, sqlx::Error> {
    let mut tx = state.db_work.begin().await?;
    let n = sqlx::query("UPDATE agents SET offline_notified_at = NULL WHERE id = $1 AND offline_notified_at IS NOT NULL")
        .bind(a.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Ok(false);
    }
    if !a.often_off {
        outbox::enqueue(&mut tx, Trigger::AgentOnline, a.id, json!({})).await?;
    }
    tx.commit().await?;
    Ok(true)
}

pub use ilios_core::version::compare_versions;
