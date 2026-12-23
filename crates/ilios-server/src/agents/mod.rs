//! Agent management: identity cache, configuration layering, liveness.

pub mod config;
pub mod module_health;
pub mod profiles;
pub mod registry;

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_notify::Trigger;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::bus::DomainEvent;
use crate::maintenance_windows;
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

/// A computer with an agent that may connect.
#[derive(Debug, Clone)]
pub struct Computer {
    pub id: Uuid,
    pub system_id: Uuid,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    /// Package that the agent installs its updates from, once it has asked.
    pub package: Option<String>,
    /// Whether it installs updates without somebody at the computer; `None`: not reported.
    pub updates_itself: Option<bool>,
    /// The update it is busy with, as of the last heartbeat.
    pub update: Option<ilios_core::UpdateState>,
    /// `None`: enrolled, but never reported.
    pub last_seen: Option<DateTime<Utc>>,
    /// Often switched off, like a laptop.
    pub often_off: bool,
    /// Modules that do not run although they should, as of the last heartbeat.
    pub failed_modules: i32,
}

impl Computer {
    pub fn is_online(&self, state: &AppState) -> bool {
        is_online(state, self.id, "active", self.last_seen)
    }
}

/// Whether an agent of `version` can install a build that comes as `package`.
/// Up to 0.1.3 the installer of a deb, rpm or msi runs inside the helper
/// service, and is killed or blocked when the package restarts that service.
pub fn can_install(version: &str, package: &str) -> bool {
    package == "binary" || compare_versions(version, "0.1.3").is_gt()
}

/// All computers. The one place that selects them for the summary and for
/// the rollout of agent updates.
pub async fn computers(db: impl sqlx::PgExecutor<'_>) -> Result<Vec<Computer>, sqlx::Error> {
    sqlx::query(
        "SELECT id, system_id, name, os_family, arch, agent_version, update_package, last_seen_at, often_off, health->'update' AS update,
                update_enabled AND (update_package = 'binary' OR update_packages_allowed) AS updates_itself,
                (SELECT count(*) FROM jsonb_each(CASE jsonb_typeof(health->'modules') WHEN 'object' THEN health->'modules' ELSE '{}' END) m
                 WHERE m.value->>'state' = 'failed')::int AS failed_modules
         FROM agents WHERE status = 'active' AND kind = 'agent'
         ORDER BY name, id",
    )
    .fetch_all(db)
    .await?
    .iter()
    .map(|r| {
        Ok(Computer {
            id: r.try_get("id")?,
            system_id: r.try_get("system_id")?,
            name: r.try_get("name")?,
            os: r.try_get("os_family")?,
            arch: r.try_get("arch")?,
            version: r.try_get("agent_version")?,
            package: r.try_get("update_package")?,
            updates_itself: updates_itself(r)?,
            update: r.try_get::<Option<serde_json::Value>, _>("update")?.and_then(|v| serde_json::from_value(v).ok()),
            last_seen: r.try_get("last_seen_at")?,
            often_off: r.try_get("often_off")?,
            failed_modules: r.try_get("failed_modules")?,
        })
    })
    .collect()
}

/// From a row with the columns `updates_itself`, `agent_version` and `update_package`.
pub fn updates_itself(r: &sqlx::postgres::PgRow) -> Result<Option<bool>, sqlx::Error> {
    let version: String = r.try_get("agent_version")?;
    let by_hand = r.try_get::<Option<String>, _>("update_package")?.is_some_and(|p| !can_install(&version, &p));
    Ok(if by_hand { Some(false) } else { r.try_get("updates_itself")? })
}

/// Those of `computers` for which a newer build has been published, other than
/// one whose rollout was stopped or given up.
pub async fn outdated(db: impl sqlx::PgExecutor<'_>, computers: &[Computer]) -> Result<Vec<Uuid>, sqlx::Error> {
    let builds: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT os, arch, package, version FROM agent_updates u WHERE enabled AND NOT EXISTS (
                SELECT 1 FROM agent_rollouts r WHERE r.update_id = u.id AND r.state IN ('stopped', 'aborted'))",
    )
    .fetch_all(db)
    .await?;
    let newer = |c: &Computer| {
        !c.version.is_empty()
            && builds.iter().any(|(os, arch, package, version)| {
                *os == c.os
                    && *arch == c.arch
                    && c.package.as_ref().is_none_or(|p| p == package)
                    && compare_versions(version, &c.version).is_gt()
            })
    };
    Ok(computers.iter().filter(|c| newer(c)).map(|c| c.id).collect())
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
    /// The previous outage was reported within [`OFFLINE_REPORT_PAUSE`].
    just_reported: bool,
}

/// After an outage was reported, the next one is reported only when that is
/// this long ago and the agent is still away: a computer that goes on and off
/// all the time sends one message in this time, and one that stays away is
/// never forgotten.
pub const OFFLINE_REPORT_PAUSE: &str = "15 minutes";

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
    let rows = sqlx::query(sqlf!(
        "SELECT id, status, last_seen_at, offline_notified_at, often_off,
                coalesce(offline_reported_at > now() - interval '{OFFLINE_REPORT_PAUSE}', false) AS just_reported
         FROM agents WHERE status = 'active' AND kind = 'agent'"
    ))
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
            just_reported: r.try_get("just_reported")?,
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
    let mut silent = Vec::new();
    for a in &agents {
        let may_report = observed >= grace.max(offline_threshold_secs(state, a.id));
        if a.online && a.reported {
            stored |= report_online(state, a).await?;
        } else if !a.online && !a.reported && !a.often_off && !a.just_reported && may_report {
            silent.push(a);
        }
    }
    // stays unreported during a maintenance window, and is therefore reported after it
    let expected = maintenance_windows::silent_agents(state, &silent.iter().map(|a| a.id).collect::<Vec<_>>()).await?;
    for a in silent.into_iter().filter(|a| !expected.contains(&a.id)) {
        stored |= report_offline(state, a).await?;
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
        "UPDATE agents SET offline_notified_at = now(), offline_reported_at = now()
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
