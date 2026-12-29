//! Maintenance windows: while planned work is going on, notifications about
//! incidents and silent computers of the scope are held back, and one summary
//! is sent when the window is over. Detections and incidents are stored as
//! always.
//!
//! [`sync`] keeps one open row of `maintenance_occurrences` for every window
//! that is active. The notification planner asks [`holding`] and stores what
//! it holds back in `maintenance_held`, the liveness check does the same
//! through [`silent_agents`]. Closing an occurrence and storing the intent of
//! its summary is one transaction; an intent that does not make it into an
//! occurrence before it is closed goes out as usual, so nothing gets lost
//! between the two.
//!
//! Never held back: critical incidents, unless the window says so, and
//! incidents about ILIOS itself ([`crate::auth::alerts`]) - whoever may edit
//! windows must not be able to hide an attack on the server.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use ilios_notify::{ChannelHandle, Notification, NotificationContext, Policy, Trigger};
use serde_json::json;
use sqlx::{Connection as _, PgConnection, Row};
use uuid::Uuid;

use crate::auth::alerts::SELF_GROUP;
use crate::notify_service::{self, outbox};
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(15);
/// `pg_advisory_xact_lock` key of [`sync`].
const SYNC_LOCK: i64 = 0x494c_4d57;
/// Incidents and computers named in a summary.
const NAMED: usize = 10;

/// Triggers that a window holds back (computers going silent are held back
/// where they are found, see [`silent_agents`]).
pub fn is_holdable(t: &str) -> bool {
    matches!(t, "incident_created" | "incident_escalated" | "incident_status_changed" | "incident_ai_analyzed")
}

/// Keeps the occurrences up to date.
pub async fn run(state: AppState) {
    let stop = state.tasks.stop_token();
    loop {
        if let Err(e) = sync(&state).await {
            tracing::warn!("maintenance windows could not be checked: {e}");
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

/// Open the occurrences that have begun, close those that are over.
pub async fn sync(state: &AppState) -> Result<(), sqlx::Error> {
    let any: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM maintenance_windows WHERE enabled AND (ends_at IS NULL OR ends_at > now()))
             OR EXISTS (SELECT 1 FROM maintenance_occurrences WHERE closed_at IS NULL)",
    )
    .fetch_one(&state.db_work)
    .await?;
    if !any {
        return Ok(());
    }
    let mut tx = state.db_work.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(SYNC_LOCK).execute(&mut *tx).await?;
    let active = active_windows(&mut tx).await?;
    let open = sqlx::query("SELECT id, window_id, ends_at FROM maintenance_occurrences WHERE closed_at IS NULL FOR UPDATE")
        .fetch_all(&mut *tx)
        .await?;
    let mut known = HashSet::new();
    for o in open {
        let id: Uuid = o.try_get("id")?;
        let ends: DateTime<Utc> = o.try_get("ends_at")?;
        let window = o.try_get::<Option<Uuid>, _>("window_id")?.and_then(|w| active.get_key_value(&w));
        match window {
            // the same occurrence; the window may have been edited
            Some((w, (start, end))) if *start < ends => {
                known.insert(*w);
                sqlx::query(
                    "UPDATE maintenance_occurrences o SET ends_at = $3, name = w.name, scope_type = w.scope_type, system_id = w.system_id,
                        agent_id = w.agent_id, hold_critical = w.hold_critical, time_zone = coalesce(w.time_zone, 'UTC')
                     FROM maintenance_windows w WHERE o.id = $1 AND w.id = $2",
                )
                .bind(id)
                .bind(w)
                .bind(end)
                .execute(&mut *tx)
                .await?;
            }
            // deleted, switched off or moved
            _ => {
                sqlx::query("UPDATE maintenance_occurrences SET ends_at = now() WHERE id = $1 AND ends_at > now()")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    for (w, (start, end)) in active.iter().filter(|(w, _)| !known.contains(*w)) {
        sqlx::query(
            "INSERT INTO maintenance_occurrences (id, window_id, name, scope_type, system_id, agent_id, hold_critical, time_zone, starts_at,
                                                  ends_at)
             SELECT $1, id, name, scope_type, system_id, agent_id, hold_critical, coalesce(time_zone, 'UTC'), $3, $4
             FROM maintenance_windows WHERE id = $2",
        )
        .bind(Uuid::now_v7())
        .bind(w)
        .bind(start)
        .bind(end)
        .execute(&mut *tx)
        .await?;
        tracing::info!(window = %w, until = %end, "maintenance window begins");
    }
    // intents from the time of the window are planned first
    let closed: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE maintenance_occurrences o SET closed_at = now()
         WHERE closed_at IS NULL AND ends_at <= now() AND NOT EXISTS (
             SELECT 1 FROM notification_outbox n WHERE n.created_at < o.ends_at AND n.attempts = 0 AND n.trigger LIKE 'incident\\_%')
         RETURNING id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut summaries = false;
    for id in closed {
        // a statement of its own: it has to see what the planner stored while the update waited for it
        let held: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM maintenance_held WHERE occurrence_id = $1)")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        tracing::info!(occurrence = %id, held, "maintenance window is over");
        if held {
            outbox::enqueue(&mut tx, Trigger::MaintenanceSummary, id, json!({})).await?;
            summaries = true;
        }
    }
    tx.commit().await?;
    if summaries {
        notify_service::wake(state);
    }
    Ok(())
}

type Span = (DateTime<Utc>, DateTime<Utc>);

async fn active_windows(tx: &mut PgConnection) -> Result<HashMap<Uuid, Span>, sqlx::Error> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM maintenance_windows WHERE enabled AND (ends_at IS NULL OR ends_at > now())")
        .fetch_all(&mut *tx)
        .await?;
    let mut out = HashMap::new();
    for id in ids {
        // A time zone that the database no longer knows must not disturb the other windows.
        let mut one = tx.begin().await?;
        let r = sqlx::query_as::<_, Span>(
            "SELECT o.starts_at, o.ends_at FROM maintenance_windows w, maintenance_occurrence(w, now()) o
             WHERE w.id = $1 AND o.starts_at <= now()",
        )
        .bind(id)
        .fetch_optional(&mut *one)
        .await;
        match r {
            Ok(span) => {
                one.commit().await?;
                out.extend(span.map(|s| (id, s)));
            }
            Err(e) if crate::db::is_transient(&e) => return Err(e),
            Err(e) => {
                one.rollback().await?;
                tracing::error!(window = %id, "a maintenance window is ignored, its times cannot be computed: {e}");
            }
        }
    }
    Ok(out)
}

/// A notification that a window holds back.
#[derive(Debug, Clone)]
pub struct Held {
    pub occurrence: Uuid,
    trigger: String,
    subject: Uuid,
    severity: i16,
    system: Uuid,
    category: String,
}

/// The window that holds back a notification about `incident` that was
/// noted at `at`. With several, the one that ends last.
pub async fn holding(state: &AppState, trigger: &str, incident: Uuid, at: DateTime<Utc>) -> Result<Option<Held>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT o.id, i.severity, i.system_id, i.category
         FROM incidents i JOIN maintenance_occurrences o ON o.closed_at IS NULL AND o.starts_at <= $2 AND $2 < o.ends_at
              AND (o.scope_type = 'all' OR o.system_id = i.system_id OR o.agent_id = i.agent_id)
         WHERE i.id = $1 AND (i.severity < $3 OR o.hold_critical) AND NOT starts_with(i.group_key, $4)
         ORDER BY o.ends_at DESC, o.id LIMIT 1",
    )
    .bind(incident)
    .bind(at)
    .bind(Severity::Critical.as_i16())
    .bind(SELF_GROUP)
    .fetch_optional(&state.db_work)
    .await?;
    row.map(|r| {
        Ok(Held {
            occurrence: r.try_get("id")?,
            trigger: trigger.to_string(),
            subject: incident,
            severity: r.try_get("severity")?,
            system: r.try_get("system_id")?,
            category: r.try_get("category")?,
        })
    })
    .transpose()
}

/// Store what is held back. False when the window was closed meanwhile: the
/// notification has to go out.
pub async fn store_held(conn: &mut PgConnection, h: &Held) -> Result<bool, sqlx::Error> {
    let open = sqlx::query("SELECT 1 FROM maintenance_occurrences WHERE id = $1 AND closed_at IS NULL FOR SHARE")
        .bind(h.occurrence)
        .fetch_optional(&mut *conn)
        .await?
        .is_some();
    if open {
        sqlx::query(
            "INSERT INTO maintenance_held AS h (occurrence_id, trigger, subject_id, severity, system_id, category)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (occurrence_id, trigger, subject_id) DO UPDATE SET severity = greatest(h.severity, EXCLUDED.severity)",
        )
        .bind(h.occurrence)
        .bind(&h.trigger)
        .bind(h.subject)
        .bind(h.severity)
        .bind(h.system)
        .bind(&h.category)
        .execute(conn)
        .await?;
    }
    Ok(open)
}

/// Which of the silent `agents` are in a window now. They are noted for its
/// summary; the caller reports them when they are still silent afterwards.
pub async fn silent_agents(state: &AppState, agents: &[Uuid]) -> Result<HashSet<Uuid>, sqlx::Error> {
    if agents.is_empty() {
        return Ok(HashSet::new());
    }
    sync(state).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "WITH held AS (
             SELECT DISTINCT ON (a.id) o.id AS occurrence, a.id, a.system_id, s.criticality
             FROM agents a JOIN systems s ON s.id = a.system_id
             JOIN maintenance_occurrences o ON o.closed_at IS NULL AND o.starts_at <= now() AND now() < o.ends_at
                  AND (o.scope_type = 'all' OR o.system_id = a.system_id OR o.agent_id = a.id)
             WHERE a.id = ANY($1) ORDER BY a.id, o.ends_at DESC, o.id),
         noted AS (
             INSERT INTO maintenance_held (occurrence_id, trigger, subject_id, severity, system_id)
             SELECT occurrence, 'agent_offline', id, criticality, system_id FROM held ON CONFLICT DO NOTHING)
         SELECT id FROM held",
    )
    .bind(agents)
    .fetch_all(&state.db_work)
    .await?;
    Ok(ids.into_iter().collect())
}

/// The summary of an occurrence, for each channel what its policies would
/// have sent there. Channels with the same content share a message.
pub async fn summary(
    state: &AppState,
    policies: &[Policy],
    channels: &[ChannelHandle],
    occurrence: Uuid,
) -> anyhow::Result<Vec<(Vec<Uuid>, NotificationContext)>> {
    let Some(o) = sqlx::query(
        "SELECT name, to_char(starts_at AT TIME ZONE time_zone, 'YYYY-MM-DD HH24:MI') AS start,
                to_char(ends_at AT TIME ZONE time_zone, 'YYYY-MM-DD HH24:MI') AS until, time_zone
         FROM maintenance_occurrences WHERE id = $1",
    )
    .bind(occurrence)
    .fetch_optional(&state.db_work)
    .await?
    else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query("SELECT trigger, subject_id, severity, system_id, category FROM maintenance_held WHERE occurrence_id = $1")
        .bind(occurrence)
        .fetch_all(&state.db_work)
        .await?;
    // (is an agent, id) of what each channel gets to see
    type Subjects = std::collections::BTreeSet<(bool, Uuid)>;
    let mut by_channel: BTreeMap<Uuid, Subjects> = BTreeMap::new();
    for r in rows {
        let trigger: Trigger = r.try_get::<String, _>("trigger")?.parse().map_err(|e: String| anyhow::anyhow!(e))?;
        let mut ctx = NotificationContext::new(Notification::new(trigger, Severity::from_i16(r.try_get("severity")?), "", ""));
        ctx.system_id = r.try_get("system_id")?;
        ctx.category = Some(r.try_get::<String, _>("category")?).filter(|c| !c.is_empty());
        let subject = (trigger == Trigger::AgentOffline, r.try_get::<Uuid, _>("subject_id")?);
        for p in policies.iter().filter(|p| p.matches(&ctx)) {
            for c in p.channel_ids.iter().filter(|c| channels.iter().any(|h| h.id == **c && h.enabled)) {
                by_channel.entry(*c).or_default().insert(subject);
            }
        }
    }
    let mut groups: BTreeMap<Subjects, Vec<Uuid>> = BTreeMap::new();
    for (c, s) in by_channel {
        groups.entry(s).or_default().push(c);
    }
    let name: String = o.try_get("name")?;
    let zone: String = o.try_get("time_zone")?;
    let span = format!("{} to {} ({zone})", o.try_get::<String, _>("start")?, o.try_get::<String, _>("until")?);
    let mut out = Vec::new();
    for (subjects, to) in groups {
        let ids = |agents: bool| subjects.iter().filter(|s| s.0 == agents).map(|s| s.1).collect::<Vec<_>>();
        if let Some(n) = message(state, &name, &span, &ids(false), &ids(true)).await? {
            out.push((to, NotificationContext::new(n)));
        }
    }
    Ok(out)
}

async fn message(state: &AppState, name: &str, span: &str, incidents: &[Uuid], agents: &[Uuid]) -> anyhow::Result<Option<Notification>> {
    let inc = sqlx::query("SELECT number, title, severity, status, host FROM incidents WHERE id = ANY($1) ORDER BY severity DESC, number")
        .bind(incidents)
        .fetch_all(&state.db_work)
        .await?;
    let ag = sqlx::query("SELECT id, name, status, last_seen_at FROM agents WHERE id = ANY($1) ORDER BY name, id")
        .bind(agents)
        .fetch_all(&state.db_work)
        .await?;
    if inc.is_empty() && ag.is_empty() {
        return Ok(None); // deleted meanwhile
    }
    let mut lines = vec![format!("Notifications were held back from {span}.")];
    let mut worst = Severity::Info;
    if !inc.is_empty() {
        lines.push("Incidents:".into());
        for r in inc.iter().take(NAMED) {
            lines.push(format!("- {}", incident_line(r)?));
        }
        if inc.len() > NAMED {
            lines.push(format!("- and {} more", inc.len() - NAMED));
        }
        worst = Severity::from_i16(inc[0].try_get("severity")?);
    }
    if !ag.is_empty() {
        lines.push("Computers that did not report:".into());
        for (i, r) in ag.iter().enumerate() {
            let online = crate::agents::is_online(state, r.try_get("id")?, r.try_get("status")?, r.try_get("last_seen_at")?);
            if !online {
                worst = worst.max(Severity::Medium);
            }
            if i < NAMED {
                lines.push(format!("- {}{}", r.try_get::<String, _>("name")?, if online { " (back)" } else { " (still silent)" }));
            }
        }
        if ag.len() > NAMED {
            lines.push(format!("- and {} more", ag.len() - NAMED));
        }
    }
    let mut what = Vec::new();
    if !inc.is_empty() {
        what.push(counted(inc.len(), "incident", "incidents"));
    }
    if !ag.is_empty() {
        what.push(format!("{} did not report", counted(ag.len(), "computer", "computers")));
    }
    let title = format!("Maintenance \"{name}\" is over: {}", what.join(", "));
    let mut n = Notification::new(Trigger::MaintenanceSummary, worst, title, lines.join("\n"));
    n.url = notify_service::deep_link(state, if inc.is_empty() { "/agents" } else { "/incidents" });
    Ok(Some(n))
}

/// `INC-000042 [HIGH] title, host (open)`; needs number, title, severity,
/// status and host.
pub fn incident_line(r: &sqlx::postgres::PgRow) -> Result<String, sqlx::Error> {
    let severity = Severity::from_i16(r.try_get("severity")?).as_str().to_uppercase();
    let title = notify_service::clip(&r.try_get::<String, _>("title")?, 160);
    let host: String = r.try_get("host")?;
    let host = if host.is_empty() || title.contains(&host) { String::new() } else { format!(", {host}") };
    let status = r.try_get::<String, _>("status")?.replace('_', " ");
    Ok(format!("{} [{severity}] {title}{host} ({status})", notify_service::incident_ref(r.try_get("number")?)))
}

/// `1 incident`, `3 incidents`.
pub fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
