//! The periodic summary: what happened since the last one, and what is wrong
//! now. It is sent when there is nothing to report as well, because silence
//! could also mean that ILIOS does not work.
//!
//! [`run`] settles a due time and stores the intent in one transaction, so a
//! summary is sent once for each period. After a time without the server the
//! last due time is made up for, with a period that reaches back to the
//! previous summary.

use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use ilios_notify::{Notification, NotificationContext, Trigger};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::maintenance_windows::{counted, incident_line};
use crate::notify_service::{self, clip, outbox};
use crate::state::AppState;
use crate::system_status::{self, Level};

const INTERVAL: Duration = Duration::from_secs(20);
/// Incidents and computers named.
const NAMED: usize = 8;
const OPEN: &str = "status IN ('open', 'investigating', 'contained')";

/// The schedule (`summary_schedule`).
#[derive(Debug, Clone)]
pub struct Schedule {
    pub enabled: bool,
    pub frequency: String,
    /// 1 = Monday.
    pub weekday: i16,
    pub hour: i16,
    pub time_zone: String,
    pub channel_ids: Vec<Uuid>,
    pub settled_until: DateTime<Utc>,
    pub period_end: Option<DateTime<Utc>>,
}

impl Schedule {
    pub fn from_row(r: &PgRow) -> Result<Schedule, sqlx::Error> {
        Ok(Schedule {
            enabled: r.try_get("enabled")?,
            frequency: r.try_get("frequency")?,
            weekday: r.try_get("weekday")?,
            hour: r.try_get("hour")?,
            time_zone: r.try_get("time_zone")?,
            channel_ids: r.try_get("channel_ids")?,
            settled_until: r.try_get("settled_until")?,
            period_end: r.try_get("period_end")?,
        })
    }

    pub async fn load(db: impl sqlx::PgExecutor<'_>) -> Result<Schedule, sqlx::Error> {
        Schedule::from_row(&sqlx::query("SELECT * FROM summary_schedule").fetch_one(db).await?)
    }

    fn weekly(&self) -> bool {
        self.frequency == "weekly"
    }

    /// Length of a usual period.
    pub fn period(&self) -> chrono::Duration {
        chrono::Duration::days(if self.weekly() { 7 } else { 1 })
    }

    /// The last due time that has come and the next one.
    pub async fn due(&self, db: impl sqlx::PgExecutor<'_>, now: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), sqlx::Error> {
        sqlx::query_as(
            "SELECT max(y.t) FILTER (WHERE y.t <= $4), min(y.t) FILTER (WHERE y.t > $4)
             FROM generate_series(-8, 8) AS d
             CROSS JOIN LATERAL (SELECT ($4 AT TIME ZONE $1)::date + d AS day) x
             CROSS JOIN LATERAL (SELECT (x.day + make_time($2, 0, 0)) AT TIME ZONE $1 AS t) y
             WHERE $3::int IS NULL OR extract(isodow FROM x.day)::int = $3",
        )
        .bind(&self.time_zone)
        .bind(i32::from(self.hour))
        .bind(self.weekly().then_some(i32::from(self.weekday)))
        .bind(now)
        .fetch_one(db)
        .await
    }
}

/// Send the summary when it is due.
pub async fn run(state: AppState) {
    let stop = state.tasks.stop_token();
    loop {
        if let Err(e) = settle(&state).await {
            tracing::warn!("the summary could not be prepared, trying again: {e}");
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

async fn settle(state: &AppState) -> Result<(), sqlx::Error> {
    // After a start every computer looks silent until it had the time to report.
    let grace = state.settings.get_i64("agents.offline_grace_secs").max(0);
    if (Utc::now() - state.started_at).num_seconds() < grace || system_status::facts(state).latest().is_none() {
        return Ok(());
    }
    let s = Schedule::load(&state.db_work).await?;
    if !s.enabled {
        return Ok(());
    }
    let (due, _) = s.due(&state.db_work, Utc::now()).await?;
    if due <= s.settled_until {
        return Ok(());
    }
    let usual = due - s.period();
    let from = s.period_end.map_or(usual, |e| e.min(usual));
    let mut tx = state.db_work.begin().await?;
    let mine = sqlx::query("UPDATE summary_schedule SET settled_until = $1, period_end = $1 WHERE enabled AND settled_until = $2")
        .bind(due)
        .bind(s.settled_until)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 1;
    if mine {
        outbox::enqueue_for(&mut tx, Trigger::Summary, None, json!({ "from": from, "to": due })).await?;
        tx.commit().await?;
        notify_service::wake(state);
    }
    Ok(())
}

/// Build the message for an intent with the period in `data`, and the
/// channels it goes to.
pub async fn message(state: &AppState, data: &Value) -> anyhow::Result<(Vec<Uuid>, NotificationContext)> {
    let time = |k: &str| data.get(k).and_then(Value::as_str).and_then(|t| t.parse::<DateTime<Utc>>().ok());
    let (Some(from), Some(to)) = (time("from"), time("to")) else { anyhow::bail!("the period is missing") };
    let s = Schedule::load(&state.db_work).await?;
    let db = &state.db_work;

    let counts = sqlx::query(sqlf!(
        "SELECT severity, count(*) FILTER (WHERE created_at >= $1 AND created_at < $2) AS new,
                count(*) FILTER (WHERE created_at >= $3 AND created_at < $1) AS before, count(*) FILTER (WHERE {OPEN}) AS open
         FROM incidents WHERE {OPEN} OR (created_at >= $3 AND created_at < $2) GROUP BY severity"
    ))
    .bind(from)
    .bind(to)
    .bind(from - (to - from))
    .fetch_all(db)
    .await?;
    let (mut new, mut open, mut before) = ([0i64; 5], [0i64; 5], 0i64);
    for r in &counts {
        let i = r.try_get::<i16, _>("severity")?.clamp(0, 4) as usize;
        new[i] = r.try_get("new")?;
        open[i] = r.try_get("open")?;
        before += r.try_get::<i64, _>("before")?;
    }
    let (new_n, open_n) = (new.iter().sum::<i64>(), open.iter().sum::<i64>());
    let named = sqlx::query(sqlf!(
        "SELECT number, title, severity, status, host FROM incidents
         WHERE {OPEN} OR (created_at >= $1 AND created_at < $2 AND status <> 'false_positive')
         ORDER BY severity DESC, last_event_at DESC, number DESC LIMIT $3"
    ))
    .bind(from)
    .bind(to)
    .bind(NAMED as i64)
    .fetch_all(db)
    .await?;

    let computers = crate::agents::computers(db).await?;
    let known: Vec<_> = computers.iter().filter(|c| c.last_seen.is_some()).collect();
    let mut silent: Vec<_> = known.iter().filter(|c| !c.is_online(state)).collect();
    let resting = silent.iter().filter(|c| c.often_off).count();
    let reporting = known.len() - silent.len();
    silent.retain(|c| !c.often_off);
    let status = system_status::facts(state).latest();
    let bad: Vec<_> = status.iter().flat_map(|s| &s.components).filter(|c| c.state != Level::Ok).collect();
    let updates = crate::agents::outdated(db, &computers).await?.len();

    let mut worst = (0..5).rev().find(|i| new[*i] + open[*i] > 0).map_or(Severity::Info, |i| Severity::from_i16(i as i16));
    if !silent.is_empty() {
        worst = worst.max(Severity::Medium);
    }
    for c in &bad {
        worst = worst.max(if c.state == Level::Failed { Severity::High } else { Severity::Medium });
    }
    let quiet = new_n + open_n == 0 && silent.is_empty() && bad.is_empty();

    let mut head = Vec::new();
    if new_n > 0 {
        head.push(counted(new_n as usize, "new incident", "new incidents"));
    } else if open_n > 0 {
        head.push(counted(open_n as usize, "open incident", "open incidents"));
    }
    if !silent.is_empty() {
        head.push(format!("{} silent", counted(silent.len(), "computer", "computers")));
    }
    if !bad.is_empty() {
        head.push("ILIOS needs attention".into());
    }
    let what = if s.weekly() { "Weekly summary" } else { "Daily summary" };
    let title = format!("{what}: {}", if quiet { "all quiet".to_string() } else { head.join(", ") });

    let span: (String, String) =
        sqlx::query_as("SELECT to_char($1 AT TIME ZONE $3, 'YYYY-MM-DD HH24:MI'), to_char($2 AT TIME ZONE $3, 'YYYY-MM-DD HH24:MI')")
            .bind(from)
            .bind(to)
            .bind(&s.time_zone)
            .fetch_one(db)
            .await?;
    let mut l = vec![format!("{} to {} ({})", span.0, span.1, s.time_zone)];
    if data.get("manual").and_then(Value::as_bool) == Some(true) {
        l.push("Sent by hand to try it out.".into());
    }
    l.push(format!("New incidents: {}, in the period before: {before}", breakdown(&new)));
    l.push(format!("Open incidents: {}", breakdown(&open)));
    for r in &named {
        l.push(format!("- {}", incident_line(r)?));
    }
    let total = open_n.max(new_n);
    if total > named.len() as i64 {
        l.push("- and more".into());
    }
    let rest = if resting > 0 { format!(", {resting} switched off as usual") } else { String::new() };
    l.push(format!("Computers: {reporting} reporting, {} silent{rest}", silent.len()));
    for c in silent.iter().take(NAMED) {
        let since = c.last_seen.map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default();
        l.push(format!("- {}, last heard of {since}", clip(&c.name, 100)));
    }
    if silent.len() > NAMED {
        l.push(format!("- and {} more", silent.len() - NAMED));
    }
    if status.is_none() {
        l.push("ILIOS itself: its state is not known yet".into());
    } else if bad.is_empty() {
        l.push("ILIOS itself: everything works".into());
    } else {
        l.push("ILIOS itself:".into());
        l.extend(bad.iter().map(|c| format!("- {}: {}", c.name, clip(&c.detail, 300))));
    }
    if updates > 0 {
        l.push(format!("Agent updates: {} not on the newest version yet", counted(updates, "computer is", "computers are")));
    }
    let mut n = Notification::new(Trigger::Summary, worst, title, l.join("\n"));
    n.url = notify_service::deep_link(state, "/");
    Ok((s.channel_ids, NotificationContext::new(n)))
}

/// `3 (1 critical, 2 high)`.
fn breakdown(by: &[i64; 5]) -> String {
    let parts: Vec<String> =
        (0..5).rev().filter(|i| by[*i] > 0).map(|i| format!("{} {}", by[i], Severity::from_i16(i as i16).as_str())).collect();
    let n: i64 = by.iter().sum();
    if n == 0 { "0".into() } else { format!("{n} ({})", parts.join(", ")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_are_listed_worst_first() {
        assert_eq!(breakdown(&[0; 5]), "0");
        assert_eq!(breakdown(&[0, 0, 4, 2, 1]), "7 (1 critical, 2 high, 4 medium)");
    }
}
