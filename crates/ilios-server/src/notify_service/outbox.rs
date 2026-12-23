//! From an intent to a delivered message, by way of the database
//! (migration 0021): [`enqueue`] → [`planner`] → [`sender`].
//!
//! Sending is at least once. A message is sent twice only when the server
//! ends between the provider's answer and storing the outcome.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_notify::{
    ChannelHandle, DedupKey, Notification, NotificationContext, NotifyError, PlanDecision, PlannedDelivery, Policy, Refusals, Trigger,
};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{NotifyService, clip};
use crate::bus::DomainEvent;
use crate::maintenance_windows::{self, Held};
use crate::pipeline::incidents::until_stored;
use crate::state::AppState;

/// Setting: how long a delivery is tried again.
pub const K_RETRY_HOURS: &str = "notifications.retry_hours";
/// Notifications sent at the same time.
pub const MAX_CONCURRENT: usize = 16;
/// `pipeline_state` key of the flood-protection state.
const STATE_KEY: &str = "notify_flood_state";
/// A claimed delivery that did not report back is free again after this.
const LEASE: &str = "15 minutes";
/// Attempts to turn an intent into a message.
const MAX_PLAN_ATTEMPTS: i32 = 5;
const PLAN_BATCH: i64 = 100;
/// Deliveries to attempt: messages, and those that only some recipients have.
const OPEN: &str = "(d.status = 'queued' OR (d.status = 'sent' AND d.next_attempt_at IS NOT NULL))";
const POLL: Duration = Duration::from_secs(1);

/// Note that something deserves a notification. Belongs in the transaction
/// that stores the cause.
pub async fn enqueue(conn: &mut PgConnection, trigger: Trigger, subject: Uuid, data: Value) -> Result<(), sqlx::Error> {
    enqueue_for(conn, trigger, Some(subject), data).await
}

/// [`enqueue`] for something that is not about one object.
pub async fn enqueue_for(conn: &mut PgConnection, trigger: Trigger, subject: Option<Uuid>, data: Value) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO notification_outbox (trigger, subject_id, data) VALUES ($1, $2, $3)")
        .bind(trigger.as_str())
        .bind(subject)
        .bind(data)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Turn intents into deliveries, and pending digests likewise.
pub async fn planner(state: AppState, svc: Arc<NotifyService>) {
    let stop = state.tasks.stop_token();
    loop {
        let more = match plan_once(&state, &svc).await {
            Ok(more) => more,
            Err(e) => {
                tracing::warn!("planning notifications failed, trying again: {e:#}");
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                false
            }
        };
        if stop.is_cancelled() {
            return;
        }
        if !more {
            tokio::select! {
                _ = stop.cancelled() => {} // one last round for what the pipeline stored meanwhile
                _ = svc.wake_planner.notified() => {}
                _ = tokio::time::sleep(POLL) => {}
            }
        }
    }
}

struct Intent {
    id: i64,
    created_at: DateTime<Utc>,
    trigger: String,
    subject: Option<Uuid>,
    data: Value,
    attempts: i32,
}

/// One round; true when there may be more.
async fn plan_once(state: &AppState, svc: &NotifyService) -> anyhow::Result<bool> {
    // without channels and policies every intent would come to nothing
    if !svc.loaded.load(Ordering::Acquire) {
        svc.reload(state).await?;
    }
    let mut guard = svc.flood.lock().await;
    if !*guard {
        restore(state, svc).await?;
        *guard = true;
    }
    let rows = sqlx::query(
        "SELECT id, created_at, trigger, subject_id, data, attempts FROM notification_outbox WHERE not_before <= now() ORDER BY id LIMIT $1",
    )
    .bind(PLAN_BATCH)
    .fetch_all(&state.db_work)
    .await?;
    let mut intents = Vec::with_capacity(rows.len());
    for r in &rows {
        intents.push(Intent {
            id: r.try_get("id")?,
            created_at: r.try_get("created_at")?,
            trigger: r.try_get("trigger")?,
            subject: r.try_get("subject_id")?,
            data: r.try_get("data")?,
            attempts: r.try_get("attempts")?,
        });
    }
    if intents.iter().any(|i| maintenance_windows::is_holdable(&i.trigger)) {
        maintenance_windows::sync(state).await?;
    }
    let (policies, channels) = (svc.policies(), svc.channels());
    let (mut done, mut postponed, mut held, mut messages) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for i in &intents {
        if let Some(id) = i.subject
            && maintenance_windows::is_holdable(&i.trigger)
            && let Some(h) = maintenance_windows::holding(state, &i.trigger, id, i.created_at).await?
        {
            held.push((i.id, h));
            continue;
        }
        match messages_of(state, i, &policies, &channels).await {
            Ok(m) => {
                done.push(i.id);
                messages.extend(m);
            }
            Err(e) if e.downcast_ref::<sqlx::Error>().is_some_and(crate::db::is_transient) => return Err(e),
            Err(e) if i.attempts + 1 >= MAX_PLAN_ATTEMPTS => {
                tracing::error!(trigger = i.trigger, subject = ?i.subject, "a notification was given up, it cannot be built: {e:#}");
                svc.plan_failures.fetch_add(1, Ordering::Relaxed);
                done.push(i.id);
            }
            Err(e) => {
                tracing::warn!(trigger = i.trigger, subject = ?i.subject, "notification not built: {e:#}");
                postponed.push(i.id);
            }
        }
    }

    let before = svc.dispatcher.export_state();
    let mut batches: Vec<Vec<PlannedDelivery>> = messages
        .iter()
        .map(|(to, ctx)| match to {
            Some(to) => svc.dispatcher.plan_direct(&channels, to, ctx),
            None => svc.dispatcher.plan(&policies, &channels, ctx),
        })
        .filter(|b| !b.is_empty())
        .collect();
    batches.extend(svc.dispatcher.plan_due_digests(&channels).into_iter().map(|d| vec![d]));
    svc.dispatcher.prune();
    if batches.is_empty() && done.is_empty() && postponed.is_empty() && held.is_empty() {
        return Ok(false);
    }
    match store_plan(state, svc, &batches, done, &postponed, &held).await {
        Ok(rows) => {
            for id in rows {
                state.bus.publish(DomainEvent::NotificationDelivery { delivery_id: id });
            }
        }
        Err(e) => {
            // nothing was planned: the throttle must not count it
            let _ = svc.dispatcher.import_state(before);
            return Err(e.into());
        }
    }
    svc.wake_sender.notify_one();
    Ok(intents.len() as i64 == PLAN_BATCH)
}

/// A message, and the channels it goes to when policies do not decide that.
type Message = (Option<Vec<Uuid>>, NotificationContext);

async fn messages_of(state: &AppState, i: &Intent, policies: &[Policy], channels: &[ChannelHandle]) -> anyhow::Result<Vec<Message>> {
    let trigger: Trigger = i.trigger.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    let mut out: Vec<Message> = match (trigger, i.subject) {
        (Trigger::MaintenanceSummary, Some(id)) => {
            maintenance_windows::summary(state, policies, channels, id).await?.into_iter().map(|(to, c)| (Some(to), c)).collect()
        }
        (Trigger::Summary, _) => {
            let (to, c) = crate::summary::message(state, &i.data).await?;
            vec![(Some(to), c)]
        }
        _ => super::context_for(state, trigger, i.subject, &i.data, i.id).await?.map(|c| (None, c)).into_iter().collect(),
    };
    for (_, c) in &mut out {
        c.notification.ts = i.created_at;
    }
    Ok(out)
}

async fn restore(state: &AppState, svc: &NotifyService) -> Result<(), sqlx::Error> {
    let v: Option<Value> =
        sqlx::query_scalar("SELECT value FROM pipeline_state WHERE key = $1").bind(STATE_KEY).fetch_optional(&state.db_work).await?;
    if let Some(v) = v
        && let Err(e) = svc.dispatcher.import_state(v)
    {
        tracing::warn!("the stored state of the flood protection is unreadable, it starts empty: {e}");
    }
    Ok(())
}

/// Store deliveries, what is held back and the flood-protection state, delete
/// the intents. Returns the ids of the deliveries.
async fn store_plan(
    state: &AppState,
    svc: &NotifyService,
    batches: &[Vec<PlannedDelivery>],
    mut done: Vec<i64>,
    postponed: &[i64],
    held: &[(i64, Held)],
) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut tx = state.db_work.begin().await?;
    for (intent, h) in held {
        // otherwise the intent stays and is planned as usual in the next round
        if maintenance_windows::store_held(&mut tx, h).await? {
            done.push(*intent);
        }
    }
    let mut ids = Vec::new();
    for b in batches {
        let batch = Uuid::now_v7();
        for d in b {
            let id = Uuid::now_v7();
            let (status, payload) = match d.decision {
                PlanDecision::Send => ("queued", serde_json::to_value(&d.notification).ok()),
                PlanDecision::Throttled => ("throttled", None),
                PlanDecision::Deduplicated => ("deduplicated", None),
            };
            sqlx::query(
                "INSERT INTO notification_deliveries (id, policy_id, channel_id, channel_name, channel_kind, incident_id, trigger, status,
                                                      subject, batch_id, payload, dedup_key, next_attempt_at)
                 VALUES ($1, (SELECT id FROM notification_policies WHERE id = $2), (SELECT id FROM notification_channels WHERE id = $3),
                         $4, $5, (SELECT id FROM incidents WHERE id = $6), $7, $8, $9, $10, $11, $12,
                         CASE WHEN $8 = 'queued' THEN now() END)",
            )
            .bind(id)
            .bind(d.policy_id)
            .bind(d.channel_id)
            .bind(&d.channel_name)
            .bind(&d.channel_kind)
            .bind(d.incident_id)
            .bind(d.notification.trigger.as_str())
            .bind(status)
            .bind(d.notification.subject().chars().take(500).collect::<String>())
            .bind(batch)
            .bind(payload)
            .bind(d.dedup_key.as_ref().and_then(|k| serde_json::to_value(k).ok()))
            .execute(&mut *tx)
            .await?;
            ids.push(id);
        }
        if b.iter().all(|d| d.decision != PlanDecision::Send) {
            write_timeline(&mut tx, batch).await?;
        }
    }
    if !done.is_empty() {
        sqlx::query("DELETE FROM notification_outbox WHERE id = ANY($1)").bind(&done).execute(&mut *tx).await?;
    }
    if !postponed.is_empty() {
        sqlx::query("UPDATE notification_outbox SET attempts = attempts + 1, not_before = now() + interval '1 minute' WHERE id = ANY($1)")
            .bind(postponed)
            .execute(&mut *tx)
            .await?;
    }
    if !batches.is_empty() {
        save_flood_state(&mut tx, svc).await?;
    }
    tx.commit().await?;
    Ok(ids)
}

async fn save_flood_state(conn: &mut PgConnection, svc: &NotifyService) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO pipeline_state (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(STATE_KEY)
    .bind(svc.dispatcher.export_state())
    .execute(conn)
    .await
    .map(|_| ())
}

/// One incident timeline entry for the deliveries of a notification.
async fn write_timeline(conn: &mut PgConnection, batch: Uuid) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, channel_id, channel_name, channel_kind, incident_id, trigger, status, attempts FROM notification_deliveries
         WHERE batch_id = $1 AND incident_id IS NOT NULL ORDER BY id",
    )
    .bind(batch)
    .fetch_all(&mut *conn)
    .await?;
    let Some(first) = rows.first() else { return Ok(()) };
    let (incident, trigger): (Uuid, String) = (first.try_get("incident_id")?, first.try_get("trigger")?);
    let (mut parts, mut list) = (Vec::new(), Vec::new());
    for r in &rows {
        let (name, status, attempts): (String, String, i32) = (r.try_get("channel_name")?, r.try_get("status")?, r.try_get("attempts")?);
        parts.push(format!("{name} ({})", if status == "queued" { "failed, will be tried again" } else { &status }));
        list.push(json!({
            "id": r.try_get::<Uuid, _>("id")?, "channel_id": r.try_get::<Option<Uuid>, _>("channel_id")?, "channel": name,
            "kind": r.try_get::<String, _>("channel_kind")?, "status": status, "attempts": attempts,
        }));
    }
    let actor = crate::pipeline::timeline::Actor { kind: "system", id: None, name: "notifications".into() };
    let summary = format!("Notification {trigger}: {}", parts.join(", "));
    let data = json!({ "trigger": trigger, "deliveries": list });
    crate::pipeline::timeline::append(conn, incident, "notification", &actor, &summary, data).await.map(|_| ())
}

struct Queued {
    id: Uuid,
    ts: DateTime<Utc>,
    batch: Uuid,
    channel_id: Option<Uuid>,
    channel_name: String,
    channel_kind: String,
    attempts: i32,
    payload: Option<Value>,
    dedup_key: Option<Value>,
    /// Some recipients have the message; the attempt is for the others.
    refusals: Option<Refusals>,
}

/// Send queued deliveries.
pub async fn sender(state: AppState, svc: Arc<NotifyService>) {
    let stop = state.tasks.stop_token();
    // claims of the previous process (or of a sender that panicked)
    let mut released = false;
    let mut running: JoinSet<()> = JoinSet::new();
    loop {
        while running.try_join_next().is_some() {}
        if stop.is_cancelled() {
            while running.join_next().await.is_some() {}
            return;
        }
        if svc.loaded.load(Ordering::Acquire) && running.len() < MAX_CONCURRENT {
            let r = async {
                if !released {
                    sqlx::query(sqlf!("UPDATE notification_deliveries d SET claimed_at = NULL WHERE {OPEN} AND claimed_at IS NOT NULL"))
                        .execute(&state.db_work)
                        .await?;
                    released = true;
                }
                claim(&state, MAX_CONCURRENT - running.len()).await
            }
            .await;
            match r {
                Ok(batches) => {
                    for b in batches {
                        running.spawn(send_batch(state.clone(), svc.clone(), b));
                    }
                }
                Err(e) => tracing::warn!("reading the notification queue failed: {e}"),
            }
        }
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = svc.wake_sender.notified() => {}
            Some(_) = running.join_next() => {}
            _ = tokio::time::sleep(POLL) => {}
        }
    }
}

/// Claim the due deliveries of up to `max` notifications.
async fn claim(state: &AppState, max: usize) -> Result<Vec<Vec<Queued>>, sqlx::Error> {
    let rows = sqlx::query(sqlf!(
        "WITH due AS (
             SELECT batch_id, min(next_attempt_at) AS at FROM notification_deliveries d
             WHERE {OPEN} AND next_attempt_at <= now() AND (claimed_at IS NULL OR claimed_at < now() - interval '{LEASE}')
             GROUP BY batch_id ORDER BY at LIMIT $1)
         UPDATE notification_deliveries d SET claimed_at = now() FROM due
         WHERE d.batch_id = due.batch_id AND {OPEN} AND d.next_attempt_at <= now()
           AND (d.claimed_at IS NULL OR d.claimed_at < now() - interval '{LEASE}')
         RETURNING d.id, d.ts, d.batch_id, d.channel_id, d.channel_name, d.channel_kind, d.attempts, d.payload, d.dedup_key, d.refusals"
    ))
    .bind(max as i64)
    .fetch_all(&state.db_work)
    .await?;
    let mut out: std::collections::BTreeMap<Uuid, Vec<Queued>> = Default::default();
    for r in rows {
        let batch: Uuid = r.try_get("batch_id")?;
        out.entry(batch).or_default().push(Queued {
            id: r.try_get("id")?,
            ts: r.try_get("ts")?,
            batch,
            channel_id: r.try_get("channel_id")?,
            channel_name: r.try_get("channel_name")?,
            channel_kind: r.try_get("channel_kind")?,
            attempts: r.try_get("attempts")?,
            payload: r.try_get("payload")?,
            dedup_key: r.try_get("dedup_key")?,
            refusals: r.try_get::<Option<Value>, _>("refusals")?.and_then(|v| serde_json::from_value(v).ok()),
        });
    }
    Ok(out.into_values().collect())
}

async fn send_batch(state: AppState, svc: Arc<NotifyService>, list: Vec<Queued>) {
    let Some(batch) = list.first().map(|q| q.batch) else { return };
    let outcomes = futures::future::join_all(list.iter().map(|q| send_one(&state, &svc, q))).await;
    if outcomes.contains(&true)
        && let Err(e) = until_stored(&state, || async {
            let mut conn = state.db_work.acquire().await?;
            write_timeline(&mut conn, batch).await
        })
        .await
    {
        tracing::warn!("notification not written to the incident timeline: {e}");
    }
}

/// Send one delivery and store the outcome. True when the incident timeline
/// has news: the first attempt, or the final outcome of a later one.
async fn send_one(state: &AppState, svc: &NotifyService, q: &Queued) -> bool {
    let channel = q.channel_id.and_then(|id| svc.channels().into_iter().find(|c| c.id == id));
    let message = q.payload.clone().and_then(|p| serde_json::from_value::<Notification>(p).ok());
    let asked = q.refusals.as_ref().map(Refusals::open);
    let mut tried = false;
    let result = match (&channel, &message) {
        (Some(c), Some(m)) if c.enabled => {
            tried = true;
            match &asked {
                Some(to) => c.channel.deliver_to(m, to).await,
                None => c.channel.deliver(m).await,
            }
        }
        (Some(_), Some(_)) => Err(NotifyError::InvalidConfig("the channel is disabled".into()).into()),
        (None, _) => Err(NotifyError::InvalidConfig("channel not available".into()).into()),
        (_, None) => Err(NotifyError::InvalidConfig("the stored message is unreadable".into()).into()),
    };
    let mut refusals = q.refusals.clone();
    if let Ok(r) = &result {
        match &mut refusals {
            Some(before) => before.retried(r.refusals.clone()),
            None => refusals = Some(r.refusals.clone()),
        }
    }
    let failure = result.as_ref().err().map(|f| clip(&format!("[{}] {}", f.error.code(), f.error), 2000));
    let error = match &refusals {
        // Sent, but whoever looks at the log should see who did not get it.
        Some(r) if !r.list.is_empty() => clip(&r.to_string(), 2000),
        Some(_) => String::new(),
        None => failure.clone().unwrap_or_default(),
    };
    let attempts = match &result {
        Ok(r) => r.attempts,
        Err(f) => f.attempts,
    };
    let attempts = q.attempts.saturating_add(i32::try_from(attempts).unwrap_or(i32::MAX));
    let age = (Utc::now() - q.ts).to_std().unwrap_or_default();
    let limit = Duration::from_secs(state.settings.get_i64(K_RETRY_HOURS).max(0) as u64 * 3600);
    let retry = match &result {
        Ok(r) => (!r.refusals.open().is_empty()).then(|| pause(age)),
        Err(f) => retry_after(&q.channel_kind, &f.error, age),
    }
    .filter(|d| age + *d <= limit);
    let status = match (&refusals, retry) {
        (Some(_), _) => "sent",
        (None, Some(_)) => "queued",
        (None, None) => "failed",
    };
    if let Err(f) = &result {
        match retry {
            Some(d) => tracing::warn!(channel = %q.channel_name, kind = %q.channel_kind, error = %f.error, retry_in_secs = d.as_secs(),
                "notification delivery failed, trying again"),
            None => {
                tracing::error!(channel = %q.channel_name, kind = %q.channel_kind, error = %f.error, attempts, "notification delivery failed")
            }
        }
    }
    let stored = until_stored(state, || async {
        let mut tx = state.db_work.begin().await?;
        if let Some(id) = q.channel_id.filter(|_| tried) {
            // The channel works also when some of its recipients were refused.
            match &result {
                Ok(r) => {
                    if asked.is_none() || r.refusals.list.len() < r.refusals.total {
                        channel_outcome(&mut tx, id, None, false).await?;
                    }
                    channel_refusals(&mut tx, id, asked.as_deref(), &r.refusals, retry.is_none()).await?;
                }
                Err(_) => channel_outcome(&mut tx, id, failure.as_deref(), status == "failed").await?,
            }
        }
        sqlx::query(
            "UPDATE notification_deliveries SET status = $2, attempts = $3, error = $4, claimed_at = NULL,
                sent_at = CASE WHEN $2 = 'sent' THEN coalesce(sent_at, now()) END, failed_at = CASE WHEN $2 = 'failed' THEN now() END,
                next_attempt_at = now() + make_interval(secs => $5), payload = CASE WHEN $5 IS NOT NULL THEN payload END,
                refusals = CASE WHEN $5 IS NOT NULL THEN $6::jsonb END, dedup_key = CASE WHEN $2 = 'queued' THEN dedup_key END
             WHERE id = $1",
        )
        .bind(q.id)
        .bind(status)
        .bind(attempts)
        .bind(&error)
        .bind(retry.map(|d| d.as_secs_f64()))
        .bind(refusals.as_ref().and_then(|r| serde_json::to_value(r).ok()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    })
    .await;
    if let Err(e) = stored {
        tracing::error!(channel = %q.channel_name, status, "the outcome of a notification could not be stored: {e}");
    }
    if status == "failed"
        && let Some(k) = q.dedup_key.clone().and_then(|k| serde_json::from_value::<DedupKey>(k).ok())
    {
        let _guard = svc.flood.lock().await;
        svc.dispatcher.forget(&k);
    }
    state.bus.publish(DomainEvent::NotificationDelivery { delivery_id: q.id });
    asked.is_none() && (status != "queued" || q.attempts == 0)
}

/// Remember on the channel whether it works: `error` of the latest attempt,
/// and whether that message was given up.
pub async fn channel_outcome(conn: &mut PgConnection, channel: Uuid, error: Option<&str>, given_up: bool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE notification_channels SET failing_since = CASE WHEN $2::text IS NOT NULL THEN coalesce(failing_since, now()) END,
            last_failure_at = CASE WHEN $2::text IS NOT NULL THEN now() ELSE last_failure_at END,
            last_failure = coalesce($2, last_failure), given_up = $2::text IS NOT NULL AND (given_up OR $3)
         WHERE id = $1",
    )
    .bind(channel)
    .bind(error)
    .bind(given_up)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Remember on the channel which recipients do not get its messages: `now`
/// comes from a message to all of them, or to `asked` only. Whoever may still
/// get it stays as before, unless this was the `last` attempt.
pub async fn channel_refusals(
    conn: &mut PgConnection,
    channel: Uuid,
    asked: Option<&[String]>,
    now: &Refusals,
    last: bool,
) -> Result<(), sqlx::Error> {
    let (open, refused): (Vec<_>, Vec<_>) = now.list.iter().partition(|r| r.temporary && !last);
    let names = |l: Vec<&ilios_notify::Refusal>| l.into_iter().map(|r| r.recipient.clone()).collect::<Vec<String>>();
    sqlx::query(
        "UPDATE notification_channels SET refused_recipients = ARRAY(SELECT unnest($2::text[]) UNION
            SELECT r FROM unnest(refused_recipients) r WHERE r = ANY($3::text[]) OR r <> ALL($4::text[]))
         WHERE id = $1",
    )
    .bind(channel)
    .bind(names(refused))
    .bind(names(open))
    .bind(asked)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Pause before the next attempt of a delivery that has been waiting for
/// `age`, or `None` when trying again is pointless.
fn retry_after(kind: &str, e: &NotifyError, age: Duration) -> Option<Duration> {
    let transient = match e {
        // the reply codes of SMTP are the other way round: 4xx passes, 5xx stays
        NotifyError::Rejected { status, .. } if kind == "smtp" => (400..500).contains(status),
        NotifyError::Rejected { status: 408 | 425, .. } => true,
        e => e.is_transient(),
    };
    if !transient {
        return None;
    }
    Some(match e {
        NotifyError::RateLimited { retry_after: Some(d), .. } => pause(age).max(*d),
        _ => pause(age),
    })
}

fn pause(age: Duration) -> Duration {
    (age / 2).clamp(Duration::from_secs(30), Duration::from_secs(1800))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_grow_and_permanent_errors_end() {
        let down = NotifyError::Unreachable("x".into());
        let s = Duration::from_secs;
        assert_eq!(retry_after("webhook", &down, s(0)), Some(s(30)));
        assert_eq!(retry_after("webhook", &down, s(600)), Some(s(300)));
        assert_eq!(retry_after("webhook", &down, s(86_400)), Some(s(1800)));
        let rejected = |status| NotifyError::Rejected { status, body_snippet: String::new() };
        assert!(retry_after("webhook", &rejected(503), s(0)).is_some());
        assert!(retry_after("webhook", &rejected(400), s(0)).is_none());
        assert!(retry_after("smtp", &rejected(451), s(0)).is_some());
        assert!(retry_after("smtp", &rejected(550), s(0)).is_none());
        assert!(retry_after("ntfy", &NotifyError::Auth { detail: String::new() }, s(0)).is_none());
        let limited = NotifyError::RateLimited { retry_after: Some(s(900)), detail: String::new() };
        assert_eq!(retry_after("discord", &limited, s(0)), Some(s(900)));
    }
}
