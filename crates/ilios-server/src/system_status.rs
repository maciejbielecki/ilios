//! State of the server's own components (`GET /api/v1/system/status`).
//!
//! `/health` answers whether the process lives and `/health/ready` whether it
//! can serve requests. Neither says whether events are being evaluated or
//! notifications go out. The collector here looks at each component every
//! [`INTERVAL`], keeps the latest [`SystemStatus`], and stores a
//! `system_health` notification when a component is bad for [`HOLD`] or has
//! recovered for as long, so that a short hiccup is not reported twice.
//!
//! While no component has failed, an optional sign of life is sent to
//! `monitoring.heartbeat_url`. It covers what ILIOS cannot report itself: a
//! dead server, or one without a network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ilios_notify::Trigger;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use crate::config::HttpTls;
use crate::notify_service::outbox;
use crate::pipeline::Pipeline;
use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;

/// Pause between two collections.
pub const INTERVAL: Duration = Duration::from_secs(15);
/// How long a new state must last before it is reported.
pub const HOLD: Duration = Duration::from_secs(60);
const HEARTBEAT: Duration = Duration::from_secs(60);
/// The slow facts (sizes, free space) are refreshed this often.
const SLOW: Duration = Duration::from_secs(300);
/// How long lost work is worth a warning: nobody can repair it afterwards.
const LOSS_SHOWN: Duration = Duration::from_secs(24 * 3600);
/// Setting: address that receives the sign of life.
pub const K_HEARTBEAT_URL: &str = "monitoring.heartbeat_url";
/// Setting: free space of the data directory below which it is reported.
pub const K_MIN_FREE_MB: &str = "monitoring.min_free_disk_mb";
/// `pipeline_state` key: what has been reported.
const REPORTED_KEY: &str = "system_health_reported";
/// Age of `/health/ready` answers that are reused.
pub const READY_TTL: Duration = Duration::from_secs(2);

/// Settings owned by this module.
pub fn setting_definitions() -> Vec<SettingDef> {
    vec![
        SettingDef {
            key: K_HEARTBEAT_URL,
            description: "Address (http or https) that is requested every minute while the server is healthy, for an external monitor that \
                 raises the alarm when the requests stop. Only the request itself is sent, no data. Empty = off.",
            kind: SettingKind::Url { max_len: 2048 },
            default: json!(""),
        },
        SettingDef {
            key: K_MIN_FREE_MB,
            description: "Free space (MB) on the disk of the data directory below which the server reports a problem. 0 = never.",
            kind: SettingKind::Int { min: 0, max: 100_000_000 },
            default: json!(2048),
        },
    ]
}

/// A channel may fail this long before it counts as not working, unless a
/// message was given up.
const CHANNEL_PATIENCE: &str = "5 minutes";

/// State of a component, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    /// Works, but needs attention.
    Warning,
    /// Does not do its job.
    Failed,
}

/// One component.
#[derive(Debug, Clone, Serialize)]
pub struct Component {
    pub id: &'static str,
    pub name: &'static str,
    pub state: Level,
    /// One sentence for a person.
    pub detail: String,
    pub data: Value,
}

/// What the collector found at `collected_at`.
#[derive(Debug, Clone, Serialize)]
pub struct SystemStatus {
    /// The worst component.
    pub state: Level,
    pub collected_at: DateTime<Utc>,
    pub version: &'static str,
    pub started_at: DateTime<Utc>,
    pub components: Vec<Component>,
}

#[derive(Default)]
struct Noted {
    retention_at: Option<DateTime<Utc>>,
    retention_ok_at: Option<DateTime<Utc>>,
    retention_failed: Vec<String>,
    partitions_error: Option<String>,
    heartbeat: Option<(DateTime<Utc>, Option<String>)>,
    losses: Losses,
}

/// When the counters of lost work last grew. They start at zero with the server.
#[derive(Default)]
struct Losses {
    skipped: (u64, Option<Instant>),
    errors: (u64, Option<Instant>),
}

/// Whether `total` has grown within [`LOSS_SHOWN`].
fn grew_lately(seen: &mut (u64, Option<Instant>), total: u64, now: Instant) -> bool {
    if total > seen.0 {
        *seen = (total, Some(now));
    }
    seen.1.is_some_and(|at| now.duration_since(at) < LOSS_SHOWN)
}

/// Facts that components report about themselves, and the latest status.
#[derive(Default)]
pub struct Facts {
    noted: Mutex<Noted>,
    latest: RwLock<Option<Arc<SystemStatus>>>,
    ready: tokio::sync::Mutex<Option<(Instant, Readiness)>>,
}

/// Answer of `/health/ready`.
#[derive(Debug, Clone, Copy)]
pub struct Readiness {
    pub database: bool,
    pub migrated: bool,
}

impl Facts {
    fn noted(&self) -> MutexGuard<'_, Noted> {
        self.noted.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A retention run ended; `failed` lists the steps that did not work.
    pub fn retention_ran(&self, failed: Vec<String>) {
        let mut n = self.noted();
        n.retention_at = Some(Utc::now());
        if failed.is_empty() {
            n.retention_ok_at = n.retention_at;
        }
        n.retention_failed = failed;
    }

    /// The event partitions were checked.
    pub fn partitions_checked(&self, error: Option<String>) {
        self.noted().partitions_error = error;
    }

    /// Latest status, once collected.
    pub fn latest(&self) -> Option<Arc<SystemStatus>> {
        self.latest.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// The facts of this server.
pub fn facts(state: &AppState) -> Arc<Facts> {
    state.ext.get_or_insert_with(Facts::default)
}

/// Can the server serve requests? Asks the database at most every
/// [`READY_TTL`], however many probes arrive.
pub async fn readiness(state: &AppState) -> Readiness {
    let facts = facts(state);
    let mut cached = facts.ready.lock().await;
    if let Some((at, r)) = *cached
        && at.elapsed() < READY_TTL
    {
        return r;
    }
    let ask = async {
        // over the pool that serves the API: that is what "ready" promises
        let database = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db).await.is_ok();
        Readiness { database, migrated: database && crate::db::is_migrated(&state.db).await }
    };
    let r = tokio::time::timeout(Duration::from_secs(5), ask).await.unwrap_or(Readiness { database: false, migrated: false });
    *cached = Some((Instant::now(), r));
    r
}

/// Register the settings and start the collector and the sign of life.
pub fn start(state: &AppState) {
    state.settings.register(setting_definitions());
    let st = state.clone();
    state.tasks.spawn("system.status", move || collector(st.clone()));
    let st = state.clone();
    state.tasks.spawn("system.heartbeat", move || heartbeat(st.clone()));
}

/// Facts that are expensive to get.
#[derive(Default)]
struct Slow {
    at: Option<Instant>,
    database_bytes: Option<i64>,
    /// (free, total) bytes of the disk with the data directory.
    disk: Option<(u64, u64)>,
}

async fn collector(state: AppState) {
    let stop = state.tasks.stop_token();
    let facts = facts(&state);
    let mut slow = Slow::default();
    let mut watch = Watch::default();
    let mut loaded = false;
    loop {
        if slow.at.is_none_or(|t| t.elapsed() >= SLOW) {
            slow.database_bytes = sqlx::query_scalar("SELECT pg_database_size(current_database())")
                .fetch_one(&state.db_work)
                .await
                .ok()
                .or(slow.database_bytes);
            let dir = state.config.server.data_dir.clone();
            slow.disk = tokio::task::spawn_blocking(move || disk_space(&dir)).await.ok().flatten();
            slow.at = Some(Instant::now());
        }
        let status = collect(&state, &slow).await;
        if !loaded {
            match sqlx::query_scalar::<_, Value>("SELECT value FROM pipeline_state WHERE key = $1")
                .bind(REPORTED_KEY)
                .fetch_optional(&state.db_work)
                .await
            {
                Ok(v) => {
                    watch.reported = v.and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
                    loaded = true;
                }
                Err(e) => tracing::debug!("reported component states not loaded: {e}"),
            }
        }
        if loaded {
            for change in watch.observe(&status.components, Instant::now()) {
                match report(&state, &watch.reported, &change).await {
                    Ok(()) => {
                        watch.settle(&change);
                        crate::notify_service::wake(&state);
                    }
                    Err(e) => tracing::warn!("a change of the system status could not be reported yet: {e}"),
                }
            }
        }
        *facts.latest.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(status));
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

/// A component whose state changed for good.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Change {
    id: String,
    name: &'static str,
    from: Level,
    to: Level,
    detail: String,
}

/// Which states have been reported, and which are waiting out [`HOLD`].
#[derive(Default)]
struct Watch {
    reported: BTreeMap<String, Level>,
    pending: BTreeMap<String, (Level, Instant)>,
}

impl Watch {
    fn observe(&mut self, components: &[Component], now: Instant) -> Vec<Change> {
        let mut out = Vec::new();
        for c in components {
            let from = self.reported.get(c.id).copied().unwrap_or(Level::Ok);
            if from == c.state {
                self.pending.remove(c.id);
                continue;
            }
            let p = self.pending.entry(c.id.to_string()).or_insert((c.state, now));
            if p.0 != c.state {
                *p = (c.state, now);
            }
            if now.duration_since(p.1) >= HOLD {
                out.push(Change { id: c.id.to_string(), name: c.name, from, to: c.state, detail: c.detail.clone() });
            }
        }
        out
    }

    fn settle(&mut self, c: &Change) {
        self.pending.remove(&c.id);
        self.reported.insert(c.id.clone(), c.to);
    }
}

/// Store the notification intent together with the new reported state.
async fn report(state: &AppState, reported: &BTreeMap<String, Level>, c: &Change) -> Result<(), sqlx::Error> {
    let recovered = c.to == Level::Ok;
    let title = match c.to {
        Level::Ok => format!("ILIOS server: {} works again", c.name),
        Level::Warning => format!("ILIOS server: {} needs attention", c.name),
        Level::Failed => format!("ILIOS server: {} does not work", c.name),
    };
    match c.to {
        Level::Ok => tracing::info!("{title}"),
        _ => tracing::error!("{title}: {}", c.detail),
    }
    let severity = if c.to == Level::Failed { "critical" } else { "medium" };
    let mut now = reported.clone();
    now.insert(c.id.clone(), c.to);
    let mut tx = state.db_work.begin().await?;
    let data = json!({ "title": title, "detail": c.detail, "component": c.name, "severity": severity, "recovered": recovered });
    outbox::enqueue_for(&mut tx, Trigger::SystemHealth, None, data).await?;
    sqlx::query(
        "INSERT INTO pipeline_state (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(REPORTED_KEY)
    .bind(serde_json::to_value(&now).unwrap_or_default())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

async fn collect(state: &AppState, slow: &Slow) -> SystemStatus {
    let mut components = vec![database(state, slow).await];
    components.push(match detection(state).await {
        Ok(c) => c,
        Err(e) => unknown("detection", "Detection", &e),
    });
    components.push(match notifications(state).await {
        Ok(c) => c,
        Err(e) => unknown("notifications", "Notifications", &e),
    });
    components.push(retention(state));
    components.push(disk(state, slow));
    components.push(certificate(state));
    components.push(tasks(state));
    components.extend(crate::intake::components(state).await);
    SystemStatus {
        state: components.iter().map(|c| c.state).max().unwrap_or(Level::Ok),
        collected_at: Utc::now(),
        version: env!("CARGO_PKG_VERSION"),
        started_at: state.started_at,
        components,
    }
}

/// The database did not answer: that is its own component's problem.
pub(crate) fn unknown(id: &'static str, name: &'static str, e: &sqlx::Error) -> Component {
    tracing::debug!(component = id, "system status: {e}");
    Component {
        id,
        name,
        state: Level::Warning,
        detail: "The state is unknown because the database did not answer.".into(),
        data: json!({}),
    }
}

async fn database(state: &AppState, slow: &Slow) -> Component {
    let r = readiness(state).await;
    let (level, detail) = if r.migrated {
        (Level::Ok, "The database answers.".to_string())
    } else if r.database {
        (Level::Failed, "The database answers but does not have the structure this version needs.".to_string())
    } else {
        (Level::Failed, "The database does not answer.".to_string())
    };
    Component { id: "database", name: "Database", state: level, detail, data: json!({ "size_bytes": slow.database_bytes }) }
}

fn minutes(secs: i64) -> String {
    match secs {
        ..120 => format!("{secs} s"),
        120..7200 => format!("{} min", secs / 60),
        _ => format!("{} h", secs / 3600),
    }
}

async fn detection(state: &AppState) -> Result<Component, sqlx::Error> {
    let r = sqlx::query(
        "SELECT count(*) AS batches, COALESCE(sum(event_count), 0)::bigint AS events,
                COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::bigint AS age FROM detection_queue",
    )
    .fetch_one(&state.db_work)
    .await?;
    let (batches, events, age): (i64, i64, i64) = (r.try_get("batches")?, r.try_get("events")?, r.try_get("age")?);
    let svc = crate::pipeline::service(state);
    let c = svc.as_deref().map(|p: &Pipeline| &p.counters);
    let get = |f: fn(&crate::pipeline::Counters) -> &std::sync::atomic::AtomicU64| c.map_or(0, |c| f(c).load(Ordering::Relaxed));
    let (skipped, panics, storage) = (get(|c| &c.events_shed), get(|c| &c.engine_panics), get(|c| &c.storage_errors));
    let last = c.map_or(0, |c| c.last_batch_at.load(Ordering::Relaxed));
    let (skipped_lately, errors_lately) = {
        let facts = facts(state);
        let mut noted = facts.noted();
        let (l, now) = (&mut noted.losses, Instant::now());
        (grew_lately(&mut l.skipped, skipped, now), grew_lately(&mut l.errors, panics + storage, now))
    };
    let (level, detail) = if svc.is_none() {
        (Level::Failed, "The detection pipeline is not running.".to_string())
    } else if age >= 3600 {
        (Level::Failed, format!("Events wait for {} to be evaluated ({events} events).", minutes(age)))
    } else if age >= 600 {
        (Level::Warning, format!("Events wait for {} to be evaluated ({events} events).", minutes(age)))
    } else if skipped_lately {
        (Level::Warning, format!("{skipped} events were not evaluated since the start of the server; they are stored and searchable."))
    } else if errors_lately {
        (Level::Warning, "Detections were lost because of internal errors since the start of the server; see the server log.".to_string())
    } else {
        (Level::Ok, "Events are evaluated as they arrive.".to_string())
    };
    Ok(Component {
        id: "detection",
        name: "Detection",
        state: level,
        detail,
        data: json!({
            "last_run_at": (last > 0).then(|| DateTime::from_timestamp_millis(last)).flatten(),
            "lag_ms": get(|c| &c.lag_ms_last),
            "backlog_batches": batches, "backlog_events": events, "backlog_oldest_secs": age,
            "catching_up": svc.as_ref().is_some_and(|s| s.gate.is_catching_up()),
            "events_deferred": get(|c| &c.events_deferred), "events_skipped": skipped,
            "engine_panics": panics, "storage_errors": storage,
        }),
    })
}

/// A channel that does not work is one whose latest attempt failed, and
/// stays that until a message arrives, however long nothing is sent.
async fn notifications(state: &AppState) -> Result<Component, sqlx::Error> {
    let r = sqlx::query(
        "SELECT (SELECT count(*) FROM notification_outbox) AS intents,
                (SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::bigint FROM notification_outbox) AS intent_age,
                (SELECT count(*) FROM notification_deliveries WHERE failed_at >= now() - interval '1 hour') AS failed,
                count(*) AS queued, count(*) FILTER (WHERE attempts > 0) AS retrying,
                COALESCE(EXTRACT(EPOCH FROM now() - min(ts)), 0)::bigint AS age
         FROM notification_deliveries WHERE status = 'queued'",
    )
    .fetch_one(&state.db_work)
    .await?;
    let n = |k: &str| r.try_get::<i64, _>(k);
    let (intents, intent_age, queued, retrying, age, failed) =
        (n("intents")?, n("intent_age")?, n("queued")?, n("retrying")?, n("age")?, n("failed")?);
    // a single attempt that did not work and is repeated soon is no news
    let rows = sqlx::query(sqlf!(
        "SELECT id, name, failing_since, last_failure_at, last_failure FROM notification_channels
         WHERE enabled AND failing_since IS NOT NULL AND (given_up OR failing_since < now() - interval '{CHANNEL_PATIENCE}') ORDER BY name"
    ))
    .fetch_all(&state.db_work)
    .await?;
    let (mut names, mut failing) = (Vec::new(), Vec::new());
    for r in &rows {
        let name: String = r.try_get("name")?;
        failing.push(json!({
            "id": r.try_get::<uuid::Uuid, _>("id")?, "name": name, "since": r.try_get::<DateTime<Utc>, _>("failing_since")?,
            "last_failure_at": r.try_get::<Option<DateTime<Utc>>, _>("last_failure_at")?, "error": r.try_get::<String, _>("last_failure")?,
        }));
        names.push(name);
    }
    let rows = sqlx::query(
        "SELECT id, name, cardinality(refused_recipients) AS refused FROM notification_channels
         WHERE enabled AND refused_recipients <> '{}' ORDER BY name",
    )
    .fetch_all(&state.db_work)
    .await?;
    let (mut partly, mut refused) = (Vec::new(), Vec::new());
    for r in &rows {
        let name: String = r.try_get("name")?;
        refused.push(json!({ "id": r.try_get::<uuid::Uuid, _>("id")?, "name": name, "refused": r.try_get::<i32, _>("refused")? }));
        partly.push(name);
    }
    let (level, detail) = if intent_age >= 600 {
        (Level::Failed, format!("{intents} notifications wait for {} to be prepared.", minutes(intent_age)))
    } else if !names.is_empty() {
        let detail = format!(
            "The latest message to these channels did not arrive: {}. This ends when a message arrives; a test message counts.",
            names.join(", ")
        );
        (Level::Warning, detail)
    } else if !partly.is_empty() {
        let detail = format!(
            "The mail server refuses some of the recipients of these channels: {}. The delivery log names them. This ends when a message \
             reaches them or the settings of the channel are changed.",
            partly.join(", ")
        );
        (Level::Warning, detail)
    } else {
        (Level::Ok, "Notifications are delivered.".to_string())
    };
    Ok(Component {
        id: "notifications",
        name: "Notifications",
        state: level,
        detail,
        data: json!({
            "waiting": intents, "queued": queued, "retrying": retrying, "oldest_queued_secs": age, "failed_last_hour": failed,
            "failing_channels": failing, "refusing_channels": refused,
        }),
    })
}

fn retention(state: &AppState) -> Component {
    let facts = facts(state);
    let n = facts.noted();
    let overdue = n.retention_ok_at.unwrap_or(state.started_at) < Utc::now() - chrono::Duration::hours(49);
    let (level, detail) = if let Some(e) = &n.partitions_error {
        (Level::Failed, format!("The storage for the events of a day could not be prepared: {e}"))
    } else if !n.retention_failed.is_empty() {
        (Level::Warning, format!("Old data could not be deleted ({}); the next attempt is within an hour.", n.retention_failed.join("; ")))
    } else if overdue {
        (Level::Warning, "Old data has not been deleted for more than two days.".to_string())
    } else if n.retention_at.is_none() {
        (Level::Ok, "Old data is deleted for the first time shortly after the start.".to_string())
    } else {
        (Level::Ok, "Old data is deleted as configured.".to_string())
    };
    Component {
        id: "retention",
        name: "Data retention",
        state: level,
        detail,
        data: json!({ "last_run_at": n.retention_at, "last_success_at": n.retention_ok_at }),
    }
}

fn disk(state: &AppState, slow: &Slow) -> Component {
    let min = state.settings.get_i64(K_MIN_FREE_MB).max(0) as u64 * 1024 * 1024;
    let gb = |b: u64| format!("{:.1} GB", b as f64 / 1e9);
    let (level, detail) = match slow.disk {
        None => (Level::Ok, "The free space of the data directory is not known on this system.".to_string()),
        Some((free, _)) if free < min / 4 => (Level::Failed, format!("Only {} are free on the disk of the data directory.", gb(free))),
        Some((free, _)) if free < min => (Level::Warning, format!("Only {} are free on the disk of the data directory.", gb(free))),
        Some((free, _)) => (Level::Ok, format!("{} are free on the disk of the data directory.", gb(free))),
    };
    Component {
        id: "disk",
        name: "Disk space",
        state: level,
        detail,
        data: json!({ "free_bytes": slow.disk.map(|d| d.0), "total_bytes": slow.disk.map(|d| d.1) }),
    }
}

/// Free and total bytes of the disk that holds `dir`.
fn disk_space(dir: &Path) -> Option<(u64, u64)> {
    let dir: PathBuf = std::path::absolute(dir).ok()?;
    let disks = sysinfo::Disks::new_with_refreshed_list_specifics(sysinfo::DiskRefreshKind::nothing().with_storage());
    disks
        .iter()
        .filter(|d| dir.starts_with(d.mount_point()) && d.total_space() > 0)
        .max_by_key(|d| d.mount_point().components().count())
        .map(|d| (d.available_space(), d.total_space()))
}

fn certificate(state: &AppState) -> Component {
    // the agents always meet the internal certificate, browsers maybe another one
    let mut ends = vec![("server", state.pki.server_cert().not_after)];
    let mut problem = None;
    if state.config.http.tls == HttpTls::Files {
        let r = std::fs::read_to_string(&state.config.http.cert_file)
            .map_err(|e| e.to_string())
            .and_then(|pem| ilios_pki::cert_info_from_pem(&pem).map_err(|e| e.to_string()));
        match r {
            Ok(i) => ends.push(("web", i.not_after)),
            Err(e) => problem = Some(format!("The certificate {} cannot be read: {e}", state.config.http.cert_file)),
        }
    }
    let next = ends.iter().min_by_key(|e| e.1).map_or_else(Utc::now, |e| e.1);
    let days = (next - Utc::now()).num_days();
    let (level, detail) = match problem {
        Some(p) => (Level::Warning, p),
        None if next <= Utc::now() => (Level::Failed, "A certificate of the server has expired.".to_string()),
        None if days < 14 => (Level::Warning, format!("A certificate of the server expires in {days} days.")),
        None => (Level::Ok, format!("The certificates of the server are valid for at least {days} days.")),
    };
    let data = ends.iter().map(|(k, t)| (format!("{k}_not_after"), json!(t))).collect::<serde_json::Map<_, _>>();
    Component { id: "certificate", name: "Certificates", state: level, detail, data: data.into() }
}

fn tasks(state: &AppState) -> Component {
    let stats = state.tasks.stats();
    let recent: Vec<&str> = stats
        .iter()
        .filter(|(_, s)| s.last_failure_at.is_some_and(|t| t > Utc::now() - chrono::Duration::hours(1)))
        .map(|(n, _)| *n)
        .collect();
    let (level, detail) = if recent.is_empty() {
        (Level::Ok, "The background tasks run without interruption.".to_string())
    } else {
        (Level::Warning, format!("Background tasks had to be restarted in the last hour: {}. See the server log.", recent.join(", ")))
    };
    let restarted: BTreeMap<_, _> = stats.iter().filter(|(_, s)| s.restarts > 0).collect();
    Component {
        id: "tasks",
        name: "Background tasks",
        state: level,
        detail,
        data: json!({ "running": stats.len(), "restarts": stats.values().map(|s| s.restarts).sum::<u64>(), "restarted": restarted }),
    }
}

async fn heartbeat(state: AppState) {
    let stop = state.tasks.stop_token();
    let facts = facts(&state);
    let mut pause = Duration::from_secs(20);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(pause) => {}
        }
        pause = HEARTBEAT;
        beat(&state, &facts).await;
    }
}

/// Send one sign of life if one is wanted and deserved. Returns whether it
/// was sent.
pub async fn beat(state: &AppState, facts: &Facts) -> bool {
    let url = state.settings.get_string(K_HEARTBEAT_URL);
    if url.trim().is_empty() {
        return false;
    }
    let Some(status) = facts.latest() else { return false };
    let stale = (Utc::now() - status.collected_at).num_seconds() > 4 * INTERVAL.as_secs() as i64;
    if stale || status.state == Level::Failed {
        tracing::warn!("no sign of life is sent to the external monitor: the server is not healthy");
        return false;
    }
    let result = match ilios_notify::http::parse_service_url(K_HEARTBEAT_URL, &url) {
        Ok(u) => ilios_notify::ping(&u).await,
        Err(e) => Err(e),
    };
    let error = result.err().map(|e| e.to_string());
    if let Some(e) = &error {
        tracing::warn!("the external monitor did not accept the sign of life: {e}");
    }
    let sent = error.is_none();
    facts.noted().heartbeat = Some((Utc::now(), error));
    sent
}

/// The document of `GET /system/status`.
pub fn status_json(state: &AppState) -> Value {
    let facts = facts(state);
    let Some(s) = facts.latest() else {
        return json!({ "state": "unknown", "collected_at": null, "version": env!("CARGO_PKG_VERSION"),
            "started_at": state.started_at, "components": [], "heartbeat": null });
    };
    let mut v = serde_json::to_value(&*s).unwrap_or_default();
    let on = !state.settings.get_string(K_HEARTBEAT_URL).trim().is_empty();
    let last = facts.noted().heartbeat.clone().filter(|_| on);
    v["heartbeat"] = json!({ "enabled": on, "last_at": last.as_ref().map(|l| l.0), "last_error": last.and_then(|l| l.1) });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_work_is_shown_for_a_day_after_the_last_loss() {
        let t = Instant::now();
        let at = |h: u64| t + Duration::from_secs(h * 3600);
        let mut seen = (0, None);
        assert!(!grew_lately(&mut seen, 0, at(0)));
        assert!(grew_lately(&mut seen, 5, at(1)));
        assert!(grew_lately(&mut seen, 5, at(24)));
        assert!(!grew_lately(&mut seen, 5, at(25)));
        assert!(grew_lately(&mut seen, 6, at(30)));
        assert!(!grew_lately(&mut seen, 6, at(54)));
    }

    fn comp(state: Level) -> Vec<Component> {
        vec![Component { id: "x", name: "X", state, detail: String::new(), data: json!({}) }]
    }

    #[test]
    fn only_lasting_changes_are_reported_and_only_once() {
        let mut w = Watch::default();
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        assert!(w.observe(&comp(Level::Failed), at(0)).is_empty());
        assert!(w.observe(&comp(Level::Failed), at(30)).is_empty());
        // back in time: nobody hears of it
        assert!(w.observe(&comp(Level::Ok), at(45)).is_empty());
        assert!(w.observe(&comp(Level::Failed), at(60)).is_empty());
        assert!(w.observe(&comp(Level::Failed), at(100)).is_empty());
        let c = w.observe(&comp(Level::Failed), at(120));
        assert_eq!((c.len(), c[0].from, c[0].to), (1, Level::Ok, Level::Failed));
        // not stored yet: offered again
        assert_eq!(w.observe(&comp(Level::Failed), at(135)).len(), 1);
        w.settle(&c[0]);
        assert!(w.observe(&comp(Level::Failed), at(300)).is_empty());
        // recovery waits as well
        assert!(w.observe(&comp(Level::Ok), at(310)).is_empty());
        assert!(w.observe(&comp(Level::Failed), at(320)).is_empty());
        assert!(w.observe(&comp(Level::Ok), at(330)).is_empty());
        assert_eq!(w.observe(&comp(Level::Ok), at(395))[0].to, Level::Ok);
    }

    #[test]
    fn the_disk_of_an_existing_directory_is_found() {
        let (free, total) = disk_space(&std::env::temp_dir()).expect("disk of the temp directory");
        assert!(total > 0 && free <= total);
    }
}
