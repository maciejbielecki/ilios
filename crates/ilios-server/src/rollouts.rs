//! Staged agent updates. A build with a rollout is offered only to the
//! members of the stages that have begun ([`OFFERED`]). [`tick`] follows what
//! the members report, begins the next stage when the current one works, and
//! stops the rollout when too many fail.
//!
//! The signals are those that every agent gives anyway: the version of its
//! Hello, its heartbeats, the failed modules in its health, the download of
//! the build, and the events `update_rolled_back`, `update_failed`,
//! `update_rejected` and `update_delayed` ([`note_reports`]).
//!
//! A computer whose own configuration does not let it install the build is a
//! member with the state `manual`: it neither fails nor holds anything up.
//!
//! Every build is looked at by itself: a rollout that was stopped keeps
//! nobody from getting a later version.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Event;
use ilios_notify::Trigger;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::agents::{Computer, can_install, compare_versions, computers};
use crate::audit::{self, AuditEntry};
use crate::maintenance_windows::counted;
use crate::notify_service::{self, clip, outbox};
use crate::settings::{SettingDef, SettingKind};
use crate::state::AppState;

/// Setting: what happens with a new build when the upload does not say.
pub const K_MODE: &str = "agents.update_rollout";
/// Stages of a rollout that does not name any.
pub const DEFAULT_PERCENTS: [i16; 2] = [10, 50];
pub const DEFAULT_SOAK_MINUTES: i32 = 60;
pub const DEFAULT_MAX_FAILED_PERCENT: i16 = 10;

const INTERVAL: Duration = Duration::from_secs(30);
/// An agent that began to update and is not heard of for this long counts as
/// failed. Longer than the half hour after which an agent undoes an update
/// with which it cannot reach the server.
const SILENT_MINUTES: i64 = 45;
/// One that is often switched off gets this long, a weekend, to come back.
const AWAY_HOURS: i64 = 72;
/// So many computers of a stage that vanish in the update are no coincidence.
const VANISHED: usize = 2;
/// An agent that ran this long with the new version is over the update: when
/// it goes silent later, somebody has switched the computer off.
const PROVEN_MINUTES: i64 = 5;
/// A stage waits this long for reachable agents that do not take the update
/// (updates switched off on the computer, or installed by hand). One that took
/// it and still runs the old version after this time has failed.
const PATIENCE_HOURS: i64 = 24;
/// Attempts to download or to start an update after which it counts as failed.
/// Both take about a quarter of an hour ([`note_reports`]).
const DOWNLOAD_ATTEMPTS: u64 = 5;
const START_ATTEMPTS: u64 = 3;
/// Computers named in a notification.
const NAMED: usize = 5;
/// Computers listed in `agent_rollouts.waiting_for`.
const LISTED: usize = 50;
/// A pause this long between two checks means that the server itself was not
/// running (suspended computer).
const GAP_SECS: i64 = 120;

/// Condition on `agent_updates u LEFT JOIN agent_rollouts r`: the build is
/// offered to the agent `$1`.
pub const OFFERED: &str = "(r.id IS NULL OR r.state = 'done' OR (r.state = 'running' AND EXISTS (
        SELECT 1 FROM agent_rollout_members m WHERE m.rollout_id = r.id AND m.agent_id = $1 AND m.state <> 'failed')))";

pub fn setting_definitions() -> Vec<SettingDef> {
    vec![SettingDef {
        key: K_MODE,
        description: "How a new agent build is offered when the upload does not say it: all_at_once, or staged (10 %, 50 %, then all \
             computers; the next stage begins when the updated ones have worked for an hour, and a failure stops it).",
        kind: SettingKind::Enum(&["all_at_once", "staged"]),
        default: json!("all_at_once"),
    }]
}

/// What a new rollout is made of (checked by the API).
#[derive(Debug, Clone)]
pub struct Plan {
    pub test_agents: Vec<Uuid>,
    pub test_system_id: Option<Uuid>,
    /// Ascending; 100 is added when it is missing.
    pub percents: Vec<i16>,
    pub soak_minutes: i32,
    pub max_failed_percent: i16,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            test_agents: Vec::new(),
            test_system_id: None,
            percents: DEFAULT_PERCENTS.to_vec(),
            soak_minutes: DEFAULT_SOAK_MINUTES,
            max_failed_percent: DEFAULT_MAX_FAILED_PERCENT,
        }
    }
}

impl Plan {
    pub fn has_test_group(&self) -> bool {
        !self.test_agents.is_empty() || self.test_system_id.is_some()
    }
}

/// Create the rollout of a build. It begins with the next [`tick`].
pub async fn create(conn: &mut PgConnection, update: Uuid, p: &Plan, by: Uuid) -> Result<Uuid, sqlx::Error> {
    let mut percents = p.percents.clone();
    if percents.last() != Some(&100) {
        percents.push(100);
    }
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO agent_rollouts (id, update_id, test_agents, test_system_id, has_test_group, percents, soak_minutes, max_failed_percent,
                                     created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(update)
    .bind(&p.test_agents)
    .bind(p.test_system_id)
    .bind(p.has_test_group())
    .bind(percents)
    .bind(p.soak_minutes)
    .bind(p.max_failed_percent)
    .bind(by)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Remember reports about updates that did not work. Part of the ingest
/// transaction; only versions that were published here are kept.
pub async fn note_reports(conn: &mut PgConnection, agent: Uuid, events: &[Event]) -> Result<(), sqlx::Error> {
    for e in events.iter().filter(|e| e.module == "agent.core" && is_failure(e)) {
        let Some(version) = e.fields.get("version").and_then(|v| v.as_str()) else { continue };
        sqlx::query(
            "INSERT INTO agent_update_reports (agent_id, version, action, detail)
             SELECT $1, $2, $3, $4 WHERE EXISTS (SELECT 1 FROM agent_updates WHERE version = $2)
             ON CONFLICT (agent_id, version) DO UPDATE SET action = EXCLUDED.action, detail = EXCLUDED.detail, received_at = now()",
        )
        .bind(agent)
        .bind(version)
        .bind(&e.action)
        .bind(clip(&e.message, 500))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Does the event say that an update will not work? One attempt that did not
/// succeed is no failure yet, the agent tries again.
fn is_failure(e: &Event) -> bool {
    match e.action.as_str() {
        "update_rolled_back" | "update_failed" | "update_rejected" => true,
        "update_delayed" => {
            let enough = if e.fields.get("step").and_then(|v| v.as_str()) == Some("download") { DOWNLOAD_ATTEMPTS } else { START_ATTEMPTS };
            e.fields.get("attempts").and_then(|v| v.as_u64()).is_some_and(|n| n >= enough)
        }
        _ => false,
    }
}

/// Since when agents can be heard without a break. Without heartbeats, be it
/// that the server or its database was away, nobody is silent.
struct Observing {
    since: DateTime<Utc>,
    checked_at: DateTime<Utc>,
}

fn observing(state: &AppState) -> Arc<Mutex<Observing>> {
    state.ext.get_or_insert_with(|| Mutex::new(Observing { since: state.started_at, checked_at: state.started_at }))
}

/// Count silence from `since` on (also for tests).
pub fn observe_from(state: &AppState, since: DateTime<Utc>) {
    let o = observing(state);
    let mut o = o.lock().unwrap_or_else(|p| p.into_inner());
    *o = Observing { since, checked_at: Utc::now() };
}

fn observing_since(state: &AppState, now: DateTime<Utc>) -> DateTime<Utc> {
    let o = observing(state);
    let mut o = o.lock().unwrap_or_else(|p| p.into_inner());
    if (now - o.checked_at).num_seconds() > GAP_SECS {
        o.since = now;
    }
    o.checked_at = now;
    o.since
}

/// Follow the rollouts.
pub async fn run(state: AppState) {
    let stop = state.tasks.stop_token();
    observe_from(&state, Utc::now());
    loop {
        if let Err(e) = tick(&state).await {
            tracing::warn!("the rollouts of agent updates could not be checked: {e}");
            observe_from(&state, Utc::now());
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

struct Rollout {
    id: Uuid,
    update_id: Uuid,
    state: String,
    version: String,
    os: String,
    arch: String,
    package: String,
    test_agents: Vec<Uuid>,
    test_system_id: Option<Uuid>,
    has_test_group: bool,
    percents: Vec<i16>,
    stage: i32,
    soak_minutes: i32,
    max_failed_percent: i16,
    waiting_reported: bool,
}

impl Rollout {
    fn from_row(r: &PgRow) -> Result<Rollout, sqlx::Error> {
        Ok(Rollout {
            id: r.try_get("id")?,
            update_id: r.try_get("update_id")?,
            state: r.try_get("state")?,
            version: r.try_get("version")?,
            os: r.try_get("os")?,
            arch: r.try_get("arch")?,
            package: r.try_get("package")?,
            test_agents: r.try_get("test_agents")?,
            test_system_id: r.try_get("test_system_id")?,
            has_test_group: r.try_get("has_test_group")?,
            percents: r.try_get("percents")?,
            stage: r.try_get("stage")?,
            soak_minutes: r.try_get("soak_minutes")?,
            max_failed_percent: r.try_get("max_failed_percent")?,
            waiting_reported: r.try_get("waiting_reported")?,
        })
    }

    fn label(&self) -> String {
        format!("{} for {} ({})", self.version, self.os, self.package)
    }

    /// Share of the computers in stage `n`; `None`: the test group.
    fn percent(&self, n: i32) -> Option<i16> {
        let i = usize::try_from(n - i32::from(self.has_test_group)).ok()?;
        self.percents.get(i).copied()
    }

    fn stages(&self) -> i32 {
        self.percents.len() as i32 + i32::from(self.has_test_group)
    }

    fn fits(&self, c: &Computer) -> bool {
        fits(c, &self.os, &self.arch, &self.package)
    }

    fn has_it(&self, c: &Computer) -> bool {
        compare_versions(&c.version, &self.version).is_ge()
    }
}

/// Can the computer install a build for this platform?
pub fn fits(c: &Computer, os: &str, arch: &str, package: &str) -> bool {
    c.os == os && c.arch == arch && !c.version.is_empty() && c.package.as_deref().is_none_or(|p| p == package)
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Member {
    agent: Uuid,
    stage: i32,
    state: String,
    detail: String,
    offered_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
    failed_modules_before: i32,
    retried: bool,
}

/// The two times that a judgement depends on.
#[derive(Clone, Copy)]
struct Clock {
    now: DateTime<Utc>,
    /// See [`Observing`].
    since: DateTime<Utc>,
}

impl Clock {
    /// Minutes for which the computer could have been heard and was not.
    fn quiet(&self, c: &Computer) -> i64 {
        (self.now - c.last_seen.map_or(self.since, |t| t.max(self.since))).num_minutes()
    }
}

/// Did the computer vanish in the update or shortly after it? Goes for every
/// computer; [`judge`] is patient with one that is often switched off.
fn vanished(m: &Member, c: &Computer, online: bool, at: Clock) -> bool {
    let proven = m.updated_at.is_some_and(|since| c.last_seen.is_some_and(|t| (t - since).num_minutes() >= PROVEN_MINUTES));
    !online
        && !proven
        && at.quiet(c) >= SILENT_MINUTES
        && (m.state == "silent" || m.state == "updated" || (m.state == "installing" && m.started_at.is_some()))
}

/// Several computers of a stage that vanished in the update count, whether
/// they are often switched off or not.
fn judge_together(members: &mut [Member], vanished: &HashSet<Uuid>) {
    let mut per_stage: HashMap<i32, usize> = HashMap::new();
    for m in members.iter().filter(|m| vanished.contains(&m.agent)) {
        *per_stage.entry(m.stage).or_default() += 1;
    }
    for m in members.iter_mut().filter(|m| m.state != "silent" && vanished.contains(&m.agent)) {
        if per_stage.get(&m.stage).is_some_and(|n| *n >= VANISHED) {
            m.state = "silent".into();
            m.detail = "not heard of since the update began, like others of this stage".into();
        }
    }
}

/// What a member's reports mean now.
fn judge(m: &Member, r: &Rollout, c: &Computer, online: bool, report: Option<&str>, at: Clock) -> Member {
    let mut n = m.clone();
    let now = at.now;
    let minutes = |t: DateTime<Utc>| (now - t).num_minutes();
    let quiet = at.quiet(c);
    // a computer that is often switched off may just be that
    let excused = c.often_off && c.last_seen.is_some_and(|t| (now - t).num_hours() < AWAY_HOURS);
    const EXCUSED: &str = "not heard of since the update began; it is often switched off and counts as failed after three days";
    n.detail.clear();
    let state = if r.has_it(c) {
        let since = *n.updated_at.get_or_insert(now);
        if m.state == "healthy" {
            "healthy"
        } else if !online {
            let proven = c.last_seen.is_some_and(|t| (t - since).num_minutes() >= PROVEN_MINUTES);
            if quiet >= SILENT_MINUTES && !proven {
                n.detail = if excused { EXCUSED } else { "not heard of since shortly after the update" }.into();
                if excused { "updated" } else { "silent" }
            } else {
                "updated"
            }
        } else if c.failed_modules > m.failed_modules_before {
            n.detail = "more modules fail than before the update".into();
            if minutes(since) >= SILENT_MINUTES { "failed" } else { "updated" }
        } else if minutes(since) >= i64::from(r.soak_minutes) {
            "healthy"
        } else {
            "updated"
        }
    } else if let Some(d) = report {
        n.detail = d.to_string();
        "failed"
    } else if m.updated_at.is_some() {
        n.detail = format!("went back to version {}", c.version);
        "failed"
    } else if !can_install(&c.version, &r.package) {
        n.detail = "version 0.1.3 and older cannot install a package itself, install it there by hand".into();
        "manual"
    } else if c.updates_itself == Some(false) {
        n.detail = "does not install updates itself (configuration on the computer), install it there by hand".into();
        "manual"
    } else if online && m.started_at.is_some_and(|t| minutes(t) >= PATIENCE_HOURS * 60) {
        n.detail = "still runs the old version a day after the download".into();
        "failed"
    } else if m.started_at.is_some() {
        if !online && quiet >= SILENT_MINUTES {
            n.detail = if excused { EXCUSED } else { "began to update and was not heard of again" }.into();
            if excused { "installing" } else { "silent" }
        } else {
            "installing"
        }
    } else {
        "waiting"
    };
    if matches!(state, "waiting" | "installing")
        && n.detail.is_empty()
        && let Some(u) = c.update.as_ref().filter(|u| u.version == r.version)
    {
        n.detail = clip(&u.detail, 500);
    }
    n.state = state.to_string();
    n
}

/// Does the current stage work, so that the next one may begin? With every
/// member comes for how many minutes it is offline (`None`: online). `proven`:
/// the build works on some computer, of whatever stage.
///
/// A computer that went offline in the middle of the update holds the stage up
/// until it would count as silent, because the update may be the reason. The
/// ones that remain after that (switched off after it worked, or often
/// switched off) are waited for only while the build is not proven here, and
/// at most [`PATIENCE_HOURS`]. One that was not switched on yet does not hold
/// anything up either, once it is certain that it is not only the server that
/// has just started.
///
/// Computers that failed and try again after "continue" are the reason why the
/// rollout was stopped: they hold the stage until the build works on one of it.
fn complete(stage: &[(&Member, Option<i64>)], proven: bool, now: DateTime<Utc>) -> bool {
    let is = |s: &str| stage.iter().any(|(m, _)| m.state == s);
    let healthy = is("healthy");
    let patient = |t: DateTime<Utc>| (now - t).num_hours() < PATIENCE_HOURS;
    let holds_up = |(m, offline): &(&Member, Option<i64>)| match (m.state.as_str(), offline) {
        ("waiting" | "installing" | "updated", _) if m.retried && !healthy => true,
        ("installing" | "updated", None) => true,
        ("installing" | "updated", Some(quiet)) => {
            *quiet < SILENT_MINUTES || (!healthy && patient(m.updated_at.or(m.started_at).unwrap_or(m.offered_at)))
        }
        ("waiting", None) => !m.retried && patient(m.offered_at),
        ("waiting", Some(quiet)) => !m.retried && (*quiet < SILENT_MINUTES || !healthy) && patient(m.offered_at),
        _ => false,
    };
    let works = healthy || (proven && !is("failed") && !is("silent"));
    stage.is_empty() || (works && !stage.iter().any(holds_up))
}

/// A fixed but different order of the computers for every rollout.
fn draw(rollout: Uuid, agent: Uuid) -> [u8; 32] {
    Sha256::new().chain_update(rollout.as_bytes()).chain_update(agent.as_bytes()).finalize().into()
}

/// The computers that join in stage `n`.
fn choose<'a>(r: &Rollout, n: i32, all: &'a [Computer], members: &HashSet<Uuid>, online: impl Fn(&Computer) -> bool) -> Vec<&'a Computer> {
    let fitting: Vec<&Computer> = all.iter().filter(|c| r.fits(c)).collect();
    let mut free: Vec<&Computer> = fitting.iter().copied().filter(|c| !r.has_it(c) && !members.contains(&c.id)).collect();
    let Some(percent) = r.percent(n) else {
        free.retain(|c| r.test_agents.contains(&c.id) || r.test_system_id == Some(c.system_id));
        return free;
    };
    // those that can tell soon whether it works come first
    free.sort_by_cached_key(|c| (c.updates_itself == Some(false), !online(c), c.often_off, draw(r.id, c.id)));
    let wanted = (fitting.len() * percent.max(0) as usize).div_ceil(100);
    let have = fitting.len() - free.len();
    free.truncate(wanted.saturating_sub(have));
    free
}

/// Look at every rollout that is not finished.
pub async fn tick(state: &AppState) -> Result<(), sqlx::Error> {
    let now = Utc::now();
    let at = Clock { now, since: observing_since(state, now) };
    let open: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM agent_rollouts WHERE state IN ('running', 'paused', 'stopped') ORDER BY created_at")
            .fetch_all(&state.db_work)
            .await?;
    if open.is_empty() {
        return Ok(());
    }
    let all = computers(&state.db_work).await?;
    let mut failed = None;
    for id in open {
        if let Err(e) = follow(state, id, &all, at).await {
            tracing::warn!(rollout = %id, "a rollout could not be checked: {e}");
            failed = Some(e);
        }
    }
    failed.map_or(Ok(()), Err)
}

async fn follow(state: &AppState, id: Uuid, all: &[Computer], at: Clock) -> Result<(), sqlx::Error> {
    let mut tx = state.db_work.begin().await?;
    let row = sqlx::query(
        "SELECT r.*, u.version, u.os, u.arch, u.package FROM agent_rollouts r JOIN agent_updates u ON u.id = r.update_id
         WHERE r.id = $1 AND r.state IN ('running', 'paused', 'stopped') FOR UPDATE OF r",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(mut r) = row.as_ref().map(Rollout::from_row).transpose()? else { return Ok(()) };
    let by_id: HashMap<Uuid, &Computer> = all.iter().map(|c| (c.id, c)).collect();
    let online = |c: &Computer| c.is_online(state);

    let rows = sqlx::query(
        "SELECT m.*, p.detail AS report FROM agent_rollout_members m
         LEFT JOIN agent_update_reports p ON p.agent_id = m.agent_id AND p.version = $2 AND p.received_at >= m.offered_at
         WHERE m.rollout_id = $1 ORDER BY m.agent_id",
    )
    .bind(id)
    .bind(&r.version)
    .fetch_all(&mut *tx)
    .await?;
    let mut stored = Vec::with_capacity(rows.len());
    let mut members = Vec::with_capacity(rows.len());
    let mut gone = HashSet::new();
    for row in &rows {
        let m = Member {
            agent: row.try_get("agent_id")?,
            stage: row.try_get("stage")?,
            state: row.try_get("state")?,
            detail: row.try_get("detail")?,
            offered_at: row.try_get("offered_at")?,
            started_at: row.try_get("started_at")?,
            updated_at: row.try_get("updated_at")?,
            failed_modules_before: row.try_get("failed_modules_before")?,
            retried: row.try_get("retried")?,
        };
        // revoked, or it turned out to install another kind of package
        let Some(c) = by_id.get(&m.agent).filter(|c| r.fits(c)) else {
            sqlx::query("DELETE FROM agent_rollout_members WHERE rollout_id = $1 AND agent_id = $2")
                .bind(id)
                .bind(m.agent)
                .execute(&mut *tx)
                .await?;
            continue;
        };
        let n = judge(&m, &r, c, online(c), row.try_get::<Option<String>, _>("report")?.as_deref(), at);
        if vanished(&n, c, online(c), at) {
            gone.insert(n.agent);
        }
        stored.push(m);
        members.push(n);
    }
    judge_together(&mut members, &gone);
    for (m, n) in stored.iter().zip(&members) {
        if n != m {
            sqlx::query(
                "UPDATE agent_rollout_members SET state = $3, detail = $4, updated_at = $5 WHERE rollout_id = $1 AND agent_id = $2",
            )
            .bind(id)
            .bind(n.agent)
            .bind(&n.state)
            .bind(&n.detail)
            .bind(n.updated_at)
            .execute(&mut *tx)
            .await?;
        }
    }
    let mut woken = false;
    if r.state == "running" {
        let bad: Vec<&Member> = members.iter().filter(|m| matches!(m.state.as_str(), "failed" | "silent")).collect();
        let able = members.iter().filter(|m| m.state != "manual").count();
        if bad.len() * 100 > able * r.max_failed_percent.max(0) as usize {
            stop(&mut tx, &r, &bad, able, &by_id).await?;
            woken = true;
        } else {
            woken = advance(&mut tx, &mut r, &members, all, &by_id, at, online).await?;
        }
    }
    tx.commit().await?;
    if woken {
        notify_service::wake(state);
    }
    Ok(())
}

fn entry(action: &str, r: &Rollout, details: serde_json::Value) -> AuditEntry {
    AuditEntry::new(action).target("agent_update", r.update_id).details(details)
}

async fn stop(tx: &mut PgConnection, r: &Rollout, bad: &[&Member], of: usize, by_id: &HashMap<Uuid, &Computer>) -> Result<(), sqlx::Error> {
    let mut names: Vec<String> =
        bad.iter().take(NAMED).map(|m| format!("{}: {}", by_id.get(&m.agent).map_or("?", |c| c.name.as_str()), m.detail)).collect();
    if bad.len() > NAMED {
        names.push(format!("and {} more", bad.len() - NAMED));
    }
    let reason = format!("{} of {} failed. {}", bad.len(), counted(of, "computer", "computers"), names.join("; "));
    tracing::error!(version = r.version, os = r.os, "the rollout of an agent update was stopped: {reason}");
    sqlx::query("UPDATE agent_rollouts SET state = 'stopped', reason = $2, updated_at = now() WHERE id = $1")
        .bind(r.id)
        .bind(clip(&reason, 2000))
        .execute(&mut *tx)
        .await?;
    audit::append(tx, &entry("agent_rollout.stop", r, json!({ "version": r.version, "stage": r.stage, "reason": reason }))).await?;
    let data = json!({
        "title": format!("Agent update {} was stopped", r.label()),
        "detail": format!("{reason}\nNo other computer gets this version until an administrator continues the rollout."),
        "component": "Agent updates", "severity": "high", "recovered": false,
    });
    outbox::enqueue_for(tx, Trigger::SystemHealth, None, data).await
}

/// Begin the next stage when the current one is complete, and let computers
/// join that belong to the last one.
/// True when a notification was stored.
async fn advance(
    tx: &mut PgConnection,
    r: &mut Rollout,
    members: &[Member],
    all: &[Computer],
    by_id: &HashMap<Uuid, &Computer>,
    at: Clock,
    online: impl Fn(&Computer) -> bool,
) -> Result<bool, sqlx::Error> {
    let current: Vec<(&Member, Option<i64>)> = members
        .iter()
        .filter(|m| m.stage == r.stage)
        .map(|m| (m, by_id.get(&m.agent).filter(|c| !online(c)).map(|c| at.quiet(c))))
        .collect();
    let ids: HashSet<Uuid> = members.iter().map(|m| m.agent).collect();
    let begun = r.stage;
    let mut joining = Vec::new();
    // enrolled since the last stage began
    if r.stage >= 0 && r.stage == r.stages() - 1 {
        joining = choose(r, r.stage, all, &ids, &online);
    }
    let proven = members.iter().any(|m| m.state == "healthy");
    if joining.is_empty() && complete(&current, proven, at.now) {
        // stages without a computer are passed over
        while joining.is_empty() && r.stage < r.stages() {
            r.stage += 1;
            joining = if r.stage < r.stages() { choose(r, r.stage, all, &ids, &online) } else { Vec::new() };
        }
        // Everybody is switched off, at a weekend for example: going on would
        // only offer the build to all of them at once when they are back.
        let tried =
            current.is_empty() || current.iter().any(|(m, _)| m.state == "healthy") || current.iter().all(|(m, _)| m.state == "manual");
        if !tried && !joining.is_empty() && !joining.iter().any(|c| online(c)) {
            joining.clear();
            r.stage = begun;
        }
    }
    if !joining.is_empty() {
        let (agents, failing): (Vec<Uuid>, Vec<i32>) = joining.iter().map(|c| (c.id, c.failed_modules)).unzip();
        sqlx::query(
            "INSERT INTO agent_rollout_members (rollout_id, agent_id, stage, failed_modules_before)
             SELECT $1, a.id, $2, a.failing FROM unnest($3::uuid[], $4::int[]) AS a (id, failing)
             WHERE EXISTS (SELECT 1 FROM agents WHERE id = a.id)",
        )
        .bind(r.id)
        .bind(r.stage)
        .bind(&agents)
        .bind(&failing)
        .execute(&mut *tx)
        .await?;
    }
    if r.stage == begun {
        return wait_for(tx, r, &current, by_id, at.now).await;
    }
    let done = r.stage >= r.stages();
    sqlx::query(
        "UPDATE agent_rollouts SET stage = $2, state = CASE WHEN $3 THEN 'done' ELSE state END, stage_started_at = now(), updated_at = now(),
            waiting_for = '[]', waiting_reported = false
         WHERE id = $1",
    )
    .bind(r.id)
    .bind(if done { r.stages() - 1 } else { r.stage })
    .bind(done)
    .execute(&mut *tx)
    .await?;
    let (action, details) = if done {
        ("agent_rollout.finish", json!({ "version": r.version }))
    } else {
        (
            "agent_rollout.stage",
            json!({ "version": r.version, "stage": r.stage, "percent": r.percent(r.stage), "computers": joining.len() }),
        )
    };
    tracing::info!(version = r.version, os = r.os, stage = r.stage, joining = joining.len(), done, "agent update: next stage");
    audit::append(tx, &entry(action, r, details)).await?;
    Ok(false)
}

/// Note for whom the stage waits, and say it once when that takes long. True
/// when a notification was stored.
async fn wait_for(
    tx: &mut PgConnection,
    r: &Rollout,
    stage: &[(&Member, Option<i64>)],
    by_id: &HashMap<Uuid, &Computer>,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let name = |m: &Member| by_id.get(&m.agent).map_or("?", |c| c.name.as_str());
    let open: Vec<&(&Member, Option<i64>)> =
        stage.iter().filter(|(m, _)| matches!(m.state.as_str(), "waiting" | "installing" | "updated")).collect();
    let list: Vec<serde_json::Value> =
        open.iter().take(LISTED).map(|(m, off)| json!({ "agent_id": m.agent, "name": name(m), "online": off.is_none() })).collect();
    sqlx::query("UPDATE agent_rollouts SET waiting_for = $2 WHERE id = $1 AND waiting_for <> $2")
        .bind(r.id)
        .bind(json!(list))
        .execute(&mut *tx)
        .await?;
    // a computer that is being watched after the update is progress
    let progress = |(m, off): &&(&Member, Option<i64>)| off.is_none() && m.state == "updated";
    let long = stage.iter().map(|(m, _)| m.offered_at).max().is_some_and(|t| (now - t).num_hours() >= PATIENCE_HOURS);
    if r.waiting_reported || !long || open.iter().any(progress) {
        return Ok(false);
    }
    let mut names: Vec<String> =
        open.iter().take(NAMED).map(|(m, off)| format!("{}{}", name(m), if off.is_some() { " (switched off)" } else { "" })).collect();
    if open.len() > NAMED {
        names.push(format!("and {} more", open.len() - NAMED));
    }
    let whom = if names.is_empty() { "None of its computers can try it.".into() } else { format!("Waiting for: {}.", names.join(", ")) };
    let data = json!({
        "title": format!("Agent update {} is waiting", r.label()),
        "detail": format!("The next stage does not begin because no computer of the current one has worked with this version yet. {whom}\n\
                           Let one of them install it, or give the rollout up and start one with other computers."),
        "component": "Agent updates", "severity": "medium", "recovered": false,
    });
    tracing::warn!(version = r.version, os = r.os, "the rollout of an agent update does not get on. {whom}");
    outbox::enqueue_for(tx, Trigger::SystemHealth, None, data).await?;
    sqlx::query("UPDATE agent_rollouts SET waiting_reported = true WHERE id = $1").bind(r.id).execute(tx).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rollout(test: &[Uuid], percents: &[i16]) -> Rollout {
        Rollout {
            id: Uuid::nil(),
            update_id: Uuid::nil(),
            state: "running".into(),
            version: "2.0.0".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            package: "binary".into(),
            test_agents: test.to_vec(),
            test_system_id: None,
            has_test_group: !test.is_empty(),
            percents: percents.to_vec(),
            stage: 0,
            soak_minutes: 60,
            max_failed_percent: 10,
            waiting_reported: false,
        }
    }

    fn computer(version: &str, seen_minutes_ago: i64) -> Computer {
        Computer {
            id: Uuid::now_v7(),
            system_id: Uuid::nil(),
            name: "c".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            version: version.into(),
            package: None,
            updates_itself: None,
            update: None,
            last_seen: Some(Utc::now() - chrono::Duration::minutes(seen_minutes_ago)),
            often_off: false,
            failed_modules: 0,
        }
    }

    #[test]
    fn stages_grow_to_everybody_and_skip_other_platforms() {
        let mut all: Vec<Computer> = (0..20).map(|_| computer("1.0.0", 0)).collect();
        all.push(Computer { os: "windows".into(), ..computer("1.0.0", 0) });
        all.push(Computer { package: Some("deb".into()), ..computer("1.0.0", 0) });
        let r = rollout(&[all[3].id, all[20].id], &[10, 50, 100]);
        let mut members = HashSet::new();
        let sizes: Vec<usize> = (0..r.stages())
            .map(|n| {
                let c = choose(&r, n, &all, &members, |_| true);
                members.extend(c.iter().map(|c| c.id));
                c.len()
            })
            .collect();
        assert_eq!(sizes, [1, 1, 8, 10], "the test group counts towards the share");
        // the reachable ones come first
        let r = rollout(&[], &[10, 100]);
        all[7].last_seen = None;
        let c = choose(&r, 0, &all, &HashSet::new(), |c| c.id == all[5].id || c.id == all[6].id);
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|c| c.id == all[5].id || c.id == all[6].id));
    }

    #[test]
    fn members_are_judged_by_what_they_report() {
        let r = rollout(&[], &[100]);
        let now = Utc::now();
        let at = Clock { now, since: now - chrono::Duration::days(30) };
        let ago = |m: i64| Some(now - chrono::Duration::minutes(m));
        let m = |started: Option<i64>, updated: Option<i64>| Member {
            state: "waiting".into(),
            offered_at: now,
            started_at: started.and_then(ago),
            updated_at: updated.and_then(ago),
            ..Default::default()
        };
        let state = |m: &Member, c: &Computer, online: bool, report: Option<&str>| judge(m, &r, c, online, report, at).state;
        assert_eq!(state(&m(None, None), &computer("1.0.0", 0), true, None), "waiting");
        assert_eq!(state(&m(None, None), &computer("1.0.0", 9000), false, None), "waiting", "switched off all the time");
        assert_eq!(state(&m(Some(5), None), &computer("1.0.0", 5), false, None), "installing");
        assert_eq!(state(&m(Some(60), None), &computer("1.0.0", 60), false, None), "silent");
        let laptop = |version: &str, seen: i64| Computer { often_off: true, ..computer(version, seen) };
        for (version, updated, patient) in [("1.0.0", None, "installing"), ("2.0.0", Some(59), "updated")] {
            let n = judge(&m(Some(60), updated), &r, &laptop(version, 58), false, None, at);
            assert_eq!((n.state.as_str(), n.detail.contains("often switched off")), (patient, true), "it is shown");
            let days = 73 * 60;
            assert_eq!(state(&m(Some(days), updated.map(|_| days)), &laptop(version, days), false, None), "silent", "for three days");
        }
        assert_eq!(state(&m(Some(9000), Some(9000)), &laptop("2.0.0", 8000), false, None), "updated", "it worked");
        assert_eq!(state(&m(Some(25 * 60), None), &computer("1.0.0", 0), true, None), "failed", "it cannot be started");
        assert_eq!(state(&m(Some(5), None), &computer("1.0.0", 0), true, Some("undone")), "failed");
        assert_eq!(state(&m(Some(5), Some(3)), &computer("1.0.0", 0), true, None), "failed", "back on the old version");
        assert_eq!(state(&m(Some(5), None), &computer("2.0.0", 0), true, Some("an earlier attempt")), "updated");
        assert_eq!(state(&m(Some(90), Some(70)), &computer("2.0.0", 0), true, None), "healthy");
        assert_eq!(state(&m(Some(90), Some(70)), &computer("2.0.0", 69), false, None), "silent");
        assert_eq!(state(&m(Some(900), Some(890)), &computer("2.0.0", 800), false, None), "updated", "switched off in the evening");
        let broken = Computer { failed_modules: 1, ..computer("2.0.0", 0) };
        assert_eq!(state(&m(Some(9), Some(7)), &broken, true, None), "updated");
        assert_eq!(state(&m(Some(90), Some(70)), &broken, true, None), "failed");
        assert_eq!(state(&Member { failed_modules_before: 1, ..m(Some(90), Some(70)) }, &broken, true, None), "healthy");
        let by_hand = Computer { updates_itself: Some(false), ..computer("1.0.0", 0) };
        assert_eq!(state(&m(None, None), &by_hand, true, None), "manual");
        assert_eq!(state(&m(Some(25 * 60), None), &by_hand, true, None), "manual", "neither failed nor silent");
        assert_eq!(state(&m(Some(60), None), &Computer { last_seen: ago(600), ..by_hand.clone() }, false, None), "manual");
        assert_eq!(state(&m(None, None), &by_hand, true, Some("undone")), "failed");
        assert_eq!(state(&m(None, None), &Computer { version: "2.0.0".into(), ..by_hand }, true, None), "updated", "somebody installed it");
        let deb = Rollout { package: "deb".into(), ..rollout(&[], &[100]) };
        for (version, want) in [("0.1.3", "manual"), ("0.1.4", "waiting"), ("2.0.0", "updated")] {
            let n = judge(&m(None, None), &deb, &computer(version, 0), true, None, at);
            assert_eq!((n.state.as_str(), n.detail.contains("0.1.3")), (want, want == "manual"), "{version}");
        }
        assert_eq!(state(&m(None, None), &computer("0.1.3", 0), true, None), "waiting", "a program can be replaced");
        let update = Some(ilios_core::UpdateState {
            version: "2.0.0".into(),
            phase: ilios_core::UpdatePhase::Delayed,
            detail: "no space left".into(),
        });
        let busy = Computer { update, ..computer("1.0.0", 0) };
        assert_eq!(judge(&m(Some(5), None), &r, &busy, true, None, at).detail, "no space left");
        // the server was away: nobody could be heard until ten minutes ago
        let back = Clock { now, since: now - chrono::Duration::minutes(10) };
        let state = |m: &Member, c: &Computer| judge(m, &r, c, false, None, back).state;
        assert_eq!(state(&m(Some(600), None), &computer("1.0.0", 599)), "installing");
        assert_eq!(state(&m(Some(600), Some(599)), &computer("2.0.0", 599)), "updated");
    }

    #[test]
    fn laptops_that_vanish_together_have_failed() {
        let r = rollout(&[], &[100]);
        let now = Utc::now();
        let at = Clock { now, since: now - chrono::Duration::days(30) };
        let started = Some(now - chrono::Duration::hours(2));
        // of 3 laptops in stage 0 and 1 in stage 1, all in the middle of the update, `back` are there again
        let states = |back: usize| {
            let (mut members, mut gone) = (Vec::new(), HashSet::new());
            for i in 0..4 {
                let c = Computer { often_off: true, ..computer("1.0.0", 100) };
                let m = Member { agent: c.id, stage: i32::from(i == 3), started_at: started, offered_at: now, ..Default::default() };
                let online = i < back;
                let n = judge(&m, &r, &c, online, None, at);
                if vanished(&n, &c, online, at) {
                    gone.insert(c.id);
                }
                members.push(n);
            }
            judge_together(&mut members, &gone);
            members.into_iter().map(|m| m.state).collect::<Vec<_>>()
        };
        assert_eq!(states(0), ["silent", "silent", "silent", "installing"]);
        assert_eq!(states(1), ["installing", "silent", "silent", "installing"]);
        assert_eq!(states(2), ["installing"; 4], "one alone may be switched off");
    }

    #[test]
    fn a_stage_that_failed_has_to_work_before_the_next() {
        let now = Utc::now();
        let m = |s: &str, retried: bool| Member {
            state: s.into(),
            offered_at: now - chrono::Duration::hours(30),
            retried,
            ..Default::default()
        };
        for s in ["waiting", "installing", "updated"] {
            for offline in [None, Some(10), Some(1800)] {
                assert!(!complete(&[(&m(s, true), offline)], true, now), "{s} {offline:?}: it worked only in an earlier stage");
            }
        }
        assert!(complete(&[(&m("healthy", true), None), (&m("waiting", true), None)], true, now), "one of them works");
    }

    #[test]
    fn a_single_failed_attempt_is_no_failure() {
        let e = |action: &str, step: &str, attempts: u64| {
            is_failure(&Event::new("agent.core", ilios_core::EventCategory::Agent, action).field("step", step).field("attempts", attempts))
        };
        assert!(e("update_failed", "", 0) && e("update_delayed", "start", 3) && e("update_delayed", "download", 5));
        assert!(!e("update_delayed", "start", 1) && !e("update_delayed", "download", 3) && !e("update_installed", "", 9));
    }

    #[test]
    fn a_stage_needs_a_success_and_nobody_in_between() {
        let now = Utc::now();
        let m = |s: &str| Member { state: s.into(), offered_at: now, ..Default::default() };
        let (ok, wait, inst, bad) = (m("healthy"), m("waiting"), m("installing"), m("failed"));
        let (on, off) = (None, Some(600));
        assert!(complete(&[], false, now) && complete(&[(&ok, on)], false, now) && complete(&[(&ok, on), (&bad, on)], false, now));
        assert!(complete(&[(&ok, on), (&wait, off)], false, now), "a computer that is switched off does not hold it up");
        assert!(!complete(&[(&ok, on), (&wait, Some(5))], false, now), "the server was away, it may be online in a moment");
        assert!(!complete(&[(&wait, off)], false, now) && !complete(&[(&ok, on), (&wait, on)], false, now));
        assert!(!complete(&[(&ok, on), (&inst, on)], false, now));
        let manual = m("manual");
        assert!(complete(&[(&ok, on), (&manual, on)], true, now));
        assert!(complete(&[(&manual, on)], true, now), "nobody here can try it");
        assert!(!complete(&[(&manual, on)], false, now), "it has not worked anywhere yet");
        assert!(!complete(&[(&bad, on)], true, now));
        let long = Member { offered_at: now - chrono::Duration::hours(25), ..wait };
        assert!(complete(&[(&ok, on), (&long, on)], false, now));
    }

    #[test]
    fn a_switched_off_computer_does_not_hold_up_a_stage_without_end() {
        let now = Utc::now();
        let hours = |h: i64| now - chrono::Duration::hours(h);
        let m = |s: &str, since: i64| Member {
            state: s.into(),
            offered_at: hours(since),
            started_at: Some(hours(since)),
            updated_at: (s == "updated").then(|| hours(since)),
            ..Default::default()
        };
        let ok = m("healthy", 3);
        for s in ["installing", "updated"] {
            let one = m(s, 3);
            assert!(complete(&[(&ok, None), (&one, Some(120))], true, now), "{s}: the build works in this stage");
            assert!(!complete(&[(&ok, None), (&one, Some(10))], true, now), "{s}: it may be the update");
            assert!(!complete(&[(&ok, None), (&one, None)], true, now), "{s}: online");
            assert!(!complete(&[(&one, Some(120))], true, now), "{s}: not proven in this stage");
            assert!(complete(&[(&m(s, 25), Some(1500))], true, now), "{s}: waited for long enough");
            assert!(!complete(&[(&m(s, 25), Some(1500))], false, now), "{s}: works nowhere yet");
        }
        assert!(!complete(&[(&m("waiting", 3), Some(120))], true, now) && complete(&[(&m("waiting", 25), Some(1500))], true, now));
    }
}
