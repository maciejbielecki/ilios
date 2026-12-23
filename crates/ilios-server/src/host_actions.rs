//! Host actions: the catalog entries that an agent carries out
//! (`executor = "agent"`), each by one signed order
//! (docs/security/SECURITY.md, section 13).
//!
//! The server creates an order only in the transaction of a person's approval
//! ([`create_order`]), hands it to the agent in the answers to its heartbeats
//! ([`due`]) and learns the result from the agent's events and heartbeats
//! ([`note_events`], [`note_reports`]). What happens on the computer is
//! decided there.

use chrono::{DateTime, Duration, Utc};
use ilios_core::response::{
    DEFAULT_ISOLATION_HOURS, OrderReport, OrderState, ResponseAction, ResponseKind, ResponseOrder, ResponseSettings,
};
use ilios_core::{AgentHealth, Event, UpdatePhase};
use ilios_notify::Trigger;
use ilios_proto::v1::SignedOrder;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::AuthContext;
use crate::bus::DomainEvent;
use crate::error::{ApiError, ApiResult};
use crate::notify_service::{self, clip, outbox};
use crate::pipeline::timeline::{self, Actor};
use crate::settings::{SettingDef, SettingKind, Settings};
use crate::state::AppState;

/// Setting: the first of the three locks.
pub const K_HOST_ACTIONS: &str = "remediation.host_actions";
/// The agent refuses an order that has expired; its answer may still be on the way.
const GRACE_MINUTES: i64 = 2;
/// An order that was begun and never finished.
const RUNNING_MINUTES: i64 = 30;

pub fn setting_definitions() -> Vec<SettingDef> {
    vec![SettingDef {
        key: K_HOST_ACTIONS,
        description: "Allow orders to agents: isolating a computer, ending the isolation and stopping a process, each one after the \
             approval of a user. Works only on computers whose agent.toml allows it too.",
        kind: SettingKind::Bool,
        default: json!(false),
    }]
}

/// Fails closed: anything but an explicit `true` is off.
pub fn enabled(s: &Settings) -> bool {
    s.get(K_HOST_ACTIONS).as_bool() == Some(true)
}

/// The host action behind a catalog entry.
pub fn kind_of(action_type: &str) -> Option<ResponseKind> {
    match action_type {
        "agent_isolate_host" => Some(ResponseKind::IsolateHost),
        "agent_release_host" => Some(ResponseKind::ReleaseHost),
        "agent_stop_process" => Some(ResponseKind::StopProcess),
        _ => None,
    }
}

/// Why a host action cannot be ordered now: error code and text.
type Obstacle = (&'static str, String);

fn conflict((code, message): Obstacle) -> ApiError {
    ApiError::conflict(code, message)
}

/// Whether the agent has reported `kind` as allowed and possible.
fn allowed_there(kind: ResponseKind, reported: Option<&ResponseSettings>) -> Result<(), Obstacle> {
    let Some(r) = reported else {
        return Err((
            "host_action_not_allowed",
            "the agent does not report host actions (older version, or its helper is not running)".into(),
        ));
    };
    if !r.enabled || !r.actions.iter().any(|a| a == kind.as_str()) {
        return Err(("host_action_not_allowed", format!("agent.toml on this computer does not allow {kind} ([response])")));
    }
    if let Some(why) = r.unavailable.get(kind.as_str()) {
        return Err(("host_action_unavailable", format!("the agent cannot do this now: {why}")));
    }
    Ok(())
}

/// An update that must not be interrupted: isolating would cut off its
/// download, and the program that is replaced cannot see an order through.
fn update_in_the_way(kind: ResponseKind, phase: Option<UpdatePhase>) -> bool {
    match kind {
        ResponseKind::IsolateHost => matches!(phase, Some(UpdatePhase::Downloading | UpdatePhase::Installing)),
        ResponseKind::StopProcess => matches!(phase, Some(UpdatePhase::Installing)),
        ResponseKind::ReleaseHost => false,
    }
}

/// What a computer can be ordered, for [`check_target`] and the API.
pub struct Target {
    active: bool,
    settings: Option<ResponseSettings>,
    update: Option<UpdatePhase>,
    open: Vec<String>,
}

/// `None`: no such agent, or a device.
pub async fn target(conn: &mut PgConnection, agent: Uuid) -> Result<Option<Target>, sqlx::Error> {
    let r = sqlx::query(
        "SELECT status, response_settings, health->'update'->'phase' AS phase,
                ARRAY(SELECT action FROM response_orders o WHERE o.agent_id = a.id AND o.state IN ('waiting', 'running')) AS open
         FROM agents a WHERE id = $1 AND kind = 'agent'",
    )
    .bind(agent)
    .fetch_optional(conn)
    .await?;
    let Some(r) = r else { return Ok(None) };
    let parse = |v: Option<Value>| v.and_then(|v| serde_json::from_value(v).ok());
    Ok(Some(Target {
        active: r.try_get::<String, _>("status")? == "active",
        settings: parse(r.try_get("response_settings")?),
        update: r.try_get::<Option<Value>, _>("phase")?.and_then(|v| serde_json::from_value(v).ok()),
        open: r.try_get("open")?,
    }))
}

impl Target {
    pub fn settings(&self) -> Option<&ResponseSettings> {
        self.settings.as_ref()
    }

    /// Everything that must hold before an order of `kind` is made.
    pub fn check(&self, settings: &Settings, kind: ResponseKind) -> Result<(), Obstacle> {
        if !enabled(settings) {
            return Err(("host_actions_disabled", format!("host actions are switched off on the server (setting {K_HOST_ACTIONS})")));
        }
        if !self.active {
            return Err(("agent_not_active", "the agent is disabled or revoked".into()));
        }
        allowed_there(kind, self.settings.as_ref())?;
        if self.open.iter().any(|a| a == kind.as_str()) {
            return Err(("order_pending", format!("an order {kind} for this computer is not finished yet")));
        }
        if update_in_the_way(kind, self.update) {
            return Err(("update_running", "the agent is being updated; try again in a few minutes".into()));
        }
        Ok(())
    }
}

async fn check_target(conn: &mut PgConnection, settings: &Settings, agent: Uuid, kind: ResponseKind) -> ApiResult<()> {
    let t = target(conn, agent)
        .await?
        .ok_or_else(|| ApiError::validation("agent_id", "agent does not exist, or it is a device without an agent"))?;
    t.check(settings, kind).map_err(conflict)
}

/// The process of a stored event of this agent, as parameters of
/// `agent_stop_process`.
async fn process_of(conn: &mut PgConnection, agent: Uuid, event: Uuid) -> ApiResult<Value> {
    let data: Option<Value> = sqlx::query_scalar("SELECT data FROM events WHERE id = $1 AND agent_id = $2 LIMIT 1")
        .bind(event)
        .bind(agent)
        .fetch_optional(conn)
        .await?;
    let wrong = |m: &str| ApiError::validation("params.event_id", m.to_string());
    let data = data.ok_or_else(|| wrong("there is no such event of this computer"))?;
    let p = &data["process"];
    let (Some(pid), Some(start), Some(exe)) = (p["pid"].as_u64(), p["start_time"].as_str(), p["exe"].as_str().filter(|e| !e.is_empty()))
    else {
        return Err(wrong("the event does not name a process with its pid, start time and executable; only such a process can be stopped"));
    };
    Ok(json!({ "event_id": event, "pid": pid, "start_time": start, "exe": exe }))
}

/// Check a proposal of a host action and complete its parameters. `actor`
/// must be a person in a session.
pub async fn check_proposal(
    conn: &mut PgConnection,
    settings: &Settings,
    kind: ResponseKind,
    agent: Uuid,
    params: &Value,
    actor: &Actor,
) -> ApiResult<Value> {
    if actor.kind != "user" {
        return Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "session_required",
            "a host action can be proposed only by a signed-in user, not with an API token",
        ));
    }
    check_target(conn, settings, agent, kind).await?;
    match kind {
        ResponseKind::IsolateHost => {
            Ok(json!({ "hours": params.get("hours").and_then(Value::as_u64).unwrap_or(u64::from(DEFAULT_ISOLATION_HOURS)) }))
        }
        ResponseKind::ReleaseHost => Ok(json!({})),
        ResponseKind::StopProcess => {
            let event = event_id(params)?;
            process_of(conn, agent, event).await
        }
    }
}

fn event_id(params: &Value) -> ApiResult<Uuid> {
    params["event_id"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| ApiError::validation("params.event_id", "not a UUID"))
}

/// Sign the order of an approved remediation. Part of the transaction of the
/// approval by `auth`, whose session, permission and four-eyes rule have been
/// checked; all about the computer is checked again here.
pub async fn create_order(
    conn: &mut PgConnection,
    state: &AppState,
    auth: &AuthContext,
    remediation: Uuid,
    kind: ResponseKind,
    agent: Uuid,
    params: &Value,
) -> ApiResult<Uuid> {
    auth.require_confirmed()?;
    check_target(conn, &state.settings, agent, kind).await?;
    let invalid = |m: &str| ApiError::validation("params", m.to_string());
    let action = match kind {
        ResponseKind::IsolateHost => {
            let hours = params["hours"].as_u64().and_then(|h| u8::try_from(h).ok()).ok_or_else(|| invalid("hours must be from 1 to 72"))?;
            ResponseAction::IsolateHost { hours }
        }
        ResponseKind::ReleaseHost => ResponseAction::ReleaseHost {},
        ResponseKind::StopProcess => {
            // From the event again, not from what is stored with the proposal; what was approved has to be the same.
            let p = process_of(conn, agent, event_id(params)?).await?;
            if p != *params {
                return Err(invalid("the event does not describe this process"));
            }
            let start_time: DateTime<Utc> =
                serde_json::from_value(p["start_time"].clone()).map_err(|_| invalid("the start time of the process is not valid"))?;
            let pid = p["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).ok_or_else(|| invalid("the pid is not valid"))?;
            ResponseAction::StopProcess { pid, start_time, exe: p["exe"].as_str().unwrap_or_default().to_string() }
        }
    };
    action.validate().map_err(invalid)?;
    let order = ResponseOrder::new(Uuid::now_v7(), agent, action, Utc::now());
    let document = serde_json::to_vec(&order).map_err(|e| ApiError::internal(anyhow::anyhow!("order: {e}")))?;
    let signature = state.pki.sign_order(&document).map_err(|e| ApiError::internal(anyhow::anyhow!("signing an order: {e}")))?;
    let stored = sqlx::query(
        "INSERT INTO response_orders (id, remediation_id, agent_id, action, document, signature, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
    )
    .bind(order.id)
    .bind(remediation)
    .bind(agent)
    .bind(kind.as_str())
    .bind(&document)
    .bind(&signature)
    .bind(order.expires_at)
    .execute(&mut *conn)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(conflict(("order_pending", format!("an order {kind} for this computer is not finished yet"))));
    }
    audit::append(
        conn,
        &auth.audit("response.order").target("agent", agent).details(json!({
            "order_id": order.id, "remediation_id": remediation, "action": order.action, "expires_at": order.expires_at })),
    )
    .await?;
    notify(conn, agent, &format!("{kind} was ordered"), &format!("Approved by {}.", auth.username), "medium", false).await?;
    Ok(order.id)
}

/// Orders for the answer to a heartbeat of `agent`. Repeated until the agent
/// has said something about them; it carries out each of them once.
pub async fn due(state: &AppState, agent: Uuid) -> Result<Vec<SignedOrder>, sqlx::Error> {
    if !enabled(&state.settings) {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "UPDATE response_orders SET delivered_at = coalesce(delivered_at, now())
         WHERE agent_id = $1 AND state = 'waiting' AND expires_at > now() RETURNING document, signature",
    )
    .bind(agent)
    .fetch_all(&state.db_work)
    .await?;
    rows.iter().map(|r| Ok(SignedOrder { document: r.try_get("document")?, signature: r.try_get("signature")? })).collect()
}

/// Results in a heartbeat. The events say the same, but may come later.
pub async fn note_health(state: &AppState, agent: Uuid, health: &AgentHealth) -> Result<(), sqlx::Error> {
    let Some(r) = health.response.as_ref().filter(|r| !r.orders.is_empty()) else { return Ok(()) };
    let mut tx = state.db_work.begin().await?;
    let changed = note_reports(&mut tx, agent, r.orders.iter().take(50)).await?;
    tx.commit().await?;
    announce(state, &changed);
    Ok(())
}

/// Tell the rest of the server about the remediations that have changed.
pub fn announce(state: &AppState, changed: &[Uuid]) {
    if changed.is_empty() {
        return;
    }
    for id in changed {
        state.bus.publish(DomainEvent::RemediationDecided { remediation_id: *id });
    }
    notify_service::wake(state);
}

/// `response_*` events of an agent. Returns the remediations concerned; to be
/// passed to [`announce`] after the commit.
pub async fn note_events(conn: &mut PgConnection, agent: Uuid, events: &[Event]) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut changed = Vec::new();
    for e in events.iter().filter(|e| e.module == "agent.core" && e.action.starts_with("response_")) {
        let uuid = |k: &str| e.fields.get(k).and_then(Value::as_str).and_then(|v| v.parse::<Uuid>().ok());
        let text = |k: &str| e.fields.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        if e.action == "response_released"
            && let Some(id) = uuid("isolation_order_id")
        {
            changed.extend(note_release(conn, agent, id, &text("reason"), e.ts).await?);
        }
        if let (Some(id), Some(Ok(state))) = (uuid("order_id"), e.fields.get("state").map(|s| serde_json::from_value(s.clone()))) {
            let r = OrderReport { id, state, detail: text("detail"), at: e.ts };
            changed.extend(note_reports(conn, agent, [&r]).await?);
        }
    }
    Ok(changed)
}

/// The next state of an order in `now` when the agent reports `new`; `None`
/// when nothing changes. A result is final, except that it corrects a guess
/// of the server (`expired`).
fn next_state(now: &str, new: OrderState) -> Option<&'static str> {
    match (now, new) {
        ("waiting", OrderState::Running) => Some("running"),
        ("waiting" | "running" | "expired", OrderState::Executed) => Some("executed"),
        ("waiting" | "running" | "expired", OrderState::Refused) => Some("refused"),
        ("waiting" | "running" | "expired", OrderState::Failed) => Some("failed"),
        _ => None,
    }
}

/// An agent can only say something about its own orders.
async fn note_reports(
    conn: &mut PgConnection,
    agent: Uuid,
    reports: impl IntoIterator<Item = &OrderReport>,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut changed = Vec::new();
    for r in reports {
        let row = sqlx::query("SELECT state FROM response_orders WHERE id = $1 AND agent_id = $2 FOR UPDATE")
            .bind(r.id)
            .bind(agent)
            .fetch_optional(&mut *conn)
            .await?;
        let Some(next) = row.map(|x| x.try_get::<String, _>("state")).transpose()?.and_then(|s| next_state(&s, r.state)) else { continue };
        changed.push(set_state(conn, r.id, next, &r.detail, ActorType::Agent).await?);
    }
    Ok(changed)
}

/// Store the state of an order with everything that follows from it. Returns
/// the remediation.
async fn set_state(conn: &mut PgConnection, order: Uuid, next: &str, detail: &str, by: ActorType) -> Result<Uuid, sqlx::Error> {
    let detail = clip(detail, 1000);
    let r = sqlx::query(
        "UPDATE response_orders o SET state = $2, detail = $3, finished_at = CASE WHEN $2 = 'running' THEN NULL ELSE now() END
         FROM remediation_actions r, agents a WHERE o.id = $1 AND r.id = o.remediation_id AND a.id = o.agent_id
         RETURNING o.remediation_id, o.agent_id, o.action, r.incident_id, a.name",
    )
    .bind(order)
    .bind(next)
    .bind(&detail)
    .fetch_one(&mut *conn)
    .await?;
    let remediation: Uuid = r.try_get("remediation_id")?;
    if next == "running" {
        return Ok(remediation);
    }
    let (agent, action, name): (Uuid, String, String) = (r.try_get("agent_id")?, r.try_get("action")?, r.try_get("name")?);
    let ok = next == "executed";
    let status = match next {
        "executed" => "succeeded",
        "expired" => "expired",
        _ => "failed",
    };
    sqlx::query("UPDATE remediation_actions SET status = $2, result = $3, updated_at = now() WHERE id = $1")
        .bind(remediation)
        .bind(status)
        .bind(json!({ "executor": "agent", "executed_by_system": ok, "ok": ok, "order_state": next, "detail": detail, "finished_at": Utc::now() }))
        .execute(&mut *conn)
        .await?;
    let actor_id = (by == ActorType::Agent).then(|| agent.to_string());
    let actor_name = if by == ActorType::Agent { name.clone() } else { "host-actions".into() };
    audit::append(
        conn,
        &AuditEntry::new("response.result")
            .actor(by, actor_id, actor_name)
            .target("agent", agent)
            .outcome(if ok { Outcome::Success } else { Outcome::Failure })
            .details(json!({ "order_id": order, "remediation_id": remediation, "action": action, "state": next, "detail": detail })),
    )
    .await?;
    let what = match next {
        "executed" => "was carried out",
        "refused" => "was refused by the computer",
        "expired" => "expired: the computer did not answer in time",
        _ => "failed",
    };
    let summary = format!("Order {action} for {name} {what}{}", if detail.is_empty() { String::new() } else { format!(": {detail}") });
    if let Some(inc) = r.try_get::<Option<Uuid>, _>("incident_id")? {
        let data = json!({ "remediation_id": remediation, "order_id": order, "status": status, "order_state": next, "detail": detail });
        timeline::append(conn, inc, "remediation_result", &Actor::system(), &summary, data).await?;
    }
    notify(conn, agent, &format!("{action} {what}"), &detail, if ok { "medium" } else { "high" }, false).await?;
    Ok(remediation)
}

/// The isolation by one of the agent's orders has ended.
async fn note_release(
    conn: &mut PgConnection,
    agent: Uuid,
    order: Uuid,
    reason: &str,
    at: DateTime<Utc>,
) -> Result<Option<Uuid>, sqlx::Error> {
    let reason = clip(reason, 500);
    let r = sqlx::query(
        "UPDATE response_orders o SET released_at = $3, released_reason = $4 FROM remediation_actions r, agents a
         WHERE o.id = $1 AND o.agent_id = $2 AND o.action = 'isolate_host' AND o.released_at IS NULL
           AND r.id = o.remediation_id AND a.id = o.agent_id
         RETURNING o.remediation_id, r.incident_id, a.name",
    )
    .bind(order)
    .bind(agent)
    .bind(at)
    .bind(&reason)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(r) = r else { return Ok(None) };
    let (remediation, name): (Uuid, String) = (r.try_get("remediation_id")?, r.try_get("name")?);
    audit::append(
        conn,
        &AuditEntry::new("response.released")
            .actor(ActorType::Agent, Some(agent.to_string()), name.clone())
            .target("agent", agent)
            .details(json!({ "order_id": order, "remediation_id": remediation, "reason": reason })),
    )
    .await?;
    if let Some(inc) = r.try_get::<Option<Uuid>, _>("incident_id")? {
        let data = json!({ "remediation_id": remediation, "order_id": order, "released": true, "detail": reason });
        timeline::append(conn, inc, "remediation_result", &Actor::system(), &format!("{name} is not isolated any more: {reason}"), data)
            .await?;
    }
    notify(conn, agent, "the isolation has ended", &reason, "medium", true).await?;
    Ok(Some(remediation))
}

async fn notify(
    conn: &mut PgConnection,
    agent: Uuid,
    what: &str,
    detail: &str,
    severity: &str,
    recovered: bool,
) -> Result<(), sqlx::Error> {
    let name: String = sqlx::query_scalar("SELECT name FROM agents WHERE id = $1").bind(agent).fetch_one(&mut *conn).await?;
    let data = json!({ "title": format!("{name}: {what}"), "detail": detail, "component": "Host actions", "severity": severity, "recovered": recovered });
    outbox::enqueue_for(conn, Trigger::SystemHealth, None, data).await
}

/// Orders without an answer: called with every tick of the pipeline.
pub async fn housekeeping(state: &AppState) -> Result<(), sqlx::Error> {
    let now = Utc::now();
    let mut tx = state.db.begin().await?;
    let rows = sqlx::query(
        "SELECT id, state, delivered_at FROM response_orders
         WHERE (state = 'waiting' AND expires_at < $1) OR (state = 'running' AND expires_at < $2) FOR UPDATE SKIP LOCKED",
    )
    .bind(now - Duration::minutes(GRACE_MINUTES))
    .bind(now - Duration::minutes(RUNNING_MINUTES))
    .fetch_all(&mut *tx)
    .await?;
    let mut changed = Vec::new();
    for r in rows {
        let why = match (r.try_get::<String, _>("state")?.as_str(), r.try_get::<Option<DateTime<Utc>>, _>("delivered_at")?) {
            ("running", _) => "the computer began and did not report a result",
            (_, Some(_)) => "the agent received the order and did not answer",
            _ => "the agent did not connect while the order was valid",
        };
        changed.push(set_state(&mut tx, r.try_get("id")?, "expired", why, ActorType::System).await?);
    }
    tx.commit().await?;
    announce(state, &changed);
    Ok(())
}

/// Columns of [`order_json`], for `response_orders o`.
pub const ORDER_COLUMNS: &str = "o.id AS order_id, o.action AS order_action, o.state AS order_state, o.detail AS order_detail,
    o.created_at AS order_created_at, o.expires_at AS order_expires_at, o.delivered_at AS order_delivered_at,
    o.finished_at AS order_finished_at, o.released_at AS order_released_at, o.released_reason AS order_released_reason";

/// `null` when the row has no order.
pub fn order_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    let Some(id) = r.try_get::<Option<Uuid>, _>("order_id")? else { return Ok(Value::Null) };
    let time = |c: &str| r.try_get::<Option<DateTime<Utc>>, _>(c);
    Ok(json!({
        "id": id,
        "action": r.try_get::<String, _>("order_action")?,
        "state": r.try_get::<String, _>("order_state")?,
        "detail": r.try_get::<String, _>("order_detail")?,
        "created_at": time("order_created_at")?,
        "expires_at": time("order_expires_at")?,
        "delivered_at": time("order_delivered_at")?,
        "finished_at": time("order_finished_at")?,
        "released_at": time("order_released_at")?,
        "released_reason": r.try_get::<Option<String>, _>("order_released_reason")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_the_computer_allows_is_ordered() {
        let k = ResponseKind::IsolateHost;
        let code = |r: Option<&ResponseSettings>| allowed_there(k, r).map_err(|e| e.0);
        assert_eq!(code(None), Err("host_action_not_allowed"), "an agent of 0.1");
        let mut s = ResponseSettings { enabled: true, actions: vec!["stop_process".into()], ..Default::default() };
        assert_eq!(code(Some(&s)), Err("host_action_not_allowed"));
        s.actions.push("isolate_host".into());
        assert_eq!(code(Some(&s)), Ok(()));
        s.unavailable.insert("isolate_host".into(), "nft is missing".into());
        assert_eq!(code(Some(&s)), Err("host_action_unavailable"));
        assert_eq!(code(Some(&ResponseSettings { enabled: false, unavailable: Default::default(), ..s })), Err("host_action_not_allowed"));
    }

    #[test]
    fn an_update_is_not_interrupted() {
        use ResponseKind::*;
        assert!(
            update_in_the_way(IsolateHost, Some(UpdatePhase::Downloading)) && update_in_the_way(StopProcess, Some(UpdatePhase::Installing))
        );
        assert!(!update_in_the_way(ReleaseHost, Some(UpdatePhase::Installing)), "ending an isolation is always possible");
        for idle in [None, Some(UpdatePhase::Delayed), Some(UpdatePhase::Manual), Some(UpdatePhase::Refused)] {
            assert!(!update_in_the_way(IsolateHost, idle));
        }
    }

    #[test]
    fn a_result_is_final() {
        assert_eq!(next_state("waiting", OrderState::Running), Some("running"));
        assert_eq!(next_state("running", OrderState::Running), None);
        assert_eq!(next_state("expired", OrderState::Executed), Some("executed"), "the answer came late");
        for done in ["executed", "refused", "failed"] {
            for new in [OrderState::Running, OrderState::Executed, OrderState::Refused, OrderState::Failed] {
                assert_eq!(next_state(done, new), None);
            }
        }
        assert_eq!(next_state("waiting", OrderState::Other), None);
    }
}
