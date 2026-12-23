//! Remediation: a fixed, typed action catalog, policies, proposals,
//! approval and execution.
//!
//! Nothing is ever executed automatically. Every proposal (from a user, the
//! AI service or a rule) is validated against the catalog, the action's
//! JSON-Schema and `remediation_policies`; a user with
//! `remediation:approve` must approve it.
//!
//! * `executor = "server"` actions are performed by the server itself after
//!   approval, through the same code paths as the corresponding API calls,
//!   and the outcome is recorded in `result`.
//! * `executor = "agent"` actions are the three host actions of
//!   [`crate::host_actions`]: approving one signs an order for the agent.
//!   Off by default, proposed and approved only by people.
//! * `executor = "manual"` actions act on a monitored host. ILIOS cannot
//!   perform them (there is no general command channel to agents): approving one
//!   creates a tracked manual task (`status = approved`) with operator
//!   instructions for the host's OS; an operator records the outcome
//!   (`succeeded` / `failed`) through the API. Manual actions are never
//!   reported as executed by the system.

use std::sync::OnceLock;

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use super::timeline::{self, Actor};
use crate::audit;
use crate::auth::AuthContext;
use crate::bus::DomainEvent;
use crate::error::{ApiError, ApiResult};
use crate::host_actions::{self, ORDER_COLUMNS};
use crate::settings::Settings;
use crate::state::AppState;

/// One catalog entry (`GET /remediation/catalog`).
#[derive(Debug, Clone, Serialize)]
pub struct ActionDef {
    pub action_type: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    /// JSON Schema of `params`.
    pub params_schema: Value,
    /// OS families the action applies to.
    pub os: Vec<&'static str>,
    /// `low`, `medium` or `high`.
    pub risk: &'static str,
    /// `server` (performed by ILIOS after approval), `agent` (ordered from
    /// the agent after approval) or `manual` (tracked operator task with
    /// instructions).
    pub executor: &'static str,
    /// The action targets an agent (`agent_id` required; defaults to the
    /// incident's agent).
    pub requires_agent: bool,
    /// The action needs an incident.
    pub requires_incident: bool,
}

const BOTH: [&str; 2] = ["windows", "linux"];

fn obj(props: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": props, "required": required, "additionalProperties": false })
}

fn build_catalog() -> Vec<ActionDef> {
    let sev = json!({ "type": "string", "enum": ["info", "low", "medium", "high", "critical"] });
    let hours = json!({ "type": "integer", "minimum": 1, "maximum": 8760 });
    let text = |max: u32| json!({ "type": "string", "minLength": 1, "maxLength": max });
    let def = |action_type, label, description, params_schema, risk, executor, requires_agent, requires_incident| ActionDef {
        action_type,
        label,
        description,
        params_schema,
        os: BOTH.to_vec(),
        risk,
        executor,
        requires_agent,
        requires_incident,
    };
    vec![
        def(
            "disable_agent",
            "Disable agent",
            "Administratively block the agent: its next gRPC call is refused until it is enabled again.",
            obj(json!({}), &[]),
            "medium",
            "server",
            true,
            false,
        ),
        def(
            "revoke_agent",
            "Revoke agent identity",
            "Permanently revoke the agent identity and all its certificates; the host must re-enroll.",
            obj(json!({ "reason": { "type": "string", "maxLength": 500 } }), &[]),
            "high",
            "server",
            true,
            false,
        ),
        def(
            "create_suppression",
            "Create suppression",
            "Create an alert suppression so matching detections are recorded but no longer open or update incidents.",
            obj(
                json!({
                    "name": text(200),
                    "reason": { "type": "string", "maxLength": 2000 },
                    "rule_id": text(96),
                    "system_id": { "type": "string" },
                    "agent_id": { "type": "string" },
                    "conditions": { "type": "object" },
                    "expires_in_hours": hours,
                }),
                &["name"],
            ),
            "low",
            "server",
            false,
            false,
        ),
        def(
            "add_threat_indicator",
            "Add threat indicator",
            "Add a threat-intelligence indicator; future events matching it produce detections.",
            obj(
                json!({
                    "kind": { "type": "string", "enum": ["ip", "cidr", "domain", "url", "sha256", "process_name", "file_path"] },
                    "value": text(2048),
                    "severity": sev,
                    "description": { "type": "string", "maxLength": 2000 },
                    "expires_in_hours": hours,
                }),
                &["kind", "value"],
            ),
            "low",
            "server",
            false,
            false,
        ),
        def(
            "mark_false_positive",
            "Mark incident as false positive",
            "Set the incident status to false_positive and record the decision on its timeline.",
            obj(json!({ "note": { "type": "string", "maxLength": 4000 } }), &[]),
            "low",
            "server",
            false,
            true,
        ),
        def(
            "isolate_host",
            "Isolate host",
            "Cut the host off the network except for the management path (manual task).",
            obj(json!({ "allow": { "type": "array", "items": { "type": "string", "maxLength": 255 }, "maxItems": 20 } }), &[]),
            "high",
            "manual",
            true,
            false,
        ),
        def(
            "kill_process",
            "Terminate process",
            "Terminate a process on the host (manual task).",
            json!({
                "type": "object",
                "properties": {
                    "pid": { "type": "integer", "minimum": 1, "maximum": 4294967295u64 },
                    "process_name": text(260),
                },
                "anyOf": [ { "required": ["pid"] }, { "required": ["process_name"] } ],
                "additionalProperties": false
            }),
            "medium",
            "manual",
            true,
            false,
        ),
        def(
            "disable_user_account",
            "Disable user account",
            "Disable a local or directory user account (manual task).",
            obj(json!({ "username": text(256) }), &["username"]),
            "medium",
            "manual",
            true,
            false,
        ),
        def(
            "block_ip",
            "Block IP address",
            "Block traffic to/from an IP address on the host firewall (manual task).",
            obj(
                json!({
                    "ip": text(64),
                    "direction": { "type": "string", "enum": ["inbound", "outbound", "both"] },
                }),
                &["ip"],
            ),
            "medium",
            "manual",
            true,
            false,
        ),
        def(
            "stop_service",
            "Stop service",
            "Stop and disable a service on the host (manual task).",
            obj(json!({ "service_name": text(256) }), &["service_name"]),
            "medium",
            "manual",
            true,
            false,
        ),
        def(
            "quarantine_file",
            "Quarantine file",
            "Move a file into a protected quarantine location after hashing it (manual task).",
            obj(json!({ "path": text(4096) }), &["path"]),
            "medium",
            "manual",
            true,
            false,
        ),
        def(
            "rotate_credentials",
            "Rotate credentials",
            "Rotate the password / keys of an account or secret that may be compromised (manual task).",
            obj(json!({ "account": text(256), "scope": { "type": "string", "maxLength": 500 } }), &["account"]),
            "low",
            "manual",
            false,
            false,
        ),
        def(
            "collect_forensics",
            "Collect forensic data",
            "Collect volatile and persistent evidence from the host before changes are made (manual task).",
            obj(
                json!({ "artifacts": { "type": "array", "uniqueItems": true, "items": { "type": "string",
                    "enum": ["memory", "processes", "network", "logs", "persistence", "disk"] } } }),
                &[],
            ),
            "low",
            "manual",
            true,
            false,
        ),
        def(
            "agent_isolate_host",
            "Isolate host (by the agent)",
            "The agent cuts the computer off the network for some hours. The ILIOS server, DNS and DHCP stay reachable; it ends by itself.",
            obj(json!({ "hours": { "type": "integer", "minimum": 1, "maximum": 72, "default": 4 } }), &[]),
            "high",
            "agent",
            true,
            false,
        ),
        def(
            "agent_release_host",
            "End the isolation (by the agent)",
            "The agent ends an isolation before its time.",
            obj(json!({}), &[]),
            "low",
            "agent",
            true,
            false,
        ),
        def(
            "agent_stop_process",
            "Stop process (by the agent)",
            "The agent ends the process of an event, if the same process is still running. pid, start_time and exe are filled in from the event.",
            obj(
                json!({
                    "event_id": { "type": "string", "maxLength": 36 },
                    "pid": { "type": "integer" },
                    "start_time": { "type": "string", "maxLength": 64 },
                    "exe": { "type": "string", "maxLength": 4096 },
                }),
                &["event_id"],
            ),
            "high",
            "agent",
            true,
            false,
        ),
    ]
}

/// The fixed action catalog.
pub fn catalog() -> &'static [ActionDef] {
    static C: OnceLock<Vec<ActionDef>> = OnceLock::new();
    C.get_or_init(build_catalog)
}

/// Catalog entry for `action_type`.
pub fn action(action_type: &str) -> Option<&'static ActionDef> {
    catalog().iter().find(|a| a.action_type == action_type)
}

/// One `remediation_policies` row per catalog action (server actions start
/// disabled, the others enabled: host actions have locks of their own;
/// approval always required).
pub async fn seed_policies(db: &PgPool) -> anyhow::Result<()> {
    for a in catalog() {
        sqlx::query(
            "INSERT INTO remediation_policies (action_type, enabled, require_approval, allow_ai_proposal)
             VALUES ($1, $2, true, $3) ON CONFLICT (action_type) DO NOTHING",
        )
        .bind(a.action_type)
        .bind(a.executor != "server")
        .bind(a.executor != "agent")
        .execute(db)
        .await?;
    }
    Ok(())
}

/// A policy row.
#[derive(Debug, Clone, Serialize)]
pub struct Policy {
    pub action_type: String,
    pub enabled: bool,
    pub require_approval: bool,
    pub allow_ai_proposal: bool,
    pub max_auto_severity: Option<i16>,
}

pub async fn load_policy(conn: &mut PgConnection, action_type: &str) -> Result<Option<Policy>, sqlx::Error> {
    let r = sqlx::query(
        "SELECT action_type, enabled, require_approval, allow_ai_proposal, max_auto_severity FROM remediation_policies WHERE action_type = $1",
    )
    .bind(action_type)
    .fetch_optional(conn)
    .await?;
    r.map(|r| {
        Ok(Policy {
            action_type: r.try_get("action_type")?,
            enabled: r.try_get("enabled")?,
            require_approval: r.try_get("require_approval")?,
            allow_ai_proposal: r.try_get("allow_ai_proposal")?,
            max_auto_severity: r.try_get("max_auto_severity")?,
        })
    })
    .transpose()
}

/// Policy verdict for a proposal (`remediation_actions.policy_decision`).
pub fn decide(policy: Option<&Policy>, proposed_by_type: &str) -> Value {
    let (allowed, reason) = match policy {
        None => (false, "no policy exists for this action"),
        Some(p) if !p.enabled => (false, "the action is disabled by policy"),
        Some(p) if proposed_by_type != "user" && crate::host_actions::kind_of(&p.action_type).is_some() => {
            (false, "a host action can be proposed only by a user")
        }
        Some(p) if proposed_by_type == "ai" && !p.allow_ai_proposal => (false, "AI proposals of this action are not allowed by policy"),
        Some(_) => (true, "allowed; approval by a user with remediation:approve is required"),
    };
    json!({
        "allowed": allowed,
        "reason": reason,
        "requires_approval": true,
        "policy": policy,
        "evaluated_at": Utc::now(),
    })
}

/// Characters that make a value look like something else than it is, or end a
/// line: control characters, line separators, invisible and direction marks.
fn deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Why `v` cannot be used as parameter `key` in the instructions. The values
/// often come from the monitored host (a process or file name chosen by an
/// attacker) or from an AI model, and end up in commands an administrator
/// copies into a privileged shell.
fn bad_value(key: &str, v: &str) -> Option<&'static str> {
    if v.chars().any(deceptive) {
        return Some("contains control or invisible characters");
    }
    let t = v.trim();
    match key {
        "process_name" | "service_name" | "username" | "account" | "path" if t.is_empty() => Some("must not be empty"),
        "process_name" | "service_name" if t.contains(['*', '?', '[', ']', '`']) => Some("must not contain wildcards (* ? [ ])"),
        "process_name" | "service_name" | "username" | "account" if t.starts_with('-') => Some("must not start with '-'"),
        // a trailing $ marks a Windows computer account
        "username" if t.strip_suffix('$').unwrap_or(t).contains([':', '/', '*', '?', ';', '|', '&', '<', '>', '"', '`', '$']) => {
            Some("contains characters no account name has")
        }
        "path" => {
            let b = t.as_bytes();
            let windows =
                t.starts_with("\\\\") || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'));
            (!t.starts_with('/') && !windows).then_some("must be an absolute path")
        }
        "allow" if !t.chars().all(|c| c.is_ascii_alphanumeric() || " .:/-_[]".contains(c)) => {
            Some("must be an address, network or host name")
        }
        _ => None,
    }
}

/// One word for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A PowerShell literal. PowerShell also accepts typographic quotes as
/// delimiters, so each kind is doubled.
fn ps_quote(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Validate `params` (and the action's target requirements); `Err` carries
/// field → message pairs.
pub fn validate_params(def: &ActionDef, params: &Value) -> Result<(), serde_json::Map<String, Value>> {
    let mut errs = serde_json::Map::new();
    if let Err(e) = crate::agents::config::validate_against_schema(&def.params_schema, params) {
        errs.insert("params".into(), Value::String(e));
        return Err(errs);
    }
    let s = |k: &str| params.get(k).and_then(Value::as_str);
    for k in ["process_name", "username", "service_name", "path", "account", "scope", "ip"] {
        if let Some(why) = s(k).and_then(|v| bad_value(k, v)) {
            errs.insert(format!("params.{k}"), json!(why));
        }
    }
    for v in params.get("allow").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        if let Some(why) = bad_value("allow", v) {
            errs.insert("params.allow".into(), json!(why));
        }
    }
    match def.action_type {
        "block_ip" => {
            if s("ip").and_then(|v| v.trim().parse::<std::net::IpAddr>().ok()).is_none() {
                errs.insert("params.ip".into(), json!("not a valid IPv4/IPv6 address"));
            }
        }
        "create_suppression" => {
            for k in ["system_id", "agent_id"] {
                if s(k).is_some_and(|v| v.parse::<Uuid>().is_err()) {
                    errs.insert(format!("params.{k}"), json!("not a UUID"));
                }
            }
        }
        "add_threat_indicator" => {
            let kind = s("kind").and_then(|k| serde_json::from_value::<ilios_detect::IndicatorKind>(json!(k)).ok());
            if let (Some(kind), Some(v)) = (kind, s("value")) {
                let (_, e) = ilios_detect::ThreatIntel::new(vec![ilios_detect::Indicator::new(kind, v)]);
                if let Some(e) = e.first() {
                    errs.insert("params.value".into(), json!(e.message));
                }
            }
        }
        _ => {}
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Input of [`propose`].
#[derive(Debug, Clone)]
pub struct ProposalInput {
    pub incident_id: Option<Uuid>,
    pub action_type: String,
    pub agent_id: Option<Uuid>,
    pub params: Value,
    pub rationale: String,
    /// `user`, `ai` or `rule`.
    pub proposed_by_type: &'static str,
    /// User id / model name / rule id.
    pub proposed_by: Option<String>,
}

/// Validate and store a proposal. Invalid input is an error (422); a
/// proposal the policy forbids is stored with `status = blocked_by_policy`.
/// Writes the timeline entry; the caller publishes `RemediationProposed`
/// after commit. Returns the new id.
pub async fn propose(conn: &mut PgConnection, settings: &Settings, input: &ProposalInput, actor: &Actor) -> ApiResult<Uuid> {
    let def = action(&input.action_type).ok_or_else(|| {
        ApiError::validation("action_type", format!("unknown action {:?} (see GET /remediation/catalog)", input.action_type))
    })?;
    let rationale = crate::api::common::bounded("rationale", &input.rationale, 8000)?;
    if let Err(f) = validate_params(def, &input.params) {
        return Err(ApiError::validation_fields(f));
    }
    let mut agent_id = input.agent_id;
    if let Some(inc) = input.incident_id {
        let row = sqlx::query("SELECT agent_id FROM incidents WHERE id = $1").bind(inc).fetch_optional(&mut *conn).await?;
        let row = row.ok_or_else(|| ApiError::not_found("incident"))?;
        if agent_id.is_none() && def.requires_agent {
            agent_id = row.try_get("agent_id")?;
        }
    } else if def.requires_incident {
        return Err(ApiError::validation("incident_id", "this action needs an incident"));
    }
    if def.requires_agent {
        let a = agent_id.ok_or_else(|| ApiError::validation("agent_id", "this action needs an agent (agent_id)"))?;
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1 AND kind = 'agent')")
            .bind(a)
            .fetch_one(&mut *conn)
            .await?;
        if !ok {
            return Err(ApiError::validation("agent_id", "agent does not exist, or it is a device without an agent"));
        }
    } else if let Some(a) = agent_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)").bind(a).fetch_one(&mut *conn).await?;
        if !ok {
            return Err(ApiError::validation("agent_id", "agent does not exist"));
        }
    }
    let mut params = input.params.clone();
    if let (Some(kind), Some(a)) = (host_actions::kind_of(def.action_type), agent_id) {
        params = host_actions::check_proposal(&mut *conn, settings, kind, a, &params, actor).await?;
    }
    let policy = load_policy(&mut *conn, def.action_type).await?;
    let decision = decide(policy.as_ref(), input.proposed_by_type);
    let allowed = decision["allowed"] == json!(true);
    let status = if allowed { "proposed" } else { "blocked_by_policy" };
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type, proposed_by,
            status, policy_decision)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(input.incident_id)
    .bind(def.action_type)
    .bind(agent_id)
    .bind(&params)
    .bind(&rationale)
    .bind(input.proposed_by_type)
    .bind(&input.proposed_by)
    .bind(status)
    .bind(&decision)
    .execute(&mut *conn)
    .await?;
    if let Some(inc) = input.incident_id {
        let summary = if allowed {
            format!("Remediation proposed: {} (awaiting approval)", def.label)
        } else {
            format!("Remediation proposal blocked by policy: {}", def.label)
        };
        timeline::append(
            conn,
            inc,
            "remediation_proposed",
            actor,
            &summary,
            json!({ "remediation_id": id, "action_type": def.action_type, "status": status, "executor": def.executor,
                    "reason": decision["reason"], "proposed_by_type": input.proposed_by_type }),
        )
        .await?;
    }
    Ok(id)
}

/// Validate a proposal row inserted directly (e.g. by the AI service) whose
/// `policy_decision` is still empty. Returns true when the row changed.
pub async fn validate_pending(state: &AppState, id: Uuid) -> anyhow::Result<bool> {
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT action_type, params, incident_id, agent_id, proposed_by_type FROM remediation_actions
         WHERE id = $1 AND status = 'proposed' AND policy_decision = '{}'::jsonb FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(r) = row else { return Ok(false) };
    let action_type: String = r.try_get("action_type")?;
    let params: Value = r.try_get("params")?;
    let incident_id: Option<Uuid> = r.try_get("incident_id")?;
    let proposed_by_type: String = r.try_get("proposed_by_type")?;
    let mut agent_id: Option<Uuid> = r.try_get("agent_id")?;
    let (decision, allowed) = match action(&action_type) {
        None => (json!({ "allowed": false, "reason": format!("unknown action {action_type:?}"), "evaluated_at": Utc::now() }), false),
        Some(def) => match validate_params(def, &params) {
            Err(f) => (json!({ "allowed": false, "reason": "invalid parameters", "errors": f, "evaluated_at": Utc::now() }), false),
            Ok(()) => {
                if def.requires_agent
                    && agent_id.is_none()
                    && let Some(inc) = incident_id
                {
                    agent_id = sqlx::query_scalar("SELECT agent_id FROM incidents WHERE id = $1")
                        .bind(inc)
                        .fetch_optional(&mut *tx)
                        .await?
                        .flatten();
                }
                if def.requires_agent && agent_id.is_none() {
                    (json!({ "allowed": false, "reason": "the action needs an agent", "evaluated_at": Utc::now() }), false)
                } else if def.requires_incident && incident_id.is_none() {
                    (json!({ "allowed": false, "reason": "the action needs an incident", "evaluated_at": Utc::now() }), false)
                } else {
                    let p = load_policy(&mut tx, def.action_type).await?;
                    let d = decide(p.as_ref(), &proposed_by_type);
                    let ok = d["allowed"] == json!(true);
                    (d, ok)
                }
            }
        },
    };
    let status = if allowed { "proposed" } else { "blocked_by_policy" };
    sqlx::query("UPDATE remediation_actions SET status = $2, policy_decision = $3, agent_id = $4, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .bind(&decision)
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
    if let Some(inc) = incident_id {
        let actor = Actor { kind: if proposed_by_type == "ai" { "ai" } else { "system" }, id: None, name: "remediation".into() };
        timeline::append(
            &mut tx,
            inc,
            "remediation_proposed",
            &actor,
            &format!("Remediation {} validated: {}", action_type, if allowed { "awaiting approval" } else { "blocked by policy" }),
            json!({ "remediation_id": id, "action_type": action_type, "status": status, "reason": decision["reason"] }),
        )
        .await?;
    }
    tx.commit().await?;
    if !allowed {
        state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    }
    Ok(true)
}

/// Expire old proposals and validate unvalidated ones.
pub async fn housekeeping(state: &AppState) -> anyhow::Result<()> {
    let hours = state.settings.get_i64("remediation.proposal_expiry_hours").max(1);
    let expired = sqlx::query(
        "UPDATE remediation_actions SET status = 'expired', updated_at = now(),
            result = jsonb_build_object('expired_at', now(), 'reason', 'not decided within the expiry time')
         WHERE status = 'proposed' AND created_at < now() - make_interval(hours => $1) RETURNING id, incident_id, action_type",
    )
    .bind(hours as i32)
    .fetch_all(&state.db)
    .await?;
    for r in &expired {
        let id: Uuid = r.try_get("id")?;
        if let Some(inc) = r.try_get::<Option<Uuid>, _>("incident_id")? {
            let mut conn = state.db.acquire().await?;
            let at: String = r.try_get("action_type")?;
            timeline::append(
                &mut conn,
                inc,
                "remediation_result",
                &Actor::system(),
                &format!("Remediation proposal {at} expired without a decision"),
                json!({ "remediation_id": id, "status": "expired" }),
            )
            .await?;
        }
        state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    }
    let pending: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM remediation_actions WHERE status = 'proposed' AND policy_decision = '{}'::jsonb ORDER BY created_at LIMIT 500",
    )
    .fetch_all(&state.db)
    .await?;
    for id in pending {
        validate_pending(state, id).await?;
    }
    host_actions::housekeeping(state).await?;
    Ok(())
}

/// Validate proposals inserted by other services as soon as they announce
/// them on the bus.
pub fn spawn_watcher(state: AppState) {
    let mut first = Some(state.bus.subscribe());
    let tasks = state.tasks.clone();
    tasks.spawn("remediation.watcher", move || {
        let bus = first.take().unwrap_or_else(|| state.bus.subscribe());
        watch_proposals(state.clone(), bus)
    });
}

async fn watch_proposals(state: AppState, mut bus: tokio::sync::broadcast::Receiver<DomainEvent>) {
    use tokio::sync::broadcast::error::RecvError;
    let stop = state.tasks.stop_token();
    loop {
        let ev = tokio::select! {
            _ = stop.cancelled() => return,
            ev = bus.recv() => ev,
        };
        match ev {
            Ok(DomainEvent::RemediationProposed { remediation_id, .. }) => {
                if let Err(e) = validate_pending(&state, remediation_id).await {
                    tracing::warn!(%remediation_id, "validating a remediation proposal failed: {e:#}");
                }
            }
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return,
        }
    }
}

/// Operator instructions for a manual action on `os` (`windows`/`linux`).
pub fn manual_instructions(action_type: &str, os: &str, params: &Value, host: &str) -> Vec<String> {
    let p = |k: &str| {
        params.get(k).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).unwrap_or_default().trim().to_string()
    };
    // proposals stored by an earlier version were checked less strictly
    if let Value::Object(o) = params
        && let Some((k, why)) = o.iter().find_map(|(k, v)| Some((k, bad_value(k, v.as_str()?)?)))
    {
        return vec![format!(
            "The parameter {k} {why}. ILIOS gives no commands for such a value, because a copied command could do something else. \
             Look at the evidence on {host} ({os}) and act by hand."
        )];
    }
    let win = os == "windows";
    let mut steps = vec![format!("Target host: {host} ({os}). Perform these steps yourself; ILIOS does not execute them.")];
    let add = |steps: &mut Vec<String>, s: String| steps.push(s);
    match action_type {
        "isolate_host" => {
            add(
                &mut steps,
                "Preferred: isolate the host at the network layer (switch port / VLAN / cloud security group), keeping console access."
                    .into(),
            );
            if win {
                add(&mut steps, "Elevated PowerShell: Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block".into());
                add(&mut steps, "Allow the management path only, e.g.: New-NetFirewallRule -DisplayName 'ILIOS isolation allow' -Direction Outbound -Action Allow -RemoteAddress <ILIOS server IP> -Protocol TCP -RemotePort 8444".into());
            } else {
                add(&mut steps, "As root: nft add table inet ilios_isolation; nft add chain inet ilios_isolation out '{ type filter hook output priority 0; policy drop; }'; nft add chain inet ilios_isolation in '{ type filter hook input priority 0; policy drop; }'".into());
                add(&mut steps, "Allow loopback and the management path: nft add rule inet ilios_isolation out oif lo accept; nft add rule inet ilios_isolation out ip daddr <ILIOS server IP> tcp dport 8444 accept; nft add rule inet ilios_isolation in ct state established,related accept".into());
            }
            let allow =
                params.get("allow").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "));
            if let Some(a) = allow.filter(|a| !a.is_empty()) {
                add(&mut steps, format!("Additionally allow: {a}"));
            }
            add(
                &mut steps,
                "Verify: the host can no longer reach other systems; the ILIOS agent still reports (heartbeat in the UI).".into(),
            );
        }
        "kill_process" => {
            let pid = p("pid");
            let name = p("process_name");
            if win {
                if !pid.is_empty() {
                    add(
                        &mut steps,
                        format!(
                            "Elevated PowerShell: Get-Process -Id {pid} | Format-List Id,Path,StartTime (record it), then Stop-Process -Id {pid} -Force"
                        ),
                    );
                }
                if !name.is_empty() {
                    add(
                        &mut steps,
                        format!("Elevated PowerShell: Get-Process -Name {} | Stop-Process -Force", ps_quote(name.trim_end_matches(".exe"))),
                    );
                }
            } else {
                if !pid.is_empty() {
                    add(&mut steps, format!("As root: ls -l /proc/{pid}/exe; cat /proc/{pid}/cmdline (record it), then kill -9 {pid}"));
                }
                if !name.is_empty() {
                    add(&mut steps, format!("As root: pkill -9 -x -- {}", sh_quote(&regex::escape(&name))));
                }
            }
            add(&mut steps, "Verify the process is gone and does not restart (check services, scheduled tasks / cron, autoruns).".into());
        }
        "disable_user_account" => {
            let u = p("username");
            if win {
                add(&mut steps, format!("Local account: Disable-LocalUser -Name {}", ps_quote(&u)));
                add(
                    &mut steps,
                    format!("Domain account: Disable-ADAccount -Identity {} (on a domain controller / with RSAT)", ps_quote(&u)),
                );
                add(&mut steps, format!("End its sessions: query user; logoff <session id> for sessions of {u}"));
            } else {
                add(&mut steps, format!("As root: usermod -L -e 1 -- {0}; pkill -KILL -u {0}", sh_quote(&u)));
                add(
                    &mut steps,
                    format!(
                        "Remove SSH keys temporarily: H=$(getent passwd -- {} | cut -d: -f6); mv \"$H/.ssh/authorized_keys\" \"$H/.ssh/authorized_keys.disabled\"",
                        sh_quote(&u)
                    ),
                );
            }
        }
        "block_ip" => {
            let ip = p("ip");
            let dir = params.get("direction").and_then(Value::as_str).unwrap_or("both");
            if win {
                if dir != "outbound" {
                    add(
                        &mut steps,
                        format!(
                            "Elevated PowerShell: New-NetFirewallRule -DisplayName 'ILIOS block {ip} in' -Direction Inbound -Action Block -RemoteAddress {ip}"
                        ),
                    );
                }
                if dir != "inbound" {
                    add(
                        &mut steps,
                        format!(
                            "Elevated PowerShell: New-NetFirewallRule -DisplayName 'ILIOS block {ip} out' -Direction Outbound -Action Block -RemoteAddress {ip}"
                        ),
                    );
                }
            } else {
                let fam = if ip.contains(':') { "ip6" } else { "ip" };
                add(&mut steps, "As root: nft add table inet ilios_block; nft add chain inet ilios_block in '{ type filter hook input priority 0; }'; nft add chain inet ilios_block out '{ type filter hook output priority 0; }'".into());
                if dir != "outbound" {
                    add(&mut steps, format!("nft add rule inet ilios_block in {fam} saddr {ip} drop"));
                }
                if dir != "inbound" {
                    add(&mut steps, format!("nft add rule inet ilios_block out {fam} daddr {ip} drop"));
                }
            }
            add(&mut steps, "Consider blocking at the perimeter firewall as well.".into());
        }
        "stop_service" => {
            let s = p("service_name");
            if win {
                add(
                    &mut steps,
                    format!(
                        "Elevated PowerShell: Stop-Service -Name {0} -Force; Set-Service -Name {0} -StartupType Disabled",
                        ps_quote(&s)
                    ),
                );
            } else {
                add(&mut steps, format!("As root: systemctl disable --now -- {0}; systemctl mask -- {0}", sh_quote(&s)));
            }
        }
        "quarantine_file" => {
            let path = p("path");
            if win {
                add(
                    &mut steps,
                    format!("Elevated PowerShell: Get-FileHash -Algorithm SHA256 -LiteralPath {} (record the hash)", ps_quote(&path)),
                );
                add(&mut steps, "New-Item -ItemType Directory -Force C:\\ILIOS-Quarantine; restrict it: icacls C:\\ILIOS-Quarantine /inheritance:r /grant:r Administrators:F".into());
                add(&mut steps, format!("Move-Item -LiteralPath {} -Destination C:\\ILIOS-Quarantine\\", ps_quote(&path)));
            } else {
                let path = sh_quote(&path);
                add(&mut steps, format!("As root: sha256sum {path} (record the hash)"));
                add(&mut steps, "install -d -m 700 -o root -g root /var/lib/ilios-quarantine".into());
                add(&mut steps, format!("mv {path} /var/lib/ilios-quarantine/ && chmod 000 /var/lib/ilios-quarantine/*"));
            }
        }
        "rotate_credentials" => {
            add(
                &mut steps,
                format!(
                    "Rotate the credentials of '{}' (scope: {}).",
                    p("account"),
                    if p("scope").is_empty() { "all uses".into() } else { p("scope") }
                ),
            );
            add(
                &mut steps,
                "Issue new secrets, update every consumer, then revoke the old password / keys / tokens and terminate existing sessions."
                    .into(),
            );
            add(&mut steps, "Review recent activity of the account for misuse.".into());
        }
        "collect_forensics" => {
            let arts = params.get("artifacts").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>());
            let arts = arts.filter(|a| !a.is_empty()).unwrap_or_else(|| vec!["processes", "network", "logs", "persistence"]);
            for a in arts {
                let s = match (a, win) {
                    ("memory", true) => "Memory: capture RAM with a trusted tool (e.g. winpmem) to external media before rebooting.",
                    ("memory", false) => "Memory: capture RAM with a trusted tool (e.g. LiME / avml) to external media before rebooting.",
                    ("processes", true) => {
                        "Processes: Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,CommandLine,ExecutablePath | Export-Csv procs.csv"
                    }
                    ("processes", false) => "Processes: ps auxwwf > procs.txt; ls -l /proc/*/exe > proc_exe.txt 2>/dev/null",
                    ("network", true) => "Network: Get-NetTCPConnection | Export-Csv net.csv; ipconfig /displaydns > dns.txt",
                    ("network", false) => "Network: ss -tupan > net.txt; ip addr > ip.txt; ip route > routes.txt",
                    ("logs", true) => {
                        "Logs: wevtutil epl Security security.evtx; wevtutil epl System system.evtx; wevtutil epl Microsoft-Windows-PowerShell/Operational ps.evtx"
                    }
                    ("logs", false) => "Logs: journalctl --since '-7d' -o export > journal.export; tar czf varlog.tgz /var/log",
                    ("persistence", true) => {
                        "Persistence: export Run keys (reg export HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run run.reg), schtasks /query /fo LIST /v > tasks.txt, Get-Service | Export-Csv services.csv"
                    }
                    ("persistence", false) => {
                        "Persistence: crontab -l for each user, ls -la /etc/cron* /etc/systemd/system ~/.ssh, cat /etc/ld.so.preload"
                    }
                    ("disk", _) => "Disk: create a forensic image of the system disk with a write blocker / snapshot before remediation.",
                    _ => continue,
                };
                add(&mut steps, s.to_string());
            }
            add(&mut steps, "Hash every collected file (SHA-256) and store the evidence off the host with chain-of-custody notes.".into());
        }
        other => add(&mut steps, format!("Perform the action {other} according to your runbook.")),
    }
    add(&mut steps, "Record the outcome in ILIOS: POST /api/v1/remediations/{id}/result {status: succeeded|failed, note}.".into());
    steps
}

/// Together with [`host_actions::ORDER_COLUMNS`] the JSON shape of a
/// `remediation_actions` row.
pub const ROW_COLUMNS: &str = "r.id, r.incident_id, i.number AS incident_number, r.action_type, r.agent_id, a.name AS agent_name,
    a.os_family, r.params, r.rationale, r.proposed_by_type, r.proposed_by, pu.username AS proposed_by_name, r.status, r.policy_decision, r.decided_by,
    u.username AS decided_by_name, r.decided_at, r.decision_note, r.result, r.created_at, r.updated_at";

pub const ROW_FROM: &str = "remediation_actions r LEFT JOIN incidents i ON i.id = r.incident_id
    LEFT JOIN agents a ON a.id = r.agent_id LEFT JOIN users u ON u.id = r.decided_by
    LEFT JOIN users pu ON r.proposed_by_type = 'user' AND pu.id::text = r.proposed_by
    LEFT JOIN response_orders o ON o.remediation_id = r.id";

pub fn row_json(r: &sqlx::postgres::PgRow, expiry_hours: i64) -> Result<Value, sqlx::Error> {
    let action_type: String = r.try_get("action_type")?;
    let def = action(&action_type);
    let number: Option<i64> = r.try_get("incident_number")?;
    let created: DateTime<Utc> = r.try_get("created_at")?;
    let status: String = r.try_get("status")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "incident_id": r.try_get::<Option<Uuid>, _>("incident_id")?,
        "incident_ref": number.map(|n| format!("INC-{n:06}")),
        "action_type": action_type,
        "label": def.map(|d| d.label),
        "executor": def.map(|d| d.executor),
        "risk": def.map(|d| d.risk),
        "agent_id": r.try_get::<Option<Uuid>, _>("agent_id")?,
        "agent_name": r.try_get::<Option<String>, _>("agent_name")?,
        "os_family": r.try_get::<Option<String>, _>("os_family")?,
        "params": r.try_get::<Value, _>("params")?,
        "rationale": r.try_get::<String, _>("rationale")?,
        "proposed_by_type": r.try_get::<String, _>("proposed_by_type")?,
        "proposed_by": r.try_get::<Option<String>, _>("proposed_by")?,
        // username for proposed_by_type "user" (null for ai / rule proposals and deleted users)
        "proposed_by_name": r.try_get::<Option<String>, _>("proposed_by_name")?,
        "status": status,
        "policy_decision": r.try_get::<Value, _>("policy_decision")?,
        "decided_by": r.try_get::<Option<Uuid>, _>("decided_by")?,
        "decided_by_name": r.try_get::<Option<String>, _>("decided_by_name")?,
        "decided_at": r.try_get::<Option<DateTime<Utc>>, _>("decided_at")?,
        "decision_note": r.try_get::<String, _>("decision_note")?,
        "result": r.try_get::<Value, _>("result")?,
        // executor "agent": the signed order (null before the approval)
        "order": host_actions::order_json(r)?,
        "created_at": created,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
        "expires_at": (status == "proposed").then(|| created + Duration::hours(expiry_hours)),
    }))
}

/// Fetch one remediation row as JSON.
pub async fn fetch(state: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {ROW_COLUMNS}, {ORDER_COLUMNS} FROM {ROW_FROM} WHERE r.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("remediation"))?;
    Ok(row_json(&r, state.settings.get_i64("remediation.proposal_expiry_hours"))?)
}

struct Locked {
    action_type: String,
    incident_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    params: Value,
    proposed_by_type: String,
    proposed_by: Option<String>,
}

/// Setting: a user may not approve a remediation they proposed themselves.
pub const K_REQUIRE_DISTINCT_APPROVER: &str = "remediation.require_distinct_approver";

/// Current value of [`K_REQUIRE_DISTINCT_APPROVER`]; fails closed (true)
/// unless it is explicitly `false`.
pub fn require_distinct_approver(s: &crate::settings::Settings) -> bool {
    s.get(K_REQUIRE_DISTINCT_APPROVER).as_bool() != Some(false)
}

/// Whether approving a proposal of `proposed_by_type`/`proposed_by` by
/// `approver` breaks the four-eyes rule (only user proposals are affected).
pub fn is_self_approval(proposed_by_type: &str, proposed_by: Option<&str>, approver: Uuid) -> bool {
    proposed_by_type == "user" && proposed_by.and_then(|p| p.parse::<Uuid>().ok()) == Some(approver)
}

async fn lock_proposal(conn: &mut PgConnection, id: Uuid, expiry_hours: i64) -> ApiResult<Locked> {
    let r = sqlx::query(
        "SELECT action_type, incident_id, agent_id, params, proposed_by_type, proposed_by, status, created_at, policy_decision
         FROM remediation_actions WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("remediation"))?;
    let status: String = r.try_get("status")?;
    if status != "proposed" {
        return Err(ApiError::conflict("invalid_state", format!("the remediation is {status}, not proposed")));
    }
    let created: DateTime<Utc> = r.try_get("created_at")?;
    if created + Duration::hours(expiry_hours) < Utc::now() {
        sqlx::query("UPDATE remediation_actions SET status = 'expired', updated_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
        return Err(ApiError::conflict("expired", "the proposal has expired"));
    }
    Ok(Locked {
        action_type: r.try_get("action_type")?,
        incident_id: r.try_get("incident_id")?,
        agent_id: r.try_get("agent_id")?,
        params: r.try_get("params")?,
        proposed_by_type: r.try_get("proposed_by_type")?,
        proposed_by: r.try_get("proposed_by")?,
    })
}

/// Approve a proposal (caller holds `remediation:approve`). Server actions
/// are executed now; manual actions become tracked tasks.
pub async fn approve(state: &AppState, auth: &AuthContext, id: Uuid, note: &str) -> ApiResult<Value> {
    let expiry = state.settings.get_i64("remediation.proposal_expiry_hours");
    let actor = Actor::from_auth(auth);
    let mut tx = state.db.begin().await?;
    let l = match lock_proposal(&mut tx, id, expiry).await {
        Err(e) if e.code == "expired" => {
            tx.commit().await?;
            return Err(e);
        }
        other => other?,
    };
    if require_distinct_approver(&state.settings) && is_self_approval(&l.proposed_by_type, l.proposed_by.as_deref(), auth.user_id) {
        // nothing is written: the row stays `proposed`
        drop(tx);
        audit::record_best_effort(
            &state.db,
            &auth
                .audit("remediation.approve")
                .target("remediation", id)
                .outcome(audit::Outcome::Denied)
                .details(json!({ "action_type": l.action_type, "incident_id": l.incident_id, "reason": "self_approval_forbidden" })),
        )
        .await;
        return Err(ApiError::conflict(
            "self_approval_forbidden",
            format!(
                "you proposed this remediation; another user with remediation:approve must approve it \
                 (setting {K_REQUIRE_DISTINCT_APPROVER})"
            ),
        )
        .with_details(json!({ "setting": K_REQUIRE_DISTINCT_APPROVER })));
    }
    let def = action(&l.action_type).ok_or_else(|| ApiError::conflict("unknown_action", "the action is not in the catalog"))?;
    let host_action = host_actions::kind_of(def.action_type);
    if host_action.is_some() {
        auth.require_confirmed()?;
    }
    // re-evaluate parameters and policy at decision time
    if let Err(f) = validate_params(def, &l.params) {
        return Err(ApiError::validation_fields(f));
    }
    let policy = load_policy(&mut tx, def.action_type).await?;
    let decision = decide(policy.as_ref(), &l.proposed_by_type);
    if decision["allowed"] != json!(true) {
        sqlx::query("UPDATE remediation_actions SET status = 'blocked_by_policy', policy_decision = $2, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(&decision)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
        return Err(ApiError::conflict("blocked_by_policy", decision["reason"].as_str().unwrap_or("blocked by policy").to_string()));
    }
    let note = crate::api::common::bounded("note", note, 4000)?;
    let (status, result) = if def.executor == "server" {
        ("executing", json!({ "executor": "server" }))
    } else if let Some(kind) = host_action {
        let agent = l.agent_id.ok_or_else(|| ApiError::conflict("no_agent", "the agent does not exist any more"))?;
        match host_actions::create_order(&mut tx, state, auth, id, kind, agent, &l.params).await {
            Ok(order) => ("executing", json!({ "executor": "agent", "order_id": order })),
            Err(e) => {
                // nothing is written: the row stays `proposed`
                drop(tx);
                let entry =
                    auth.audit("remediation.approve").target("remediation", id).outcome(audit::Outcome::Denied).details(
                        json!({ "action_type": l.action_type, "incident_id": l.incident_id, "agent_id": agent, "reason": e.code }),
                    );
                audit::record_best_effort(&state.db, &entry).await;
                return Err(e);
            }
        }
    } else {
        let (os, host) = match l.agent_id {
            Some(a) => {
                let r = sqlx::query("SELECT os_family, name, hostname FROM agents WHERE id = $1").bind(a).fetch_optional(&mut *tx).await?;
                match r {
                    Some(r) => {
                        let hn: String = r.try_get("hostname")?;
                        (Some(r.try_get::<String, _>("os_family")?), if hn.is_empty() { r.try_get("name")? } else { hn })
                    }
                    None => (None, "unknown host".to_string()),
                }
            }
            None => (None, "the affected host".to_string()),
        };
        let mut instr = serde_json::Map::new();
        for o in os.as_deref().map(|o| vec![o]).unwrap_or_else(|| BOTH.to_vec()) {
            instr.insert(o.to_string(), json!(manual_instructions(def.action_type, o, &l.params, &host)));
        }
        ("approved", json!({ "executor": "manual", "task_status": "pending", "executed_by_system": false, "instructions": instr }))
    };
    sqlx::query(
        "UPDATE remediation_actions SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4, result = $5,
            policy_decision = $6, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(auth.user_id)
    .bind(&note)
    .bind(&result)
    .bind(&decision)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("remediation.approve").target("remediation", id).details(json!({ "action_type": def.action_type,
            "executor": def.executor, "incident_id": l.incident_id, "agent_id": l.agent_id, "note": note })),
    )
    .await?;
    if let Some(inc) = l.incident_id {
        let summary = if def.executor == "server" {
            format!("Remediation approved: {} (executing on the server)", def.label)
        } else if host_action.is_some() {
            format!("Remediation approved: {} (a signed order waits for the agent)", def.label)
        } else {
            format!("Remediation approved: {} (manual task for an operator)", def.label)
        };
        timeline::append(
            &mut tx,
            inc,
            "remediation_approved",
            &actor,
            &summary,
            json!({ "remediation_id": id, "action_type": def.action_type, "executor": def.executor, "note": note }),
        )
        .await?;
    }
    tx.commit().await?;
    state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    if host_action.is_some() {
        crate::notify_service::wake(state);
    }

    if def.executor == "server" {
        let outcome = execute_server_action(state, auth, id, def, &l).await;
        let (status, result, summary) = match outcome {
            Ok(v) => (
                "succeeded",
                json!({ "executor": "server", "executed_by_system": true, "ok": true, "output": v, "finished_at": Utc::now() }),
                format!("Remediation {} executed by the server", def.label),
            ),
            Err(e) => (
                "failed",
                json!({ "executor": "server", "executed_by_system": true, "ok": false, "error": e, "finished_at": Utc::now() }),
                format!("Remediation {} failed: {e}", def.label),
            ),
        };
        let mut tx = state.db.begin().await?;
        sqlx::query("UPDATE remediation_actions SET status = $2, result = $3, updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(status)
            .bind(&result)
            .execute(&mut *tx)
            .await?;
        if let Some(inc) = l.incident_id {
            timeline::append(
                &mut tx,
                inc,
                "remediation_result",
                &actor,
                &summary,
                json!({ "remediation_id": id, "action_type": def.action_type, "status": status, "result": result }),
            )
            .await?;
        }
        audit::append(
            &mut tx,
            &auth
                .audit("remediation.execute")
                .target("remediation", id)
                .outcome(if status == "succeeded" { audit::Outcome::Success } else { audit::Outcome::Failure })
                .details(json!({ "action_type": def.action_type, "status": status, "result": result })),
        )
        .await?;
        tx.commit().await?;
        state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    }
    fetch(state, id).await
}

fn param_str(p: &Value, k: &str) -> Option<String> {
    p.get(k).and_then(Value::as_str).map(str::to_string)
}

fn param_uuid(p: &Value, k: &str) -> Option<Uuid> {
    p.get(k).and_then(Value::as_str).and_then(|s| s.parse().ok())
}

/// Perform an approved server action through the same functions the
/// corresponding API routes use. `Ok` = output, `Err` = error message.
async fn execute_server_action(state: &AppState, auth: &AuthContext, id: Uuid, def: &ActionDef, l: &Locked) -> Result<Value, String> {
    let msg = |e: ApiError| e.message;
    match def.action_type {
        "disable_agent" | "revoke_agent" => {
            let agent = l.agent_id.ok_or("no agent")?;
            let (to, action) = if def.action_type == "disable_agent" { ("disabled", "agent.disable") } else { ("revoked", "agent.revoke") };
            crate::api::agents::set_status(state, auth, agent, to, action)
                .await
                .map(|a| json!({ "agent_id": agent, "to": to, "agent": a }))
                .map_err(msg)
        }
        "create_suppression" => {
            let p = &l.params;
            let mut rule_id = param_str(p, "rule_id");
            if rule_id.is_none()
                && let Some(inc) = l.incident_id
            {
                rule_id =
                    sqlx::query_scalar("SELECT i.rule_id FROM incidents i JOIN detection_rules r ON r.id = i.rule_id WHERE i.id = $1")
                        .bind(inc)
                        .fetch_optional(&state.db)
                        .await
                        .map_err(|e| e.to_string())?
                        .flatten();
            }
            let input = crate::api::suppressions::NewSuppression {
                name: param_str(p, "name").unwrap_or_else(|| "remediation".into()),
                reason: param_str(p, "reason").unwrap_or_default(),
                enabled: Some(true),
                rule_id,
                system_id: param_uuid(p, "system_id"),
                agent_id: param_uuid(p, "agent_id"),
                conditions: p.get("conditions").cloned(),
                expires_at: p.get("expires_in_hours").and_then(Value::as_i64).map(|h| Utc::now() + Duration::hours(h)),
            };
            crate::api::suppressions::create(state, auth, input, Some(id)).await.map_err(msg)
        }
        "add_threat_indicator" => {
            let p = &l.params;
            let input = crate::api::threat_intel::NewIndicator {
                kind: param_str(p, "kind").unwrap_or_default(),
                value: param_str(p, "value").unwrap_or_default(),
                severity: param_str(p, "severity"),
                source: Some("remediation".into()),
                description: param_str(p, "description"),
                expires_at: p.get("expires_in_hours").and_then(Value::as_i64).map(|h| Utc::now() + Duration::hours(h)),
                enabled: Some(true),
            };
            crate::api::threat_intel::create(state, auth, input, Some(id)).await.map_err(msg)
        }
        "mark_false_positive" => {
            let inc = l.incident_id.ok_or("no incident")?;
            let note = param_str(&l.params, "note").unwrap_or_default();
            crate::api::incidents::mark_false_positive(state, auth, inc, &note, Some(id)).await.map_err(msg)
        }
        other => Err(format!("{other} is not a server action")),
    }
}

/// Reject a proposal.
pub async fn reject(state: &AppState, auth: &AuthContext, id: Uuid, note: &str) -> ApiResult<Value> {
    let expiry = state.settings.get_i64("remediation.proposal_expiry_hours");
    let note = crate::api::common::bounded("note", note, 4000)?;
    let mut tx = state.db.begin().await?;
    let l = match lock_proposal(&mut tx, id, expiry).await {
        Err(e) if e.code == "expired" => {
            tx.commit().await?;
            return Err(e);
        }
        other => other?,
    };
    sqlx::query(
        "UPDATE remediation_actions SET status = 'rejected', decided_by = $2, decided_at = now(), decision_note = $3, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(auth.user_id)
    .bind(&note)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth
            .audit("remediation.reject")
            .target("remediation", id)
            .details(json!({ "action_type": l.action_type, "incident_id": l.incident_id, "note": note })),
    )
    .await?;
    if let Some(inc) = l.incident_id {
        timeline::append(
            &mut tx,
            inc,
            "remediation_rejected",
            &Actor::from_auth(auth),
            &format!("Remediation rejected: {}", l.action_type),
            json!({ "remediation_id": id, "action_type": l.action_type, "note": note }),
        )
        .await?;
    }
    tx.commit().await?;
    state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    fetch(state, id).await
}

/// Record the outcome of an approved manual task.
pub async fn record_result(state: &AppState, auth: &AuthContext, id: Uuid, status: &str, note: &str) -> ApiResult<Value> {
    if !matches!(status, "succeeded" | "failed") {
        return Err(ApiError::validation("status", "status must be succeeded or failed"));
    }
    let note = crate::api::common::bounded("note", note, 4000)?;
    let mut tx = state.db.begin().await?;
    let r = sqlx::query("SELECT action_type, status, incident_id, result FROM remediation_actions WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("remediation"))?;
    let action_type: String = r.try_get("action_type")?;
    let cur: String = r.try_get("status")?;
    let incident_id: Option<Uuid> = r.try_get("incident_id")?;
    let mut result: Value = r.try_get("result")?;
    let def = action(&action_type);
    if def.is_none_or(|d| d.executor != "manual") {
        return Err(ApiError::conflict("not_manual", "outcomes are recorded only for manual actions; the others record their own result"));
    }
    if cur != "approved" {
        return Err(ApiError::conflict("invalid_state", format!("the remediation is {cur}; only approved manual tasks take an outcome")));
    }
    if !result.is_object() {
        result = json!({});
    }
    result["task_status"] = json!(status);
    result["executed_by_system"] = json!(false);
    result["outcome"] = json!({ "status": status, "note": note, "recorded_by": auth.username, "recorded_by_id": auth.user_id,
        "recorded_at": Utc::now() });
    sqlx::query("UPDATE remediation_actions SET status = $2, result = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .bind(&result)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &auth
            .audit("remediation.result")
            .target("remediation", id)
            .details(json!({ "action_type": action_type, "status": status, "note": note })),
    )
    .await?;
    if let Some(inc) = incident_id {
        timeline::append(
            &mut tx,
            inc,
            "remediation_result",
            &Actor::from_auth(auth),
            &format!("Manual remediation {action_type} reported {status} by {}", auth.username),
            json!({ "remediation_id": id, "action_type": action_type, "status": status, "note": note, "executed_by_system": false }),
        )
        .await?;
    }
    tx.commit().await?;
    state.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    fetch(state, id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_schemas_validate() {
        let server = ["disable_agent", "revoke_agent", "create_suppression", "add_threat_indicator", "mark_false_positive"];
        let manual = [
            "isolate_host",
            "kill_process",
            "disable_user_account",
            "block_ip",
            "stop_service",
            "quarantine_file",
            "rotate_credentials",
            "collect_forensics",
        ];
        let agent = ["agent_isolate_host", "agent_release_host", "agent_stop_process"];
        assert_eq!(catalog().len(), server.len() + manual.len() + agent.len());
        for a in catalog() {
            assert_eq!(a.executor == "agent", host_actions::kind_of(a.action_type).is_some(), "{}", a.action_type);
            assert_eq!(a.executor == "agent", agent.contains(&a.action_type));
        }
        let iso = action("agent_isolate_host").unwrap();
        for (p, ok) in [
            (json!({}), true),
            (json!({ "hours": 72 }), true),
            (json!({ "hours": 0 }), false),
            (json!({ "hours": 73 }), false),
            (json!({ "command": "x" }), false),
        ] {
            assert_eq!(validate_params(iso, &p).is_ok(), ok, "{p}");
        }
        for a in server {
            assert_eq!(action(a).unwrap().executor, "server");
        }
        for a in manual {
            assert_eq!(action(a).unwrap().executor, "manual");
            for os in BOTH {
                let steps = manual_instructions(
                    a,
                    os,
                    &json!({"ip": "203.0.113.9", "pid": 42, "username": "bob",
                    "service_name": "evil", "path": "/tmp/x", "account": "svc"}),
                    "web-01",
                );
                assert!(steps.len() >= 3, "{a} {os}");
            }
        }
        let bip = action("block_ip").unwrap();
        assert!(validate_params(bip, &json!({"ip": "203.0.113.9"})).is_ok());
        assert!(validate_params(bip, &json!({"ip": "not-an-ip"})).is_err());
        assert!(validate_params(bip, &json!({})).is_err());
        assert!(validate_params(bip, &json!({"ip": "1.2.3.4", "extra": 1})).is_err());
        let kp = action("kill_process").unwrap();
        assert!(validate_params(kp, &json!({})).is_err());
        assert!(validate_params(kp, &json!({"pid": 4})).is_ok());
        let ti = action("add_threat_indicator").unwrap();
        assert!(validate_params(ti, &json!({"kind": "ip", "value": "999.1.1.1"})).is_err());
        assert!(validate_params(ti, &json!({"kind": "ip", "value": "198.51.100.1"})).is_ok());
    }

    #[test]
    fn commands_cannot_be_smuggled_into_instructions() {
        let steps = |a: &str, os: &str, p: Value| manual_instructions(a, os, &p, "h").join("\n");
        // quotes are quoted
        assert!(steps("quarantine_file", "linux", json!({"path": "/tmp/a';reboot;'"})).contains(r"sha256sum '/tmp/a'\'';reboot;'\'''"));
        let w = steps("quarantine_file", "windows", json!({"path": "C:\\t\\a\u{2019}; Restart-Computer; \u{2018}"}));
        assert!(w.contains("'C:\\t\\a\u{2019}\u{2019}; Restart-Computer; \u{2018}\u{2018}'"), "{w}");
        assert!(steps("kill_process", "linux", json!({"process_name": "a.b"})).contains(r"pkill -9 -x -- 'a\.b'"));
        // refused when proposed, and no command when stored earlier
        for (a, p) in [
            ("disable_user_account", json!({"username": "bob; reboot"})),
            ("disable_user_account", json!({"username": "$(reboot)"})),
            ("disable_user_account", json!({"username": "--root=/x"})),
            ("kill_process", json!({"process_name": "*"})),
            ("stop_service", json!({"service_name": "[a-z]*"})),
            ("quarantine_file", json!({"path": "/tmp/a\nreboot"})),
            ("quarantine_file", json!({"path": "/tmp/\u{202e}cod.exe"})),
            ("quarantine_file", json!({"path": "-rf"})),
            ("isolate_host", json!({"allow": ["10.0.0.1; reboot"]})),
        ] {
            assert!(validate_params(action(a).unwrap(), &p).is_err(), "{a} {p}");
            if a != "isolate_host" {
                for os in BOTH {
                    let s = manual_instructions(a, os, &p, "h");
                    assert!(s.len() == 1 && s[0].contains("no commands"), "{a} {p}: {s:?}");
                }
            }
        }
        for (a, p) in [
            ("disable_user_account", json!({"username": "DOM\\jan.kowalski"})),
            ("disable_user_account", json!({"username": "WEB01$"})),
            ("quarantine_file", json!({"path": "C:\\Users\\Zoë\\o'neil.exe"})),
            ("stop_service", json!({"service_name": "getty@tty1.service"})),
            ("isolate_host", json!({"allow": ["10.0.0.0/8", "srv.example.org:8444"]})),
        ] {
            assert!(validate_params(action(a).unwrap(), &p).is_ok(), "{a} {p}");
        }
    }

    #[test]
    fn policy_decisions() {
        let p =
            Policy { action_type: "x".into(), enabled: true, require_approval: true, allow_ai_proposal: false, max_auto_severity: None };
        assert_eq!(decide(Some(&p), "user")["allowed"], json!(true));
        assert_eq!(decide(Some(&p), "ai")["allowed"], json!(false));
        let off = Policy { enabled: false, ..p };
        assert_eq!(decide(Some(&off), "user")["allowed"], json!(false));
        assert_eq!(decide(None, "user")["allowed"], json!(false));
        // host actions: whatever the policy says
        let host = Policy { action_type: "agent_isolate_host".into(), enabled: true, allow_ai_proposal: true, ..off };
        assert_eq!(decide(Some(&host), "user")["allowed"], json!(true));
        for by in ["ai", "rule"] {
            assert_eq!(decide(Some(&host), by)["allowed"], json!(false), "{by}");
        }
    }
}
