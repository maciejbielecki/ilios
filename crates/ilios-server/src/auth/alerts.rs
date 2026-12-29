//! Attacks on ILIOS itself.
//!
//! The audit log records them, but nobody reads it in time. [`raise`] turns
//! the few that matter into an incident of the system "ILIOS server", so they
//! reach people through the notification policies already in place
//! (`incident_created`, `incident_escalated`).
//!
//! The same alert within [`QUIET`] is raised once, and while its incident is
//! live further ones are added to it, so an attacker cannot flood anybody.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ilios_core::Severity;
use ilios_detect::{Detection, DetectionSource};
use serde_json::json;
use uuid::Uuid;

use crate::audit::tail::TailState;
use crate::pipeline::{self, incidents};
use crate::state::AppState;

/// Name of the system that carries the incidents (created with the first one).
pub const SELF_SYSTEM: &str = "ILIOS server";
/// Category of the incidents. People can change it: [`is_self`] and
/// [`SELF_GROUP`] tell whether an incident is one of these.
pub const SELF_CATEGORY: &str = "ilios_security";
/// How the rule ids of the alerts begin.
const SELF_RULE: &str = "ilios.self.";
/// How the group keys of the incidents begin.
pub const SELF_GROUP: &str = "ilios.self:";
/// The same alert is not raised again for this long.
const QUIET: Duration = Duration::from_secs(600);
/// Failed logins of all accounts together within [`FAILURE_WINDOW_MINUTES`]
/// that count as an attack (password spraying locks no single account).
const FAILED_LOGINS: i64 = 30;
const FAILURE_WINDOW_MINUTES: i32 = 10;
/// How often [`watch`] compares the audit log with its sealed mark.
const WATCH_INTERVAL: Duration = Duration::from_secs(3600);

/// Something done to ILIOS that an administrator must hear about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfAlert {
    /// An account was locked after repeated wrong passwords or codes.
    AccountLocked { username: String, role: String, ip: Option<String> },
    /// Many failed logins across accounts.
    LoginAttack { failures: i64 },
    /// Somebody switched off another user's second factor.
    MfaReset { username: String, by: String },
    /// The signature counter of a passkey went backwards.
    PasskeyCloned { username: String, passkey: String, ip: Option<String> },
    /// An account got the administrator role.
    NewAdmin { username: String, by: String },
    /// A build was published that agents will install.
    UpdatePublished { version: String, os: String, package: String, by: String },
    /// The audit log was changed, or its newest entries are missing.
    AuditLogDamaged { detail: String },
}

/// Is this an alert about ILIOS itself? No suppression applies to it: whoever
/// may write rules must not be able to hide an attack on the server.
pub fn is_self(d: &Detection) -> bool {
    d.rule_id.starts_with(SELF_RULE) && d.group_key.starts_with(SELF_GROUP)
}

struct Text {
    key: &'static str,
    subject: String,
    severity: Severity,
    title: String,
    summary: String,
    response: &'static str,
}

impl SelfAlert {
    fn text(&self) -> Text {
        match self {
            SelfAlert::AccountLocked { username, role, ip } => Text {
                key: "account_locked",
                subject: username.to_lowercase(),
                severity: if role == "admin" { Severity::High } else { Severity::Medium },
                title: format!("ILIOS account {username} locked after repeated failed logins"),
                summary: format!(
                    "Too many wrong passwords or verification codes for the ILIOS account {username} (role {role}), last from {}.",
                    ip.as_deref().unwrap_or("an unknown address")
                ),
                response: "Ask the owner of the account whether it was them. If not, block the address and check the audit log for other accounts.",
            },
            SelfAlert::LoginAttack { failures } => Text {
                key: "login_attack",
                subject: String::new(),
                severity: Severity::High,
                title: "Many failed logins to ILIOS".into(),
                summary: format!("{failures} failed logins to ILIOS within {FAILURE_WINDOW_MINUTES} minutes, across all accounts."),
                response: "Look at the addresses in the audit log (action auth.login) and restrict access to the ILIOS server.",
            },
            SelfAlert::MfaReset { username, by } => Text {
                key: "mfa_reset",
                subject: username.to_lowercase(),
                severity: Severity::Medium,
                title: format!("Second factor of ILIOS account {username} was reset"),
                summary: format!("{by} removed the second factor of {username}. Until it is set up again the password alone is enough."),
                response: "Confirm with both people that this was intended.",
            },
            SelfAlert::PasskeyCloned { username, passkey, ip } => Text {
                key: "passkey_cloned",
                subject: username.to_lowercase(),
                severity: Severity::High,
                title: format!("A passkey of ILIOS account {username} may have been copied"),
                summary: format!(
                    "The passkey \"{passkey}\" of {username} was used from {} with a counter that did not grow. Two devices may hold the same \
                     key. The login was refused.",
                    ip.as_deref().unwrap_or("an unknown address")
                ),
                response: "Ask the owner of the account whether it was them. Remove the passkey and register a new one.",
            },
            SelfAlert::NewAdmin { username, by } => Text {
                key: "new_admin",
                subject: username.to_lowercase(),
                severity: Severity::Medium,
                title: format!("{username} is now an ILIOS administrator"),
                summary: format!("{by} gave the account {username} the administrator role."),
                response: "Confirm that this was intended; otherwise disable both accounts and revoke their sessions and API tokens.",
            },
            SelfAlert::UpdatePublished { version, os, package, by } => Text {
                key: "update_published",
                subject: format!("{version}/{os}/{package}"),
                severity: Severity::Medium,
                title: format!("Agent update {version} for {os} ({package}) published"),
                summary: format!("{by} published an agent build. Agents that accept updates install it with full privileges."),
                response: "Confirm that this was intended; otherwise delete the update at once.",
            },
            SelfAlert::AuditLogDamaged { detail } => Text {
                key: "audit_log",
                subject: String::new(),
                severity: Severity::Critical,
                title: "The ILIOS audit log was tampered with".into(),
                summary: detail.clone(),
                response: "Unless a backup was just restored, treat the ILIOS database as compromised: keep a copy of it and of the data \
                           directory, change the database password and review who has access.",
            },
        }
    }
}

#[derive(Default)]
struct Recent(Mutex<HashMap<String, Instant>>);

impl Recent {
    /// Whether `key` was not raised within [`QUIET`]; remembers it.
    fn first(&self, key: &str, now: Instant) -> bool {
        let Ok(mut m) = self.0.lock() else { return true };
        m.retain(|_, t| now.duration_since(*t) < QUIET);
        m.insert(key.to_string(), now).is_none_or(|t| now.duration_since(t) >= QUIET)
    }
}

/// Report an attack on ILIOS (in the background; never fails the caller).
pub fn raise(state: &AppState, alert: SelfAlert) {
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = emit_incident(&state, &alert).await {
            tracing::error!(?alert, "alert about ILIOS itself could not be raised: {e:#}");
        }
    });
}

/// The single place where such an alert leaves this module: opens (or
/// continues) an incident; the notification is stored together with it.
pub async fn emit_incident(state: &AppState, alert: &SelfAlert) -> anyhow::Result<()> {
    let t = alert.text();
    let group_key = format!("{SELF_GROUP}{}:{}", t.key, t.subject);
    let recent = state.ext.get::<Recent>().unwrap_or_else(|| {
        let r = Arc::new(Recent::default());
        state.ext.insert(r.clone());
        r
    });
    if !recent.first(&group_key, Instant::now()) {
        return Ok(());
    }
    tracing::warn!(alert = t.key, "{}", t.title);
    let svc = pipeline::service(state).ok_or_else(|| anyhow::anyhow!("the pipeline is not running"))?;
    let system_id: Uuid = sqlx::query_scalar(
        "INSERT INTO systems (id, name, description, environment, criticality)
         VALUES ($1, $2, 'The ILIOS server itself. Created automatically for alerts about ILIOS.', 'production', 4)
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(SELF_SYSTEM)
    .fetch_one(&state.db_work)
    .await?;
    let det = Detection {
        id: Uuid::now_v7(),
        ts: Utc::now(),
        rule_id: format!("{SELF_RULE}{}", t.key),
        rule_name: "ILIOS self-protection".into(),
        source: DetectionSource::Rule,
        severity: t.severity,
        confidence: 1.0,
        category: SELF_CATEGORY.into(),
        mitre: Vec::new(),
        tags: vec!["ilios".into()],
        system_id: Some(system_id),
        agent_id: None,
        host: SELF_SYSTEM.into(),
        title: t.title,
        summary: t.summary,
        potential_impact: "Whoever controls ILIOS sees all collected events and can act on every monitored computer.".into(),
        recommended_response: t.response.into(),
        group_key,
        event_ids: Vec::new(),
        context: json!({}),
    };
    incidents::handle(state, &svc, None, vec![incidents::Incoming::engine(det)]).await?;
    Ok(())
}

/// Called after a failed login: raises an alert when failures pile up.
pub fn login_failed(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let failures: Result<i64, _> = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log
             WHERE action IN ('auth.login', 'auth.mfa_verify') AND outcome <> 'success' AND ts > now() - make_interval(mins => $1)",
        )
        .bind(FAILURE_WINDOW_MINUTES)
        .fetch_one(&state.db)
        .await;
        if let Ok(failures) = failures
            && failures >= FAILED_LOGINS
        {
            raise(&state, SelfAlert::LoginAttack { failures });
        }
    });
}

/// Called with every result of an audit log verification.
pub fn audit_verified(state: &AppState, r: &crate::audit::VerifyResult) {
    if r.ok {
        return;
    }
    let detail = match r.first_broken_id {
        Some(id) => format!("Entry {id} of the audit log does not match its seal: it or an entry before it was changed or deleted."),
        None => tail_detail(r.tail).to_string(),
    };
    raise(state, SelfAlert::AuditLogDamaged { detail });
}

fn tail_detail(t: TailState) -> &'static str {
    match t {
        TailState::InvalidMark => "The sealed mark of the audit log's end (audit-chain.tail in the data directory) is damaged or forged.",
        _ => "The newest entries of the audit log are missing: they were deleted, or an older database was restored.",
    }
}

/// Compare the audit log with its sealed mark now and every hour.
pub async fn watch(state: AppState) {
    let stop = state.tasks.stop_token();
    loop {
        match crate::audit::tail::check(&state.db_work).await {
            Ok(t) if !t.acceptable() => raise(&state, SelfAlert::AuditLogDamaged { detail: tail_detail(t).into() }),
            Ok(_) => {}
            Err(e) => tracing::warn!("checking the end of the audit log failed: {e}"),
        }
        tokio::select! {
            () = tokio::time::sleep(WATCH_INTERVAL) => {}
            () = stop.cancelled() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_alert_is_quiet_for_a_while() {
        let r = Recent::default();
        let t = Instant::now();
        assert!(r.first("a", t) && !r.first("a", t + Duration::from_secs(5)) && r.first("b", t));
        assert!(r.first("a", t + Duration::from_secs(5) + QUIET));
    }

    #[test]
    fn admins_weigh_more() {
        let a = |role: &str| SelfAlert::AccountLocked { username: "Ann".into(), role: role.into(), ip: None }.text();
        assert_eq!((a("admin").severity, a("viewer").severity), (Severity::High, Severity::Medium));
        assert_eq!(a("admin").subject, "ann");
    }
}
