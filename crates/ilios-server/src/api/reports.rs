//! Reports (REST.md "Reports").
//!
//! Reports are generated synchronously as Markdown from database facts
//! (deterministic: the same data gives the same factual sections). With
//! `use_ai: true`, and when the AI policy and a `report` route permit it, an
//! AI narrative is appended in a separate, clearly marked section naming the
//! model; the factual sections never depend on AI. The AI call is recorded
//! in `ai_analyses` (task `report`).

use std::fmt::Write as _;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, SecondsFormat, Utc};
use ilios_ai::{AiTask, AnalysisRun, AnalysisStatus, LlmError, ReportInput, ReportOutput, RunMeta};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, comma_list, severity_str, time_window};
use crate::ai_service::policy::AiPolicy;
use crate::ai_service::{self, worker};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub const KINDS: [&str; 4] = ["incident", "system_summary", "security_overview", "compliance_audit"];
/// Time allowed for the AI narrative (the request timeout is 30 s).
pub const AI_DEADLINE: Duration = Duration::from_secs(20);

pub fn router() -> Router<AppState> {
    Router::new().route("/reports", get(list).post(create)).route("/reports/{id}", get(get_one).delete(remove))
}

// ---------------------------------------------------------------- markdown helpers

fn cell(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn opt_ts(t: Option<DateTime<Utc>>) -> String {
    t.map(ts).unwrap_or_else(|| "—".into())
}

/// A Markdown table; `rows` empty → "_none_".
fn table(out: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        out.push_str("_none_\n\n");
        return;
    }
    let _ = writeln!(out, "| {} |", headers.join(" | "));
    let _ = writeln!(out, "|{}", headers.iter().map(|_| "---|").collect::<String>());
    for r in rows {
        let _ = writeln!(out, "| {} |", r.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | "));
    }
    out.push('\n');
}

fn inc_ref(n: i64) -> String {
    crate::notify_service::incident_ref(n)
}

/// Facts (structured, for the AI narrative) + Markdown.
struct Built {
    title: String,
    markdown: String,
    facts: Value,
    incident_id: Option<Uuid>,
}

// ---------------------------------------------------------------- shared fact queries

async fn severity_counts(st: &AppState, system: Option<Uuid>, from: DateTime<Utc>, to: DateTime<Utc>) -> ApiResult<Vec<(String, i64)>> {
    let rows = sqlx::query(
        "SELECT severity, count(*) AS n FROM incidents WHERE created_at BETWEEN $1 AND $2 AND ($3::uuid IS NULL OR system_id = $3)
         GROUP BY severity ORDER BY severity DESC",
    )
    .bind(from)
    .bind(to)
    .bind(system)
    .fetch_all(&st.db)
    .await?;
    rows.iter().map(|r| Ok((severity_str(r.try_get("severity")?).to_string(), r.try_get("n")?))).collect()
}

async fn status_counts(st: &AppState, system: Option<Uuid>, from: DateTime<Utc>, to: DateTime<Utc>) -> ApiResult<Vec<(String, i64)>> {
    let rows = sqlx::query(
        "SELECT status, count(*) AS n FROM incidents WHERE created_at BETWEEN $1 AND $2 AND ($3::uuid IS NULL OR system_id = $3)
         GROUP BY status ORDER BY status",
    )
    .bind(from)
    .bind(to)
    .bind(system)
    .fetch_all(&st.db)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("status")?, r.try_get("n")?))).collect()
}

async fn top_rules(st: &AppState, system: Option<Uuid>, from: DateTime<Utc>, to: DateTime<Utc>) -> ApiResult<Vec<(String, String, i64)>> {
    let rows = sqlx::query(
        "SELECT rule_id, max(rule_name) AS rule_name, count(*) AS n FROM detections
         WHERE ts BETWEEN $1 AND $2 AND NOT suppressed AND ($3::uuid IS NULL OR system_id = $3)
         GROUP BY rule_id ORDER BY n DESC, rule_id LIMIT 10",
    )
    .bind(from)
    .bind(to)
    .bind(system)
    .fetch_all(&st.db)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("rule_id")?, r.try_get("rule_name")?, r.try_get("n")?))).collect()
}

struct IncRow {
    number: i64,
    title: String,
    severity: String,
    status: String,
    category: String,
    system: String,
    created: DateTime<Utc>,
    ai_status: String,
}

async fn incident_list(st: &AppState, system: Option<Uuid>, from: DateTime<Utc>, to: DateTime<Utc>) -> ApiResult<Vec<IncRow>> {
    let rows = sqlx::query(
        "SELECT i.number, i.title, i.severity, i.status, i.category, s.name AS system_name, i.created_at, i.ai_status
         FROM incidents i JOIN systems s ON s.id = i.system_id
         WHERE i.created_at BETWEEN $1 AND $2 AND ($3::uuid IS NULL OR i.system_id = $3)
         ORDER BY i.severity DESC, i.created_at DESC, i.number LIMIT 50",
    )
    .bind(from)
    .bind(to)
    .bind(system)
    .fetch_all(&st.db)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(IncRow {
                number: r.try_get("number")?,
                title: r.try_get("title")?,
                severity: severity_str(r.try_get("severity")?).to_string(),
                status: r.try_get("status")?,
                category: r.try_get("category")?,
                system: r.try_get("system_name")?,
                created: r.try_get("created_at")?,
                ai_status: r.try_get("ai_status")?,
            })
        })
        .collect()
}

fn incidents_section(out: &mut String, list: &[IncRow]) {
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|i| {
            vec![
                inc_ref(i.number),
                i.title.clone(),
                i.severity.clone(),
                i.status.clone(),
                i.category.clone(),
                i.system.clone(),
                ts(i.created),
                i.ai_status.clone(),
            ]
        })
        .collect();
    table(out, &["Ref", "Title", "Severity", "Status", "Category", "System", "Created", "AI status"], &rows);
}

fn pairs_json(v: &[(String, i64)]) -> Value {
    Value::Object(v.iter().map(|(k, n)| (k.clone(), json!(n))).collect::<Map<_, _>>())
}

// ---------------------------------------------------------------- builders

async fn build_incident(st: &AppState, id: Uuid, title: Option<String>) -> ApiResult<Built> {
    let r = sqlx::query(
        "SELECT i.number, i.title, i.description, i.status, i.severity, i.confidence, i.category, i.host, i.source, i.rule_id, i.mitre,
                i.event_count, i.detection_count, i.first_event_at, i.last_event_at, i.created_at, i.resolved_at, i.closed_at,
                i.resolution, i.potential_impact, i.recommended_response, i.ai_status, i.ai_summary, s.name AS system_name,
                a.name AS agent_name, a.os_family, u.username AS assignee
         FROM incidents i JOIN systems s ON s.id = i.system_id LEFT JOIN agents a ON a.id = i.agent_id
         LEFT JOIN users u ON u.id = i.assignee_id WHERE i.id = $1",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| ApiError::validation("params.incident_id", "incident does not exist"))?;
    let number: i64 = r.try_get("number")?;
    let itl: String = r.try_get("title")?;
    let title = title.unwrap_or_else(|| format!("Incident report {} — {}", inc_ref(number), itl));
    let mitre: Vec<String> = r.try_get("mitre")?;
    let mut md = String::new();
    let _ = writeln!(md, "# {}\n", title);
    let _ = writeln!(md, "## Summary\n");
    let facts_rows = vec![
        vec!["Reference".to_string(), inc_ref(number)],
        vec!["Title".into(), itl.clone()],
        vec!["Status".into(), r.try_get("status")?],
        vec!["Severity".into(), severity_str(r.try_get("severity")?).into()],
        vec!["Confidence".into(), format!("{:.2}", r.try_get::<f32, _>("confidence")?)],
        vec!["Category".into(), r.try_get("category")?],
        vec!["System".into(), r.try_get("system_name")?],
        vec![
            "Agent / host".into(),
            format!(
                "{} / {}",
                r.try_get::<Option<String>, _>("agent_name")?.unwrap_or_else(|| "—".into()),
                r.try_get::<String, _>("host")?
            ),
        ],
        vec!["OS".into(), r.try_get::<Option<String>, _>("os_family")?.unwrap_or_else(|| "—".into())],
        vec![
            "Source / rule".into(),
            format!("{} / {}", r.try_get::<String, _>("source")?, r.try_get::<Option<String>, _>("rule_id")?.unwrap_or_default()),
        ],
        vec!["MITRE ATT&CK".into(), if mitre.is_empty() { "—".into() } else { mitre.join(", ") }],
        vec![
            "Events / detections".into(),
            format!("{} / {}", r.try_get::<i32, _>("event_count")?, r.try_get::<i32, _>("detection_count")?),
        ],
        vec!["First / last event".into(), format!("{} / {}", ts(r.try_get("first_event_at")?), ts(r.try_get("last_event_at")?))],
        vec!["Created".into(), ts(r.try_get("created_at")?)],
        vec!["Resolved / closed".into(), format!("{} / {}", opt_ts(r.try_get("resolved_at")?), opt_ts(r.try_get("closed_at")?))],
        vec!["Assignee".into(), r.try_get::<Option<String>, _>("assignee")?.unwrap_or_else(|| "—".into())],
    ];
    table(&mut md, &["Field", "Value"], &facts_rows);
    let desc: String = r.try_get("description")?;
    if !desc.is_empty() {
        let _ = writeln!(md, "### Description\n\n{}\n", desc.trim());
    }
    for (h, col) in
        [("Potential impact", "potential_impact"), ("Recommended response", "recommended_response"), ("Resolution", "resolution")]
    {
        let v: String = r.try_get(col)?;
        if !v.trim().is_empty() {
            let _ = writeln!(md, "### {h}\n\n{}\n", v.trim());
        }
    }
    if r.try_get::<String, _>("ai_status")? == "analyzed" {
        let _ = writeln!(
            md,
            "_The impact and the response above may have been written by an AI model from data of the monitored host. Check them before acting._\n"
        );
    }
    let dets = sqlx::query(
        "SELECT ts, rule_id, rule_name, source, severity, confidence, host, title, suppressed FROM detections WHERE incident_id = $1 ORDER BY ts LIMIT 200",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let _ = writeln!(md, "## Detections\n");
    let det_rows = dets
        .iter()
        .map(|d| {
            Ok(vec![
                ts(d.try_get("ts")?),
                d.try_get::<String, _>("rule_id")?,
                d.try_get::<String, _>("title")?,
                d.try_get::<String, _>("source")?,
                severity_str(d.try_get("severity")?).to_string(),
                format!("{:.2}", d.try_get::<f32, _>("confidence")?),
                d.try_get::<String, _>("host")?,
                if d.try_get::<bool, _>("suppressed")? { "yes".into() } else { "no".into() },
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Time", "Rule", "Title", "Source", "Severity", "Confidence", "Host", "Suppressed"], &det_rows);
    let tl = sqlx::query(
        "SELECT ts, kind, actor_type, actor_name, summary FROM incident_timeline WHERE incident_id = $1 ORDER BY ts, id LIMIT 500",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let _ = writeln!(md, "## Timeline\n");
    let tl_rows = tl
        .iter()
        .map(|t| {
            Ok(vec![
                ts(t.try_get("ts")?),
                t.try_get::<String, _>("kind")?,
                format!("{} {}", t.try_get::<String, _>("actor_type")?, t.try_get::<String, _>("actor_name")?).trim().to_string(),
                t.try_get::<String, _>("summary")?,
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Time", "Kind", "Actor", "Summary"], &tl_rows);
    let rem = sqlx::query(
        "SELECT created_at, action_type, status, proposed_by_type, proposed_by, decided_at FROM remediation_actions WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let _ = writeln!(md, "## Remediation actions\n");
    let rem_rows = rem
        .iter()
        .map(|x| {
            Ok(vec![
                ts(x.try_get("created_at")?),
                x.try_get::<String, _>("action_type")?,
                x.try_get::<String, _>("status")?,
                format!(
                    "{} {}",
                    x.try_get::<String, _>("proposed_by_type")?,
                    x.try_get::<Option<String>, _>("proposed_by")?.unwrap_or_default()
                )
                .trim()
                .to_string(),
                opt_ts(x.try_get("decided_at")?),
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Proposed", "Action", "Status", "Proposed by", "Decided"], &rem_rows);
    // AI analyses are reported as advisory facts about what the AI said, never as findings
    let ai = sqlx::query(
        "SELECT created_at, task, status, provider_name, model, verdict, confidence FROM ai_analyses WHERE incident_id = $1 ORDER BY created_at LIMIT 50",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let _ = writeln!(md, "## AI analyses (advisory)\n");
    let ai_status: String = r.try_get("ai_status")?;
    let ai_summary: String = r.try_get("ai_summary")?;
    let _ = writeln!(md, "AI status: **{ai_status}**. AI output is advisory and does not change the facts above.\n");
    if !ai_summary.is_empty() {
        let _ = writeln!(md, "> AI summary: {}\n", ai_summary.replace('\n', " "));
    }
    let ai_rows = ai
        .iter()
        .map(|x| {
            Ok(vec![
                ts(x.try_get("created_at")?),
                x.try_get::<String, _>("task")?,
                x.try_get::<String, _>("status")?,
                format!("{}/{}", x.try_get::<String, _>("provider_name")?, x.try_get::<String, _>("model")?),
                x.try_get::<Option<String>, _>("verdict")?.unwrap_or_default(),
                x.try_get::<Option<f32>, _>("confidence")?.map(|c| format!("{c:.2}")).unwrap_or_default(),
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Time", "Task", "Status", "Model", "Verdict", "Confidence"], &ai_rows);
    let facts = json!({
        "incident": { "ref": inc_ref(number), "title": itl, "status": facts_rows[2][1], "severity": facts_rows[3][1],
                      "category": facts_rows[5][1], "description": desc, "mitre": mitre },
        "detections": det_rows.iter().take(50).map(|d| json!({ "time": d[0], "rule": d[1], "title": d[2], "severity": d[4] })).collect::<Vec<_>>(),
        "timeline": tl_rows.iter().take(100).map(|t| json!({ "time": t[0], "kind": t[1], "summary": t[3] })).collect::<Vec<_>>(),
        "remediation": rem_rows.iter().map(|x| json!({ "action": x[1], "status": x[2] })).collect::<Vec<_>>(),
    });
    Ok(Built { title, markdown: md, facts, incident_id: Some(id) })
}

async fn build_overview(
    st: &AppState,
    system: Option<Uuid>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    title: Option<String>,
) -> ApiResult<Built> {
    let system_name: Option<String> = match system {
        Some(s) => Some(
            sqlx::query_scalar("SELECT name FROM systems WHERE id = $1")
                .bind(s)
                .fetch_optional(&st.db)
                .await?
                .ok_or_else(|| ApiError::validation("params.system_id", "system does not exist"))?,
        ),
        None => None,
    };
    let title = title.unwrap_or_else(|| match &system_name {
        Some(n) => format!("System summary — {n}"),
        None => "Security overview".to_string(),
    });
    let mut md = String::new();
    let _ = writeln!(md, "# {title}\n");
    let _ = writeln!(md, "Period: {} — {}\n", ts(from), ts(to));
    let online = crate::api::systems::online_secs(st);
    let agents = sqlx::query(
        "SELECT a.name, a.hostname, a.os_family, a.agent_version, a.status, a.last_seen_at, s.name AS system_name,
                (a.status = 'active' AND a.last_seen_at > now() - make_interval(secs => $2)) AS online
         FROM agents a JOIN systems s ON s.id = a.system_id WHERE a.kind = 'agent' AND ($1::uuid IS NULL OR a.system_id = $1) ORDER BY s.name, a.name",
    )
    .bind(system)
    .bind(online)
    .fetch_all(&st.db)
    .await?;
    let n_online = agents.iter().filter(|a| a.try_get::<bool, _>("online").unwrap_or(false)).count();
    let sev = severity_counts(st, system, from, to).await?;
    let stat = status_counts(st, system, from, to).await?;
    let rules = top_rules(st, system, from, to).await?;
    let incidents = incident_list(st, system, from, to).await?;
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incidents WHERE status IN ('open', 'investigating', 'contained') AND ($1::uuid IS NULL OR system_id = $1)",
    )
    .bind(system)
    .fetch_one(&st.db)
    .await?;
    let vulns = sqlx::query(
        "SELECT a.severity, count(*) AS n FROM vulnerability_findings f JOIN vulnerability_advisories a ON a.id = f.advisory_id
         JOIN agents g ON g.id = f.agent_id WHERE f.status = 'open' AND ($1::uuid IS NULL OR g.system_id = $1)
         GROUP BY a.severity ORDER BY a.severity DESC",
    )
    .bind(system)
    .fetch_all(&st.db)
    .await;
    let _ = writeln!(md, "## Key figures\n");
    let total: i64 = sev.iter().map(|(_, n)| n).sum();
    table(
        &mut md,
        &["Figure", "Value"],
        &[
            vec!["Incidents created in period".into(), total.to_string()],
            vec!["Live incidents now (open, investigating, contained)".into(), live.to_string()],
            vec!["Agents (online / total)".into(), format!("{n_online} / {}", agents.len())],
        ],
    );
    let _ = writeln!(md, "## Incidents by severity\n");
    table(&mut md, &["Severity", "Count"], &sev.iter().map(|(k, n)| vec![k.clone(), n.to_string()]).collect::<Vec<_>>());
    let _ = writeln!(md, "## Incidents by status\n");
    table(&mut md, &["Status", "Count"], &stat.iter().map(|(k, n)| vec![k.clone(), n.to_string()]).collect::<Vec<_>>());
    let _ = writeln!(md, "## Most frequent detection rules\n");
    table(
        &mut md,
        &["Rule", "Name", "Detections"],
        &rules.iter().map(|(a, b, n)| vec![a.clone(), b.clone(), n.to_string()]).collect::<Vec<_>>(),
    );
    let _ = writeln!(md, "## Incidents (highest severity first, at most 50)\n");
    incidents_section(&mut md, &incidents);
    let _ = writeln!(md, "## Agents\n");
    let agent_rows = agents
        .iter()
        .map(|a| {
            Ok(vec![
                a.try_get::<String, _>("name")?,
                a.try_get::<String, _>("hostname")?,
                a.try_get::<String, _>("os_family")?,
                a.try_get::<String, _>("agent_version")?,
                a.try_get::<String, _>("system_name")?,
                if a.try_get::<bool, _>("online")? {
                    "online".into()
                } else {
                    a.try_get::<String, _>("status")?.replace("active", "offline")
                },
                opt_ts(a.try_get("last_seen_at")?),
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Agent", "Host", "OS", "Version", "System", "State", "Last seen"], &agent_rows);
    let _ = writeln!(md, "## Open vulnerability findings\n");
    let vuln_pairs: Vec<(String, i64)> = match &vulns {
        Ok(rows) => {
            rows.iter().filter_map(|r| Some((severity_str(r.try_get("severity").ok()?).to_string(), r.try_get("n").ok()?))).collect()
        }
        Err(_) => Vec::new(),
    };
    if vulns.is_err() {
        md.push_str("_vulnerability data not available_\n\n");
    } else {
        table(&mut md, &["Severity", "Findings"], &vuln_pairs.iter().map(|(k, n)| vec![k.clone(), n.to_string()]).collect::<Vec<_>>());
    }
    let facts = json!({
        "period": { "from": ts(from), "to": ts(to) },
        "system": system_name,
        "incidents_total": total,
        "live_incidents": live,
        "agents": { "total": agents.len(), "online": n_online },
        "incidents_by_severity": pairs_json(&sev),
        "incidents_by_status": pairs_json(&stat),
        "top_rules": rules.iter().map(|(a, b, n)| json!({ "rule": a, "name": b, "count": n })).collect::<Vec<_>>(),
        "incidents": incidents.iter().take(25).map(|i| json!({ "ref": inc_ref(i.number), "title": i.title, "severity": i.severity, "status": i.status })).collect::<Vec<_>>(),
        "open_vulnerabilities": pairs_json(&vuln_pairs),
    });
    Ok(Built { title, markdown: md, facts, incident_id: None })
}

async fn build_compliance(st: &AppState, from: DateTime<Utc>, to: DateTime<Utc>, title: Option<String>) -> ApiResult<Built> {
    let title = title.unwrap_or_else(|| "Compliance audit report".to_string());
    let mut md = String::new();
    let _ = writeln!(md, "# {title}\n");
    let _ = writeln!(md, "Period: {} — {}\n", ts(from), ts(to));
    let chain = audit::verify(&st.db).await?;
    let _ = writeln!(md, "## Audit log integrity\n");
    table(
        &mut md,
        &["Check", "Result"],
        &[
            vec!["Hash chain verified".into(), if chain.ok { "ok".into() } else { "BROKEN".into() }],
            vec!["Entries checked".into(), chain.entries.to_string()],
            vec![
                "Newest entries present (sealed mark)".into(),
                match chain.tail {
                    audit::tail::TailState::Ok => "ok",
                    audit::tail::TailState::Truncated => "MISSING ENTRIES",
                    audit::tail::TailState::InvalidMark => "MARK INVALID",
                    audit::tail::TailState::NoMark => "no mark yet",
                }
                .into(),
            ],
            vec!["First broken entry".into(), chain.first_broken_id.map(|i| i.to_string()).unwrap_or_else(|| "—".into())],
        ],
    );
    let acts = sqlx::query(
        "SELECT action, outcome, count(*) AS n FROM audit_log WHERE ts BETWEEN $1 AND $2 GROUP BY action, outcome ORDER BY action, outcome",
    )
    .bind(from)
    .bind(to)
    .fetch_all(&st.db)
    .await?;
    let act_rows = acts
        .iter()
        .map(|r| Ok(vec![r.try_get::<String, _>("action")?, r.try_get::<String, _>("outcome")?, r.try_get::<i64, _>("n")?.to_string()]))
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let _ = writeln!(md, "## Audited actions in period\n");
    table(&mut md, &["Action", "Outcome", "Count"], &act_rows);
    let users =
        sqlx::query("SELECT username, role, mfa_enabled, disabled, last_login_at FROM users ORDER BY username").fetch_all(&st.db).await?;
    let user_rows = users
        .iter()
        .map(|u| {
            Ok(vec![
                u.try_get::<String, _>("username")?,
                u.try_get::<String, _>("role")?,
                if u.try_get::<bool, _>("mfa_enabled")? { "yes".into() } else { "no".into() },
                if u.try_get::<bool, _>("disabled")? { "disabled".into() } else { "active".into() },
                opt_ts(u.try_get("last_login_at")?),
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let _ = writeln!(md, "## User accounts\n");
    table(&mut md, &["User", "Role", "MFA", "State", "Last login"], &user_rows);
    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE ts BETWEEN $1 AND $2 AND outcome IN ('denied', 'failure') AND action LIKE 'auth.%'",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&st.db)
    .await?;
    let settings_changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE ts BETWEEN $1 AND $2 AND (action LIKE 'settings.%' OR action LIKE 'ai.policy.%')",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&st.db)
    .await?;
    let _ = writeln!(md, "## Security-relevant figures\n");
    let policy = AiPolicy::load(&st.settings);
    let plugins = sqlx::query("SELECT id, version, enabled, signature_status FROM modules WHERE source = 'plugin' ORDER BY id")
        .fetch_all(&st.db)
        .await?;
    let unverified_enabled = plugins
        .iter()
        .filter(|p| {
            p.try_get::<bool, _>("enabled").unwrap_or(false)
                && p.try_get::<String, _>("signature_status").ok().as_deref() != Some("verified")
        })
        .count();
    let rem = sqlx::query(
        "SELECT status, count(*) AS n FROM remediation_actions WHERE created_at BETWEEN $1 AND $2 GROUP BY status ORDER BY status",
    )
    .bind(from)
    .bind(to)
    .fetch_all(&st.db)
    .await?;
    let rem_pairs: Vec<(String, i64)> = rem.iter().filter_map(|r| Some((r.try_get("status").ok()?, r.try_get("n").ok()?))).collect();
    table(
        &mut md,
        &["Figure", "Value"],
        &[
            vec!["Failed or denied authentication events".into(), denied.to_string()],
            vec!["Settings / AI policy changes".into(), settings_changes.to_string()],
            vec![
                "Users without MFA (active)".into(),
                users
                    .iter()
                    .filter(|u| !u.try_get::<bool, _>("mfa_enabled").unwrap_or(true) && !u.try_get::<bool, _>("disabled").unwrap_or(true))
                    .count()
                    .to_string(),
            ],
            vec!["AI enabled / local-only".into(), format!("{} / {}", policy.enabled, policy.local_only)],
            vec!["Enabled plugins without verified signature".into(), unverified_enabled.to_string()],
        ],
    );
    let _ = writeln!(md, "## Remediation actions in period\n");
    table(&mut md, &["Status", "Count"], &rem_pairs.iter().map(|(k, n)| vec![k.clone(), n.to_string()]).collect::<Vec<_>>());
    let _ = writeln!(md, "## Installed plugins\n");
    let plugin_rows = plugins
        .iter()
        .map(|p| {
            Ok(vec![
                p.try_get::<String, _>("id")?,
                p.try_get::<String, _>("version")?,
                if p.try_get::<bool, _>("enabled")? { "enabled".into() } else { "disabled".into() },
                p.try_get::<String, _>("signature_status")?,
            ])
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    table(&mut md, &["Plugin", "Version", "State", "Signature"], &plugin_rows);
    let facts = json!({
        "period": { "from": ts(from), "to": ts(to) },
        "audit_chain_ok": chain.ok, "audit_entries": chain.entries,
        "actions": act_rows.iter().map(|a| json!({ "action": a[0], "outcome": a[1], "count": a[2] })).collect::<Vec<_>>(),
        "users": users.len(), "auth_failures": denied, "settings_changes": settings_changes,
        "remediation": pairs_json(&rem_pairs), "unverified_enabled_plugins": unverified_enabled,
    });
    Ok(Built { title, markdown: md, facts, incident_id: None })
}

// ---------------------------------------------------------------- AI narrative

/// Outcome of the optional AI section.
struct Narrative {
    section: String,
    model: Option<String>,
}

async fn narrative(st: &AppState, b: &Built, audience: Option<String>, user: Uuid) -> Narrative {
    let note = |why: &str| Narrative {
        section: format!("## AI-generated narrative\n\n_Not included: {why}. The sections above are complete without it._\n"),
        model: None,
    };
    let policy = AiPolicy::load(&st.settings);
    if !policy.enabled || !ai_service::analysis_module_enabled(st).await {
        return note("AI is disabled by policy");
    }
    let Some(svc) = ai_service::service(st) else { return note("the AI service is not running") };
    if !svc.route_usable(AiTask::Report) {
        return note("no model is routed for the report task");
    }
    svc.sync_policy(&policy);
    let analyzer = svc.analyzer(&policy, svc.router().clone());
    let input = ReportInput { title: b.title.clone(), data: b.facts.clone(), events: Vec::new(), audience };
    let run: AnalysisRun<ReportOutput> = match tokio::time::timeout(AI_DEADLINE, analyzer.report(&input)).await {
        Ok(r) => r,
        Err(_) => AnalysisRun {
            task: AiTask::Report,
            status: AnalysisStatus::Error,
            output: None,
            error: Some(LlmError::Config(format!("no answer within {} s", AI_DEADLINE.as_secs()))),
            meta: RunMeta { task: Some(AiTask::Report), ..Default::default() },
            pseudonyms: Default::default(),
        },
    };
    let aid = Uuid::now_v7();
    let facts = worker::AnalysisFacts { requested_by: Some(user), automatic: false, verdict: None, severity: None, confidence: None };
    if let Err(e) = worker::insert_analysis(&st.db, aid, b.incident_id, &run, facts, &Map::new(), &Map::new()).await {
        tracing::warn!("storing the report analysis: {e:#}");
    }
    match run.output_restored() {
        Some(o) if run.status == AnalysisStatus::Ok => {
            let model = format!("{}/{}", run.meta.provider_name, run.meta.model);
            // demote the model's headings below ours
            let body: String = o
                .markdown
                .lines()
                .map(|l| if l.starts_with('#') { format!("##{l}") } else { l.to_string() })
                .collect::<Vec<_>>()
                .join("\n");
            Narrative {
                section: format!(
                    "## AI-generated narrative (advisory)\n\n> Generated by AI model **{model}** from the facts above (analysis {aid}). \
                     It may contain errors; the factual sections above are authoritative.{}\n\n{}\n",
                    if run.meta.injection.suspected { " Prompt-injection markers were detected in the input." } else { "" },
                    body.trim()
                ),
                model: Some(model),
            }
        }
        _ => note(&format!(
            "the AI call ended with status {} ({})",
            run.status.as_str(),
            run.error.as_ref().map(|e| e.to_string()).unwrap_or_default().chars().take(300).collect::<String>()
        )),
    }
}

// ---------------------------------------------------------------- handlers

const SELECT: &str =
    "SELECT r.id, r.kind, r.title, r.params, r.format, r.ai_generated, r.ai_model, r.created_by, u.username AS created_by_name,
    r.created_at, length(r.content) AS size FROM reports r LEFT JOIN users u ON u.id = r.created_by";

fn report_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "kind": r.try_get::<String, _>("kind")?,
        "title": r.try_get::<String, _>("title")?,
        "params": r.try_get::<Value, _>("params")?,
        "format": r.try_get::<String, _>("format")?,
        "ai_generated": r.try_get::<bool, _>("ai_generated")?,
        "ai_model": r.try_get::<String, _>("ai_model")?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_by_name": r.try_get::<Option<String>, _>("created_by_name")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "size": r.try_get::<Option<i32>, _>("size")?,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    kind: Option<String>,
}

/// The compliance report lists accounts with role and MFA state and figures
/// from the audit log: as confidential as the audit log itself.
const AUDIT_KIND: &str = "compliance_audit";

async fn list(
    auth: Authorized<perm::ReportsRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let kinds = comma_list(q.kind.as_deref());
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM reports WHERE (cardinality($1::text[]) = 0 OR kind = ANY($1)) AND ($2 OR kind <> $3)")
            .bind(&kinds)
            .bind(auth.has(ilios_core::Permission::AuditRead))
            .bind(AUDIT_KIND)
            .fetch_one(&st.db)
            .await?;
    let rows = sqlx::query(sqlf!(
        "{SELECT} WHERE (cardinality($1::text[]) = 0 OR r.kind = ANY($1)) AND ($4 OR r.kind <> $5)
         ORDER BY r.created_at DESC LIMIT $2 OFFSET $3"
    ))
    .bind(&kinds)
    .bind(p.limit())
    .bind(p.offset())
    .bind(auth.has(ilios_core::Permission::AuditRead))
    .bind(AUDIT_KIND)
    .fetch_all(&st.db)
    .await?;
    Ok(axum::Json(Paginated::new(rows.iter().map(report_json).collect::<Result<Vec<_>, _>>()?, total, &p)))
}

#[derive(Deserialize)]
struct GetQuery {
    download: Option<String>,
}

async fn get_one(
    auth: Authorized<perm::ReportsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<GetQuery>,
) -> ApiResult<Response> {
    let r = sqlx::query(sqlf!("{SELECT} WHERE r.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("report"))?;
    if r.try_get::<String, _>("kind")? == AUDIT_KIND {
        auth.require(ilios_core::Permission::AuditRead)?;
    }
    let content: String = sqlx::query_scalar("SELECT content FROM reports WHERE id = $1").bind(id).fetch_one(&st.db).await?;
    if matches!(q.download.as_deref(), Some("1" | "true")) {
        let kind: String = r.try_get("kind")?;
        let created: DateTime<Utc> = r.try_get("created_at")?;
        let name = format!("ilios-{}-{}.md", kind.replace('_', "-"), created.format("%Y%m%d-%H%M%S"));
        let mut resp = content.into_response();
        let h = resp.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/markdown; charset=utf-8"));
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        return Ok(resp);
    }
    let mut v = report_json(&r)?;
    v["content"] = Value::String(content);
    Ok(axum::Json(v).into_response())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Params {
    incident_id: Option<Uuid>,
    system_id: Option<Uuid>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    kind: String,
    title: Option<String>,
    #[serde(default)]
    params: Params,
    #[serde(default)]
    use_ai: bool,
    audience: Option<String>,
}

async fn create(
    auth: Authorized<perm::ReportsWrite>,
    State(st): State<AppState>,
    Json(b): Json<CreateBody>,
) -> ApiResult<impl IntoResponse> {
    if !KINDS.contains(&b.kind.as_str()) {
        return Err(ApiError::validation("kind", format!("kind must be one of {}", KINDS.join(", "))));
    }
    if b.kind == AUDIT_KIND {
        auth.require(ilios_core::Permission::AuditRead)?;
    }
    let title = b.title.as_deref().map(|t| bounded("title", t, 200)).transpose()?.filter(|t| !t.is_empty());
    let audience = b.audience.as_deref().map(|a| bounded("audience", a, 80)).transpose()?.filter(|a| !a.is_empty());
    let p = &b.params;
    let default = if b.kind == "compliance_audit" { chrono::Duration::days(30) } else { chrono::Duration::days(7) };
    let (from, to) = time_window(p.range.as_deref(), p.from, p.to, default)?;
    if to - from > chrono::Duration::days(366) {
        return Err(ApiError::validation("params.range", "the report period is limited to 366 days"));
    }
    let built = match b.kind.as_str() {
        "incident" => {
            let id = p.incident_id.ok_or_else(|| ApiError::validation("params.incident_id", "incident_id is required"))?;
            build_incident(&st, id, title).await?
        }
        "system_summary" => {
            let s = p.system_id.ok_or_else(|| ApiError::validation("params.system_id", "system_id is required"))?;
            build_overview(&st, Some(s), from, to, title).await?
        }
        "security_overview" => build_overview(&st, p.system_id, from, to, title).await?,
        _ => build_compliance(&st, from, to, title).await?,
    };
    let generated = Utc::now();
    let mut content = built.markdown.clone();
    let mut ai_model = None;
    if b.use_ai {
        let n = narrative(&st, &built, audience.clone(), auth.user_id).await;
        content.push_str(&n.section);
        ai_model = n.model;
    }
    let _ = write!(
        content,
        "\n---\n_Generated by ILIOS {} at {} for {}. Factual sections are derived from the ILIOS database only._\n",
        env!("CARGO_PKG_VERSION"),
        ts(generated),
        auth.username
    );
    let params = json!({
        "incident_id": p.incident_id, "system_id": p.system_id, "range": p.range, "from": ts(from), "to": ts(to),
        "use_ai": b.use_ai, "audience": audience,
    });
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "INSERT INTO reports (id, kind, title, params, format, content, ai_generated, ai_model, created_by)
         VALUES ($1, $2, $3, $4, 'markdown', $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(&b.kind)
    .bind(&built.title)
    .bind(&params)
    .bind(&content)
    .bind(ai_model.is_some())
    .bind(ai_model.clone().unwrap_or_default())
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth
            .audit("report.create")
            .target("report", id)
            .details(json!({ "kind": b.kind, "title": built.title, "params": params, "ai_model": ai_model })),
    )
    .await?;
    tx.commit().await?;
    let r = sqlx::query(sqlf!("{SELECT} WHERE r.id = $1")).bind(id).fetch_one(&st.db).await?;
    let mut v = report_json(&r)?;
    v["content"] = Value::String(content);
    Ok((StatusCode::CREATED, axum::Json(v)))
}

async fn remove(auth: Authorized<perm::ReportsWrite>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("DELETE FROM reports WHERE id = $1 RETURNING kind, title, created_by").bind(id).fetch_optional(&mut *tx).await?;
    let row = row.ok_or_else(|| ApiError::not_found("report"))?;
    // a refusal below drops the transaction and with it the deletion
    if row.try_get::<String, _>("kind")? == AUDIT_KIND {
        auth.require(ilios_core::Permission::AuditRead)?;
    }
    if auth.role != ilios_core::Role::Admin && row.try_get::<Option<Uuid>, _>("created_by")? != Some(auth.user_id) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "not_owner", "only the author of a report or an administrator may delete it"));
    }
    audit::append(
        &mut tx,
        &auth.audit("report.delete").target("report", id).details(json!({
            "kind": row.try_get::<String, _>("kind")?, "title": row.try_get::<String, _>("title")?,
        })),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
