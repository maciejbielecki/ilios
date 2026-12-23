//! Incidents (`/incidents/*`) and raw detections (`/detections`).
//!
//! `{id}` accepts the incident UUID, its reference `INC-000042` or the bare
//! number ([`resolve`]). The AI routes `/incidents/{id}/analyses` and
//! `/incidents/{id}/analyze` live in `api::ai` and use the same resolution.
//!
//! A merged incident (closed by `POST /incidents/{id}/merge`) is terminal:
//! status and resolution changes, a second merge and merges into it are
//! refused with 409; comments, decisions and other fields stay allowed.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Duration, Utc};
use ilios_core::Severity;
use ilios_notify::Trigger;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, comma_list, like_escape, parse_severity, severity_str, time_window};
use super::suppressions::double;
use crate::audit;
use crate::auth::{AuthContext, Authorized, perm};
use crate::bus::{DomainEvent, IncidentChange};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::notify_service::outbox;
use crate::pipeline::incidents::{LIVE, STATUSES, fetch_events, link_events};
use crate::pipeline::remediation::{self as rem, ProposalInput};
use crate::pipeline::timeline::{self, Actor};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/incidents", get(list).post(create))
        .route("/incidents/stats", get(stats))
        .route("/incidents/{id}", get(get_one).patch(update))
        .route("/incidents/{id}/events", get(events))
        .route("/incidents/{id}/detections", get(incident_detections))
        .route("/incidents/{id}/timeline", get(timeline_list))
        .route("/incidents/{id}/comments", post(comment))
        .route("/incidents/{id}/decisions", post(decision))
        .route("/incidents/{id}/merge", post(merge))
        .route("/incidents/{id}/remediations", get(remediations).post(propose))
        .route("/detections", get(detections))
}

/// Administrative decisions accepted by `POST /incidents/{id}/decisions`.
pub const DECISIONS: [&str; 5] = ["true_positive", "false_positive", "benign", "accepted_risk", "escalate"];

pub fn incident_ref(number: i64) -> String {
    format!("INC-{number:06}")
}

/// Resolve `{id}`: UUID, `INC-000042` or `42`.
pub async fn resolve(conn: &mut PgConnection, key: &str) -> ApiResult<Uuid> {
    let k = key.trim();
    if let Ok(u) = k.parse::<Uuid>() {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM incidents WHERE id = $1)").bind(u).fetch_one(&mut *conn).await?;
        return if ok { Ok(u) } else { Err(ApiError::not_found("incident")) };
    }
    let digits = k.strip_prefix("INC-").or_else(|| k.strip_prefix("inc-")).unwrap_or(k);
    let n: i64 = digits.parse().map_err(|_| ApiError::validation("id", "expected an incident UUID, INC-000042 or a number"))?;
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM incidents WHERE number = $1").bind(n).fetch_optional(&mut *conn).await?;
    id.ok_or_else(|| ApiError::not_found("incident"))
}

/// The incident this one was merged into, if it was merged. Read from the
/// `merged` timeline entry written by the merge (the resolution text is
/// editable and therefore not proof).
pub async fn merged_into(conn: &mut PgConnection, id: Uuid) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT data->>'into_id' AS into_id, COALESCE(data->>'into_ref', '') AS into_ref FROM incident_timeline
         WHERE incident_id = $1 AND kind = 'merged' AND data->>'into_id' IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let into: Option<String> = r.try_get("into_id")?;
    Ok(into.and_then(|s| s.parse::<Uuid>().ok()).map(|u| (u, r.try_get("into_ref").unwrap_or_default())))
}

/// 409 `incident_merged`: the incident was merged and is terminal.
fn merged_conflict(into_id: Uuid, into_ref: &str, what: &str) -> ApiError {
    ApiError::conflict(
        "incident_merged",
        format!("this incident was merged into {into_ref} and is final; {what} (work on {into_ref} instead)"),
    )
    .with_details(json!({ "into_id": into_id, "into_ref": into_ref }))
}

const SUMMARY_COLUMNS: &str = "i.id, i.number, i.title, i.status, i.severity, i.confidence, i.category, i.system_id, s.name AS system_name,
    i.agent_id, a.name AS agent_name, a.kind AS agent_kind, i.host, a.os_family, i.source, i.rule_id, i.event_count, i.detection_count, i.first_event_at,
    i.last_event_at, i.created_at, i.updated_at, i.assignee_id, u.username AS assignee_name, i.ai_status, i.mitre, i.tags,
    i.resolved_at, i.closed_at";

const FROM: &str = "incidents i JOIN systems s ON s.id = i.system_id LEFT JOIN agents a ON a.id = i.agent_id
    LEFT JOIN users u ON u.id = i.assignee_id";

fn summary_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let number: i64 = r.try_get("number")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "number": number,
        "ref": incident_ref(number),
        "title": r.try_get::<String, _>("title")?,
        "status": r.try_get::<String, _>("status")?,
        "severity": severity_str(r.try_get("severity")?),
        "confidence": r.try_get::<f32, _>("confidence")?,
        "category": r.try_get::<String, _>("category")?,
        "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<String, _>("system_name")?,
        "agent_id": r.try_get::<Option<Uuid>, _>("agent_id")?,
        "agent_name": r.try_get::<Option<String>, _>("agent_name")?,
        "agent_kind": r.try_get::<Option<String>, _>("agent_kind")?,
        "host": r.try_get::<String, _>("host")?,
        "os_family": r.try_get::<Option<String>, _>("os_family")?,
        "source": r.try_get::<String, _>("source")?,
        "rule_id": r.try_get::<Option<String>, _>("rule_id")?,
        "event_count": r.try_get::<i32, _>("event_count")?,
        "detection_count": r.try_get::<i32, _>("detection_count")?,
        "first_event_at": r.try_get::<DateTime<Utc>, _>("first_event_at")?,
        "last_event_at": r.try_get::<DateTime<Utc>, _>("last_event_at")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
        "assignee_id": r.try_get::<Option<Uuid>, _>("assignee_id")?,
        "assignee_name": r.try_get::<Option<String>, _>("assignee_name")?,
        "ai_status": r.try_get::<String, _>("ai_status")?,
        "mitre": r.try_get::<Vec<String>, _>("mitre")?,
        "tags": r.try_get::<Vec<String>, _>("tags")?,
        "resolved_at": r.try_get::<Option<DateTime<Utc>>, _>("resolved_at")?,
        "closed_at": r.try_get::<Option<DateTime<Utc>>, _>("closed_at")?,
    }))
}

// ---------------------------------------------------------------------------
// list / stats
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    severity_min: Option<String>,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    assignee_id: Option<Uuid>,
    /// `true`: only incidents nobody is assigned to; `false`: only assigned ones.
    unassigned: Option<bool>,
    category: Option<String>,
    source: Option<String>,
    rule_id: Option<String>,
    q: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    sort: Option<String>,
    order: Option<String>,
}

fn statuses_filter(s: Option<&str>) -> ApiResult<Option<Vec<String>>> {
    let mut out = Vec::new();
    for x in comma_list(s) {
        if x == "live" {
            out.extend(LIVE.iter().map(|s| s.to_string()));
        } else if STATUSES.contains(&x.as_str()) {
            out.push(x);
        } else {
            return Err(ApiError::validation("status", format!("unknown status {x:?} (use {} or live)", STATUSES.join(", "))));
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

fn sort_column(sort: Option<&str>) -> ApiResult<&'static str> {
    Ok(match sort.unwrap_or("last_event_at") {
        "number" => "i.number",
        "severity" => "i.severity",
        "title" => "lower(i.title)",
        "status" => "i.status",
        "confidence" => "i.confidence",
        "event_count" => "i.event_count",
        "last_event_at" => "i.last_event_at",
        "created_at" => "i.created_at",
        other => {
            return Err(ApiError::validation(
                "sort",
                format!("unknown sort key {other:?} (number, severity, title, status, confidence, event_count, last_event_at, created_at)"),
            ));
        }
    })
}

async fn list(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let statuses = statuses_filter(q.status.as_deref())?;
    let sev = q.severity_min.as_deref().map(|s| parse_severity("severity_min", s)).transpose()?.map(|s| s.as_i16());
    if q.unassigned == Some(true) && q.assignee_id.is_some() {
        return Err(ApiError::validation("unassigned", "unassigned=true cannot be combined with assignee_id"));
    }
    let cats = comma_list(q.category.as_deref());
    let cats = (!cats.is_empty()).then_some(cats);
    let window = if q.range.is_some() || q.from.is_some() || q.to.is_some() {
        Some(time_window(q.range.as_deref(), q.from, q.to, Duration::days(30))?)
    } else {
        None
    };
    let (wfrom, wto) = (window.map(|w| w.0), window.map(|w| w.1));
    let qtext = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let pat = qtext.map(|s| format!("%{}%", like_escape(s)));
    let number: Option<i64> = qtext.and_then(|s| s.strip_prefix("INC-").or_else(|| s.strip_prefix("inc-")).unwrap_or(s).parse().ok());
    let col = sort_column(q.sort.as_deref())?;
    let dir = match q.order.as_deref() {
        None => "DESC",
        Some("desc") => "DESC",
        Some("asc") => "ASC",
        Some(_) => return Err(ApiError::validation("order", "order must be asc or desc")),
    };
    let filter = "($1::text[] IS NULL OR i.status = ANY($1)) AND ($2::smallint IS NULL OR i.severity >= $2)
        AND ($3::uuid IS NULL OR i.system_id = $3) AND ($4::uuid IS NULL OR i.agent_id = $4)
        AND ($5::uuid IS NULL OR i.assignee_id = $5) AND ($6::text[] IS NULL OR i.category = ANY($6))
        AND ($7::text IS NULL OR i.source = $7)
        AND ($8::timestamptz IS NULL OR i.last_event_at >= $8) AND ($9::timestamptz IS NULL OR i.first_event_at < $9)
        AND ($10::text IS NULL OR i.title ILIKE $10 OR i.description ILIKE $10 OR i.host ILIKE $10 OR i.rule_id ILIKE $10
             OR i.number = $11)
        AND ($12::text IS NULL OR i.rule_id = $12)
        AND ($13::bool IS NULL OR (i.assignee_id IS NULL) = $13)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM incidents i WHERE {filter}"))
        .bind(&statuses)
        .bind(sev)
        .bind(q.system_id)
        .bind(q.agent_id)
        .bind(q.assignee_id)
        .bind(&cats)
        .bind(&q.source)
        .bind(wfrom)
        .bind(wto)
        .bind(&pat)
        .bind(number)
        .bind(&q.rule_id)
        .bind(q.unassigned)
        .fetch_one(&st.db)
        .await?;
    let rows =
        sqlx::query(sqlf!("SELECT {SUMMARY_COLUMNS} FROM {FROM} WHERE {filter} ORDER BY {col} {dir}, i.number {dir} LIMIT $14 OFFSET $15"))
            .bind(&statuses)
            .bind(sev)
            .bind(q.system_id)
            .bind(q.agent_id)
            .bind(q.assignee_id)
            .bind(&cats)
            .bind(&q.source)
            .bind(wfrom)
            .bind(wto)
            .bind(&pat)
            .bind(number)
            .bind(&q.rule_id)
            .bind(q.unassigned)
            .bind(p.limit())
            .bind(p.offset())
            .fetch_all(&st.db)
            .await?;
    let items = rows.iter().map(summary_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

#[derive(Deserialize)]
struct StatsQuery {
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    system_id: Option<Uuid>,
}

fn duration_stats(v: &mut [f64]) -> Value {
    if v.is_empty() {
        return json!({ "avg": null, "median": null, "samples": 0 });
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let avg = v.iter().sum::<f64>() / v.len() as f64;
    let median = if v.len() % 2 == 1 { v[v.len() / 2] } else { (v[v.len() / 2 - 1] + v[v.len() / 2]) / 2.0 };
    json!({ "avg": avg.round(), "median": median.round(), "samples": v.len() })
}

/// Counts by status/severity/category/system plus MTTA (created → first
/// acknowledgement by a person: a status change or assignment) and MTTR
/// (created → resolved_at), in seconds, over incidents created in the window.
async fn stats(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Query(q): Query<StatsQuery>,
) -> ApiResult<impl IntoResponse> {
    let (from, to) = time_window(q.range.as_deref(), q.from, q.to, Duration::days(30))?;
    let rows = sqlx::query(
        "SELECT i.status, i.severity, i.category, i.system_id, s.name AS system_name, i.created_at, i.resolved_at,
            (SELECT min(t.ts) FROM incident_timeline t WHERE t.incident_id = i.id AND t.actor_type IN ('user', 'api_token')
               AND t.kind IN ('status_change', 'assignment')) AS acked_at
         FROM incidents i JOIN systems s ON s.id = i.system_id
         WHERE i.created_at >= $1 AND i.created_at < $2 AND ($3::uuid IS NULL OR i.system_id = $3)",
    )
    .bind(from)
    .bind(to)
    .bind(q.system_id)
    .fetch_all(&st.db)
    .await?;
    let mut by_status: BTreeMap<String, i64> = STATUSES.iter().map(|s| (s.to_string(), 0)).collect();
    let mut by_sev: BTreeMap<String, i64> = ["info", "low", "medium", "high", "critical"].iter().map(|s| (s.to_string(), 0)).collect();
    let mut by_cat: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_sys: BTreeMap<Uuid, (String, i64)> = BTreeMap::new();
    let (mut tta, mut ttr) = (Vec::new(), Vec::new());
    for r in &rows {
        *by_status.entry(r.try_get("status")?).or_default() += 1;
        *by_sev.entry(severity_str(r.try_get("severity")?).to_string()).or_default() += 1;
        let cat: String = r.try_get("category")?;
        *by_cat.entry(if cat.is_empty() { "uncategorized".into() } else { cat }).or_default() += 1;
        let e = by_sys.entry(r.try_get("system_id")?).or_insert_with(|| (String::new(), 0));
        e.0 = r.try_get("system_name")?;
        e.1 += 1;
        let created: DateTime<Utc> = r.try_get("created_at")?;
        if let Some(a) = r.try_get::<Option<DateTime<Utc>>, _>("acked_at")? {
            tta.push((a - created).num_milliseconds().max(0) as f64 / 1000.0);
        }
        if let Some(x) = r.try_get::<Option<DateTime<Utc>>, _>("resolved_at")? {
            ttr.push((x - created).num_milliseconds().max(0) as f64 / 1000.0);
        }
    }
    let open_now: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incidents WHERE status IN ('open', 'investigating', 'contained') AND ($1::uuid IS NULL OR system_id = $1)",
    )
    .bind(q.system_id)
    .fetch_one(&st.db)
    .await?;
    let mut systems: Vec<Value> =
        by_sys.into_iter().map(|(id, (name, n))| json!({ "system_id": id, "system_name": name, "count": n })).collect();
    systems.sort_by(|a, b| b["count"].as_i64().cmp(&a["count"].as_i64()));
    Ok(axum::Json(json!({
        "from": from, "to": to,
        "total": rows.len(),
        "open_now": open_now,
        "by_status": by_status,
        "by_severity": by_sev,
        "by_category": by_cat,
        "by_system": systems,
        "mtta_secs": duration_stats(&mut tta),
        "mttr_secs": duration_stats(&mut ttr),
    })))
}

// ---------------------------------------------------------------------------
// detail / create
// ---------------------------------------------------------------------------

/// Full incident document (`GET /incidents/{id}`).
pub async fn fetch_detail(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!(
        "SELECT {SUMMARY_COLUMNS}, i.description, i.group_key, i.potential_impact, i.recommended_response, i.ai_summary, i.resolution
         FROM {FROM} WHERE i.id = $1"
    ))
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| ApiError::not_found("incident"))?;
    let mut j = summary_json(&r)?;
    for k in ["description", "group_key", "potential_impact", "recommended_response", "ai_summary", "resolution"] {
        j[k] = json!(r.try_get::<String, _>(k)?);
    }
    let rule_id: Option<String> = r.try_get("rule_id")?;
    j["rule"] = match &rule_id {
        Some(rid) => match sqlx::query("SELECT id, name, severity, category, source, enabled, mitre FROM detection_rules WHERE id = $1")
            .bind(rid)
            .fetch_optional(&st.db)
            .await?
        {
            Some(x) => json!({
                "id": x.try_get::<String, _>("id")?, "name": x.try_get::<String, _>("name")?,
                "severity": severity_str(x.try_get("severity")?), "category": x.try_get::<String, _>("category")?,
                "source": x.try_get::<String, _>("source")?, "enabled": x.try_get::<bool, _>("enabled")?,
                "mitre": x.try_get::<Vec<String>, _>("mitre")?,
            }),
            None => json!({ "id": rid, "name": null }),
        },
        None => Value::Null,
    };
    let a = sqlx::query(
        "SELECT id, task, status, verdict, severity, confidence, provider_name, model, result, created_at FROM ai_analyses
         WHERE incident_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    j["latest_analysis"] = match a {
        Some(a) => {
            let result: Value = a.try_get("result")?;
            json!({
                "id": a.try_get::<Uuid, _>("id")?, "task": a.try_get::<String, _>("task")?, "status": a.try_get::<String, _>("status")?,
                "verdict": a.try_get::<Option<String>, _>("verdict")?,
                "severity": a.try_get::<Option<i16>, _>("severity")?.map(severity_str),
                "confidence": a.try_get::<Option<f32>, _>("confidence")?,
                "provider_name": a.try_get::<String, _>("provider_name")?, "model": a.try_get::<String, _>("model")?,
                "summary": result.get("summary").cloned().unwrap_or(Value::Null),
                "created_at": a.try_get::<DateTime<Utc>, _>("created_at")?,
            })
        }
        None => Value::Null,
    };
    let c = sqlx::query(
        "SELECT (SELECT count(*) FROM incident_events WHERE incident_id = $1) AS events_linked,
                (SELECT count(*) FROM detections WHERE incident_id = $1) AS detections,
                (SELECT count(*) FROM incident_timeline WHERE incident_id = $1 AND kind = 'comment') AS comments,
                (SELECT count(*) FROM ai_analyses WHERE incident_id = $1) AS analyses,
                (SELECT count(*) FROM remediation_actions WHERE incident_id = $1) AS remediations,
                (SELECT count(*) FROM remediation_actions WHERE incident_id = $1 AND status IN ('proposed', 'approved')) AS remediations_open",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    let mut counters = serde_json::Map::new();
    for k in ["events_linked", "detections", "comments", "analyses", "remediations", "remediations_open"] {
        counters.insert(k.into(), json!(c.try_get::<i64, _>(k)?));
    }
    j["counters"] = Value::Object(counters);
    Ok(j)
}

async fn get_one(_a: Authorized<perm::IncidentsRead>, State(st): State<AppState>, Path(key): Path<String>) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let id = resolve(&mut conn, &key).await?;
    drop(conn);
    Ok(axum::Json(fetch_detail(&st, id).await?))
}

fn check_tags(tags: &[String]) -> ApiResult<Vec<String>> {
    if tags.len() > 50 {
        return Err(ApiError::validation("tags", "at most 50 tags"));
    }
    let mut out = Vec::new();
    for t in tags {
        let t = bounded("tags", t, 64)?;
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    title: String,
    #[serde(default)]
    description: String,
    severity: String,
    system_id: Uuid,
    agent_id: Option<Uuid>,
    #[serde(default)]
    category: String,
    #[serde(default)]
    event_ids: Vec<Uuid>,
    #[serde(default)]
    tags: Vec<String>,
}

async fn create(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Json(b): Json<CreateBody>,
) -> ApiResult<impl IntoResponse> {
    let title = bounded("title", &b.title, 500)?;
    if title.is_empty() {
        return Err(ApiError::validation("title", "title must not be empty"));
    }
    let description = bounded("description", &b.description, 20_000)?;
    let category = bounded("category", &b.category, 100)?;
    let severity = parse_severity("severity", &b.severity)?;
    let tags = check_tags(&b.tags)?;
    if b.event_ids.len() > 1000 {
        return Err(ApiError::validation("event_ids", "at most 1000 events"));
    }
    let mut tx = st.db.begin().await?;
    let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(b.system_id).fetch_one(&mut *tx).await?;
    if !ok {
        return Err(ApiError::validation("system_id", "system does not exist"));
    }
    let mut host = String::new();
    if let Some(a) = b.agent_id {
        let r = sqlx::query("SELECT system_id, hostname, name FROM agents WHERE id = $1").bind(a).fetch_optional(&mut *tx).await?;
        let r = r.ok_or_else(|| ApiError::validation("agent_id", "agent does not exist"))?;
        if r.try_get::<Uuid, _>("system_id")? != b.system_id {
            return Err(ApiError::validation("agent_id", "the agent belongs to another system"));
        }
        host = r.try_get("hostname")?;
        if host.is_empty() {
            host = r.try_get("name")?;
        }
    }
    let now = Utc::now();
    let retention = st.settings.get_i64("retention.events_days").max(1) + 1;
    let found = fetch_events(&mut tx, &b.event_ids, now - Duration::days(retention), now + Duration::days(1)).await?;
    let missing: Vec<String> = b.event_ids.iter().filter(|i| !found.contains_key(i)).map(|i| i.to_string()).collect();
    if !missing.is_empty() {
        return Err(ApiError::validation("event_ids", format!("unknown events: {}", missing.join(", "))));
    }
    let snaps: Vec<(Uuid, DateTime<Utc>, Value)> =
        b.event_ids.iter().filter_map(|i| found.get(i).map(|(ts, v)| (*i, *ts, v.clone()))).collect();
    let first = snaps.iter().map(|s| s.1).min().unwrap_or(now);
    let last = snaps.iter().map(|s| s.1).max().unwrap_or(now);
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO incidents (id, title, description, severity, confidence, category, system_id, agent_id, host, source, group_key,
            tags, first_event_at, last_event_at)
         VALUES ($1, $2, $3, $4, 1.0, $5, $6, $7, $8, 'manual', $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(&title)
    .bind(&description)
    .bind(severity.as_i16())
    .bind(&category)
    .bind(b.system_id)
    .bind(b.agent_id)
    .bind(&host)
    .bind(format!("manual:{id}"))
    .bind(&tags)
    .bind(first)
    .bind(last)
    .execute(&mut *tx)
    .await?;
    let cap = st.settings.get_i64("pipeline.incident_max_linked_events").max(1);
    let (n, _, _) = link_events(&mut tx, id, &snaps, cap).await?;
    sqlx::query("UPDATE incidents SET event_count = $2 WHERE id = $1").bind(id).bind(n as i32).execute(&mut *tx).await?;
    let actor = Actor::from_auth(&auth);
    timeline::append(
        &mut tx,
        id,
        "created",
        &actor,
        &format!("Incident created manually by {}", auth.username),
        json!({ "source": "manual", "severity": severity.as_str(), "event_count": n }),
    )
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("incident.create").target("incident", id).details(json!({ "title": title,
        "severity": severity.as_str(), "system_id": b.system_id, "agent_id": b.agent_id, "events": n })),
    )
    .await?;
    outbox::enqueue(&mut tx, Trigger::IncidentCreated, id, json!({})).await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::IncidentCreated { incident_id: id });
    Ok((StatusCode::CREATED, axum::Json(fetch_detail(&st, id).await?)))
}

// ---------------------------------------------------------------------------
// PATCH
// ---------------------------------------------------------------------------

/// Changes of `PATCH /incidents/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentPatch {
    pub status: Option<String>,
    pub severity: Option<String>,
    #[serde(default, deserialize_with = "double")]
    pub assignee_id: Option<Option<Uuid>>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    pub resolution: Option<String>,
    pub category: Option<String>,
}

/// Apply a patch: one timeline entry and one audit record per changed field,
/// `resolved_at` / `closed_at` maintained. Returns the bus events to publish
/// (after the caller committed `tx`).
pub async fn apply_patch(
    tx: &mut PgConnection,
    st: &AppState,
    auth: &AuthContext,
    id: Uuid,
    p: &IncidentPatch,
    extra: &Value,
) -> ApiResult<Vec<DomainEvent>> {
    let cur = sqlx::query(
        "SELECT status, severity, assignee_id, title, description, tags, resolution, category, group_key FROM incidents WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("incident"))?;
    // a merged incident is terminal: its status and the resolution that
    // points at the target cannot change
    let status_change = p.status.as_ref().is_some_and(|s| cur.try_get::<String, _>("status").is_ok_and(|o| *s != o));
    let resolution_change = p.resolution.as_ref().is_some_and(|r| cur.try_get::<String, _>("resolution").is_ok_and(|o| r.trim() != o));
    if (status_change || resolution_change)
        && let Some((into, into_ref)) = merged_into(tx, id).await?
    {
        return Err(merged_conflict(into, &into_ref, "its status and resolution cannot change"));
    }
    let actor = Actor::from_auth(auth);
    let mut bus = Vec::new();
    let audit_details = |mut d: Value| {
        if let (Some(o), Some(e)) = (d.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        d
    };

    if let Some(s) = &p.status {
        if !STATUSES.contains(&s.as_str()) {
            return Err(ApiError::validation("status", format!("status must be one of {}", STATUSES.join(", "))));
        }
        let old: String = cur.try_get("status")?;
        if *s != old {
            let to_live = LIVE.contains(&s.as_str());
            if to_live && !LIVE.contains(&old.as_str()) {
                let key: String = cur.try_get("group_key")?;
                let other: Option<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM incidents WHERE group_key = $1 AND id <> $2 AND status IN ('open', 'investigating', 'contained')",
                )
                .bind(&key)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(o) = other {
                    return Err(ApiError::conflict(
                        "live_incident_exists",
                        "another live incident already tracks the same detections; merge instead",
                    )
                    .with_details(json!({ "incident_id": o })));
                }
            }
            sqlx::query(
                "UPDATE incidents SET status = $2,
                    resolved_at = CASE WHEN $2 IN ('open', 'investigating', 'contained') THEN NULL ELSE COALESCE(resolved_at, now()) END,
                    closed_at = CASE WHEN $2 = 'closed' THEN COALESCE(closed_at, now()) ELSE NULL END,
                    updated_at = now() WHERE id = $1",
            )
            .bind(id)
            .bind(s)
            .execute(&mut *tx)
            .await?;
            timeline::append(
                tx,
                id,
                "status_change",
                &actor,
                &format!("Status changed from {old} to {s}"),
                json!({ "from": old, "to": s }),
            )
            .await?;
            audit::append(
                tx,
                &auth.audit("incident.status_change").target("incident", id).details(audit_details(json!({ "from": old, "to": s }))),
            )
            .await?;
            outbox::enqueue(tx, Trigger::IncidentStatusChanged, id, json!({})).await?;
            bus.push(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::StatusChanged });
        }
    }
    if let Some(s) = &p.severity {
        let new = parse_severity("severity", s)?;
        let old = Severity::from_i16(cur.try_get("severity")?);
        if new != old {
            sqlx::query("UPDATE incidents SET severity = $2, updated_at = now() WHERE id = $1")
                .bind(id)
                .bind(new.as_i16())
                .execute(&mut *tx)
                .await?;
            timeline::append(
                tx,
                id,
                "severity_change",
                &actor,
                &format!("Severity changed from {} to {}", old.as_str(), new.as_str()),
                json!({ "from": old.as_str(), "to": new.as_str(), "reason": "manual" }),
            )
            .await?;
            audit::append(
                tx,
                &auth
                    .audit("incident.severity_change")
                    .target("incident", id)
                    .details(audit_details(json!({ "from": old.as_str(), "to": new.as_str() }))),
            )
            .await?;
            let change = if new > old { IncidentChange::Escalated } else { IncidentChange::Edited };
            if new > old {
                outbox::enqueue(tx, Trigger::IncidentEscalated, id, json!({})).await?;
            }
            bus.push(DomainEvent::IncidentUpdated { incident_id: id, change });
        }
    }
    if let Some(a) = &p.assignee_id {
        let old: Option<Uuid> = cur.try_get("assignee_id")?;
        if *a != old {
            let name: Option<String> = match a {
                Some(u) => {
                    // the same users GET /users/assignable lists
                    let n: Option<String> =
                        sqlx::query_scalar("SELECT username FROM users WHERE id = $1 AND NOT disabled AND role = ANY($2)")
                            .bind(u)
                            .bind(super::users::assignable_roles())
                            .fetch_optional(&mut *tx)
                            .await?;
                    Some(n.ok_or_else(|| {
                        ApiError::validation(
                            "assignee_id",
                            "user does not exist, is disabled or has a role that cannot be assigned incidents",
                        )
                    })?)
                }
                None => None,
            };
            sqlx::query("UPDATE incidents SET assignee_id = $2, updated_at = now() WHERE id = $1")
                .bind(id)
                .bind(a)
                .execute(&mut *tx)
                .await?;
            let summary = match &name {
                Some(n) => format!("Assigned to {n}"),
                None => "Unassigned".to_string(),
            };
            timeline::append(tx, id, "assignment", &actor, &summary, json!({ "from": old, "to": a, "assignee_name": name })).await?;
            audit::append(
                tx,
                &auth.audit("incident.assign").target("incident", id).details(audit_details(json!({ "from": old, "to": a }))),
            )
            .await?;
            bus.push(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Assigned });
        }
    }
    let mut edited = false;
    let text_fields: [(&str, Option<&String>, usize); 4] = [
        ("title", p.title.as_ref(), 500),
        ("description", p.description.as_ref(), 20_000),
        ("resolution", p.resolution.as_ref(), 20_000),
        ("category", p.category.as_ref(), 100),
    ];
    for (field, val, max) in text_fields {
        let Some(v) = val else { continue };
        let v = bounded(field, v, max)?;
        if field == "title" && v.is_empty() {
            return Err(ApiError::validation("title", "title must not be empty"));
        }
        let old: String = cur.try_get(field)?;
        if v == old {
            continue;
        }
        sqlx::query(sqlf!("UPDATE incidents SET {field} = $2, updated_at = now() WHERE id = $1"))
            .bind(id)
            .bind(&v)
            .execute(&mut *tx)
            .await?;
        let (from, to) = if field == "title" || field == "category" {
            (json!(old), json!(v))
        } else {
            (json!(old.chars().count()), json!(v.chars().count()))
        };
        timeline::append(tx, id, "field_change", &actor, &format!("{field} changed"),
            json!({ "field": field, "from": if field == "title" || field == "category" { from.clone() } else { json!(old) }, "to": json!(v) })).await?;
        audit::append(
            tx,
            &auth.audit("incident.update").target("incident", id).details(audit_details(json!({ "field": field, "from": from, "to": to }))),
        )
        .await?;
        edited = true;
    }
    if let Some(t) = &p.tags {
        let t = check_tags(t)?;
        let old: Vec<String> = cur.try_get("tags")?;
        if t != old {
            sqlx::query("UPDATE incidents SET tags = $2, updated_at = now() WHERE id = $1").bind(id).bind(&t).execute(&mut *tx).await?;
            timeline::append(tx, id, "field_change", &actor, "tags changed", json!({ "field": "tags", "from": old, "to": t })).await?;
            audit::append(
                tx,
                &auth
                    .audit("incident.update")
                    .target("incident", id)
                    .details(audit_details(json!({ "field": "tags", "from": old, "to": t }))),
            )
            .await?;
            edited = true;
        }
    }
    if edited {
        bus.push(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Edited });
    }
    if bus.is_empty() {
        // nothing changed: mark the request audited so no generic record is written
        auth.mark_audited();
    }
    let _ = st;
    Ok(bus)
}

async fn update(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(p): Json<IncidentPatch>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let id = resolve(&mut tx, &key).await?;
    let bus = apply_patch(&mut tx, &st, &auth, id, &p, &json!({})).await?;
    tx.commit().await?;
    for e in bus {
        st.bus.publish(e);
    }
    Ok(axum::Json(fetch_detail(&st, id).await?))
}

/// The `mark_false_positive` remediation: status `false_positive` plus a
/// recorded `false_positive` decision.
pub async fn mark_false_positive(
    st: &AppState,
    auth: &AuthContext,
    id: Uuid,
    note: &str,
    remediation_id: Option<Uuid>,
) -> ApiResult<Value> {
    let note = bounded("note", note, 4000)?;
    let extra = json!({ "remediation_id": remediation_id });
    let mut tx = st.db.begin().await?;
    let p = IncidentPatch { status: Some("false_positive".into()), ..Default::default() };
    let mut bus = apply_patch(&mut tx, st, auth, id, &p, &extra).await?;
    timeline::append(
        &mut tx,
        id,
        "decision",
        &Actor::from_auth(auth),
        "Decision: false_positive",
        json!({ "decision": "false_positive", "note": note, "remediation_id": remediation_id }),
    )
    .await?;
    audit::append(
        &mut tx,
        &auth
            .audit("incident.decision")
            .target("incident", id)
            .details(json!({ "decision": "false_positive", "note": note, "remediation_id": remediation_id })),
    )
    .await?;
    tx.commit().await?;
    bus.push(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Edited });
    for e in bus {
        st.bus.publish(e);
    }
    Ok(json!({ "incident_id": id, "status": "false_positive" }))
}

// ---------------------------------------------------------------------------
// sub-resources
// ---------------------------------------------------------------------------

async fn events(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let id = resolve(&mut conn, &key).await?;
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM incident_events WHERE incident_id = $1").bind(id).fetch_one(&mut *conn).await?;
    let rows = sqlx::query(
        "SELECT event_id, event_ts, snapshot, added_at FROM incident_events WHERE incident_id = $1
         ORDER BY event_ts, event_id LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&mut *conn)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        let snap: Value = r.try_get("snapshot")?;
        let g = |k: &str| snap.get(k).cloned().unwrap_or(Value::Null);
        items.push(json!({
            "id": r.try_get::<Uuid, _>("event_id")?,
            "ts": r.try_get::<DateTime<Utc>, _>("event_ts")?,
            "added_at": r.try_get::<DateTime<Utc>, _>("added_at")?,
            "agent_id": g("agent_id"), "system_id": g("system_id"), "os": g("os"), "host": g("host"), "module": g("module"),
            "category": g("category"), "action": g("action"), "outcome": g("outcome"), "severity": g("severity"),
            "message": g("message"),
            "data": snap,
        }));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

const DET_COLUMNS: &str = "d.id, d.ts, d.rule_id, d.rule_name, d.source, d.severity, d.confidence, d.system_id, s.name AS system_name,
    d.agent_id, a.name AS agent_name, a.kind AS agent_kind, d.host, d.group_key, d.title, d.summary, d.event_ids, d.context, d.incident_id,
    i.number AS incident_number, d.suppressed, d.suppression_id";
const DET_FROM: &str = "detections d LEFT JOIN systems s ON s.id = d.system_id LEFT JOIN agents a ON a.id = d.agent_id
    LEFT JOIN incidents i ON i.id = d.incident_id";

fn detection_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let number: Option<i64> = r.try_get("incident_number")?;
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "ts": r.try_get::<DateTime<Utc>, _>("ts")?,
        "rule_id": r.try_get::<String, _>("rule_id")?,
        "rule_name": r.try_get::<String, _>("rule_name")?,
        "source": r.try_get::<String, _>("source")?,
        "severity": severity_str(r.try_get("severity")?),
        "confidence": r.try_get::<f32, _>("confidence")?,
        "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<Option<String>, _>("system_name")?,
        "agent_id": r.try_get::<Option<Uuid>, _>("agent_id")?,
        "agent_name": r.try_get::<Option<String>, _>("agent_name")?,
        "agent_kind": r.try_get::<Option<String>, _>("agent_kind")?,
        "host": r.try_get::<String, _>("host")?,
        "group_key": r.try_get::<String, _>("group_key")?,
        "title": r.try_get::<String, _>("title")?,
        "summary": r.try_get::<String, _>("summary")?,
        "event_ids": r.try_get::<Vec<Uuid>, _>("event_ids")?,
        "context": r.try_get::<Value, _>("context")?,
        "incident_id": r.try_get::<Option<Uuid>, _>("incident_id")?,
        "incident_ref": number.map(incident_ref),
        "suppressed": r.try_get::<bool, _>("suppressed")?,
        "suppression_id": r.try_get::<Option<Uuid>, _>("suppression_id")?,
    }))
}

#[derive(Deserialize, Default)]
struct DetQuery {
    rule_id: Option<String>,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    incident_id: Option<Uuid>,
    suppressed: Option<bool>,
    source: Option<String>,
    severity_min: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

async fn detection_page(st: &AppState, q: &DetQuery, p: &PageParams) -> ApiResult<Paginated<Value>> {
    let sev = q.severity_min.as_deref().map(|s| parse_severity("severity_min", s)).transpose()?.map(|s| s.as_i16());
    let window = if q.range.is_some() || q.from.is_some() || q.to.is_some() {
        Some(time_window(q.range.as_deref(), q.from, q.to, Duration::hours(24))?)
    } else {
        None
    };
    let filter = "($1::text IS NULL OR d.rule_id = $1) AND ($2::uuid IS NULL OR d.system_id = $2) AND ($3::uuid IS NULL OR d.agent_id = $3)
        AND ($4::uuid IS NULL OR d.incident_id = $4) AND ($5::bool IS NULL OR d.suppressed = $5) AND ($6::text IS NULL OR d.source = $6)
        AND ($7::smallint IS NULL OR d.severity >= $7) AND ($8::timestamptz IS NULL OR d.ts >= $8) AND ($9::timestamptz IS NULL OR d.ts < $9)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM detections d WHERE {filter}"))
        .bind(&q.rule_id)
        .bind(q.system_id)
        .bind(q.agent_id)
        .bind(q.incident_id)
        .bind(q.suppressed)
        .bind(&q.source)
        .bind(sev)
        .bind(window.map(|w| w.0))
        .bind(window.map(|w| w.1))
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("SELECT {DET_COLUMNS} FROM {DET_FROM} WHERE {filter} ORDER BY d.ts DESC, d.id LIMIT $10 OFFSET $11"))
        .bind(&q.rule_id)
        .bind(q.system_id)
        .bind(q.agent_id)
        .bind(q.incident_id)
        .bind(q.suppressed)
        .bind(&q.source)
        .bind(sev)
        .bind(window.map(|w| w.0))
        .bind(window.map(|w| w.1))
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(detection_json).collect::<Result<Vec<_>, _>>()?;
    Ok(Paginated::new(items, total, p))
}

async fn detections(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Query(q): Query<DetQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(detection_page(&st, &q, &p).await?))
}

async fn incident_detections(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let id = resolve(&mut conn, &key).await?;
    drop(conn);
    let q = DetQuery { incident_id: Some(id), ..Default::default() };
    Ok(axum::Json(detection_page(&st, &q, &p).await?))
}

#[derive(Deserialize)]
struct TimelineQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    kind: Option<String>,
}

/// Full history, oldest first (default limit 1000, max 5000).
async fn timeline_list(
    _a: Authorized<perm::IncidentsRead>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Query(q): Query<TimelineQuery>,
) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let id = resolve(&mut conn, &key).await?;
    let limit = q.limit.unwrap_or(1000).clamp(1, 5000);
    let offset = q.offset.unwrap_or(0).max(0);
    let kinds = comma_list(q.kind.as_deref());
    let kinds = (!kinds.is_empty()).then_some(kinds);
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM incident_timeline WHERE incident_id = $1 AND ($2::text[] IS NULL OR kind = ANY($2))")
            .bind(id)
            .bind(&kinds)
            .fetch_one(&mut *conn)
            .await?;
    let rows = sqlx::query(
        "SELECT id, ts, kind, actor_type, actor_id, actor_name, summary, data FROM incident_timeline
         WHERE incident_id = $1 AND ($2::text[] IS NULL OR kind = ANY($2)) ORDER BY ts, id LIMIT $3 OFFSET $4",
    )
    .bind(id)
    .bind(&kinds)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        items.push(json!({
            "id": r.try_get::<i64, _>("id")?,
            "ts": r.try_get::<DateTime<Utc>, _>("ts")?,
            "kind": r.try_get::<String, _>("kind")?,
            "actor_type": r.try_get::<String, _>("actor_type")?,
            "actor_id": r.try_get::<Option<String>, _>("actor_id")?,
            "actor_name": r.try_get::<String, _>("actor_name")?,
            "summary": r.try_get::<String, _>("summary")?,
            "data": r.try_get::<Value, _>("data")?,
        }));
    }
    Ok(axum::Json(json!({ "items": items, "total": total, "limit": limit, "offset": offset })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommentBody {
    text: String,
}

async fn comment(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<CommentBody>,
) -> ApiResult<impl IntoResponse> {
    let text = bounded("text", &b.text, 20_000)?;
    if text.is_empty() {
        return Err(ApiError::validation("text", "text must not be empty"));
    }
    let mut tx = st.db.begin().await?;
    let id = resolve(&mut tx, &key).await?;
    let actor = Actor::from_auth(&auth);
    let summary: String = text.chars().take(200).collect();
    let entry = timeline::append(&mut tx, id, "comment", &actor, &summary, json!({ "text": text })).await?;
    sqlx::query("UPDATE incidents SET updated_at = now() WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &auth.audit("incident.comment").target("incident", id).details(json!({ "timeline_id": entry, "length": text.chars().count() })),
    )
    .await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Commented });
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "id": entry, "incident_id": id, "kind": "comment", "actor_name": auth.username,
        "data": { "text": text } })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    decision: String,
    #[serde(default)]
    note: String,
}

async fn decision(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<DecisionBody>,
) -> ApiResult<impl IntoResponse> {
    if !DECISIONS.contains(&b.decision.as_str()) {
        return Err(ApiError::validation("decision", format!("decision must be one of {}", DECISIONS.join(", "))));
    }
    let note = bounded("note", &b.note, 20_000)?;
    let mut tx = st.db.begin().await?;
    let id = resolve(&mut tx, &key).await?;
    let actor = Actor::from_auth(&auth);
    let entry = timeline::append(
        &mut tx,
        id,
        "decision",
        &actor,
        &format!("Decision: {}", b.decision),
        json!({ "decision": b.decision, "note": note }),
    )
    .await?;
    sqlx::query("UPDATE incidents SET updated_at = now() WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit::append(
        &mut tx,
        &auth.audit("incident.decision").target("incident", id).details(json!({ "decision": b.decision, "note": note })),
    )
    .await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::IncidentUpdated { incident_id: id, change: IncidentChange::Edited });
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "id": entry, "incident_id": id, "kind": "decision", "actor_name": auth.username,
        "data": { "decision": b.decision, "note": note } })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MergeBody {
    into_id: String,
}

/// Merge this incident into `into_id`: detections and event snapshots move,
/// counters/time range/MITRE/tags are combined, severity becomes the higher
/// one; this incident is closed with a resolution pointing at the target.
async fn merge(
    auth: Authorized<perm::IncidentsWrite>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<MergeBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let src = resolve(&mut tx, &key).await?;
    let dst = match resolve(&mut tx, &b.into_id).await {
        Ok(d) => d,
        Err(e) if e.status == StatusCode::NOT_FOUND => return Err(ApiError::validation("into_id", "target incident does not exist")),
        Err(e) => return Err(e),
    };
    if src == dst {
        return Err(ApiError::validation("into_id", "an incident cannot be merged into itself"));
    }
    // lock both rows in a stable order
    let (a, b2) = if src < dst { (src, dst) } else { (dst, src) };
    let rows = sqlx::query(
        "SELECT id, number, status, severity, detection_count, event_count, first_event_at, last_event_at, mitre, tags
         FROM incidents WHERE id = $1 OR id = $2 ORDER BY id FOR UPDATE",
    )
    .bind(a)
    .bind(b2)
    .fetch_all(&mut *tx)
    .await?;
    let get = |id: Uuid| rows.iter().find(|r| r.try_get::<Uuid, _>("id").ok() == Some(id)).ok_or_else(|| ApiError::not_found("incident"));
    let (s, d) = (get(src)?, get(dst)?);
    let src_status: String = s.try_get("status")?;
    if let Some((into, into_ref)) = merged_into(&mut tx, src).await? {
        return Err(ApiError::conflict("already_merged", format!("this incident has already been merged into {into_ref}"))
            .with_details(json!({ "into_id": into, "into_ref": into_ref })));
    }
    if let Some((into, into_ref)) = merged_into(&mut tx, dst).await? {
        return Err(ApiError::conflict(
            "incident_merged",
            format!("the target incident was merged into {into_ref} and is final; merge into {into_ref} instead"),
        )
        .with_details(json!({ "into_id": into, "into_ref": into_ref })));
    }
    let src_ref = incident_ref(s.try_get("number")?);
    let dst_ref = incident_ref(d.try_get("number")?);
    let old_sev = Severity::from_i16(d.try_get("severity")?);
    let new_sev = old_sev.max(Severity::from_i16(s.try_get("severity")?));
    let moved_dets = sqlx::query("UPDATE detections SET incident_id = $2 WHERE incident_id = $1")
        .bind(src)
        .bind(dst)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let cap = st.settings.get_i64("pipeline.incident_max_linked_events").max(1);
    let moved_events = sqlx::query(
        "INSERT INTO incident_events (incident_id, event_id, event_ts, snapshot, added_at)
         SELECT $2, e.event_id, e.event_ts, e.snapshot, now() FROM incident_events e
         WHERE e.incident_id = $1 AND NOT EXISTS (SELECT 1 FROM incident_events x WHERE x.incident_id = $2 AND x.event_id = e.event_id)
         ORDER BY e.event_ts LIMIT GREATEST($3 - (SELECT count(*) FROM incident_events WHERE incident_id = $2), 0)
         ON CONFLICT DO NOTHING",
    )
    .bind(src)
    .bind(dst)
    .bind(cap)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE incidents d SET severity = $3, detection_count = d.detection_count + s.detection_count, event_count = d.event_count + s.event_count,
            first_event_at = LEAST(d.first_event_at, s.first_event_at), last_event_at = GREATEST(d.last_event_at, s.last_event_at),
            mitre = ARRAY(SELECT DISTINCT x FROM unnest(d.mitre || s.mitre) AS x ORDER BY 1),
            tags = ARRAY(SELECT DISTINCT x FROM unnest(d.tags || s.tags) AS x ORDER BY 1), updated_at = now()
         FROM incidents s WHERE d.id = $2 AND s.id = $1",
    )
    .bind(src)
    .bind(dst)
    .bind(new_sev.as_i16())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE incidents SET status = 'closed', resolved_at = COALESCE(resolved_at, now()), closed_at = COALESCE(closed_at, now()),
            resolution = $2, updated_at = now() WHERE id = $1",
    )
    .bind(src)
    .bind(format!("Merged into {dst_ref}"))
    .execute(&mut *tx)
    .await?;
    let actor = Actor::from_auth(&auth);
    timeline::append(
        &mut tx,
        src,
        "merged",
        &actor,
        &format!("Merged into {dst_ref}"),
        json!({ "into_id": dst, "into_ref": dst_ref, "from_status": src_status }),
    )
    .await?;
    timeline::append(
        &mut tx,
        dst,
        "merged",
        &actor,
        &format!("{src_ref} merged into this incident"),
        json!({ "from_id": src, "from_ref": src_ref, "detections_moved": moved_dets, "events_linked": moved_events }),
    )
    .await?;
    if new_sev > old_sev {
        timeline::append(
            &mut tx,
            dst,
            "severity_change",
            &actor,
            &format!("Severity changed from {} to {} by merge", old_sev.as_str(), new_sev.as_str()),
            json!({ "from": old_sev.as_str(), "to": new_sev.as_str(), "reason": "merge" }),
        )
        .await?;
    }
    audit::append(
        &mut tx,
        &auth.audit("incident.merge").target("incident", src).details(json!({ "into_id": dst, "into_ref": dst_ref,
        "detections_moved": moved_dets, "events_linked": moved_events })),
    )
    .await?;
    outbox::enqueue(&mut tx, Trigger::IncidentStatusChanged, src, json!({})).await?;
    if new_sev > old_sev {
        outbox::enqueue(&mut tx, Trigger::IncidentEscalated, dst, json!({})).await?;
    }
    tx.commit().await?;
    st.bus.publish(DomainEvent::IncidentUpdated { incident_id: src, change: IncidentChange::StatusChanged });
    st.bus.publish(DomainEvent::IncidentUpdated { incident_id: dst, change: IncidentChange::Edited });
    if new_sev > old_sev {
        st.bus.publish(DomainEvent::IncidentUpdated { incident_id: dst, change: IncidentChange::Escalated });
    }
    Ok(axum::Json(fetch_detail(&st, dst).await?))
}

async fn remediations(
    _a: Authorized<perm::RemediationRead>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let id = resolve(&mut conn, &key).await?;
    drop(conn);
    Ok(axum::Json(super::remediation::list_rows(&st, None, Some(id), None, None, &p).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    action_type: String,
    agent_id: Option<Uuid>,
    #[serde(default = "empty_object")]
    params: Value,
    #[serde(default)]
    rationale: String,
}

fn empty_object() -> Value {
    json!({})
}

async fn propose(
    auth: Authorized<perm::RemediationPropose>,
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<ProposeBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let incident_id = resolve(&mut tx, &key).await?;
    let input = ProposalInput {
        incident_id: Some(incident_id),
        action_type: b.action_type,
        agent_id: b.agent_id,
        params: b.params,
        rationale: b.rationale,
        proposed_by_type: "user",
        proposed_by: Some(auth.user_id.to_string()),
    };
    let id = rem::propose(&mut tx, &st.settings, &input, &Actor::from_auth(&auth)).await?;
    let status: String = sqlx::query_scalar("SELECT status FROM remediation_actions WHERE id = $1").bind(id).fetch_one(&mut *tx).await?;
    audit::append(
        &mut tx,
        &auth.audit("remediation.propose").target("remediation", id).details(json!({ "incident_id": incident_id,
        "action_type": input.action_type, "agent_id": input.agent_id, "status": status })),
    )
    .await?;
    outbox::enqueue(&mut tx, Trigger::RemediationPending, id, json!({})).await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::RemediationProposed { remediation_id: id, incident_id: Some(incident_id) });
    if status == "blocked_by_policy" {
        st.bus.publish(DomainEvent::RemediationDecided { remediation_id: id });
    }
    Ok((StatusCode::CREATED, axum::Json(rem::fetch(&st, id).await?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_and_helpers() {
        assert_eq!(incident_ref(42), "INC-000042");
        assert_eq!(statuses_filter(Some("live")).unwrap().unwrap().len(), 3);
        assert!(statuses_filter(Some("bogus")).is_err());
        assert!(statuses_filter(None).unwrap().is_none());
        assert_eq!(sort_column(None).unwrap(), "i.last_event_at");
        assert!(sort_column(Some("x; drop")).is_err());
        let s = duration_stats(&mut [3.0, 1.0, 2.0]);
        assert_eq!((s["avg"].as_f64(), s["median"].as_f64()), (Some(2.0), Some(2.0)));
        assert!(check_tags(&["a".into(), "a".into()]).unwrap().len() == 1);
    }
}
