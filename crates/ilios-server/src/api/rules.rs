//! Detection rules (`/rules`), rule validation and dry-runs, and pipeline
//! statistics (`/pipeline/stats`). Every rule change hot-reloads the engine;
//! the state of unchanged rules is kept.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Duration, Utc};
use ilios_core::Event;
use ilios_detect::{Diagnostic, Rule};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use super::common::{PageParams, Paginated, like_escape, parse_severity, severity_str, time_window};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::pipeline::rule_store::{self, RuleColumns};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/rules", get(list).post(create))
        .route("/rules/validate", post(validate))
        .route("/rules/test", post(test))
        .route("/rules/{id}", get(get_one).put(replace).delete(remove))
        .route("/rules/{id}/enable", post(enable))
        .route("/rules/{id}/disable", post(disable))
        .route("/rules/{id}/reset", post(reset))
        .route("/pipeline/stats", get(stats))
}

/// Largest accepted rule source.
const MAX_YAML: usize = 1024 * 1024;
/// Detections returned by one dry-run.
const MAX_TEST_DETECTIONS: usize = 1000;

const COLUMNS: &str = "id, name, description, severity, category, enabled, source, os, mitre, tags, version, hit_count, last_hit_at,
    created_by, created_at, updated_at, overridden, definition->'detect'->>'kind' AS detect_kind";

fn row_json(r: &PgRow, load_error: Option<&Vec<Diagnostic>>) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<String, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "description": r.try_get::<String, _>("description")?,
        "severity": severity_str(r.try_get("severity")?),
        "category": r.try_get::<String, _>("category")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "source": r.try_get::<String, _>("source")?,
        "os": r.try_get::<Option<String>, _>("os")?,
        "mitre": r.try_get::<Vec<String>, _>("mitre")?,
        "tags": r.try_get::<Vec<String>, _>("tags")?,
        "kind": r.try_get::<Option<String>, _>("detect_kind")?,
        "version": r.try_get::<i32, _>("version")?,
        "hit_count": r.try_get::<i64, _>("hit_count")?,
        "last_hit_at": r.try_get::<Option<DateTime<Utc>>, _>("last_hit_at")?,
        "overridden": r.try_get::<bool, _>("overridden")?,
        "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
        "load_errors": load_error.map(|d| d.iter().map(diag_json).collect::<Vec<_>>()),
    }))
}

pub(super) fn diag_json(d: &Diagnostic) -> Value {
    json!({ "line": (d.line > 0).then_some(d.line), "column": (d.column > 0).then_some(d.column), "message": d.message })
}

/// 422 with the shared rule-diagnostics shape: `details.errors = [{line?, message}]`.
fn diagnostics_error(diags: &[Diagnostic]) -> ApiError {
    let first = diags.first().map(|d| d.to_string()).unwrap_or_else(|| "invalid rule".into());
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", format!("the rule is invalid: {first}"))
        .with_details(json!({ "fields": { "yaml": first }, "errors": diags.iter().map(diag_json).collect::<Vec<_>>() }))
}

fn load_errors(st: &AppState) -> std::collections::HashMap<String, Vec<Diagnostic>> {
    crate::pipeline::service(st)
        .and_then(|s| s.rule_errors.read().ok().map(|e| e.iter().map(|x| (x.rule_id.clone(), x.diagnostics.clone())).collect()))
        .unwrap_or_default()
}

/// Parse and fully check a rule: syntax, semantics and its embedded tests.
fn parse_rule(yaml: &str) -> Result<Rule, Vec<Diagnostic>> {
    if yaml.len() > MAX_YAML {
        return Err(vec![Diagnostic::general(format!("rule source larger than {MAX_YAML} bytes"))]);
    }
    let rule = ilios_detect::validate(yaml)?;
    if let Err(fails) = ilios_detect::run_rule_tests(&rule) {
        return Err(fails
            .into_iter()
            .map(|f| Diagnostic::general(format!("embedded test {:?} expected {} detection(s), got {}", f.test, f.expected, f.actual)))
            .collect());
    }
    Ok(rule)
}

/// [`parse_rule`] off the async threads, and only two at a time: compiling and
/// testing a rule takes CPU and memory, and everyone who may read rules may ask.
async fn check_rule(yaml: String) -> ApiResult<Result<Rule, Vec<Diagnostic>>> {
    check_rule_with(yaml, parse_rule).await
}

async fn check_rule_with(
    yaml: String,
    check: impl FnOnce(&str) -> Result<Rule, Vec<Diagnostic>> + Send + 'static,
) -> ApiResult<Result<Rule, Vec<Diagnostic>>> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let slot = SLOTS.acquire().await.map_err(ApiError::internal)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        check(&yaml)
    })
    .await
    .map_err(ApiError::internal)
}

pub(super) async fn reload(st: &AppState) {
    if let Err(e) = rule_store::reload_rules(st).await {
        tracing::error!("reloading rules failed: {e:#}");
    }
}

#[derive(Deserialize)]
struct ListQuery {
    enabled: Option<bool>,
    source: Option<String>,
    os: Option<String>,
    category: Option<String>,
    severity_min: Option<String>,
    q: Option<String>,
}

async fn list(
    _a: Authorized<perm::RulesRead>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let sev = q.severity_min.as_deref().map(|s| parse_severity("severity_min", s)).transpose()?.map(|s| s.as_i16());
    let pat = q.q.as_deref().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", like_escape(s.trim())));
    let filter = "($1::bool IS NULL OR enabled = $1) AND ($2::text IS NULL OR source = $2)
        AND ($3::text IS NULL OR os IS NULL OR os = $3) AND ($4::text IS NULL OR category = $4)
        AND ($5::smallint IS NULL OR severity >= $5)
        AND ($6::text IS NULL OR id ILIKE $6 OR name ILIKE $6 OR description ILIKE $6 OR array_to_string(mitre, ' ') ILIKE $6)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM detection_rules WHERE {filter}"))
        .bind(q.enabled)
        .bind(&q.source)
        .bind(&q.os)
        .bind(&q.category)
        .bind(sev)
        .bind(&pat)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("SELECT {COLUMNS} FROM detection_rules WHERE {filter} ORDER BY id LIMIT $7 OFFSET $8"))
        .bind(q.enabled)
        .bind(&q.source)
        .bind(&q.os)
        .bind(&q.category)
        .bind(sev)
        .bind(&pat)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let errs = load_errors(&st);
    let mut items = Vec::with_capacity(rows.len());
    for r in &rows {
        let id: String = r.try_get("id")?;
        items.push(row_json(r, errs.get(&id))?);
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn fetch(st: &AppState, id: &str) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("SELECT {COLUMNS}, yaml, definition FROM detection_rules WHERE id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("rule"))?;
    let errs = load_errors(st);
    let mut j = row_json(&r, errs.get(id))?;
    j["yaml"] = json!(r.try_get::<String, _>("yaml")?);
    j["definition"] = r.try_get::<Value, _>("definition")?;
    let source: String = r.try_get("source")?;
    if source == "builtin" {
        j["builtin_yaml"] = json!(rule_store::builtin_source(id).map(|(s, _)| s));
    }
    Ok(j)
}

async fn get_one(_a: Authorized<perm::RulesRead>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch(&st, &id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlBody {
    yaml: String,
}

/// Store a new custom rule; `false` when its id is taken.
pub(super) async fn insert_custom(tx: &mut sqlx::PgConnection, rule: &Rule, yaml: &str, user: Uuid) -> Result<bool, sqlx::Error> {
    let c = RuleColumns::of(rule);
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO detection_rules (id, name, description, severity, category, enabled, source, os, mitre, tags, definition, yaml, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'custom', $7, $8, $9, $10, $11, $12) ON CONFLICT (id) DO NOTHING RETURNING id",
    )
    .bind(&rule.id)
    .bind(&c.name)
    .bind(&c.description)
    .bind(c.severity)
    .bind(&c.category)
    .bind(rule.enabled)
    .bind(c.os)
    .bind(&c.mitre)
    .bind(&c.tags)
    .bind(&c.definition)
    .bind(yaml)
    .bind(user)
    .fetch_optional(tx)
    .await?;
    Ok(inserted.is_some())
}

async fn create(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<YamlBody>) -> ApiResult<impl IntoResponse> {
    let rule = check_rule(b.yaml.clone()).await?.map_err(|d| diagnostics_error(&d))?;
    let mut tx = st.db.begin().await?;
    if !insert_custom(&mut tx, &rule, &b.yaml, auth.user_id).await? {
        return Err(ApiError::conflict("already_exists", format!("a rule with id {:?} already exists", rule.id)));
    }
    audit::append(
        &mut tx,
        &auth.audit("rule.create").target("rule", &rule.id).details(json!({ "name": rule.name,
        "severity": rule.severity.as_str(), "enabled": rule.enabled, "kind": rule.detect.kind() })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch(&st, &rule.id).await?)))
}

async fn replace(
    auth: Authorized<perm::RulesWrite>,
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<YamlBody>,
) -> ApiResult<impl IntoResponse> {
    let rule = check_rule(b.yaml.clone()).await?.map_err(|d| diagnostics_error(&d))?;
    if rule.id != id {
        return Err(ApiError::validation("yaml", format!("the rule id {:?} does not match the path id {id:?}", rule.id)));
    }
    let c = RuleColumns::of(&rule);
    let mut tx = st.db.begin().await?;
    let source: Option<String> =
        sqlx::query_scalar("SELECT source FROM detection_rules WHERE id = $1 FOR UPDATE").bind(&id).fetch_optional(&mut *tx).await?;
    let source = source.ok_or_else(|| ApiError::not_found("rule"))?;
    let overridden = source == "builtin"
        && rule_store::builtin_source(&id).is_none_or(|(src, _)| rule_store::yaml_hash(src) != rule_store::yaml_hash(&b.yaml));
    sqlx::query(
        "UPDATE detection_rules SET name = $2, description = $3, severity = $4, category = $5, os = $6, mitre = $7, tags = $8,
            definition = $9, yaml = $10, version = version + 1, overridden = (source = 'builtin' AND $11), updated_at = now()
         WHERE id = $1",
    )
    .bind(&id)
    .bind(&c.name)
    .bind(&c.description)
    .bind(c.severity)
    .bind(&c.category)
    .bind(c.os)
    .bind(&c.mitre)
    .bind(&c.tags)
    .bind(&c.definition)
    .bind(&b.yaml)
    .bind(overridden)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("rule.update").target("rule", &id).details(json!({ "source": source,
        "overridden": overridden, "severity": rule.severity.as_str(), "kind": rule.detect.kind() })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch(&st, &id).await?))
}

async fn remove(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let source: Option<String> =
        sqlx::query_scalar("SELECT source FROM detection_rules WHERE id = $1 FOR UPDATE").bind(&id).fetch_optional(&mut *tx).await?;
    let source = source.ok_or_else(|| ApiError::not_found("rule"))?;
    if source == "builtin" {
        return Err(ApiError::conflict("builtin_rule", "built-in rules cannot be deleted; disable or override them instead"));
    }
    sqlx::query("DELETE FROM detection_rules WHERE id = $1").bind(&id).execute(&mut *tx).await?;
    audit::append(&mut tx, &auth.audit("rule.delete").target("rule", &id).details(json!({ "source": source }))).await?;
    tx.commit().await?;
    reload(&st).await;
    // suppressions referencing the rule were removed by the foreign key
    if let Err(e) = rule_store::reload_suppressions(&st).await {
        tracing::error!("reloading suppressions failed: {e:#}");
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn set_enabled(st: &AppState, auth: &crate::auth::AuthContext, id: &str, enabled: bool) -> ApiResult<Value> {
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE detection_rules SET enabled = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(enabled)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("rule"));
    }
    let action = if enabled { "rule.enable" } else { "rule.disable" };
    audit::append(&mut tx, &auth.audit(action).target("rule", id)).await?;
    tx.commit().await?;
    reload(st).await;
    fetch(st, id).await
}

async fn enable(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(set_enabled(&st, &auth, &id, true).await?))
}

async fn disable(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(set_enabled(&st, &auth, &id, false).await?))
}

/// Restore the pack version of an overridden built-in rule.
async fn reset(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<impl IntoResponse> {
    let (src, rule) =
        rule_store::builtin_source(&id).ok_or_else(|| ApiError::conflict("not_builtin", "only built-in rules can be reset"))?;
    let c = RuleColumns::of(&rule);
    let mut tx = st.db.begin().await?;
    let n = sqlx::query(
        "UPDATE detection_rules SET name = $2, description = $3, severity = $4, category = $5, os = $6, mitre = $7, tags = $8,
            definition = $9, yaml = $10, pack_hash = $11, overridden = false, version = version + 1, updated_at = now()
         WHERE id = $1 AND source = 'builtin'",
    )
    .bind(&id)
    .bind(&c.name)
    .bind(&c.description)
    .bind(c.severity)
    .bind(&c.category)
    .bind(c.os)
    .bind(&c.mitre)
    .bind(&c.tags)
    .bind(&c.definition)
    .bind(src)
    .bind(rule_store::yaml_hash(src))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("rule"));
    }
    audit::append(&mut tx, &auth.audit("rule.reset").target("rule", &id)).await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch(&st, &id).await?))
}

/// Parse and check a rule without storing it. The rule editor calls this as
/// the user types and nothing changes, so the call leaves no audit record
/// (saving a rule does: `rule.create` / `rule.update`).
async fn validate(auth: Authorized<perm::RulesRead>, Json(b): Json<YamlBody>) -> ApiResult<impl IntoResponse> {
    auth.mark_audited();
    Ok(axum::Json(match check_rule(b.yaml).await? {
        Ok(r) => json!({ "valid": true, "rule": r, "errors": [] }),
        Err(d) => json!({ "valid": false, "rule": null, "errors": d.iter().map(diag_json).collect::<Vec<_>>() }),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestBody {
    yaml: Option<String>,
    rule_id: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    system_id: Option<Uuid>,
    agent_id: Option<Uuid>,
    limit: Option<i64>,
}

/// Dry-runs running at once on the server, and the users they belong to. One
/// run holds up to `rules.test_max_events` events in memory and one core.
const MAX_DRY_RUNS: usize = 2;
/// How long a dry-run waits for its turn.
const DRY_RUN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

static DRY_RUNS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_DRY_RUNS)));
static DRY_RUN_USERS: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// The place of one dry-run. Moved into the blocking task: a run whose
/// request timed out keeps its place until it really ends.
struct DryRun {
    user: Uuid,
    _slot: Option<OwnedSemaphorePermit>,
}

impl DryRun {
    async fn start(user: Uuid) -> ApiResult<DryRun> {
        let busy = |m: &str| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "dry_run_busy", m).with_retry_after(5);
        if !DRY_RUN_USERS.lock().unwrap_or_else(PoisonError::into_inner).insert(user) {
            return Err(busy("your previous dry-run is still running; wait for it to end"));
        }
        let mut run = DryRun { user, _slot: None }; // from here on Drop frees the user
        match tokio::time::timeout(DRY_RUN_WAIT, DRY_RUNS.clone().acquire_owned()).await {
            Ok(Ok(slot)) => run._slot = Some(slot),
            _ => return Err(busy("other users are running dry-runs; try again in a moment")),
        }
        Ok(run)
    }
}

impl Drop for DryRun {
    fn drop(&mut self) {
        DRY_RUN_USERS.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.user);
    }
}

/// Dry-run a rule against stored events (never writes anything).
async fn test(auth: Authorized<perm::RulesRead>, State(st): State<AppState>, Json(b): Json<TestBody>) -> ApiResult<impl IntoResponse> {
    let rule = match (&b.yaml, &b.rule_id) {
        (Some(y), _) => check_rule_with(y.clone(), ilios_detect::validate).await?.map_err(|d| diagnostics_error(&d))?,
        (None, Some(id)) => {
            let def: Option<Value> =
                sqlx::query_scalar("SELECT definition FROM detection_rules WHERE id = $1").bind(id).fetch_optional(&st.db).await?;
            let def = def.ok_or_else(|| ApiError::not_found("rule"))?;
            serde_json::from_value::<Rule>(def).map_err(|e| ApiError::validation("rule_id", format!("stored rule is invalid: {e}")))?
        }
        (None, None) => return Err(ApiError::validation("yaml", "yaml or rule_id is required")),
    };
    let (from, to) = time_window(b.range.as_deref(), b.from, b.to, Duration::hours(24))?;
    let max_days = st.settings.get_i64("rules.test_max_range_days").max(1);
    if to - from > Duration::days(max_days) {
        return Err(ApiError::validation("range", format!("a dry-run covers at most {max_days} days")));
    }
    let place = DryRun::start(auth.user_id).await?;
    let max_events = st.settings.get_i64("rules.test_max_events").max(1);
    let limit = b.limit.unwrap_or(max_events).clamp(1, max_events);
    let rows = sqlx::query(
        "SELECT data FROM events WHERE ts >= $1 AND ts < $2 AND ($3::uuid IS NULL OR system_id = $3) AND ($4::uuid IS NULL OR agent_id = $4)
         ORDER BY ts DESC LIMIT $5",
    )
    .bind(from)
    .bind(to)
    .bind(b.system_id)
    .bind(b.agent_id)
    .bind(limit)
    .fetch_all(&st.db)
    .await?;
    let scanned = rows.len();
    let mut events: Vec<Event> = Vec::with_capacity(rows.len());
    let mut unreadable = 0usize;
    for r in rows.into_iter().rev() {
        match serde_json::from_value::<Event>(r.try_get("data")?) {
            Ok(e) => events.push(e),
            Err(_) => unreadable += 1,
        }
    }
    let started = std::time::Instant::now();
    let task = tokio::task::spawn_blocking(move || {
        let _place = place;
        ilios_detect::test_rule(&rule, &events)
    });
    let dets = match tokio::time::timeout(std::time::Duration::from_secs(60), task).await {
        Ok(Ok(Ok(d))) => d,
        Ok(Ok(Err(d))) => return Err(diagnostics_error(&d)),
        Ok(Err(e)) => return Err(ApiError::internal(e)),
        Err(_) => {
            return Err(ApiError::new(StatusCode::REQUEST_TIMEOUT, "timeout", "the dry-run took longer than 60 s; narrow the window"));
        }
    };
    let total = dets.len();
    let shown: Vec<_> = dets.into_iter().take(MAX_TEST_DETECTIONS).collect();
    Ok(axum::Json(json!({
        "events_scanned": scanned,
        "events_unreadable": unreadable,
        "truncated": scanned as i64 >= limit,
        "limit": limit,
        "from": from,
        "to": to,
        "duration_ms": started.elapsed().as_millis() as u64,
        "detection_count": total,
        "detections": shown,
    })))
}

async fn stats(_a: Authorized<perm::RulesRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let svc = crate::pipeline::service(&st)
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "the pipeline is not running"))?;
    Ok(axum::Json(svc.stats_json(&st)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dry_runs_are_limited() {
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let first = DryRun::start(a).await.unwrap();
        let e = DryRun::start(a).await.err().unwrap();
        assert_eq!((e.status, e.code), (StatusCode::TOO_MANY_REQUESTS, "dry_run_busy"), "one per user");
        let _second = DryRun::start(b).await.unwrap();
        assert!(DryRun::start(c).await.is_err(), "two on the server");
        drop(first);
        drop(DryRun::start(c).await.unwrap());
        drop(DryRun::start(a).await.unwrap());
    }
}
