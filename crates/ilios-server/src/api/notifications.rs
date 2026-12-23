//! Notification channels, policies and the delivery log (REST.md
//! "Notifications"). Channel configurations are validated by
//! `ilios_notify::validate_config`, stored encrypted in `config_enc` and
//! returned only masked (`config_public`). On PATCH, secret fields that are
//! omitted, masked (`"********"`) or empty keep their stored value; `null`
//! removes a field.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use ilios_notify::{Channel, Notification, Trigger};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded, comma_list, parse_severity, severity_str};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::bus::DomainEvent;
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::notify_service::{self, open_config, outbox, seal_config};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notifications/channel-kinds", get(channel_kinds))
        .route("/notifications/channels", get(list_channels).post(create_channel))
        .route("/notifications/channels/{id}", get(get_channel).patch(update_channel).delete(delete_channel))
        .route("/notifications/channels/{id}/test", post(test_channel))
        .route("/notifications/policies", get(list_policies).post(create_policy))
        .route("/notifications/policies/{id}", get(get_policy).patch(update_policy).delete(delete_policy))
        .route("/notifications/deliveries", get(list_deliveries))
}

pub(super) async fn reload(st: &AppState) {
    if let Some(s) = notify_service::service(st)
        && let Err(e) = s.reload(st).await
    {
        tracing::error!("reloading notification channels/policies: {e:#}");
    }
}

fn notify_err(field: &str, e: &ilios_notify::NotifyError) -> ApiError {
    ApiError::validation(field, e.to_string().chars().take(1000).collect::<String>())
}

async fn channel_kinds(_a: Authorized<perm::IntegrationsRead>) -> impl IntoResponse {
    axum::Json(ilios_notify::channel_kinds())
}

// ---------------------------------------------------------------- channels

const CHANNEL_SELECT: &str = "SELECT c.id, c.name, c.kind, c.enabled, c.config_public, c.last_test_at, c.last_test_ok, c.last_test_detail,
    c.created_at, c.updated_at,
    (SELECT max(ts) FROM notification_deliveries d WHERE d.channel_id = c.id AND d.status = 'sent') AS last_sent_at,
    (SELECT CASE d.status WHEN 'queued' THEN 'failed' ELSE d.status END FROM notification_deliveries d
     WHERE d.channel_id = c.id AND (d.status IN ('sent', 'failed') OR (d.status = 'queued' AND d.attempts > 0))
     ORDER BY d.ts DESC LIMIT 1) AS last_status
    FROM notification_channels c";

fn channel_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "kind": r.try_get::<String, _>("kind")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "config": r.try_get::<Value, _>("config_public")?,
        "last_test_at": r.try_get::<Option<DateTime<Utc>>, _>("last_test_at")?,
        "last_test_ok": r.try_get::<Option<bool>, _>("last_test_ok")?,
        "last_test_detail": r.try_get::<String, _>("last_test_detail")?,
        "last_sent_at": r.try_get::<Option<DateTime<Utc>>, _>("last_sent_at")?,
        "last_delivery_status": r.try_get::<Option<String>, _>("last_status")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn fetch_channel(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{CHANNEL_SELECT} WHERE c.id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("channel"))?;
    Ok(channel_json(&r)?)
}

async fn list_channels(_a: Authorized<perm::IntegrationsRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(sqlf!("{CHANNEL_SELECT} ORDER BY lower(c.name)")).fetch_all(&st.db).await?;
    Ok(axum::Json(rows.iter().map(channel_json).collect::<Result<Vec<_>, _>>()?))
}

async fn get_channel(
    _a: Authorized<perm::IntegrationsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch_channel(&st, id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelBody {
    name: Option<String>,
    kind: Option<String>,
    enabled: Option<bool>,
    config: Option<Value>,
}

const MAX_CONFIG_BYTES: usize = 32 * 1024;

fn check_config_size(cfg: &Value) -> ApiResult<()> {
    if !cfg.is_object() {
        return Err(ApiError::validation("config", "config must be a JSON object"));
    }
    if cfg.to_string().len() > MAX_CONFIG_BYTES {
        return Err(ApiError::validation("config", "config is too large"));
    }
    Ok(())
}

/// Keys of the config that differ from the stored one (secret values are never listed).
fn changed_keys(kind: &str, old: &Value, new: &Value) -> Vec<String> {
    let secrets = ilios_notify::secret_fields(kind).unwrap_or_default();
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else { return Vec::new() };
    let mut keys: Vec<String> = o.keys().chain(n.keys()).filter(|k| o.get(*k) != n.get(*k)).cloned().collect();
    keys.sort();
    keys.dedup();
    keys.into_iter().map(|k| if secrets.contains(&k.as_str()) { format!("{k} (secret)") } else { k }).collect()
}

async fn create_channel(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Json(b): Json<ChannelBody>,
) -> ApiResult<impl IntoResponse> {
    let name = bounded("name", b.name.as_deref().unwrap_or_default(), 128)?;
    if name.is_empty() {
        return Err(ApiError::validation("name", "name is required"));
    }
    let kind = b.kind.clone().ok_or_else(|| ApiError::validation("kind", "kind is required"))?;
    if !ilios_notify::KINDS.contains(&kind.as_str()) {
        return Err(ApiError::validation("kind", format!("unknown channel kind {kind:?} (see /notifications/channel-kinds)")));
    }
    let cfg = b.config.clone().unwrap_or_else(|| json!({}));
    check_config_size(&cfg)?;
    ilios_notify::validate_config(&kind, &cfg).map_err(|e| notify_err("config", &e))?;
    let public = ilios_notify::mask_secrets(&kind, &cfg).map_err(|e| notify_err("config", &e))?;
    let id = Uuid::now_v7();
    let enc = seal_config(&st, id, &cfg).map_err(ApiError::internal)?;
    let mut tx = st.db.begin().await?;
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM notification_channels WHERE name = $1)").bind(&name).fetch_one(&mut *tx).await?;
    if taken {
        return Err(ApiError::conflict("name_taken", "a channel with this name already exists"));
    }
    sqlx::query("INSERT INTO notification_channels (id, name, kind, enabled, config_enc, config_public) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id)
        .bind(&name)
        .bind(&kind)
        .bind(b.enabled.unwrap_or(true))
        .bind(&enc)
        .bind(&public)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &auth.audit("notification.channel.create").target("notification_channel", id).details(json!({
            "name": name, "kind": kind, "enabled": b.enabled.unwrap_or(true), "config": public,
        })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch_channel(&st, id).await?)))
}

async fn update_channel(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ChannelBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("SELECT name, kind, config_enc FROM notification_channels WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("channel"))?;
    let kind: String = row.try_get("kind")?;
    if b.kind.as_deref().is_some_and(|k| k != kind) {
        return Err(ApiError::validation("kind", "the kind of a channel cannot be changed; create a new channel"));
    }
    let name = match &b.name {
        Some(n) => {
            let n = bounded("name", n, 128)?;
            if n.is_empty() {
                return Err(ApiError::validation("name", "name must not be empty"));
            }
            let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM notification_channels WHERE name = $1 AND id <> $2)")
                .bind(&n)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            if taken {
                return Err(ApiError::conflict("name_taken", "a channel with this name already exists"));
            }
            n
        }
        None => row.try_get("name")?,
    };
    let old = open_config(&st, id, &row.try_get::<Vec<u8>, _>("config_enc")?).map_err(ApiError::internal)?;
    let (full, changed) = match &b.config {
        Some(patch) => {
            check_config_size(patch)?;
            // empty strings for secret fields mean "keep" (forms often send them)
            let secrets = ilios_notify::secret_fields(&kind).map_err(|e| notify_err("kind", &e))?;
            let mut patch = patch.clone();
            if let Some(o) = patch.as_object_mut() {
                o.retain(|k, v| !(secrets.contains(&k.as_str()) && v.as_str() == Some("")));
            }
            let full = ilios_notify::merge_secrets(&kind, &old, &patch).map_err(|e| notify_err("config", &e))?;
            ilios_notify::validate_config(&kind, &full).map_err(|e| notify_err("config", &e))?;
            let changed = changed_keys(&kind, &old, &full);
            (full, changed)
        }
        None => (old, Vec::new()),
    };
    let public = ilios_notify::mask_secrets(&kind, &full).map_err(|e| notify_err("config", &e))?;
    let enc = seal_config(&st, id, &full).map_err(ApiError::internal)?;
    sqlx::query(
        "UPDATE notification_channels SET name = $2, enabled = COALESCE($3, enabled), config_enc = $4, config_public = $5, updated_at = now(),
            refused_recipients = CASE WHEN $6 THEN '{}' ELSE refused_recipients END
         WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(b.enabled)
    .bind(&enc)
    .bind(&public)
    .bind(!changed.is_empty())
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("notification.channel.update").target("notification_channel", id).details(json!({
            "name": b.name, "enabled": b.enabled, "changed_config_keys": changed,
        })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch_channel(&st, id).await?))
}

async fn delete_channel(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM notification_channels WHERE id = $1 RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("channel"))?;
    // drop the channel from policies
    sqlx::query(
        "UPDATE notification_policies SET channel_ids = array_remove(channel_ids, $1), updated_at = now() WHERE $1 = ANY(channel_ids)",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &auth.audit("notification.channel.delete").target("notification_channel", id).details(json!({ "name": name })))
        .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn test_channel(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let row = sqlx::query("SELECT name, kind, config_enc FROM notification_channels WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("channel"))?;
    let name: String = row.try_get("name")?;
    let kind: String = row.try_get("kind")?;
    let cfg = open_config(&st, id, &row.try_get::<Vec<u8>, _>("config_enc")?).map_err(ApiError::internal)?;
    let channel: Box<dyn Channel> =
        ilios_notify::build_channel_with(&kind, &cfg, &notify_service::channel_options(&st)).map_err(|e| notify_err("config", &e))?;
    let msg = Notification::test_message();
    let result = channel.deliver(&msg).await;
    let refusals = result.as_ref().ok().map(|r| r.refusals.clone());
    let (ok, attempts, detail, code) = match result {
        Ok(r) => (true, r.attempts, if r.detail.is_empty() { "test message delivered".to_string() } else { r.detail }, None),
        Err(f) => (false, f.attempts, f.error.to_string(), Some(f.error.code())),
    };
    let detail: String = detail.chars().take(1000).collect();
    let delivery_id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "INSERT INTO notification_deliveries (id, channel_id, channel_name, channel_kind, trigger, status, attempts, subject, error, sent_at)
         VALUES ($1, $2, $3, $4, $5, 'test', $6, $7, $8, $9)",
    )
    .bind(delivery_id)
    .bind(id)
    .bind(&name)
    .bind(&kind)
    .bind(Trigger::Test.as_str())
    .bind(attempts as i32)
    .bind(msg.subject())
    .bind(if ok { String::new() } else { format!("[{}] {detail}", code.unwrap_or("error")) })
    .bind(ok.then(Utc::now))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE notification_channels SET last_test_at = now(), last_test_ok = $2, last_test_detail = $3 WHERE id = $1")
        .bind(id)
        .bind(ok)
        .bind(&detail)
        .execute(&mut *tx)
        .await?;
    let error = code.map(|c| format!("[{c}] {detail}"));
    outbox::channel_outcome(&mut tx, id, error.as_deref(), !ok).await?;
    if let Some(r) = refusals {
        outbox::channel_refusals(&mut tx, id, None, &r, false).await?;
    }
    audit::append(
        &mut tx,
        &auth
            .audit("notification.channel.test")
            .target("notification_channel", id)
            .outcome(if ok { audit::Outcome::Success } else { audit::Outcome::Failure })
            .details(json!({ "name": name, "kind": kind, "ok": ok, "attempts": attempts, "error_code": code })),
    )
    .await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::NotificationDelivery { delivery_id });
    Ok(axum::Json(json!({ "ok": ok, "detail": detail, "attempts": attempts, "error_code": code, "delivery_id": delivery_id })))
}

// ---------------------------------------------------------------- policies

const POLICY_SELECT: &str = "SELECT id, name, enabled, triggers, min_severity, system_ids, categories, channel_ids, throttle_window_secs,
    throttle_max, dedup_window_secs, created_at, updated_at FROM notification_policies";

fn policy_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "name": r.try_get::<String, _>("name")?,
        "enabled": r.try_get::<bool, _>("enabled")?,
        "triggers": r.try_get::<Vec<String>, _>("triggers")?,
        "min_severity": severity_str(r.try_get::<i16, _>("min_severity")?),
        "system_ids": r.try_get::<Vec<Uuid>, _>("system_ids")?,
        "categories": r.try_get::<Vec<String>, _>("categories")?,
        "channel_ids": r.try_get::<Vec<Uuid>, _>("channel_ids")?,
        "throttle_window_secs": r.try_get::<i32, _>("throttle_window_secs")?,
        "throttle_max": r.try_get::<i32, _>("throttle_max")?,
        "dedup_window_secs": r.try_get::<i32, _>("dedup_window_secs")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?,
    }))
}

async fn fetch_policy(st: &AppState, id: Uuid) -> ApiResult<Value> {
    let r = sqlx::query(sqlf!("{POLICY_SELECT} WHERE id = $1"))
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| ApiError::not_found("policy"))?;
    Ok(policy_json(&r)?)
}

async fn list_policies(_a: Authorized<perm::IntegrationsRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let rows = sqlx::query(sqlf!("{POLICY_SELECT} ORDER BY lower(name)")).fetch_all(&st.db).await?;
    Ok(axum::Json(rows.iter().map(policy_json).collect::<Result<Vec<_>, _>>()?))
}

async fn get_policy(
    _a: Authorized<perm::IntegrationsRead>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(axum::Json(fetch_policy(&st, id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    name: Option<String>,
    enabled: Option<bool>,
    triggers: Option<Vec<String>>,
    min_severity: Option<Value>,
    system_ids: Option<Vec<Uuid>>,
    categories: Option<Vec<String>>,
    channel_ids: Option<Vec<Uuid>>,
    throttle_window_secs: Option<i64>,
    throttle_max: Option<i64>,
    dedup_window_secs: Option<i64>,
}

#[derive(Default)]
struct PolicyClean {
    name: Option<String>,
    triggers: Option<Vec<String>>,
    min_severity: Option<i16>,
    categories: Option<Vec<String>>,
    throttle_window_secs: Option<i32>,
    throttle_max: Option<i32>,
    dedup_window_secs: Option<i32>,
}

fn range(field: &'static str, v: Option<i64>, min: i64, max: i64) -> ApiResult<Option<i32>> {
    match v {
        Some(n) if !(min..=max).contains(&n) => Err(ApiError::validation(field, format!("{field} must be between {min} and {max}"))),
        Some(n) => Ok(Some(n as i32)),
        None => Ok(None),
    }
}

async fn clean_policy(conn: &mut sqlx::PgConnection, b: &PolicyBody) -> ApiResult<PolicyClean> {
    let mut c = PolicyClean::default();
    if let Some(n) = &b.name {
        let n = bounded("name", n, 128)?;
        if n.is_empty() {
            return Err(ApiError::validation("name", "name must not be empty"));
        }
        c.name = Some(n);
    }
    if let Some(ts) = &b.triggers {
        if ts.is_empty() {
            return Err(ApiError::validation("triggers", "at least one trigger is required"));
        }
        let mut out = Vec::new();
        for t in ts {
            let trig: Trigger = t.parse().map_err(|_| ApiError::validation("triggers", format!("unknown trigger {t:?}")))?;
            if !Trigger::POLICY_TRIGGERS.contains(&trig) {
                return Err(ApiError::validation("triggers", format!("{t:?} cannot be used in a policy")));
            }
            if !out.contains(&trig.as_str().to_string()) {
                out.push(trig.as_str().to_string());
            }
        }
        c.triggers = Some(out);
    }
    if let Some(s) = &b.min_severity {
        c.min_severity = Some(match s {
            Value::String(s) => parse_severity("min_severity", s)?.as_i16(),
            Value::Number(n) => match n.as_i64() {
                Some(v @ 0..=4) => v as i16,
                _ => return Err(ApiError::validation("min_severity", "min_severity must be 0..4 or a severity name")),
            },
            _ => return Err(ApiError::validation("min_severity", "min_severity must be 0..4 or a severity name")),
        });
    }
    if let Some(cats) = &b.categories {
        if cats.len() > 50 {
            return Err(ApiError::validation("categories", "at most 50 categories"));
        }
        c.categories = Some(cats.iter().map(|x| bounded("categories", x, 64)).collect::<Result<Vec<_>, _>>()?);
    }
    if let Some(ids) = &b.system_ids {
        if ids.len() > 500 {
            return Err(ApiError::validation("system_ids", "at most 500 systems"));
        }
        let n: i64 =
            sqlx::query_scalar("SELECT count(DISTINCT id) FROM systems WHERE id = ANY($1)").bind(ids).fetch_one(&mut *conn).await?;
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        if n != uniq.len() as i64 {
            return Err(ApiError::validation("system_ids", "unknown system id"));
        }
    }
    if let Some(ids) = &b.channel_ids {
        if ids.len() > 50 {
            return Err(ApiError::validation("channel_ids", "at most 50 channels"));
        }
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM notification_channels WHERE id = ANY($1)").bind(&uniq).fetch_one(&mut *conn).await?;
        if n != uniq.len() as i64 {
            return Err(ApiError::validation("channel_ids", "unknown channel id"));
        }
    }
    c.throttle_window_secs = range("throttle_window_secs", b.throttle_window_secs, 0, 86_400)?;
    c.throttle_max = range("throttle_max", b.throttle_max, 0, 10_000)?;
    c.dedup_window_secs = range("dedup_window_secs", b.dedup_window_secs, 0, 604_800)?;
    Ok(c)
}

async fn create_policy(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let c = clean_policy(&mut tx, &b).await?;
    let name = c.name.clone().ok_or_else(|| ApiError::validation("name", "name is required"))?;
    let channels = b.channel_ids.clone().unwrap_or_default();
    if channels.is_empty() {
        return Err(ApiError::validation("channel_ids", "at least one channel is required"));
    }
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO notification_policies (id, name, enabled, triggers, min_severity, system_ids, categories, channel_ids,
            throttle_window_secs, throttle_max, dedup_window_secs)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(id)
    .bind(&name)
    .bind(b.enabled.unwrap_or(true))
    .bind(c.triggers.clone().unwrap_or_else(|| vec![Trigger::IncidentCreated.as_str().to_string()]))
    .bind(c.min_severity.unwrap_or(2))
    .bind(b.system_ids.clone().unwrap_or_default())
    .bind(c.categories.clone().unwrap_or_default())
    .bind(&channels)
    .bind(c.throttle_window_secs.unwrap_or(300))
    .bind(c.throttle_max.unwrap_or(10))
    .bind(c.dedup_window_secs.unwrap_or(900))
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("notification.policy.create").target("notification_policy", id).details(json!({
            "name": name, "triggers": c.triggers, "min_severity": c.min_severity, "channel_ids": channels,
        })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok((StatusCode::CREATED, axum::Json(fetch_policy(&st, id).await?)))
}

async fn update_policy(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let c = clean_policy(&mut tx, &b).await?;
    if b.channel_ids.as_ref().is_some_and(|c| c.is_empty()) {
        return Err(ApiError::validation("channel_ids", "at least one channel is required"));
    }
    let n = sqlx::query(
        "UPDATE notification_policies SET name = COALESCE($2, name), enabled = COALESCE($3, enabled), triggers = COALESCE($4, triggers),
            min_severity = COALESCE($5, min_severity), system_ids = COALESCE($6, system_ids), categories = COALESCE($7, categories),
            channel_ids = COALESCE($8, channel_ids), throttle_window_secs = COALESCE($9, throttle_window_secs),
            throttle_max = COALESCE($10, throttle_max), dedup_window_secs = COALESCE($11, dedup_window_secs), updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&c.name)
    .bind(b.enabled)
    .bind(&c.triggers)
    .bind(c.min_severity)
    .bind(&b.system_ids)
    .bind(&c.categories)
    .bind(&b.channel_ids)
    .bind(c.throttle_window_secs)
    .bind(c.throttle_max)
    .bind(c.dedup_window_secs)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("policy"));
    }
    audit::append(
        &mut tx,
        &auth.audit("notification.policy.update").target("notification_policy", id).details(json!({
            "name": c.name, "enabled": b.enabled, "triggers": c.triggers, "min_severity": c.min_severity,
            "system_ids": b.system_ids, "categories": c.categories, "channel_ids": b.channel_ids,
            "throttle_window_secs": c.throttle_window_secs, "throttle_max": c.throttle_max, "dedup_window_secs": c.dedup_window_secs,
        })),
    )
    .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(axum::Json(fetch_policy(&st, id).await?))
}

async fn delete_policy(
    auth: Authorized<perm::IntegrationsWrite>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM notification_policies WHERE id = $1 RETURNING name").bind(id).fetch_optional(&mut *tx).await?;
    let name = name.ok_or_else(|| ApiError::not_found("policy"))?;
    audit::append(&mut tx, &auth.audit("notification.policy.delete").target("notification_policy", id).details(json!({ "name": name })))
        .await?;
    tx.commit().await?;
    reload(&st).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- deliveries

#[derive(Deserialize)]
struct DeliveryQuery {
    status: Option<String>,
    channel_id: Option<Uuid>,
    incident_id: Option<Uuid>,
    trigger: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

async fn list_deliveries(
    _a: Authorized<perm::IntegrationsRead>,
    State(st): State<AppState>,
    Query(q): Query<DeliveryQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let statuses = comma_list(q.status.as_deref());
    let triggers = comma_list(q.trigger.as_deref());
    let where_ = "WHERE (cardinality($1::text[]) = 0 OR d.status = ANY($1)) AND ($2::uuid IS NULL OR d.channel_id = $2)
        AND ($3::uuid IS NULL OR d.incident_id = $3) AND (cardinality($4::text[]) = 0 OR d.trigger = ANY($4))
        AND ($5::timestamptz IS NULL OR d.ts >= $5) AND ($6::timestamptz IS NULL OR d.ts <= $6)";
    let total: i64 = sqlx::query_scalar(sqlf!("SELECT count(*) FROM notification_deliveries d {where_}"))
        .bind(&statuses)
        .bind(q.channel_id)
        .bind(q.incident_id)
        .bind(&triggers)
        .bind(q.from)
        .bind(q.to)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!(
        "SELECT d.id, d.ts, d.policy_id, p.name AS policy_name, d.channel_id, d.channel_name, d.channel_kind, d.incident_id,
                i.number AS incident_number, d.trigger, d.status, d.attempts, d.subject, d.error, d.sent_at
         FROM notification_deliveries d LEFT JOIN notification_policies p ON p.id = d.policy_id
         LEFT JOIN incidents i ON i.id = d.incident_id {where_} ORDER BY d.ts DESC LIMIT $7 OFFSET $8"
    ))
    .bind(&statuses)
    .bind(q.channel_id)
    .bind(q.incident_id)
    .bind(&triggers)
    .bind(q.from)
    .bind(q.to)
    .bind(p.limit())
    .bind(p.offset())
    .fetch_all(&st.db)
    .await?;
    let items = rows
        .iter()
        .map(|r| {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "ts": r.try_get::<DateTime<Utc>, _>("ts")?,
                "policy_id": r.try_get::<Option<Uuid>, _>("policy_id")?,
                "policy_name": r.try_get::<Option<String>, _>("policy_name")?,
                "channel_id": r.try_get::<Option<Uuid>, _>("channel_id")?,
                "channel_name": r.try_get::<String, _>("channel_name")?,
                "channel_kind": r.try_get::<String, _>("channel_kind")?,
                "incident_id": r.try_get::<Option<Uuid>, _>("incident_id")?,
                "incident_ref": r.try_get::<Option<i64>, _>("incident_number")?.map(notify_service::incident_ref),
                "trigger": r.try_get::<String, _>("trigger")?,
                "status": r.try_get::<String, _>("status")?,
                "attempts": r.try_get::<i32, _>("attempts")?,
                "subject": r.try_get::<String, _>("subject")?,
                "error": r.try_get::<String, _>("error")?,
                "sent_at": r.try_get::<Option<DateTime<Utc>>, _>("sent_at")?,
            }))
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}
