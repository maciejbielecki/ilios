//! Audit log (`audit:read`): filtered list and hash-chain verification.

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::postgres::Postgres;
use sqlx::{QueryBuilder, Row};

use super::common::{PageParams, Paginated, like_escape, parse_duration};
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/audit", get(list)).route("/audit/verify", get(verify))
}

#[derive(Deserialize)]
struct AuditQuery {
    actor: Option<String>,
    actor_type: Option<String>,
    action: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
    outcome: Option<String>,
    range: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

fn ne(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(256).collect())
}

fn push_filters(qb: &mut QueryBuilder<Postgres>, q: &AuditQuery) -> ApiResult<()> {
    qb.push(" WHERE true");
    if let Some(a) = ne(&q.actor) {
        qb.push(" AND (actor_name ILIKE ").push_bind(like_escape(&a)).push(" OR actor_id = ").push_bind(a).push(")");
    }
    if let Some(v) = ne(&q.actor_type) {
        qb.push(" AND actor_type = ").push_bind(v);
    }
    if let Some(a) = ne(&q.action) {
        // exact action, or a prefix such as `auth` / `auth.` matching `auth.*`
        let prefix = a.trim_end_matches(['.', '*']).to_string();
        qb.push(" AND (action = ").push_bind(a).push(" OR action LIKE ").push_bind(format!("{}.%", like_escape(&prefix))).push(")");
    }
    if let Some(v) = ne(&q.target_type) {
        qb.push(" AND target_type = ").push_bind(v);
    }
    if let Some(v) = ne(&q.target_id) {
        qb.push(" AND target_id = ").push_bind(v);
    }
    if let Some(v) = ne(&q.outcome) {
        if !["success", "failure", "denied"].contains(&v.as_str()) {
            return Err(ApiError::validation("outcome", "outcome must be success, failure or denied"));
        }
        qb.push(" AND outcome = ").push_bind(v);
    }
    let from = match (q.from, ne(&q.range)) {
        (Some(f), _) => Some(f),
        (None, Some(r)) => {
            Some(q.to.unwrap_or_else(Utc::now) - parse_duration(&r).ok_or_else(|| ApiError::validation("range", "invalid range"))?)
        }
        _ => None,
    };
    if let Some(f) = from {
        qb.push(" AND ts >= ").push_bind(f);
    }
    if let Some(t) = q.to {
        qb.push(" AND ts < ").push_bind(t);
    }
    Ok(())
}

async fn list(
    _a: Authorized<perm::AuditRead>,
    State(st): State<AppState>,
    Query(q): Query<AuditQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let mut cq = QueryBuilder::<Postgres>::new("SELECT count(*) FROM audit_log");
    push_filters(&mut cq, &q)?;
    let total: i64 = cq.build_query_scalar().fetch_one(&st.db).await?;
    let mut qb = QueryBuilder::<Postgres>::new(
        "SELECT id, ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details, prev_hash, hash FROM audit_log",
    );
    push_filters(&mut qb, &q)?;
    qb.push(" ORDER BY id DESC LIMIT ").push_bind(p.limit()).push(" OFFSET ").push_bind(p.offset());
    let rows = qb.build().fetch_all(&st.db).await?;
    let mut items = Vec::with_capacity(rows.len());
    for r in rows {
        items.push(json!({
            "id": r.try_get::<i64, _>("id")?, "ts": r.try_get::<DateTime<Utc>, _>("ts")?,
            "actor_type": r.try_get::<String, _>("actor_type")?, "actor_id": r.try_get::<Option<String>, _>("actor_id")?,
            "actor_name": r.try_get::<String, _>("actor_name")?, "action": r.try_get::<String, _>("action")?,
            "target_type": r.try_get::<Option<String>, _>("target_type")?, "target_id": r.try_get::<Option<String>, _>("target_id")?,
            "outcome": r.try_get::<String, _>("outcome")?, "ip": r.try_get::<Option<String>, _>("ip")?,
            "details": r.try_get::<Value, _>("details")?,
            "prev_hash": r.try_get::<Option<Vec<u8>>, _>("prev_hash")?.map(hex::encode),
            "hash": hex::encode(r.try_get::<Vec<u8>, _>("hash")?),
        }));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

async fn verify(_a: Authorized<perm::AuditRead>, State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let r = crate::audit::verify(&st.db).await?;
    crate::auth::alerts::audit_verified(&st, &r);
    Ok(axum::Json(r))
}
