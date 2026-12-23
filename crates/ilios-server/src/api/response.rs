//! Host actions of one computer (`/agents/{id}/response`). Approval, rejection
//! and lists are those of every remediation (`api::remediation`).

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use ilios_core::response::ResponseKind;
use ilios_notify::Trigger;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::audit;
use crate::auth::{Authorized, perm};
use crate::bus::DomainEvent;
use crate::error::{ApiError, ApiResult, Json, Path};
use crate::host_actions::{self, ORDER_COLUMNS, order_json};
use crate::notify_service::outbox;
use crate::pipeline::remediation::{self as rem, ProposalInput};
use crate::pipeline::timeline::Actor;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/agents/{id}/response", get(show).post(propose))
}

/// What can be ordered for this computer, whether it is isolated, and the
/// latest orders.
async fn show(_a: Authorized<perm::RemediationRead>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut conn = st.db.acquire().await?;
    let t = host_actions::target(&mut conn, id).await?.ok_or_else(|| ApiError::not_found("agent"))?;
    let actions: Vec<Value> = rem::catalog()
        .iter()
        .filter_map(|d| Some((d, host_actions::kind_of(d.action_type)?)))
        .map(|(d, kind): (_, ResponseKind)| {
            let obstacle = t.check(&st.settings, kind).err();
            json!({ "action_type": d.action_type, "label": d.label, "possible": obstacle.is_none(),
                    "code": obstacle.as_ref().map(|o| o.0), "reason": obstacle.map(|o| o.1) })
        })
        .collect();
    let isolation: Option<Value> =
        sqlx::query_scalar("SELECT health->'response'->'isolation' FROM agents WHERE id = $1").bind(id).fetch_one(&mut *conn).await?;
    let rows = sqlx::query(sqlf!(
        "SELECT o.remediation_id, r.params, u.username AS approved_by, {ORDER_COLUMNS} FROM response_orders o
         JOIN remediation_actions r ON r.id = o.remediation_id LEFT JOIN users u ON u.id = r.decided_by
         WHERE o.agent_id = $1 ORDER BY o.created_at DESC LIMIT 20"
    ))
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut orders = Vec::new();
    for r in &rows {
        let mut o = order_json(r)?;
        o["remediation_id"] = json!(r.try_get::<Uuid, _>("remediation_id")?);
        o["params"] = r.try_get("params")?;
        o["approved_by"] = json!(r.try_get::<Option<String>, _>("approved_by")?);
        orders.push(o);
    }
    Ok(axum::Json(json!({
        "host_actions": host_actions::enabled(&st.settings),
        // what agent.toml on the computer allows; null: the agent does not report it
        "reported": t.settings(),
        "actions": actions,
        "isolation": isolation.filter(|i| !i.is_null()),
        "orders": orders,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    action_type: String,
    #[serde(default = "empty")]
    params: Value,
    #[serde(default)]
    rationale: String,
}

fn empty() -> Value {
    json!({})
}

/// Propose a host action without an incident.
async fn propose(
    auth: Authorized<perm::RemediationPropose>,
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ProposeBody>,
) -> ApiResult<impl IntoResponse> {
    auth.require_session()?;
    if host_actions::kind_of(&b.action_type).is_none() {
        return Err(ApiError::validation("action_type", "not a host action; other actions are proposed for an incident"));
    }
    let input = ProposalInput {
        incident_id: None,
        action_type: b.action_type,
        agent_id: Some(id),
        params: b.params,
        rationale: b.rationale,
        proposed_by_type: "user",
        proposed_by: Some(auth.user_id.to_string()),
    };
    let mut tx = st.db.begin().await?;
    let rid = rem::propose(&mut tx, &st.settings, &input, &Actor::from_auth(&auth)).await?;
    audit::append(
        &mut tx,
        &auth
            .audit("remediation.propose")
            .target("remediation", rid)
            .details(json!({ "incident_id": null, "action_type": input.action_type, "agent_id": id })),
    )
    .await?;
    outbox::enqueue(&mut tx, Trigger::RemediationPending, rid, json!({})).await?;
    tx.commit().await?;
    st.bus.publish(DomainEvent::RemediationProposed { remediation_id: rid, incident_id: None });
    Ok((StatusCode::CREATED, axum::Json(rem::fetch(&st, rid).await?)))
}
