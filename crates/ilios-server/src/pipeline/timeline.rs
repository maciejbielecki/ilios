//! `incident_timeline` writer.

use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::auth::{AuthContext, AuthVia};

/// Who caused a timeline entry (`incident_timeline.actor_*`).
#[derive(Debug, Clone)]
pub struct Actor {
    /// `user`, `system`, `ai` or `api_token`.
    pub kind: &'static str,
    pub id: Option<String>,
    pub name: String,
}

impl Actor {
    /// The detection pipeline itself.
    pub fn system() -> Actor {
        Actor { kind: "system", id: None, name: "pipeline".into() }
    }

    /// The authenticated API caller.
    pub fn from_auth(a: &AuthContext) -> Actor {
        match &a.via {
            AuthVia::Session { .. } => Actor { kind: "user", id: Some(a.user_id.to_string()), name: a.username.clone() },
            AuthVia::ApiToken { token_id } => {
                Actor { kind: "api_token", id: Some(format!("{}:{}", a.user_id, token_id)), name: a.username.clone() }
            }
        }
    }

    /// The user id behind the actor, when it is a user or a user's token.
    pub fn user_id(&self) -> Option<Uuid> {
        self.id.as_deref().and_then(|s| s.split(':').next()).and_then(|s| s.parse().ok()).filter(|_| self.kind != "system")
    }
}

/// Append one entry. `kind` must be one of the values allowed by the
/// `incident_timeline.kind` check constraint.
pub async fn append(
    conn: &mut PgConnection,
    incident_id: Uuid,
    kind: &str,
    actor: &Actor,
    summary: &str,
    data: Value,
) -> Result<i64, sqlx::Error> {
    let summary: String = summary.chars().take(2000).collect();
    sqlx::query_scalar(
        "INSERT INTO incident_timeline (incident_id, kind, actor_type, actor_id, actor_name, summary, data)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(incident_id)
    .bind(kind)
    .bind(actor.kind)
    .bind(&actor.id)
    .bind(&actor.name)
    .bind(summary)
    .bind(data)
    .fetch_one(conn)
    .await
}
