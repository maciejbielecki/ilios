//! The link of an account with a person at the login provider, as a way in that
//! account recovery has to deal with.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SsoLink {
    /// Name at the provider, for display only.
    #[sqlx(rename = "label")]
    pub account: String,
    #[sqlx(rename = "created_at")]
    pub linked_at: DateTime<Utc>,
    /// The provider made the account; nobody added the link to it later.
    pub made_by_provider: bool,
}

impl SsoLink {
    /// The `sso` object of the recovery answers.
    pub fn to_json(&self, removed: bool) -> Value {
        json!({ "account": self.account, "linked_at": self.linked_at, "removed": removed })
    }
}

pub async fn get(conn: &mut PgConnection, user_id: Uuid) -> Result<Option<SsoLink>, sqlx::Error> {
    // Account and link of a first login are written in one transaction. `role_from_provider`
    // does not tell: it ends when an administrator gives another role.
    sqlx::query_as(
        "SELECT i.label, i.created_at, i.created_at = u.created_at AS made_by_provider
         FROM oidc_identities i JOIN users u ON u.id = i.user_id WHERE i.user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await
}

/// Somebody else sets a new password, as after a theft: whoever knew the old
/// one may have linked an account of their own. The link of an account the
/// provider made is its owner's, and its normal way in, so that one stays.
///
/// Returns the `sso` object of the answer. The account must have a password.
pub async fn remove_for_reset(conn: &mut PgConnection, user_id: Uuid) -> Result<Option<Value>, sqlx::Error> {
    let Some(l) = get(conn, user_id).await? else { return Ok(None) };
    let gone = !l.made_by_provider;
    if gone {
        sqlx::query("DELETE FROM oidc_identities WHERE user_id = $1").bind(user_id).execute(conn).await?;
    }
    Ok(Some(l.to_json(gone)))
}
