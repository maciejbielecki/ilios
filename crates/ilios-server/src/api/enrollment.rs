//! Enrollment tokens (`agents:enroll`). The secret is shown once, inside the
//! `ILIOS1.` bundle; only its SHA-256 is stored.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use super::common::{PageParams, Paginated, bounded};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::crypto::{random_token, sha256};
use crate::error::{ApiError, ApiResult, Json, Path, Query};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/enrollment-tokens", get(list).post(create)).route("/enrollment-tokens/{id}", delete(revoke))
}

const SELECT: &str = "SELECT t.id, t.name, t.token_prefix, t.system_id, s.name AS system_name, t.max_uses, t.uses, t.expires_at,
    t.created_by, t.created_at, t.revoked_at FROM enrollment_tokens t JOIN systems s ON s.id = t.system_id";

fn to_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    let max_uses: i32 = r.try_get("max_uses")?;
    let uses: i32 = r.try_get("uses")?;
    let expires_at: DateTime<Utc> = r.try_get("expires_at")?;
    let revoked_at: Option<DateTime<Utc>> = r.try_get("revoked_at")?;
    let status = if revoked_at.is_some() {
        "revoked"
    } else if uses >= max_uses {
        "used"
    } else if expires_at <= Utc::now() {
        "expired"
    } else {
        "active"
    };
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?, "name": r.try_get::<String, _>("name")?,
        "token_prefix": r.try_get::<String, _>("token_prefix")?, "system_id": r.try_get::<Uuid, _>("system_id")?,
        "system_name": r.try_get::<String, _>("system_name")?, "max_uses": max_uses, "uses": uses,
        "expires_at": expires_at, "created_by": r.try_get::<Option<Uuid>, _>("created_by")?,
        "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?, "revoked_at": revoked_at, "status": status,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    system_id: Option<Uuid>,
}

async fn list(
    _a: Authorized<perm::AgentsEnroll>,
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
    Query(p): Query<PageParams>,
) -> ApiResult<impl IntoResponse> {
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM enrollment_tokens WHERE ($1::uuid IS NULL OR system_id = $1)")
        .bind(q.system_id)
        .fetch_one(&st.db)
        .await?;
    let rows = sqlx::query(sqlf!("{SELECT} WHERE ($1::uuid IS NULL OR t.system_id = $1) ORDER BY t.created_at DESC LIMIT $2 OFFSET $3"))
        .bind(q.system_id)
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let items = rows.iter().map(to_json).collect::<Result<Vec<_>, _>>()?;
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    system_id: Uuid,
    name: Option<String>,
    max_uses: Option<i32>,
    expires_in_hours: Option<i64>,
}

/// Enrollment commands embedding the bundle, for an agent already installed
/// from the packages (one command per line). The Windows block starts with
/// comment lines saying so and giving the one command for a host where the
/// agent is not installed yet. The commands follow what the packages
/// install and print:
/// * Windows (MSI, `packaging/windows/install-agent.ps1`): binary
///   `%ProgramFiles%\ILIOS\ilios-agent.exe`; enroll elevated, re-apply the
///   ACL of the state folder (SYSTEM and Administrators full, the service
///   account modify, no inheritance: `docs/install/INSTALL.md` §9.2 and step
///   4 of `install-agent.ps1`), hand the state files back to
///   `NT SERVICE\ilios-agent` (`icacls … /reset`), start.
/// * Linux (.deb/.rpm, `scripts/install/install-agent.sh`): enroll as the
///   `ilios-agent` system user so the identity files belong to it, then
///   enable and start both units.
///
/// The response is the only place the bundle appears: it is never written
/// to the audit log or the server log.
pub fn install_commands(bundle: &str) -> Value {
    /// The state folder's own ACL; the `/reset` line after it makes the files
    /// written by the elevated enrollment inherit it.
    const WINDOWS_STATE_ACL: &str = "icacls \"$env:ProgramData\\ILIOS\\agent\\state\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \
         /grant:r \"*S-1-5-32-544:(OI)(CI)F\" /grant:r \"NT SERVICE\\ilios-agent:(OI)(CI)M\"";
    let windows = [
        "# Elevated PowerShell (Run as Administrator).".to_string(),
        "# Agent not installed on this host yet? In the release folder run only this line instead:".to_string(),
        format!("#   .\\install\\install-agent.ps1 -Bundle '{bundle}'"),
        "# Agent already installed (MSI, or install-agent.ps1 -NoEnroll): run the four lines below, one at a time.".to_string(),
        // The bundle goes through stdin so it never appears in a process listing.
        format!("'{bundle}' | & \"$env:ProgramFiles\\ILIOS\\ilios-agent.exe\" enroll --bundle-stdin"),
        WINDOWS_STATE_ACL.to_string(),
        "icacls \"$env:ProgramData\\ILIOS\\agent\\state\\*\" /reset /T /C /Q".to_string(),
        "& \"$env:ProgramFiles\\ILIOS\\ilios-agent.exe\" service start".to_string(),
    ];
    let linux = [
        format!("printf '%s\\n' '{bundle}' | sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin"),
        "sudo systemctl enable --now ilios-agent-helper ilios-agent".to_string(),
    ];
    json!({ "windows": windows.join("\n"), "linux": linux.join("\n") })
}

async fn create(
    auth: Authorized<perm::AgentsEnroll>,
    State(st): State<AppState>,
    Json(b): Json<CreateBody>,
) -> ApiResult<impl IntoResponse> {
    let name = bounded("name", b.name.as_deref().unwrap_or(""), 128)?;
    let max_uses = b.max_uses.unwrap_or(1);
    if !(1..=10_000).contains(&max_uses) {
        return Err(ApiError::validation("max_uses", "max_uses must be between 1 and 10000"));
    }
    let hours = b.expires_in_hours.unwrap_or_else(|| st.settings.get_i64("enrollment.default_expiry_hours"));
    if !(1..=8760).contains(&hours) {
        return Err(ApiError::validation("expires_in_hours", "expires_in_hours must be between 1 and 8760"));
    }
    let token = random_token(32);
    let bundle = ilios_pki::EnrollmentBundle::new(&st.config.server.public_grpc_url, &st.pki.ca_fingerprint(), token.clone())
        .map_err(|e| ApiError::internal(format!("building the enrollment bundle: {e}")))?
        .encode();
    let id = Uuid::now_v7();
    let mut tx = st.db.begin().await?;
    let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM systems WHERE id = $1)").bind(b.system_id).fetch_one(&mut *tx).await?;
    if !ok {
        return Err(ApiError::validation("system_id", "system does not exist"));
    }
    sqlx::query(
        "INSERT INTO enrollment_tokens (id, name, token_hash, token_prefix, system_id, max_uses, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(&name)
    .bind(sha256(token.as_bytes()).to_vec())
    .bind(token.chars().take(8).collect::<String>())
    .bind(b.system_id)
    .bind(max_uses)
    .bind(Utc::now() + Duration::hours(hours))
    .bind(auth.user_id)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &auth.audit("enrollment_token.create").target("enrollment_token", id).details(json!({
            "system_id": b.system_id, "name": name, "max_uses": max_uses, "expires_in_hours": hours,
        })),
    )
    .await?;
    let row = sqlx::query(sqlf!("{SELECT} WHERE t.id = $1")).bind(id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, axum::Json(json!({ "record": to_json(&row)?, "bundle": bundle, "install": install_commands(&bundle) }))))
}

async fn revoke(auth: Authorized<perm::AgentsEnroll>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE enrollment_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM enrollment_tokens WHERE id = $1)").bind(id).fetch_one(&mut *tx).await?;
        if !exists {
            return Err(ApiError::not_found("enrollment token"));
        }
    }
    audit::append(&mut tx, &auth.audit("enrollment_token.revoke").target("enrollment_token", id)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
