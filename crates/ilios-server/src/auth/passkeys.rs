//! Passkeys of users: storage and the checks around [`super::webauthn`].
//!
//! A passkey is a second factor after the password, and with user
//! verification (PIN, fingerprint, face) a complete login by itself.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::alerts::{self, SelfAlert};
use super::webauthn::challenge::{Challenges, LIFETIME, Purpose};
use super::webauthn::{self, AssertionCredential, EXPIRED, RegistrationCredential, RelyingParty, b64, cose};
use crate::error::ApiError;
use crate::notify_service::K_PUBLIC_BASE_URL;
use crate::state::AppState;

/// Passkeys one user may have.
pub const MAX_PER_USER: i64 = 20;
/// Hints a browser may give; others are dropped.
const TRANSPORTS: [&str; 7] = ["usb", "nfc", "ble", "smart-card", "hybrid", "cable", "internal"];

/// The web address passkeys belong to (`notifications.public_base_url`).
pub fn relying_party(state: &AppState) -> Result<RelyingParty, ApiError> {
    RelyingParty::from_public_url(&state.settings.get_string(K_PUBLIC_BASE_URL)).map_err(|why| {
        ApiError::conflict(
            "passkeys_unavailable",
            format!("{why}; an administrator enters the address people open ILIOS under in the setting {K_PUBLIC_BASE_URL}"),
        )
    })
}

fn challenges(state: &AppState) -> std::sync::Arc<Challenges> {
    state.ext.get_or_insert_with(Challenges::default)
}

/// A row of `passkeys` as its owner sees it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Passkey {
    pub id: Uuid,
    pub name: String,
    pub rp_id: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

pub const COLUMNS: &str = "id, name, rp_id, created_at, last_used_at";

impl Passkey {
    /// `usable` is false when ILIOS got another address since.
    pub fn to_json(&self, rp: Option<&RelyingParty>) -> Value {
        json!({
            "id": self.id, "name": self.name, "created_at": self.created_at, "last_used_at": self.last_used_at,
            "address": self.rp_id, "usable": rp.is_some_and(|r| r.id == self.rp_id),
        })
    }
}

/// `[{type, id, transports}]` of the user's passkeys for `rp`.
async fn descriptors(db: &PgPool, user_id: Uuid, rp: &RelyingParty) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<(Vec<u8>, Vec<String>)> =
        sqlx::query_as("SELECT credential_id, transports FROM passkeys WHERE user_id = $1 AND rp_id = $2 ORDER BY created_at")
            .bind(user_id)
            .bind(&rp.id)
            .fetch_all(db)
            .await?;
    Ok(rows.iter().map(|(id, t)| json!({ "type": "public-key", "id": b64(id), "transports": t })).collect())
}

/// Options for `navigator.credentials.create()`.
pub async fn creation_options(state: &AppState, user_id: Uuid, username: &str, session_id: Uuid) -> Result<Value, ApiError> {
    let rp = relying_party(state)?;
    let display: String = sqlx::query_scalar("SELECT display_name FROM users WHERE id = $1").bind(user_id).fetch_one(&state.db).await?;
    let algs: Vec<Value> = cose::ALGORITHMS.iter().map(|a| json!({ "type": "public-key", "alg": a })).collect();
    Ok(json!({ "publicKey": {
        "rp": { "id": rp.id, "name": state.settings.get_string("ui.instance_name") },
        "user": {
            "id": b64(user_id.as_bytes()), "name": username,
            "displayName": if display.is_empty() { username } else { &display },
        },
        "challenge": b64(&challenges(state).issue(Purpose::Register, session_id.as_bytes())),
        "pubKeyCredParams": algs,
        "timeout": LIFETIME.as_millis() as u64,
        "attestation": "none",
        "excludeCredentials": descriptors(&state.db, user_id, &rp).await?,
        "authenticatorSelection": { "residentKey": "preferred", "userVerification": "preferred" },
    } }))
}

/// Options for `navigator.credentials.get()`. Without a user the browser
/// offers every passkey it has for this address.
pub async fn request_options(state: &AppState, purpose: Purpose, bound_to: &[u8], user_id: Option<Uuid>) -> Result<Value, ApiError> {
    let rp = relying_party(state)?;
    let allow = match user_id {
        Some(u) => descriptors(&state.db, u, &rp).await?,
        None => Vec::new(),
    };
    if user_id.is_some() && allow.is_empty() {
        return Err(ApiError::conflict("no_passkey", "this account has no passkey for this address"));
    }
    Ok(json!({ "publicKey": {
        "challenge": b64(&challenges(state).issue(purpose, bound_to)),
        "rpId": rp.id,
        "timeout": LIFETIME.as_millis() as u64,
        "allowCredentials": allow,
        "userVerification": if purpose == Purpose::Login { "required" } else { "preferred" },
    } }))
}

/// Check the answer to [`creation_options`] and store the passkey.
pub async fn register(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    session_id: Uuid,
    name: &str,
    c: &RegistrationCredential,
) -> Result<Passkey, ApiError> {
    let rp = relying_party(state)?;
    let ch = challenges(state);
    let (new, challenge) = webauthn::verify_registration(c, &rp, |x| ch.valid(Purpose::Register, session_id.as_bytes(), x))
        .map_err(|m| ApiError::validation("credential", m))?;
    if !ch.consume(&challenge) {
        return Err(ApiError::validation("credential", EXPIRED));
    }
    let transports: Vec<&str> = TRANSPORTS.into_iter().filter(|t| c.response.transports.iter().any(|x| x == t)).collect();
    let row: Option<Passkey> = sqlx::query_as(sqlf!(
        "INSERT INTO passkeys (id, user_id, name, credential_id, public_key, sign_count, transports, rp_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (credential_id) DO NOTHING RETURNING {COLUMNS}"
    ))
    .bind(Uuid::now_v7())
    .bind(user_id)
    .bind(name)
    .bind(&new.credential_id)
    .bind(&new.public_key)
    .bind(i64::from(new.sign_count))
    .bind(&transports)
    .bind(&rp.id)
    .fetch_optional(conn)
    .await?;
    row.ok_or_else(|| ApiError::conflict("passkey_exists", "this passkey is already registered"))
}

/// A passkey that proved itself.
#[derive(Debug, Clone)]
pub struct Used {
    pub id: Uuid,
    pub name: String,
    pub user_id: Uuid,
    pub user_verified: bool,
}

/// Why a passkey was refused; `user_id` when the passkey is known.
#[derive(Debug)]
pub struct Refused {
    pub user_id: Option<Uuid>,
    pub reason: &'static str,
}

impl Refused {
    pub fn error(&self) -> ApiError {
        ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "passkey_rejected", format!("the passkey was not accepted: {}", self.reason))
    }
}

/// Check the answer to [`request_options`] with the same `purpose`,
/// `bound_to` and `user_id`.
pub async fn authenticate(
    state: &AppState,
    purpose: Purpose,
    bound_to: &[u8],
    user_id: Option<Uuid>,
    c: &AssertionCredential,
    ip: Option<&str>,
) -> Result<Result<Used, Refused>, ApiError> {
    let rp = relying_party(state)?;
    let row: Option<(Uuid, String, Uuid, Vec<u8>, String)> = sqlx::query_as(
        "SELECT p.id, p.name, p.user_id, p.public_key, u.username FROM passkeys p JOIN users u ON u.id = p.user_id
         WHERE p.credential_id = $1 AND p.rp_id = $2 AND ($3::uuid IS NULL OR p.user_id = $3)",
    )
    .bind(&c.raw_id.0)
    .bind(&rp.id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((id, name, owner, key, username)) = row else {
        return Ok(Err(Refused { user_id: None, reason: "it is not registered here" }));
    };
    let refused = |reason| Ok(Err(Refused { user_id: Some(owner), reason }));
    // the browser chose the account: the passkey must name it too
    let handle = c.response.user_handle.as_ref().map(|h| h.0.as_slice());
    if handle.map_or(user_id.is_none(), |h| h != owner.as_bytes()) {
        return refused("it belongs to another account");
    }
    let ch = challenges(state);
    let (a, challenge) = match webauthn::verify_assertion(c, &rp, &key, |x| ch.valid(purpose, bound_to, x)) {
        Ok(v) => v,
        Err(reason) => return refused(reason),
    };
    if purpose == Purpose::Login && !a.user_verified {
        return refused("a PIN, fingerprint or face check is needed to log in without a password");
    }
    if !ch.consume(&challenge) {
        return refused(EXPIRED);
    }
    // a counter that does not grow means that two devices hold the same key
    let counted = sqlx::query(
        "UPDATE passkeys SET sign_count = $2, last_used_at = now() WHERE id = $1 AND ($2 > sign_count OR ($2 = 0 AND sign_count = 0))",
    )
    .bind(id)
    .bind(i64::from(a.sign_count))
    .execute(&state.db)
    .await?
    .rows_affected();
    if counted == 0 {
        alerts::raise(state, SelfAlert::PasskeyCloned { username, passkey: name, ip: ip.map(str::to_string) });
        return refused("it may have been copied; remove it and register it again");
    }
    Ok(Ok(Used { id, name, user_id: owner, user_verified: a.user_verified }))
}

/// Whether anybody can log in with a passkey under the present address.
pub async fn in_use(state: &AppState) -> Result<bool, sqlx::Error> {
    let Ok(rp) = relying_party(state) else { return Ok(false) };
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM passkeys WHERE rp_id = $1)").bind(&rp.id).fetch_one(&state.db).await
}

/// Whether the user has an authenticator app (TOTP).
pub async fn has_app(db: &PgPool, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT mfa_secret_enc IS NOT NULL FROM users WHERE id = $1").bind(user_id).fetch_one(db).await
}

/// Second factors the user can answer with: `totp`, `passkey`, `recovery_code`.
pub async fn second_factors(state: &AppState, user_id: Uuid) -> Result<Vec<&'static str>, sqlx::Error> {
    let rp = relying_party(state).ok().map(|r| r.id);
    let (totp, passkey, recovery): (bool, bool, bool) = sqlx::query_as(
        "SELECT mfa_secret_enc IS NOT NULL, EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id AND p.rp_id = $2),
                mfa_recovery_hashes <> '{}' FROM users u WHERE id = $1",
    )
    .bind(user_id)
    .bind(rp)
    .fetch_one(&state.db)
    .await?;
    Ok([("totp", totp), ("passkey", passkey), ("recovery_code", recovery)].into_iter().filter(|(_, on)| *on).map(|(n, _)| n).collect())
}

/// Bring `users.mfa_enabled` in line after a second factor was removed. With
/// the last one gone the recovery codes go too. Returns whether MFA is still on.
pub async fn factor_removed(conn: &mut PgConnection, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE users u SET mfa_enabled = f.any, mfa_recovery_hashes = CASE WHEN f.any THEN u.mfa_recovery_hashes ELSE '{}' END,
                updated_at = now()
         FROM (SELECT x.mfa_secret_enc IS NOT NULL OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = x.id) AS any
               FROM users x WHERE x.id = $1) f
         WHERE u.id = $1 RETURNING u.mfa_enabled",
    )
    .bind(user_id)
    .fetch_one(conn)
    .await
}

/// Number of passkeys that open the account, for whoever changes its password.
pub async fn count(conn: &mut PgConnection, user_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id = $1").bind(user_id).fetch_one(conn).await
}

/// Remove every second factor of a user (administrator, command line).
pub async fn reset_mfa(conn: &mut PgConnection, user_id: Uuid) -> Result<u64, sqlx::Error> {
    let n = sqlx::query("DELETE FROM passkeys WHERE user_id = $1").bind(user_id).execute(&mut *conn).await?.rows_affected();
    sqlx::query("UPDATE users SET mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL WHERE id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    factor_removed(conn, user_id).await?;
    Ok(n)
}
