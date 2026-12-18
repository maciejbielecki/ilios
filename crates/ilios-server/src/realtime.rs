//! WebSocket hub: `GET /api/v1/ws` authenticated by the session cookie (with
//! an Origin check against cross-site WebSocket hijacking) or a one-time
//! ticket from `POST /auth/ws-ticket` (`?ticket=`, valid 30 s). Pushes
//! `{"type","ts","data"}` frames for bus events the user may see, a
//! `{"type":"ping"}` every 30 s, and `{"type":"lagged","data":{"missed":n}}`
//! when the client fell behind (it should re-fetch). The session/token is
//! re-validated on every ping; the socket closes when it is no longer valid.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;

use crate::auth::{AuthContext, AuthVia};
use crate::crypto::{random_token, sha256};
use crate::error::ApiError;
use crate::state::AppState;

/// Ticket lifetime.
pub const TICKET_TTL: Duration = Duration::from_secs(30);
/// Ping / re-validation interval.
pub const PING_INTERVAL: Duration = Duration::from_secs(30);

/// One-time WebSocket tickets (only hashes are kept).
#[derive(Default)]
pub struct Tickets {
    map: Mutex<HashMap<[u8; 32], (AuthContext, Instant)>>,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tickets")
    }
}

impl Tickets {
    /// Issue a ticket for `ctx`.
    pub fn issue(&self, ctx: AuthContext) -> String {
        let t = random_token(32);
        if let Ok(mut m) = self.map.lock() {
            m.retain(|_, (_, at)| at.elapsed() < TICKET_TTL);
            m.insert(sha256(t.as_bytes()), (ctx, Instant::now()));
        }
        t
    }

    /// Redeem a ticket (one time).
    pub fn take(&self, ticket: &str) -> Option<AuthContext> {
        let mut m = self.map.lock().ok()?;
        let (ctx, at) = m.remove(&sha256(ticket.as_bytes()))?;
        (at.elapsed() < TICKET_TTL).then_some(ctx)
    }

    pub fn prune(&self) {
        if let Ok(mut m) = self.map.lock() {
            m.retain(|_, (_, at)| at.elapsed() < TICKET_TTL);
        }
    }
}

#[derive(Deserialize)]
pub struct WsQuery {
    ticket: Option<String>,
}

/// Same-origin check for cookie-authenticated upgrades.
fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true; // non-browser client
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
    let o = origin.trim_end_matches('/');
    let o_host = o.split_once("://").map(|(_, h)| h).unwrap_or("");
    o_host.eq_ignore_ascii_case(host)
}

/// `GET /api/v1/ws`.
pub async fn ws_handler(
    State(state): State<AppState>,
    Query(q): Query<WsQuery>,
    upgrade: WebSocketUpgrade,
    mut parts: Parts,
) -> Result<Response, ApiError> {
    let ctx = match q.ticket {
        Some(t) => state.tickets.take(&t).ok_or_else(|| ApiError::unauthenticated("invalid or expired WebSocket ticket"))?,
        None => {
            if !origin_ok(&parts.headers) {
                return Err(ApiError::forbidden("cross-origin WebSocket request refused"));
            }
            AuthContext::from_request_parts(&mut parts, &state).await?
        }
    };
    Ok(upgrade.max_message_size(64 * 1024).on_upgrade(move |socket| run(state, ctx, socket)).into_response())
}

/// Is the credential behind `ctx` still valid?
async fn still_valid(state: &AppState, ctx: &AuthContext) -> bool {
    let q = match &ctx.via {
        AuthVia::Session { session_id, .. } => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
              WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND s.idle_expires_at > now() AND NOT u.disabled)",
        )
        .bind(*session_id),
        AuthVia::ApiToken { token_id } => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM api_tokens t JOIN users u ON u.id = t.user_id
              WHERE t.id = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) AND NOT u.disabled)",
        )
        .bind(*token_id),
    };
    q.fetch_one(&state.db).await.unwrap_or(false)
}

async fn run(state: AppState, ctx: AuthContext, socket: WebSocket) {
    let (mut tx, mut rx) = socket.split();
    let mut bus = state.bus.subscribe();
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
    let hello = json!({ "type": "hello", "ts": Utc::now().to_rfc3339(), "data": { "user_id": ctx.user_id } });
    if tx.send(Message::Text(hello.to_string().into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            ev = bus.recv() => {
                let frame = match ev {
                    Ok(ev) => {
                        if !ctx.has(ev.required_permission()) { continue; }
                        ev.to_frame(Utc::now())
                    }
                    Err(RecvError::Lagged(n)) => json!({ "type": "lagged", "ts": Utc::now().to_rfc3339(), "data": { "missed": n } }),
                    Err(RecvError::Closed) => break,
                };
                if tx.send(Message::Text(frame.to_string().into())).await.is_err() { break; }
            }
            _ = ping.tick() => {
                if !still_valid(&state, &ctx).await {
                    let _ = tx.send(Message::Close(Some(CloseFrame { code: 4401, reason: "session ended".into() }))).await;
                    break;
                }
                let f = json!({ "type": "ping", "ts": Utc::now().to_rfc3339() });
                if tx.send(Message::Text(f.to_string().into())).await.is_err() { break; }
            }
            msg = rx.next() => {
                match msg {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {} // client messages are ignored
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn origin_check() {
        let mut h = HeaderMap::new();
        assert!(origin_ok(&h));
        h.insert(header::HOST, HeaderValue::from_static("ilios.example:8443"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://ilios.example:8443"));
        assert!(origin_ok(&h));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!origin_ok(&h));
    }
}
