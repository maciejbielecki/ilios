//! Matrix client-server API: `PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}`.
//!
//! Verified against <https://spec.matrix.org/latest/client-server-api/>
//! (Bearer access token — the query-string form is deprecated; `errcode`/`error`;
//! `M_LIMIT_EXCEEDED` with `Retry-After` / `retry_after_ms`; idempotent `txnId`).

use async_trait::async_trait;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};
use crate::format::{escape_html, link_url, render_plain, severity_emoji, severity_hex, truncate_chars};
use crate::http::{ChannelOptions, HttpReply, HttpTransport, classify_status, join_segments, parse_service_url};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "matrix",
        label: "Matrix",
        description: "Sends a message to a Matrix room (Element, …) as a bot user.",
        fields: vec![
            field("homeserver_url", FieldType::String, "Homeserver URL", "Client-server API base, e.g. https://matrix.example.org.")
                .required()
                .format("uri"),
            field("access_token", FieldType::String, "Access token", "Access token of the bot user.").required().secret(),
            field(
                "room_id",
                FieldType::String,
                "Room ID",
                "Internal room id such as !AbCdEf:example.org (not an #alias). The bot must have joined it.",
            )
            .required(),
            field(
                "msgtype",
                FieldType::Enum(&["m.text", "m.notice"]),
                "Message type",
                "m.text notifies like a normal message; m.notice is the bot convention but many clients do not alert for notices.",
            )
            .default(json!("m.text")),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// Matrix channel.
pub struct MatrixChannel {
    http: HttpTransport,
    base: Url,
    token: String,
    room_id: String,
    msgtype: String,
}

impl MatrixChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let base = parse_service_url("homeserver_url", &c.req_str("homeserver_url")?)?;
        let token = c.req_str("access_token")?;
        let room_id = c.req_str("room_id")?;
        if !room_id.starts_with('!') || !room_id.contains(':') {
            return Err(NotifyError::InvalidConfig(
                "room_id must be an internal room id like !abc:server (aliases starting with # are not accepted)".into(),
            ));
        }
        Ok(MatrixChannel {
            http: HttpTransport::new(opts, Redactor::new([token.as_str()]), c.raw_str("tls_ca_pem").as_deref())?,
            base,
            token,
            room_id,
            msgtype: c.str("msgtype").unwrap_or_else(|| "m.text".into()),
        })
    }

    /// Request URL for a transaction id (exposed for tests).
    pub fn url(&self, txn: &str) -> Result<Url, NotifyError> {
        join_segments(&self.base, &["_matrix", "client", "v3", "rooms", &self.room_id, "send", "m.room.message", txn])
    }

    /// The event content for a notification (exposed for tests).
    pub fn payload(&self, n: &Notification) -> Value {
        json!({
            "msgtype": self.msgtype,
            "body": truncate_chars(&render_plain(n), 8000),
            "format": "org.matrix.custom.html",
            "formatted_body": render(n),
        })
    }
}

/// Matrix HTML subset (`data-mx-color`, `strong`, `em`, `ul`, `a`).
pub fn render(n: &Notification) -> String {
    let mut h = format!(
        "<strong><span data-mx-color=\"{}\">{} {}</span></strong><br>\n<em>{} · {}</em>",
        severity_hex(n.severity),
        severity_emoji(n.severity),
        escape_html(&truncate_chars(&n.subject(), 300)),
        escape_html(n.trigger.label()),
        n.ts.format("%Y-%m-%d %H:%M:%S UTC")
    );
    if !n.body.trim().is_empty() {
        h.push_str("<br>\n<p>");
        h.push_str(&escape_html(&truncate_chars(n.body.trim_end(), 4000)).replace('\n', "<br>\n"));
        h.push_str("</p>");
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        h.push_str("\n<ul>\n");
        for f in fields.iter().take(30) {
            h.push_str(&format!(
                "<li><strong>{}:</strong> {}</li>\n",
                escape_html(&truncate_chars(&f.label, 60)),
                escape_html(&truncate_chars(&f.value, 300))
            ));
        }
        h.push_str("</ul>");
    }
    if let Some(u) = link_url(n) {
        h.push_str(&format!("\n<p><a href=\"{}\">Open in ILIOS</a></p>", escape_html(&u)));
    }
    h
}

fn classify(reply: &HttpReply) -> Result<(), NotifyError> {
    classify_status(reply).map_err(|e| {
        let j = reply.json();
        let code = j.as_ref().and_then(|j| j.get("errcode")).and_then(Value::as_str).unwrap_or("");
        let msg = j.as_ref().and_then(|j| j.get("error")).and_then(Value::as_str).unwrap_or("");
        let detail = if code.is_empty() { snippet(&reply.body) } else { snippet(&format!("{code}: {msg}")) };
        match e {
            NotifyError::Auth { .. } => NotifyError::Auth { detail: format!("Matrix: {detail}") },
            NotifyError::RateLimited { retry_after, .. } => NotifyError::RateLimited { retry_after, detail },
            NotifyError::Rejected { .. } if code == "M_UNKNOWN_TOKEN" || code == "M_MISSING_TOKEN" => {
                NotifyError::Auth { detail: format!("Matrix: {detail}") }
            }
            NotifyError::Rejected { status, .. } => NotifyError::Rejected { status, body_snippet: detail },
            other => other,
        }
    })
}

#[async_trait]
impl Channel for MatrixChannel {
    fn kind(&self) -> &'static str {
        "matrix"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        // One transaction id per delivery, reused across retries: the homeserver
        // de-duplicates a retried PUT instead of posting the message twice.
        let txn = format!("ilios-{}-{}", n.id.simple(), Uuid::new_v4().simple());
        let url = self.url(&txn)?;
        let body = self.payload(n);
        let (reply, attempts) = self.http.send(&url, |c| c.put(url.clone()).bearer_auth(&self.token).json(&body), classify).await?;
        let id = reply.json().and_then(|j| j.get("event_id").and_then(Value::as_str).map(str::to_string));
        Ok(DeliveryReceipt { attempts, detail: "event sent".into(), provider_message_id: id, ..Default::default() })
    }
}
