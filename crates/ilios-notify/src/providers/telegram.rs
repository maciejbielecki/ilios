//! Telegram Bot API `sendMessage` with HTML parse mode.
//!
//! Verified against <https://core.telegram.org/bots/api> (sendMessage,
//! formatting options / HTML style, ResponseParameters.retry_after).

use async_trait::async_trait;
use ilios_core::Severity;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};
use crate::format::{escape_telegram_html, link_url, severity_emoji, truncate_chars};
use crate::http::{ChannelOptions, HttpReply, HttpTransport, classify_status, join_segments, parse_service_url, retry_after};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "telegram",
        label: "Telegram",
        description: "Messages from a Telegram bot to a user, group or channel (Bot API sendMessage).",
        fields: vec![
            field("bot_token", FieldType::String, "Bot token", "Token from @BotFather, e.g. 123456:ABC-DEF…").required().secret(),
            field(
                "chat_id",
                FieldType::String,
                "Chat ID",
                "Numeric chat id (groups are negative, e.g. -1001234567890) or @channelusername.",
            )
            .required(),
            field(
                "message_thread_id",
                FieldType::Integer { min: 1, max: i64::MAX },
                "Topic (thread) ID",
                "Optional forum topic id in a supergroup.",
            ),
            field(
                "silent_low_severity",
                FieldType::Boolean,
                "Silent for info/low",
                "Deliver info and low severity messages without a notification sound.",
            )
            .default(json!(true)),
            field(
                "api_base_url",
                FieldType::String,
                "Bot API server",
                "Base URL of the Bot API; change only for a self-hosted telegram-bot-api server.",
            )
            .format("uri")
            .default(json!("https://api.telegram.org")),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// Telegram channel.
pub struct TelegramChannel {
    http: HttpTransport,
    url: Url,
    chat_id: Value,
    thread_id: Option<i64>,
    silent_low: bool,
}

impl TelegramChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let token = c.req_str("bot_token")?;
        if token.chars().any(|ch| ch.is_whitespace() || ch == '/' || ch == '?' || ch == '#') {
            return Err(NotifyError::InvalidConfig("bot_token contains invalid characters".into()));
        }
        let chat = c.req_str("chat_id")?;
        let chat_id = match chat.parse::<i64>() {
            Ok(n) => json!(n),
            Err(_) if chat.starts_with('@') && chat.len() > 1 => json!(chat),
            Err(_) => {
                return Err(NotifyError::InvalidConfig("chat_id must be a number or @channelusername".into()));
            }
        };
        let base = parse_service_url("api_base_url", &c.req_str("api_base_url")?)?;
        let url = join_segments(&base, &[&format!("bot{token}"), "sendMessage"])?;
        // The part after ':' is the actual secret; redact it on its own as well.
        let secret_part = token.split_once(':').map(|(_, s)| s).unwrap_or(&token);
        let redactor = Redactor::new([token.as_str(), &format!("bot{token}"), secret_part]);
        Ok(TelegramChannel {
            http: HttpTransport::new(opts, redactor, c.raw_str("tls_ca_pem").as_deref())?,
            url,
            chat_id,
            thread_id: c.int("message_thread_id"),
            silent_low: c.bool("silent_low_severity"),
        })
    }

    /// The request body for a notification (exposed for tests).
    pub fn payload(&self, n: &Notification) -> Value {
        let mut p = json!({
            "chat_id": self.chat_id,
            "text": render(n),
            "parse_mode": "HTML",
            "link_preview_options": { "is_disabled": true },
            "disable_notification": self.silent_low && n.severity <= Severity::Low,
        });
        if let Some(t) = self.thread_id {
            p["message_thread_id"] = json!(t);
        }
        p
    }
}

/// Telegram HTML text, kept well under the 4096-character limit.
pub fn render(n: &Notification) -> String {
    let e = escape_telegram_html;
    let mut t = format!(
        "{} <b>{}</b>\n<i>{} · {}</i>\n",
        severity_emoji(n.severity),
        e(&truncate_chars(&n.subject(), 256)),
        e(n.trigger.label()),
        n.ts.format("%Y-%m-%d %H:%M:%S UTC")
    );
    if !n.body.trim().is_empty() {
        t.push('\n');
        t.push_str(&e(&truncate_chars(n.body.trim_end(), 2500)));
        t.push('\n');
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        t.push('\n');
        for f in fields.iter().take(15) {
            t.push_str(&format!("<b>{}:</b> {}\n", e(&truncate_chars(&f.label, 40)), e(&truncate_chars(&f.value, 120))));
        }
    }
    if let Some(u) = link_url(n) {
        t.push_str(&format!("\n<a href=\"{}\">Open in ILIOS</a>", e(&u)));
    }
    t
}

fn classify(reply: &HttpReply) -> Result<(), NotifyError> {
    let j = reply.json();
    let desc = j.as_ref().and_then(|j| j.get("description")).and_then(Value::as_str).map(snippet).unwrap_or_else(|| snippet(&reply.body));
    match reply.status {
        200..=299 => {
            if j.as_ref().and_then(|j| j.get("ok")).and_then(Value::as_bool) == Some(true) {
                Ok(())
            } else {
                Err(NotifyError::Rejected { status: reply.status, body_snippet: desc })
            }
        }
        // 401: bad token; 404: Telegram's answer for a malformed/unknown bot token
        // path; 403: bot blocked by the user or removed from the chat.
        401 | 403 | 404 => Err(NotifyError::Auth { detail: format!("Telegram HTTP {}: {desc}", reply.status) }),
        429 => Err(NotifyError::RateLimited { retry_after: retry_after(reply), detail: desc }),
        _ => classify_status(reply).map_err(|e| match e {
            NotifyError::Rejected { status, .. } => NotifyError::Rejected { status, body_snippet: desc.clone() },
            other => other,
        }),
    }
}

#[async_trait]
impl Channel for TelegramChannel {
    fn kind(&self) -> &'static str {
        "telegram"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let body = self.payload(n);
        let (reply, attempts) = self.http.send(&self.url, |c| c.post(self.url.clone()).json(&body), classify).await?;
        let id = reply.json().and_then(|j| j.pointer("/result/message_id").map(|v| v.to_string()));
        Ok(DeliveryReceipt { attempts, detail: "message sent".into(), provider_message_id: id, ..Default::default() })
    }
}
