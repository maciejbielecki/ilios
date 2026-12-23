//! Slack: incoming webhook or bot token + `chat.postMessage`, Block Kit layout.
//!
//! Verified against <https://docs.slack.dev/reference/methods/chat.postMessage>
//! and <https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks>
//! (plain-text `ok` / error strings, `text` fallback with `blocks`, `Retry-After`).

use async_trait::async_trait;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};
use crate::format::{escape_slack, link_url, severity_emoji, truncate_chars};
use crate::http::{ChannelOptions, HttpReply, HttpTransport, classify_status, join_segments, parse_service_url, retry_after};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "slack",
        label: "Slack",
        description: "Posts a Block Kit message to Slack via an incoming webhook or a bot token (chat.postMessage).",
        fields: vec![
            field("mode", FieldType::Enum(&["webhook", "bot"]), "Mode", "Incoming webhook, or bot token + channel.")
                .default(json!("webhook")),
            field("webhook_url", FieldType::String, "Webhook URL", "Incoming webhook URL (mode = webhook). Contains a secret.")
                .secret()
                .format("uri"),
            field("bot_token", FieldType::String, "Bot token", "xoxb-… token with chat:write (mode = bot).").secret(),
            field("channel", FieldType::String, "Channel", "Channel id (C0123…) or name (mode = bot). The bot must be a member."),
            field(
                "api_base_url",
                FieldType::String,
                "API base URL",
                "Slack Web API base URL (mode = bot). Change only for testing or a proxy.",
            )
            .format("uri")
            .default(json!("https://slack.com/api")),
        ],
        extra_schema: Some(json!({
            "allOf": [
                { "if": { "properties": { "mode": { "const": "bot" } }, "required": ["mode"] },
                  "then": { "required": ["bot_token", "channel"] },
                  "else": { "required": ["webhook_url"] } }
            ]
        })),
    }
}

enum Mode {
    Webhook,
    Bot { token: String, channel: String },
}

/// Slack channel.
pub struct SlackChannel {
    http: HttpTransport,
    url: Url,
    mode: Mode,
}

impl SlackChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let mode = c.str("mode").unwrap_or_else(|| "webhook".into());
        let (url, mode, redactor) = if mode == "bot" {
            let token = c.str("bot_token").ok_or_else(|| NotifyError::InvalidConfig("bot_token is required in bot mode".into()))?;
            let channel = c.str("channel").ok_or_else(|| NotifyError::InvalidConfig("channel is required in bot mode".into()))?;
            if token.chars().any(char::is_whitespace) {
                return Err(NotifyError::InvalidConfig("bot_token contains whitespace".into()));
            }
            let base = parse_service_url("api_base_url", &c.req_str("api_base_url")?)?;
            let url = join_segments(&base, &["chat.postMessage"])?;
            let r = Redactor::new([token.as_str()]);
            (url, Mode::Bot { token, channel }, r)
        } else {
            let raw = c.str("webhook_url").ok_or_else(|| NotifyError::InvalidConfig("webhook_url is required in webhook mode".into()))?;
            let mut r = Redactor::new([raw.as_str()]);
            let url = parse_service_url("webhook_url", &raw).map_err(|e| r.redact_error(e))?;
            // https://hooks.slack.com/services/T…/B…/secret — the path is the credential.
            let path = url.path().trim_start_matches('/').to_string();
            if path.is_empty() {
                return Err(NotifyError::InvalidConfig("webhook_url has no path".into()));
            }
            r.add(&path);
            if let Some(last) = url.path_segments().and_then(|mut s| s.next_back()) {
                r.add(last);
            }
            (url, Mode::Webhook, r)
        };
        Ok(SlackChannel { http: HttpTransport::new(opts, redactor, None)?, url, mode })
    }

    /// The request body for a notification (exposed for tests).
    pub fn payload(&self, n: &Notification) -> Value {
        let mut p = json!({
            // Fallback text (notifications, screen readers) is mrkdwn too: escape it.
            "text": escape_slack(&truncate_chars(&format!("{} {}", severity_emoji(n.severity), n.subject()), 1000)),
            "blocks": blocks(n),
        });
        if let Mode::Bot { channel, .. } = &self.mode {
            p["channel"] = json!(channel);
            p["unfurl_links"] = json!(false);
            p["unfurl_media"] = json!(false);
        }
        p
    }
}

/// Block Kit blocks (header, body, fields, link button, context).
pub fn blocks(n: &Notification) -> Value {
    let mut blocks = vec![json!({
        "type": "header",
        "text": { "type": "plain_text", "text": truncate_chars(&format!("{} {}", severity_emoji(n.severity), n.subject()), 150), "emoji": true }
    })];
    let mut text = format!("*{}*", n.trigger.label());
    if !n.body.trim().is_empty() {
        text.push('\n');
        text.push_str(&escape_slack(&truncate_chars(n.body.trim_end(), 2000)));
    }
    blocks.push(json!({ "type": "section", "text": { "type": "mrkdwn", "text": truncate_chars(&text, 3000) } }));
    let fields: Vec<Value> = n
        .display_fields()
        .iter()
        .take(10)
        .map(|f| {
            json!({ "type": "mrkdwn", "text": truncate_chars(&format!("*{}*\n{}", escape_slack(&truncate_chars(&f.label, 60)), escape_slack(&truncate_chars(&f.value, 300))), 2000) })
        })
        .collect();
    if !fields.is_empty() {
        blocks.push(json!({ "type": "section", "fields": fields }));
    }
    if let Some(u) = link_url(n).filter(|u| u.len() <= 3000) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{ "type": "button", "text": { "type": "plain_text", "text": "Open in ILIOS" }, "url": u }]
        }));
    }
    blocks.push(json!({
        "type": "context",
        "elements": [{ "type": "mrkdwn", "text": format!("ILIOS · severity *{}* · {}", n.severity, n.ts.format("%Y-%m-%d %H:%M:%S UTC")) }]
    }));
    Value::Array(blocks)
}

const AUTH_ERRORS: [&str; 10] = [
    "invalid_auth",
    "not_authed",
    "token_revoked",
    "token_expired",
    "account_inactive",
    "invalid_token",
    "no_service",
    "no_service_id",
    "no_active_hooks",
    "team_disabled",
];

fn classify_webhook(reply: &HttpReply) -> Result<(), NotifyError> {
    let body = reply.body.trim();
    if (200..300).contains(&reply.status) {
        return Ok(());
    }
    if AUTH_ERRORS.contains(&body) {
        return Err(NotifyError::Auth { detail: format!("Slack: {body}") });
    }
    classify_status(reply)
}

fn classify_api(reply: &HttpReply) -> Result<(), NotifyError> {
    classify_status(reply)?;
    let j = reply.json().ok_or_else(|| NotifyError::Rejected { status: reply.status, body_snippet: snippet(&reply.body) })?;
    if j.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    let err = j.get("error").and_then(Value::as_str).unwrap_or("unknown_error").to_string();
    if AUTH_ERRORS.contains(&err.as_str()) {
        Err(NotifyError::Auth { detail: format!("Slack: {err}") })
    } else if err == "ratelimited" || err == "rate_limited" {
        Err(NotifyError::RateLimited { retry_after: retry_after(reply), detail: err })
    } else {
        Err(NotifyError::Rejected { status: reply.status, body_snippet: snippet(&err) })
    }
}

#[async_trait]
impl Channel for SlackChannel {
    fn kind(&self) -> &'static str {
        "slack"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let body = self.payload(n);
        match &self.mode {
            Mode::Webhook => {
                let (_, attempts) = self.http.send(&self.url, |c| c.post(self.url.clone()).json(&body), classify_webhook).await?;
                Ok(DeliveryReceipt { attempts, detail: "message posted".into(), provider_message_id: None, ..Default::default() })
            }
            Mode::Bot { token, .. } => {
                let (reply, attempts) =
                    self.http.send(&self.url, |c| c.post(self.url.clone()).bearer_auth(token).json(&body), classify_api).await?;
                let ts = reply.json().and_then(|j| j.get("ts").and_then(Value::as_str).map(str::to_string));
                Ok(DeliveryReceipt { attempts, detail: "message posted".into(), provider_message_id: ts, ..Default::default() })
            }
        }
    }
}
