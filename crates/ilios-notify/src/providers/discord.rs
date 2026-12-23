//! Discord webhook ("Execute Webhook") with one embed.
//!
//! Verified against <https://docs.discord.com/developers/resources/webhook>
//! (`POST /webhooks/{id}/{token}`, `wait`, `thread_id`, `allowed_mentions`,
//! max 10 embeds). Embed limits (title 256, description 4096, 25 fields,
//! name 256 / value 1024, footer 2048, 6000 total) follow Discord's
//! documented embed limits; we stay well below them.

use async_trait::async_trait;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor};
use crate::format::{escape_markdown, link_url, severity_color, severity_emoji, truncate_chars};
use crate::http::{ChannelOptions, HttpTransport, classify_status, parse_service_url};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "discord",
        label: "Discord",
        description: "Posts an embed to a Discord channel through a channel webhook.",
        fields: vec![
            field(
                "webhook_url",
                FieldType::String,
                "Webhook URL",
                "Channel settings → Integrations → Webhooks → Copy Webhook URL. Contains a secret token.",
            )
            .required()
            .secret()
            .format("uri"),
            field("username", FieldType::String, "Bot name", "Optional display name overriding the webhook's name."),
            field("avatar_url", FieldType::String, "Avatar URL", "Optional avatar image URL.").format("uri"),
            field("thread_id", FieldType::String, "Thread ID", "Optional id of a thread in the channel to post into."),
        ],
        extra_schema: None,
    }
}

/// Discord channel.
pub struct DiscordChannel {
    http: HttpTransport,
    url: Url,
    username: Option<String>,
    avatar_url: Option<String>,
}

impl DiscordChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let raw = c.req_str("webhook_url")?;
        let mut redactor = Redactor::new([raw.as_str()]);
        let mut url = parse_service_url("webhook_url", &raw).map_err(|e| redactor.redact_error(e))?;
        let segs: Vec<String> = url.path_segments().map(|s| s.map(str::to_string).collect()).unwrap_or_default();
        let pos = segs.iter().position(|s| s == "webhooks");
        let (id, token) = match pos {
            Some(p) if segs.len() >= p + 3 && !segs[p + 1].is_empty() && !segs[p + 2].is_empty() => {
                (segs[p + 1].clone(), segs[p + 2].clone())
            }
            _ => {
                return Err(NotifyError::InvalidConfig("webhook_url must look like https://discord.com/api/webhooks/{id}/{token}".into()));
            }
        };
        redactor.add(&token);
        redactor.add(&format!("{id}/{token}"));
        url.set_query(None);
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("wait", "true");
            if let Some(t) = c.str("thread_id") {
                if !t.chars().all(|ch| ch.is_ascii_digit()) {
                    return Err(NotifyError::InvalidConfig("thread_id must be numeric".into()));
                }
                q.append_pair("thread_id", &t);
            }
        }
        let avatar_url = c.str("avatar_url");
        if let Some(a) = &avatar_url {
            parse_service_url("avatar_url", a)?;
        }
        Ok(DiscordChannel {
            http: HttpTransport::new(opts, redactor, None)?,
            url,
            username: c.str("username").map(|u| truncate_chars(&u, 80)),
            avatar_url,
        })
    }

    /// The request body for a notification (exposed for tests).
    pub fn payload(&self, n: &Notification) -> Value {
        let mut fields = Vec::new();
        for f in n.display_fields().iter().take(20) {
            fields.push(json!({
                "name": truncate_chars(&escape_markdown(&truncate_chars(&f.label, 60)), 256),
                "value": truncate_chars(&escape_markdown(&truncate_chars(&f.value, 200)), 1024),
                "inline": f.value.chars().count() <= 40,
            }));
        }
        let mut description = format!("**{}**", n.trigger.label());
        if !n.body.trim().is_empty() {
            description.push_str("\n\n");
            description.push_str(&escape_markdown(&truncate_chars(n.body.trim_end(), 1500)));
        }
        let mut embed = json!({
            "title": truncate_chars(&format!("{} {}", severity_emoji(n.severity), n.subject()), 256),
            "description": truncate_chars(&description, 4096),
            "color": severity_color(n.severity),
            "fields": fields,
            "footer": { "text": format!("ILIOS · {} · {}", n.severity, n.trigger) },
            "timestamp": n.ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        });
        if let Some(u) = link_url(n) {
            embed["url"] = json!(u);
        }
        let mut p = json!({
            "embeds": [embed],
            // Never let telemetry text ping @everyone/@here, roles or users.
            "allowed_mentions": { "parse": [] },
        });
        if let Some(u) = &self.username {
            p["username"] = json!(u);
        }
        if let Some(a) = &self.avatar_url {
            p["avatar_url"] = json!(a);
        }
        p
    }
}

#[async_trait]
impl Channel for DiscordChannel {
    fn kind(&self) -> &'static str {
        "discord"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let body = self.payload(n);
        let (reply, attempts) = self.http.send(&self.url, |c| c.post(self.url.clone()).json(&body), classify_status).await?;
        let id = reply.json().and_then(|j| j.get("id").and_then(Value::as_str).map(str::to_string));
        Ok(DeliveryReceipt { attempts, detail: "message posted".into(), provider_message_id: id, ..Default::default() })
    }
}
