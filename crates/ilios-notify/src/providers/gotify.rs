//! Gotify `POST /message` with an application token.
//!
//! Verified against the Gotify OpenAPI spec (`docs/spec.json` in
//! gotify/server): `X-Gotify-Key` application token header, `message`
//! required, `title`, `priority`, `extras` (`client::display`,
//! `client::notification`), error model `{error, errorCode, errorDescription}`.

use async_trait::async_trait;
use ilios_core::Severity;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};
use crate::format::{escape_markdown, link_url, severity_emoji, truncate_chars};
use crate::http::{ChannelOptions, HttpReply, HttpTransport, classify_status, join_segments, parse_service_url};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "gotify",
        label: "Gotify",
        description: "Push message to a self-hosted Gotify server.",
        fields: vec![
            field("server_url", FieldType::String, "Server URL", "Base URL of the Gotify server, e.g. https://gotify.example.org.")
                .required()
                .format("uri"),
            field("app_token", FieldType::String, "Application token", "Token of a Gotify application (Apps → Create).")
                .required()
                .secret(),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// Gotify priority for a severity (Android client: 0 silent, 1–3 low, 4–7 sound, ≥8 high-priority popup).
pub const fn priority(s: Severity) -> u8 {
    match s {
        Severity::Info => 2,
        Severity::Low => 4,
        Severity::Medium => 5,
        Severity::High => 8,
        Severity::Critical => 10,
    }
}

/// Gotify channel.
pub struct GotifyChannel {
    http: HttpTransport,
    url: Url,
    token: String,
}

impl GotifyChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let base = parse_service_url("server_url", &c.req_str("server_url")?)?;
        let token = c.req_str("app_token")?;
        Ok(GotifyChannel {
            http: HttpTransport::new(opts, Redactor::new([token.as_str()]), c.raw_str("tls_ca_pem").as_deref())?,
            url: join_segments(&base, &["message"])?,
            token,
        })
    }

    /// The request body for a notification (exposed for tests).
    pub fn payload(&self, n: &Notification) -> Value {
        let mut extras = json!({ "client::display": { "contentType": "text/markdown" } });
        if let Some(u) = link_url(n) {
            extras["client::notification"] = json!({ "click": { "url": u } });
        }
        json!({
            "title": truncate_chars(&format!("{} {}", severity_emoji(n.severity), n.subject()), 250),
            "message": render(n),
            "priority": priority(n.severity),
            "extras": extras,
        })
    }
}

/// Markdown message body (untrusted text escaped).
pub fn render(n: &Notification) -> String {
    let mut m = format!("**{}** · {}\n", n.trigger.label(), n.ts.format("%Y-%m-%d %H:%M:%S UTC"));
    if !n.body.trim().is_empty() {
        m.push('\n');
        m.push_str(&escape_markdown(&truncate_chars(n.body.trim_end(), 4000)).replace('\n', "  \n"));
        m.push('\n');
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        m.push('\n');
        for f in fields.iter().take(30) {
            m.push_str(&format!(
                "- **{}:** {}\n",
                escape_markdown(&truncate_chars(&f.label, 60)),
                escape_markdown(&truncate_chars(&f.value, 300))
            ));
        }
    }
    if let Some(u) = link_url(n) {
        m.push_str(&format!("\n[Open in ILIOS](<{u}>)\n"));
    }
    m
}

fn classify(reply: &HttpReply) -> Result<(), NotifyError> {
    classify_status(reply).map_err(|e| {
        let detail = reply
            .json()
            .and_then(|j| j.get("errorDescription").and_then(Value::as_str).map(snippet))
            .unwrap_or_else(|| snippet(&reply.body));
        match e {
            NotifyError::Auth { .. } => NotifyError::Auth { detail: format!("Gotify: {detail}") },
            NotifyError::Rejected { status, .. } => NotifyError::Rejected { status, body_snippet: detail },
            other => other,
        }
    })
}

#[async_trait]
impl Channel for GotifyChannel {
    fn kind(&self) -> &'static str {
        "gotify"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let body = self.payload(n);
        let (reply, attempts) =
            self.http.send(&self.url, |c| c.post(self.url.clone()).header("X-Gotify-Key", &self.token).json(&body), classify).await?;
        let id = reply.json().and_then(|j| j.get("id").map(|v| v.to_string()));
        Ok(DeliveryReceipt { attempts, detail: "message created".into(), provider_message_id: id, ..Default::default() })
    }
}
