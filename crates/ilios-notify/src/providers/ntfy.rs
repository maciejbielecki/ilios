//! ntfy publish: `POST {server}/{topic}` with title/priority/tags/click headers.
//!
//! Verified against <https://docs.ntfy.sh/publish/> (X-Title, X-Priority 1–5,
//! X-Tags emoji short codes, X-Click, Bearer access tokens / Basic auth,
//! UTF-8 or RFC 2047 encoded header values, 4096-byte message limit before
//! messages turn into attachments).

use async_trait::async_trait;
use base64::Engine as _;
use ilios_core::Severity;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor};
use crate::format::{link_url, rfc2047_encode, truncate_chars};
use crate::http::{ChannelOptions, HttpTransport, classify_status, join_segments, parse_service_url};
use crate::model::{DeliveryReceipt, Notification};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "ntfy",
        label: "ntfy",
        description: "Push notification through an ntfy server (ntfy.sh or self-hosted).",
        fields: vec![
            field("server_url", FieldType::String, "Server URL", "ntfy server base URL.").format("uri").default(json!("https://ntfy.sh")),
            field(
                "topic",
                FieldType::String,
                "Topic",
                "Topic name (letters, digits, - and _; max 64). Anyone who knows a public topic can read it.",
            )
            .required(),
            field("access_token", FieldType::String, "Access token", "Optional tk_… access token (Bearer).").secret(),
            field("username", FieldType::String, "Username", "Optional user for Basic auth (alternative to an access token)."),
            field("password", FieldType::String, "Password", "Password for Basic auth.").secret(),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// ntfy priority (1 min … 5 max) for a severity.
pub const fn priority(s: Severity) -> u8 {
    match s {
        Severity::Info => 2,
        Severity::Low | Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

/// Emoji short-code tag for a severity.
pub const fn severity_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "rotating_light",
        Severity::High => "warning",
        Severity::Medium => "large_orange_diamond",
        Severity::Low => "small_blue_diamond",
        Severity::Info => "information_source",
    }
}

enum Auth {
    None,
    Bearer(String),
    Basic(String),
}

/// ntfy channel.
pub struct NtfyChannel {
    http: HttpTransport,
    url: Url,
    auth: Auth,
}

/// Largest message we send inline (ntfy turns bigger bodies into attachments).
const MAX_MESSAGE_BYTES: usize = 3900;

impl NtfyChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let base = parse_service_url("server_url", &c.req_str("server_url")?)?;
        let topic = c.req_str("topic")?;
        if topic.len() > 64 || !topic.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
            return Err(NotifyError::InvalidConfig("topic may contain only letters, digits, - and _ (max 64)".into()));
        }
        let mut redactor = Redactor::default();
        let auth = match (c.raw_str("access_token"), c.str("username"), c.raw_str("password")) {
            (Some(_), Some(_), _) => {
                return Err(NotifyError::InvalidConfig("use either access_token or username/password, not both".into()));
            }
            (Some(t), None, _) => {
                redactor.add(&t);
                Auth::Bearer(t)
            }
            (None, Some(u), Some(p)) => {
                redactor.add(&p);
                let enc = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                redactor.add(&enc);
                Auth::Basic(enc)
            }
            (None, Some(_), None) => return Err(NotifyError::InvalidConfig("password is required with username".into())),
            (None, None, Some(_)) => return Err(NotifyError::InvalidConfig("username is required with password".into())),
            (None, None, None) => Auth::None,
        };
        Ok(NtfyChannel {
            http: HttpTransport::new(opts, redactor, c.raw_str("tls_ca_pem").as_deref())?,
            url: join_segments(&base, &[&topic])?,
            auth,
        })
    }

    /// Headers and body for a notification (exposed for tests).
    pub fn request_parts(&self, n: &Notification) -> (Vec<(&'static str, String)>, String) {
        let mut tags = vec![severity_tag(n.severity).to_string(), "ilios".to_string(), n.trigger.as_str().to_string()];
        tags.dedup();
        let mut headers = vec![
            ("X-Title", rfc2047_encode(&truncate_chars(&n.subject(), 200))),
            ("X-Priority", priority(n.severity).to_string()),
            ("X-Tags", tags.join(",")),
        ];
        if let Some(u) = link_url(n) {
            headers.push(("X-Click", u));
        }
        (headers, render(n))
    }
}

/// Plain-text message (the title travels in `X-Title`).
pub fn render(n: &Notification) -> String {
    let mut m = format!("{} · {}\n", n.trigger.label(), n.ts.format("%Y-%m-%d %H:%M:%S UTC"));
    if !n.body.trim().is_empty() {
        m.push('\n');
        m.push_str(n.body.trim_end());
        m.push('\n');
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        m.push('\n');
        for f in &fields {
            m.push_str(&format!("{}: {}\n", f.label, f.value));
        }
    }
    truncate_bytes(&m, MAX_MESSAGE_BYTES)
}

/// Truncate to at most `max` UTF-8 bytes on a character boundary (adds `…`).
fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\u{2026}", &s[..end])
}

#[async_trait]
impl Channel for NtfyChannel {
    fn kind(&self) -> &'static str {
        "ntfy"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let (headers, body) = self.request_parts(n);
        let build = |c: &reqwest::Client| {
            let mut r = c.post(self.url.clone()).header("Content-Type", "text/plain; charset=utf-8");
            for (k, v) in &headers {
                r = r.header(*k, v.as_str());
            }
            match &self.auth {
                Auth::None => r,
                Auth::Bearer(t) => r.bearer_auth(t),
                Auth::Basic(b) => r.header("Authorization", format!("Basic {b}")),
            }
            .body(body.clone())
        };
        let (reply, attempts) = self.http.send(&self.url, build, classify_status).await?;
        let id = reply.json().and_then(|j| j.get("id").and_then(Value::as_str).map(str::to_string));
        Ok(DeliveryReceipt { attempts, detail: "message published".into(), provider_message_id: id, ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_truncation() {
        let s = "ż".repeat(3000);
        let t = truncate_bytes(&s, MAX_MESSAGE_BYTES);
        assert!(t.len() <= MAX_MESSAGE_BYTES);
        assert!(t.ends_with('\u{2026}'));
    }
}
