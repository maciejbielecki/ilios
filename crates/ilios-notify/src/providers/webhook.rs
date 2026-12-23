//! Generic HTTP webhook: JSON envelope of the full notification (or a custom
//! body template), custom headers, optional HMAC-SHA256 signature.
//!
//! Default body:
//! ```json
//! {"event":"notification","version":1,"notification":{ ...Notification... }}
//! ```
//! Signature (when `secret` is set): `X-Ilios-Signature: sha256=<hex>` where
//! `<hex>` is HMAC-SHA256(secret, exact request body bytes). `X-Ilios-Timestamp`
//! carries the send time (Unix seconds); the body also contains the
//! notification `id` and `ts`, so receivers can reject replays.

use async_trait::async_trait;
use reqwest::Method;
use serde_json::{Value, json};
use url::Url;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor};
use crate::format::{link_url, render_plain};
use crate::http::{ChannelOptions, HttpTransport, classify_status, parse_service_url};
use crate::model::{DeliveryReceipt, Notification};

/// Placeholders available in `body_template` as `{{name}}`.
pub const TEMPLATE_PLACEHOLDERS: [&str; 16] = [
    "id",
    "trigger",
    "trigger_label",
    "severity",
    "title",
    "body",
    "subject",
    "url",
    "incident_ref",
    "system",
    "host",
    "os",
    "ts",
    "text",
    "fields_text",
    "notification_json",
];

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "webhook",
        label: "Webhook",
        description: "HTTP request with the notification as JSON (or a custom body) to any endpoint, optionally HMAC-signed.",
        fields: vec![
            field("url", FieldType::String, "URL", "http(s) endpoint. Do not put secrets in the URL; use headers or the signing secret.")
                .required()
                .format("uri"),
            field("method", FieldType::Enum(&["POST", "PUT", "PATCH"]), "Method", "HTTP method.").default(json!("POST")),
            field(
                "headers",
                FieldType::StringMap,
                "Headers",
                "Extra request headers, e.g. {\"Authorization\": \"Bearer …\"}. Values are stored as secrets.",
            )
            .secret(),
            field("secret", FieldType::String, "Signing secret", "When set, the body is signed with HMAC-SHA256.").secret(),
            field("signature_header", FieldType::String, "Signature header", "Header carrying sha256=<hex>.")
                .default(json!("X-Ilios-Signature")),
            field("timestamp_header", FieldType::String, "Timestamp header", "Header carrying the send time (Unix seconds).")
                .default(json!("X-Ilios-Timestamp")),
            field("content_type", FieldType::String, "Content type", "Content-Type of the body.").default(json!("application/json")),
            field(
                "body_template",
                FieldType::Text,
                "Body template",
                "Optional custom body with {{placeholders}}: id, trigger, trigger_label, severity, title, body, subject, url, \
                 incident_ref, system, host, os, ts, text, fields_text, notification_json. With a JSON content type, values \
                 are inserted JSON-string-escaped (without quotes) and the result must be valid JSON.",
            ),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// Webhook channel.
pub struct WebhookChannel {
    http: HttpTransport,
    url: Url,
    method: Method,
    headers: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>,
    secret: Option<String>,
    signature_header: reqwest::header::HeaderName,
    timestamp_header: reqwest::header::HeaderName,
    content_type: String,
    template: Option<String>,
}

const FORBIDDEN_HEADERS: [&str; 6] = ["host", "content-length", "transfer-encoding", "connection", "content-type", "upgrade"];

fn header_name(field: &str, n: &str) -> Result<reqwest::header::HeaderName, NotifyError> {
    let h = reqwest::header::HeaderName::from_bytes(n.trim().as_bytes())
        .map_err(|_| NotifyError::InvalidConfig(format!("{field}: invalid header name {n:?}")))?;
    if FORBIDDEN_HEADERS.contains(&h.as_str()) {
        return Err(NotifyError::InvalidConfig(format!("{field}: header {n:?} cannot be set")));
    }
    Ok(h)
}

impl WebhookChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let url = parse_service_url("url", &c.req_str("url")?)?;
        let method = match c.str("method").as_deref().unwrap_or("POST") {
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            _ => Method::POST,
        };
        let mut redactor = Redactor::default();
        let mut headers = Vec::new();
        for (k, v) in c.map("headers") {
            let name = header_name("headers", &k)?;
            redactor.add(&v);
            let value = reqwest::header::HeaderValue::from_str(&v)
                .map_err(|_| NotifyError::InvalidConfig(format!("headers: invalid value for {k:?}")))?;
            headers.push((name, value));
        }
        let secret = c.raw_str("secret");
        if let Some(s) = &secret {
            redactor.add(s);
        }
        let signature_header = header_name("signature_header", &c.req_str("signature_header")?)?;
        let timestamp_header = header_name("timestamp_header", &c.req_str("timestamp_header")?)?;
        let content_type = c.req_str("content_type")?;
        reqwest::header::HeaderValue::from_str(&content_type)
            .map_err(|_| NotifyError::InvalidConfig("content_type is not a valid header value".into()))?;
        let template = c.raw_str("body_template");
        let ch = WebhookChannel {
            http: HttpTransport::new(opts, redactor, c.raw_str("tls_ca_pem").as_deref())?,
            url,
            method,
            headers,
            secret,
            signature_header,
            timestamp_header,
            content_type,
            template,
        };
        if let Some(t) = &ch.template {
            check_template(t)?;
            // The template must produce valid JSON for JSON content types.
            ch.body(&Notification::test_message())?;
        }
        Ok(ch)
    }

    fn is_json(&self) -> bool {
        self.content_type.to_ascii_lowercase().contains("json")
    }

    /// The exact request body for a notification (exposed for tests).
    pub fn body(&self, n: &Notification) -> Result<Vec<u8>, NotifyError> {
        match &self.template {
            None => serde_json::to_vec(&json!({ "event": "notification", "version": 1, "notification": n }))
                .map_err(|e| NotifyError::InvalidConfig(format!("cannot serialize notification: {e}"))),
            Some(t) => {
                let out = render_template(t, n, self.is_json())?;
                if self.is_json() {
                    serde_json::from_str::<Value>(&out)
                        .map_err(|e| NotifyError::InvalidConfig(format!("body_template does not produce valid JSON: {e}")))?;
                }
                Ok(out.into_bytes())
            }
        }
    }

    /// `sha256=<hex>` HMAC of `body` with the configured secret.
    pub fn signature(&self, body: &[u8]) -> Option<String> {
        self.secret.as_ref().map(|s| sign(s.as_bytes(), body))
    }
}

/// `sha256=<hex HMAC-SHA256(secret, body)>`.
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    format!("sha256={}", hex::encode(ring::hmac::sign(&key, body).as_ref()))
}

/// Constant-time verification of a `sha256=<hex>` signature (for receivers and tests).
pub fn verify_signature(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hexsig) = header.strip_prefix("sha256=") else { return false };
    let Ok(tag) = hex::decode(hexsig) else { return false };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::verify(&key, body, &tag).is_ok()
}

fn check_template(t: &str) -> Result<(), NotifyError> {
    let mut rest = t;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| NotifyError::InvalidConfig("body_template: unterminated {{".into()))?;
        let name = after[..end].trim();
        if !TEMPLATE_PLACEHOLDERS.contains(&name) {
            return Err(NotifyError::InvalidConfig(format!("body_template: unknown placeholder {{{{{name}}}}}")));
        }
        rest = &after[end + 2..];
    }
    Ok(())
}

fn placeholder(name: &str, n: &Notification) -> Result<(String, bool), NotifyError> {
    let s = |o: &Option<String>| o.clone().unwrap_or_default();
    Ok(match name {
        "id" => (n.id.to_string(), false),
        "trigger" => (n.trigger.as_str().into(), false),
        "trigger_label" => (n.trigger.label().into(), false),
        "severity" => (n.severity.as_str().into(), false),
        "title" => (n.title.clone(), false),
        "body" => (n.body.clone(), false),
        "subject" => (n.subject(), false),
        "url" => (link_url(n).unwrap_or_default(), false),
        "incident_ref" => (s(&n.incident_ref), false),
        "system" => (s(&n.system), false),
        "host" => (s(&n.host), false),
        "os" => (n.os.map(|o| o.as_str().to_string()).unwrap_or_default(), false),
        "ts" => (n.ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true), false),
        "text" => (render_plain(n), false),
        "fields_text" => (n.display_fields().iter().map(|f| format!("{}: {}", f.label, f.value)).collect::<Vec<_>>().join("\n"), false),
        "notification_json" => {
            (serde_json::to_string(n).map_err(|e| NotifyError::InvalidConfig(format!("cannot serialize notification: {e}")))?, true)
        }
        other => return Err(NotifyError::InvalidConfig(format!("body_template: unknown placeholder {other}"))),
    })
}

/// Expand `{{placeholders}}`. With `json_escape`, values are JSON-string
/// escaped without surrounding quotes (except `notification_json`, inserted raw).
pub fn render_template(t: &str, n: &Notification, json_escape: bool) -> Result<String, NotifyError> {
    let mut out = String::with_capacity(t.len() + 256);
    let mut rest = t;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| NotifyError::InvalidConfig("body_template: unterminated {{".into()))?;
        let (value, raw) = placeholder(after[..end].trim(), n)?;
        if json_escape && !raw {
            let quoted = serde_json::to_string(&value).unwrap_or_else(|_| "\"\"".into());
            out.push_str(&quoted[1..quoted.len() - 1]);
        } else {
            out.push_str(&value);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[async_trait]
impl Channel for WebhookChannel {
    fn kind(&self) -> &'static str {
        "webhook"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        let body = self.body(n)?;
        let ts = chrono::Utc::now().timestamp().to_string();
        let sig = self.signature(&body);
        let build = |c: &reqwest::Client| {
            let mut r = c
                .request(self.method.clone(), self.url.clone())
                .header(reqwest::header::CONTENT_TYPE, self.content_type.as_str())
                .header(self.timestamp_header.clone(), ts.as_str());
            for (k, v) in &self.headers {
                r = r.header(k.clone(), v.clone());
            }
            if let Some(s) = &sig {
                r = r.header(self.signature_header.clone(), s.as_str());
            }
            r.body(body.clone())
        };
        let (reply, attempts) = self.http.send(&self.url, build, classify_status).await?;
        Ok(DeliveryReceipt { attempts, detail: format!("HTTP {}", reply.status), provider_message_id: None, ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_known_vector() {
        // RFC 4231 test case 2.
        let s = sign(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(s, "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert!(verify_signature(b"Jefe", b"what do ya want for nothing?", &s));
        assert!(!verify_signature(b"Jefe", b"tampered", &s));
    }

    #[test]
    fn template_rendering() {
        let mut n = Notification::test_message();
        n.title = "quote \" and \\ and\nnewline".into();
        let out = render_template("{\"t\":\"{{ title }}\",\"n\":{{notification_json}}}", &n, true).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["t"], n.title);
        assert_eq!(v["n"]["id"], n.id.to_string());
        assert!(check_template("{{nope}}").is_err());
        assert!(check_template("{{title").is_err());
    }
}
