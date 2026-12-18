//! Error classification and secret redaction.

use std::time::Duration;

use thiserror::Error;

/// Placeholder substituted for every secret in error and log text.
pub const REDACTED: &str = "[REDACTED]";

/// Maximum length of a provider response snippet kept in an error.
pub const BODY_SNIPPET_MAX: usize = 300;

/// Why a delivery failed. Every message is already redacted: secrets known to
/// the channel (tokens, passwords, secret URLs) never appear in `to_string()`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotifyError {
    /// Credentials were rejected (HTTP 401/403, Slack `invalid_auth`, SMTP 535, ...).
    #[error("authentication failed: {detail}")]
    Auth { detail: String },
    /// The provider asked us to slow down (HTTP 429, Telegram flood control, ...).
    #[error("rate limited by provider{}: {detail}", fmt_retry_after(*.retry_after))]
    RateLimited { retry_after: Option<Duration>, detail: String },
    /// The channel configuration is invalid (or the kind is unknown).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// Connection failure: DNS, TCP, TLS handshake, connection reset.
    #[error("service unreachable: {0}")]
    Unreachable(String),
    /// The provider answered with a non-success status. For SMTP, `status` is
    /// the SMTP reply code.
    #[error("rejected by provider (status {status}): {body_snippet}")]
    Rejected { status: u16, body_snippet: String },
    /// The request or the whole SMTP dialogue exceeded the configured timeout.
    #[error("timed out")]
    Timeout,
}

fn fmt_retry_after(d: Option<Duration>) -> String {
    match d {
        Some(d) => format!(" (retry after {}s)", d.as_secs_f64().ceil() as u64),
        None => String::new(),
    }
}

impl NotifyError {
    /// Stable short code, useful for metrics and the UI.
    pub const fn code(&self) -> &'static str {
        match self {
            NotifyError::Auth { .. } => "auth",
            NotifyError::RateLimited { .. } => "rate_limited",
            NotifyError::InvalidConfig(_) => "invalid_config",
            NotifyError::Unreachable(_) => "unreachable",
            NotifyError::Rejected { .. } => "rejected",
            NotifyError::Timeout => "timeout",
        }
    }

    /// Whether retrying the same request may succeed (network errors,
    /// timeouts, rate limiting and HTTP 5xx). SMTP transient (4xx) replies are
    /// handled by the SMTP provider itself.
    pub fn is_transient(&self) -> bool {
        match self {
            NotifyError::Unreachable(_) | NotifyError::Timeout | NotifyError::RateLimited { .. } => true,
            NotifyError::Rejected { status, .. } => (500..600).contains(status),
            NotifyError::Auth { .. } | NotifyError::InvalidConfig(_) => false,
        }
    }
}

/// A failed delivery: the final error plus the number of attempts made
/// (0 when the request was never sent, e.g. invalid configuration or a
/// destination refused by the address policy).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{error}")]
pub struct DeliveryFailure {
    pub error: NotifyError,
    pub attempts: u32,
}

impl From<NotifyError> for DeliveryFailure {
    fn from(error: NotifyError) -> Self {
        DeliveryFailure { error, attempts: 0 }
    }
}

/// Removes known secret strings (and their percent-encoded forms) from text.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// A redactor for the given secrets. Empty and very short (< 4 chars)
    /// values are ignored to avoid shredding ordinary text.
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut r = Redactor::default();
        for s in secrets {
            r.add(s.as_ref());
        }
        r
    }

    /// Register one more secret.
    pub fn add(&mut self, secret: &str) {
        if secret.chars().count() < 4 {
            return;
        }
        let mut push = |v: String| {
            if !v.is_empty() && !self.secrets.contains(&v) {
                self.secrets.push(v);
            }
        };
        push(secret.to_string());
        push(url::form_urlencoded::byte_serialize(secret.as_bytes()).collect());
        push(percent_encode_path(secret));
        // Longest first so that a secret containing another is fully removed.
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    /// Replace every secret occurrence in `text` with [`REDACTED`].
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for s in &self.secrets {
            if out.contains(s.as_str()) {
                out = out.replace(s.as_str(), REDACTED);
            }
        }
        out
    }

    /// Redact every string inside an error.
    pub fn redact_error(&self, e: NotifyError) -> NotifyError {
        match e {
            NotifyError::Auth { detail } => NotifyError::Auth { detail: self.redact(&detail) },
            NotifyError::RateLimited { retry_after, detail } => NotifyError::RateLimited { retry_after, detail: self.redact(&detail) },
            NotifyError::InvalidConfig(s) => NotifyError::InvalidConfig(self.redact(&s)),
            NotifyError::Unreachable(s) => NotifyError::Unreachable(self.redact(&s)),
            NotifyError::Rejected { status, body_snippet } => NotifyError::Rejected { status, body_snippet: self.redact(&body_snippet) },
            NotifyError::Timeout => NotifyError::Timeout,
        }
    }
}

fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Truncate a provider response to [`BODY_SNIPPET_MAX`] characters, collapsing whitespace.
pub fn snippet(body: &str) -> String {
    let collapsed: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    crate::format::truncate_chars(&collapsed, BODY_SNIPPET_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_plain_and_encoded() {
        let r = Redactor::new(["123456:ABC/def+x", "ab"]);
        let t = r.redact("url https://x/bot123456:ABC/def+x/send and 123456%3AABC%2Fdef%2Bx and ab");
        assert!(!t.contains("ABC"), "{t}");
        assert!(t.ends_with("and ab"));
    }

    #[test]
    fn transient_classification() {
        assert!(NotifyError::Timeout.is_transient());
        assert!(NotifyError::Rejected { status: 503, body_snippet: String::new() }.is_transient());
        assert!(!NotifyError::Rejected { status: 400, body_snippet: String::new() }.is_transient());
        assert!(!NotifyError::Auth { detail: String::new() }.is_transient());
        let e = NotifyError::RateLimited { retry_after: Some(Duration::from_millis(1500)), detail: "x".into() };
        assert_eq!(e.to_string(), "rate limited by provider (retry after 2s): x");
    }
}
