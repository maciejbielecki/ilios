//! Error classification for LLM calls.

use std::time::Duration;

use serde::Serialize;

/// Classified LLM error.
///
/// Every message is safe to log and to store in `ai_analyses.error`: API keys
/// are never part of it (provider messages are scrubbed, URLs are stripped
/// from transport errors and keys are never put into URLs in the first place).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum LlmError {
    /// Invalid, missing or unauthorized credentials (HTTP 401/402/403).
    #[error("authentication failed: {0}")]
    Auth(String),
    /// Provider rate limit (HTTP 429). `retry_after` is the provider's hint.
    #[error("rate limited: {detail}")]
    RateLimited { retry_after: Option<Duration>, detail: String },
    /// The request did not complete within the configured timeout.
    #[error("timeout: {0}")]
    Timeout(String),
    /// Could not connect / the connection broke.
    #[error("connection error: {0}")]
    Connection(String),
    /// The model does not exist on the provider (HTTP 404).
    #[error("model not found: {0}")]
    ModelNotFound(String),
    /// The provider rejected the request (HTTP 400/422 ...).
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Provider-side failure (HTTP 5xx, including 529 overloaded).
    #[error("provider error (HTTP {status}): {detail}")]
    Server { status: u16, detail: String },
    /// The provider answered with something that does not follow its protocol.
    #[error("invalid provider response: {0}")]
    InvalidResponse(String),
    /// The prompt exceeds the model's context window.
    #[error("context too long: {0}")]
    ContextTooLong(String),
    /// Refused by ILIOS policy (local-only mode, token budget, disabled route).
    /// The provider was **not** contacted.
    #[error("blocked by policy: {0}")]
    BlockedByPolicy(String),
    /// The model answered, but the answer is not a valid JSON object for the
    /// task schema (after one repair attempt).
    #[error("invalid model output: {0}")]
    InvalidOutput(String),
    /// Invalid provider configuration.
    #[error("invalid configuration: {0}")]
    Config(String),
}

impl LlmError {
    /// Stable snake_case class name, e.g. for metrics and `request_meta`.
    pub fn kind(&self) -> &'static str {
        match self {
            LlmError::Auth(_) => "auth",
            LlmError::RateLimited { .. } => "rate_limited",
            LlmError::Timeout(_) => "timeout",
            LlmError::Connection(_) => "connection",
            LlmError::ModelNotFound(_) => "model_not_found",
            LlmError::BadRequest(_) => "bad_request",
            LlmError::Server { .. } => "server",
            LlmError::InvalidResponse(_) => "invalid_response",
            LlmError::ContextTooLong(_) => "context_too_long",
            LlmError::BlockedByPolicy(_) => "blocked_by_policy",
            LlmError::InvalidOutput(_) => "invalid_output",
            LlmError::Config(_) => "config",
        }
    }

    /// Whether retrying the same request on the same provider can help.
    pub fn is_retryable(&self) -> bool {
        matches!(self, LlmError::RateLimited { .. } | LlmError::Timeout(_) | LlmError::Connection(_) | LlmError::Server { .. })
    }

    /// Whether the error says something about the provider's health (counts
    /// towards the circuit breaker). Request-specific errors (bad request,
    /// context too long, unknown model) do not.
    pub fn counts_for_breaker(&self) -> bool {
        matches!(
            self,
            LlmError::RateLimited { .. }
                | LlmError::Timeout(_)
                | LlmError::Connection(_)
                | LlmError::Server { .. }
                | LlmError::Auth(_)
                | LlmError::InvalidResponse(_)
        )
    }

    /// Value for `ai_analyses.status`: `blocked_by_policy`, `invalid_output`
    /// or `error`.
    pub fn analysis_status(&self) -> &'static str {
        match self {
            LlmError::BlockedByPolicy(_) => "blocked_by_policy",
            LlmError::InvalidOutput(_) => "invalid_output",
            _ => "error",
        }
    }

    /// Serializable summary `{kind, message}`.
    pub fn summary(&self) -> ErrorSummary {
        ErrorSummary { kind: self.kind(), message: self.to_string() }
    }
}

/// Serializable error summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ErrorSummary {
    pub kind: &'static str,
    pub message: String,
}

/// Maximum length of provider error details kept in an [`LlmError`].
pub(crate) const MAX_DETAIL: usize = 400;

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// Phrases providers use when the prompt exceeds the context window.
fn looks_like_context_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    [
        "context length",
        "context_length",
        "context window",
        "maximum context",
        "prompt is too long",
        "too many tokens",
        "input is too long",
        "exceeds the maximum",
        "token limit",
        "reduce the length",
    ]
    .iter()
    .any(|p| m.contains(p))
}

/// Classify an HTTP error status plus the provider's (already scrubbed)
/// message.
pub(crate) fn classify_status(status: u16, detail: String, retry_after: Option<Duration>) -> LlmError {
    let detail = truncate(&detail, MAX_DETAIL);
    match status {
        401..=403 => LlmError::Auth(format!("HTTP {status}: {detail}")),
        404 => LlmError::ModelNotFound(detail),
        408 => LlmError::Timeout(format!("HTTP 408: {detail}")),
        413 => LlmError::ContextTooLong(detail),
        429 => LlmError::RateLimited { retry_after, detail },
        400 | 409 | 422 => {
            if looks_like_context_error(&detail) {
                LlmError::ContextTooLong(detail)
            } else {
                LlmError::BadRequest(format!("HTTP {status}: {detail}"))
            }
        }
        500..=599 => LlmError::Server { status, detail },
        _ => LlmError::InvalidResponse(format!("unexpected HTTP {status}: {detail}")),
    }
}

/// Classify a transport error. The URL is removed so nothing from the
/// request line can leak.
pub(crate) fn classify_reqwest(err: reqwest::Error) -> LlmError {
    let err = err.without_url();
    let msg = truncate(&error_chain(&err), MAX_DETAIL);
    if err.is_timeout() {
        LlmError::Timeout(msg)
    } else if err.is_connect() || err.is_request() || err.is_body() {
        LlmError::Connection(msg)
    } else if err.is_decode() {
        LlmError::InvalidResponse(msg)
    } else if err.is_builder() {
        LlmError::Config(msg)
    } else {
        LlmError::Connection(msg)
    }
}

fn error_chain(err: &dyn std::error::Error) -> String {
    let mut s = err.to_string();
    let mut cur = err.source();
    while let Some(e) = cur {
        let part = e.to_string();
        if !s.contains(&part) {
            s.push_str(": ");
            s.push_str(&part);
        }
        cur = e.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_classification() {
        assert_eq!(classify_status(401, "x".into(), None).kind(), "auth");
        assert_eq!(classify_status(403, "x".into(), None).kind(), "auth");
        assert_eq!(classify_status(404, "x".into(), None).kind(), "model_not_found");
        assert_eq!(classify_status(429, "x".into(), Some(Duration::from_secs(3))).kind(), "rate_limited");
        assert_eq!(classify_status(529, "overloaded".into(), None).kind(), "server");
        assert_eq!(classify_status(503, "x".into(), None).kind(), "server");
        assert_eq!(classify_status(400, "bad field".into(), None).kind(), "bad_request");
        assert_eq!(classify_status(400, "This model's maximum context length is 8192 tokens".into(), None).kind(), "context_too_long");
        assert_eq!(classify_status(413, "too large".into(), None).kind(), "context_too_long");
    }

    #[test]
    fn retryable_classes() {
        assert!(LlmError::Timeout("t".into()).is_retryable());
        assert!(LlmError::Server { status: 500, detail: String::new() }.is_retryable());
        assert!(!LlmError::Auth("a".into()).is_retryable());
        assert!(!LlmError::BadRequest("b".into()).is_retryable());
        assert!(!LlmError::BlockedByPolicy("p".into()).is_retryable());
    }
}
