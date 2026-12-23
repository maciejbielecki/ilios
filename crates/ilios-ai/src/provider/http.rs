//! Shared HTTP transport: client construction, auth headers, error
//! classification, retries with exponential backoff + jitter.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::Rng;
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use crate::config::ProviderConfig;
use crate::error::{LlmError, MAX_DETAIL, classify_reqwest, classify_status, truncate};
use crate::secret::{SecretString, scrub};

/// Maximum accepted response body.
const MAX_BODY: usize = 8 * 1024 * 1024;

/// Retry timing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryPolicy {
    /// First backoff delay (doubled on each retry).
    pub base_delay: Duration,
    /// Upper bound of the computed backoff.
    pub max_delay: Duration,
    /// A provider `Retry-After` longer than this is not waited for: the
    /// error is returned so the router can fall back immediately.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { base_delay: Duration::from_millis(500), max_delay: Duration::from_secs(20), max_retry_after: Duration::from_secs(60) }
    }
}

impl RetryPolicy {
    /// Backoff before retry number `retry` (0-based): exponential with
    /// "equal jitter" (between half and the full delay).
    pub fn backoff(&self, retry: u32) -> Duration {
        let exp = self.base_delay.saturating_mul(1u32 << retry.min(16));
        let d = exp.min(self.max_delay);
        let half = d / 2;
        let jitter_ms = d.as_millis().saturating_sub(half.as_millis()) as u64;
        let extra = if jitter_ms == 0 { 0 } else { rand::rng().random_range(0..=jitter_ms) };
        half + Duration::from_millis(extra)
    }
}

/// Successful HTTP exchange.
pub(crate) struct HttpOk {
    pub json: Value,
    pub attempts: u32,
    pub elapsed: Duration,
}

pub(crate) struct HttpCore {
    pub cfg: ProviderConfig,
    pub base: String,
    client: reqwest::Client,
    retry: RetryPolicy,
    extra: HeaderMap,
    filter: AddressFilter,
}

/// Which addresses a provider may be reached at. Link-local and cloud
/// metadata addresses are refused for every provider.
#[derive(Clone, Copy)]
struct AddressFilter(Option<fn(IpAddr) -> bool>);

impl AddressFilter {
    fn allows(self, ip: IpAddr) -> bool {
        !ilios_core::net::is_link_local_or_metadata(ip) && self.0.is_none_or(|f| f(ip))
    }

    /// Check an address literal in `url`: the client never resolves those.
    fn check_literal(self, url: &str) -> Result<(), LlmError> {
        let ip = crate::config::url_host_port(url).and_then(|(host, _)| host.parse::<IpAddr>().ok());
        match ip {
            Some(ip) if !self.allows(ip) => Err(LlmError::BlockedByPolicy(format!("the address {ip} is not allowed for this provider"))),
            _ => Ok(()),
        }
    }
}

/// DNS resolver returning only addresses accepted by `filter`: a name with
/// any refused address does not resolve (fail closed), so the connection
/// can only go to addresses that passed the check.
struct FilteringResolver {
    filter: AddressFilter,
}

impl reqwest::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let filter = self.filter;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(format!("{host} did not resolve to any address").into());
            }
            if let Some(bad) = addrs.iter().find(|a| !filter.allows(a.ip())) {
                return Err(format!("{host} resolves to {}, which is not allowed for this provider", bad.ip()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Make sure reqwest has a rustls crypto provider (ring, never aws-lc).
///
/// rustls 0.23.48 deprecated `ring::default_provider` (ring has no
/// post-quantum key exchange); the workspace TLS policy (CONTRIBUTING rule 1)
/// mandates ring nevertheless, so the deprecation is acknowledged here.
#[allow(deprecated)]
pub(crate) fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Err only means another thread won the race, which is fine.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

impl HttpCore {
    pub fn new(cfg: &ProviderConfig, retry: RetryPolicy, address_filter: Option<fn(IpAddr) -> bool>) -> Result<Self, LlmError> {
        ensure_crypto_provider();
        let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(10)))
            // Never follow redirects: custom auth headers (x-api-key,
            // x-goog-api-key) would otherwise be replayed to another host.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("ilios-ai/", env!("CARGO_PKG_VERSION")));
        let filter = AddressFilter(address_filter);
        builder = builder.dns_resolver(FilteringResolver { filter });
        if address_filter.is_some() {
            // a proxy would be resolved instead of the target: never use one here
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| LlmError::Config(format!("http client: {}", e.without_url())))?;
        let mut extra = HeaderMap::new();
        for (k, v) in &cfg.extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| LlmError::Config(format!("invalid header name {k:?}")))?;
            let mut val = HeaderValue::from_str(v).map_err(|_| LlmError::Config(format!("invalid value for header {k:?}")))?;
            val.set_sensitive(true);
            extra.insert(name, val);
        }
        Ok(HttpCore { cfg: cfg.clone(), base: cfg.effective_base_url(), client, retry, extra, filter })
    }

    pub fn key(&self) -> Option<&SecretString> {
        self.cfg.key()
    }

    /// A sensitive header value built from a secret.
    pub fn secret_header(prefix: &str, secret: &SecretString) -> Result<HeaderValue, LlmError> {
        let mut v = HeaderValue::from_str(&format!("{prefix}{}", secret.expose()))
            .map_err(|_| LlmError::Config("api_key contains characters not allowed in an HTTP header".into()))?;
        v.set_sensitive(true);
        Ok(v)
    }

    /// Remove secrets (API key, extra header values) from provider text.
    pub fn scrub(&self, text: &str) -> String {
        let mut s = scrub(text, self.key());
        for v in self.cfg.extra_headers.values() {
            if v.len() >= 6 {
                s = s.replace(v.as_str(), "***");
            }
        }
        s
    }

    /// Send a JSON request with retries. `auth` are adapter-specific headers
    /// (auth, version) added on top of the configured extra headers.
    pub async fn send_json(&self, method: Method, url: &str, auth: &HeaderMap, body: Option<&Value>) -> Result<HttpOk, LlmError> {
        let start = Instant::now();
        let max_attempts = self.cfg.max_retries.saturating_add(1);
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            let result = self.send_once(method.clone(), url, auth, body).await;
            match result {
                Ok(json) => return Ok(HttpOk { json, attempts: attempt, elapsed: start.elapsed() }),
                Err(err) => {
                    if !err.is_retryable() || attempt >= max_attempts {
                        tracing::debug!(provider = %self.cfg.name, attempt, error = %err, "llm request failed");
                        return Err(err);
                    }
                    let wait = match &err {
                        LlmError::RateLimited { retry_after: Some(ra), .. } => {
                            if *ra > self.retry.max_retry_after {
                                return Err(err);
                            }
                            *ra
                        }
                        _ => self.retry.backoff(attempt - 1),
                    };
                    tracing::debug!(provider = %self.cfg.name, attempt, wait_ms = wait.as_millis() as u64, error = %err, "retrying llm request");
                    tokio::time::sleep(wait).await;
                }
            }
        }
    }

    async fn send_once(&self, method: Method, url: &str, auth: &HeaderMap, body: Option<&Value>) -> Result<Value, LlmError> {
        self.filter.check_literal(url)?;
        let mut rb = self.client.request(method, url).headers(self.extra.clone()).headers(auth.clone());
        if let Some(b) = body {
            let bytes = serde_json::to_vec(b).map_err(|e| LlmError::Config(format!("serialize request: {e}")))?;
            rb = rb.header(CONTENT_TYPE, "application/json").body(bytes);
        }
        let mut resp = rb.send().await.map_err(classify_reqwest)?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(classify_reqwest)? {
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(LlmError::InvalidResponse(format!("response body exceeds {MAX_BODY} bytes")));
            }
            buf.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return serde_json::from_slice::<Value>(&buf)
                .map_err(|e| LlmError::InvalidResponse(format!("response is not JSON ({e}); HTTP {}", status.as_u16())));
        }
        if status.is_redirection() {
            return Err(LlmError::InvalidResponse(format!(
                "unexpected redirect (HTTP {}); check base_url (redirects are not followed)",
                status.as_u16()
            )));
        }
        // The text goes to the server log only. Errors are stored and shown to
        // people who may not configure providers, and a base URL can point at
        // any internal service.
        tracing::debug!(provider = %self.cfg.name, status = status.as_u16(), answer = %self.scrub(&error_message(&buf)), "llm provider error");
        let retry_after = parse_retry_after(&headers).or_else(|| body_retry_delay(&buf));
        Err(classify_status(status.as_u16(), &error_message(&buf), error_code(&buf).map(|c| self.scrub(&c)).as_deref(), retry_after))
    }

    pub async fn get_json(&self, url: &str, auth: &HeaderMap) -> Result<HttpOk, LlmError> {
        self.send_json(Method::GET, url, auth, None).await
    }
    pub async fn post_json(&self, url: &str, auth: &HeaderMap, body: &Value) -> Result<HttpOk, LlmError> {
        self.send_json(Method::POST, url, auth, Some(body)).await
    }
}

/// Extract a human-readable message from a provider error body.
fn error_message(body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        let candidates = [
            v.pointer("/error/message"),
            v.get("error").filter(|e| e.is_string()),
            v.get("message"),
            v.get("detail"),
            v.pointer("/error/type"),
        ];
        for c in candidates.into_iter().flatten() {
            if let Some(s) = c.as_str() {
                return truncate(s, MAX_DETAIL);
            }
        }
        return truncate(&v.to_string(), MAX_DETAIL);
    }
    let text = String::from_utf8_lossy(body);
    let t = text.trim();
    if t.is_empty() { "(empty response body)".to_string() } else { truncate(t, MAX_DETAIL) }
}

/// The machine-readable error code of the usual API error formats
/// (`insufficient_quota`, `model_not_found`, `RESOURCE_EXHAUSTED`): a short
/// identifier, never free text.
fn error_code(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    ["/error/code", "/error/status", "/error/type"]
        .iter()
        .filter_map(|p| v.pointer(p)?.as_str())
        .find(|s| is_error_code(s))
        .map(str::to_string)
}

fn is_error_code(s: &str) -> bool {
    (3..=48).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
}

/// `Retry-After` (seconds) or `retry-after-ms`.
pub(crate) fn parse_retry_after(h: &HeaderMap) -> Option<Duration> {
    if let Some(ms) = h.get("retry-after-ms").and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<f64>().ok())
        && ms.is_finite()
        && ms >= 0.0
    {
        return Some(Duration::from_millis(ms as u64));
    }
    let s = h.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim().to_string();
    let secs = s.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 { Some(Duration::from_millis((secs * 1000.0) as u64)) } else { None }
}

/// Google APIs put the hint into `error.details[].retryDelay` ("30s").
fn body_retry_delay(body: &[u8]) -> Option<Duration> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let details = v.pointer("/error/details")?.as_array()?;
    for d in details {
        if let Some(s) = d.get("retryDelay").and_then(|x| x.as_str())
            && let Some(n) = s.strip_suffix('s').and_then(|n| n.parse::<f64>().ok())
            && n.is_finite()
            && n >= 0.0
        {
            return Some(Duration::from_millis((n * 1000.0) as u64));
        }
    }
    None
}

/// Join base URL and path.
pub(crate) fn join(base: &str, path: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), path.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        let p = RetryPolicy {
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(1000),
            max_retry_after: Duration::from_secs(5),
        };
        for _ in 0..50 {
            let b0 = p.backoff(0);
            assert!(b0 >= Duration::from_millis(50) && b0 <= Duration::from_millis(100));
            let b3 = p.backoff(3);
            assert!(b3 >= Duration::from_millis(400) && b3 <= Duration::from_millis(800));
            let b10 = p.backoff(10);
            assert!(b10 >= Duration::from_millis(500) && b10 <= Duration::from_millis(1000));
        }
    }

    #[test]
    fn retry_after_parsing() {
        let mut h = HeaderMap::new();
        h.insert("retry-after", HeaderValue::from_static("2"));
        assert_eq!(parse_retry_after(&h), Some(Duration::from_secs(2)));
        h.insert("retry-after-ms", HeaderValue::from_static("150"));
        assert_eq!(parse_retry_after(&h), Some(Duration::from_millis(150)));
        let body = br#"{"error":{"code":429,"details":[{"@type":"x.RetryInfo","retryDelay":"7s"}]}}"#;
        assert_eq!(body_retry_delay(body), Some(Duration::from_secs(7)));
    }

    #[test]
    fn error_message_extraction() {
        assert_eq!(error_message(br#"{"error":{"message":"bad key"}}"#), "bad key");
        assert_eq!(error_message(br#"{"error":"model not found"}"#), "model not found");
        assert_eq!(error_message(b""), "(empty response body)");
        assert_eq!(
            error_code(br#"{"error":{"message":"x","type":"invalid_request_error","code":"model_not_found"}}"#).as_deref(),
            Some("model_not_found")
        );
        assert_eq!(
            error_code(br#"{"error":{"message":"x","code":429,"status":"RESOURCE_EXHAUSTED"}}"#).as_deref(),
            Some("RESOURCE_EXHAUSTED")
        );
        assert_eq!(error_code(br#"{"error":{"code":"AKIA1234567890","type":"free text here"}}"#), None);
    }
}
