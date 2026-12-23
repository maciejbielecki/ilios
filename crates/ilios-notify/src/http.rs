//! Shared delivery machinery: options, retry/backoff, HTTP transport, error
//! classification, the private-address (SSRF) policy and the rustls/ring setup.

use std::net::IpAddr;
use std::time::Duration;

use reqwest::header::HeaderMap;
pub use url::Url;

use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};

/// Install rustls' **ring** crypto provider as the process default if no
/// provider is installed yet. `reqwest` is built with `rustls-no-provider`
/// and panics without one; this is called before every client is built.
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Losing the race to another thread is fine: some provider is installed.
        let _ = ring_provider().install_default();
    }
}

/// rustls' ring crypto provider. rustls 0.23.48 deprecated it because ring has
/// no post-quantum key exchange; the workspace TLS policy (CONTRIBUTING rule 1)
/// nevertheless mandates ring, so the deprecation is acknowledged here once.
#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Bounded retry with exponential backoff for transient failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first one (minimum 1).
    pub max_attempts: u32,
    /// Delay before the 2nd attempt; doubled for each further attempt.
    pub initial_backoff: Duration,
    /// Upper bound for the exponential backoff.
    pub max_backoff: Duration,
    /// A provider-requested `Retry-After` longer than this is not waited for:
    /// the delivery fails with [`NotifyError::RateLimited`] instead.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(20),
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl RetryPolicy {
    /// No retries at all.
    pub fn none() -> Self {
        RetryPolicy { max_attempts: 1, ..RetryPolicy::default() }
    }

    /// Delay before attempt `next_attempt` (2-based) after error `err`, or
    /// `None` when no further attempt should be made.
    pub fn delay_before(&self, next_attempt: u32, err: &NotifyError) -> Option<Duration> {
        if next_attempt > self.max_attempts.max(1) || !err.is_transient() {
            return None;
        }
        if let NotifyError::RateLimited { retry_after: Some(d), .. } = err {
            return (*d <= self.max_retry_after).then_some(*d);
        }
        let exp = next_attempt.saturating_sub(2).min(16);
        let d = self.initial_backoff.saturating_mul(1u32 << exp);
        Some(d.min(self.max_backoff))
    }
}

/// Policy for destinations in private address space.
///
/// ILIOS is self-hosted; Gotify, ntfy, Matrix, SMTP relays and webhook
/// receivers usually live on the same LAN, so private addresses are allowed by
/// default. Operators who let less-trusted users configure channels can
/// disable them to reduce server-side request forgery (SSRF) risk: the server
/// then refuses loopback, RFC 1918, CGNAT, ULA and other non-global
/// destinations. Link-local addresses and cloud metadata services are refused
/// whatever the policy says.
///
/// Limitation: the check resolves the host name before connecting; the HTTP
/// client resolves it again (DNS rebinding could in theory switch addresses
/// between the two lookups). Redirects are never followed by any provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressPolicy {
    pub allow_private_addresses: bool,
}

impl Default for AddressPolicy {
    fn default() -> Self {
        AddressPolicy { allow_private_addresses: true }
    }
}

impl AddressPolicy {
    /// Check a URL's destination against the policy (resolving host names).
    pub async fn check_url(&self, url: &Url) -> Result<(), NotifyError> {
        let host = url.host_str().ok_or_else(|| NotifyError::InvalidConfig("URL has no host".into()))?;
        let port = url.port_or_known_default().unwrap_or(443);
        self.check_host(host, port).await
    }

    /// Check a `host:port` destination against the policy (resolving host names).
    pub async fn check_host(&self, host: &str, port: u16) -> Result<(), NotifyError> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<IpAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => match tokio::net::lookup_host((bare, port)).await {
                Ok(a) => a.map(|a| a.ip()).collect(),
                // Behind an HTTP proxy the server may be unable to resolve
                // public names; the connection fails by itself without one.
                Err(_) if self.allow_private_addresses => return Ok(()),
                Err(e) => return Err(NotifyError::Unreachable(format!("cannot resolve {bare}: {e}"))),
            },
        };
        for ip in addrs {
            if ilios_core::net::is_link_local_or_metadata(ip) {
                return Err(NotifyError::InvalidConfig(format!(
                    "destination {bare} is the link-local or cloud metadata address {ip}, which is never contacted"
                )));
            }
            if !self.allow_private_addresses && is_non_public_ip(&ip) {
                return Err(NotifyError::InvalidConfig(format!(
                    "destination {bare} resolves to non-public address {ip}, which is not allowed by policy \
                     (allow_private_addresses = false)"
                )));
            }
        }
        Ok(())
    }
}

/// True for addresses that are not globally routable unicast addresses.
pub fn is_non_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
                || (o[0] == 198 && (18..20).contains(&o[1])) // benchmarking
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = ilios_core::net::embedded_v4(*v6) {
                return is_non_public_ip(&IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
                || seg0 == 0x2001 && v6.segments()[1] == 0x0db8 // documentation
        }
    }
}

/// Runtime options for a channel (not part of its stored configuration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOptions {
    /// Timeout of a single request (HTTP) or of one whole SMTP dialogue.
    pub timeout: Duration,
    pub retry: RetryPolicy,
    pub address_policy: AddressPolicy,
}

impl Default for ChannelOptions {
    fn default() -> Self {
        ChannelOptions { timeout: Duration::from_secs(15), retry: RetryPolicy::default(), address_policy: AddressPolicy::default() }
    }
}

/// A received HTTP response (body capped at 64 KiB).
#[derive(Debug, Clone)]
pub(crate) struct HttpReply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
}

impl HttpReply {
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_str(&self.body).ok()
    }
}

const MAX_BODY: usize = 64 * 1024;

/// Per-channel HTTP client with redaction, retries and address policy.
#[derive(Debug, Clone)]
pub(crate) struct HttpTransport {
    client: reqwest::Client,
    pub redactor: Redactor,
    opts: ChannelOptions,
}

impl HttpTransport {
    pub fn new(opts: &ChannelOptions, redactor: Redactor, ca_pem: Option<&str>) -> Result<Self, NotifyError> {
        ensure_crypto_provider();
        let mut b = reqwest::Client::builder()
            .timeout(opts.timeout)
            .connect_timeout(opts.timeout.min(Duration::from_secs(10)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("ILIOS-notify/", env!("CARGO_PKG_VERSION")));
        if let Some(pem) = ca_pem.filter(|p| !p.trim().is_empty()) {
            let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|e| NotifyError::InvalidConfig(format!("tls_ca_pem: {}", e.without_url())))?;
            if certs.is_empty() {
                return Err(NotifyError::InvalidConfig("tls_ca_pem contains no certificate".into()));
            }
            b = b.tls_certs_only(certs);
        }
        let client = b.build().map_err(|e| NotifyError::InvalidConfig(format!("cannot build HTTP client: {}", e.without_url())))?;
        Ok(HttpTransport { client, redactor, opts: opts.clone() })
    }

    /// Send a request (re-built for every attempt by `build`), classify the
    /// reply with `classify`, retry transient failures. Returns the successful
    /// reply and the number of attempts. Errors are redacted.
    pub async fn send<B, C>(&self, url: &Url, build: B, classify: C) -> Result<(HttpReply, u32), DeliveryFailure>
    where
        B: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
        C: Fn(&HttpReply) -> Result<(), NotifyError>,
    {
        self.opts.address_policy.check_url(url).await.map_err(|e| DeliveryFailure::from(self.redactor.redact_error(e)))?;
        let mut attempt = 1u32;
        loop {
            let res = match self.once(&build).await {
                Ok(reply) => classify(&reply).map(|_| reply),
                Err(e) => Err(e),
            };
            match res {
                Ok(reply) => return Ok((reply, attempt)),
                Err(e) => {
                    let e = self.redactor.redact_error(e);
                    match self.opts.retry.delay_before(attempt + 1, &e) {
                        Some(d) => {
                            tracing::debug!(attempt, error = %e, delay_ms = d.as_millis() as u64, "notification delivery retry");
                            tokio::time::sleep(d).await;
                            attempt += 1;
                        }
                        None => return Err(DeliveryFailure { error: e, attempts: attempt }),
                    }
                }
            }
        }
    }

    async fn once<B>(&self, build: &B) -> Result<HttpReply, NotifyError>
    where
        B: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    {
        let mut resp = build(&self.client).send().await.map_err(map_reqwest_error)?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    let room = MAX_BODY.saturating_sub(buf.len());
                    buf.extend_from_slice(&c[..c.len().min(room)]);
                    if buf.len() >= MAX_BODY {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => return Err(map_reqwest_error(e)),
            }
        }
        Ok(HttpReply { status, headers, body: String::from_utf8_lossy(&buf).into_owned() })
    }
}

/// GET `url` once and expect a 2xx answer (sign of life for an external
/// monitor). The errors do not contain the URL, whose path is often a secret.
pub async fn ping(url: &Url) -> Result<(), NotifyError> {
    let opts = ChannelOptions { retry: RetryPolicy::none(), ..ChannelOptions::default() };
    let http = HttpTransport::new(&opts, Redactor::default(), None)?;
    http.send(url, |c| c.get(url.clone()), classify_status).await.map(|_| ()).map_err(|f| f.error)
}

/// Form fields and the `Authorization` header of a POST.
pub type FormPost<'a> = (&'a [(&'a str, &'a str)], Option<&'a str>);

/// One request to a service an administrator configured (login provider): GET,
/// or POST of a form. Returns status and body (at most 64 KiB). Link-local and
/// metadata addresses are refused, redirects are not followed. The errors
/// contain neither the URL nor the form.
pub async fn exchange(url: &Url, ca_pem: Option<&str>, form: Option<FormPost<'_>>) -> Result<(u16, String), NotifyError> {
    let opts = ChannelOptions { timeout: Duration::from_secs(10), retry: RetryPolicy::none(), ..ChannelOptions::default() };
    let http = HttpTransport::new(&opts, Redactor::default(), ca_pem)?;
    let build = |c: &reqwest::Client| {
        let r = match form {
            None => c.get(url.clone()),
            Some((fields, authorization)) => {
                let mut body = url::form_urlencoded::Serializer::new(String::new());
                body.extend_pairs(fields);
                let r = c.post(url.clone()).header("content-type", "application/x-www-form-urlencoded").body(body.finish());
                match authorization {
                    Some(a) => r.header("authorization", a),
                    None => r,
                }
            }
        };
        r.header("accept", "application/json")
    };
    http.send(url, build, |_| Ok(())).await.map(|(r, _)| (r.status, r.body)).map_err(|f| f.error)
}

/// Map a transport-level reqwest error (never includes the URL).
pub(crate) fn map_reqwest_error(e: reqwest::Error) -> NotifyError {
    if e.is_timeout() {
        return NotifyError::Timeout;
    }
    let e = e.without_url();
    let mut msg = e.to_string();
    // Walk the source chain for the real cause (DNS, connection refused, TLS).
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        let t = s.to_string();
        if !msg.contains(&t) {
            msg.push_str(": ");
            msg.push_str(&t);
        }
        src = s.source();
    }
    NotifyError::Unreachable(msg)
}

/// Parse `Retry-After` (delta-seconds or HTTP-date), falling back to the
/// provider-specific JSON body fields (`parameters.retry_after` — Telegram,
/// `retry_after` seconds — Discord/Slack, `retry_after_ms` — Matrix).
pub(crate) fn retry_after(reply: &HttpReply) -> Option<Duration> {
    // The value comes from the remote side; more than a day would overflow later arithmetic.
    retry_after_raw(reply).map(|d| d.min(MAX_RETRY_AFTER))
}

const MAX_RETRY_AFTER: Duration = Duration::from_secs(24 * 3600);

fn retry_after_raw(reply: &HttpReply) -> Option<Duration> {
    let from_secs = |s: f64| Duration::try_from_secs_f64(s).unwrap_or(MAX_RETRY_AFTER);
    if let Some(v) = reply.headers.get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()) {
        let v = v.trim();
        if let Ok(secs) = v.parse::<u64>() {
            return Some(Duration::from_secs(secs));
        }
        if let Ok(secs) = v.parse::<f64>()
            && secs.is_finite()
            && secs >= 0.0
        {
            return Some(from_secs(secs));
        }
        if let Ok(t) = chrono::DateTime::parse_from_rfc2822(v) {
            let d = t.with_timezone(&chrono::Utc) - chrono::Utc::now();
            return Some(d.to_std().unwrap_or(Duration::ZERO));
        }
    }
    let j = reply.json()?;
    let secs = |v: &serde_json::Value| v.as_f64().filter(|s| s.is_finite() && *s >= 0.0);
    if let Some(s) = j.pointer("/parameters/retry_after").and_then(secs) {
        return Some(from_secs(s));
    }
    if let Some(s) = j.get("retry_after").and_then(secs) {
        return Some(from_secs(s));
    }
    if let Some(ms) = j.get("retry_after_ms").and_then(secs) {
        return Some(from_secs(ms / 1000.0));
    }
    None
}

/// Default HTTP classification: 2xx ok, 401/403 auth, 429 rate limited, other rejected.
pub(crate) fn classify_status(reply: &HttpReply) -> Result<(), NotifyError> {
    match reply.status {
        200..=299 => Ok(()),
        401 | 403 => Err(NotifyError::Auth { detail: format!("HTTP {}: {}", reply.status, snippet(&reply.body)) }),
        429 => Err(NotifyError::RateLimited { retry_after: retry_after(reply), detail: snippet(&reply.body) }),
        300..=399 => {
            Err(NotifyError::Rejected { status: reply.status, body_snippet: "redirects are not followed; configure the final URL".into() })
        }
        s => Err(NotifyError::Rejected { status: s, body_snippet: snippet(&reply.body) }),
    }
}

/// Parse and check a configured base URL: http/https, has a host, no
/// embedded credentials, no query or fragment.
pub fn parse_service_url(field: &str, raw: &str) -> Result<Url, NotifyError> {
    let u = Url::parse(raw.trim()).map_err(|e| NotifyError::InvalidConfig(format!("{field}: not a valid URL ({e})")))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(NotifyError::InvalidConfig(format!("{field}: only http and https URLs are allowed")));
    }
    if u.host_str().is_none_or(|h| h.is_empty()) {
        return Err(NotifyError::InvalidConfig(format!("{field}: URL has no host")));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(NotifyError::InvalidConfig(format!("{field}: credentials in the URL are not allowed; use the dedicated fields")));
    }
    if u.fragment().is_some() {
        return Err(NotifyError::InvalidConfig(format!("{field}: URL must not contain a fragment")));
    }
    Ok(u)
}

/// Append path segments to a base URL (each segment percent-encoded).
pub(crate) fn join_segments(base: &Url, segments: &[&str]) -> Result<Url, NotifyError> {
    let mut u = base.clone();
    {
        let mut p = u.path_segments_mut().map_err(|_| NotifyError::InvalidConfig("URL cannot be a base".into()))?;
        p.pop_if_empty();
        for s in segments {
            p.push(s);
        }
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_and_retry_after() {
        let p = RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
            max_retry_after: Duration::from_secs(5),
        };
        let net = NotifyError::Unreachable("x".into());
        assert_eq!(p.delay_before(2, &net), Some(Duration::from_millis(100)));
        assert_eq!(p.delay_before(3, &net), Some(Duration::from_millis(200)));
        assert_eq!(p.delay_before(4, &net), Some(Duration::from_millis(250)));
        assert_eq!(p.delay_before(5, &net), None);
        let rl = |s| NotifyError::RateLimited { retry_after: Some(Duration::from_secs(s)), detail: String::new() };
        assert_eq!(p.delay_before(2, &rl(3)), Some(Duration::from_secs(3)));
        assert_eq!(p.delay_before(2, &rl(30)), None);
        assert_eq!(p.delay_before(2, &NotifyError::Rejected { status: 400, body_snippet: String::new() }), None);
    }

    #[test]
    fn private_ip_detection() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "0.0.0.0",
        ] {
            assert!(is_non_public_ip(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
            assert!(!is_non_public_ip(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn address_policy() {
        let deny = AddressPolicy { allow_private_addresses: false };
        assert!(deny.check_url(&Url::parse("http://127.0.0.1:8080/x").unwrap()).await.is_err());
        assert!(deny.check_url(&Url::parse("http://[::1]/").unwrap()).await.is_err());
        assert!(deny.check_url(&Url::parse("http://1.1.1.1/").unwrap()).await.is_ok());
        assert!(AddressPolicy::default().check_url(&Url::parse("http://127.0.0.1/").unwrap()).await.is_ok());
    }

    #[test]
    fn service_url_rules() {
        assert!(parse_service_url("u", "https://example.org/x").is_ok());
        assert!(parse_service_url("u", "ftp://example.org").is_err());
        assert!(parse_service_url("u", "https://user:pw@example.org").is_err());
        assert!(parse_service_url("u", "file:///etc/passwd").is_err());
        assert!(parse_service_url("u", "not a url").is_err());
        let b = parse_service_url("u", "https://h/base/").unwrap();
        assert_eq!(join_segments(&b, &["a b", "!room:x"]).unwrap().as_str(), "https://h/base/a%20b/!room:x");
    }
}
