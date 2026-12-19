//! Locality of LLM providers.
//!
//! `is_local = true` gives a provider the (looser) "local" data policy and
//! lets it be used in local-only mode, so it is only accepted when the
//! provider's effective base URL really points into the operator's network:
//! the host is a loopback, RFC 1918, link-local, CGNAT (100.64.0.0/10) or
//! IPv6 ULA / link-local / loopback address, or a host name that resolves
//! **only** to such addresses. A hosted kind (OpenAI, Anthropic, OpenRouter,
//! Gemini) on its default public endpoint is never local.
//!
//! The check runs when a provider is saved and again before every request
//! ([`LocalityGuard`]); a failed check blocks the request
//! (`blocked_by_policy`) instead of sending it. For host names the HTTP
//! client of a local provider additionally resolves through a filtering
//! resolver (`ilios_ai::BuildOptions::address_filter`), so it can only
//! connect to addresses that pass the same check, even if DNS changes
//! between the check and the connection.
//!
//! An administrator (`ai:egress`) can set `trusted_endpoint` on a provider
//! to vouch for an endpoint the check refuses (for example an internal
//! service reached through a public address); trusted providers skip the
//! address check, never a hosted default endpoint.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use ilios_ai::{ChatRequest, ChatResponse, ConnectionTest, LlmError, LlmProvider, ModelInfo, ProviderConfig, ProviderKind};

/// Upper bound of one name resolution during a check.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

fn v4_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn v6_private(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_private(v4);
    }
    let first = ip.segments()[0];
    ip.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// Whether `ip` is inside the operator's network (see the module docs).
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_private(v4),
        IpAddr::V6(v6) => v6_private(v6),
    }
}

/// A hosted kind on its default public endpoint (never local).
pub fn is_hosted_default(kind: ProviderKind, effective_base_url: &str) -> bool {
    let info = kind.info();
    !info.is_local_default && !info.default_base_url.is_empty() && effective_base_url == info.default_base_url.trim_end_matches('/')
}

/// Host and port of an `http(s)` URL (IPv6 without brackets).
fn host_port(url: &str) -> Result<(String, u16), String> {
    let uri: axum::http::Uri = url.parse().map_err(|_| format!("cannot parse the base URL {url:?}"))?;
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        Some("https") => 443,
        _ => return Err("the base URL must use http or https".into()),
    };
    let host = uri.host().filter(|h| !h.is_empty()).ok_or_else(|| "the base URL has no host".to_string())?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok((host, uri.port_u16().unwrap_or(default_port)))
}

/// Check that a provider of `kind` at `effective_base_url` is local.
/// `Ok` carries the checked addresses; `Err` the reason it is not local.
pub async fn check_local(kind: ProviderKind, effective_base_url: &str) -> Result<Vec<IpAddr>, String> {
    if is_hosted_default(kind, effective_base_url) {
        return Err(format!("{effective_base_url} is the public endpoint of a hosted service and can never be local"));
    }
    let (host, port) = host_port(effective_base_url)?;
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host.as_str(), port))).await {
            Ok(Ok(a)) => a.map(|s| s.ip()).collect(),
            Ok(Err(e)) => return Err(format!("{host} cannot be resolved ({e})")),
            Err(_) => return Err(format!("resolving {host} timed out")),
        },
    };
    if addrs.is_empty() {
        return Err(format!("{host} did not resolve to any address"));
    }
    if let Some(bad) = addrs.iter().find(|a| !is_private_ip(**a)) {
        return Err(not_local_reason(&host, *bad));
    }
    Ok(addrs)
}

/// Why `host` (an address literal or a name that resolved to `bad`) is not local.
fn not_local_reason(host: &str, bad: IpAddr) -> String {
    const KINDS: &str = "a loopback, private (RFC 1918), link-local, CGNAT or IPv6 ULA address";
    if host.parse::<IpAddr>().is_ok() { format!("{bad} is not {KINDS}") } else { format!("{host} resolves to {bad}, which is not {KINDS}") }
}

/// Wraps the client of a provider marked local (and not a trusted endpoint):
/// every request first re-checks the address and is refused with
/// [`LlmError::BlockedByPolicy`] when the check fails.
pub struct LocalityGuard {
    inner: Arc<dyn LlmProvider>,
    kind: ProviderKind,
    url: String,
}

impl LocalityGuard {
    pub fn wrap(inner: Arc<dyn LlmProvider>, cfg: &ProviderConfig) -> Arc<dyn LlmProvider> {
        Arc::new(LocalityGuard { inner, kind: cfg.kind, url: cfg.effective_base_url() })
    }

    async fn check(&self) -> Result<(), LlmError> {
        check_local(self.kind, &self.url).await.map(|_| ()).map_err(|reason| {
            tracing::warn!(provider = %self.inner.name(), "request to a local LLM provider blocked: {reason}");
            LlmError::BlockedByPolicy(format!("provider {:?} is marked local but {reason}", self.inner.name()))
        })
    }
}

#[tonic::async_trait]
impl LlmProvider for LocalityGuard {
    fn kind(&self) -> ProviderKind {
        self.inner.kind()
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn is_local(&self) -> bool {
        self.inner.is_local()
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError> {
        self.check().await?;
        self.inner.list_models().await
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        self.check().await?;
        self.inner.chat(req).await
    }

    async fn test_connection(&self) -> ConnectionTest {
        match self.check().await {
            Ok(()) => self.inner.test_connection().await,
            Err(e) => ConnectionTest { ok: false, detail: e.to_string(), latency_ms: 0, models_found: None, error_kind: Some(e.kind()) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.10.10",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "fd00::1",
            "fc12::1",
            "fe80::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in
            ["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.255.255", "203.0.113.5", "0.0.0.0", "2001:db8::1", "::ffff:8.8.8.8", "::"]
        {
            assert!(!is_private_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn urls() {
        assert_eq!(host_port("http://127.0.0.1:11434").unwrap(), ("127.0.0.1".into(), 11434));
        assert_eq!(host_port("https://[fd00::5]/v1").unwrap(), ("fd00::5".into(), 443));
        assert_eq!(host_port("http://llm.internal/v1").unwrap(), ("llm.internal".into(), 80));
        assert!(host_port("ftp://x").is_err());
        assert!(is_hosted_default(ProviderKind::OpenAi, "https://api.openai.com/v1"));
        assert!(!is_hosted_default(ProviderKind::OpenAi, "http://10.0.0.5:8000/v1"));
        assert!(!is_hosted_default(ProviderKind::Ollama, "http://127.0.0.1:11434"));
    }

    #[tokio::test]
    async fn checks() {
        assert!(check_local(ProviderKind::Ollama, "http://127.0.0.1:11434").await.is_ok());
        assert!(check_local(ProviderKind::OpenAiCompatible, "http://[fd00::1]:8000/v1").await.is_ok());
        assert!(check_local(ProviderKind::OpenAiCompatible, "http://localhost:8000/v1").await.is_ok());
        let e = check_local(ProviderKind::OpenAiCompatible, "http://203.0.113.5:8000/v1").await.unwrap_err();
        assert_eq!(e, "203.0.113.5 is not a loopback, private (RFC 1918), link-local, CGNAT or IPv6 ULA address");
        let e = check_local(ProviderKind::OpenAiCompatible, "http://[2001:db8::7]:8000/v1").await.unwrap_err();
        assert!(e.starts_with("2001:db8::7 is not a loopback"), "{e}");
        assert_eq!(
            not_local_reason("llm.example.net", "198.51.100.9".parse().unwrap()),
            "llm.example.net resolves to 198.51.100.9, which is not a loopback, private (RFC 1918), link-local, CGNAT or IPv6 ULA address"
        );
        let e = check_local(ProviderKind::OpenAi, "https://api.openai.com/v1").await.unwrap_err();
        assert!(e.contains("hosted"), "{e}");
    }
}
