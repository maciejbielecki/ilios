//! Locality of LLM providers.
//!
//! `is_local = true` gives a provider the (looser) "local" data policy and
//! lets it be used in local-only mode, so it is only accepted when the
//! provider's effective base URL really points into the operator's network:
//! the host is a loopback, RFC 1918, CGNAT (100.64.0.0/10) or IPv6 ULA
//! address, or a host name that resolves **only** to such addresses. A hosted
//! kind (OpenAI, Anthropic, OpenRouter, Gemini) on its default public endpoint
//! is never local.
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
//!
//! A provider that is **not** local must not become a way to reach internal
//! services: an address inside the network needs `ai:egress` when it is saved.
//! Otherwise (`private_allowed = false`) only public addresses are contacted
//! ([`is_public_ip`]). Link-local and cloud metadata addresses are refused by
//! the client for every provider, trusted or not.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use ilios_ai::{ChatRequest, ChatResponse, ConnectionTest, LlmError, LlmProvider, ModelInfo, ProviderConfig, ProviderKind};
use ilios_core::net::{embedded_v4, is_link_local_or_metadata};

/// Upper bound of one name resolution during a check.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

fn v4_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() || ip.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn v6_private(ip: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_v4(ip) {
        return v4_private(v4);
    }
    ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Whether `ip` is inside the operator's network (see the module docs).
pub fn is_private_ip(ip: IpAddr) -> bool {
    !is_link_local_or_metadata(ip)
        && match ip {
            IpAddr::V4(v4) => v4_private(v4),
            IpAddr::V6(v6) => v6_private(v6),
        }
}

/// Whether `ip` is a globally routable address that is no metadata service.
/// Documentation ranges count as public: they lead nowhere, least of all
/// into the operator's network.
pub fn is_public_ip(ip: IpAddr) -> bool {
    let documentation = match ip {
        IpAddr::V4(v4) => v4.is_documentation(),
        IpAddr::V6(v6) => v6.segments()[..2] == [0x2001, 0x0db8],
    };
    !is_link_local_or_metadata(ip) && (documentation || !ilios_notify::is_non_public_ip(&ip))
}

/// Whether outgoing requests of this process go through an HTTP proxy. The
/// proxy resolves the names then, so the client cannot check addresses.
pub fn proxy_configured() -> bool {
    ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()))
}

/// A hosted kind on its default public endpoint (never local).
pub fn is_hosted_default(kind: ProviderKind, effective_base_url: &str) -> bool {
    let info = kind.info();
    !info.is_local_default && !info.default_base_url.is_empty() && effective_base_url == info.default_base_url.trim_end_matches('/')
}

/// Host and port of an `http(s)` URL (IPv6 without brackets).
fn host_port(url: &str) -> Result<(String, u16), String> {
    ilios_ai::url_host_port(url).ok_or_else(|| "the base URL must be an http or https URL with a host".to_string())
}

/// Check that a provider of `kind` at `effective_base_url` is local.
/// `Ok` carries the checked addresses; `Err` the reason it is not local.
pub async fn check_local(kind: ProviderKind, effective_base_url: &str) -> Result<Vec<IpAddr>, String> {
    if is_hosted_default(kind, effective_base_url) {
        return Err(format!("{effective_base_url} is the public endpoint of a hosted service and can never be local"));
    }
    let (host, addrs) = resolve(effective_base_url).await?;
    if let Some(bad) = addrs.iter().find(|a| !is_private_ip(**a)) {
        return Err(not_local_reason(&host, *bad));
    }
    Ok(addrs)
}

/// Host and addresses of a base URL.
async fn resolve(url: &str) -> Result<(String, Vec<IpAddr>), String> {
    let (host, port) = host_port(url)?;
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
    Ok((host, addrs))
}

/// The first address of `url` that is refused by `allowed`. A name that does
/// not resolve now is no finding: the client checks again when it connects.
pub async fn refused_address(url: &str, allowed: fn(IpAddr) -> bool) -> Option<IpAddr> {
    resolve(url).await.ok()?.1.into_iter().find(|ip| !allowed(*ip))
}

/// Why `host` (an address literal or a name that resolved to `bad`) is not local.
fn not_local_reason(host: &str, bad: IpAddr) -> String {
    const KINDS: &str = "a loopback, private (RFC 1918), CGNAT or IPv6 ULA address";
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
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "fd00::1",
            "fc12::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in
            ["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.255.255", "203.0.113.5", "0.0.0.0", "2001:db8::1", "::ffff:8.8.8.8", "::"]
        {
            assert!(!is_private_ip(ip.parse().unwrap()), "{ip}");
        }
        // link-local and metadata services are neither local nor public
        for ip in ["169.254.169.254", "169.254.10.10", "100.100.100.200", "fd00:ec2::254", "fe80::1", "::ffff:169.254.169.254"] {
            let ip = ip.parse().unwrap();
            assert!(!is_private_ip(ip) && !is_public_ip(ip), "{ip}");
        }
        assert!(is_public_ip("8.8.8.8".parse().unwrap()) && is_public_ip("2606:4700::1111".parse().unwrap()));
        for ip in ["127.0.0.1", "0.0.0.0", "10.0.0.1", "::1", "fd00::1", "64:ff9b::7f00:1"] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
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
        assert_eq!(e, "203.0.113.5 is not a loopback, private (RFC 1918), CGNAT or IPv6 ULA address");
        let e = check_local(ProviderKind::OpenAiCompatible, "http://[2001:db8::7]:8000/v1").await.unwrap_err();
        assert!(e.starts_with("2001:db8::7 is not a loopback"), "{e}");
        assert_eq!(
            not_local_reason("llm.example.net", "198.51.100.9".parse().unwrap()),
            "llm.example.net resolves to 198.51.100.9, which is not a loopback, private (RFC 1918), CGNAT or IPv6 ULA address"
        );
        let e = check_local(ProviderKind::OpenAi, "https://api.openai.com/v1").await.unwrap_err();
        assert!(e.contains("hosted"), "{e}");
    }
}
