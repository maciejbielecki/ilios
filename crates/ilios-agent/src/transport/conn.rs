//! gRPC channel over a caller-supplied rustls `ClientConfig`.
//!
//! tonic 0.14 only builds its own TLS configs; to use the pinned-CA verifier
//! (enrollment) and the agent's mTLS config we hand tonic a custom connector
//! (`Endpoint::connect_with_connector`): TCP connect → `tokio_rustls`
//! handshake with *our* config (ALPN `h2`) → `hyper_util::rt::TokioIo`. The
//! endpoint itself uses an `http://` URI so tonic does not try to add its own
//! TLS layer on top.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};

/// Parsed `https://host:port` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// Parse and validate a server URL (`https://` only).
pub fn parse_url(url: &str) -> Result<Target> {
    let uri: http::Uri = url.trim().parse().with_context(|| format!("invalid server URL {url:?}"))?;
    if uri.scheme_str() != Some("https") {
        bail!("server URL must start with https:// (got {url:?})");
    }
    let host = uri.host().ok_or_else(|| anyhow!("server URL {url:?} has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok(Target { host, port: uri.port_u16().unwrap_or(443) })
}

/// Connection tunables.
#[derive(Debug, Clone)]
pub struct ChannelOptions {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for ChannelOptions {
    fn default() -> Self {
        ChannelOptions { connect_timeout: Duration::from_secs(15), request_timeout: Duration::from_secs(120) }
    }
}

/// Open a gRPC channel to `url` using `tls`.
pub async fn connect(url: &str, tls: ClientConfig, opts: &ChannelOptions) -> Result<Channel> {
    let target = parse_url(url)?;
    let server_name = ServerName::try_from(target.host.clone()).map_err(|_| anyhow!("{:?} is not a valid TLS server name", target.host))?;
    let connector = TlsConnector::from(Arc::new(tls));
    let endpoint = Endpoint::from_shared(format!("http://{}:{}", fmt_host(&target.host), target.port))
        .context("invalid endpoint")?
        .connect_timeout(opts.connect_timeout)
        .timeout(opts.request_timeout)
        .tcp_nodelay(true)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(true);
    let t = target.clone();
    let svc = tower::service_fn(move |_uri: http::Uri| {
        let connector = connector.clone();
        let name = server_name.clone();
        let t = t.clone();
        async move {
            let tcp = TcpStream::connect((t.host.as_str(), t.port))
                .await
                .map_err(|e| std::io::Error::new(e.kind(), format!("cannot reach {}:{}: {e}", t.host, t.port)))?;
            let _ = tcp.set_nodelay(true);
            let tls = connector
                .connect(name, tcp)
                .await
                .map_err(|e| std::io::Error::other(format!("TLS handshake with {}:{} failed: {}", t.host, t.port, explain_tls(&e))))?;
            Ok::<_, std::io::Error>(TokioIo::new(tls))
        }
    });
    endpoint.connect_with_connector(svc).await.map_err(|e| anyhow!("cannot connect to {url}: {}", error_chain(&e)))
}

/// Whether something accepts TCP connections there.
pub async fn reachable(t: &Target) -> bool {
    let connect = TcpStream::connect((t.host.as_str(), t.port));
    matches!(tokio::time::timeout(Duration::from_secs(5), connect).await, Ok(Ok(_)))
}

fn fmt_host(h: &str) -> String {
    if h.contains(':') { format!("[{h}]") } else { h.to_string() }
}

/// Join an error and its sources into one line.
pub fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![e.to_string()];
    let mut cur = e.source();
    while let Some(s) = cur {
        let m = s.to_string();
        if !parts.iter().any(|p| p.contains(&m)) {
            parts.push(m);
        }
        cur = s.source();
    }
    parts.join(": ")
}

/// Turn a rustls handshake error into an actionable explanation.
pub fn explain_tls(e: &std::io::Error) -> String {
    let inner = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>());
    let base = e.to_string();
    let hint = match inner {
        Some(rustls::Error::InvalidCertificate(ce)) => {
            use rustls::CertificateError as C;
            match ce {
                C::UnknownIssuer => Some(
                    "the server's certificate chain does not contain the pinned ILIOS CA (fingerprint mismatch or wrong server) — check the enrollment bundle / --ca-fingerprint / ca.crt",
                ),
                C::NotValidForName | C::NotValidForNameContext { .. } => Some(
                    "the server certificate is not valid for this host name — use exactly the URL from the enrollment bundle (one of the server's configured hostnames)",
                ),
                C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. } => Some(
                    "a certificate is outside its validity period — check this machine's clock (clock skew) and the server certificate",
                ),
                C::Revoked => Some("the server certificate is revoked"),
                C::ApplicationVerificationFailure => {
                    Some("the server presented the pinned CA itself instead of a server certificate issued by it")
                }
                _ => None,
            }
        }
        Some(rustls::Error::AlertReceived(a)) => {
            use rustls::AlertDescription as A;
            match a {
                A::CertificateRevoked => {
                    Some("the server says this agent's certificate is revoked — re-enroll with `ilios-agent enroll --force`")
                }
                A::CertificateExpired => Some("the server says this agent's certificate has expired — re-enroll, and check the clock"),
                A::BadCertificate | A::UnknownCA | A::CertificateUnknown | A::AccessDenied => Some(
                    "the server refused this agent's client certificate (unknown CA / not issued by this server) — re-enroll with `ilios-agent enroll --force`",
                ),
                A::CertificateRequired => Some("the server requires a client certificate — is this agent enrolled?"),
                A::NoApplicationProtocol => Some("the server does not speak HTTP/2 (h2) on this port — is this the gRPC port?"),
                _ => None,
            }
        }
        Some(rustls::Error::InvalidMessage(_)) | Some(rustls::Error::InappropriateMessage { .. }) => {
            Some("the peer does not speak TLS correctly — is this the ILIOS gRPC port?")
        }
        _ => None,
    };
    match hint {
        Some(h) => format!("{base} ({h})"),
        None => base,
    }
}

/// Explain a gRPC status for logs/CLI.
pub fn explain_status(s: &tonic::Status) -> String {
    use tonic::Code;
    let hint = match s.code() {
        Code::Unauthenticated => "the server does not recognise this agent's identity (unknown or revoked certificate)",
        Code::PermissionDenied => "the server refused this agent (revoked, disabled or not active)",
        Code::Unavailable => "the server is unavailable",
        Code::DeadlineExceeded => "the request timed out",
        Code::ResourceExhausted => "rate limited or message too large",
        Code::Unimplemented => "the server does not implement this call (version mismatch?)",
        Code::InvalidArgument => "the server rejected the request as invalid",
        Code::FailedPrecondition => "the server cannot process this request in its current state",
        _ => "",
    };
    let msg = s.message();
    if hint.is_empty() {
        format!("{:?}: {msg}", s.code())
    } else if msg.is_empty() {
        format!("{:?}: {hint}", s.code())
    } else {
        format!("{:?}: {msg} ({hint})", s.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        assert_eq!(parse_url("https://srv.example:8444").unwrap(), Target { host: "srv.example".into(), port: 8444 });
        assert_eq!(parse_url("https://[::1]:9").unwrap(), Target { host: "::1".into(), port: 9 });
        assert_eq!(parse_url("https://h").unwrap().port, 443);
        assert!(parse_url("http://h:1").is_err());
        assert!(parse_url("not a url").is_err());
    }

    #[test]
    fn tls_hints() {
        let e = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert!(explain_tls(&e).contains("pinned ILIOS CA"));
        let e =
            std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet));
        assert!(explain_tls(&e).contains("clock"));
        assert!(explain_status(&tonic::Status::permission_denied("revoked")).contains("revoked"));
    }
}
