//! `ilios-server healthcheck`: ask the local server for `GET /health/ready`.
//!
//! Used by the container HEALTHCHECK and the install/upgrade scripts. The
//! request goes to the configured HTTP listen address (`http.bind`; an
//! unspecified address `0.0.0.0` / `::` becomes the loopback address of the
//! same family). With TLS the server must present exactly the certificate
//! configured for it: `<data_dir>/tls/server.crt` (`http.tls = "internal"`)
//! or `http.cert_file` (`"files"`); its leaf is compared byte for byte,
//! must be within its validity period, and the handshake signatures are
//! verified. Nothing else is trusted, and there is no accept-any mode.
//!
//! Success = HTTP 200 with `{"status": "ok"}`; anything else is an error
//! carrying a one-line reason.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{Config, HttpTls};

/// Largest response accepted from the probe.
const MAX_RESPONSE: usize = 64 * 1024;

/// The address to probe: `http.bind` with an unspecified IP replaced by the
/// loopback address of the same family.
pub fn probe_addr(cfg: &Config) -> Result<SocketAddr, String> {
    let bind = cfg.http.bind.trim();
    let mut addr: SocketAddr = bind.parse().map_err(|_| format!("http.bind {bind:?} is not an IP address and port"))?;
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        IpAddr::V6(ip) if ip.is_unspecified() => addr.set_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => {}
    }
    Ok(addr)
}

/// The certificate file the server presents (`None` for `http.tls = "off"`).
pub fn certificate_path(cfg: &Config) -> Option<PathBuf> {
    match cfg.http.tls {
        HttpTls::Internal => Some(cfg.server.data_dir.join("tls").join("server.crt")),
        HttpTls::Files => Some(PathBuf::from(&cfg.http.cert_file)),
        HttpTls::Off => None,
    }
}

/// Accepts exactly one end-entity certificate (the configured one) within
/// its validity period; handshake signatures are verified with ring.
#[derive(Debug)]
struct ExactCertVerifier {
    leaf: CertificateDer<'static>,
    not_before: i64,
    not_after: i64,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for ExactCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() != self.leaf.as_ref() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        let now = now.as_secs() as i64;
        if now < self.not_before {
            return Err(rustls::Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now > self.not_after {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connector(cert_path: &std::path::Path) -> Result<tokio_rustls::TlsConnector, String> {
    let pem = std::fs::read_to_string(cert_path).map_err(|e| format!("cannot read the server certificate {}: {e}", cert_path.display()))?;
    let leaf = ilios_pki::tls::certs_from_pem(&pem)
        .map_err(|e| format!("server certificate {}: {e}", cert_path.display()))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("server certificate {} contains no certificate", cert_path.display()))?;
    let info = ilios_pki::cert_info_from_der(leaf.as_ref()).map_err(|e| format!("server certificate {}: {e}", cert_path.display()))?;
    let provider = ilios_pki::tls::provider();
    let verifier = ExactCertVerifier {
        leaf,
        not_before: info.not_before.timestamp(),
        not_after: info.not_after.timestamp(),
        provider: provider.clone(),
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// Name sent as SNI / `Host`: the first configured server host name.
fn server_name(cfg: &Config) -> String {
    cfg.server.hostnames.iter().map(|h| h.trim()).find(|h| !h.is_empty()).unwrap_or("localhost").to_string()
}

/// Probe the server. `Ok(())` = ready; `Err` = one-line reason.
pub async fn check(cfg: &Config, timeout: Duration) -> Result<(), String> {
    match tokio::time::timeout(timeout, probe(cfg)).await {
        Ok(r) => r,
        Err(_) => {
            Err(format!("no answer from {} within {} s", probe_addr(cfg).map(|a| a.to_string()).unwrap_or_default(), timeout.as_secs()))
        }
    }
}

async fn probe(cfg: &Config) -> Result<(), String> {
    let addr = probe_addr(cfg)?;
    let host = server_name(cfg);
    // read the certificate before connecting: a configuration error is reported as such
    let connector = certificate_path(cfg).map(|p| tls_connector(&p)).transpose()?;
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    let (status, body) = match connector {
        None => request(tcp, &host).await?,
        Some(c) => {
            let name = ServerName::try_from(host.clone()).unwrap_or_else(|_| ServerName::try_from("localhost").expect("valid name"));
            let tls = c.connect(name, tcp).await.map_err(|e| format!("TLS handshake with {addr} failed: {e}"))?;
            request(tls, &host).await?
        }
    };
    let json: Option<Value> = serde_json::from_slice(&body).ok();
    let ok = json.as_ref().and_then(|j| j.get("status")).and_then(Value::as_str) == Some("ok");
    if status == 200 && ok {
        return Ok(());
    }
    let detail = match &json {
        Some(j) => ["status", "database", "migrated"]
            .iter()
            .filter_map(|k| j.get(*k).map(|v| format!("{k}={}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))))
            .collect::<Vec<_>>()
            .join(" "),
        None => "the body is not the health JSON".into(),
    };
    Err(format!("not ready: HTTP {status} from {addr}/health/ready ({detail})"))
}

/// Send the request and read `(status, body)`.
async fn request<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, host: &str) -> Result<(u16, Vec<u8>), String> {
    let req = format!(
        "GET /health/ready HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ilios-server-healthcheck\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.map_err(|e| format!("sending the request failed: {e}"))?;
    s.flush().await.map_err(|e| format!("sending the request failed: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(done) = parse_response(&buf, false)? {
            return Ok(done);
        }
        let n = match s.read(&mut chunk).await {
            Ok(n) => n,
            // a peer closing without TLS close_notify: use what arrived
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(format!("reading the response failed: {e}")),
        };
        if n == 0 {
            return parse_response(&buf, true)?.ok_or_else(|| "the connection closed before a complete response".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE {
            return Err("the response is too large".into());
        }
    }
}

/// `Some((status, body))` once `buf` holds a complete HTTP/1.1 response
/// (`Content-Length`, chunked, or - at `eof` - a body ended by the connection).
fn parse_response(buf: &[u8], eof: bool) -> Result<Option<(u16, Vec<u8>)>, String> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "the response header is not text".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .strip_prefix("HTTP/1.")
        .and_then(|r| r.get(2..5))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("not an HTTP response: {:?}", status_line.chars().take(60).collect::<String>()))?;
    let mut length = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = Some(v.parse::<usize>().map_err(|_| "invalid Content-Length".to_string())?);
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body = &buf[end + 4..];
    let body = if chunked {
        dechunk(body)
    } else {
        match length {
            Some(n) if body.len() >= n => Some(body[..n].to_vec()),
            // without a length the body ends with the connection
            None if eof => Some(body.to_vec()),
            _ => None,
        }
    };
    Ok(body.map(|b| (status, b)))
}

/// Decode a complete chunked body (`None` while incomplete).
fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&b[..eol]).ok()?.split(';').next()?.trim();
        let size = usize::from_str_radix(size, 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        if b.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let mut c = Config::default();
        c.http.bind = "0.0.0.0:8443".into();
        assert_eq!(probe_addr(&c).unwrap(), "127.0.0.1:8443".parse().unwrap());
        c.http.bind = "[::]:9443".into();
        assert_eq!(probe_addr(&c).unwrap(), "[::1]:9443".parse().unwrap());
        c.http.bind = "10.0.0.5:8443".into();
        assert_eq!(probe_addr(&c).unwrap(), "10.0.0.5:8443".parse().unwrap());
        c.http.bind = "server:8443".into();
        assert!(probe_addr(&c).is_err());
    }

    #[test]
    fn responses() {
        let r = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 15\r\n\r\n{\"status\":\"ok\"}";
        assert_eq!(parse_response(r, false).unwrap(), Some((200, b"{\"status\":\"ok\"}".to_vec())));
        assert_eq!(parse_response(&r[..r.len() - 3], false).unwrap(), None, "incomplete body");
        let n = b"HTTP/1.1 200 OK\r\n\r\n{}";
        assert_eq!(parse_response(n, false).unwrap(), None);
        assert_eq!(parse_response(n, true).unwrap(), Some((200, b"{}".to_vec())));
        let c = b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_response(c, false).unwrap(), Some((503, b"{\"a\":1}".to_vec())));
        assert!(parse_response(b"SSH-2.0-OpenSSH\r\n\r\n", true).is_err());
    }
}
