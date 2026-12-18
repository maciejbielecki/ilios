//! rustls configurations for enrollment, AgentLink (mTLS) and HTTPS.
//!
//! Every config is built with `builder_with_provider` and the `ring`
//! provider, so a process-wide default provider is not required. TLS 1.3 and
//! 1.2 are enabled (rustls negotiates 1.3 whenever the peer supports it).
//!
//! ALPN: the gRPC configs ([`client_config_pinned`], [`client_config_mtls`],
//! [`server_config`]) advertise only `h2`; [`server_config_no_client_auth`]
//! advertises `h2` and `http/1.1`. `alpn_protocols` is a public field of the
//! returned configs and may be changed by the caller.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};

use crate::util::{check_pem_len, constant_time_eq, fingerprint_bytes};
use crate::{Error, Result};

/// ALPN id for HTTP/2 (gRPC).
pub const ALPN_H2: &[u8] = b"h2";
/// ALPN id for HTTP/1.1.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

/// The `ring` crypto provider used by every config of this module.
pub fn provider() -> Arc<CryptoProvider> {
    // rustls 0.23.48 deprecated the ring provider constructor because ring has
    // no post-quantum key exchange. The only alternative is aws-lc-rs, which
    // the project's TLS policy forbids, so the deprecation is accepted here.
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// Install the ring provider as the process-wide rustls default.
///
/// Every ILIOS binary calls this once at start-up so that libraries which
/// build their own rustls configuration (tonic, reqwest, sqlx) pick ring.
/// Calling it again, or after another provider was installed, is a no-op.
pub fn install_default_provider() {
    let p = provider();
    let _ = CryptoProvider::install_default((*p).clone());
}

fn tls_err(e: impl std::fmt::Display) -> Error {
    Error::Tls(e.to_string())
}

/// Parses all `CERTIFICATE` sections of a PEM string (at least one).
pub fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    crate::util::certs_from_pem(pem)
}

/// Parses the first private key (PKCS#8, SEC1 or PKCS#1) of a PEM string.
pub fn private_key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>> {
    check_pem_len("private key", pem)?;
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| Error::PrivateKey("no usable PRIVATE KEY section found in PEM".into()))
}

fn root_store(ca_pem: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for c in certs_from_pem(ca_pem)? {
        roots.add(c).map_err(|e| Error::Certificate(format!("unusable CA certificate: {e}")))?;
    }
    Ok(roots)
}

/// Server certificate verifier for enrollment, pinned to a CA fingerprint.
///
/// The server is accepted only if the presented chain (end-entity +
/// intermediates) contains a CA certificate (`basicConstraints CA:TRUE`) whose
/// SHA-256 fingerprint equals `pinned_fingerprint`, **and** the end-entity
/// certificate verifies against that CA alone as trust anchor with normal
/// WebPKI rules (signature, validity period, EKU serverAuth, server name).
/// Any other chain is rejected; the end-entity itself may not be the pinned CA.
///
/// `pinned_fingerprint` is normalized with [`crate::normalize_fingerprint`].
pub fn pinned_ca_verifier(pinned_fingerprint: &str) -> Result<Arc<dyn ServerCertVerifier>> {
    Ok(Arc::new(PinnedCaVerifier { pinned: fingerprint_bytes(pinned_fingerprint)?, provider: provider() }))
}

#[derive(Debug)]
struct PinnedCaVerifier {
    pinned: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedCaVerifier {
    fn algs(&self) -> &WebPkiSupportedAlgorithms {
        &self.provider.signature_verification_algorithms
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).into()
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if constant_time_eq(&sha256(end_entity.as_ref()), &self.pinned) {
            // The pinned CA itself presented as the server certificate.
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        let mut anchor = None;
        for c in intermediates {
            if constant_time_eq(&sha256(c.as_ref()), &self.pinned) {
                anchor = Some(c);
                break;
            }
        }
        let Some(anchor) = anchor else {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        };
        let is_ca = crate::cert_info_from_der(anchor.as_ref()).is_ok_and(|i| i.is_ca);
        if !is_ca {
            return Err(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        let mut roots = RootCertStore::empty();
        roots.add(anchor.clone().into_owned()).map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(format!("pinned verifier: {e}")))?;
        inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, self.algs())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, self.algs())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs().supported_schemes()
    }
}

/// Client config for the enrollment connection: pinned-CA server
/// verification ([`pinned_ca_verifier`]), no client certificate, ALPN `h2`.
pub fn client_config_pinned(pinned_fingerprint: &str) -> Result<ClientConfig> {
    let verifier = pinned_ca_verifier(pinned_fingerprint)?;
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(cfg)
}

/// Client config for AgentLink (mutual TLS): trusts only the certificates in
/// `ca_pem` (normal WebPKI validation incl. server name), presents
/// `cert_pem` (leaf, optionally followed by intermediates) with `key_pem`.
/// ALPN `h2`.
pub fn client_config_mtls(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<ClientConfig> {
    let roots = root_store(ca_pem)?;
    let chain = certs_from_pem(cert_pem)?;
    let key = private_key_from_pem(key_pem)?;
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map_err(tls_err)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(tls_err)?;
    cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(cfg)
}

/// Server config for the gRPC listener: presents `chain_pem` (leaf + CA)
/// with `key_pem` and validates client certificates against `client_ca_pem`.
///
/// With `client_auth_optional = true`, clients without a certificate may
/// connect (needed for the Enrollment service on the same port); the
/// application must then check per call whether a verified peer certificate
/// is present. A client that *does* present a certificate must still chain to
/// `client_ca_pem`. ALPN `h2`.
pub fn server_config(chain_pem: &str, key_pem: &str, client_ca_pem: &str, client_auth_optional: bool) -> Result<ServerConfig> {
    let chain = certs_from_pem(chain_pem)?;
    let key = private_key_from_pem(key_pem)?;
    let roots = Arc::new(root_store(client_ca_pem)?);
    let builder = WebPkiClientVerifier::builder_with_provider(roots, provider());
    let builder = if client_auth_optional { builder.allow_unauthenticated() } else { builder };
    let verifier = builder.build().map_err(tls_err)?;
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map_err(tls_err)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(tls_err)?;
    cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
    Ok(cfg)
}

/// Server config without client authentication (HTTPS UI/API).
/// ALPN `h2`, `http/1.1`.
pub fn server_config_no_client_auth(chain_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let chain = certs_from_pem(chain_pem)?;
    let key = private_key_from_pem(key_pem)?;
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(VERSIONS)
        .map_err(tls_err)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(tls_err)?;
    cfg.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    Ok(cfg)
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
