//! Error type of the crate.

/// Errors returned by `ilios-pki`.
///
/// Messages never contain private key material or secrets; they are safe to
/// log and to return to an administrator.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The input is not valid PEM, or does not contain the expected PEM section.
    #[error("invalid PEM: {0}")]
    Pem(String),
    /// A certificate could not be parsed or does not meet the requirements.
    #[error("invalid certificate: {0}")]
    Certificate(String),
    /// A private key could not be parsed or does not match.
    #[error("invalid private key: {0}")]
    PrivateKey(String),
    /// A certificate signing request is malformed or its signature is invalid.
    #[error("invalid certificate signing request: {0}")]
    Csr(String),
    /// The key type / algorithm is not supported (only ECDSA P-256 is).
    #[error("unsupported key: {0}")]
    UnsupportedKey(String),
    /// An argument is out of range or malformed.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// A certificate fingerprint string is malformed.
    #[error("invalid fingerprint: {0}")]
    Fingerprint(String),
    /// An enrollment bundle string is malformed.
    #[error("invalid enrollment bundle: {0}")]
    Bundle(String),
    /// A signing key (Ed25519) is malformed.
    #[error("invalid signing key: {0}")]
    SigningKey(String),
    /// A detached signature did not verify (or is malformed).
    #[error("signature verification failed")]
    BadSignature,
    /// Certificate or CSR generation failed.
    #[error("certificate generation failed: {0}")]
    Generation(String),
    /// A rustls configuration could not be built.
    #[error("TLS configuration error: {0}")]
    Tls(String),
}

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<rcgen::Error> for Error {
    fn from(e: rcgen::Error) -> Self {
        Error::Generation(e.to_string())
    }
}
