//! ILIOS PKI primitives.
//!
//! This crate is a pure library (no database, no network I/O) shared by the
//! management server (CA side) and the agent (client side). It implements
//! ARCHITECTURE.md §5 "Identity and enrollment":
//!
//! * [`CertificateAuthority`] — the internal ECDSA P-256 agent CA: server
//!   certificates for the gRPC listener and agent client certificates issued
//!   from CSRs (only the CSR's public key is used).
//! * [`generate_key_and_csr`] / [`csr_for_key`] — agent-side key + CSR.
//! * [`cert_info_from_der`] / [`cert_info_from_pem`] — serial, fingerprint,
//!   validity and agent id of a certificate.
//! * [`tls`] — rustls configurations (pinned-CA enrollment client, mTLS
//!   client, mTLS server, plain HTTPS server), all on the `ring` provider.
//! * [`signing`] — domain-separated Ed25519 signatures over SHA-256 digests
//!   (agent updates, plugin packages).
//! * [`EnrollmentBundle`] — the `ILIOS1.` enrollment bundle string.
//! * [`secure_fs`] — owner-only files and directories (Unix modes / Windows ACLs).
//!
//! Private key material is returned in [`Zeroizing`] containers and no
//! `Debug` implementation of this crate prints key material or secrets.
//!
//! All TLS code uses `rustls` with the `ring` provider passed explicitly, so it
//! works whether or not a process-wide default provider is installed.

#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

mod bundle;
mod ca;
mod error;
mod info;
pub mod secure_fs;
pub mod signing;
pub mod tls;
mod util;

pub use bundle::{BUNDLE_PREFIX, EnrollmentBundle};
pub use ca::{CertificateAuthority, IssuedCert, cert_matches_key, csr_for_key, generate_key_and_csr};
pub use error::{Error, Result};
pub use info::{CertInfo, cert_info_from_der, cert_info_from_pem};
pub use util::{constant_time_eq, fingerprint_der, normalize_fingerprint, random_token, sha256_hex};

pub use uuid::Uuid;
pub use zeroize::Zeroizing;

/// Organization (`O=`) placed in the subject of every agent certificate.
pub const AGENT_ORGANIZATION: &str = "ILIOS Agent";

/// Prefix of the SAN URI that carries the agent id: `urn:ilios:agent:<uuid>`.
pub const AGENT_URI_PREFIX: &str = "urn:ilios:agent:";

/// Upper bound for `validity_days` arguments (100 years).
pub const MAX_VALIDITY_DAYS: u32 = 36_500;
