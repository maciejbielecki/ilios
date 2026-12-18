//! The internal agent CA, server/agent certificate issuance, agent keys and CSRs.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber, SignatureAlgorithm, SigningKey, SubjectPublicKeyInfo,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer};
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::info::cert_info_from_der;
use crate::util::{check_pem_len, der_to_pem, random_array, single_cert_from_pem};
use crate::{AGENT_ORGANIZATION, AGENT_URI_PREFIX, Error, MAX_VALIDITY_DAYS, Result};

/// Certificates are back-dated by this much to tolerate clock skew between
/// server and agents.
const BACKDATE_MINUTES: i64 = 5;

/// DER prefix of a SubjectPublicKeyInfo for an uncompressed P-256 key:
/// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING (66 bytes) }.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, 0x03, 0x42, 0x00,
];
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

/// rcgen key pair whose serialized private key is wiped on drop.
struct ZeroizingKeyPair(KeyPair);

impl Drop for ZeroizingKeyPair {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PublicKeyData for ZeroizingKeyPair {
    fn der_bytes(&self) -> &[u8] {
        self.0.der_bytes()
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        PublicKeyData::algorithm(&self.0)
    }
}

impl SigningKey for ZeroizingKeyPair {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.0.sign(msg)
    }
}

impl ZeroizingKeyPair {
    fn generate() -> Result<Self> {
        Ok(Self(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?))
    }

    /// Loads a PKCS#8 PEM P-256 key.
    fn from_pem(key_pem: &str) -> Result<Self> {
        check_pem_len("private key", key_pem)?;
        let kp = KeyPair::from_pem(key_pem)
            .map_err(|_| Error::PrivateKey("cannot parse; expected an unencrypted PKCS#8 \"PRIVATE KEY\" PEM (ECDSA P-256)".into()))?;
        let kp = Self(kp);
        if PublicKeyData::algorithm(&kp.0) != &PKCS_ECDSA_P256_SHA256 {
            return Err(Error::UnsupportedKey("only ECDSA P-256 keys are supported".into()));
        }
        Ok(kp)
    }

    fn pem(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.serialize_pem())
    }
}

/// The internal agent certificate authority (ECDSA P-256).
///
/// Holds the CA certificate and its private key. `Debug` prints only the
/// fingerprint and expiry. The type is `Send + Sync` and can be shared via `Arc`.
pub struct CertificateAuthority {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    fingerprint: String,
    not_after: DateTime<Utc>,
    issuer: Issuer<'static, ZeroizingKeyPair>,
}

impl fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("fingerprint", &self.fingerprint)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A certificate issued by [`CertificateAuthority`].
#[derive(Clone)]
pub struct IssuedCert {
    /// PEM of the issued certificate (leaf only).
    pub cert_pem: String,
    /// PKCS#8 PEM private key, when the CA generated the key
    /// ([`CertificateAuthority::issue_server_cert`]); `None` for CSR-based issuance.
    pub key_pem: Option<Zeroizing<String>>,
    /// Serial number, see [`crate::CertInfo::serial_hex`].
    pub serial_hex: String,
    /// Lowercase hex SHA-256 of the DER certificate.
    pub fingerprint: String,
    /// Start of validity (back-dated by 5 minutes for clock skew).
    pub not_before: DateTime<Utc>,
    /// End of validity.
    pub not_after: DateTime<Utc>,
}

impl fmt::Debug for IssuedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCert")
            .field("serial_hex", &self.serial_hex)
            .field("fingerprint", &self.fingerprint)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("key_pem", &self.key_pem.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl IssuedCert {
    fn from_der(der: &[u8], key_pem: Option<Zeroizing<String>>) -> Result<Self> {
        let info = cert_info_from_der(der)?;
        Ok(Self {
            cert_pem: der_to_pem("CERTIFICATE", der),
            key_pem,
            serial_hex: info.serial_hex,
            fingerprint: info.fingerprint,
            not_before: info.not_before,
            not_after: info.not_after,
        })
    }
}

impl CertificateAuthority {
    /// Creates a new self-signed CA: ECDSA P-256, `CN=<common_name>`,
    /// `basicConstraints CA:TRUE, pathlen:0` (critical), keyUsage
    /// `keyCertSign, cRLSign`, random 128-bit serial.
    pub fn generate(common_name: &str, validity_days: u32) -> Result<Self> {
        let key = ZeroizingKeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(common_name, None)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.serial_number = Some(random_serial());
        let (nb, na) = validity(validity_days)?;
        params.not_before = nb;
        params.not_after = na;
        let cert = params.self_signed(&key)?;
        Self::from_parts(cert.der().clone(), key)
    }

    /// Loads a CA from its certificate PEM (exactly one certificate) and its
    /// PKCS#8 private key PEM. Verifies that the certificate is a CA
    /// certificate, that the key is ECDSA P-256 and that it matches the
    /// certificate.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let der = single_cert_from_pem(cert_pem)?;
        let key = ZeroizingKeyPair::from_pem(key_pem)?;
        Self::from_parts(der, key)
    }

    fn from_parts(der: CertificateDer<'static>, key: ZeroizingKeyPair) -> Result<Self> {
        let info = cert_info_from_der(der.as_ref())?;
        if !info.is_ca {
            return Err(Error::Certificate("not a CA certificate (basicConstraints CA:TRUE missing)".into()));
        }
        let (_, x509) = X509Certificate::from_der(der.as_ref()).map_err(|e| Error::Certificate(e.to_string()))?;
        if x509.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(Error::PrivateKey("the private key does not match the CA certificate".into()));
        }
        let issuer =
            Issuer::from_ca_cert_der(&der, key).map_err(|e| Error::Certificate(format!("cannot use certificate as issuer: {e}")))?;
        Ok(Self {
            cert_pem: der_to_pem("CERTIFICATE", der.as_ref()),
            cert_der: der,
            fingerprint: info.fingerprint,
            not_after: info.not_after,
            issuer,
        })
    }

    /// CA certificate PEM.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// CA certificate DER.
    pub fn cert_der(&self) -> &[u8] {
        self.cert_der.as_ref()
    }

    /// CA private key as PKCS#8 PEM (for encrypted storage by the server).
    pub fn key_pem(&self) -> Zeroizing<String> {
        self.issuer.key().pem()
    }

    /// Lowercase hex SHA-256 of the DER CA certificate (the value pinned in
    /// enrollment bundles).
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// End of the CA certificate's validity.
    pub fn not_after(&self) -> DateTime<Utc> {
        self.not_after
    }

    /// Issues a server certificate (new P-256 key) for the given names.
    ///
    /// Each entry that parses as an IP address becomes an IP SAN, everything
    /// else a DNS SAN; the first entry is also the subject CN. EKU
    /// `serverAuth`, keyUsage `digitalSignature`. `key_pem` is `Some`.
    pub fn issue_server_cert(&self, hostnames: &[String], validity_days: u32) -> Result<IssuedCert> {
        if hostnames.is_empty() {
            return Err(Error::InvalidInput("at least one hostname is required".into()));
        }
        let mut sans = Vec::with_capacity(hostnames.len());
        for h in hostnames {
            let h = h.trim();
            if h.is_empty() {
                return Err(Error::InvalidInput("empty hostname".into()));
            }
            sans.push(match h.parse::<IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => {
                    if !h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._*".contains(&b)) {
                        return Err(Error::InvalidInput(format!("invalid DNS name {h:?} (use ASCII / punycode)")));
                    }
                    SanType::DnsName(ia5(h)?)
                }
            });
        }
        let key = ZeroizingKeyPair::generate()?;
        let mut params = leaf_params(validity_days)?;
        params.distinguished_name = dn(hostnames[0].trim(), None)?;
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer)?;
        IssuedCert::from_der(cert.der().as_ref(), Some(key.pem()))
    }

    /// Issues an agent client certificate from a PKCS#10 CSR (PEM).
    ///
    /// The CSR's self-signature is verified (proof of possession; it must be
    /// `ecdsa-with-SHA256` by an ECDSA P-256 key). Only its public key is
    /// used — subject and requested extensions are ignored. The certificate
    /// has `CN=<agent uuid>, O=ILIOS Agent`, SAN URI `urn:ilios:agent:<uuid>`,
    /// EKU `clientAuth`, keyUsage `digitalSignature` and a random 128-bit
    /// serial. `key_pem` is `None`.
    pub fn issue_agent_cert(&self, agent_id: Uuid, csr_pem: &str, validity_days: u32) -> Result<IssuedCert> {
        let (nb, na) = validity(validity_days)?;
        self.issue_agent_cert_between(agent_id, csr_pem, nb, na)
    }

    pub(crate) fn issue_agent_cert_between(
        &self,
        agent_id: Uuid,
        csr_pem: &str,
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Result<IssuedCert> {
        let public_key = verified_csr_public_key(csr_pem)?;
        let id = agent_id.hyphenated().to_string();
        let mut params = leaf_params(1)?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.distinguished_name = dn(&id, Some(AGENT_ORGANIZATION))?;
        params.subject_alt_names = vec![SanType::URI(ia5(&format!("{AGENT_URI_PREFIX}{id}"))?)];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&public_key, &self.issuer)?;
        IssuedCert::from_der(cert.der().as_ref(), None)
    }

    #[cfg(test)]
    pub(crate) fn issue_server_cert_between(
        &self,
        hostnames: &[String],
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Result<IssuedCert> {
        let key = ZeroizingKeyPair::generate()?;
        let mut params = leaf_params(1)?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.distinguished_name = dn(&hostnames[0], None)?;
        params.subject_alt_names = hostnames.iter().map(|h| ia5(h).map(SanType::DnsName)).collect::<Result<_>>()?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer)?;
        IssuedCert::from_der(cert.der().as_ref(), Some(key.pem()))
    }
}

/// Generates a new ECDSA P-256 key pair and a CSR (`CN=<common_name>`) for it.
///
/// Returns `(PKCS#8 private key PEM, CSR PEM)`.
pub fn generate_key_and_csr(common_name: &str) -> Result<(Zeroizing<String>, String)> {
    let key = ZeroizingKeyPair::generate()?;
    let csr = csr_with(&key, common_name)?;
    Ok((key.pem(), csr))
}

/// Creates a CSR for an existing PKCS#8 P-256 private key (certificate
/// renewal with the same key).
pub fn csr_for_key(key_pem: &str, common_name: &str) -> Result<String> {
    let key = ZeroizingKeyPair::from_pem(key_pem)?;
    csr_with(&key, common_name)
}

/// Whether the certificate (PEM, exactly one) carries the public key of the
/// given PKCS#8 private key. Useful to check a renewed certificate before
/// replacing the stored one.
pub fn cert_matches_key(cert_pem: &str, key_pem: &str) -> Result<bool> {
    let der = single_cert_from_pem(cert_pem)?;
    let key = ZeroizingKeyPair::from_pem(key_pem)?;
    let (_, x509) = X509Certificate::from_der(der.as_ref()).map_err(|e| Error::Certificate(e.to_string()))?;
    Ok(x509.public_key().raw == key.subject_public_key_info().as_slice())
}

fn csr_with(key: &ZeroizingKeyPair, common_name: &str) -> Result<String> {
    let mut params = CertificateParams::default();
    params.distinguished_name = dn(common_name, None)?;
    Ok(params.serialize_request(key)?.pem()?)
}

/// Parses a CSR, checks it is a P-256 key signed with ECDSA-SHA256 and
/// verifies the self-signature. Returns only the public key.
fn verified_csr_public_key(csr_pem: &str) -> Result<SubjectPublicKeyInfo> {
    check_pem_len("CSR", csr_pem)?;
    let der = CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes())
        .map_err(|e| Error::Csr(format!("expected a PEM \"CERTIFICATE REQUEST\": {e}")))?;
    let (rest, csr) = X509CertificationRequest::from_der(der.as_ref()).map_err(|e| Error::Csr(format!("cannot parse PKCS#10: {e}")))?;
    if !rest.is_empty() {
        return Err(Error::Csr("trailing data after the request".into()));
    }
    let spki = csr.certification_request_info.subject_pki.raw;
    if spki.len() != P256_SPKI_PREFIX.len() + 65
        || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
        || spki[P256_SPKI_PREFIX.len()] != 0x04
    {
        return Err(Error::UnsupportedKey("CSR public key must be an uncompressed ECDSA P-256 key".into()));
    }
    if csr.signature_algorithm.algorithm.to_id_string() != OID_ECDSA_WITH_SHA256 {
        return Err(Error::UnsupportedKey("CSR must be signed with ecdsa-with-SHA256".into()));
    }
    let point = &spki[P256_SPKI_PREFIX.len()..];
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(csr.certification_request_info.raw, csr.signature_value.data.as_ref())
        .map_err(|_| Error::Csr("signature does not verify (proof of possession failed)".into()))?;
    SubjectPublicKeyInfo::from_der(spki).map_err(|e| Error::Csr(format!("public key: {e}")))
}

fn leaf_params(validity_days: u32) -> Result<CertificateParams> {
    let mut params = CertificateParams::default();
    let (nb, na) = validity(validity_days)?;
    params.not_before = nb;
    params.not_after = na;
    params.serial_number = Some(random_serial());
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn dn(common_name: &str, organization: Option<&str>) -> Result<DistinguishedName> {
    let cn = common_name.trim();
    if cn.is_empty() || cn.len() > 64 || cn.chars().any(char::is_control) {
        return Err(Error::InvalidInput("common name must be 1..=64 bytes without control characters".into()));
    }
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    if let Some(o) = organization {
        dn.push(DnType::OrganizationName, o);
    }
    Ok(dn)
}

fn ia5(s: &str) -> Result<Ia5String> {
    Ia5String::try_from(s.to_owned()).map_err(|_| Error::InvalidInput(format!("{s:?} is not an ASCII (IA5) string")))
}

/// Random positive 128-bit serial (first byte forced non-zero so the encoding
/// always has 16 significant bytes).
fn random_serial() -> SerialNumber {
    let mut bytes: [u8; 16] = random_array();
    if bytes[0] == 0 {
        bytes[0] = 1;
    }
    SerialNumber::from_slice(&bytes)
}

pub(crate) fn validity(days: u32) -> Result<(time::OffsetDateTime, time::OffsetDateTime)> {
    if days == 0 || days > MAX_VALIDITY_DAYS {
        return Err(Error::InvalidInput(format!("validity_days must be 1..={MAX_VALIDITY_DAYS}, got {days}")));
    }
    let now = Utc::now();
    let nb = now - Duration::minutes(BACKDATE_MINUTES);
    let na = now + Duration::days(i64::from(days));
    Ok((to_time(nb)?, to_time(na)?))
}

pub(crate) fn to_time(t: DateTime<Utc>) -> Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(t.timestamp()).map_err(|e| Error::InvalidInput(format!("time out of range: {e}")))
}

#[cfg(test)]
#[path = "ca_tests.rs"]
mod tests;
