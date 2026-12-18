//! Certificate inspection.

use chrono::{DateTime, Utc};
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer as _;

use crate::util::{fingerprint_der, single_cert_from_pem};
use crate::{AGENT_URI_PREFIX, Error, Result};

/// Facts about a certificate, as stored by the server (`agent_certificates`)
/// and used for logging/expiry decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Serial number as lowercase hex of its unsigned big-endian value,
    /// without leading zero bytes (at least two hex digits).
    pub serial_hex: String,
    /// Lowercase hex SHA-256 of the DER certificate.
    pub fingerprint: String,
    /// First subject common name, if any.
    pub subject_cn: Option<String>,
    /// Agent id: from the SAN URI `urn:ilios:agent:<uuid>`; if absent, the
    /// subject CN when it parses as a UUID.
    pub agent_id: Option<Uuid>,
    /// `basicConstraints CA:TRUE`.
    pub is_ca: bool,
    /// Start of validity.
    pub not_before: DateTime<Utc>,
    /// End of validity.
    pub not_after: DateTime<Utc>,
}

/// Parses a DER certificate. Never panics on malformed input.
///
/// This does **not** verify the certificate's signature or chain; it only
/// reads it. Use it on certificates that rustls has already verified (e.g. the
/// mTLS peer certificate) to derive the agent id.
pub fn cert_info_from_der(der: &[u8]) -> Result<CertInfo> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| Error::Certificate(format!("cannot parse DER certificate: {e}")))?;
    if !rest.is_empty() {
        return Err(Error::Certificate("trailing data after the certificate".into()));
    }

    let subject_cn = cert.subject().iter_common_name().next().and_then(|a| a.as_str().ok()).map(str::to_owned);

    let mut agent_id = None;
    let san = cert.subject_alternative_name().map_err(|e| Error::Certificate(format!("invalid subjectAltName: {e}")))?;
    if let Some(san) = san {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name
                && let Some(rest) = uri.strip_prefix(AGENT_URI_PREFIX)
            {
                agent_id =
                    Some(Uuid::parse_str(rest).map_err(|_| Error::Certificate(format!("SAN URI {uri:?} does not contain a valid UUID")))?);
                break;
            }
        }
    }
    if agent_id.is_none() {
        agent_id = subject_cn.as_deref().and_then(|cn| Uuid::parse_str(cn).ok());
    }

    let is_ca =
        cert.basic_constraints().map_err(|e| Error::Certificate(format!("invalid basicConstraints: {e}")))?.is_some_and(|bc| bc.value.ca);

    let validity = cert.validity();
    Ok(CertInfo {
        serial_hex: serial_hex(cert.raw_serial()),
        fingerprint: fingerprint_der(der),
        subject_cn,
        agent_id,
        is_ca,
        not_before: ts(validity.not_before.timestamp())?,
        not_after: ts(validity.not_after.timestamp())?,
    })
}

/// Parses a PEM certificate (exactly one `CERTIFICATE` section).
pub fn cert_info_from_pem(pem: &str) -> Result<CertInfo> {
    let der = single_cert_from_pem(pem)?;
    cert_info_from_der(der.as_ref())
}

fn ts(secs: i64) -> Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp(secs, 0).ok_or_else(|| Error::Certificate("validity time out of range".into()))
}

fn serial_hex(raw: &[u8]) -> String {
    let first_nonzero = raw.iter().position(|b| *b != 0).unwrap_or(raw.len());
    let trimmed = &raw[first_nonzero..];
    if trimmed.is_empty() { "00".to_owned() } else { hex::encode(trimmed) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_hex_strips_leading_zeroes() {
        assert_eq!(serial_hex(&[0, 0x80, 1]), "8001");
        assert_eq!(serial_hex(&[0]), "00");
        assert_eq!(serial_hex(&[]), "00");
        assert_eq!(serial_hex(&[0x12]), "12");
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed = 0x1234_5678_u32;
        for len in 0..300usize {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            assert!(cert_info_from_der(&data).is_err());
        }
        assert!(cert_info_from_der(&[0x30, 0x82, 0xff, 0xff]).is_err());
        assert!(cert_info_from_pem("").is_err());
        assert!(cert_info_from_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err());
    }
}
