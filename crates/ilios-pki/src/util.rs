//! Small helpers: hashing, fingerprints, constant-time comparison, randomness, PEM.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngCore as _;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Certificate fingerprint: lowercase hex SHA-256 of the DER encoding.
pub fn fingerprint_der(der: &[u8]) -> String {
    sha256_hex(der)
}

/// Compares two byte strings in time independent of their contents
/// (only the lengths leak). Use for fingerprints, tokens and other secrets.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// `bytes` random bytes from the OS-seeded CSPRNG, encoded as base64url
/// without padding (e.g. 32 bytes → 43 characters).
pub fn random_token(bytes: usize) -> String {
    let mut buf = Zeroizing::new(vec![0u8; bytes]);
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&*buf)
}

pub(crate) fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rng().fill_bytes(&mut out);
    out
}

/// Normalizes a SHA-256 certificate fingerprint to 64 lowercase hex characters.
///
/// Accepts an optional `sha256:` / `sha256=` prefix (any case), colon or
/// whitespace separators, and upper or lower case: `"SHA256:AB:CD:…"`,
/// `"ab cd …"` and `"abcd…"` all normalize to `"abcd…"`.
pub fn normalize_fingerprint(s: &str) -> Result<String> {
    let t = s.trim();
    let lower_prefix = t.get(..7).map(str::to_ascii_lowercase);
    let t = match lower_prefix.as_deref() {
        Some("sha256:") | Some("sha256=") => &t[7..],
        _ => t,
    };
    let mut out = String::with_capacity(64);
    for c in t.chars() {
        if c == ':' || c.is_whitespace() {
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return Err(Error::Fingerprint(format!("unexpected character {c:?}; expected hex digits (optionally separated by ':')")));
        }
        if out.len() >= 64 {
            return Err(Error::Fingerprint("too long; a SHA-256 fingerprint has 64 hex digits".into()));
        }
        out.push(c.to_ascii_lowercase());
    }
    if out.len() != 64 {
        return Err(Error::Fingerprint(format!("has {} hex digits; a SHA-256 fingerprint has 64", out.len())));
    }
    Ok(out)
}

/// Normalized fingerprint as raw bytes.
pub(crate) fn fingerprint_bytes(s: &str) -> Result<[u8; 32]> {
    let hex_str = normalize_fingerprint(s)?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).map_err(|e| Error::Fingerprint(e.to_string()))?;
    Ok(out)
}

/// Encodes DER bytes as PEM with the given label (64-column lines, `\n`).
pub(crate) fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 2 * label.len() + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // base64 output is ASCII, so every chunk is valid UTF-8.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Maximum accepted size of PEM inputs (certificates, chains, CSRs, keys).
pub(crate) const MAX_PEM_LEN: usize = 256 * 1024;

pub(crate) fn check_pem_len(what: &str, pem: &str) -> Result<()> {
    if pem.len() > MAX_PEM_LEN {
        return Err(Error::Pem(format!("{what} PEM is larger than {MAX_PEM_LEN} bytes")));
    }
    Ok(())
}

/// All `CERTIFICATE` sections of a PEM string, in order. Errors if there are none.
pub(crate) fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    check_pem_len("certificate", pem)?;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::Pem(format!("cannot parse certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Pem("no CERTIFICATE section found".into()));
    }
    Ok(certs)
}

/// Exactly one `CERTIFICATE` section.
pub(crate) fn single_cert_from_pem(pem: &str) -> Result<CertificateDer<'static>> {
    let mut certs = certs_from_pem(pem)?;
    if certs.len() != 1 {
        return Err(Error::Pem(format!("expected exactly one certificate, found {}", certs.len())));
    }
    Ok(certs.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_normalization() {
        let hex64 = "ab".repeat(32);
        let colon = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        assert_eq!(normalize_fingerprint(&hex64).unwrap(), hex64);
        assert_eq!(normalize_fingerprint(&colon).unwrap(), hex64);
        assert_eq!(normalize_fingerprint(&format!("SHA256:{colon}")).unwrap(), hex64);
        assert_eq!(normalize_fingerprint(&format!("sha256={hex64}")).unwrap(), hex64);
        assert_eq!(normalize_fingerprint(&format!("  {hex64}\n")).unwrap(), hex64);
        assert!(normalize_fingerprint("").is_err());
        assert!(normalize_fingerprint(&hex64[..62]).is_err());
        assert!(normalize_fingerprint(&format!("{hex64}00")).is_err());
        assert!(normalize_fingerprint(&format!("{}zz", &hex64[..62])).is_err());
        assert!(normalize_fingerprint("sha1:abcd").is_err());
        assert!(normalize_fingerprint("ü".repeat(64).as_str()).is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn random_token_shape() {
        let a = random_token(32);
        let b = random_token(32);
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(random_token(0), "");
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn pem_garbage_is_rejected() {
        for g in ["", "garbage", "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"] {
            assert!(certs_from_pem(g).is_err(), "{g:?}");
        }
        assert!(certs_from_pem(&"A".repeat(MAX_PEM_LEN + 1)).is_err());
    }
}
