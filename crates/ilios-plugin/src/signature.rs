//! Ed25519 package signatures.
//!
//! A package signature covers the exact bytes of `manifest.json` and of the
//! WebAssembly module:
//!
//! ```text
//! message = "ILIOS-PLUGIN-V1" || 0x00 || sha256(manifest.json) || sha256(wasm)
//! ```
//!
//! `signature.json` is `{"algorithm": "ed25519", "key_id": <hex sha256 of the
//! raw 32-byte public key>, "signature": <base64 of the 64-byte signature>}`.
//! Public keys are exchanged as base64 of the raw 32-byte key (the format of
//! `trusted_signers.public_key`). Verification uses `verify_strict` (rejects
//! small-order keys and malleable signatures).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Domain separation prefix of the signed message.
pub const SIGNATURE_DOMAIN: &[u8] = b"ILIOS-PLUGIN-V1";
/// The only supported algorithm.
pub const ALGORITHM: &str = "ed25519";
/// Maximum size of `signature.json`.
pub const MAX_SIGNATURE_FILE_BYTES: usize = 4 * 1024;

/// Build the message that is signed for a package.
pub fn signing_message(manifest_bytes: &[u8], wasm: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 1 + 64);
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(&Sha256::digest(manifest_bytes));
    msg.extend_from_slice(&Sha256::digest(wasm));
    msg
}

/// Key id: lowercase hex sha256 of the raw 32-byte public key.
pub fn key_id(public_key: &VerifyingKey) -> String {
    hex::encode(Sha256::digest(public_key.as_bytes()))
}

/// Errors for key handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// Not base64 or not 32 bytes.
    #[error("invalid key encoding: {0}")]
    Encoding(String),
    /// 32 bytes, but not a valid Ed25519 point.
    #[error("invalid Ed25519 public key")]
    InvalidPoint,
}

/// Decode a base64 raw Ed25519 public key (as stored in `trusted_signers.public_key`).
pub fn decode_public_key(b64: &str) -> Result<VerifyingKey, KeyError> {
    let raw = B64.decode(b64.trim()).map_err(|e| KeyError::Encoding(e.to_string()))?;
    let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| KeyError::Encoding(format!("expected 32 bytes, got {}", v.len())))?;
    VerifyingKey::from_bytes(&arr).map_err(|_| KeyError::InvalidPoint)
}

/// Encode a public key as base64 of the raw 32 bytes.
pub fn encode_public_key(key: &VerifyingKey) -> String {
    B64.encode(key.as_bytes())
}

/// Decode a signing key stored as base64 of the 32-byte secret seed.
pub fn decode_signing_key(b64: &str) -> Result<SigningKey, KeyError> {
    let raw = B64.decode(b64.trim()).map_err(|e| KeyError::Encoding(e.to_string()))?;
    let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| KeyError::Encoding(format!("expected 32 bytes, got {}", v.len())))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Encode a signing key as base64 of its 32-byte secret seed.
pub fn encode_signing_key(key: &SigningKey) -> String {
    B64.encode(key.to_bytes())
}

/// Generate a new signing key from the operating system's CSPRNG.
pub fn generate_signing_key() -> Result<SigningKey, String> {
    use rand::TryRngCore as _;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut seed).map_err(|e| format!("OS random number generator failed: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    Ok(key)
}

/// Contents of `signature.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureFile {
    /// Always `"ed25519"`.
    pub algorithm: String,
    /// Hex sha256 of the signer's raw public key.
    pub key_id: String,
    /// Base64 Ed25519 signature over [`signing_message`].
    pub signature: String,
}

impl SignatureFile {
    /// Sign a package's manifest and wasm bytes.
    pub fn sign(key: &SigningKey, manifest_bytes: &[u8], wasm: &[u8]) -> Self {
        let sig = key.sign(&signing_message(manifest_bytes, wasm));
        SignatureFile { algorithm: ALGORITHM.to_string(), key_id: key_id(&key.verifying_key()), signature: B64.encode(sig.to_bytes()) }
    }
}

/// A row of `trusted_signers` as the verifier needs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSigner {
    /// `trusted_signers.id`.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Base64 raw Ed25519 public key.
    pub public_key: String,
    /// Set when the signer was revoked; revoked signers are untrusted.
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// The signer that produced a verified signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSigner {
    /// `trusted_signers.id` (store as `modules.signer_id`).
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Hex sha256 of the public key.
    pub key_id: String,
}

/// Result of verifying a package against the trusted signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Signed by a trusted, non-revoked signer; the signature is valid.
    Verified {
        /// Who signed.
        signer: VerifiedSigner,
    },
    /// The package has no `signature.json`.
    Unsigned,
    /// The signature is malformed or does not match the package contents.
    Invalid {
        /// Why.
        reason: String,
    },
    /// Signed with a key that is not trusted (unknown or revoked).
    UntrustedSigner {
        /// Claimed key id.
        key_id: String,
    },
}

impl SignatureStatus {
    /// Value for `modules.signature_status`.
    pub fn as_db_str(&self) -> &'static str {
        match self {
            SignatureStatus::Verified { .. } => "verified",
            SignatureStatus::Unsigned => "unsigned",
            SignatureStatus::Invalid { .. } => "invalid",
            SignatureStatus::UntrustedSigner { .. } => "untrusted_signer",
        }
    }

    /// True only for [`SignatureStatus::Verified`].
    pub fn is_verified(&self) -> bool {
        matches!(self, SignatureStatus::Verified { .. })
    }
}

/// Verify raw `signature.json` bytes (or their absence) for the given content.
pub fn verify_parts(manifest_bytes: &[u8], wasm: &[u8], signature_json: Option<&[u8]>, trusted: &[TrustedSigner]) -> SignatureStatus {
    let Some(raw) = signature_json else { return SignatureStatus::Unsigned };
    let invalid = |reason: String| SignatureStatus::Invalid { reason };
    if raw.len() > MAX_SIGNATURE_FILE_BYTES {
        return invalid("signature.json is too large".into());
    }
    let file: SignatureFile = match serde_json::from_slice(raw) {
        Ok(f) => f,
        Err(e) => return invalid(format!("signature.json is malformed: {e}")),
    };
    if file.algorithm != ALGORITHM {
        return invalid(format!("unsupported signature algorithm {:?}", file.algorithm));
    }
    let claimed = file.key_id.to_ascii_lowercase();
    if claimed.len() != 64 || !claimed.chars().all(|c| c.is_ascii_hexdigit()) {
        return invalid("key_id is not a hex sha256".into());
    }
    let sig_bytes = match B64.decode(file.signature.trim()) {
        Ok(b) => b,
        Err(e) => return invalid(format!("signature is not base64: {e}")),
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return invalid(format!("signature must be 64 bytes, got {}", sig_bytes.len()));
    };
    let signature = Signature::from_bytes(&sig_arr);

    // Only non-revoked signers with a decodable key whose id matches are candidates.
    let candidate = trusted.iter().filter(|s| s.revoked_at.is_none()).find_map(|s| {
        let key = decode_public_key(&s.public_key).ok()?;
        (key_id(&key) == claimed).then_some((s, key))
    });
    let Some((signer, key)) = candidate else {
        return SignatureStatus::UntrustedSigner { key_id: claimed };
    };
    match key.verify_strict(&signing_message(manifest_bytes, wasm), &signature) {
        Ok(()) => SignatureStatus::Verified { signer: VerifiedSigner { id: signer.id, name: signer.name.clone(), key_id: claimed } },
        Err(_) => invalid("signature does not match the package contents".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(key: &SigningKey, revoked: bool) -> TrustedSigner {
        TrustedSigner {
            id: Uuid::new_v4(),
            name: "acme".into(),
            public_key: encode_public_key(&key.verifying_key()),
            revoked_at: revoked.then(Utc::now),
        }
    }

    #[test]
    fn key_roundtrip_and_ids() {
        let k = generate_signing_key().unwrap();
        let k2 = decode_signing_key(&encode_signing_key(&k)).unwrap();
        assert_eq!(k.to_bytes(), k2.to_bytes());
        let pk = decode_public_key(&encode_public_key(&k.verifying_key())).unwrap();
        assert_eq!(key_id(&pk).len(), 64);
        assert!(decode_public_key("AAAA").is_err());
        assert!(decode_public_key("not base64!").is_err());
    }

    #[test]
    fn message_layout() {
        let m = signing_message(b"m", b"w");
        assert_eq!(m.len(), 15 + 1 + 32 + 32);
        assert!(m.starts_with(b"ILIOS-PLUGIN-V1\0"));
    }

    #[test]
    fn verify_matrix() {
        let k = generate_signing_key().unwrap();
        let other = generate_signing_key().unwrap();
        let (man, wasm) = (b"{\"a\":1}".as_slice(), b"\0asm....".as_slice());
        let sig = serde_json::to_vec(&SignatureFile::sign(&k, man, wasm)).unwrap();
        let trusted = vec![signer(&k, false)];

        assert!(verify_parts(man, wasm, Some(&sig), &trusted).is_verified());
        assert_eq!(verify_parts(man, wasm, None, &trusted), SignatureStatus::Unsigned);
        assert!(matches!(verify_parts(b"{\"a\":2}", wasm, Some(&sig), &trusted), SignatureStatus::Invalid { .. }));
        assert!(matches!(verify_parts(man, b"\0asm...!", Some(&sig), &trusted), SignatureStatus::Invalid { .. }));
        assert!(matches!(verify_parts(man, wasm, Some(&sig), &[]), SignatureStatus::UntrustedSigner { .. }));
        assert!(matches!(verify_parts(man, wasm, Some(&sig), &[signer(&k, true)]), SignatureStatus::UntrustedSigner { .. }));
        // Signed by another key but claiming the trusted key id.
        let mut forged = SignatureFile::sign(&other, man, wasm);
        forged.key_id = key_id(&k.verifying_key());
        let forged = serde_json::to_vec(&forged).unwrap();
        assert!(matches!(verify_parts(man, wasm, Some(&forged), &trusted), SignatureStatus::Invalid { .. }));
        // Malformed files.
        for bad in [
            &b"garbage"[..],
            br#"{"algorithm":"rsa","key_id":"00","signature":"AA=="}"#,
            br#"{"algorithm":"ed25519","key_id":"zz","signature":"AA=="}"#,
        ] {
            assert!(matches!(verify_parts(man, wasm, Some(bad), &trusted), SignatureStatus::Invalid { .. }));
        }
        assert_eq!(SignatureStatus::Unsigned.as_db_str(), "unsigned");
    }
}
