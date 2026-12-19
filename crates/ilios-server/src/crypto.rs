//! Secrets at rest.
//!
//! * [`MasterKey`] — 32 bytes from `ILIOS_MASTER_KEY` (base64) or
//!   `<data_dir>/master.key` (generated on first start, owner-only).
//! * [`SecretBox`] — versioned XChaCha20-Poly1305 sealing used for every
//!   `*_enc` column. Format: `0x01 || nonce(24) || ciphertext || tag(16)`.
//!   The associated data binds a ciphertext to its location
//!   (`table.column` + row id), so a value copied into another row or column
//!   does not decrypt.
//! * small helpers: random tokens, SHA-256, constant-time comparison.
//!
//! Nothing in this module logs or formats secret material; error messages
//! never contain plaintext or key bytes.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Current secret-box format version.
pub const SECRET_BOX_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Environment variable holding the base64 master key.
pub const MASTER_KEY_ENV: &str = "ILIOS_MASTER_KEY";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("master key: {0}")]
    MasterKey(String),
    #[error("secret could not be decrypted (wrong master key, corrupted value or value moved to another row)")]
    Decrypt,
    #[error("secret could not be encrypted")]
    Encrypt,
    #[error("unsupported secret format version {0}")]
    Version(u8),
    #[error("secret value is truncated")]
    Truncated,
}

/// The 32-byte server master key. Zeroized on drop; `Debug` prints nothing.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// Where the master key came from (for logs; never the value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeySource {
    Environment,
    ExistingFile,
    GeneratedFile,
}

impl MasterKey {
    /// Build from raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        MasterKey(Zeroizing::new(bytes))
    }

    /// Parse the base64 (standard or URL-safe) form.
    pub fn from_base64(text: &str) -> Result<Self, CryptoError> {
        let t = text.trim();
        let mut raw = Zeroizing::new(
            STANDARD
                .decode(t)
                .or_else(|_| URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')))
                .map_err(|_| CryptoError::MasterKey("not valid base64".into()))?,
        );
        if raw.len() != 32 {
            let n = raw.len();
            raw.zeroize();
            return Err(CryptoError::MasterKey(format!("must decode to exactly 32 bytes, got {n}")));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&raw);
        let mk = MasterKey::from_bytes(k);
        k.zeroize();
        Ok(mk)
    }

    /// A fresh random key.
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        let mk = MasterKey::from_bytes(k);
        k.zeroize();
        mk
    }

    /// Base64 form (for writing `master.key`).
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(*self.0))
    }

    /// Like [`MasterKey::load_or_create`] but never generates a key: for the
    /// admin CLI, which must use the running server's key (a new one would
    /// break the audit chain and every sealed secret).
    pub fn load_existing(data_dir: &Path, env_value: Option<String>) -> Result<(Self, MasterKeySource), CryptoError> {
        let has_env = env_value.as_deref().is_some_and(|v| !v.trim().is_empty());
        if !has_env && !data_dir.join("master.key").exists() {
            return Err(CryptoError::MasterKey(format!(
                "{} not found and {MASTER_KEY_ENV} is not set (is server.data_dir the server's?)",
                data_dir.join("master.key").display()
            )));
        }
        Self::load_or_create(data_dir, env_value)
    }

    /// Resolve the key: `ILIOS_MASTER_KEY` if set, else `<data_dir>/master.key`,
    /// creating the file (owner-only) when it does not exist.
    pub fn load_or_create(data_dir: &Path, env_value: Option<String>) -> Result<(Self, MasterKeySource), CryptoError> {
        if let Some(v) = env_value.filter(|v| !v.trim().is_empty()) {
            let v = Zeroizing::new(v);
            return Ok((
                Self::from_base64(&v).map_err(|e| CryptoError::MasterKey(format!("{MASTER_KEY_ENV}: {e}")))?,
                MasterKeySource::Environment,
            ));
        }
        let path = data_dir.join("master.key");
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let text = Zeroizing::new(text);
                let k = Self::from_base64(&text).map_err(|e| CryptoError::MasterKey(format!("{}: {e}", path.display())))?;
                Ok((k, MasterKeySource::ExistingFile))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::fsutil::create_private_dir(data_dir)
                    .map_err(|e| CryptoError::MasterKey(format!("cannot create {}: {e}", data_dir.display())))?;
                let k = Self::generate();
                let mut content = k.to_base64();
                content.push('\n');
                crate::fsutil::write_private_file(&path, content.as_bytes())
                    .map_err(|e| CryptoError::MasterKey(format!("cannot write {}: {e}", path.display())))?;
                Ok((k, MasterKeySource::GeneratedFile))
            }
            Err(e) => Err(CryptoError::MasterKey(format!("cannot read {}: {e}", path.display()))),
        }
    }

    /// Derive an independent 32-byte sub-key for `purpose` (SHA-256 based KDF).
    pub fn derive(&self, purpose: &str) -> Zeroizing<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(b"ILIOS-KDF-V1\0");
        h.update(purpose.as_bytes());
        h.update([0u8]);
        h.update(*self.0);
        Zeroizing::new(h.finalize().into())
    }
}

/// Versioned authenticated encryption for values stored in `*_enc` columns.
#[derive(Clone)]
pub struct SecretBox {
    cipher: XChaCha20Poly1305,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox(<redacted>)")
    }
}

/// Associated data binding a ciphertext to `table.column` of one row.
fn aad(table: &str, column: &str, row_id: &str) -> Vec<u8> {
    format!("ilios:secretbox:v1:{table}.{column}:{row_id}").into_bytes()
}

impl SecretBox {
    pub fn new(key: &MasterKey) -> Self {
        let sub = key.derive("secret-box");
        SecretBox { cipher: XChaCha20Poly1305::new(sub.as_slice().into()) }
    }

    /// Encrypt `plaintext` for `table.column` of row `row_id`.
    pub fn seal(&self, table: &str, column: &str, row_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let ad = aad(table, column, row_id);
        let ct = self.cipher.encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &ad }).map_err(|_| CryptoError::Encrypt)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(SECRET_BOX_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a value produced by [`SecretBox::seal`] for the same location.
    pub fn open(&self, table: &str, column: &str, row_id: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (&version, rest) = sealed.split_first().ok_or(CryptoError::Truncated)?;
        if version != SECRET_BOX_VERSION {
            return Err(CryptoError::Version(version));
        }
        if rest.len() < NONCE_LEN + TAG_LEN {
            return Err(CryptoError::Truncated);
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Truncated)?;
        let ad = aad(table, column, row_id);
        self.cipher.decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: &ad }).map(Zeroizing::new).map_err(|_| CryptoError::Decrypt)
    }

    /// [`SecretBox::seal`] for strings.
    pub fn seal_str(&self, table: &str, column: &str, row_id: &str, plaintext: &str) -> Result<Vec<u8>, CryptoError> {
        self.seal(table, column, row_id, plaintext.as_bytes())
    }

    /// [`SecretBox::open`] for UTF-8 strings.
    pub fn open_string(&self, table: &str, column: &str, row_id: &str, sealed: &[u8]) -> Result<Zeroizing<String>, CryptoError> {
        let bytes = self.open(table, column, row_id, sealed)?;
        let s = std::str::from_utf8(&bytes).map_err(|_| CryptoError::Decrypt)?.to_string();
        Ok(Zeroizing::new(s))
    }
}

/// `n` random bytes, base64url without padding.
pub fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    let s = URL_SAFE_NO_PAD.encode(&b);
    b.zeroize();
    s
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Constant-time equality (length is not secret).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_binding() {
        let b = SecretBox::new(&MasterKey::generate());
        let ct = b.seal("users", "mfa_secret_enc", "row-1", b"top secret").unwrap();
        assert_eq!(ct[0], SECRET_BOX_VERSION);
        assert_eq!(&*b.open("users", "mfa_secret_enc", "row-1", &ct).unwrap(), b"top secret");
        // bound to row, column and table
        assert!(matches!(b.open("users", "mfa_secret_enc", "row-2", &ct), Err(CryptoError::Decrypt)));
        assert!(matches!(b.open("users", "mfa_pending_secret_enc", "row-1", &ct), Err(CryptoError::Decrypt)));
        assert!(matches!(b.open("llm_providers", "mfa_secret_enc", "row-1", &ct), Err(CryptoError::Decrypt)));
        // nonces are random
        let ct2 = b.seal("users", "mfa_secret_enc", "row-1", b"top secret").unwrap();
        assert_ne!(ct, ct2);
    }

    #[test]
    fn tamper_and_wrong_key_detected() {
        let k = MasterKey::generate();
        let b = SecretBox::new(&k);
        let mut ct = b.seal("t", "c", "1", b"x").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 1;
        assert!(b.open("t", "c", "1", &ct).is_err());
        let ct = b.seal("t", "c", "1", b"x").unwrap();
        let other = SecretBox::new(&MasterKey::generate());
        assert!(other.open("t", "c", "1", &ct).is_err());
        assert!(matches!(b.open("t", "c", "1", &[2u8; 60]), Err(CryptoError::Version(2))));
        assert!(matches!(b.open("t", "c", "1", &[1u8; 10]), Err(CryptoError::Truncated)));
        assert!(matches!(b.open("t", "c", "1", &[]), Err(CryptoError::Truncated)));
    }

    #[test]
    fn master_key_base64_and_file() {
        let k = MasterKey::generate();
        let b64 = k.to_base64();
        let k2 = MasterKey::from_base64(&b64).unwrap();
        assert_eq!(*k.0, *k2.0);
        assert!(MasterKey::from_base64("c2hvcnQ=").is_err());
        assert!(format!("{k:?}").contains("redacted"));

        let dir = tempfile::tempdir().unwrap();
        let (a, src) = MasterKey::load_or_create(dir.path(), None).unwrap();
        assert_eq!(src, MasterKeySource::GeneratedFile);
        let (b, src) = MasterKey::load_or_create(dir.path(), None).unwrap();
        assert_eq!(src, MasterKeySource::ExistingFile);
        assert_eq!(*a.0, *b.0);
        let (c, src) = MasterKey::load_or_create(dir.path(), Some(k.to_base64().to_string())).unwrap();
        assert_eq!(src, MasterKeySource::Environment);
        assert_eq!(*c.0, *k.0);
        assert!(MasterKey::load_or_create(dir.path(), Some("bad".into())).is_err());
    }

    #[test]
    fn helpers() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert_eq!(random_token(32).len(), 43);
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
