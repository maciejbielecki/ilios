//! Detached, domain-separated Ed25519 signatures over SHA-256 digests.
//!
//! The signed message is `context_tag || 0x00 || sha256_digest`, e.g.
//! `"ILIOS-UPDATE-V1" || 0x00 || digest` (15 + 1 + 32 = 48 bytes). The context
//! tag prevents a signature made for one purpose (an agent update) from being
//! accepted for another (a plugin package).
//!
//! Encodings: secret keys are the 32-byte Ed25519 seed, public keys the
//! 32-byte raw key, signatures the 64-byte raw signature — all in standard
//! base64 with padding.

use std::io::{self, Read};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::util::{random_array, sha256_hex};
use crate::{Error, Result};

/// Purpose of a signature; selects the domain-separation tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Context {
    /// Agent update packages: tag `ILIOS-UPDATE-V1`.
    AgentUpdate,
    /// Plugin packages: tag `ILIOS-PLUGIN-V1`.
    PluginPackage,
}

impl Context {
    /// The ASCII domain-separation tag.
    pub fn tag(self) -> &'static str {
        match self {
            Context::AgentUpdate => "ILIOS-UPDATE-V1",
            Context::PluginPackage => "ILIOS-PLUGIN-V1",
        }
    }
}

/// The exact message that is signed: `tag || 0x00 || digest`.
pub fn signed_message(ctx: Context, sha256: &[u8; 32]) -> Vec<u8> {
    let tag = ctx.tag().as_bytes();
    let mut m = Vec::with_capacity(tag.len() + 1 + 32);
    m.extend_from_slice(tag);
    m.push(0);
    m.extend_from_slice(sha256);
    m
}

fn decode_fixed<const N: usize>(b64: &str, what: &str) -> Result<Zeroizing<[u8; N]>> {
    let raw = Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|_| Error::SigningKey(format!("{what} is not valid base64")))?);
    if raw.len() != N {
        return Err(Error::SigningKey(format!("{what} must be {N} bytes, got {}", raw.len())));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&raw);
    Ok(out)
}

fn keypair(secret_b64: &str) -> Result<Ed25519KeyPair> {
    let seed = decode_fixed::<32>(secret_b64, "secret key")?;
    Ed25519KeyPair::from_seed_unchecked(&seed[..]).map_err(|_| Error::SigningKey("secret key rejected".into()))
}

/// Generates a new Ed25519 key pair: `(secret seed base64, public key base64)`.
pub fn generate_keypair() -> (Zeroizing<String>, String) {
    let seed = Zeroizing::new(random_array::<32>());
    let secret = Zeroizing::new(STANDARD.encode(&seed[..]));
    // `from_seed_unchecked` only fails for seeds that are not 32 bytes long.
    #[allow(clippy::expect_used)]
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed[..]).expect("32-byte seed is always valid");
    let public = STANDARD.encode(kp.public_key().as_ref());
    (secret, public)
}

/// Derives the public key (base64) from a secret seed (base64).
pub fn public_from_secret(secret_b64: &str) -> Result<String> {
    Ok(STANDARD.encode(keypair(secret_b64)?.public_key().as_ref()))
}

/// Signs `ctx.tag() || 0x00 || sha256`; returns the signature in base64.
pub fn sign_digest(secret_b64: &str, ctx: Context, sha256: &[u8; 32]) -> Result<String> {
    let kp = keypair(secret_b64)?;
    Ok(STANDARD.encode(kp.sign(&signed_message(ctx, sha256)).as_ref()))
}

/// Verifies a signature produced by [`sign_digest`] for the same context and
/// digest. Any mismatch or malformed input yields [`Error::BadSignature`]
/// (or [`Error::SigningKey`] for a malformed public key).
pub fn verify_digest(public_b64: &str, ctx: Context, sha256: &[u8; 32], signature_b64: &str) -> Result<()> {
    let pk = decode_fixed::<32>(public_b64, "public key")?;
    let sig = STANDARD.decode(signature_b64.trim()).map_err(|_| Error::BadSignature)?;
    if sig.len() != 64 {
        return Err(Error::BadSignature);
    }
    UnparsedPublicKey::new(&ED25519, &pk[..]).verify(&signed_message(ctx, sha256), &sig).map_err(|_| Error::BadSignature)
}

/// What an update signature vouches for besides the bytes. Signing the
/// digest alone lets an old, correctly signed build be offered again as a
/// "new" one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo<'a> {
    /// Version of the build.
    pub version: &'a str,
    /// `windows` or `linux`.
    pub os: &'a str,
    /// `x86_64` or `aarch64`.
    pub arch: &'a str,
    /// `binary`, `deb`, `rpm` or `msi`.
    pub package: &'a str,
}

/// `"ILIOS-UPDATE-V2" || 0x00 || sha256 || (len_be32 || utf8)*` over
/// version, os, arch, package.
fn update_message(info: &UpdateInfo<'_>, sha256: &[u8; 32]) -> Vec<u8> {
    let mut m = b"ILIOS-UPDATE-V2\0".to_vec();
    m.extend_from_slice(sha256);
    for f in [info.version, info.os, info.arch, info.package] {
        m.extend_from_slice(&(f.len() as u32).to_be_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m
}

/// Signs an update artifact together with its [`UpdateInfo`].
pub fn sign_update(secret_b64: &str, info: &UpdateInfo<'_>, sha256: &[u8; 32]) -> Result<String> {
    Ok(STANDARD.encode(keypair(secret_b64)?.sign(&update_message(info, sha256)).as_ref()))
}

/// Verifies a signature made by [`sign_update`].
pub fn verify_update(public_b64: &str, info: &UpdateInfo<'_>, sha256: &[u8; 32], signature_b64: &str) -> Result<()> {
    let pk = decode_fixed::<32>(public_b64, "public key")?;
    let sig = STANDARD.decode(signature_b64.trim()).map_err(|_| Error::BadSignature)?;
    UnparsedPublicKey::new(&ED25519, &pk[..]).verify(&update_message(info, sha256), &sig).map_err(|_| Error::BadSignature)
}

/// `"ILIOS-RESPONSE-V1" || 0x00 || document`.
fn order_message(document: &[u8]) -> Vec<u8> {
    let mut m = b"ILIOS-RESPONSE-V1\0".to_vec();
    m.extend_from_slice(document);
    m
}

/// Signs an order for a host action: the exact bytes of `document`.
pub fn sign_order(secret_b64: &str, document: &[u8]) -> Result<String> {
    Ok(STANDARD.encode(keypair(secret_b64)?.sign(&order_message(document)).as_ref()))
}

/// Verifies a signature made by [`sign_order`].
pub fn verify_order(public_b64: &str, document: &[u8], signature_b64: &str) -> Result<()> {
    let pk = decode_fixed::<32>(public_b64, "public key")?;
    let sig = STANDARD.decode(signature_b64.trim()).map_err(|_| Error::BadSignature)?;
    UnparsedPublicKey::new(&ED25519, &pk[..]).verify(&order_message(document), &sig).map_err(|_| Error::BadSignature)
}

/// Streams `r` through SHA-256 (64 KiB buffer); for large artifacts.
pub fn sha256_reader(mut r: impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().into())
}

/// Key id: lowercase hex SHA-256 of the raw 32-byte public key.
pub fn key_id(public_b64: &str) -> Result<String> {
    let pk = decode_fixed::<32>(public_b64, "public key")?;
    Ok(sha256_hex(&pk[..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[test]
    fn message_layout() {
        let d = [7u8; 32];
        let m = signed_message(Context::AgentUpdate, &d);
        assert_eq!(m.len(), 48);
        assert_eq!(&m[..15], b"ILIOS-UPDATE-V1");
        assert_eq!(m[15], 0);
        assert_eq!(&m[16..], &d);
        assert_eq!(&signed_message(Context::PluginPackage, &d)[..15], b"ILIOS-PLUGIN-V1");
    }

    #[test]
    fn sign_verify_good_tampered_wrong_context_wrong_key() {
        let (sk, pk) = generate_keypair();
        assert_eq!(public_from_secret(&sk).unwrap(), pk);
        let d = digest(b"agent build 1.2.3");
        let sig = sign_digest(&sk, Context::AgentUpdate, &d).unwrap();
        verify_digest(&pk, Context::AgentUpdate, &d, &sig).unwrap();

        // Tampered digest.
        let mut d2 = d;
        d2[0] ^= 1;
        assert!(matches!(verify_digest(&pk, Context::AgentUpdate, &d2, &sig), Err(Error::BadSignature)));
        // Tampered signature.
        let mut raw = STANDARD.decode(&sig).unwrap();
        raw[10] ^= 0x80;
        let bad = STANDARD.encode(&raw);
        assert!(matches!(verify_digest(&pk, Context::AgentUpdate, &d, &bad), Err(Error::BadSignature)));
        // Wrong context.
        assert!(matches!(verify_digest(&pk, Context::PluginPackage, &d, &sig), Err(Error::BadSignature)));
        // Wrong key.
        let (_, pk2) = generate_keypair();
        assert!(matches!(verify_digest(&pk2, Context::AgentUpdate, &d, &sig), Err(Error::BadSignature)));
        // Malformed inputs.
        assert!(verify_digest(&pk, Context::AgentUpdate, &d, "").is_err());
        assert!(verify_digest(&pk, Context::AgentUpdate, &d, "!!!").is_err());
        assert!(verify_digest(&pk, Context::AgentUpdate, &d, &STANDARD.encode([0u8; 63])).is_err());
        assert!(matches!(verify_digest("abc", Context::AgentUpdate, &d, &sig), Err(Error::SigningKey(_))));
        assert!(sign_digest("short", Context::AgentUpdate, &d).is_err());
        assert!(sign_digest(&STANDARD.encode([1u8; 31]), Context::AgentUpdate, &d).is_err());
        assert!(public_from_secret("").is_err());
    }

    #[test]
    fn update_signature_covers_the_metadata() {
        let (sk, pk) = generate_keypair();
        let d = digest(b"build");
        let i = UpdateInfo { version: "1.2.3", os: "linux", arch: "x86_64", package: "deb" };
        let sig = sign_update(&sk, &i, &d).unwrap();
        verify_update(&pk, &i, &d, &sig).unwrap();
        for other in [
            UpdateInfo { version: "9.9.9", ..i.clone() },
            UpdateInfo { os: "windows", ..i.clone() },
            UpdateInfo { arch: "aarch64", ..i.clone() },
            UpdateInfo { package: "binary", ..i.clone() },
            UpdateInfo { version: "1.2.3linux", os: "", ..i.clone() },
        ] {
            assert!(verify_update(&pk, &other, &d, &sig).is_err(), "{other:?}");
        }
        assert!(verify_update(&pk, &i, &digest(b"other"), &sig).is_err());
        let v1 = sign_digest(&sk, Context::AgentUpdate, &d).unwrap();
        assert!(verify_update(&pk, &i, &d, &v1).is_err(), "a V1 signature does not cover the version");
    }

    #[test]
    fn order_signatures_are_a_domain_of_their_own() {
        let (sk, pk) = generate_keypair();
        // a document of the length of a digest: only the prefix tells them apart
        let doc = [b'x'; 32];
        let sig = sign_order(&sk, &doc).unwrap();
        verify_order(&pk, &doc, &sig).unwrap();
        assert!(verify_order(&pk, &[b'y'; 32], &sig).is_err());
        assert!(verify_order(&pk, &doc[..31], &sig).is_err());
        assert!(verify_order(&generate_keypair().1, &doc, &sig).is_err());
        assert!(verify_order(&pk, &doc, "").is_err());
        for ctx in [Context::AgentUpdate, Context::PluginPackage] {
            assert!(verify_digest(&pk, ctx, &doc, &sig).is_err());
            assert!(verify_order(&pk, &doc, &sign_digest(&sk, ctx, &doc).unwrap()).is_err());
        }
        let i = UpdateInfo { version: "1", os: "linux", arch: "x86_64", package: "deb" };
        assert!(verify_update(&pk, &i, &doc, &sig).is_err());
        assert!(verify_order(&pk, &doc, &sign_update(&sk, &i, &doc).unwrap()).is_err());
    }

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032 §7.1 TEST 1: secret seed → public key.
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let pk = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        assert_eq!(public_from_secret(&STANDARD.encode(seed)).unwrap(), STANDARD.encode(&pk));
        assert_eq!(key_id(&STANDARD.encode(&pk)).unwrap(), sha256_hex(&pk));
        assert!(key_id("x").is_err());
    }

    #[test]
    fn streaming_hash_matches() {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(sha256_reader(&data[..]).unwrap(), digest(&data));
        assert_eq!(sha256_reader(&[][..]).unwrap(), digest(b""));
    }
}
