//! Public keys of passkeys (COSE, RFC 9052/9053): ES256, EdDSA (Ed25519) and
//! RS256, verified with `ring`.

use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey};

use super::cbor::Value;

/// COSE algorithm numbers offered to the browser, preferred first.
pub const ALGORITHMS: [i64; 3] = [ES256, EDDSA, RS256];
const ES256: i64 = -7;
const EDDSA: i64 = -8;
const RS256: i64 = -257;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Uncompressed point `04 || x || y`.
    Es256([u8; 65]),
    Ed25519([u8; 32]),
    Rs256 {
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

impl PublicKey {
    /// From a decoded COSE_Key. The key type and curve must be the ones that
    /// belong to the algorithm.
    pub fn from_cose(key: &Value<'_>) -> Result<PublicKey, &'static str> {
        let int = |k: i64| key.at(k).and_then(Value::as_int);
        let bytes = |k: i64| key.at(k).and_then(Value::as_bytes).ok_or("the public key is incomplete");
        let coordinate = |k: i64| -> Result<[u8; 32], &'static str> { bytes(k)?.try_into().map_err(|_| "wrong length of the public key") };
        match (int(3).ok_or("the public key names no algorithm")?, int(1), int(-1)) {
            (ES256, Some(2), Some(1)) => {
                let mut p = [4u8; 65];
                p[1..33].copy_from_slice(&coordinate(-2)?);
                p[33..].copy_from_slice(&coordinate(-3)?);
                Ok(PublicKey::Es256(p))
            }
            (EDDSA, Some(1), Some(6)) => Ok(PublicKey::Ed25519(coordinate(-2)?)),
            (RS256, Some(3), _) => {
                let (n, e) = (bytes(-1)?, bytes(-2)?);
                if !(256..=1024).contains(&n.len()) || n[0] == 0 || !(1..=4).contains(&e.len()) || e[0] == 0 {
                    return Err("unsupported RSA key size");
                }
                Ok(PublicKey::Rs256 { n: n.to_vec(), e: e.to_vec() })
            }
            _ => Err("unsupported public key algorithm"),
        }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicKey::Es256(p) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p).verify(message, signature).is_ok(),
            PublicKey::Ed25519(p) => UnparsedPublicKey::new(&ED25519, p).verify(message, signature).is_ok(),
            PublicKey::Rs256 { n, e } => RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature).is_ok(),
        }
    }
}
