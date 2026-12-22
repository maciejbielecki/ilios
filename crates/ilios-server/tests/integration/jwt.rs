//! Signs ID tokens like an OpenID provider. Also used by the unit tests of
//! `auth::oidc`.

#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair as _, RsaKeyPair};
use serde_json::{Value, json};

const TEST_RSA: &[u8] = include_bytes!("../data/test_only_rsa.pk8");

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

enum Pair {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair),
}

pub struct Signer {
    pub kid: String,
    pair: Pair,
}

impl Signer {
    pub fn rsa(kid: &str) -> Signer {
        Signer { kid: kid.into(), pair: Pair::Rsa(RsaKeyPair::from_pkcs8(TEST_RSA).unwrap()) }
    }

    pub fn ec(kid: &str) -> Signer {
        let (rng, alg) = (SystemRandom::new(), &signature::ECDSA_P256_SHA256_FIXED_SIGNING);
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Signer { kid: kid.into(), pair: Pair::Ec(EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap()) }
    }

    pub fn alg(&self) -> &'static str {
        match self.pair {
            Pair::Rsa(_) => "RS256",
            Pair::Ec(_) => "ES256",
        }
    }

    pub fn jwk(&self) -> Value {
        match &self.pair {
            Pair::Rsa(k) => {
                let c = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(k.public_key());
                json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": b64(&c.n), "e": b64(&c.e) })
            }
            Pair::Ec(k) => {
                let p = k.public_key().as_ref();
                json!({ "kty": "EC", "crv": "P-256", "use": "sig", "kid": self.kid, "x": b64(&p[1..33]), "y": b64(&p[33..]) })
            }
        }
    }

    pub fn token(&self, claims: &Value) -> String {
        self.token_with(&json!({ "typ": "JWT", "alg": self.alg(), "kid": self.kid }), claims)
    }

    pub fn token_with(&self, header: &Value, claims: &Value) -> String {
        let signed = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let rng = SystemRandom::new();
        let sig = match &self.pair {
            Pair::Rsa(k) => {
                let mut s = vec![0; k.public().modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, signed.as_bytes(), &mut s).unwrap();
                s
            }
            Pair::Ec(k) => k.sign(&rng, signed.as_bytes()).unwrap().as_ref().to_vec(),
        };
        format!("{signed}.{}", b64(&sig))
    }
}
