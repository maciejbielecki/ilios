//! A passkey authenticator and the browser around it, in software. Also used
//! by the unit tests of `auth::webauthn`.

#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// RSA key pair for tests (PKCS#8); `ring` cannot create one.
pub const TEST_RSA: &[u8] = include_bytes!("../data/test_only_rsa.pk8");

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64(v: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(v.as_str().expect("base64url string")).expect("base64url")
}

pub enum Key {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rs256(RsaKeyPair),
}

fn head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=255 => vec![m | 24, n as u8],
        _ => vec![m | 25, (n >> 8) as u8, n as u8],
    }
}

pub fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len()), b.to_vec()].concat()
}

pub fn cbor_text(t: &str) -> Vec<u8> {
    [head(3, t.len()), t.as_bytes().to_vec()].concat()
}

/// A device holding one passkey.
pub struct Authenticator {
    pub key: Key,
    pub id: Vec<u8>,
    pub counter: u32,
    /// The device checks a PIN or fingerprint.
    pub verifies_user: bool,
    pub origin: String,
    user_handle: Option<Vec<u8>>,
}

impl Authenticator {
    pub fn new(alg: i64, origin: &str) -> Authenticator {
        let rng = SystemRandom::new();
        let key = match alg {
            -7 => {
                let a = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
                let doc = EcdsaKeyPair::generate_pkcs8(a, &rng).unwrap();
                Key::Es256(EcdsaKeyPair::from_pkcs8(a, doc.as_ref(), &rng).unwrap())
            }
            -8 => Key::Ed25519(Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap()),
            -257 => Key::Rs256(RsaKeyPair::from_pkcs8(TEST_RSA).unwrap()),
            _ => panic!("unknown algorithm {alg}"),
        };
        let id = rand::random::<[u8; 32]>().to_vec();
        Authenticator { key, id, counter: 1, verifies_user: true, origin: origin.into(), user_handle: None }
    }

    pub fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let p = k.public_key().as_ref();
                [&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21][..], &cbor_bytes(&p[1..33]), &[0x22], &cbor_bytes(&p[33..])].concat()
            }
            Key::Ed25519(k) => [&[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21][..], &cbor_bytes(k.public_key().as_ref())].concat(),
            Key::Rs256(k) => {
                let c = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(k.public_key());
                [&[0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20][..], &cbor_bytes(&c.n), &[0x21], &cbor_bytes(&c.e)].concat()
            }
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.key {
            Key::Es256(k) => k.sign(&rng, msg).unwrap().as_ref().to_vec(),
            Key::Ed25519(k) => k.sign(msg).as_ref().to_vec(),
            Key::Rs256(k) => {
                let mut s = vec![0; k.public().modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut s).unwrap();
                s
            }
        }
    }

    fn auth_data(&self, rp_id: &str, attested: &[u8]) -> Vec<u8> {
        let flags = 0x01 | if self.verifies_user { 0x04 } else { 0 } | if attested.is_empty() { 0 } else { 0x40 };
        [&Sha256::digest(rp_id.as_bytes())[..], &[flags], &self.counter.to_be_bytes(), attested].concat()
    }

    pub fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false }).to_string().into_bytes()
    }

    /// `navigator.credentials.create({publicKey}).toJSON()`.
    pub fn create(&mut self, public_key: &Value) -> Value {
        self.user_handle = Some(unb64(&public_key["user"]["id"]));
        let attested = [&[0u8; 16][..], &(self.id.len() as u16).to_be_bytes(), &self.id, &self.cose_key()].concat();
        let data = self.auth_data(public_key["rp"]["id"].as_str().unwrap(), &attested);
        let object =
            [vec![0xa3], cbor_text("fmt"), cbor_text("none"), cbor_text("attStmt"), vec![0xa0], cbor_text("authData"), cbor_bytes(&data)]
                .concat();
        json!({
            "id": b64(&self.id), "rawId": b64(&self.id), "type": "public-key", "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(&self.client_data("webauthn.create", public_key["challenge"].as_str().unwrap())),
                "attestationObject": b64(&object), "transports": ["internal"],
            },
        })
    }

    /// `navigator.credentials.get({publicKey}).toJSON()`.
    pub fn get(&mut self, public_key: &Value) -> Value {
        self.counter += 1;
        let data = self.auth_data(public_key["rpId"].as_str().unwrap(), &[]);
        let client = self.client_data("webauthn.get", public_key["challenge"].as_str().unwrap());
        let signature = self.sign(&[&data[..], &Sha256::digest(&client)[..]].concat());
        json!({
            "id": b64(&self.id), "rawId": b64(&self.id), "type": "public-key", "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64(&client), "authenticatorData": b64(&data), "signature": b64(&signature),
                "userHandle": self.user_handle.as_deref().map(b64),
            },
        })
    }
}
