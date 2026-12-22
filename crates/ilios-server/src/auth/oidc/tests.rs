use serde_json::json;

use super::token::{parse_keys, verify};
use super::*;

#[path = "../../../tests/integration/jwt.rs"]
mod jwt;
use jwt::Signer;

const NOW: i64 = 1_800_000_000;

fn want() -> Expected<'static> {
    Expected { issuer: "https://id.example.org", client_id: "ilios", nonce: "n-1", now: NOW }
}

fn claims() -> Value {
    json!({ "iss": "https://id.example.org", "aud": "ilios", "sub": "u-1", "nonce": "n-1", "iat": NOW - 5, "exp": NOW + 300 })
}

fn with(name: &str, v: Value) -> Value {
    let mut c = claims();
    c[name] = v;
    c
}

fn keys(s: &[&Signer]) -> Vec<Key> {
    parse_keys(&json!({ "keys": s.iter().map(|s| s.jwk()).collect::<Vec<_>>() })).unwrap()
}

#[test]
fn valid_tokens() {
    for s in [Signer::rsa("a"), Signer::ec("b")] {
        let k = keys(&[&Signer::ec("other"), &s]);
        let c = verify(&s.token(&with("auth_time", json!(NOW - 9))), &k, &want()).unwrap();
        assert_eq!((c.subject.as_str(), c.auth_time), ("u-1", Some(NOW - 9)));
        verify(&s.token(&with("exp", json!(NOW - 60))), &k, &want()).expect("clock skew");
        let mut many = with("aud", json!(["ilios", "other"]));
        many["azp"] = json!("ilios");
        verify(&s.token(&many), &k, &want()).unwrap();
        // no key id at all: every key of the type is tried
        verify(&s.token_with(&json!({ "alg": s.alg() }), &claims()), &k, &want()).unwrap();
    }
}

#[test]
fn refused_tokens() {
    let s = Signer::rsa("a");
    let k = keys(&[&s]);
    for (what, c) in [
        ("issuer", with("iss", json!("https://id.example.org/"))),
        ("audience", with("aud", json!("other"))),
        ("no audience", with("aud", json!(null))),
        ("several audiences without azp", with("aud", json!(["ilios", "other"]))),
        ("azp", with("azp", json!("other"))),
        ("expired", with("exp", json!(NOW - 121))),
        ("no expiry", with("exp", json!(null))),
        ("from the future", with("iat", json!(NOW + 121))),
        ("not yet valid", with("nbf", json!(NOW + 121))),
        ("nonce", with("nonce", json!("n-2"))),
        ("no nonce", with("nonce", json!(null))),
        ("nobody", with("sub", json!(""))),
        ("numeric subject", with("sub", json!(7))),
    ] {
        assert!(matches!(verify(&s.token(&c), &k, &want()), Err(TokenError::Invalid(_))), "{what}");
    }
    // algorithms
    let good = s.token(&claims());
    let rest = good.split_once('.').unwrap().1;
    for alg in ["none", "HS256", "RS512", "ES256"] {
        let t = format!("{}.{rest}", b64(json!({ "alg": alg, "kid": "a" }).to_string().as_bytes()));
        assert!(verify(&t, &k, &want()).is_err(), "{alg}");
    }
    assert!(verify(&s.token_with(&json!({ "alg": "RS256", "kid": "a", "crit": ["x"] }), &claims()), &k, &want()).is_err());
    // a key that is not published
    let other = Signer::ec("b");
    assert_eq!(verify(&other.token(&claims()), &k, &want()).unwrap_err(), TokenError::UnknownKey);
    assert_eq!(
        verify(&s.token_with(&json!({ "alg": "RS256", "kid": "new" }), &claims()), &k, &want()).unwrap_err(),
        TokenError::UnknownKey
    );
    // every changed character
    for i in 0..good.len() {
        let mut t = good.clone().into_bytes();
        t[i] = if t[i] == b'A' { b'B' } else { b'A' };
        let t = String::from_utf8(t).unwrap();
        // the last character of base64 may carry unused bits, which strict decoding refuses as well
        assert!(verify(&t, &k, &want()).is_err() || t == good, "{i}");
        assert!(verify(&good[..i], &k, &want()).is_err());
    }
}

#[test]
fn key_sets() {
    let s = Signer::rsa("a");
    let mut enc = s.jwk();
    enc["use"] = json!("enc");
    let mut small = s.jwk();
    small["n"] = json!(b64(&[0xc1; 128]));
    let doc = json!({ "keys": [enc, small, { "kty": "oct", "k": "AAAA" }, { "kty": "EC", "crv": "P-521" }, 5, s.jwk()] });
    assert_eq!(parse_keys(&doc).unwrap().len(), 1);
    assert!(parse_keys(&json!({})).is_none());
}

fn provider(auto_create: AutoCreate, rules: &[(&str, Role)]) -> Provider {
    Provider {
        enabled: true,
        name: "Test".into(),
        issuer: "https://id.example.org".into(),
        client_id: "ilios".into(),
        client_secret: None,
        ca_pem: None,
        scopes: "openid".into(),
        groups_claim: "groups".into(),
        role_mapping: rules.iter().map(|(g, r)| RoleRule { group: (*g).into(), role: *r }).collect(),
        auto_create,
        trusted_mfa: vec!["mfa".into()],
        password_for_linked: true,
    }
}

#[test]
fn roles_and_second_factor() {
    let c = |v: Value| Claims { subject: "u".into(), auth_time: None, all: v.as_object().unwrap().clone() };
    let rules = [("staff", Role::Analyst), ("root", Role::Admin)];
    let p = provider(AutoCreate::Mapped, &rules);
    assert_eq!(p.role_for(&c(json!({ "groups": ["staff", "root"] }))), Some(Role::Admin));
    assert_eq!(p.role_for(&c(json!({ "groups": "staff" }))), Some(Role::Analyst));
    // a group called like a role is no rule, and names are compared exactly
    assert_eq!(p.role_for(&c(json!({ "groups": ["admin", "Root"] }))), None);
    assert_eq!(provider(AutoCreate::All, &rules).role_for(&c(json!({ "groups": ["admin"] }))), Some(Role::Viewer));
    let mut nested = provider(AutoCreate::Mapped, &rules);
    nested.groups_claim = "realm_access.roles".into();
    assert_eq!(nested.role_for(&c(json!({ "realm_access": { "roles": ["root"] } }))), Some(Role::Admin));

    assert!(p.mfa_done(&c(json!({ "amr": ["pwd", "mfa"] }))) && p.mfa_done(&c(json!({ "acr": "mfa" }))));
    assert!(!p.mfa_done(&c(json!({ "amr": ["pwd"] }))) && !p.mfa_done(&c(json!({}))));
}

#[test]
fn addresses() {
    assert!(checked_url("issuer", "https://id.example.org/realms/x").is_ok());
    assert!(checked_url("issuer", "http://127.0.0.1:8080").is_ok());
    assert!(checked_url("issuer", "http://id.example.org").unwrap_err().contains("https://"));
    assert!(checked_url("issuer", "http://localhost.example.org").is_err());
    assert_eq!(error_name("invalid_grant"), "invalid_grant");
    assert_eq!(error_name("<script>"), "");
}
