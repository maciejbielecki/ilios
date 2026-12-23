use serde_json::{Value as Json, json};

use super::*;

#[path = "../../../tests/integration/authenticator.rs"]
mod authenticator;
use authenticator::{Authenticator, unb64};

const ALGS: [i64; 3] = [-7, -8, -257];

fn rp() -> RelyingParty {
    RelyingParty::from_public_url("https://ilios.example.org/").unwrap()
}

fn reg(c: &Json) -> RegistrationCredential {
    serde_json::from_value(c.clone()).unwrap()
}

fn asr(c: &Json) -> AssertionCredential {
    serde_json::from_value(c.clone()).unwrap()
}

fn options() -> Json {
    json!({ "rp": { "id": "ilios.example.org" }, "rpId": "ilios.example.org", "user": { "id": "AAEC" }, "challenge": "Y2hhbGxlbmdl" })
}

#[test]
fn relying_party_from_the_public_address() {
    let r = |u: &str| RelyingParty::from_public_url(u);
    let p = r("https://ilios.example.org:8443/ui/").unwrap();
    assert_eq!((p.id.as_str(), p.origin.as_str()), ("ilios.example.org", "https://ilios.example.org:8443"));
    assert_eq!(r("https://ILIOS.example.org:443").unwrap().origin, "https://ilios.example.org");
    assert_eq!(r("http://localhost:5000").unwrap().origin, "http://localhost:5000");
    assert!(r("").unwrap_err().contains("not set"));
    assert!(r("https://192.168.1.10:8443").unwrap_err().contains("IP address"));
    assert!(r("https://[fd00::1]:8443").unwrap_err().contains("IP address"));
    assert!(r("http://ilios.example.org").unwrap_err().contains("https://"));
}

/// Answers of Microsoft Edge with its virtual authenticator.
#[test]
fn recorded_answers_of_a_browser() {
    let all: Json = serde_json::from_str(include_str!("../../../tests/data/webauthn_recorded.json")).unwrap();
    let rp = RelyingParty::from_public_url(all["origin"].as_str().unwrap()).unwrap();
    let records = all["records"].as_array().unwrap();
    assert_eq!(records.iter().map(|r| r["alg"].as_i64().unwrap()).collect::<Vec<_>>(), ALGS);
    for r in records {
        let (new, ch) = verify_registration(&reg(&r["create"]), &rp, |_| true).unwrap();
        assert_eq!((b64(&ch), new.sign_count), (r["create_challenge"].as_str().unwrap().to_string(), 1));
        let (a, ch) = verify_assertion(&asr(&r["get"]), &rp, &new.public_key, |_| true).unwrap();
        assert_eq!(b64(&ch), r["get_challenge"].as_str().unwrap());
        assert_eq!(a, Asserted { user_verified: true, sign_count: 2 });
    }
    // the key of one passkey does not open another
    let (first, _) = verify_registration(&reg(&records[0]["create"]), &rp, |_| true).unwrap();
    for r in &records[1..] {
        assert!(verify_assertion(&asr(&r["get"]), &rp, &first.public_key, |_| true).is_err());
    }
}

/// Every changed byte and every cut of a signed answer is refused, and hostile
/// registrations never panic.
#[test]
fn mutated_answers() {
    let rp = rp();
    for alg in ALGS {
        let mut a = Authenticator::new(alg, &rp.origin);
        let created = a.create(&options());
        let (new, _) = verify_registration(&reg(&created), &rp, |_| true).unwrap();
        let got = a.get(&options());
        verify_assertion(&asr(&got), &rp, &new.public_key, |_| true).unwrap();
        // the client data of an RSA signature is covered like the others; every 7th byte keeps the test quick
        let step = if alg == -257 { 7 } else { 1 };
        for field in ["clientDataJSON", "authenticatorData", "signature"] {
            let good = unb64(&got["response"][field]);
            for i in (0..good.len()).step_by(step) {
                let (mut flipped, mut bad) = (good.clone(), got.clone());
                flipped[i] ^= 1;
                for m in [&flipped[..], &good[..i], &[&good[..], b"x"].concat()] {
                    bad["response"][field] = json!(b64(m));
                    assert!(verify_assertion(&asr(&bad), &rp, &new.public_key, |_| true).is_err(), "{alg} {field} {i}");
                }
            }
        }
        let good = unb64(&created["response"]["attestationObject"]);
        for i in 0..good.len() {
            let mut bad = created.clone();
            bad["response"]["attestationObject"] = json!(b64(&good[..i]));
            assert!(verify_registration(&reg(&bad), &rp, |_| true).is_err(), "cut at {i}");
            for bit in 0..8 {
                let mut m = good.clone();
                m[i] ^= 1 << bit;
                bad["response"]["attestationObject"] = json!(b64(&m));
                // without attestation a changed key or make cannot be noticed, a changed structure must be
                if let Ok((r, _)) = verify_registration(&reg(&bad), &rp, |_| true) {
                    assert_eq!(r.credential_id, a.id);
                }
            }
        }
    }
}

#[test]
fn context_is_checked() {
    let rp = rp();
    let mut a = Authenticator::new(-7, &rp.origin);
    let (new, _) = verify_registration(&reg(&a.create(&options())), &rp, |_| true).unwrap();
    let check = |a: &mut Authenticator, o: &Json, fresh: bool| verify_assertion(&asr(&a.get(o)), &rp, &new.public_key, |_| fresh);
    assert_eq!(check(&mut a, &options(), false).unwrap_err(), EXPIRED);

    let mut other = options();
    other["rpId"] = json!("evil.example.org");
    assert!(check(&mut a, &other, true).unwrap_err().contains("another web address"));

    a.verifies_user = false;
    assert!(!check(&mut a, &options(), true).unwrap().0.user_verified);

    a.origin = "https://ilios.example.org.evil.net".into();
    assert!(check(&mut a, &options(), true).unwrap_err().contains("another address"));
    a.origin = rp.origin.clone();

    // an answer to one kind of request is no answer to the other
    let mut swapped = a.get(&options());
    swapped["response"]["clientDataJSON"] = json!(b64(&a.client_data("webauthn.create", "Y2hhbGxlbmdl")));
    assert!(verify_assertion(&asr(&swapped), &rp, &new.public_key, |_| true).unwrap_err().contains("another operation"));

    let mut framed = a.get(&options());
    let data = json!({ "type": "webauthn.get", "challenge": "Y2hhbGxlbmdl", "origin": rp.origin, "crossOrigin": true });
    framed["response"]["clientDataJSON"] = json!(b64(data.to_string().as_bytes()));
    assert!(verify_assertion(&asr(&framed), &rp, &new.public_key, |_| true).unwrap_err().contains("embedded"));
}

#[test]
fn unsuitable_keys() {
    let key = |b: &[u8]| parse_key(b);
    let xy = |alg: u8, crv: u8, x: &[u8]| {
        [&[0xa5, 0x01, 0x02, 0x03, alg, 0x20, crv, 0x21][..], &authenticator::cbor_bytes(x), &[0x22], &authenticator::cbor_bytes(&[1; 32])]
            .concat()
    };
    assert!(key(&xy(0x26, 1, &[1; 32])).is_ok());
    assert!(key(&xy(0x26, 1, &[1; 31])).is_err(), "short coordinate");
    assert!(key(&xy(0x26, 2, &[1; 32])).is_err(), "another curve");
    assert!(key(&xy(0x38, 1, &[1; 32])).is_err(), "malformed algorithm");
    let rsa =
        |n: &[u8]| [&[0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20][..], &authenticator::cbor_bytes(n), &[0x21, 0x43, 1, 0, 1]].concat();
    assert!(key(&rsa(&[0xc1; 256])).is_ok());
    assert!(key(&rsa(&[0xc1; 128])).is_err(), "RSA-1024");
    // a point that is not on the curve can be stored but verifies nothing
    assert!(!key(&xy(0x26, 1, &[1; 32])).unwrap().verify(b"m", &[0x30, 0x06, 2, 1, 1, 2, 1, 1]));
}
