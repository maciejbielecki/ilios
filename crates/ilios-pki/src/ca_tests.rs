use super::*;
use crate::{cert_info_from_pem, fingerprint_der};
use base64::Engine as _;
use x509_parser::extensions::{GeneralName, ParsedExtension};

fn parse(pem: &str) -> Vec<u8> {
    single_cert_from_pem(pem).unwrap().as_ref().to_vec()
}

#[test]
fn ca_generate_properties() {
    let ca = CertificateAuthority::generate("ILIOS Agent CA", 3650).unwrap();
    let der = parse(ca.cert_pem());
    assert_eq!(ca.fingerprint(), fingerprint_der(&der));
    assert_eq!(ca.cert_der(), der.as_slice());
    let (_, x) = X509Certificate::from_der(&der).unwrap();
    let bc = x.basic_constraints().unwrap().unwrap();
    assert!(bc.critical);
    assert!(bc.value.ca);
    assert_eq!(bc.value.path_len_constraint, Some(0));
    let ku = x.key_usage().unwrap().unwrap().value;
    assert!(ku.key_cert_sign() && ku.crl_sign() && !ku.digital_signature());
    assert_eq!(x.public_key().raw[..26], P256_SPKI_PREFIX);
    let info = cert_info_from_pem(ca.cert_pem()).unwrap();
    assert!(info.is_ca);
    assert_eq!(info.subject_cn.as_deref(), Some("ILIOS Agent CA"));
    assert_eq!(info.serial_hex.len(), 32);
    let days = (info.not_after - Utc::now()).num_days();
    assert!((3649..=3650).contains(&days), "{days}");
    assert_eq!(ca.not_after(), info.not_after);
    assert!(info.not_before < Utc::now());
}

#[test]
fn ca_rejects_bad_arguments() {
    assert!(CertificateAuthority::generate("", 10).is_err());
    assert!(CertificateAuthority::generate("x", 0).is_err());
    assert!(CertificateAuthority::generate("x", MAX_VALIDITY_DAYS + 1).is_err());
    assert!(CertificateAuthority::generate("a\nb", 10).is_err());
}

#[test]
fn ca_pem_round_trip_and_validation() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let key = ca.key_pem();
    assert!(key.contains("BEGIN PRIVATE KEY"));
    let ca2 = CertificateAuthority::from_pem(ca.cert_pem(), &key).unwrap();
    assert_eq!(ca.fingerprint(), ca2.fingerprint());
    // Certificates issued by the reloaded CA chain to the original.
    let leaf = ca2.issue_server_cert(&["a.example".into()], 5).unwrap();
    let leaf_der = parse(&leaf.cert_pem);
    let (_, x) = X509Certificate::from_der(&leaf_der).unwrap();
    let (_, cax) = X509Certificate::from_der(ca.cert_der()).unwrap();
    x.verify_signature(Some(cax.public_key())).unwrap();
    assert_eq!(x.issuer(), cax.subject());

    // Wrong key.
    let other = CertificateAuthority::generate("Other", 30).unwrap();
    assert!(matches!(CertificateAuthority::from_pem(ca.cert_pem(), &other.key_pem()), Err(Error::PrivateKey(_))));
    // Leaf certificate is not a CA.
    let leaf_key = leaf.key_pem.as_ref().unwrap();
    assert!(matches!(CertificateAuthority::from_pem(&leaf.cert_pem, leaf_key), Err(Error::Certificate(_))));
    // Two certificates.
    let two = format!("{}{}", ca.cert_pem(), other.cert_pem());
    assert!(CertificateAuthority::from_pem(&two, &key).is_err());
    // Garbage.
    assert!(CertificateAuthority::from_pem("junk", &key).is_err());
    assert!(CertificateAuthority::from_pem(ca.cert_pem(), "junk").is_err());
    assert!(CertificateAuthority::from_pem(ca.cert_pem(), ca.cert_pem()).is_err());
}

#[test]
fn debug_never_prints_keys() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let s = format!("{ca:?}");
    assert!(s.contains(&ca.fingerprint()));
    assert!(!s.contains("PRIVATE"));
    let leaf = ca.issue_server_cert(&["h".into()], 5).unwrap();
    let s = format!("{leaf:?}");
    assert!(s.contains("<redacted>") && !s.contains("PRIVATE"));
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CertificateAuthority>();
    assert_send_sync::<IssuedCert>();
}

#[test]
fn server_cert_names_and_usage() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let names = vec!["ilios.example.org".to_string(), "127.0.0.1".into(), "::1".into(), "localhost".into()];
    let c = ca.issue_server_cert(&names, 397).unwrap();
    let key = c.key_pem.as_ref().unwrap();
    assert!(cert_matches_key(&c.cert_pem, key).unwrap());
    let c_der = parse(&c.cert_pem);
    let (_, x) = X509Certificate::from_der(&c_der).unwrap();
    let san = x.subject_alternative_name().unwrap().unwrap().value;
    let mut dns = vec![];
    let mut ips = vec![];
    for n in &san.general_names {
        match n {
            GeneralName::DNSName(d) => dns.push(d.to_string()),
            GeneralName::IPAddress(b) => ips.push(b.len()),
            other => panic!("unexpected SAN {other:?}"),
        }
    }
    assert_eq!(dns, ["ilios.example.org", "localhost"]);
    assert_eq!(ips, [4, 16]);
    let eku = x.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth && !eku.client_auth);
    assert!(!x.is_ca());
    let info = cert_info_from_pem(&c.cert_pem).unwrap();
    assert_eq!(info.fingerprint, c.fingerprint);
    assert_eq!(info.serial_hex, c.serial_hex);
    assert_eq!(info.subject_cn.as_deref(), Some("ilios.example.org"));
    assert_eq!(info.agent_id, None);
    assert!(!info.is_ca);

    assert!(ca.issue_server_cert(&[], 30).is_err());
    assert!(ca.issue_server_cert(&["".into()], 30).is_err());
    assert!(ca.issue_server_cert(&["bad name".into()], 30).is_err());
    assert!(ca.issue_server_cert(&["héllo".into()], 30).is_err());
}

#[test]
fn agent_cert_from_csr_ignores_requested_subject_and_extensions() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    // A malicious CSR: asks for CA:TRUE, serverAuth, a DNS SAN and another CN.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::new(vec!["evil.example".to_string()]).unwrap();
    p.distinguished_name = dn("evil", Some("Evil Corp")).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let csr = p.serialize_request(&key).unwrap().pem().unwrap();

    let id = Uuid::new_v4();
    let c = ca.issue_agent_cert(id, &csr, 90).unwrap();
    assert!(c.key_pem.is_none());
    assert!(cert_matches_key(&c.cert_pem, &key.serialize_pem()).unwrap());
    let der = parse(&c.cert_pem);
    let (_, x) = X509Certificate::from_der(&der).unwrap();
    assert!(!x.is_ca());
    let cn: Vec<_> = x.subject().iter_common_name().map(|a| a.as_str().unwrap()).collect();
    assert_eq!(cn, [id.to_string()]);
    let o: Vec<_> = x.subject().iter_organization().map(|a| a.as_str().unwrap()).collect();
    assert_eq!(o, [AGENT_ORGANIZATION]);
    let san = x.subject_alternative_name().unwrap().unwrap().value;
    assert_eq!(san.general_names.len(), 1);
    assert!(matches!(san.general_names[0], GeneralName::URI(u) if u == format!("urn:ilios:agent:{id}")));
    let eku = x.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth && !eku.server_auth);
    assert!(x.extensions().iter().any(|e| matches!(e.parsed_extension(), ParsedExtension::AuthorityKeyIdentifier(_))));
    let info = cert_info_from_der(&der).unwrap();
    assert_eq!(info.agent_id, Some(id));
    assert_eq!(info.serial_hex, c.serial_hex);
    assert_eq!(c.serial_hex.len(), 32);
    let days = (c.not_after - Utc::now()).num_days();
    assert!((89..=90).contains(&days));

    // Serials are random.
    let c2 = ca.issue_agent_cert(id, &csr, 90).unwrap();
    assert_ne!(c.serial_hex, c2.serial_hex);
}

#[test]
fn generated_csr_and_renewal_with_same_key() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let (key, csr) = generate_key_and_csr("agent-host").unwrap();
    assert!(key.contains("BEGIN PRIVATE KEY"));
    assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
    let id = Uuid::new_v4();
    let c1 = ca.issue_agent_cert(id, &csr, 90).unwrap();
    let csr2 = csr_for_key(&key, "agent-host").unwrap();
    let c2 = ca.issue_agent_cert(id, &csr2, 90).unwrap();
    assert!(cert_matches_key(&c1.cert_pem, &key).unwrap());
    assert!(cert_matches_key(&c2.cert_pem, &key).unwrap());
    let (other_key, _) = generate_key_and_csr("x").unwrap();
    assert!(!cert_matches_key(&c1.cert_pem, &other_key).unwrap());
    assert!(csr_for_key("garbage", "x").is_err());
    assert!(csr_for_key(&key, "").is_err());
}

fn csr_der(csr_pem: &str) -> Vec<u8> {
    CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes()).unwrap().as_ref().to_vec()
}

#[test]
fn tampered_csr_is_rejected() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let (_, csr) = generate_key_and_csr("agent").unwrap();
    let der = csr_der(&csr);
    let id = Uuid::new_v4();
    let mut rejected = 0;
    // Flip one bit at every position: the result must never be accepted
    // (either unparseable, or the signature fails), and must never panic.
    for i in 0..der.len() {
        let mut t = der.clone();
        t[i] ^= 0x01;
        let pem = der_to_pem("CERTIFICATE REQUEST", &t);
        match ca.issue_agent_cert(id, &pem, 90) {
            Err(_) => rejected += 1,
            Ok(_) => {
                // A bit flip inside the DER of an unused, non-signed part
                // could in theory still verify; that must not happen here
                // because the whole CertificationRequestInfo is signed.
                let (_, orig) = X509CertificationRequest::from_der(&der).unwrap();
                let (_, new) = X509CertificationRequest::from_der(&t).unwrap();
                assert_eq!(orig.certification_request_info.raw, new.certification_request_info.raw);
                assert_eq!(orig.signature_value.data, new.signature_value.data);
            }
        }
    }
    assert!(rejected > der.len() * 9 / 10, "{rejected}/{}", der.len());

    // Substitute the public key with another key while keeping the signature.
    let (_, other_csr) = generate_key_and_csr("agent").unwrap();
    let other = csr_der(&other_csr);
    let (_, a) = X509CertificationRequest::from_der(&der).unwrap();
    let (_, b) = X509CertificationRequest::from_der(&other).unwrap();
    let a_spki = a.certification_request_info.subject_pki.raw;
    let b_spki = b.certification_request_info.subject_pki.raw;
    let pos = der.windows(a_spki.len()).position(|w| w == a_spki).unwrap();
    let mut swapped = der.clone();
    swapped[pos..pos + a_spki.len()].copy_from_slice(b_spki);
    let err = ca.issue_agent_cert(id, &der_to_pem("CERTIFICATE REQUEST", &swapped), 90).unwrap_err();
    assert!(matches!(err, Error::Csr(_)), "{err}");
}

#[test]
fn unsupported_csr_keys_are_rejected() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    for alg in [&rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
        let key = KeyPair::generate_for(alg).unwrap();
        let csr = CertificateParams::default().serialize_request(&key).unwrap().pem().unwrap();
        let err = ca.issue_agent_cert(Uuid::new_v4(), &csr, 90).unwrap_err();
        assert!(matches!(err, Error::UnsupportedKey(_)), "{err}");
    }
    // A P-384 key cannot be loaded for csr_for_key either.
    let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    assert!(matches!(csr_for_key(&p384.serialize_pem(), "x"), Err(Error::UnsupportedKey(_))));
}

#[test]
fn malformed_csr_never_panics() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let (_, csr) = generate_key_and_csr("agent").unwrap();
    let der = csr_der(&csr);
    let id = Uuid::new_v4();
    for len in 0..der.len() {
        let pem = der_to_pem("CERTIFICATE REQUEST", &der[..len]);
        assert!(ca.issue_agent_cert(id, &pem, 90).is_err());
    }
    let mut trailing = der.clone();
    trailing.extend_from_slice(&[0, 0]);
    assert!(ca.issue_agent_cert(id, &der_to_pem("CERTIFICATE REQUEST", &trailing), 90).is_err());
    for junk in ["", "junk", "-----BEGIN CERTIFICATE REQUEST-----\n%%%\n-----END CERTIFICATE REQUEST-----\n"] {
        assert!(ca.issue_agent_cert(id, junk, 90).is_err());
    }
    // A certificate is not a CSR.
    assert!(ca.issue_agent_cert(id, ca.cert_pem(), 90).is_err());
    assert!(ca.issue_agent_cert(id, &csr, 0).is_err());
    // Base64 noise inside a valid envelope.
    let noise = base64::engine::general_purpose::STANDARD.encode([0x30u8; 300]);
    let pem = format!("-----BEGIN CERTIFICATE REQUEST-----\n{noise}\n-----END CERTIFICATE REQUEST-----\n");
    assert!(ca.issue_agent_cert(id, &pem, 90).is_err());
}

#[test]
fn truncated_certificates_never_panic() {
    let ca = CertificateAuthority::generate("CA", 30).unwrap();
    let der = ca.cert_der().to_vec();
    for len in 0..der.len() {
        assert!(cert_info_from_der(&der[..len]).is_err());
    }
    for i in (0..der.len()).step_by(3) {
        let mut t = der.clone();
        t[i] = t[i].wrapping_add(0x55);
        let _ = cert_info_from_der(&t); // must not panic
    }
}
