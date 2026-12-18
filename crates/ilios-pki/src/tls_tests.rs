//! Real TLS round trips over localhost TCP (tokio + tokio-rustls).

use super::*;
use crate::{CertificateAuthority, cert_info_from_der, generate_key_and_csr};
use chrono::{Duration, Utc};
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

struct Outcome {
    client: std::result::Result<Option<Vec<u8>>, String>,
    server: std::result::Result<Option<Vec<CertificateDer<'static>>>, String>,
}

impl Outcome {
    fn ok(&self) -> bool {
        self.client.is_ok() && self.server.is_ok()
    }
}

/// Runs one connection: the client sends "ping", the server answers "pong".
/// Returns the client's negotiated ALPN and the server's view of the peer certs.
async fn round_trip(server: ServerConfig, client: ClientConfig, name: &str) -> Outcome {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        tls.write_all(b"pong").await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let peer = tls.get_ref().1.peer_certificates().map(|c| c.iter().map(|c| c.clone().into_owned()).collect());
        let _ = tls.shutdown().await;
        Ok::<_, String>(peer)
    });
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let connector = TlsConnector::from(Arc::new(client));
    let client = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let mut tls = connector.connect(name, tcp).await.map_err(|e| e.to_string())?;
        tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        if &buf != b"pong" {
            return Err("bad payload".to_string());
        }
        Ok(tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec))
    };
    let client = tokio::time::timeout(StdDuration::from_secs(10), client).await.unwrap_or_else(|_| Err("client timeout".into()));
    let server = match tokio::time::timeout(StdDuration::from_secs(10), server_task).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("server timeout".into()),
    };
    Outcome { client, server }
}

struct Pki {
    ca: CertificateAuthority,
    chain_pem: String,
    leaf_pem: String,
    key_pem: String,
}

fn pki(names: &[&str]) -> Pki {
    let ca = CertificateAuthority::generate("ILIOS Agent CA", 365).unwrap();
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let leaf = ca.issue_server_cert(&names, 30).unwrap();
    Pki {
        chain_pem: format!("{}{}", leaf.cert_pem, ca.cert_pem()),
        leaf_pem: leaf.cert_pem.clone(),
        key_pem: leaf.key_pem.as_ref().unwrap().to_string(),
        ca,
    }
}

fn agent(ca: &CertificateAuthority) -> (Uuid, String, String) {
    let (key, csr) = generate_key_and_csr("agent").unwrap();
    let id = Uuid::new_v4();
    let cert = ca.issue_agent_cert(id, &csr, 90).unwrap();
    (id, cert.cert_pem, key.to_string())
}

fn no_auth(p: &Pki) -> ServerConfig {
    server_config_no_client_auth(&p.chain_pem, &p.key_pem).unwrap()
}

#[tokio::test]
async fn pinned_ok_with_dns_and_ip_names_and_tls13_h2() {
    let p = pki(&["localhost", "127.0.0.1"]);
    for name in ["localhost", "127.0.0.1"] {
        let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), true).unwrap();
        let cli = client_config_pinned(&p.ca.fingerprint()).unwrap();
        let o = round_trip(srv, cli, name).await;
        assert!(o.ok(), "{name}: {:?} / {:?}", o.client, o.server.as_ref().err());
        assert_eq!(o.client.unwrap().as_deref(), Some(ALPN_H2));
        assert!(o.server.unwrap().is_none(), "no client cert expected");
    }
    // Upper-case colon form of the pin works too.
    let fp = p.ca.fingerprint().to_uppercase();
    let colon: Vec<String> = fp.as_bytes().chunks(2).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
    let cli = client_config_pinned(&format!("SHA256:{}", colon.join(":"))).unwrap();
    assert!(round_trip(no_auth(&p), cli, "localhost").await.ok());
}

#[tokio::test]
async fn pinned_wrong_fingerprint_fails() {
    let p = pki(&["localhost"]);
    let other = CertificateAuthority::generate("other", 30).unwrap();
    let o = round_trip(no_auth(&p), client_config_pinned(&other.fingerprint()).unwrap(), "localhost").await;
    assert!(o.client.is_err());
    // Pinning the leaf instead of the CA also fails.
    let leaf_fp = crate::cert_info_from_pem(&p.leaf_pem).unwrap().fingerprint;
    let o = round_trip(no_auth(&p), client_config_pinned(&leaf_fp).unwrap(), "localhost").await;
    assert!(o.client.is_err());
}

#[tokio::test]
async fn pinned_wrong_server_name_fails() {
    let p = pki(&["localhost"]);
    let o = round_trip(no_auth(&p), client_config_pinned(&p.ca.fingerprint()).unwrap(), "ilios.example.org").await;
    let err = o.client.unwrap_err();
    assert!(err.to_lowercase().contains("name") || err.contains("NotValidForName"), "{err}");
}

#[tokio::test]
async fn pinned_ca_merely_included_in_foreign_chain_fails() {
    let pinned = pki(&["localhost"]);
    let attacker = pki(&["localhost"]);
    // Attacker chain: attacker leaf + attacker CA + the pinned CA as an extra cert.
    let chain = format!("{}{}{}", attacker.leaf_pem, attacker.ca.cert_pem(), pinned.ca.cert_pem());
    let srv = server_config_no_client_auth(&chain, &attacker.key_pem).unwrap();
    let o = round_trip(srv, client_config_pinned(&pinned.ca.fingerprint()).unwrap(), "localhost").await;
    assert!(o.client.is_err());
    // Same without the attacker CA in the chain.
    let chain = format!("{}{}", attacker.leaf_pem, pinned.ca.cert_pem());
    let srv = server_config_no_client_auth(&chain, &attacker.key_pem).unwrap();
    let o = round_trip(srv, client_config_pinned(&pinned.ca.fingerprint()).unwrap(), "localhost").await;
    assert!(o.client.is_err());
}

#[tokio::test]
async fn pinned_requires_ca_in_presented_chain() {
    let p = pki(&["localhost"]);
    let srv = server_config_no_client_auth(&p.leaf_pem, &p.key_pem).unwrap();
    let o = round_trip(srv, client_config_pinned(&p.ca.fingerprint()).unwrap(), "localhost").await;
    assert!(o.client.is_err());
}

#[tokio::test]
async fn pinned_rejects_expired_server_cert() {
    let p = pki(&["localhost"]);
    let nb = crate::ca::to_time(Utc::now() - Duration::days(10)).unwrap();
    let na = crate::ca::to_time(Utc::now() - Duration::days(1)).unwrap();
    let leaf = p.ca.issue_server_cert_between(&["localhost".into()], nb, na).unwrap();
    let chain = format!("{}{}", leaf.cert_pem, p.ca.cert_pem());
    let srv = server_config_no_client_auth(&chain, leaf.key_pem.as_ref().unwrap()).unwrap();
    let o = round_trip(srv, client_config_pinned(&p.ca.fingerprint()).unwrap(), "localhost").await;
    let err = o.client.unwrap_err();
    assert!(err.to_lowercase().contains("expired"), "{err}");
}

#[test]
fn pinned_verifier_direct_checks() {
    let p = pki(&["localhost"]);
    let v = pinned_ca_verifier(&p.ca.fingerprint()).unwrap();
    let leaf = certs_from_pem(&p.leaf_pem).unwrap().remove(0);
    let ca = certs_from_pem(p.ca.cert_pem()).unwrap().remove(0);
    let name = ServerName::try_from("localhost").unwrap();
    let now = UnixTime::now();
    assert!(v.verify_server_cert(&leaf, std::slice::from_ref(&ca), &name, &[], now).is_ok());
    // The CA presented as end-entity.
    assert!(v.verify_server_cert(&ca, &[], &name, &[], now).is_err());
    // Validity: far in the future.
    let later = UnixTime::since_unix_epoch(StdDuration::from_secs((Utc::now() + Duration::days(40)).timestamp() as u64));
    assert!(v.verify_server_cert(&leaf, std::slice::from_ref(&ca), &name, &[], later).is_err());
    // Bad pins are rejected at construction.
    assert!(pinned_ca_verifier("abc").is_err());
    assert!(client_config_pinned("").is_err());
    // An agent (clientAuth-only) certificate is not accepted as a server cert.
    let (_, agent_pem, _) = agent(&p.ca);
    let agent_der = certs_from_pem(&agent_pem).unwrap().remove(0);
    let any = ServerName::try_from("localhost").unwrap();
    assert!(v.verify_server_cert(&agent_der, std::slice::from_ref(&ca), &any, &[], now).is_err());
}

#[tokio::test]
async fn mtls_agent_identity_reaches_server() {
    let p = pki(&["localhost"]);
    let (id, cert, key) = agent(&p.ca);
    for optional in [false, true] {
        let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), optional).unwrap();
        let cli = client_config_mtls(p.ca.cert_pem(), &cert, &key).unwrap();
        let o = round_trip(srv, cli, "localhost").await;
        assert!(o.ok(), "{:?} {:?}", o.client, o.server.as_ref().err());
        assert_eq!(o.client.unwrap().as_deref(), Some(ALPN_H2));
        let peer = o.server.unwrap().expect("peer cert");
        let info = cert_info_from_der(peer[0].as_ref()).unwrap();
        assert_eq!(info.agent_id, Some(id));
    }
}

#[tokio::test]
async fn mtls_client_cert_from_other_ca_rejected() {
    let p = pki(&["localhost"]);
    let other = CertificateAuthority::generate("other", 30).unwrap();
    let (_, cert, key) = agent(&other);
    for optional in [false, true] {
        let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), optional).unwrap();
        let cli = client_config_mtls(p.ca.cert_pem(), &cert, &key).unwrap();
        let o = round_trip(srv, cli, "localhost").await;
        assert!(o.server.is_err(), "optional={optional}");
        assert!(o.client.is_err(), "optional={optional}");
    }
}

#[tokio::test]
async fn mtls_expired_client_cert_rejected() {
    let p = pki(&["localhost"]);
    let (key, csr) = generate_key_and_csr("agent").unwrap();
    let nb = crate::ca::to_time(Utc::now() - Duration::days(100)).unwrap();
    let na = crate::ca::to_time(Utc::now() - Duration::days(10)).unwrap();
    let cert = p.ca.issue_agent_cert_between(Uuid::new_v4(), &csr, nb, na).unwrap();
    let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), false).unwrap();
    let cli = client_config_mtls(p.ca.cert_pem(), &cert.cert_pem, &key).unwrap();
    let o = round_trip(srv, cli, "localhost").await;
    let err = o.server.unwrap_err();
    assert!(err.to_lowercase().contains("expired"), "{err}");
}

#[tokio::test]
async fn mtls_no_client_cert_required_vs_optional() {
    let p = pki(&["localhost"]);
    let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), false).unwrap();
    let o = round_trip(srv, client_config_pinned(&p.ca.fingerprint()).unwrap(), "localhost").await;
    assert!(o.server.is_err());
    assert!(o.client.is_err());

    let srv = server_config(&p.chain_pem, &p.key_pem, p.ca.cert_pem(), true).unwrap();
    let o = round_trip(srv, client_config_pinned(&p.ca.fingerprint()).unwrap(), "localhost").await;
    assert!(o.ok());
    assert!(o.server.unwrap().is_none());
}

#[tokio::test]
async fn mtls_client_rejects_server_from_other_ca() {
    let p = pki(&["localhost"]);
    let other = pki(&["localhost"]);
    let (_, cert, key) = agent(&p.ca);
    let srv = server_config(&other.chain_pem, &other.key_pem, p.ca.cert_pem(), true).unwrap();
    let cli = client_config_mtls(p.ca.cert_pem(), &cert, &key).unwrap();
    assert!(round_trip(srv, cli, "localhost").await.client.is_err());
}

#[tokio::test]
async fn https_config_offers_h2_and_http11() {
    let p = pki(&["localhost"]);
    let srv = no_auth(&p);
    assert_eq!(srv.alpn_protocols, vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]);
    let mut cli = client_config_pinned(&p.ca.fingerprint()).unwrap();
    cli.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    let o = round_trip(srv, cli, "localhost").await;
    assert_eq!(o.client.unwrap().as_deref(), Some(ALPN_HTTP11));
}

#[test]
fn config_builders_reject_garbage() {
    let p = pki(&["localhost"]);
    assert!(server_config("junk", &p.key_pem, p.ca.cert_pem(), true).is_err());
    assert!(server_config(&p.chain_pem, "junk", p.ca.cert_pem(), true).is_err());
    assert!(server_config(&p.chain_pem, &p.key_pem, "junk", true).is_err());
    // Key does not match the leaf.
    let other = pki(&["localhost"]);
    assert!(server_config_no_client_auth(&p.chain_pem, &other.key_pem).is_err());
    assert!(client_config_mtls("junk", &p.leaf_pem, &p.key_pem).is_err());
    assert!(client_config_mtls(p.ca.cert_pem(), "junk", &p.key_pem).is_err());
    assert!(client_config_mtls(p.ca.cert_pem(), &p.leaf_pem, "junk").is_err());
    assert!(private_key_from_pem(p.ca.cert_pem()).is_err());
}
