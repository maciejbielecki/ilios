//! End-to-end flow through the public API only, over real TLS on localhost:
//! CA bootstrap → bundle → pinned enrollment (CSR sent over the TLS stream) →
//! identity stored with secure_fs → AgentLink mTLS → signed update check.

use std::sync::Arc;

use ilios_pki::signing::{self, Context};
use ilios_pki::{CertificateAuthority, EnrollmentBundle, cert_info_from_der, cert_info_from_pem, secure_fs, tls};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn read_msg<S: AsyncReadExt + Unpin>(s: &mut S) -> String {
    let len = s.read_u32().await.unwrap() as usize;
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).await.unwrap();
    String::from_utf8(buf).unwrap()
}

async fn write_msg<S: AsyncWriteExt + Unpin>(s: &mut S, m: &str) {
    s.write_u32(m.len() as u32).await.unwrap();
    s.write_all(m.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
}

#[tokio::test]
async fn enroll_then_agentlink() {
    // ---- server bootstrap (CA reloaded from PEM as the server would do) ----
    let ca0 = CertificateAuthority::generate("ILIOS Agent CA", 3650).unwrap();
    let ca = Arc::new(CertificateAuthority::from_pem(ca0.cert_pem(), &ca0.key_pem()).unwrap());
    let server_cert = ca.issue_server_cert(&["localhost".into(), "127.0.0.1".into()], 397).unwrap();
    let chain = format!("{}{}", server_cert.cert_pem, ca.cert_pem());
    let key = server_cert.key_pem.clone().unwrap();
    let srv_cfg = Arc::new(tls::server_config(&chain, &key, ca.cert_pem(), true).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bundle =
        EnrollmentBundle::new(format!("https://127.0.0.1:{}", addr.port()), &ca.fingerprint(), ilios_pki::random_token(32)).unwrap();
    let bundle_str = bundle.encode();
    let token = bundle.token.clone();

    let ca_srv = ca.clone();
    let server = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(srv_cfg);
        // Connection 1: enrollment (no client certificate).
        let (tcp, _) = listener.accept().await.unwrap();
        let mut s = acceptor.accept(tcp).await.unwrap();
        assert!(s.get_ref().1.peer_certificates().is_none());
        let got_token = read_msg(&mut s).await;
        assert!(ilios_pki::constant_time_eq(got_token.as_bytes(), token.as_bytes()));
        let csr = read_msg(&mut s).await;
        let agent_id = ilios_pki::Uuid::now_v7();
        let issued = ca_srv.issue_agent_cert(agent_id, &csr, 90).unwrap();
        write_msg(&mut s, &issued.cert_pem).await;
        write_msg(&mut s, ca_srv.cert_pem()).await;
        let _ = s.shutdown().await;

        // Connection 2: AgentLink — identity only from the verified certificate.
        let (tcp, _) = listener.accept().await.unwrap();
        let mut s = acceptor.accept(tcp).await.unwrap();
        let peer = s.get_ref().1.peer_certificates().unwrap()[0].clone();
        let info = cert_info_from_der(peer.as_ref()).unwrap();
        assert_eq!(info.serial_hex, issued.serial_hex);
        write_msg(&mut s, &info.agent_id.unwrap().to_string()).await;
        let _ = s.shutdown().await;
        agent_id
    });

    // ---- agent: enroll ----
    let b = EnrollmentBundle::decode(&bundle_str).unwrap();
    let host = b.url.trim_start_matches("https://").rsplit_once(':').unwrap().0.to_owned();
    let (agent_key, csr) = ilios_pki::generate_key_and_csr("agent-host").unwrap();
    let connector = TlsConnector::from(Arc::new(tls::client_config_pinned(&b.ca_fingerprint).unwrap()));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut c = connector.connect(ServerName::try_from(host.clone()).unwrap(), tcp).await.unwrap();
    write_msg(&mut c, &b.token).await;
    write_msg(&mut c, &csr).await;
    let agent_cert = read_msg(&mut c).await;
    let ca_pem = read_msg(&mut c).await;
    assert_eq!(cert_info_from_pem(&ca_pem).unwrap().fingerprint, b.ca_fingerprint);
    assert!(ilios_pki::cert_matches_key(&agent_cert, &agent_key).unwrap());

    let state = tempfile::tempdir().unwrap();
    let dir = state.path().join("state");
    secure_fs::create_private_dir(&dir).unwrap();
    secure_fs::write_private_file(&dir.join("agent.key"), agent_key.as_bytes()).unwrap();
    assert!(secure_fs::is_private(&dir.join("agent.key")).unwrap());

    // ---- agent: AgentLink ----
    let cfg = tls::client_config_mtls(&ca_pem, &agent_cert, &agent_key).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut c = TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from(host).unwrap(), tcp).await.unwrap();
    let seen_id = read_msg(&mut c).await;
    let agent_id = server.await.unwrap();
    assert_eq!(seen_id, agent_id.to_string());
    assert_eq!(cert_info_from_pem(&agent_cert).unwrap().agent_id, Some(agent_id));

    // ---- update signature pinned at enrollment ----
    let (update_secret, update_public) = signing::generate_keypair();
    let artifact = vec![42u8; 200_000];
    let digest = signing::sha256_reader(&artifact[..]).unwrap();
    let sig = signing::sign_digest(&update_secret, Context::AgentUpdate, &digest).unwrap();
    signing::verify_digest(&update_public, Context::AgentUpdate, &digest, &sig).unwrap();
    assert!(signing::verify_digest(&update_public, Context::PluginPackage, &digest, &sig).is_err());
}
