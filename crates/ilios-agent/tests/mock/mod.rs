//! In-process mock ILIOS server: `ilios-proto` server traits + an
//! `ilios-pki` CA, served over rustls (`ilios_pki::tls::server_config`) via a
//! tokio-rustls accept loop feeding tonic `serve_with_incoming_shutdown`.
//! Behaviour switches let tests drive config changes, renewal, updates,
//! revocation and outages.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::Stream;
use ilios_core::{AgentHealth, AgentHello, AgentRuntimeConfig, Event};
use ilios_pki::CertificateAuthority;
use ilios_proto::v1::*;
use ilios_proto::{AgentLink, AgentLinkServer, Enrollment, EnrollmentServer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tonic::codec::CompressionEncoding;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};
use uuid::Uuid;

#[derive(Default)]
pub struct State {
    pub tokens: HashSet<String>,
    pub agents: HashMap<Uuid, AgentRec>,
    pub events: HashMap<Uuid, Event>,
    pub order: Vec<Uuid>,
    pub received_envelopes: u64,
    pub duplicates: u64,
    pub hellos: Vec<(Uuid, AgentHello, String)>,
    pub heartbeats: Vec<(Uuid, AgentHealth)>,
    pub config: AgentRuntimeConfig,
    /// Downloads end with an error.
    pub refuse_download: bool,
    pub renew_flag: bool,
    pub renewals: u32,
    pub update: Option<Artifact>,
    pub resend_hello: bool,
    /// Repeated in every heartbeat answer.
    pub orders: Vec<ilios_proto::v1::SignedOrder>,
    pub validity_days: u32,
    pub reject_module: Option<String>,
    pub gzip_requests: u64,
    /// `(retired agent, its successor)` from `AgentLink.Retire`.
    pub retired: Vec<(Uuid, Uuid)>,
}

#[derive(Clone)]
pub struct AgentRec {
    pub serials: HashSet<String>,
    pub revoked: bool,
}

#[derive(Clone)]
pub struct Artifact {
    pub version: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub signature: String,
}

pub struct Mock {
    pub ca: Arc<CertificateAuthority>,
    pub state: Arc<Mutex<State>>,
    pub update_secret: String,
    pub update_public: String,
    pub addr: SocketAddr,
    server_chain: String,
    server_key: String,
    stop: Mutex<Option<CancellationToken>>,
}

/// Identity of the connected client, extracted from the verified TLS session.
#[derive(Clone, Debug)]
pub struct PeerCert(pub Option<Vec<u8>>);

pub struct Conn {
    io: TlsStream<TcpStream>,
    kill: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Connected for Conn {
    type ConnectInfo = PeerCert;
    fn connect_info(&self) -> PeerCert {
        let (_, s) = self.io.get_ref();
        PeerCert(s.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()))
    }
}

fn killed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionReset, "mock server stopped")
}

impl AsyncRead for Conn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.kill.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(killed()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.kill.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(killed()));
        }
        Pin::new(&mut self.io).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

use std::future::Future;

impl Mock {
    /// New CA + server certificate for `localhost`; not yet listening.
    pub async fn new() -> Arc<Mock> {
        ilios_pki::tls::install_default_provider();
        let ca = CertificateAuthority::generate("ILIOS test agent CA", 365).unwrap();
        let srv = ca.issue_server_cert(&["localhost".to_string()], 30).unwrap();
        let chain = format!("{}{}", srv.cert_pem, ca.cert_pem());
        let (secret, public) = ilios_pki::signing::generate_keypair();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let state = State { validity_days: 90, config: AgentRuntimeConfig::default(), ..Default::default() };
        let m = Arc::new(Mock {
            ca: Arc::new(ca),
            state: Arc::new(Mutex::new(state)),
            update_secret: secret.to_string(),
            update_public: public,
            addr,
            server_chain: chain,
            server_key: srv.key_pem.unwrap().to_string(),
            stop: Mutex::new(None),
        });
        m.start().await;
        m
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub fn url_ip(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    pub fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn add_token(&self, t: &str) {
        self.st().tokens.insert(t.to_string());
    }

    pub fn bundle(&self, token: &str) -> String {
        ilios_pki::EnrollmentBundle::new(self.url(), &self.ca.fingerprint(), token).unwrap().encode()
    }

    /// Start listening (again) on the same port.
    pub async fn start(self: &Arc<Self>) {
        let cfg = ilios_pki::tls::server_config(&self.server_chain, &self.server_key, self.ca.cert_pem(), true).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let mut listener = None;
        for _ in 0..50 {
            match TcpListener::bind(self.addr).await {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
        let listener = listener.expect("rebind mock port");
        let stop = CancellationToken::new();
        *self.stop.lock().unwrap() = Some(stop.clone());
        let incoming = {
            let stop = stop.clone();
            async_stream(listener, acceptor, stop)
        };
        let svc = Svc { m: self.clone() };
        let sig = stop.clone();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    EnrollmentServer::new(svc.clone())
                        .accept_compressed(CompressionEncoding::Gzip)
                        .send_compressed(CompressionEncoding::Gzip),
                )
                .add_service(
                    AgentLinkServer::new(svc)
                        .accept_compressed(CompressionEncoding::Gzip)
                        .send_compressed(CompressionEncoding::Gzip)
                        .max_decoding_message_size(ilios_proto::MAX_MESSAGE_BYTES),
                )
                .serve_with_incoming_shutdown(incoming, sig.cancelled_owned())
                .await;
        });
    }

    /// Stop listening and kill every open connection (simulated outage).
    pub async fn stop(&self) {
        if let Some(s) = self.stop.lock().unwrap().take() {
            s.cancel();
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    pub fn set_update(&self, version: &str, bytes: &[u8], tamper: bool, wrong_key: bool) {
        let digest = ilios_pki::signing::sha256_reader(bytes).unwrap();
        let secret = if wrong_key { ilios_pki::signing::generate_keypair().0.to_string() } else { self.update_secret.clone() };
        let mut served = bytes.to_vec();
        if tamper {
            served[0] ^= 0xff;
        }
        let info = ilios_pki::signing::UpdateInfo {
            version,
            os: ilios_core::OsFamily::current().as_str(),
            arch: std::env::consts::ARCH,
            package: "binary",
        };
        let sig = ilios_pki::signing::sign_update(&secret, &info, &digest).unwrap();
        self.st().update = Some(Artifact { version: version.into(), bytes: served, sha256: hex::encode(digest), signature: sig });
    }
}

fn async_stream(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    stop: CancellationToken,
) -> impl Stream<Item = Result<Conn, std::io::Error>> + Send + 'static {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Conn, std::io::Error>>(16);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
                _ = stop.cancelled() => break,
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                // Failed handshakes (wrong client cert, pin mismatch) are just dropped.
                if let Ok(io) = acceptor.accept(tcp).await {
                    let _ = tx.send(Ok(Conn { io, kill: Box::pin(stop.cancelled_owned()) })).await;
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

#[derive(Clone)]
struct Svc {
    m: Arc<Mock>,
}

impl Svc {
    fn agent<T>(&self, req: &Request<T>) -> Result<(Uuid, String), Status> {
        let der = req
            .extensions()
            .get::<PeerCert>()
            .and_then(|p| p.0.clone())
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let info = ilios_pki::cert_info_from_der(&der).map_err(|e| Status::unauthenticated(e.to_string()))?;
        let id = info.agent_id.ok_or_else(|| Status::unauthenticated("no agent id"))?;
        let st = self.m.st();
        let rec = st.agents.get(&id).ok_or_else(|| Status::unauthenticated("unknown agent"))?;
        if !rec.serials.contains(&info.serial_hex) {
            return Err(Status::unauthenticated("unknown certificate serial"));
        }
        if rec.revoked {
            return Err(Status::permission_denied("agent revoked"));
        }
        Ok((id, info.serial_hex))
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[async_trait::async_trait]
impl Enrollment for Svc {
    async fn enroll(&self, req: Request<EnrollRequest>) -> Result<Response<EnrollResponse>, Status> {
        let r = req.into_inner();
        let mut st = self.m.st();
        if !st.tokens.remove(&r.token) {
            return Err(Status::unauthenticated("invalid, expired or used enrollment token"));
        }
        let id = Uuid::new_v4();
        let cert = self.m.ca.issue_agent_cert(id, &r.csr_pem, st.validity_days).map_err(|e| Status::invalid_argument(e.to_string()))?;
        st.agents.insert(id, AgentRec { serials: [cert.serial_hex.clone()].into(), revoked: false });
        Ok(Response::new(EnrollResponse {
            agent_id: id.to_string(),
            system_id: Uuid::new_v4().to_string(),
            certificate_pem: cert.cert_pem,
            ca_chain_pem: self.m.ca.cert_pem().to_string(),
            not_after_unix: cert.not_after.timestamp(),
            update_public_key: self.m.update_public.clone(),
        }))
    }
}

type ChunkStream = Pin<Box<dyn Stream<Item = Result<UpdateChunk, Status>> + Send>>;

#[async_trait::async_trait]
impl AgentLink for Svc {
    async fn hello(&self, req: Request<HelloRequest>) -> Result<Response<HelloResponse>, Status> {
        let (id, serial) = self.agent(&req)?;
        let hello: AgentHello = serde_json::from_slice(&req.get_ref().hello_json).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut st = self.m.st();
        st.hellos.push((id, hello, serial));
        st.resend_hello = false;
        Ok(Response::new(HelloResponse {
            server_time_unix_ms: now_ms(),
            config_version: st.config.version,
            server_version: "mock".into(),
            contract_version: ilios_core::CONTRACT_VERSION,
        }))
    }

    async fn heartbeat(&self, req: Request<HeartbeatRequest>) -> Result<Response<HeartbeatResponse>, Status> {
        let (id, _) = self.agent(&req)?;
        let h: AgentHealth = serde_json::from_slice(&req.get_ref().health_json).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let mut st = self.m.st();
        st.heartbeats.push((id, h));
        let renew = std::mem::take(&mut st.renew_flag);
        Ok(Response::new(HeartbeatResponse {
            server_time_unix_ms: now_ms(),
            config_version: st.config.version,
            renew_certificate: renew,
            update_available: st.update.is_some(),
            resend_hello: st.resend_hello,
            orders: st.orders.clone(),
        }))
    }

    async fn send_events(&self, req: Request<EventBatch>) -> Result<Response<BatchAck>, Status> {
        self.agent(&req)?;
        if req.metadata().get("grpc-encoding").is_some_and(|v| v == "gzip") {
            self.m.st().gzip_requests += 1;
        }
        let b = req.into_inner();
        let mut st = self.m.st();
        let mut ack = BatchAck { seq: b.seq, ..Default::default() };
        for env in b.events {
            st.received_envelopes += 1;
            let ev: Event = match serde_json::from_slice(&env.event_json) {
                Ok(e) => e,
                Err(e) => {
                    ack.rejected.push(RejectedEvent { id: env.id, reason: e.to_string() });
                    continue;
                }
            };
            if ev.id.to_string() != env.id || st.reject_module.as_deref() == Some(ev.module.as_str()) {
                ack.rejected.push(RejectedEvent { id: env.id, reason: "rejected".into() });
                continue;
            }
            if st.events.contains_key(&ev.id) {
                st.duplicates += 1;
                ack.duplicates += 1;
            } else {
                st.order.push(ev.id);
                st.events.insert(ev.id, ev);
                ack.accepted += 1;
            }
        }
        Ok(Response::new(ack))
    }

    async fn get_config(&self, req: Request<GetConfigRequest>) -> Result<Response<ConfigResponse>, Status> {
        self.agent(&req)?;
        let st = self.m.st();
        Ok(Response::new(ConfigResponse { version: st.config.version, config_json: serde_json::to_vec(&st.config).unwrap() }))
    }

    async fn renew_certificate(&self, req: Request<RenewCertificateRequest>) -> Result<Response<RenewCertificateResponse>, Status> {
        let (id, _) = self.agent(&req)?;
        let mut st = self.m.st();
        let cert = self
            .m
            .ca
            .issue_agent_cert(id, &req.get_ref().csr_pem, st.validity_days)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        st.renewals += 1;
        if let Some(a) = st.agents.get_mut(&id) {
            a.serials.insert(cert.serial_hex.clone());
        }
        Ok(Response::new(RenewCertificateResponse {
            certificate_pem: cert.cert_pem,
            ca_chain_pem: self.m.ca.cert_pem().to_string(),
            not_after_unix: cert.not_after.timestamp(),
        }))
    }

    async fn retire(&self, req: Request<RetireRequest>) -> Result<Response<RetireResponse>, Status> {
        let (id, _) = self.agent(&req)?;
        let successor: Uuid = req.get_ref().replaced_by.parse().map_err(|_| Status::invalid_argument("replaced_by"))?;
        let mut st = self.m.st();
        if !st.agents.contains_key(&successor) {
            return Err(Status::failed_precondition("unknown successor"));
        }
        if let Some(rec) = st.agents.get_mut(&id) {
            rec.revoked = true;
        }
        st.retired.push((id, successor));
        Ok(Response::new(RetireResponse {}))
    }

    async fn check_update(&self, req: Request<UpdateCheckRequest>) -> Result<Response<UpdateCheckResponse>, Status> {
        self.agent(&req)?;
        let st = self.m.st();
        Ok(Response::new(match &st.update {
            None => UpdateCheckResponse::default(),
            Some(a) => UpdateCheckResponse {
                available: true,
                version: a.version.clone(),
                artifact_id: format!("art-{}", a.version),
                size_bytes: a.bytes.len() as u64,
                sha256: a.sha256.clone(),
                signature: String::new(),
                signature_v2: a.signature.clone(),
                file_name: "ilios-agent".into(),
                release_notes: String::new(),
            },
        }))
    }

    type DownloadUpdateStream = ChunkStream;

    async fn download_update(&self, req: Request<UpdateDownloadRequest>) -> Result<Response<Self::DownloadUpdateStream>, Status> {
        self.agent(&req)?;
        if self.m.st().refuse_download {
            return Err(Status::internal("the file is gone"));
        }
        let bytes = self.m.st().update.as_ref().map(|a| a.bytes.clone()).ok_or_else(|| Status::not_found("no update"))?;
        let mut off = req.get_ref().offset as usize;
        let mut chunks = Vec::new();
        while off < bytes.len() {
            let end = (off + ilios_proto::UPDATE_CHUNK_BYTES).min(bytes.len());
            chunks.push(Ok(UpdateChunk { offset: off as u64, data: bytes[off..end].to_vec() }));
            off = end;
        }
        Ok(Response::new(Box::pin(futures::stream::iter(chunks))))
    }
}
