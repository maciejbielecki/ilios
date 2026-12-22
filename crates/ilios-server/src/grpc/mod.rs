//! gRPC listener (agent port): a tokio-rustls accept loop with
//! `ilios_pki::tls::server_config(chain, key, agent CA, client_auth_optional =
//! true)` feeding tonic's `serve_with_incoming_shutdown`. The verified peer
//! certificate is exposed to handlers as the [`PeerInfo`] request extension.
//! `Enrollment` works without a client certificate; every `AgentLink` call
//! requires one (see [`link::identify`]).

pub mod enroll;
pub mod link;

use std::future::Future as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tonic::codec::CompressionEncoding;
use tonic::transport::server::Connected;

use crate::http::limits::{ConnLimits, ConnPermit, RefusalLog};
use crate::state::AppState;

/// Connection facts available to handlers via `request.extensions()`.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub remote: SocketAddr,
    /// DER of the verified client (leaf) certificate, if one was presented.
    pub client_cert: Option<Arc<Vec<u8>>>,
}

/// A TLS connection with its [`PeerInfo`].
pub struct TlsConn {
    inner: TlsStream<TcpStream>,
    info: PeerInfo,
    /// Runs until the client has sent its first bytes: hyper waits for the
    /// HTTP/2 preface without a limit of its own.
    silent: Option<Pin<Box<tokio::time::Sleep>>>,
    _permit: ConnPermit,
}

impl Connected for TlsConn {
    type ConnectInfo = PeerInfo;
    fn connect_info(&self) -> PeerInfo {
        self.info.clone()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if r.is_ready() {
            self.silent = None;
        } else if self.silent.as_mut().is_some_and(|s| s.as_mut().poll(cx).is_ready()) {
            return Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
        }
        r
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Swappable TLS configuration (re-issued server certificate).
pub type SharedTls = Arc<RwLock<Arc<rustls::ServerConfig>>>;

/// TLS handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound of an enrollment request: 256 KiB host information plus a CSR.
/// The caller is not authenticated yet, so nothing larger is even read.
pub const MAX_ENROLL_MESSAGE_BYTES: usize = 512 * 1024;

/// TLS handshake in one of the slots of [`limits`](crate::http::limits); the
/// timeout includes waiting for the slot. `None` = failed (logged at debug).
pub(crate) async fn tls_handshake(
    what: &str,
    cfg: Arc<rustls::ServerConfig>,
    tcp: TcpStream,
    remote: SocketAddr,
    permit: &ConnPermit,
) -> Option<TlsStream<TcpStream>> {
    let handshake = async {
        let _slot = permit.handshake().await;
        tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(s)) => Some(s),
        Ok(Err(e)) => {
            tracing::debug!(%remote, "{what} handshake failed: {e}");
            None
        }
        Err(_) => {
            tracing::debug!(%remote, "{what} handshake timed out");
            None
        }
    }
}

/// Accept TCP connections, run TLS handshakes concurrently (bounded, with
/// timeout) and yield established connections.
pub fn tls_incoming(
    listener: TcpListener,
    tls: SharedTls,
    limits: Arc<ConnLimits>,
    cancel: CancellationToken,
) -> tokio_stream::wrappers::ReceiverStream<Result<TlsConn, std::io::Error>> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut refusals = RefusalLog::default();
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                a = listener.accept() => a,
            };
            let (tcp, remote) = match accepted {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("gRPC accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let permit = match limits.admit(remote.ip()) {
                Ok(p) => p,
                Err(why) => {
                    refusals.note("grpc", remote, why);
                    continue;
                }
            };
            let cfg = match tls.read() {
                Ok(g) => g.clone(),
                Err(p) => p.into_inner().clone(),
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                let Some(stream) = tls_handshake("TLS", cfg, tcp, remote, &permit).await else { return };
                let client_cert = stream.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| Arc::new(c.as_ref().to_vec()));
                let silent = Some(Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)));
                let conn = TlsConn { inner: stream, info: PeerInfo { remote, client_cert }, silent, _permit: permit };
                let _ = tx.send(Ok(conn)).await;
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Serve Enrollment + AgentLink on `listener` until `cancel` fires.
pub async fn serve(state: AppState, listener: TcpListener, tls: SharedTls, cancel: CancellationToken) -> anyhow::Result<()> {
    let max = ilios_proto::MAX_MESSAGE_BYTES;
    let enroll = ilios_proto::EnrollmentServer::new(enroll::EnrollmentService { state: state.clone() })
        .max_decoding_message_size(MAX_ENROLL_MESSAGE_BYTES)
        .max_encoding_message_size(max)
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let link = ilios_proto::AgentLinkServer::new(link::AgentLinkService { state: state.clone() })
        .max_decoding_message_size(max)
        .max_encoding_message_size(max)
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let limits = ConnLimits::new(state.config.grpc.max_connections, state.config.grpc.max_connections_per_client, &state.trusted_proxies);
    let incoming = tls_incoming(listener, tls, limits, cancel.clone());
    tonic::transport::Server::builder()
        .timeout(Duration::from_secs(120))
        .http2_keepalive_interval(Some(Duration::from_secs(60)))
        .add_service(enroll)
        .add_service(link)
        .serve_with_incoming_shutdown(incoming, cancel.cancelled_owned())
        .await?;
    Ok(())
}
