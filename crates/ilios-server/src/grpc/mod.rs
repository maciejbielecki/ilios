//! gRPC listener (agent port): a tokio-rustls accept loop with
//! `ilios_pki::tls::server_config(chain, key, agent CA, client_auth_optional =
//! true)` feeding tonic's `serve_with_incoming_shutdown`. The verified peer
//! certificate is exposed to handlers as the [`PeerInfo`] request extension.
//! `Enrollment` works without a client certificate; every `AgentLink` call
//! requires one (see [`link::identify`]).

pub mod enroll;
pub mod link;

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tonic::codec::CompressionEncoding;
use tonic::transport::server::Connected;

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
}

impl Connected for TlsConn {
    type ConnectInfo = PeerInfo;
    fn connect_info(&self) -> PeerInfo {
        self.info.clone()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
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
/// Concurrent handshakes in flight.
pub const MAX_HANDSHAKES: usize = 256;

/// Accept TCP connections, run TLS handshakes concurrently (bounded, with
/// timeout) and yield established connections.
pub fn tls_incoming(
    listener: TcpListener,
    tls: SharedTls,
    cancel: CancellationToken,
) -> tokio_stream::wrappers::ReceiverStream<Result<TlsConn, std::io::Error>> {
    let (tx, rx) = mpsc::channel(64);
    let sem = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    tokio::spawn(async move {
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
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::warn!(%remote, "too many TLS handshakes in progress; dropping connection");
                continue;
            };
            let cfg = match tls.read() {
                Ok(g) => g.clone(),
                Err(p) => p.into_inner().clone(),
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tcp.set_nodelay(true);
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => {
                        let client_cert =
                            stream.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| Arc::new(c.as_ref().to_vec()));
                        let conn = TlsConn { inner: stream, info: PeerInfo { remote, client_cert } };
                        let _ = tx.send(Ok(conn)).await;
                    }
                    Ok(Err(e)) => tracing::debug!(%remote, "TLS handshake failed: {e}"),
                    Err(_) => tracing::debug!(%remote, "TLS handshake timed out"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Serve Enrollment + AgentLink on `listener` until `cancel` fires.
pub async fn serve(state: AppState, listener: TcpListener, tls: SharedTls, cancel: CancellationToken) -> anyhow::Result<()> {
    let max = ilios_proto::MAX_MESSAGE_BYTES;
    let enroll = ilios_proto::EnrollmentServer::new(enroll::EnrollmentService { state: state.clone() })
        .max_decoding_message_size(max)
        .max_encoding_message_size(max)
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let link = ilios_proto::AgentLinkServer::new(link::AgentLinkService { state: state.clone() })
        .max_decoding_message_size(max)
        .max_encoding_message_size(max)
        .accept_compressed(CompressionEncoding::Gzip)
        .send_compressed(CompressionEncoding::Gzip);
    let incoming = tls_incoming(listener, tls, cancel.clone());
    tonic::transport::Server::builder()
        .timeout(Duration::from_secs(120))
        .http2_keepalive_interval(Some(Duration::from_secs(60)))
        .add_service(enroll)
        .add_service(link)
        .serve_with_incoming_shutdown(incoming, cancel.cancelled_owned())
        .await?;
    Ok(())
}
