//! HTTP(S) listener for the REST API, WebSocket and the web UI.
//!
//! Layers (outermost first): client IP resolution → security headers →
//! (for `/api/v1`) `Cache-Control: no-store` → per-IP rate limit → generic
//! audit of state-changing calls → body limit → request timeout (except
//! uploads and the WebSocket). There is deliberately no CORS layer: the UI
//! is served from the same origin. The root probes `/health` and
//! `/health/ready` only get the security headers and `no-store`; any other
//! unmatched path below `/api` or `/health` is a 404, never the SPA.

pub mod limits;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::timeout::TimeoutLayer;

use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::clientip::{self, ClientAddr, ClientIp};
use crate::auth::ratelimit::Class;
use crate::auth::{AuditSlot, Audited};
use crate::grpc::{SharedTls, tls_handshake};
use crate::http::limits::{ConnLimits, ConnPermit, RefusalLog};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Content-Security-Policy for the same-origin SPA (+ same-origin WebSocket).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; \
font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

/// Build the complete HTTP application.
pub fn router(state: AppState) -> Router {
    let cfg = &state.config.http;
    let timeout = Duration::from_secs(cfg.request_timeout_secs.max(1));
    let api = Router::new()
        .merge(crate::api::router().layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, timeout)))
        .merge(crate::api::untimed_router(cfg.max_upload_bytes))
        .fallback(crate::api::unknown_route)
        .layer(DefaultBodyLimit::max(cfg.max_body_bytes))
        .layer(middleware::from_fn_with_state(state.clone(), audit_mw))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit_mw))
        .layer(middleware::map_response(no_store));
    let ui = Arc::new(UiDir::resolve(&cfg.static_dir));
    if ui.dir.is_none() {
        tracing::warn!("web UI directory {:?} not found; / serves a placeholder page (the API works)", cfg.static_dir);
    }
    // root probes (Docker HEALTHCHECK, install/upgrade scripts): no session,
    // no rate limit, no audit; never answered by the SPA fallback
    let probes = crate::api::health::probe_router().layer(middleware::map_response(no_store));
    Router::new()
        .nest("/api/v1", api)
        .merge(probes)
        .fallback(move |req: Request| static_handler(ui.clone(), req))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), client_ip_mw))
        .with_state(state)
}

async fn no_store(mut resp: Response) -> Response {
    resp.headers_mut().entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    resp
}

/// Resolve the client IP (trusted proxies only) into a [`ClientIp`] extension.
async fn client_ip_mw(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<ClientAddr>>().map(|c| c.0.0.ip());
    if let Some(peer) = peer {
        let ip = clientip::resolve(peer, req.headers(), &st.trusted_proxies);
        req.extensions_mut().insert(ClientIp(ip));
    }
    next.run(req).await
}

async fn rate_limit_mw(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(ip) = req.extensions().get::<ClientIp>().map(|c| c.0)
        && let Err(secs) = st.rate.check(Class::General, ip)
    {
        return crate::error::ApiError::rate_limited(secs).into_response();
    }
    next.run(req).await
}

async fn security_headers(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    h.insert("permissions-policy", HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"));
    if st.http_tls {
        h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    }
    resp
}

/// Generic audit for state-changing API calls that the handler did not
/// audit itself (validation failures, permission denials, ...).
async fn audit_mw(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let route = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_string());
    let path = req.uri().path().to_string();
    let ip = req.extensions().get::<ClientIp>().map(|c| c.0.to_string());
    let slot = AuditSlot::default();
    req.extensions_mut().insert(slot.clone());
    let resp = next.run(req).await;
    if resp.extensions().get::<Audited>().is_some() {
        return resp;
    }
    let (ctx, audited) = match slot.0.lock() {
        Ok(g) => (g.ctx.clone(), g.audited),
        Err(_) => (None, false),
    };
    let status = resp.status();
    let Some(route) = route else { return resp }; // unknown route: nothing happened
    if audited || (ctx.is_none() && matches!(status.as_u16(), 401 | 429)) {
        return resp;
    }
    let outcome = if status.is_success() || status.is_redirection() {
        Outcome::Success
    } else if matches!(status.as_u16(), 401 | 403) {
        Outcome::Denied
    } else {
        Outcome::Failure
    };
    let action = format!("http.{} {}", method.as_str().to_ascii_lowercase(), route.trim_start_matches("/api/v1"));
    let entry = match &ctx {
        Some(c) => c.audit(action),
        None => AuditEntry::new(action).actor(ActorType::User, None, "anonymous").ip(ip),
    }
    .outcome(outcome)
    .details(json!({ "status": status.as_u16(), "path": path }));
    audit::record_best_effort(&st.db, &entry).await;
    resp
}

// ---------------------------------------------------------------------------
// Static UI
// ---------------------------------------------------------------------------

/// Web UI directory (if it exists).
pub struct UiDir {
    pub dir: Option<PathBuf>,
}

impl UiDir {
    pub fn resolve(configured: &str) -> UiDir {
        if configured.trim().is_empty() {
            return UiDir { dir: None };
        }
        let p = PathBuf::from(configured);
        let dir = (p.join("index.html").is_file()).then_some(p);
        UiDir { dir }
    }
}

const NOT_BUILT: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>ILIOS</title></head><body>\
<h1>ILIOS</h1><p>UI not built. The REST API is available under <code>/api/v1</code>. \
Build the web UI (<code>web/</code>) and point <code>http.static_dir</code> at its <code>dist</code> directory.</p></body></html>";

/// Paths below the API or the probes that no route matched: 404, never the SPA.
fn is_reserved_path(path: &str) -> bool {
    path.starts_with("/api") || path.starts_with("/health")
}

async fn static_handler(ui: Arc<UiDir>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    // unknown API or probe paths are never the SPA: a typo in a health probe
    // must fail instead of receiving index.html with 200
    if is_reserved_path(&path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(dir) = &ui.dir else {
        if path == "/" || path == "/index.html" {
            let mut r = Html(NOT_BUILT).into_response();
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            return r;
        }
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    // a missing asset is a real 404; every other unknown path is an SPA route
    let looks_like_asset = path.starts_with("/assets/");
    let svc = ServeDir::new(dir).append_index_html_on_directories(true);
    let mut resp = if looks_like_asset {
        match svc.oneshot(req).await {
            Ok(r) => r.into_response(),
            Err(e) => match e {},
        }
    } else {
        match svc.fallback(ServeFile::new(dir.join("index.html"))).oneshot(req).await {
            Ok(r) => r.into_response(),
            Err(e) => match e {},
        }
    };
    let cache = if looks_like_asset && resp.status().is_success() { "public, max-age=31536000, immutable" } else { "no-cache" };
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

// ---------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------

/// Plain TCP or TLS connection.
enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

/// An accepted connection with its place in the [`ConnLimits`].
pub struct HttpIo {
    stream: Stream,
    permit: ConnPermit,
}

impl AsyncRead for HttpIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HttpIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().stream {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().stream {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// TCP accept loop with concurrent, bounded TLS handshakes (a slow client
/// cannot block other connections) and connection limits.
pub struct HttpListener {
    rx: mpsc::Receiver<(HttpIo, SocketAddr)>,
}

impl HttpListener {
    /// Start accepting on `listener`; `tls = None` serves plain HTTP.
    pub fn start(listener: TcpListener, tls: Option<SharedTls>, limits: Arc<ConnLimits>, cancel: CancellationToken) -> HttpListener {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut refusals = RefusalLog::default();
            loop {
                let accepted = tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tx.closed() => break,
                    a = listener.accept() => a,
                };
                let (tcp, remote) = match accepted {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!("HTTP accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let permit = match limits.admit(remote.ip()) {
                    Ok(p) => p,
                    Err(why) => {
                        refusals.note("http", remote, why);
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let Some(tls) = &tls else {
                    if tx.send((HttpIo { stream: Stream::Plain(tcp), permit }, remote)).await.is_err() {
                        break;
                    }
                    continue;
                };
                let cfg = match tls.read() {
                    Ok(g) => g.clone(),
                    Err(p) => p.into_inner().clone(),
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Some(s) = tls_handshake("HTTPS", cfg, tcp, remote, &permit).await {
                        let _ = tx.send((HttpIo { stream: Stream::Tls(Box::new(s)), permit }, remote)).await;
                    }
                });
            }
        });
        HttpListener { rx }
    }
}

/// Time for a request head to arrive completely, also between two requests of
/// a kept-alive HTTP/1 connection.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(20);
/// The same for a trusted proxy: it reads the client's request itself, and it
/// keeps idle connections longer (nginx: 60 s). Closing one under it would
/// turn the next request into a 502.
const PROXY_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Serve `app` on `listener` until `cancel` fires, then let running requests
/// finish. HTTP/1.1 and HTTP/2, WebSocket upgrades on both.
pub async fn serve(app: Router, mut listener: HttpListener, cancel: CancellationToken) -> std::io::Result<()> {
    let connections = TaskTracker::new();
    loop {
        let (io, remote) = tokio::select! {
            _ = cancel.cancelled() => break,
            c = listener.rx.recv() => match c {
                Some(c) => c,
                None => break,
            },
        };
        connections.spawn(serve_connection(app.clone(), io, remote, cancel.clone()));
    }
    drop(listener); // connections still waiting to be served are closed
    connections.close();
    connections.wait().await;
    Ok(())
}

async fn serve_connection(app: Router, io: HttpIo, remote: SocketAddr, cancel: CancellationToken) {
    let header_timeout = if io.permit.is_proxy() { PROXY_HEADER_READ_TIMEOUT } else { HEADER_READ_TIMEOUT };
    let seen = Arc::new(AtomicBool::new(false));
    let service = {
        let seen = seen.clone();
        hyper::service::service_fn(move |mut req: axum::http::Request<hyper::body::Incoming>| {
            seen.store(true, Ordering::Relaxed);
            req.extensions_mut().insert(ConnectInfo(ClientAddr(remote)));
            app.clone().oneshot(req.map(axum::body::Body::new))
        })
    };
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new()).header_read_timeout(header_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(60))
        .keep_alive_timeout(Duration::from_secs(20))
        // CONNECT protocol needed for HTTP/2 WebSockets
        .enable_connect_protocol();
    let mut conn = pin!(builder.serve_connection_with_upgrades(TokioIo::new(io), service));
    // hyper's header timeout starts only when the protocol is known: a client
    // that sends nothing, or half an HTTP/2 preface, never gets that far
    let mut first_request = pin!(tokio::time::sleep(header_timeout));
    let (mut waiting, mut stopping) = (true, false);
    loop {
        tokio::select! {
            r = conn.as_mut() => {
                if let Err(e) = r {
                    tracing::debug!(%remote, "HTTP connection ended: {e}");
                }
                break;
            }
            _ = &mut first_request, if waiting => {
                waiting = false;
                if !seen.load(Ordering::Relaxed) {
                    tracing::debug!(%remote, "no request within {} s; closing the connection", header_timeout.as_secs());
                    break;
                }
            }
            _ = cancel.cancelled(), if !stopping => {
                stopping = true;
                conn.as_mut().graceful_shutdown();
            }
        }
    }
}
