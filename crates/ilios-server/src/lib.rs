//! ILIOS central management server.
//!
//! ```ignore
//! ilios_pki::tls::install_default_provider();
//! let app = ilios_server::App::build(config).await?;
//! println!("HTTP on {}, gRPC on {}", app.http_addr(), app.grpc_addr());
//! app.run(async { let _ = tokio::signal::ctrl_c().await; }).await?;
//! ```
//!
//! [`App::build`] validates the configuration, loads the master key,
//! connects to PostgreSQL and applies migrations, loads or creates the PKI and
//! binds both listeners (port 0 allowed; the bound addresses are exposed).
//! [`App::run`] starts the background tasks, the reserved PIPELINE / AI-NOTIFY
//! entry points and both servers, and shuts everything down gracefully when
//! the shutdown future completes.

#![deny(unsafe_code)]

/// `sqlx::AssertSqlSafe(format!(...))` — for SQL whose *structure* is built
/// from compile-time constants or whitelisted identifiers. Values are always
/// bound with `.bind()`, never formatted into the string.
macro_rules! sqlf {
    ($($t:tt)*) => {
        ::sqlx::AssertSqlSafe(format!($($t)*))
    };
}

pub mod agents;
pub mod api;
pub mod audit;
pub mod auth;
pub mod bus;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod fsutil;
pub mod grpc;
pub mod healthcheck;
pub mod host_actions;
pub mod http;
pub mod ingest;
pub mod intake;
pub mod logfile;
pub mod maintenance_windows;
pub mod pki;
pub mod realtime;
pub mod rollouts;
pub mod service;
pub mod settings;
pub mod setup;
pub mod state;
pub mod summary;
pub mod supervisor;
pub mod system_status;

// Reserved entry points of other work packages.
pub mod ai_service;
pub mod notify_service;
pub mod pipeline;
pub mod plugins;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context as _;
use chrono::Utc;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

pub use crate::config::Config;
pub use crate::error::{ApiError, ApiResult};
pub use crate::state::AppState;

use crate::config::{HttpTls, LogFormat, LoggingSection};
use crate::crypto::{MASTER_KEY_ENV, MasterKey, SecretBox};
use crate::grpc::SharedTls;
use crate::ingest::IngestedBatch;

/// Capacity of the ingestion → pipeline channel (batches).
pub const INGEST_CHANNEL_CAPACITY: usize = 1024;
/// Capacity of the domain-event broadcast bus.
pub const BUS_CAPACITY: usize = 4096;
/// Longest time background tasks get to finish their work at shutdown.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(15);

/// Initialise `tracing` from the logging section (`RUST_LOG` wins).
///
/// Lines go to stdout, with ANSI colours only when stdout is a terminal,
/// and, when `logging.file` is set, also to that size-rotated file without
/// colours ([`logfile`]). Fails only when the log file cannot be opened.
pub fn init_logging(cfg: &LoggingSection) -> anyhow::Result<()> {
    use std::io::IsTerminal as _;

    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::{EnvFilter, Layer as _, Registry, fmt};

    type BoxedLayer = Box<dyn tracing_subscriber::Layer<Registry> + Send + Sync>;
    let filter = EnvFilter::try_from_default_env().or_else(|_| EnvFilter::try_new(&cfg.level)).unwrap_or_else(|_| EnvFilter::new("info"));
    let path = cfg.file.trim();
    let file = if path.is_empty() {
        None
    } else {
        Some(logfile::RotatingFile::open(std::path::Path::new(path)).with_context(|| format!("opening logging.file {path}"))?)
    };
    let ansi = std::io::stdout().is_terminal();
    let mut layers: Vec<BoxedLayer> = Vec::new();
    match cfg.format {
        LogFormat::Json => {
            layers.push(fmt::layer().json().with_current_span(false).with_ansi(false).boxed());
            if let Some(f) = file {
                layers.push(fmt::layer().json().with_current_span(false).with_ansi(false).with_writer(f).boxed());
            }
        }
        LogFormat::Text => {
            layers.push(fmt::layer().with_target(true).with_ansi(ansi).boxed());
            if let Some(f) = file {
                layers.push(fmt::layer().with_target(true).with_ansi(false).with_writer(f).boxed());
            }
        }
    }
    if tracing_subscriber::registry().with(layers).with(filter).try_init().is_ok() && !path.is_empty() {
        tracing::info!(file = path, max_bytes = logfile::MAX_BYTES, keep = logfile::KEEP, "logging to file as well as stdout");
    }
    Ok(())
}

/// A built, not yet running server.
pub struct App {
    state: AppState,
    http_listener: TcpListener,
    grpc_listener: TcpListener,
    http_addr: SocketAddr,
    grpc_addr: SocketAddr,
    https: Option<SharedTls>,
    grpc_tls: SharedTls,
    ingest_rx: mpsc::Receiver<Arc<IngestedBatch>>,
    lock: db::instance::InstanceLock,
}

impl App {
    /// Validate `config`, prepare storage, database and PKI, bind listeners.
    /// Fails at once when the database does not answer.
    pub async fn build(config: Config) -> anyhow::Result<App> {
        Self::build_waiting(config, Duration::ZERO).await
    }

    /// Like [`App::build`], but wait up to `db_wait` for a database that does
    /// not answer yet (after a reboot PostgreSQL may start later). Another
    /// server on the same database gets a minute to end.
    pub async fn build_waiting(config: Config, db_wait: Duration) -> anyhow::Result<App> {
        config.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        let http_bind = config.http_bind().map_err(|e| anyhow::anyhow!("{e}"))?;
        let grpc_bind = config.grpc_bind().map_err(|e| anyhow::anyhow!("{e}"))?;
        let trusted_proxies = config.trusted_proxies().map_err(|e| anyhow::anyhow!("{e}"))?;

        fsutil::create_private_dir(&config.server.data_dir)
            .with_context(|| format!("creating data directory {}", config.server.data_dir.display()))?;
        let (master, source) =
            MasterKey::load_or_create(&config.server.data_dir, std::env::var(MASTER_KEY_ENV).ok()).context("loading the master key")?;
        tracing::info!(source = ?source, "master key loaded");
        let secrets = SecretBox::new(&master);
        let audit_key = audit::AuditKey::from_master(&master);
        drop(master);

        let _starting = service::extend_start_timeout();
        db::wait_until_reachable(&config.database, db_wait).await?;
        let db::Pools { api: db, work: db_work } = db::connect_pools(&config).await?;
        let lock = db::instance::acquire(&config.database, db::instance::WAIT).await?;
        db::migrate(&db_work).await?;
        // before anything can append: load the audit key, convert a legacy chain once
        audit::install_key(&db, audit_key).await.context("loading the audit key")?;
        audit::seal_legacy_chain(&db_work, &config.server.data_dir).await.context("checking the audit chain")?;
        // Events are stored without them as well (events_default), so that is no
        // reason to stay down: `maintenance` tries again, `system_status` reports it.
        if let Err(e) = db::ensure_partitions(&db_work).await {
            tracing::error!("not every event partition could be created: {e}");
        }

        let settings = settings::Settings::new(settings::builtin_definitions(&config));
        settings.reload(&db).await.context("loading settings")?;

        let pki = pki::Pki::load_or_create(&db, &secrets, &config.server.data_dir, &config.server.hostnames).await?;
        let grpc_tls: SharedTls = Arc::new(RwLock::new(pki.grpc_tls_config()?));
        let https: Option<SharedTls> = match config.http.tls {
            HttpTls::Off => None,
            HttpTls::Internal => Some(Arc::new(RwLock::new(pki.https_tls_config()?))),
            HttpTls::Files => {
                let chain = std::fs::read_to_string(&config.http.cert_file)
                    .with_context(|| format!("reading http.cert_file {}", config.http.cert_file))?;
                let key = zeroize::Zeroizing::new(
                    std::fs::read_to_string(&config.http.key_file)
                        .with_context(|| format!("reading http.key_file {}", config.http.key_file))?,
                );
                let cfg = ilios_pki::tls::server_config_no_client_auth(&chain, &key)
                    .map_err(|e| anyhow::anyhow!("http.cert_file / http.key_file: {e}"))?;
                Some(Arc::new(RwLock::new(Arc::new(cfg))))
            }
        };

        let http_listener = TcpListener::bind(http_bind).await.with_context(|| format!("binding HTTP listener on {http_bind}"))?;
        let grpc_listener = TcpListener::bind(grpc_bind).await.with_context(|| format!("binding gRPC listener on {grpc_bind}"))?;
        let http_addr = http_listener.local_addr()?;
        let grpc_addr = grpc_listener.local_addr()?;

        let (ingest_tx, ingest_rx) = mpsc::channel(INGEST_CHANNEL_CAPACITY);
        let sec = &config.security;
        let rate = auth::ratelimit::RateLimiter::new(sec.rate_limit_per_minute, sec.auth_rate_limit_per_minute);
        let state = AppState(Arc::new(state::Inner {
            http_tls: https.is_some(),
            config: Arc::new(config),
            db,
            db_work,
            tasks: supervisor::Supervisor::default(),
            secrets,
            bus: bus::Bus::new(BUS_CAPACITY),
            settings,
            pki,
            rate,
            agents: agents::registry::AgentRegistry::default(),
            tickets: realtime::Tickets::default(),
            ingest_tx,
            ext: state::Extensions::default(),
            trusted_proxies,
            started_at: Utc::now(),
        }));
        Ok(App { state, http_listener, grpc_listener, http_addr, grpc_addr, https, grpc_tls, ingest_rx, lock })
    }

    /// Shared state (for tests and embedding).
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// Bound address of the HTTP(S) listener.
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Bound address of the gRPC listener.
    pub fn grpc_addr(&self) -> SocketAddr {
        self.grpc_addr
    }

    /// Whether the HTTP listener speaks TLS.
    pub fn http_tls(&self) -> bool {
        self.https.is_some()
    }

    /// Run until `shutdown` completes, then stop gracefully.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
        let App { state, http_listener, grpc_listener, http_addr, grpc_addr, https, grpc_tls, ingest_rx, lock } = self;
        let lock = Arc::new(lock);
        // an aborted server must not leave workers behind
        let _abort = state.tasks.abort_guard();
        let cancel = CancellationToken::new();
        let _shutdown_watch = {
            let cancel = cancel.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                shutdown.await;
                cancel.cancel();
            }))
        };

        state.settings.register(db::maintenance::setting_definitions());
        state.settings.register(rollouts::setting_definitions());
        state.settings.register(host_actions::setting_definitions());
        {
            let (st, lock) = (state.clone(), lock.clone());
            state.tasks.spawn("database.lock", move || db::instance::keep(st.clone(), lock.clone()));
        }
        // the certificate for listeners other than HTTP, which may be plain
        let server_tls = match &https {
            Some(t) => t.clone(),
            None => Arc::new(RwLock::new(state.pki.https_tls_config()?)),
        };
        // reserved entry points of other work packages
        pipeline::start(state.clone(), ingest_rx).await.context("starting the pipeline")?;
        ai_service::start(state.clone()).await.context("starting the AI service")?;
        notify_service::start(state.clone()).await.context("starting the notification service")?;
        plugins::start(state.clone()).await.context("starting the plugin host")?;

        {
            let st = state.clone();
            state.tasks.spawn("agents.liveness", move || agents::liveness_loop(st.clone()));
            let st = state.clone();
            state.tasks.spawn("maintenance.windows", move || maintenance_windows::run(st.clone()));
            let st = state.clone();
            state.tasks.spawn("audit.watch", move || auth::alerts::watch(st.clone()));
        }
        {
            let st = state.clone();
            let grpc_tls = grpc_tls.clone();
            // files are not re-issued by ILIOS
            let internal = (!matches!(state.config.http.tls, HttpTls::Files)).then(|| server_tls.clone());
            let on_cert_change = move || {
                match st.pki.grpc_tls_config() {
                    Ok(c) => {
                        if let Ok(mut g) = grpc_tls.write() {
                            *g = c;
                        }
                    }
                    Err(e) => tracing::error!("rebuilding gRPC TLS config: {e:#}"),
                }
                if let Some(h) = &internal {
                    match st.pki.https_tls_config() {
                        Ok(c) => {
                            if let Ok(mut g) = h.write() {
                                *g = c;
                            }
                        }
                        Err(e) => tracing::error!("rebuilding HTTPS TLS config: {e:#}"),
                    }
                }
                tracing::info!("server certificate re-issued; new connections use it");
            };
            let (st, on_cert_change) = (state.clone(), Arc::new(on_cert_change));
            state.tasks.spawn("maintenance", move || {
                let on_cert_change = on_cert_change.clone();
                db::maintenance::run(st.clone(), move || on_cert_change())
            });
        }
        {
            let st = state.clone();
            state.tasks.spawn("retention", move || db::maintenance::retention_loop(st.clone()));
            let st = state.clone();
            state.tasks.spawn("search.indexes", move || db::search_index::run(st.clone()));
        }
        intake::start(&state, server_tls);
        system_status::start(&state);
        {
            let st = state.clone();
            state.tasks.spawn("summary", move || summary::run(st.clone()));
            let st = state.clone();
            state.tasks.spawn("agents.rollouts", move || rollouts::run(st.clone()));
        }

        let app = http::router(state.clone());
        let (h, proxies) = (&state.config.http, &state.trusted_proxies);
        let limits = http::limits::ConnLimits::new(h.max_connections, h.max_connections_per_client, proxies);
        let listener = http::HttpListener::start(http_listener, https.clone(), limits, cancel.clone());
        let scheme = if https.is_some() { "https" } else { "http" };
        tracing::info!("HTTP API and UI listening on {scheme}://{http_addr}");
        tracing::info!("agent gRPC listening on {grpc_addr} (TLS, agent CA {})", state.pki.ca_fingerprint());

        let http_task = {
            let cancel = cancel.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                let r = http::serve(app, listener, cancel.clone()).await;
                cancel.cancel();
                r.map_err(anyhow::Error::from)
            }))
        };
        let grpc_task = {
            let cancel = cancel.clone();
            let st = state.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                let r = grpc::serve(st, grpc_listener, grpc_tls, cancel.clone()).await;
                cancel.cancel();
                r
            }))
        };
        service::notify_ready();

        let mut result = Ok(());
        tokio::select! {
            _ = cancel.cancelled() => {}
            reason = state.tasks.failed() => {
                result = Err(anyhow::anyhow!("{reason}"));
                cancel.cancel();
            }
        }
        service::notify_stopping();
        tracing::info!("shutting down");
        for (name, t) in [("HTTP", http_task), ("gRPC", grpc_task)] {
            match tokio::time::timeout(Duration::from_secs(15), t).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => {
                    tracing::error!("{name} server failed: {e:#}");
                    result = Err(e.context(format!("{name} server")));
                }
                Ok(Err(e)) => result = Err(anyhow::anyhow!("{name} server task panicked: {e}")),
                Err(_) => tracing::warn!("{name} server did not stop within 15 s"),
            }
        }
        // nothing is ingested any more: evaluate and send what is waiting, but
        // not for long. What stays behind is in the database.
        state.tasks.shutdown(SHUTDOWN_DRAIN).await;
        state.db.close().await;
        state.db_work.close().await;
        lock.release().await;
        tracing::info!("stopped");
        result
    }
}
