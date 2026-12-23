//! Test harness: a temporary database per test (`ilios_test_<random>`,
//! dropped afterwards), an in-process server on ephemeral ports and a small
//! session-aware HTTP client.
//!
//! The admin connection URL comes from `ILIOS_TEST_DATABASE_URL` (default
//! `postgres://ilios:ilios_dev_only@127.0.0.1:5432/postgres`). When the
//! database is unreachable the tests print `SKIPPED` and pass; with
//! `ILIOS_TEST_DATABASE_URL` set they fail instead.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use ilios_server::config::HttpTls;
use ilios_server::{App, AppState, Config};
use rand::Rng as _;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Connection;
use tokio_util::sync::CancellationToken;

pub const DEFAULT_ADMIN_URL: &str = "postgres://ilios:ilios_dev_only@127.0.0.1:5432/postgres";
pub const ADMIN_USER: &str = "admin";
pub const ADMIN_PASS: &str = "correct-horse-battery";

pub fn admin_url() -> String {
    std::env::var("ILIOS_TEST_DATABASE_URL").unwrap_or_else(|_| DEFAULT_ADMIN_URL.to_string())
}

fn with_database(url: &str, db: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let base = match base.rsplit_once('/') {
        Some((head, _)) if head.contains("//") && head.len() > "postgres://".len() => head,
        _ => base,
    };
    match query {
        Some(q) => format!("{base}/{db}?{q}"),
        None => format!("{base}/{db}"),
    }
}

/// Without a database the tests are skipped, unless one was named: then its
/// absence is a failure (CI must not report tests that did not run as passed).
fn unavailable(why: &str) -> Option<TestDb> {
    assert!(
        std::env::var_os("ILIOS_TEST_DATABASE_URL").is_none(),
        "ILIOS_TEST_DATABASE_URL is set, but the test database is unusable: {why}"
    );
    eprintln!("SKIPPED: test database {why}; set ILIOS_TEST_DATABASE_URL");
    None
}

/// A database that exists for one test.
pub struct TestDb {
    pub url: String,
    pub name: String,
    admin: String,
}

impl TestDb {
    pub async fn create() -> Option<TestDb> {
        let admin = admin_url();
        let mut conn = match tokio::time::timeout(Duration::from_secs(5), sqlx::PgConnection::connect(&admin)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                return unavailable(&format!("not reachable ({e})"));
            }
            Err(_) => {
                return unavailable("connection timed out");
            }
        };
        let name = format!("ilios_test_{:016x}", rand::rng().random::<u64>());
        if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await {
            return unavailable(&format!("cannot create {name} ({e})"));
        }
        let _ = conn.close().await;
        Some(TestDb { url: with_database(&admin, &name), name, admin })
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let admin = self.admin.clone();
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
            rt.block_on(async {
                if let Ok(mut c) = sqlx::PgConnection::connect(&admin).await {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))).execute(&mut c).await;
                    let _ = c.close().await;
                }
            });
        })
        .join();
    }
}

/// A running server. Fields drop in order: server first, database last.
pub struct TestServer {
    pub cancel: CancellationToken,
    pub handle: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    pub state: AppState,
    pub http: SocketAddr,
    pub grpc: SocketAddr,
    pub base: String,
    pub tls: bool,
    pub dir: tempfile::TempDir,
    pub db: TestDb,
}

pub fn test_config(db_url: &str, data_dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.server.data_dir = data_dir.join("data");
    cfg.server.hostnames = vec!["localhost".into()];
    cfg.server.public_grpc_url = "https://localhost:8444".into();
    cfg.database.url = db_url.to_string();
    cfg.database.max_connections = 8;
    cfg.http.bind = "127.0.0.1:0".into();
    cfg.http.tls = HttpTls::Off;
    cfg.http.static_dir = data_dir.join("no-ui").to_string_lossy().into_owned();
    cfg.grpc.bind = "127.0.0.1:0".into();
    cfg.security.rate_limit_per_minute = 100_000;
    cfg.security.auth_rate_limit_per_minute = 100_000;
    cfg
}

impl TestServer {
    pub async fn start() -> Option<TestServer> {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(f: impl FnOnce(&mut Config)) -> Option<TestServer> {
        ilios_pki::tls::install_default_provider();
        let db = TestDb::create().await?;
        let dir = tempfile::tempdir().ok()?;
        let mut cfg = test_config(&db.url, dir.path());
        f(&mut cfg);
        let app = App::build(cfg).await.map_err(|e| format!("{e:#}")).unwrap();
        let (http, grpc, tls) = (app.http_addr(), app.grpc_addr(), app.http_tls());
        let state = app.state().clone();
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        let handle = tokio::spawn(app.run(async move { c.cancelled().await }));
        let scheme = if tls { "https" } else { "http" };
        Some(TestServer { cancel, handle: Some(handle), state, http, grpc, base: format!("{scheme}://{http}/api/v1"), tls, dir, db })
    }

    /// Stop the server and wait for it.
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(h) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(20), h).await;
        }
    }

    /// Stop the server and start a new one on the same database and data
    /// directory (a service restart; new ports, in-memory state rebuilt).
    pub async fn restart(self) -> TestServer {
        self.halt().await.start().await
    }

    /// Stop the server but keep its database and data directory (to change
    /// them while it is down, then [`Halted::start`]).
    pub async fn halt(self) -> Halted {
        let TestServer { cancel, handle, dir, db, tls, .. } = self;
        cancel.cancel();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(20), h).await;
        }
        Halted { dir, db, tls }
    }

    pub fn client(&self) -> Client {
        Client::new(&self.base)
    }
}

/// A stopped [`TestServer`]: its data directory and database.
pub struct Halted {
    pub dir: tempfile::TempDir,
    pub db: TestDb,
    pub tls: bool,
}

impl Halted {
    pub fn data_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("data")
    }

    /// Start a new server on the same database and data directory.
    pub async fn start(self) -> TestServer {
        let Halted { dir, db, tls } = self;
        let mut cfg = test_config(&db.url, dir.path());
        if tls {
            cfg.http.tls = HttpTls::Internal;
        }
        let app = App::build(cfg).await.map_err(|e| format!("{e:#}")).unwrap();
        let (http, grpc, tls) = (app.http_addr(), app.grpc_addr(), app.http_tls());
        let state = app.state().clone();
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        let handle = tokio::spawn(app.run(async move { c.cancelled().await }));
        let scheme = if tls { "https" } else { "http" };
        TestServer { cancel, handle: Some(handle), state, http, grpc, base: format!("{scheme}://{http}/api/v1"), tls, dir, db }
    }
}

impl TestServer {
    /// Complete `/setup` and return a logged-in admin client.
    pub async fn admin(&self) -> Client {
        let c = self.client();
        let (s, b) = c.post("/setup", json!({ "username": ADMIN_USER, "password": ADMIN_PASS })).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        c.login(ADMIN_USER, ADMIN_PASS).await;
        c
    }

    /// Create a user with `role` (via `admin`) and return a logged-in client.
    pub async fn user(&self, admin: &Client, name: &str, role: &str) -> Client {
        let pw = "Unrelated-Pass-2024".to_string();
        let (s, b) = admin.post("/users", json!({ "username": name, "password": pw, "role": role })).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let c = self.client();
        c.login(name, &pw).await;
        c
    }

    pub fn grpc_ca_pem(&self) -> String {
        self.state.pki.ca_pem().to_string()
    }
}

/// HTTP client keeping the session cookie and CSRF token.
pub struct Client {
    pub http: reqwest::Client,
    pub base: String,
    pub cookie: std::sync::Mutex<Option<String>>,
    pub csrf: std::sync::Mutex<Option<String>>,
    pub bearer: std::sync::Mutex<Option<String>>,
}

impl Client {
    pub fn new(base: &str) -> Client {
        Client::with_http(base, reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap())
    }

    pub fn with_http(base: &str, http: reqwest::Client) -> Client {
        Client { http, base: base.to_string(), cookie: Default::default(), csrf: Default::default(), bearer: Default::default() }
    }

    pub fn set_bearer(&self, t: Option<String>) {
        *self.bearer.lock().unwrap() = t;
    }

    pub fn cookie(&self) -> Option<String> {
        self.cookie.lock().unwrap().clone()
    }

    pub fn csrf(&self) -> Option<String> {
        self.csrf.lock().unwrap().clone()
    }

    pub fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let mut rb = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(c) = self.cookie() {
            rb = rb.header("cookie", format!("ilios_session={c}"));
        }
        if let Some(t) = self.csrf() {
            rb = rb.header("x-csrf-token", t);
        }
        if let Some(b) = self.bearer.lock().unwrap().clone() {
            rb = rb.header("authorization", format!("Bearer {b}"));
        }
        rb
    }

    pub async fn send(&self, rb: reqwest::RequestBuilder) -> (StatusCode, Value, reqwest::header::HeaderMap) {
        let resp = rb.send().await.expect("request failed");
        let status = resp.status();
        let headers = resp.headers().clone();
        for v in headers.get_all("set-cookie") {
            let s = v.to_str().unwrap_or("");
            if let Some(rest) = s.strip_prefix("ilios_session=") {
                let val = rest.split(';').next().unwrap_or("").to_string();
                *self.cookie.lock().unwrap() = if val.is_empty() { None } else { Some(val) };
            }
        }
        let text = resp.text().await.unwrap_or_default();
        let body: Value = serde_json::from_str(&text).unwrap_or(if text.is_empty() { Value::Null } else { Value::String(text) });
        if let Some(t) = body.get("csrf_token").and_then(Value::as_str) {
            *self.csrf.lock().unwrap() = Some(t.to_string());
        }
        (status, body, headers)
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut rb = self.request(method, path);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let (s, v, _) = self.send(rb).await;
        (s, v)
    }

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(body)).await
    }
    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, path, Some(body)).await
    }
    pub async fn patch(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::PATCH, path, Some(body)).await
    }
    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.call(Method::DELETE, path, None).await
    }

    pub async fn login(&self, user: &str, pass: &str) -> Value {
        let (s, b) = self.post("/auth/login", json!({ "username": user, "password": pass })).await;
        assert_eq!(s, StatusCode::OK, "login failed: {b}");
        b
    }
}

/// Current TOTP for a base32 secret.
pub fn totp(secret: &str) -> String {
    ilios_server::auth::mfa::totp_at(secret, chrono::Utc::now().timestamp()).expect("totp")
}

/// Poll `f` until it returns `Some` (max ~10 s).
pub async fn eventually<T, F, Fut>(mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    for _ in 0..100 {
        if let Some(v) = f().await {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition not reached in time");
}

/// Skip helper: `let Some(srv) = server!() else { return };`
#[macro_export]
macro_rules! server {
    () => {
        $crate::common::TestServer::start().await
    };
    ($f:expr) => {
        $crate::common::TestServer::start_with($f).await
    };
}
