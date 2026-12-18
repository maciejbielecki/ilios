//! In-process mock HTTP server (axum, ephemeral port) that records every
//! request and answers from a scripted queue.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, Response, StatusCode};
use ilios_core::{OsFamily, Severity};
use ilios_notify::{AddressPolicy, ChannelOptions, Notification, RetryPolicy, Trigger};

#[derive(Debug, Clone)]
pub struct Captured {
    pub method: String,
    /// Path and query exactly as received.
    pub uri: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Captured {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body is JSON")
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).map(|v| v.to_str().expect("ascii header").to_string())
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("utf8 body")
    }
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub delay: Duration,
}

impl Resp {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Resp { status, headers: Vec::new(), body: body.into(), delay: Duration::ZERO }
    }
    pub fn json(status: u16, v: serde_json::Value) -> Self {
        Resp::new(status, v.to_string()).header("content-type", "application/json")
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn delay(mut self, d: Duration) -> Self {
        self.delay = d;
        self
    }
}

pub struct Mock {
    pub addr: SocketAddr,
    pub captured: Arc<Mutex<Vec<Captured>>>,
}

impl Mock {
    /// Start a mock answering from `script` in order; when exhausted, `fallback`.
    pub async fn start(script: Vec<Resp>, fallback: Resp) -> Mock {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(script)));
        let (cap, q) = (captured.clone(), queue.clone());
        let app = Router::new().fallback(move |req: Request| {
            let (cap, q, fallback) = (cap.clone(), q.clone(), fallback.clone());
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, 10 * 1024 * 1024).await.unwrap_or_default().to_vec();
                cap.lock().unwrap().push(Captured {
                    method: parts.method.to_string(),
                    uri: parts.uri.path_and_query().map(|p| p.to_string()).unwrap_or_default(),
                    headers: parts.headers.clone(),
                    body,
                });
                let r = q.lock().unwrap().pop_front().unwrap_or(fallback);
                if !r.delay.is_zero() {
                    tokio::time::sleep(r.delay).await;
                }
                let mut b = Response::builder().status(StatusCode::from_u16(r.status).unwrap());
                for (k, v) in &r.headers {
                    b = b.header(k, v);
                }
                b.body(Body::from(r.body)).unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Mock { addr, captured }
    }

    pub async fn ok_json(v: serde_json::Value) -> Mock {
        Mock::start(vec![], Resp::json(200, v)).await
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<Captured> {
        self.captured.lock().unwrap().clone()
    }

    pub fn single(&self) -> Captured {
        let r = self.requests();
        assert_eq!(r.len(), 1, "expected exactly one request, got {}", r.len());
        r[0].clone()
    }
}

/// Fast options for tests: short timeouts and backoff.
pub fn fast_opts() -> ChannelOptions {
    ChannelOptions {
        timeout: Duration::from_secs(5),
        retry: RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(50),
            max_retry_after: Duration::from_secs(5),
        },
        address_policy: AddressPolicy::default(),
    }
}

/// A notification exercising every escaping path.
pub fn sample() -> Notification {
    let mut n = Notification::new(
        Trigger::IncidentCreated,
        Severity::High,
        "SSH brute force <script>",
        "42 failed logins & <b>bold?</b> *star* _u_ `tick` @everyone [x](http://evil)",
    )
    .with_field("Rule", "ssh-bruteforce")
    .with_field("Source <IP>", "203.0.113.7 & co");
    n.incident_ref = Some("INC-000042".into());
    n.system = Some("Production".into());
    n.host = Some("web-1".into());
    n.os = Some(OsFamily::Linux);
    n.url = Some("https://ilios.example.org/incidents/INC-000042".into());
    n
}

/// A localhost port with nothing listening.
pub async fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}
