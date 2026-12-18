//! Integration tests for `agent.healthcheck` against an in-process HTTP
//! server, local TCP sockets and the test process itself.

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use ilios_collectors::harness;
use ilios_collectors::healthcheck::HealthcheckCollector;
use ilios_core::{EventCategory, PrivacyPolicy};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const T: Duration = Duration::from_secs(20);

/// Minimal HTTP/1.1 server answering every request with the current status.
async fn http_server(status: Arc<AtomicU16>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let status = status.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let code = status.load(Ordering::SeqCst);
                let body = if code == 200 { "{\"status\":\"ok\"}" } else { "{\"status\":\"down\"}" };
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_tcp_process_transitions() {
    let status = Arc::new(AtomicU16::new(200));
    let port = http_server(status.clone()).await;
    // a port with nothing listening
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    let settings = json!({
        "checks": [
            {"name": "api", "type": "http", "url": format!("http://127.0.0.1:{port}/health"), "interval_secs": 1,
             "timeout_ms": 2000, "failure_threshold": 2, "body_regex": "\"status\":\"ok\"", "api": true,
             "headers": {"Authorization": "Bearer not-logged"}},
            {"name": "db-port", "type": "tcp", "host": "127.0.0.1", "port": closed, "interval_secs": 1, "timeout_ms": 1000, "failure_threshold": 1},
            {"name": "web-port", "type": "tcp", "host": "127.0.0.1", "port": port, "interval_secs": 1, "timeout_ms": 1000},
            {"name": "self", "type": "process", "process_name": me, "interval_secs": 1},
            {"name": "ghost", "type": "process", "process_name": "definitely-not-running-ilios", "interval_secs": 1, "failure_threshold": 1}
        ]
    });
    let state = tempfile::tempdir().unwrap();
    let mut r = harness::start(Arc::new(HealthcheckCollector), settings, state.path().into(), PrivacyPolicy::default());

    let mut need: Vec<(&str, &str)> = vec![
        ("api", "health_ok"),
        ("db-port", "health_failed"),
        ("web-port", "health_ok"),
        ("self", "health_ok"),
        ("ghost", "health_failed"),
    ];
    let (got, ok) = r
        .wait_for(T, |e| {
            let n = e.fields.get("check").and_then(|v| v.as_str()).unwrap_or("").to_string();
            need.retain(|(c, a)| !(*c == n && *a == e.action));
            need.is_empty()
        })
        .await;
    assert!(ok, "initial states missing: {:#?}", got.iter().map(|e| (&e.action, &e.fields)).collect::<Vec<_>>());
    let is_api_metric = |e: &ilios_core::Event| {
        e.category == EventCategory::Metric && e.metrics.iter().any(|m| m.name == "app.check.latency_ms" && m.labels["check"] == "api")
    };
    if !got.iter().any(is_api_metric) {
        let (m, ok) = r.wait_for(T, is_api_metric).await;
        assert!(ok, "no latency metric: {m:#?}");
    }

    // API goes down: body/status mismatch → health_failed + api_unavailable after 2 failures
    status.store(503, Ordering::SeqCst);
    let (got, ok) = r.wait_for(T, |e| e.action == "api_unavailable").await;
    assert!(ok, "{got:#?}");
    let failed = got.iter().find(|e| e.action == "health_failed" && e.fields["check"] == "api").expect("health_failed");
    assert_eq!(failed.fields["status_code"], 503);
    assert!(failed.fields["latency_ms"].is_number());
    assert_eq!(failed.fields["target"], format!("http://127.0.0.1:{port}/health"));
    for e in &got {
        assert!(!serde_json::to_string(e).unwrap().contains("not-logged"), "header value leaked");
    }

    // recovery
    status.store(200, Ordering::SeqCst);
    let (got, ok) = r.wait_for(T, |e| e.action == "health_ok" && e.fields["check"] == "api").await;
    assert!(ok, "{got:#?}");
    assert_eq!(got.last().unwrap().fields["recovered"], true);
    r.stop().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_with_invalid_certificate_fails_when_verifying() {
    // a plain TCP server speaking garbage on a TLS URL → TLS error, reported, never a panic
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        }
    });
    let settings = json!({"checks": [{"name": "tls", "type": "http",
        "url": format!("https://127.0.0.1:{port}/"), "interval_secs": 1, "timeout_ms": 2000, "failure_threshold": 1}]});
    let state = tempfile::tempdir().unwrap();
    let mut r = harness::start(Arc::new(HealthcheckCollector), settings, state.path().into(), PrivacyPolicy::default());
    let (got, ok) = r.wait_for(T, |e| e.action == "health_failed").await;
    assert!(ok, "{got:#?}");
    r.stop().await.0.unwrap();
}
