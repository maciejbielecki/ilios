//! Integration tests for `agent.logfile`: tailing, rotation, multiline,
//! offsets across restarts and rate limiting.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ilios_collectors::harness;
use ilios_collectors::logfile::LogfileCollector;
use ilios_collectors::util;
use ilios_core::{EventCategory, PrivacyPolicy};
use serde_json::json;

const T: Duration = Duration::from_secs(20);

fn append(p: &Path, s: &str) {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
    f.write_all(s.as_bytes()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tail_rotate_multiline_and_resume() {
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path());
    let log = root.join("app.log");
    append(&log, "2026-12-17 10:00:00 INFO existing line before start\n");
    let state = tempfile::tempdir().unwrap();
    let settings = json!({
        "poll_interval_ms": 100,
        "glob_refresh_secs": 1,
        "sources": [{
            "name": "app",
            "paths": [format!("{}/*.log", util::normalize_for_match(&root))],
            "parser": "level_message",
            "multiline": {"start_pattern": r"^\d{4}-\d{2}-\d{2}", "timeout_ms": 300},
            "start_at": "end"
        }]
    });
    let mut r = harness::start(Arc::new(LogfileCollector), settings.clone(), state.path().into(), PrivacyPolicy::default());
    tokio::time::sleep(Duration::from_millis(400)).await; // let the first poll position at EOF

    append(&log, "2026-12-17 10:00:01 ERROR payment failed\njava.lang.IllegalStateException: x\n\tat a.b.C(C.java:10)\n");
    append(&log, "2026-12-17 10:00:02 INFO recovered\n");
    let (got, ok) = r.wait_for(T, |e| e.message.starts_with("recovered")).await;
    assert!(ok, "{got:#?}");
    assert!(got.iter().all(|e| !e.message.contains("existing line")), "start_at=end violated");
    let err = got.iter().find(|e| e.action == "app_error").expect("app_error");
    assert_eq!(err.category, EventCategory::Application);
    assert!(err.message.contains("IllegalStateException") && err.message.contains("C.java:10"), "{}", err.message);
    assert_eq!(err.fields["log.level"], "error");

    // rotation by rename + new file
    append(&log, "2026-12-17 10:00:03 WARN last line of old file\n");
    std::fs::rename(&log, root.join("app.log.1")).unwrap();
    append(&log, "2026-12-17 10:00:04 INFO first line of new file\n");
    let (got, ok) = r.wait_for(T, |e| e.message.starts_with("first line of new file")).await;
    assert!(ok, "{got:#?}");
    assert!(got.iter().any(|e| e.message.starts_with("last line of old file")), "{got:#?}");
    let (res, _, _) = r.stop().await;
    res.unwrap();

    // written while stopped → read after restart from the persisted offset, no duplicates
    append(&log, "2026-12-17 10:00:05 INFO while stopped\n");
    let mut r = harness::start(Arc::new(LogfileCollector), settings, state.path().into(), PrivacyPolicy::default());
    let (got, ok) = r.wait_for(T, |e| e.message.starts_with("while stopped")).await;
    assert!(ok, "{got:#?}");
    assert!(!got.iter().any(|e| e.message.starts_with("first line of new file")), "duplicate after restart: {got:#?}");
    r.stop().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limit_summary_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path());
    let log = root.join("access.log");
    std::fs::write(&log, "").unwrap();
    let state = tempfile::tempdir().unwrap();
    let settings = json!({
        "poll_interval_ms": 100,
        "rate_limit_summary_secs": 1,
        "sources": [{
            "name": "nginx",
            "paths": [util::path_key(&log)],
            "parser": "nginx_access",
            "rate_limit_per_sec": 1,
            "burst": 5,
            "start_at": "beginning"
        }]
    });
    let mut r = harness::start(Arc::new(LogfileCollector), settings, state.path().into(), PrivacyPolicy::default());
    let mut lines = String::new();
    for i in 0..50 {
        lines.push_str(&format!("203.0.113.{} - - [17/Dec/2026:10:00:00 +0000] \"GET /p{i} HTTP/1.1\" 500 1 \"-\" \"ua\"\n", i % 250));
    }
    append(&log, &lines);
    let (got, ok) = r.wait_for(T, |e| e.fields.get("log.rate_limit_state") == Some(&json!("summary"))).await;
    assert!(ok, "{got:#?}");
    let records: Vec<_> = got.iter().filter(|e| e.action == "app_error").collect();
    assert!(records.len() <= 7, "rate limit not applied: {}", records.len());
    assert_eq!(records[0].fields["status"], 500);
    assert_eq!(records[0].network.as_ref().unwrap().src_ip.as_deref(), Some("203.0.113.0"));
    assert!(got.iter().any(|e| e.fields.get("log.rate_limit_state") == Some(&json!("started"))));
    let summary = got.last().unwrap();
    assert_eq!(summary.action, "log_rate_limited");
    assert!(summary.fields["log.suppressed"].as_u64().unwrap() > 0);
    r.stop().await.0.unwrap();
}
