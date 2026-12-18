//! Integration tests for `agent.config_drift`.

use std::sync::Arc;
use std::time::Duration;

use ilios_collectors::config_drift::ConfigDriftCollector;
use ilios_collectors::harness;
use ilios_collectors::util;
use ilios_core::PrivacyPolicy;
use serde_json::json;

const T: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn change_drift_redaction_and_accept() {
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path()).join("conf");
    std::fs::create_dir_all(&root).unwrap();
    let f = root.join("app.conf");
    std::fs::write(&f, "listen = 80\npassword = OldPassw0rd!x\n").unwrap();
    let state = tempfile::tempdir().unwrap();
    let settings = |rev: u64| json!({"paths": [root.to_string_lossy()], "revision": rev, "interval_secs": 3600, "debounce_ms": 150});

    let mut r = harness::start(Arc::new(ConfigDriftCollector), settings(0), state.path().into(), PrivacyPolicy::default());
    let (_, ok) = r.wait_for(T, |e| e.fields.get("config.baseline_accepted") == Some(&json!(true))).await;
    assert!(ok, "baseline event missing");

    std::fs::write(&f, "listen = 8080\npassword = NewPassw0rd!y\n").unwrap();
    let (got, ok) = r.wait_for(T, |e| e.action == "config_drift").await;
    assert!(ok, "{got:#?}");
    let change = got.iter().find(|e| e.action == "config_change").expect("config_change");
    let drift = got.last().unwrap();
    for e in [change, drift] {
        let s = serde_json::to_string(e).unwrap();
        assert!(!s.contains("OldPassw0rd") && !s.contains("NewPassw0rd"), "secret leaked: {s}");
        assert_eq!(e.fields["config.added_lines"], 1, "{s}");
        assert_eq!(e.fields["config.removed_lines"], 1, "{s}");
        let diff = e.fields["config.diff"].as_str().unwrap();
        assert!(diff.contains("+listen = 8080") && diff.contains("-listen = 80"), "{diff}");
    }
    assert_eq!(drift.fields["config.drift"], true);

    // a new file in the watched directory is a change + drift as well
    let g = root.join("extra.conf");
    std::fs::write(&g, "x = 1\n").unwrap();
    let (got, ok) = r.wait_for(T, |e| e.action == "config_drift" && e.file.as_ref().is_some_and(|f| f.path.ends_with("extra.conf"))).await;
    assert!(ok, "{got:#?}");
    assert_eq!(got.last().unwrap().fields["config.change_type"], "created");
    r.stop().await.0.unwrap();

    // restart with a bumped revision accepts the current state
    let mut r = harness::start(Arc::new(ConfigDriftCollector), settings(1), state.path().into(), PrivacyPolicy::default());
    let (got, ok) = r.wait_for(T, |e| e.fields.get("config.baseline_accepted") == Some(&json!(true))).await;
    assert!(ok, "{got:#?}");
    assert_eq!(got.last().unwrap().fields["config.files"], 2);
    // a change now drifts from the *new* baseline
    std::fs::write(&g, "x = 2\n").unwrap();
    let (got, ok) = r.wait_for(T, |e| e.action == "config_drift").await;
    assert!(ok, "{got:#?}");
    let d = got.last().unwrap().fields["config.diff"].as_str().unwrap().to_string();
    assert!(d.contains("-x = 1") && d.contains("+x = 2"), "{d}");
    r.stop().await.0.unwrap();
}
