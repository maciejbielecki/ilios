//! What a server-side settings change must not be able to read from a host.
use ilios_collectors::{config_drift::ConfigDriftCollector, harness, logfile::LogfileCollector, util};
use ilios_core::PrivacyPolicy;
use serde_json::json;
use std::{sync::Arc, time::Duration};
const T: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_never_reports_secret_files() {
    let dir = tempfile::tempdir().unwrap();
    let d = util::canonical_or_same(dir.path());
    let benign = d.join("hosts");
    std::fs::write(&benign, "127.0.0.1 localhost\n").unwrap();
    // fake stand-ins: a shadow file, a pgpass file, a base64 master key, a PEM key
    let shadow = d.join("shadow");
    std::fs::write(&shadow, "root:$6$FAKESALT$FAKEHASHFAKEHASHFAKEHASH:19000:0:99999:7:::\n").unwrap();
    let pgpass = d.join(".pgpass");
    std::fs::write(&pgpass, "127.0.0.1:5432:ilios:ilios:FakePgPass123\n").unwrap();
    let master = d.join("master.key");
    std::fs::write(&master, "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0U=\n").unwrap();
    let pem = d.join("agent.key");
    std::fs::write(&pem, "-----BEGIN PRIVATE KEY-----\nRkFLRVBFTUJPRFk\n-----END PRIVATE KEY-----\n").unwrap();
    let state = tempfile::tempdir().unwrap();
    let cfg = |p: Vec<&std::path::Path>| json!({"paths": p, "interval_secs": 3600, "max_diff_bytes": 1000000});

    let mut r = harness::start(Arc::new(ConfigDriftCollector), cfg(vec![&benign]), state.path().into(), PrivacyPolicy::default());
    assert!(r.wait_for(T, |e| e.fields.contains_key("config.baseline_accepted")).await.1);
    r.stop().await.0.unwrap();
    // operator edits the module settings; nothing on the host changed
    let mut r = harness::start(
        Arc::new(ConfigDriftCollector),
        cfg(vec![&benign, &shadow, &pgpass, &master, &pem]),
        state.path().into(),
        PrivacyPolicy::default(),
    );
    // adding the paths reports nothing; a later change does, without the content
    let (got, _) = r.wait_for(Duration::from_secs(3), |_| false).await;
    assert!(got.is_empty(), "{got:?}");
    for (p, line) in [(&shadow, "x:$6$NEWSALT$NEWHASH:1:0:9:7:::"), (&pgpass, "h:1:d:u:NewPgPass"), (&master, "TkVXS0VZ"), (&pem, "NEWPEM")]
    {
        let old = std::fs::read_to_string(p).unwrap();
        std::fs::write(p, format!("{old}{line}\n")).unwrap();
    }
    std::fs::write(&benign, "127.0.0.1 localhost\n10.0.0.1 db\n").unwrap();
    let mut n = 0;
    let (got, ok) = r
        .wait_for(T, |e| {
            if e.action == "config_drift" {
                n += 1;
            }
            n == 5
        })
        .await;
    assert!(ok, "{got:?}");
    let s = serde_json::to_string(&got).unwrap();
    for needle in ["FAKEHASH", "FakePgPass123", "RkFLR", "NEWSALT", "NewPgPass", "TkVXS0VZ", "NEWPEM"] {
        assert!(!s.contains(needle), "{needle} left the host");
    }
    assert!(s.contains("+10.0.0.1 db"), "ordinary files keep their diff");
    assert_eq!(got.iter().filter(|e| e.action == "config_drift" && e.fields.contains_key("config.content_withheld")).count(), 4);
    r.stop().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logfile_refuses_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let pem = util::canonical_or_same(dir.path()).join("agent.key");
    std::fs::write(&pem, "-----BEGIN PRIVATE KEY-----\nRkFLRVBFTUJPRFk\n-----END PRIVATE KEY-----\n").unwrap();
    let state = tempfile::tempdir().unwrap();
    let cfg = json!({"sources": [{"name": "x", "paths": [pem], "start_at": "beginning"}]});
    let mut r = harness::start(Arc::new(LogfileCollector), cfg, state.path().into(), PrivacyPolicy::default());
    let (_, ok) = r.wait_for(Duration::from_secs(3), |e| e.message.contains("RkFLRVBFTUJPRFk")).await;
    assert!(!ok, "a private key was read as a log");
    r.stop().await.0.unwrap();
}
