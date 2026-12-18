//! Integration tests for `agent.secrets`: detection, de-duplication across
//! scans/restarts, and that the secret value never leaves the module.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ilios_collectors::harness;
use ilios_collectors::secrets::SecretsCollector;
use ilios_collectors::util;
use ilios_core::{Event, PrivacyPolicy};
use serde_json::json;

const PASSWORD: &str = "Zq8#vT3!mLp9@Rw2";

fn token() -> String {
    // assembled at runtime so this source file does not itself look like a leaked token
    format!("ghp_{}", "Q9w8E7r6T5y4U3i2O1p0A9s8D7f6G5h4J3k2")
}

fn assert_no_leak(events: &[Event]) {
    let tok = token();
    for e in events {
        let s = serde_json::to_string(e).unwrap();
        assert!(!s.contains(PASSWORD), "password leaked: {s}");
        assert!(!s.contains(&tok), "token leaked: {s}");
        assert!(!s.contains("MIIEowIBAAKCAQEA"), "key material leaked: {s}");
        assert!(e.raw.is_none());
    }
}

fn settings(root: &Path) -> serde_json::Value {
    json!({
        "paths": [root.to_string_lossy()],
        "include": [],
        "exclude": ["**/skip/**"],
        "scan_interval_secs": 3600,
        "watch": true,
        "debounce_ms": 150
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detects_dedups_and_never_leaks() {
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path());
    std::fs::write(root.join("app.env"), format!("# config\nDB_HOST=db\nDB_PASSWORD={PASSWORD}\n")).unwrap();
    std::fs::write(root.join("id_rsa"), "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n").unwrap();
    std::fs::create_dir_all(root.join("skip")).unwrap();
    std::fs::write(root.join("skip").join("x.env"), format!("API_KEY={PASSWORD}")).unwrap();
    std::fs::write(root.join("clean.conf"), "port = 8080\nhost = localhost\n").unwrap();
    let state = tempfile::tempdir().unwrap();

    let mut r = harness::start(Arc::new(SecretsCollector), settings(&root), state.path().into(), PrivacyPolicy::default());
    let (mut pw_seen, mut key_seen) = (false, false);
    let (mut got, ok) = r
        .wait_for(Duration::from_secs(20), |e| {
            pw_seen |= e.fields["secret.type"] == "password_assignment";
            key_seen |= e.fields["secret.type"] == "private_key";
            pw_seen && key_seen
        })
        .await;
    assert!(ok, "{got:#?}");
    // anything else from the first scan (there should be nothing more)
    got.extend(r.wait_for(Duration::from_millis(500), |_| false).await.0);
    let kinds: Vec<String> = got.iter().map(|e| e.fields["secret.type"].as_str().unwrap().to_string()).collect();
    assert!(kinds.contains(&"password_assignment".to_string()), "{kinds:?}");
    assert!(kinds.contains(&"private_key".to_string()), "{kinds:?}");
    assert!(got.iter().all(|e| !e.file.as_ref().unwrap().path.contains("skip")), "excluded dir scanned");
    let pw = got.iter().find(|e| e.fields["secret.type"] == "password_assignment").unwrap();
    assert_eq!(pw.action, "secret_detected");
    assert_eq!(pw.fields["secret.line"], 3);
    assert_eq!(pw.fields["secret.fingerprint"].as_str().unwrap().len(), 16);
    assert_no_leak(&got);

    // a new secret written later is picked up by the watcher
    let tok = token();
    let f = root.join("deploy.yml");
    std::fs::write(&f, format!("github:\n  token: {tok}\n")).unwrap();
    let (more, ok) = r.wait_for(Duration::from_secs(15), |e| e.fields.get("secret.type") == Some(&json!("github_token"))).await;
    assert!(ok, "{more:#?}");
    assert_no_leak(&more);
    // touching the file without changing the secret does not re-report it
    std::fs::write(&f, format!("github:\n  token: {tok}\n# comment\n")).unwrap();
    let (again, _) = r.wait_for(Duration::from_secs(2), |_| true).await;
    assert!(again.is_empty(), "duplicate finding: {again:#?}");
    let (res, _, rest) = r.stop().await;
    res.unwrap();
    assert_no_leak(&rest);

    // restart: the persisted state suppresses already reported findings
    let mut r = harness::start(Arc::new(SecretsCollector), settings(&root), state.path().into(), PrivacyPolicy::default());
    let (again, _) = r.wait_for(Duration::from_secs(3), |_| true).await;
    assert!(again.is_empty(), "re-reported after restart: {again:#?}");
    r.stop().await.0.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn world_readable_env_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path());
    let f = root.join(".env");
    std::fs::write(&f, "APP_MODE=prod\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let state = tempfile::tempdir().unwrap();
    let mut r = harness::start(Arc::new(SecretsCollector), settings(&root), state.path().into(), PrivacyPolicy::default());
    let (got, ok) = r.wait_for(Duration::from_secs(15), |e| e.fields.get("secret.type") == Some(&json!("world_readable_env_file"))).await;
    assert!(ok, "{got:#?}");
    r.stop().await.0.unwrap();
}
