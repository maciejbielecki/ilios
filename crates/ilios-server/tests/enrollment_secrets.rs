//! Enrollment-token creation: the generated commands match what the agent
//! packages install, and the secret bundle reaches neither the audit log
//! nor the server log.
//!
//! A test binary of its own: it installs a process-wide `tracing`
//! subscriber to capture the server log. (A thread-scoped subscriber is not
//! reliable next to parallel tests: with a single scoped dispatcher,
//! tracing-core caches callsite interest from whichever thread hits a
//! callsite first.)

#[path = "integration/common.rs"]
mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use reqwest::StatusCode;
use serde_json::json;

/// In-memory log sink.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn enrollment_commands_match_the_packages_and_the_bundle_stays_secret() {
    let logs = LogBuf::default();
    let sink = logs.clone();
    let sub = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_ansi(false).with_writer(move || sink.clone()).finish();
    tracing::subscriber::set_global_default(sub).expect("the only subscriber of this test binary");
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, sys) = admin.post("/systems", json!({ "name": "prod" })).await;
    let (s, t) = admin.post("/enrollment-tokens", json!({ "system_id": sys["id"], "name": "web-01" })).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let bundle = t["bundle"].as_str().unwrap().to_string();
    let token = ilios_pki::EnrollmentBundle::decode(&bundle).unwrap().token;

    // Windows: MSI / install-agent.ps1 put the binary in %ProgramFiles%\ILIOS
    let win: Vec<&str> = t["install"]["windows"].as_str().unwrap().lines().collect();
    let enroll = format!("'{bundle}' | & \"$env:ProgramFiles\\ILIOS\\ilios-agent.exe\" enroll --bundle-stdin");
    assert!(win.contains(&enroll.as_str()), "{win:?}");
    assert!(win.contains(&"icacls \"$env:ProgramData\\ILIOS\\agent\\state\\*\" /reset /T /C /Q"), "{win:?}");
    assert!(win.contains(&"& \"$env:ProgramFiles\\ILIOS\\ilios-agent.exe\" service start"), "{win:?}");
    // docs/install/INSTALL.md §9.2: between the elevated enroll and the reset of the files, the state folder
    // itself gets its ACL (no inheritance; SYSTEM and Administrators full, the service account modify)
    let acl = "icacls \"$env:ProgramData\\ILIOS\\agent\\state\" /inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \
               /grant:r \"*S-1-5-32-544:(OI)(CI)F\" /grant:r \"NT SERVICE\\ilios-agent:(OI)(CI)M\"";
    let at = |needle: &str| win.iter().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("{needle} in {win:?}"));
    assert_eq!(win[at("/inheritance:r")], acl);
    assert!(
        at("enroll --bundle-stdin") < at("/inheritance:r") && at("/inheritance:r") < at("/reset") && at("/reset") < at("service start")
    );
    let commands = win.iter().filter(|l| !l.starts_with('#')).count();
    assert!(win.iter().any(|l| l.starts_with('#') && l.contains("the four lines below")) && commands == 4, "{win:?}");
    assert!(win.iter().all(|l| !l.contains("ILIOS\\Agent\\")), "old install path: {win:?}");
    // The block says what to run on a host without the agent (found on the first real install:
    // the three commands fail there with "ilios-agent.exe is not recognized").
    let install = format!("#   .\\install\\install-agent.ps1 -Bundle '{bundle}'");
    assert!(win.contains(&install.as_str()), "{win:?}");
    assert!(win.iter().take_while(|l| l.starts_with('#')).count() >= 3, "{win:?}");
    // Linux: packages and install-agent.sh enroll as the ilios-agent user
    let linux: Vec<&str> = t["install"]["linux"].as_str().unwrap().lines().collect();
    let enroll = format!("printf '%s\\n' '{bundle}' | sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin");
    assert_eq!(linux, vec![enroll.as_str(), "sudo systemctl enable --now ilios-agent-helper ilios-agent"]);

    // the creation is audited, without the secret; only a hash is stored
    let rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(a)::text FROM audit_log a").fetch_all(&srv.state.db).await.unwrap();
    assert!(rows.iter().any(|r| r.contains("enrollment_token.create")), "{rows:?}");
    for r in &rows {
        assert!(!r.contains(&bundle) && !r.contains(&token), "secret in the audit log: {r}");
    }
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(t)::text FROM enrollment_tokens t").fetch_all(&srv.state.db).await.unwrap();
    assert!(stored.iter().all(|r| !r.contains(&token)), "only the hash is stored");
    srv.stop().await;

    let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(text.contains("HTTP API and UI listening"), "the log capture works: {text}");
    assert!(!text.contains(&bundle) && !text.contains(&token), "secret in the server log");
}
