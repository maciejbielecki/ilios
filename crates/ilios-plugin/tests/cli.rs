//! Smoke test of the `ilios-plugin` CLI: keygen → pack → sign → verify →
//! inspect → run.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{fixture_dir, process_event};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ilios-plugin")).args(args).output().expect("run ilios-plugin")
}

fn ok(out: &Output) -> String {
    assert!(out.status.success(), "stdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn cli_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("signer.key");
    let other = tmp.path().join("other.key");
    let pkg = tmp.path().join("plugin.ilpkg");
    let pubkey = tmp.path().join("signer.key.pub");

    let out = ok(&cli(&["keygen", "-o", s(&key)]));
    assert!(out.contains("key id:"));
    assert!(pubkey.is_file());
    // Refuses to overwrite without --force.
    assert!(!cli(&["keygen", "-o", s(&key)]).status.success());
    ok(&cli(&["keygen", "-o", s(&other)]));

    ok(&cli(&["pack", s(&fixture_dir()), "-o", s(&pkg)]));
    // Unsigned: verify fails with exit code 2.
    assert_eq!(cli(&["verify", s(&pkg), "--trusted", s(&pubkey)]).status.code(), Some(2));

    ok(&cli(&["sign", s(&pkg), "--key", s(&key)]));
    let v = ok(&cli(&["verify", s(&pkg), "--trusted", s(&pubkey)]));
    assert!(v.contains("\"verified\""), "{v}");
    let other_pub = tmp.path().join("other.key.pub");
    let v = cli(&["verify", s(&pkg), "--trusted", s(&other_pub)]);
    assert_eq!(v.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&v.stdout).contains("untrusted_signer"));

    let info: serde_json::Value = serde_json::from_str(&ok(&cli(&["inspect", s(&pkg), "--json"]))).unwrap();
    assert_eq!(info["manifest"]["id"], "example.exec_from_dir");
    assert_eq!(info["imports"], serde_json::json!(["ilios.log"]));
    assert!(ok(&cli(&["inspect", s(&pkg)])).contains("example.exec_from_dir"));

    let events = tmp.path().join("events.jsonl");
    let lines = [
        serde_json::to_string(&process_event("/tmp/evil")).unwrap(),
        String::new(),
        serde_json::to_string(&process_event("/usr/bin/ls")).unwrap(),
        "{broken".to_string(),
    ];
    std::fs::write(&events, lines.join("\n")).unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"directories": ["/tmp"], "severity": "critical"}"#).unwrap();

    let run = cli(&["run", s(&pkg), "--events", s(&events), "--settings", s(&settings), "--trusted", s(&pubkey)]);
    let stdout = ok(&run);
    let results: Vec<serde_json::Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(results.len(), 3, "{stdout}");
    assert_eq!(results[0]["output"]["detections"][0]["severity"], "critical");
    assert_eq!(results[1]["output"]["detections"], serde_json::json!([]));
    assert!(results[2]["error"].as_str().unwrap().contains("invalid event"));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("watching 1 directories"), "{stderr}");
    assert!(stderr.contains("\"state\":\"healthy\""), "{stderr}");

    // Without a trusted key the sandbox refuses to run it...
    let refused = cli(&["run", s(&pkg), "--events", s(&events)]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("only verified plugins are executed"));
    // ...unless the loudly named development switch is used.
    let danger = cli(&["run", s(&pkg), "--events", s(&events), "--danger-allow-unsigned"]);
    ok(&danger);
    assert!(String::from_utf8_lossy(&danger.stderr).contains("WARNING"));
}
