//! Integration tests for `agent.fim` against temp directories.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ilios_collectors::fim::FimCollector;
use ilios_collectors::harness::{self, Running};
use ilios_collectors::util;
use ilios_core::{Event, HealthState, PrivacyPolicy};
use serde_json::json;

const T: Duration = Duration::from_secs(20);

fn canon(p: &Path) -> PathBuf {
    util::canonical_or_same(p)
}

fn settings(root: &Path, susp: &Path, dl: &Path, realtime: bool) -> serde_json::Value {
    json!({
        "paths": [root.to_string_lossy()],
        "suspicious_dirs": [susp.to_string_lossy()],
        "download_dirs": [dl.to_string_lossy()],
        "exclude": ["**/*.ignore"],
        "debounce_ms": 150,
        "realtime": realtime,
        "rescan_interval_secs": if realtime { 3600 } else { 1 }
    })
}

async fn wait_healthy(r: &Running) {
    let deadline = tokio::time::Instant::now() + T;
    while tokio::time::Instant::now() < deadline {
        let h = r.health.snapshot();
        if matches!(h.state, HealthState::Healthy | HealthState::Degraded) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("collector did not become ready");
}

async fn expect(r: &mut Running, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
    let (got, ok) = r.wait_for(T, |e| pred(e)).await;
    assert!(ok, "expected {what}; got {:#?}", got.iter().map(|e| (&e.action, &e.file)).collect::<Vec<_>>());
    got.into_iter().last().unwrap()
}

fn is(e: &Event, action: &str, path: &Path) -> bool {
    e.action == action && e.file.as_ref().is_some_and(|f| Path::new(&f.path) == path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn realtime_create_modify_rename_delete_and_restart() {
    let base = tempfile::tempdir().unwrap();
    let root = canon(base.path()).join("watched");
    let susp = canon(base.path()).join("tmp");
    let dl = canon(base.path()).join("downloads");
    for d in [&root, &susp, &dl] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(root.join("a.conf"), b"one").unwrap();
    std::fs::write(susp.join("existing.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    let state = tempfile::tempdir().unwrap();

    let mut r =
        harness::start(Arc::new(FimCollector), settings(&root, &susp, &dl, true), state.path().to_path_buf(), PrivacyPolicy::default());
    wait_healthy(&r).await;
    assert!(r.drain().is_empty(), "first run must build the baseline silently");

    // create
    let b = root.join("b.conf");
    std::fs::write(&b, b"bee").unwrap();
    let ev = expect(&mut r, "file_create b", |e| is(e, "file_create", &b)).await;
    let f = ev.file.unwrap();
    assert_eq!(f.sha256.as_deref(), Some(util::sha256_hex(b"bee").as_str()));
    assert_eq!(ev.fields["fim.trigger"], "realtime");

    // modify content → integrity violation with old/new hash
    let a = root.join("a.conf");
    std::fs::write(&a, b"two!").unwrap();
    let ev = expect(&mut r, "integrity_violation a", |e| is(e, "integrity_violation", &a)).await;
    let f = ev.file.unwrap();
    assert_eq!(f.old_sha256.as_deref(), Some(util::sha256_hex(b"one").as_str()));
    assert_eq!(f.sha256.as_deref(), Some(util::sha256_hex(b"two!").as_str()));

    // rename
    let c = root.join("c.conf");
    std::fs::rename(&b, &c).unwrap();
    let ev = expect(&mut r, "file_rename b->c", |e| is(e, "file_rename", &c)).await;
    assert_eq!(ev.file.unwrap().old_path.map(PathBuf::from), Some(b.clone()));

    // delete
    std::fs::remove_file(&c).unwrap();
    expect(&mut r, "file_delete c", |e| is(e, "file_delete", &c)).await;

    // excluded files are ignored, executables in suspicious dirs are flagged
    std::fs::write(root.join("x.ignore"), b"x").unwrap();
    std::fs::write(susp.join("notes.txt"), b"plain text").unwrap();
    let dropper = susp.join("dropper");
    std::fs::write(&dropper, b"\x7fELF\x02\x01\x01").unwrap();
    let ev = expect(&mut r, "suspicious executable", |e| is(e, "file_create", &dropper)).await;
    assert_eq!(ev.file.as_ref().unwrap().executable, Some(true));
    assert!(ev.tags.contains(&"suspicious_executable".to_string()));
    assert_eq!(ev.fields["fim.magic"], "elf");

    // download dir: any new file, executables flagged
    let setup = dl.join("setup.exe");
    std::fs::write(&setup, b"MZ\x90\x00rest").unwrap();
    let ev = expect(&mut r, "download", |e| is(e, "file_create", &setup)).await;
    assert!(ev.tags.contains(&"suspicious_download".to_string()));

    let (res, health, rest) = r.stop().await;
    res.unwrap();
    for e in &rest {
        let p = e.file.as_ref().map(|f| f.path.clone()).unwrap_or_default();
        assert!(!p.ends_with(".ignore") && !p.ends_with("notes.txt"), "unexpected event {e:?}");
    }
    assert!(health.events_emitted >= 6);

    // change while stopped → reported at startup from the persisted baseline
    std::fs::write(&a, b"three").unwrap();
    let d = root.join("d.conf");
    std::fs::write(&d, b"new while down").unwrap();
    let mut r =
        harness::start(Arc::new(FimCollector), settings(&root, &susp, &dl, true), state.path().to_path_buf(), PrivacyPolicy::default());
    let ev = expect(&mut r, "startup integrity_violation", |e| is(e, "integrity_violation", &a)).await;
    assert_eq!(ev.fields["fim.trigger"], "startup");
    let (got, _) = r.wait_for(Duration::from_secs(2), |e| is(e, "file_create", &d)).await;
    assert!(got.iter().any(|e| is(e, "file_create", &d)), "{got:#?}");
    let (res, _, _) = r.stop().await;
    res.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rescan_only_mode_detects_changes() {
    let base = tempfile::tempdir().unwrap();
    let root = canon(base.path()).join("w");
    let susp = canon(base.path()).join("s");
    let dl = canon(base.path()).join("d");
    for d in [&root, &susp, &dl] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(root.join("f"), b"1").unwrap();
    let state = tempfile::tempdir().unwrap();
    let mut r =
        harness::start(Arc::new(FimCollector), settings(&root, &susp, &dl, false), state.path().to_path_buf(), PrivacyPolicy::default());
    wait_healthy(&r).await;
    let g = root.join("sub").join("g");
    std::fs::create_dir_all(g.parent().unwrap()).unwrap();
    std::fs::write(&g, b"x").unwrap();
    let ev = expect(&mut r, "rescan create", |e| is(e, "file_create", &g)).await;
    assert_eq!(ev.fields["fim.trigger"], "rescan");
    r.stop().await.0.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_change_and_unreadable_dir() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::tempdir().unwrap();
    let root = canon(base.path()).join("w");
    let susp = canon(base.path()).join("s");
    let dl = canon(base.path()).join("d");
    for d in [&root, &susp, &dl] {
        std::fs::create_dir_all(d).unwrap();
    }
    let f = root.join("script");
    std::fs::write(&f, b"echo hi").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let locked = root.join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::write(locked.join("secret"), b"s").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let can_bypass = std::fs::read_dir(&locked).is_ok(); // running as root

    let state = tempfile::tempdir().unwrap();
    let mut r =
        harness::start(Arc::new(FimCollector), settings(&root, &susp, &dl, true), state.path().to_path_buf(), PrivacyPolicy::default());
    wait_healthy(&r).await;
    let h = r.health.snapshot();
    if can_bypass {
        assert_eq!(h.state, HealthState::Healthy);
    } else {
        assert_eq!(h.state, HealthState::Degraded, "{h:?}");
        assert!(h.detail.contains("unreadable"), "{}", h.detail);
    }

    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ev = expect(&mut r, "permission change", |e| is(e, "file_permission_change", &f)).await;
    let fi = ev.file.as_ref().unwrap();
    assert_eq!(fi.old_mode.as_deref(), Some("0644"));
    assert_eq!(fi.mode.as_deref(), Some("0755"));
    assert!(ev.tags.contains(&"exec_bit_added".to_string()));

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    r.stop().await.0.unwrap();
}
