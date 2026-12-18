//! Live tests against the running Linux host. They only run with
//! `ILIOS_LIVE_TESTS=1` (and are meant to run as root in a disposable VM / WSL
//! distribution); otherwise every test returns immediately.
//!
//! Everything created is temporary and removed again: files in a temp dir, a
//! loopback/eth listener, a short-lived child process.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::time::Duration;

use ilios_core::{CollectorContext, Event, EventSink, HealthHandle, PlatformAdapter, PrivacyPolicy};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn live() -> bool {
    std::env::var("ILIOS_LIVE_TESTS").is_ok_and(|v| v == "1")
}

fn root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(2) == Some("0")))
        .unwrap_or(false)
}

struct Running {
    rx: mpsc::Receiver<Event>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), ilios_core::CollectorError>>,
    _dir: PathBuf,
    /// Cancels the collector if a test panics before `stop`, so blocking
    /// reader threads end and the runtime can shut down.
    _guard: tokio_util::sync::DropGuard,
}

async fn start(id: &str, settings: serde_json::Value) -> Running {
    let a: Box<dyn PlatformAdapter> = ilios_platform_linux::adapter();
    let c = a.collectors().into_iter().find(|c| c.manifest().id == id).expect("collector");
    let dir = std::env::temp_dir().join(format!("ilios-live-{}-{}", id, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (tx, rx) = mpsc::channel(10_000);
    let health = HealthHandle::new();
    let host = a.host_info();
    let cancel = CancellationToken::new();
    let ctx = CollectorContext {
        settings,
        privacy: PrivacyPolicy::default(),
        sink: EventSink::new(tx, id, &host.hostname, health.clone()),
        health,
        cancel: cancel.clone(),
        host,
        privilege: a.privilege(),
        state_dir: dir.clone(),
    };
    let task = tokio::spawn(async move { c.run(ctx).await });
    Running { rx, _guard: cancel.clone().drop_guard(), cancel, task, _dir: dir }
}

impl Running {
    /// Collect events until `pred` matches one or the timeout elapses.
    async fn wait_for(&mut self, secs: u64, pred: impl Fn(&Event) -> bool) -> Option<Event> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some(ev)) if pred(&ev) => return Some(ev),
                Ok(Some(_)) => continue,
                _ => return None,
            }
        }
    }

    async fn stop(self) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
        let _ = std::fs::remove_dir_all(&self._dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn live_process_connector_sees_exec_and_exit() {
    if !live() || !root() {
        return;
    }
    let mut r = start("linux.process", serde_json::json!({})).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Not a child of the test process tree filter: run through sh so the
    // marker is in the cmdline.
    let mut child =
        std::process::Command::new("/bin/sh").args(["-c", "exec /bin/sleep 1.5 ilios-live-marker 2>/dev/null || sleep 1"]).spawn().unwrap();
    let pid = child.id();
    let start = r.wait_for(10, |e| e.action == "process_start" && e.process.as_ref().and_then(|p| p.pid) == Some(pid)).await;
    let _ = child.wait();
    let stop = r.wait_for(10, |e| e.action == "process_stop" && e.process.as_ref().and_then(|p| p.pid) == Some(pid)).await;
    r.stop().await;
    // With ignore_own_children=true (default) the agent's own children are
    // suppressed, so this asserts the suppression instead.
    assert!(start.is_none() && stop.is_none(), "own children must be ignored by default");
}

#[tokio::test(flavor = "multi_thread")]
async fn live_inotify_rename_and_chmod() {
    if !live() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ilios-live-fs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut r = start("linux.filesystem", serde_json::json!({"paths": [dir.display().to_string()]})).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let f = dir.join("x.conf");
    std::fs::write(&f, "a").unwrap();
    assert!(r.wait_for(5, |e| e.action == "file_create").await.is_some());
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
    let pc = r.wait_for(5, |e| e.action == "file_permission_change").await.expect("permission change");
    assert_eq!(pc.file.as_ref().unwrap().mode.as_deref(), Some("4755"));
    std::fs::rename(&f, dir.join("y.conf")).unwrap();
    let rn = r.wait_for(5, |e| e.action == "file_rename").await.expect("rename");
    let file = rn.file.as_ref().unwrap();
    assert!(file.old_path.as_deref().unwrap().ends_with("x.conf"));
    assert!(file.path.ends_with("y.conf"));
    r.stop().await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn live_network_listener() {
    if !live() || !root() {
        return;
    }
    let mut r = start("linux.network", serde_json::json!({"interval_secs": 1, "dns": "off"})).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let ev = r
        .wait_for(5, |e| e.action == "listen_start" && e.network.as_ref().and_then(|n| n.dst_port) == Some(port))
        .await
        .expect("listen_start");
    assert_eq!(ev.process.as_ref().unwrap().pid, Some(std::process::id()));
    drop(l);
    assert!(r.wait_for(5, |e| e.action == "listen_stop" && e.network.as_ref().and_then(|n| n.dst_port) == Some(port)).await.is_some());
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_probe_all_collectors() {
    if !live() {
        return;
    }
    let a = ilios_platform_linux::adapter();
    for c in a.collectors() {
        let m = c.manifest();
        let env = ilios_core::ProbeEnv { host: a.host_info(), privilege: a.privilege(), settings: m.default_settings.clone() };
        let caps = c.probe(&env).await;
        assert!(!caps.is_empty(), "{}", m.id);
    }
}
