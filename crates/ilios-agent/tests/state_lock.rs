//! One process per state directory, with the real executable.

use std::io::BufRead;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use ilios_agent::rollback::Store;
use ilios_agent::state_lock::{InUse, StateLock};

const AGENT: &str = env!("CARGO_BIN_EXE_ilios-agent");
const HOLD: &str = "ILIOS_TEST_HOLD_LOCK";

fn start(config: &Path, command: &str) -> Output {
    Command::new(AGENT).arg("--config").arg(config).arg(command).output().unwrap()
}

/// The configuration is invalid, so that a start which gets past the lock ends too.
#[test]
fn second_process_is_refused_and_not_counted_as_a_failed_start() {
    for (command, owner) in [("run", "state"), ("helper", "state-helper")] {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("agent.toml");
        std::fs::write(&config, format!("state_dir = '{}'\nprivilege_mode = 'unknown'\n", dir.path().join("state").display())).unwrap();
        let owner = dir.path().join(owner);
        let exe = dir.path().join("agent");
        std::fs::write(&exe, b"previous").unwrap();
        let store = Store::new(&owner);
        store.begin(&exe, ilios_agent::VERSION, "ab").unwrap();
        let marker = files(&owner);

        let lock = StateLock::acquire(&owner, Duration::ZERO).unwrap();
        let out = start(&config, command);
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(text.contains("already using") && text.contains(&owner.display().to_string()), "{text}");
        assert!(text.contains("ilios-agent status") && text.trim().lines().count() == 1, "{text}");
        assert_eq!(files(&owner), marker, "{command}: the refused start was counted");

        // `status` does not need the lock.
        let ok = dir.path().join("ok.toml");
        std::fs::write(&ok, format!("state_dir = '{}'\n", dir.path().join("state").display())).unwrap();
        assert_eq!(start(&ok, "status").status.code(), start_code_without_lock(&ok, lock));

        let out = start(&config, command);
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!text.contains("already using") && !out.status.success(), "{text}");
        assert_ne!(files(&owner), marker, "{command}: a real start is counted");
    }
}

fn start_code_without_lock(config: &Path, lock: StateLock) -> Option<i32> {
    drop(lock);
    start(config, "status").status.code()
}

/// Content of the files below `dir`, without the lock file.
fn files(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            all.extend(files(&p));
        } else if p.file_name().is_some_and(|n| n != "agent.lock") {
            let content = std::fs::read(&p).unwrap();
            all.push((p, content));
        }
    }
    all.sort();
    all
}

#[test]
fn killed_process_leaves_no_lock() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "holder", "--nocapture"])
        .env(HOLD, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let locked = std::io::BufReader::new(child.stdout.take().unwrap()).lines().any(|l| l.unwrap().contains("locked"));
    assert!(locked);
    assert!(StateLock::acquire(dir.path(), Duration::ZERO).unwrap_err().is::<InUse>());
    child.kill().unwrap();
    child.wait().unwrap();
    // Windows closes the handles of a killed process a moment later.
    StateLock::acquire(dir.path(), Duration::from_secs(5)).unwrap();
}

/// Not a test of its own: the process that `killed_process_leaves_no_lock` kills.
#[test]
fn holder() {
    let Some(dir) = std::env::var_os(HOLD) else { return };
    let _lock = StateLock::acquire(Path::new(&dir), Duration::ZERO).unwrap();
    println!("locked");
    std::thread::sleep(Duration::from_secs(60));
}
