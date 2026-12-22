//! Updates with the real executable.

use std::path::{Path, PathBuf};
use std::process::Command;

use ilios_agent::rollback::Store;
use ilios_agent::update::check_binary;

const AGENT: &str = env!("CARGO_BIN_EXE_ilios-agent");

#[test]
fn version_of_the_new_executable_is_checked() {
    check_binary(Path::new(AGENT), ilios_agent::VERSION).unwrap();
    let e = check_binary(Path::new(AGENT), "99.0.0").unwrap_err().to_string();
    assert!(e.contains(ilios_agent::VERSION) && e.contains("99.0.0"), "{e}");
}

fn start(exe: &Path, config: &Path, command: &str) -> Option<i32> {
    Command::new(exe).arg("--config").arg(config).arg(command).output().unwrap().status.code()
}

/// The updated version cannot read its configuration and ends at every start:
/// after three attempts the previous executable is back, for `run` (its own
/// state directory) and `helper` (the helper's directory).
#[test]
fn version_that_fails_at_every_start_undoes_itself() {
    for (command, owner) in [("run", "state"), ("helper", "state-helper")] {
        let dir = tempfile::tempdir().unwrap();
        let exe: PathBuf = dir.path().join(format!("agent{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(AGENT, &exe).unwrap();
        let config = dir.path().join("agent.toml");
        let state = dir.path().join("state");
        std::fs::write(&config, format!("state_dir = '{}'\nprivilege_mode = 'unknown'\n", state.display())).unwrap();
        let store = Store::new(&dir.path().join(owner));
        // The update to this version, seen from the one before it.
        std::fs::write(&exe, b"previous").unwrap();
        store.begin(&exe, ilios_agent::VERSION, "ab").unwrap();
        std::fs::copy(AGENT, &exe).unwrap();

        for _ in 0..3 {
            assert_eq!(start(&exe, &config, command), Some(1), "{command}");
            assert!(store.is_pending());
        }
        assert_eq!(start(&exe, &config, command), Some(ilios_agent::service::EXIT_RESTART), "{command}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"previous");
        assert_eq!(store.refused(), [format!("{}:ab", ilios_agent::VERSION)]);
    }
}
