//! The reason a Windows service of the agent failed, left for the installer.
//!
//! Windows passes on an exit code at most, and before the configuration is
//! read there is no log either. Each service writes its last failure to a file
//! in its log folder; `installer-start` shows it to the person installing.
//!
//! The helper, LocalSystem, has a log folder of its own that only
//! administrators can change: in one that the agent account can write to, that
//! account could plant links for LocalSystem to follow.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 2048;

/// The default log folder: the installer always uses the default location, and
/// the configuration may be the very thing that cannot be read.
fn dir(service: &str) -> PathBuf {
    if service == super::HELPER_SERVICE {
        return helper_log_dir(&crate::config::AgentConfig::default().helper_dir());
    }
    let config = crate::config::default_config_path();
    config.parent().unwrap_or(&config).join("logs")
}

/// Where the helper logs.
pub fn helper_log_dir(helper_dir: &Path) -> PathBuf {
    helper_dir.join("logs")
}

fn file(dir: &Path, service: &str) -> PathBuf {
    dir.join(format!("{service}.startup-error.txt"))
}

pub fn clear(service: &str) {
    let _ = std::fs::remove_file(file(&dir(service), service));
}

pub fn record(service: &str, reason: &str) {
    let dir = dir(service);
    if service == super::HELPER_SERVICE {
        let helper_dir = dir.parent().unwrap_or(&dir);
        if crate::trust::prepare(helper_dir).and_then(|()| crate::trust::prepare(&dir)).is_err() {
            return; // installer-start names the folder that cannot be trusted
        }
    }
    record_in(&dir, service, reason);
}

pub fn read(service: &str) -> Option<String> {
    read_in(&dir(service), service)
}

/// Best effort. Replaces the file and never writes through a link.
fn record_in(dir: &Path, service: &str, reason: &str) {
    let p = file(dir, service);
    let _ = std::fs::remove_file(&p);
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(&p) {
        let _ = f.write_all(reason.as_bytes());
    }
}

/// `None` for a link as well: the reader is LocalSystem, the agent account can
/// write to the folder of the main service, and what is returned ends up in a
/// file every user can read.
fn read_in(dir: &Path, service: &str) -> Option<String> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut o, FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let f = o.open(file(dir, service)).ok()?;
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut raw = Vec::new();
    f.take(MAX_BYTES).read_to_end(&mut raw).ok()?;
    let text: String = String::from_utf8_lossy(&raw).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = text.trim();
    (!text.is_empty()).then(|| format!("{service}: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_does_not_share_the_agent_accounts_folder() {
        let (main, helper) = (dir(crate::service::MAIN_SERVICE), dir(crate::service::HELPER_SERVICE));
        let trusted = crate::config::AgentConfig::default().helper_dir();
        assert!(helper.starts_with(&trusted) && !main.starts_with(&trusted));
        assert!(!helper.starts_with(&main));
    }

    #[test]
    fn last_reason_is_kept_on_one_line_and_bounded() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_in(d.path(), "svc"), None);
        record_in(d.path(), "svc", "first");
        record_in(d.path(), "svc", "cannot read\r\nagent.toml");
        assert_eq!(read_in(d.path(), "svc").unwrap(), "svc: cannot read  agent.toml");
        record_in(d.path(), "svc", &"x".repeat(10_000));
        assert!(read_in(d.path(), "svc").unwrap().len() < 2100);
        record_in(d.path(), "svc", "  ");
        assert_eq!(read_in(d.path(), "svc"), None);
    }
}
