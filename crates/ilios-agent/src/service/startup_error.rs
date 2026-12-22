//! The reason a Windows service of the agent failed, left for the installer.
//!
//! Windows passes on an exit code at most, and before the configuration is
//! read there is no log either. Each service writes its last failure to a file
//! in the log folder; `installer-start` shows it to the person installing.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 2048;

/// The default log folder: the installer always uses the default location, and
/// the configuration may be the very thing that cannot be read.
fn dir() -> PathBuf {
    let config = crate::config::default_config_path();
    config.parent().unwrap_or(&config).join("logs")
}

fn file(dir: &Path, service: &str) -> PathBuf {
    dir.join(format!("{service}.startup-error.txt"))
}

pub fn clear(service: &str) {
    let _ = std::fs::remove_file(file(&dir(), service));
}

pub fn record(service: &str, reason: &str) {
    record_in(&dir(), service, reason);
}

pub fn read(service: &str) -> Option<String> {
    read_in(&dir(), service)
}

/// Best effort. Replaces the file and never writes through a link: the helper
/// runs as LocalSystem and the main service can write to this folder.
fn record_in(dir: &Path, service: &str, reason: &str) {
    let p = file(dir, service);
    let _ = std::fs::remove_file(&p);
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(&p) {
        let _ = f.write_all(reason.as_bytes());
    }
}

/// `None` for a link as well: the reader is LocalSystem, and what it returns
/// ends up in a file every user can read.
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
