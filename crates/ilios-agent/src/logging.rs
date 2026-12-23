//! Log output set-up for every `ilios-agent` entry point (foreground `run`,
//! `helper`, the Windows service modes and the short diagnostic commands).
//!
//! * Text logs carry ANSI colour codes only when they go to an interactive
//!   terminal on a non-Windows OS and `NO_COLOR` is unset. Redirected output
//!   (a file, a pipe, journald, the Windows service manager) is always plain.
//!   On Windows colours are never used: legacy consoles print the escape
//!   sequences literally.
//! * JSON logs never contain colour codes.
//! * With a log file (Windows service mode, see `main.rs`), lines are
//!   appended to that file instead of stderr. A file that would become larger
//!   than [`ROTATE_AT_BYTES`] is renamed first, at start-up and while running
//!   (`<name>.log` → `<name>.log.1`, one old file kept).

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::config::{AgentConfig, LogFormat};

/// A log file is renamed to `<file>.1` when it reaches this size.
pub const ROTATE_AT_BYTES: u64 = 10 * 1024 * 1024;

/// Whether log lines get ANSI colour codes (pure decision, see module docs).
pub fn want_ansi(format: LogFormat, to_file: bool, stderr_is_terminal: bool, no_color: Option<&str>, windows: bool) -> bool {
    format == LogFormat::Text && !to_file && stderr_is_terminal && no_color.is_none_or(str::is_empty) && !windows
}

/// An append-only log file that limits its own size.
pub struct LogFile {
    path: PathBuf,
    file: std::fs::File,
    len: u64,
    /// Size at which the next rotation is due (later after a failed one).
    rotate_at: u64,
}

impl LogFile {
    /// Open (or create) the file and its directory.
    pub fn open(path: &Path) -> std::io::Result<LogFile> {
        if let Some(d) = path.parent()
            && !d.as_os_str().is_empty()
        {
            std::fs::create_dir_all(d)?;
        }
        let (file, len) = Self::append(path)?;
        let mut f = LogFile { path: path.to_path_buf(), file, len, rotate_at: ROTATE_AT_BYTES };
        f.rotate_if_due(0);
        Ok(f)
    }

    fn append(path: &Path) -> std::io::Result<(std::fs::File, u64)> {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata()?.len();
        Ok((file, len))
    }

    fn rotate_if_due(&mut self, more: usize) {
        if self.len == 0 || self.len + more as u64 <= self.rotate_at {
            return;
        }
        let mut old = self.path.as_os_str().to_owned();
        old.push(".1");
        // The open handle does not prevent the rename: Rust opens files with FILE_SHARE_DELETE.
        match std::fs::rename(&self.path, PathBuf::from(old)).and_then(|()| Self::append(&self.path)) {
            Ok((file, len)) => (self.file, self.len, self.rotate_at) = (file, len, ROTATE_AT_BYTES),
            // Another program may hold the file. Keep writing, try again later.
            Err(_) => self.rotate_at = self.len + ROTATE_AT_BYTES / 10,
        }
    }
}

impl std::io::Write for LogFile {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.rotate_if_due(b.len());
        let n = self.file.write(b)?;
        self.len += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Install the global `tracing` subscriber. Level from `ILIOS_AGENT_LOG`
/// (full filter directive) or `cfg.log_level`; format from `cfg.log_format`.
/// When `log_file` is given and can be opened, logs go there, otherwise to
/// stderr. Calling it twice is harmless (the second call is ignored).
pub fn init(cfg: &AgentConfig, log_file: Option<&Path>) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("ILIOS_AGENT_LOG")
        .or_else(|_| EnvFilter::try_new(&cfg.log_level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let file = log_file.and_then(|p| match LogFile::open(p) {
        Ok(f) => Some(Arc::new(Mutex::new(f))),
        Err(e) => {
            // Nowhere else to report it before logging exists; under a
            // service manager stderr may be discarded.
            eprintln!("warning: cannot open log file {}: {e}; logging to stderr", p.display());
            None
        }
    });
    let ansi = want_ansi(
        cfg.log_format,
        file.is_some(),
        std::io::stderr().is_terminal(),
        std::env::var("NO_COLOR").ok().as_deref(),
        cfg!(windows),
    );
    let writer: Box<dyn Fn() -> Box<dyn std::io::Write> + Send + Sync> = match file {
        Some(f) => Box::new(move || Box::new(LockedFile(f.clone())) as Box<dyn std::io::Write>),
        None => Box::new(|| Box::new(std::io::stderr()) as Box<dyn std::io::Write>),
    };
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false).with_ansi(ansi).with_writer(writer);
    let _ = match cfg.log_format {
        LogFormat::Json => builder.json().try_init(),
        LogFormat::Text => builder.try_init(),
    };
}

struct LockedFile(Arc<Mutex<LogFile>>);

impl std::io::Write for LockedFile {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("log lock poisoned"))?.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().map_err(|_| std::io::Error::other("log lock poisoned"))?.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_only_for_text_on_a_unix_terminal() {
        assert!(want_ansi(LogFormat::Text, false, true, None, false));
        assert!(want_ansi(LogFormat::Text, false, true, Some(""), false));
        // not a terminal (redirected to a file / pipe / journald)
        assert!(!want_ansi(LogFormat::Text, false, false, None, false));
        // log file
        assert!(!want_ansi(LogFormat::Text, true, true, None, false));
        // JSON
        assert!(!want_ansi(LogFormat::Json, false, true, None, false));
        // NO_COLOR
        assert!(!want_ansi(LogFormat::Text, false, true, Some("1"), false));
        // Windows
        assert!(!want_ansi(LogFormat::Text, false, true, None, true));
    }

    #[test]
    fn log_file_is_created_appended_and_rotated() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("logs").join("agent.log");
        LogFile::open(&p).unwrap().write_all(b"one\n").unwrap();
        LogFile::open(&p).unwrap().write_all(b"two\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one\ntwo\n");
        // Larger than the limit → renamed to agent.log.1 at the next open.
        std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(ROTATE_AT_BYTES + 1).unwrap();
        LogFile::open(&p).unwrap().write_all(b"three\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "three\n");
        assert_eq!(std::fs::metadata(dir.path().join("logs").join("agent.log.1")).unwrap().len(), ROTATE_AT_BYTES + 1);
    }

    #[test]
    fn log_file_is_rotated_while_in_use() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("helper.log");
        let mut f = LogFile::open(&p).unwrap();
        let line = vec![b'x'; 1024 * 1024];
        for _ in 0..25 {
            f.write_all(&line).unwrap();
        }
        let size = |n: &str| std::fs::metadata(dir.path().join(n)).unwrap().len();
        assert_eq!((size("helper.log"), size("helper.log.1")), (5 * 1024 * 1024, ROTATE_AT_BYTES));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "one old file is kept");
    }
}
