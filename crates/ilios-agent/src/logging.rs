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
//!   appended to that file instead of stderr; the file is rotated once at
//!   start-up when it is larger than [`ROTATE_AT_BYTES`] (`<name>.log` →
//!   `<name>.log.1`, one old file kept).

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::config::{AgentConfig, LogFormat};

/// A log file larger than this is renamed to `<file>.1` at start-up.
pub const ROTATE_AT_BYTES: u64 = 10 * 1024 * 1024;

/// Whether log lines get ANSI colour codes (pure decision, see module docs).
pub fn want_ansi(format: LogFormat, to_file: bool, stderr_is_terminal: bool, no_color: Option<&str>, windows: bool) -> bool {
    format == LogFormat::Text && !to_file && stderr_is_terminal && no_color.is_none_or(str::is_empty) && !windows
}

/// Open (create, append) the log file, creating its directory and rotating
/// it once when it is larger than [`ROTATE_AT_BYTES`].
pub fn open_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(d) = path.parent()
        && !d.as_os_str().is_empty()
    {
        std::fs::create_dir_all(d)?;
    }
    if std::fs::metadata(path).map(|m| m.len() > ROTATE_AT_BYTES).unwrap_or(false) {
        let mut rotated = path.as_os_str().to_owned();
        rotated.push(".1");
        let _ = std::fs::rename(path, PathBuf::from(rotated));
    }
    std::fs::OpenOptions::new().create(true).append(true).open(path)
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
    let file = log_file.and_then(|p| match open_log_file(p) {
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

struct LockedFile(Arc<Mutex<std::fs::File>>);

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
        open_log_file(&p).unwrap().write_all(b"one\n").unwrap();
        open_log_file(&p).unwrap().write_all(b"two\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one\ntwo\n");
        // Larger than the limit → renamed to agent.log.1 at the next open.
        std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(ROTATE_AT_BYTES + 1).unwrap();
        open_log_file(&p).unwrap().write_all(b"three\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "three\n");
        assert_eq!(std::fs::metadata(dir.path().join("logs").join("agent.log.1")).unwrap().len(), ROTATE_AT_BYTES + 1);
    }
}
