//! Record sources shared by the log-based modules:
//!
//! * [`follow_journal`] — runs `journalctl --output=json --follow` (no
//!   libsystemd linkage), resumes gap-free from a persisted cursor and
//!   restarts the child with exponential backoff when it exits.
//! * [`FileTailer`] / [`tail_files`] — rotation- and truncation-aware tailing
//!   of text log files with persisted `(inode, offset)` positions.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use ilios_core::{CollectorContext, CollectorError, Event};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

use crate::record::{LogRecord, from_journal, parse_syslog_line};
use crate::util::{Backoff, StateFile, sleep_or_cancel, which};

// ---------------------------------------------------------------------------
// journald
// ---------------------------------------------------------------------------

/// Is a systemd journal present on this host?
pub fn journal_present() -> bool {
    Path::new("/run/systemd/journal/socket").exists() || Path::new("/var/log/journal").is_dir() || Path::new("/run/log/journal").is_dir()
}

/// Path of `journalctl` when a journal is present.
pub fn journalctl() -> Result<PathBuf, String> {
    if !journal_present() {
        return Err("no systemd journal on this host (/run/systemd/journal, /var/log/journal missing)".into());
    }
    which("journalctl").ok_or_else(|| "journalctl binary not found".to_string())
}

/// Whether the current process can read the system journal (root or a
/// member of `systemd-journal`/`adm`/`wheel`), as opposed to only its own
/// user journal.
pub fn journal_fully_readable() -> bool {
    crate::util::euid() == 0 || crate::host::group_names().iter().any(|g| g == "systemd-journal" || g == "adm" || g == "wheel")
}

/// What to follow.
#[derive(Debug, Clone, Default)]
pub struct JournalSpec {
    /// Name of the cursor file inside the module state directory.
    pub cursor_name: String,
    /// journalctl match arguments (`FIELD=value`, `+`).
    pub matches: Vec<String>,
    /// `--priority` filter, e.g. `0..6`.
    pub priority: Option<String>,
    /// When no cursor exists: start at the end (default) or replay the boot.
    pub replay_current_boot: bool,
}

/// Build the journalctl argument list.
pub fn journal_args(spec: &JournalSpec, cursor: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = ["--output=json", "--follow", "--no-pager", "--quiet", "--all"].iter().map(|s| s.to_string()).collect();
    match cursor {
        Some(c) => a.push(format!("--after-cursor={c}")),
        None if spec.replay_current_boot => a.push("--boot".into()),
        None => a.push("--lines=0".into()),
    }
    if let Some(p) = &spec.priority {
        a.push(format!("--priority={p}"));
    }
    a.extend(spec.matches.iter().cloned());
    a
}

/// Follow the journal until cancelled, calling `handle` for every entry and
/// emitting what it returns. The cursor is persisted after the events of an
/// entry have been handed to the sink (at-least-once).
pub async fn follow_journal<F>(ctx: &CollectorContext, spec: &JournalSpec, mut handle: F) -> Result<(), CollectorError>
where
    F: FnMut(&LogRecord) -> Vec<Event> + Send,
{
    let bin = journalctl().map_err(CollectorError::Unavailable)?;
    let cursor_file = ctx.state_dir.join(&spec.cursor_name);
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    let keep_raw = ctx.privacy.collect_raw;
    loop {
        if ctx.cancel.is_cancelled() {
            return Ok(());
        }
        let cursor = std::fs::read_to_string(&cursor_file).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.args(journal_args(spec, cursor.as_deref()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                ctx.health.error(format!("cannot start journalctl: {e}"));
                if !sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await {
                    return Ok(());
                }
                continue;
            }
        };
        let stderr_task = child.stderr.take().map(|mut s| {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = (&mut s).take(4096).read_to_end(&mut buf).await;
                String::from_utf8_lossy(&buf).trim().to_string()
            })
        });
        let Some(stdout) = child.stdout.take() else {
            return Err(CollectorError::other("journalctl stdout not captured"));
        };
        let mut lines = BufReader::new(stdout).lines();
        let mut last_cursor: Option<String> = None;
        let mut last_save = Instant::now();
        let mut unsaved = 0usize;
        ctx.health.healthy();
        let result: Result<bool, CollectorError> = loop {
            let line = tokio::select! {
                _ = ctx.cancel.cancelled() => break Ok(true),
                l = lines.next_line() => l,
            };
            match line {
                Ok(Some(line)) => {
                    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&line) else {
                        continue;
                    };
                    let rec = from_journal(&map, keep_raw.then_some(line));
                    let mut closed = false;
                    for ev in handle(&rec) {
                        if ctx.sink.emit(ev).await.is_err() {
                            closed = true;
                            break;
                        }
                    }
                    if closed {
                        break Err(CollectorError::SinkClosed);
                    }
                    if let Some(c) = rec.record_id {
                        last_cursor = Some(c);
                        unsaved += 1;
                    }
                    if unsaved > 0 && (unsaved >= 200 || last_save.elapsed() > Duration::from_secs(2)) {
                        save_cursor(&cursor_file, last_cursor.as_deref());
                        unsaved = 0;
                        last_save = Instant::now();
                    }
                }
                Ok(None) => break Ok(false),
                Err(e) => break Err(CollectorError::Io(e)),
            }
        };
        save_cursor(&cursor_file, last_cursor.as_deref());
        let _ = child.start_kill();
        let status = child.wait().await.ok();
        let stderr = match stderr_task {
            Some(t) => t.await.unwrap_or_default(),
            None => String::new(),
        };
        match result {
            Ok(true) => return Ok(()),
            Err(CollectorError::SinkClosed) => return Err(CollectorError::SinkClosed),
            Err(e) => ctx.health.error(format!("journal read error: {e}")),
            Ok(false) => {
                let msg = format!(
                    "journalctl exited ({}){}",
                    status.map(|s| s.to_string()).unwrap_or_else(|| "unknown status".into()),
                    if stderr.is_empty() { String::new() } else { format!(": {stderr}") }
                );
                tracing::warn!("{msg}");
                ctx.health.degraded(msg);
            }
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff.reset();
        }
        if !sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await {
            return Ok(());
        }
    }
}

fn save_cursor(path: &Path, cursor: Option<&str>) {
    if let Some(c) = cursor
        && let Err(e) = crate::util::write_atomic(path, c.as_bytes())
    {
        tracing::warn!(error = %e, "cannot persist journal cursor");
    }
}

// ---------------------------------------------------------------------------
// File tailing
// ---------------------------------------------------------------------------

/// Persisted position in a tailed file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailPos {
    pub dev: u64,
    pub inode: u64,
    pub offset: u64,
}

/// One complete line read from a file.
#[derive(Debug, Clone, PartialEq)]
pub struct TailLine {
    pub text: String,
    /// `path:inode:offset` of the line start.
    pub record_id: String,
}

const MAX_LINE: usize = 64 * 1024;

/// Rotation-aware tailer for one path.
#[derive(Debug)]
pub struct FileTailer {
    path: PathBuf,
    file: Option<File>,
    pos: TailPos,
    saved: Option<TailPos>,
    start_at_end: bool,
    partial: Vec<u8>,
    partial_start: u64,
}

impl FileTailer {
    /// `saved` is the persisted position (if any); without one the tailer
    /// starts at the end of the file (`start_at_end`) or at its beginning.
    pub fn new(path: PathBuf, saved: Option<TailPos>, start_at_end: bool) -> Self {
        FileTailer { path, file: None, pos: TailPos::default(), saved, start_at_end, partial: Vec::new(), partial_start: 0 }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current position (to persist).
    pub fn position(&self) -> Option<TailPos> {
        // Persist the start of an incomplete line so it is re-read in full.
        self.file.as_ref().map(|_| TailPos { offset: self.partial_start, ..self.pos })
    }

    fn open(&mut self, out: &mut Vec<TailLine>) -> std::io::Result<bool> {
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        let (dev, ino, len) = (m.dev(), m.ino(), m.len());
        let offset = match self.saved.take() {
            Some(s) if s.inode == ino && s.dev == dev => {
                if s.offset <= len {
                    s.offset
                } else {
                    0
                }
            }
            Some(s) => {
                // Rotated while we were not running: finish the rotated file first.
                self.drain_rotated(s, out);
                0
            }
            None if self.start_at_end => len,
            None => 0,
        };
        f.seek(SeekFrom::Start(offset))?;
        self.pos = TailPos { dev, inode: ino, offset };
        self.partial.clear();
        self.partial_start = offset;
        self.file = Some(f);
        Ok(true)
    }

    /// Read the rest of a rotated file (`<path>.1`) that still has our inode.
    fn drain_rotated(&mut self, s: TailPos, out: &mut Vec<TailLine>) {
        let rotated = PathBuf::from(format!("{}.1", self.path.display()));
        let Ok(mut f) = File::open(&rotated) else { return };
        let Ok(m) = f.metadata() else { return };
        if m.ino() != s.inode || m.dev() != s.dev || s.offset > m.len() {
            return;
        }
        if f.seek(SeekFrom::Start(s.offset)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok() {
            let mut off = s.offset;
            for chunk in buf.split_inclusive(|b| *b == b'\n') {
                if chunk.ends_with(b"\n") {
                    out.push(TailLine {
                        text: String::from_utf8_lossy(chunk).trim_end_matches(['\n', '\r']).to_string(),
                        record_id: format!("{}:{}:{}", rotated.display(), s.inode, off),
                    });
                }
                off += chunk.len() as u64;
            }
        }
    }

    fn read_available(&mut self, out: &mut Vec<TailLine>) -> std::io::Result<()> {
        let Some(f) = self.file.as_mut() else { return Ok(()) };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            for &b in &buf[..n] {
                self.pos.offset += 1;
                if b == b'\n' {
                    let line = std::mem::take(&mut self.partial);
                    out.push(TailLine {
                        text: String::from_utf8_lossy(&line).trim_end_matches('\r').to_string(),
                        record_id: format!("{}:{}:{}", self.path.display(), self.pos.inode, self.partial_start),
                    });
                    self.partial_start = self.pos.offset;
                } else if self.partial.len() < MAX_LINE {
                    self.partial.push(b);
                }
            }
            if out.len() > 10_000 {
                break;
            }
        }
        Ok(())
    }

    /// Return all complete lines appended since the last poll.
    pub fn poll(&mut self) -> std::io::Result<Vec<TailLine>> {
        let mut out = Vec::new();
        if self.file.is_none() && !self.open(&mut out)? {
            return Ok(out);
        }
        self.read_available(&mut out)?;
        // Rotation / truncation check.
        match std::fs::metadata(&self.path) {
            Ok(m) if m.ino() != self.pos.inode || m.dev() != self.pos.dev => {
                // Rotated: the old file was fully read above; switch to the new one.
                self.file = None;
                self.saved = None;
                self.start_at_end = false;
                if self.open(&mut out)? {
                    self.read_available(&mut out)?;
                }
            }
            Ok(m) if m.len() < self.pos.offset => {
                // Truncated in place (copytruncate).
                if let Some(f) = self.file.as_mut() {
                    f.seek(SeekFrom::Start(0))?;
                }
                self.pos.offset = 0;
                self.partial.clear();
                self.partial_start = 0;
                self.read_available(&mut out)?;
            }
            Ok(_) => {}
            Err(_) => {
                // Deleted: keep reading the open handle until a new file appears.
            }
        }
        Ok(out)
    }
}

/// Tail several files, parsing each line as syslog and handing records to
/// `handle`. Positions are persisted in `<state_dir>/<state_name>`.
pub async fn tail_files<F>(
    ctx: &CollectorContext,
    files: &[PathBuf],
    state_name: &str,
    start_at_end: bool,
    mut handle: F,
) -> Result<(), CollectorError>
where
    F: FnMut(&LogRecord) -> Vec<Event> + Send,
{
    let state = StateFile::new(&ctx.state_dir, state_name);
    let saved: BTreeMap<String, TailPos> = state.load().unwrap_or_default();
    let mut tailers: Vec<FileTailer> =
        files.iter().map(|p| FileTailer::new(p.clone(), saved.get(&p.display().to_string()).copied(), start_at_end)).collect();
    let keep_raw = ctx.privacy.collect_raw;
    loop {
        let mut changed = false;
        for t in tailers.iter_mut() {
            let lines = match t.poll() {
                Ok(l) => l,
                Err(e) => {
                    ctx.health.error(format!("{}: {e}", t.path().display()));
                    continue;
                }
            };
            changed |= !lines.is_empty();
            let now = chrono::Utc::now();
            for l in lines {
                let Some(mut rec) = parse_syslog_line(&l.text, now) else { continue };
                rec.source_name = Some(t.path().display().to_string());
                rec.record_id = Some(l.record_id);
                if !keep_raw {
                    rec.raw = None;
                }
                for ev in handle(&rec) {
                    ctx.sink.emit(ev).await?;
                }
            }
        }
        if changed {
            let map: BTreeMap<String, TailPos> =
                tailers.iter().filter_map(|t| t.position().map(|p| (t.path().display().to_string(), p))).collect();
            if let Err(e) = state.save(&map) {
                ctx.health.error(format!("cannot persist tail offsets: {e}"));
            }
        }
        if !sleep_or_cancel(&ctx.cancel, Duration::from_secs(1)).await {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ilios-tail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn append(p: &Path, s: &str) {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    #[test]
    fn tail_partial_lines_rotation_and_truncation() {
        let d = tmpdir("rot");
        let p = d.join("auth.log");
        append(&p, "old line\n");
        let mut t = FileTailer::new(p.clone(), None, true);
        assert!(t.poll().unwrap().is_empty(), "starts at end");
        append(&p, "one\ntw");
        let l = t.poll().unwrap();
        assert_eq!(l.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(), vec!["one"]);
        let pos = t.position().unwrap();
        append(&p, "o\n");
        assert_eq!(t.poll().unwrap()[0].text, "two");
        // Resume from a persisted position that points at the partial line.
        let mut t2 = FileTailer::new(p.clone(), Some(pos), true);
        assert_eq!(t2.poll().unwrap()[0].text, "two");

        // Rotation: rename + new file; unread tail of the old file must not be lost.
        append(&p, "before-rotate\n");
        std::fs::rename(&p, d.join("auth.log.1")).unwrap();
        append(&p, "after-rotate\n");
        let l: Vec<String> = t.poll().unwrap().into_iter().map(|x| x.text).collect();
        assert_eq!(l, vec!["before-rotate", "after-rotate"]);

        // copytruncate
        std::fs::write(&p, "").unwrap();
        append(&p, "fresh\n");
        let l: Vec<String> = t.poll().unwrap().into_iter().map(|x| x.text).collect();
        assert_eq!(l, vec!["fresh"]);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn resume_after_offline_rotation() {
        let d = tmpdir("offline");
        let p = d.join("syslog");
        append(&p, "a\n");
        let mut t = FileTailer::new(p.clone(), None, false);
        assert_eq!(t.poll().unwrap().len(), 1);
        let pos = t.position().unwrap();
        drop(t);
        append(&p, "missed-while-down\n");
        std::fs::rename(&p, d.join("syslog.1")).unwrap();
        append(&p, "new-file\n");
        let mut t = FileTailer::new(p.clone(), Some(pos), true);
        let l: Vec<String> = t.poll().unwrap().into_iter().map(|x| x.text).collect();
        assert_eq!(l, vec!["missed-while-down", "new-file"]);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn journal_argument_building() {
        let spec = JournalSpec {
            cursor_name: "c".into(),
            matches: vec!["SYSLOG_IDENTIFIER=sshd".into()],
            priority: Some("0..4".into()),
            replay_current_boot: false,
        };
        let a = journal_args(&spec, None);
        assert!(a.contains(&"--lines=0".to_string()));
        assert!(a.contains(&"--priority=0..4".to_string()));
        assert_eq!(a.last().map(String::as_str), Some("SYSLOG_IDENTIFIER=sshd"));
        let a = journal_args(&spec, Some("s=1;i=2"));
        assert!(a.contains(&"--after-cursor=s=1;i=2".to_string()));
        assert!(!a.contains(&"--lines=0".to_string()));
    }
}
