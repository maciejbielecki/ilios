//! Record sources shared by the log-based modules:
//!
//! * [`follow_journal`] — runs `journalctl --output=json --follow` (no
//!   libsystemd linkage), resumes gap-free from a persisted cursor and
//!   restarts the child with exponential backoff when it exits.
//! * [`FileTailer`] / [`tail_files`] — rotation- and truncation-aware tailing
//!   of text log files with persisted `(inode, offset)` positions.
//!
//! Positions are saved only for records whose events are stored
//! ([`ilios_core::delivery`]): after a crash the rest is read again.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use ilios_core::{CollectorContext, CollectorError, CursorKeeper, Event, record_event_id};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

use crate::record::{LogRecord, from_journal, parse_syslog_line};
use crate::util::{Backoff, StateFile, open_regular, sleep_or_cancel, which};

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

/// How often a changed position is written.
pub const SAVE_EVERY: Duration = Duration::from_secs(2);

/// The cursor of the newest entry, where a follower that starts at the end begins.
async fn newest_cursor(bin: &Path) -> Option<String> {
    let run = tokio::process::Command::new(bin)
        .args(["--output=json", "--output-fields=MESSAGE_ID", "--lines=1", "--no-pager", "--quiet"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(20), run).await.ok()?.ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    v["__CURSOR"].as_str().map(str::to_string)
}

/// Follow the journal until cancelled, calling `handle` for every entry and
/// emitting what it returns. The cursor is persisted once the events of an
/// entry are stored (at-least-once). An entry read again gives the same event
/// ids: the cursor names it uniquely (journal file, boot, clocks and content).
pub async fn follow_journal<F>(ctx: &CollectorContext, spec: &JournalSpec, mut handle: F) -> Result<(), CollectorError>
where
    F: FnMut(&LogRecord) -> Vec<Event> + Send,
{
    let bin = journalctl().map_err(CollectorError::Unavailable)?;
    let cursor_file = ctx.state_dir.join(&spec.cursor_name);
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    let keep_raw = ctx.privacy.collect_raw;
    let mut start = std::fs::read_to_string(&cursor_file).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut keeper = CursorKeeper::new(&ctx.sink, SAVE_EVERY, move |c: &String| save_cursor(&cursor_file, c));
    if start.is_none() && !spec.replay_current_boot {
        // Saved before the first entry: a crash must not move the beginning.
        // Can take many seconds when the journal is not in the file cache.
        start = tokio::select! {
            c = newest_cursor(&bin) => c,
            _ = ctx.cancel.cancelled() => return Ok(()),
        };
    }
    if let Some(c) = &start {
        keeper.push(c.clone());
        keeper.tick();
    }
    loop {
        if ctx.cancel.is_cancelled() {
            keeper.finish().await;
            return Ok(());
        }
        // After a restart of journalctl: behind the last entry read, stored or not.
        let cursor = keeper.last().cloned();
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
                sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await;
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
        let mut tick = tokio::time::interval(SAVE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ctx.health.healthy();
        let result: Result<bool, CollectorError> = loop {
            let line = tokio::select! {
                _ = ctx.cancel.cancelled() => break Ok(true),
                l = lines.next_line() => l,
                // Also while the journal is quiet: the last events are confirmed later.
                _ = tick.tick() => {
                    keeper.tick();
                    continue;
                }
            };
            match line {
                Ok(Some(line)) => {
                    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&line) else {
                        continue;
                    };
                    let rec = from_journal(&map, keep_raw.then_some(line));
                    let mut closed = false;
                    for (i, mut ev) in handle(&rec).into_iter().enumerate() {
                        if let Some(c) = &rec.record_id
                            && let Some(id) = record_event_id(&ctx.host, ctx.sink.module_id(), c, &ev.action, i)
                        {
                            ev.id = id;
                        }
                        if ctx.sink.emit(ev).await.is_err() {
                            closed = true;
                            break;
                        }
                    }
                    if closed {
                        break Err(CollectorError::SinkClosed);
                    }
                    if let Some(c) = rec.record_id {
                        keeper.push(c);
                    }
                }
                Ok(None) => break Ok(false),
                Err(e) => break Err(CollectorError::Io(e)),
            }
        };
        let _ = child.start_kill();
        let status = child.wait().await.ok();
        let stderr = match stderr_task {
            Some(t) => t.await.unwrap_or_default(),
            None => String::new(),
        };
        match result {
            Ok(true) => continue,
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
        sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await;
        keeper.tick();
    }
}

fn save_cursor(path: &Path, cursor: &str) -> bool {
    crate::util::write_atomic(path, cursor.as_bytes()).inspect_err(|e| tracing::warn!(error = %e, "cannot persist journal cursor")).is_ok()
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
/// Lines after which one poll stops reading, so that memory stays bounded.
const MAX_BATCH: usize = 10_000;

/// Rotation-aware tailer for one path.
#[derive(Debug)]
pub struct FileTailer {
    path: PathBuf,
    file: Option<File>,
    pos: TailPos,
    saved: Option<TailPos>,
    /// Where reading began.
    began: Option<TailPos>,
    start_at_end: bool,
    partial: Vec<u8>,
    partial_start: u64,
}

impl FileTailer {
    /// `saved` is the persisted position (if any); without one the tailer
    /// starts at the end of the file (`start_at_end`) or at its beginning.
    pub fn new(path: PathBuf, saved: Option<TailPos>, start_at_end: bool) -> Self {
        FileTailer { path, file: None, pos: TailPos::default(), saved, began: None, start_at_end, partial: Vec::new(), partial_start: 0 }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current position (to persist).
    pub fn position(&self) -> Option<TailPos> {
        // Persist the start of an incomplete line so it is re-read in full.
        self.file.as_ref().map(|_| TailPos { offset: self.partial_start, ..self.pos })
    }

    /// Where reading began (to persist before the first event: a crash must not
    /// move the beginning).
    pub fn began(&self) -> Option<TailPos> {
        self.began
    }

    fn open(&mut self) -> std::io::Result<bool> {
        let mut f = match open_regular(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        let (mut dev, mut ino, len) = (m.dev(), m.ino(), m.len());
        let offset = match self.saved.take() {
            Some(s) if s.inode == ino && s.dev == dev => {
                if s.offset <= len {
                    s.offset
                } else {
                    0
                }
            }
            Some(s) => {
                // Rotated while we were not running: finish the rotated file
                // first; `poll` then moves on to the new one.
                match self.open_rotated(s) {
                    Some(old) => {
                        f = old;
                        (dev, ino) = (s.dev, s.inode);
                        s.offset
                    }
                    None => 0,
                }
            }
            None if self.start_at_end => len,
            None => 0,
        };
        f.seek(SeekFrom::Start(offset))?;
        self.pos = TailPos { dev, inode: ino, offset };
        self.began.get_or_insert(self.pos);
        self.partial.clear();
        self.partial_start = offset;
        self.file = Some(f);
        Ok(true)
    }

    /// The rotated file (`<path>.1`), if it is the one read before.
    fn open_rotated(&self, s: TailPos) -> Option<File> {
        let f = open_regular(&PathBuf::from(format!("{}.1", self.path.display()))).ok()?;
        let m = f.metadata().ok()?;
        (m.ino() == s.inode && m.dev() == s.dev && s.offset <= m.len()).then_some(f)
    }

    /// Read complete lines; returns whether the end of the file was reached
    /// (otherwise the batch is full and the next poll continues).
    fn read_available(&mut self, out: &mut Vec<TailLine>) -> std::io::Result<bool> {
        let Some(f) = self.file.as_mut() else { return Ok(true) };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                return Ok(true);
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
            if out.len() > MAX_BATCH {
                return Ok(false);
            }
        }
    }

    /// Return all complete lines appended since the last poll.
    pub fn poll(&mut self) -> std::io::Result<Vec<TailLine>> {
        let mut out = Vec::new();
        if self.file.is_none() && !self.open()? {
            return Ok(out);
        }
        if !self.read_available(&mut out)? {
            // More to read: only a file read to its end may be left for its successor.
            return Ok(out);
        }
        // Rotation / truncation check.
        match std::fs::metadata(&self.path) {
            Ok(m) if m.ino() != self.pos.inode || m.dev() != self.pos.dev => {
                // Rotated: the old file was fully read above; switch to the new one.
                self.file = None;
                self.saved = None;
                self.start_at_end = false;
                if self.open()? {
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
/// `handle`. Positions are persisted in `<state_dir>/<state_name>`. A line read
/// again after a crash gives an event with a new id: a place in a file does not
/// identify it for ever (truncation, reused inodes).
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
    let mut positions = saved.clone();
    let mut keeper = CursorKeeper::new(&ctx.sink, SAVE_EVERY, save_positions(ctx, state));
    let mut tailers: Vec<FileTailer> =
        files.iter().map(|p| FileTailer::new(p.clone(), saved.get(&p.display().to_string()).copied(), start_at_end)).collect();
    let keep_raw = ctx.privacy.collect_raw;
    loop {
        for t in tailers.iter_mut() {
            let key = t.path().display().to_string();
            let lines = match t.poll() {
                Ok(l) => l,
                Err(e) => {
                    ctx.health.error(format!("{}: {e}", t.path().display()));
                    continue;
                }
            };
            if !positions.contains_key(&key)
                && let Some(p) = t.began()
            {
                positions.insert(key.clone(), p);
                keeper.push(positions.clone());
                keeper.save_now();
            }
            let now = chrono::Utc::now();
            for l in lines {
                let Some(mut rec) = parse_syslog_line(&l.text, now) else { continue };
                rec.source_name = Some(key.clone());
                rec.record_id = Some(l.record_id);
                if !keep_raw {
                    rec.raw = None;
                }
                for ev in handle(&rec) {
                    ctx.sink.emit(ev).await?;
                }
            }
            if let Some(p) = t.position() {
                positions.insert(key, p);
            }
        }
        keeper.push(positions.clone());
        keeper.tick();
        if !sleep_or_cancel(&ctx.cancel, Duration::from_secs(1)).await {
            keeper.finish().await;
            return Ok(());
        }
    }
}

/// The `save` function of a [`CursorKeeper`] for tailed files.
pub fn save_positions(ctx: &CollectorContext, state: StateFile) -> impl FnMut(&BTreeMap<String, TailPos>) -> bool + Send + 'static {
    let health = ctx.health.clone();
    move |m| state.save(m).inspect_err(|e| health.error(format!("cannot persist the read position: {e}"))).is_ok()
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
    fn rotation_while_catching_up_loses_nothing() {
        let d = tmpdir("catchup");
        let p = d.join("syslog");
        // Three polls' worth of lines, so that the rotation comes in the middle.
        let total = 3 * MAX_BATCH;
        let text: String = (0..total).map(|i| format!("line {i:0>40}\n")).collect();
        let rotate = || {
            std::fs::rename(&p, d.join("syslog.1")).unwrap();
            append(&p, "after-rotate\n");
        };
        let rest = |t: &mut FileTailer| {
            let mut n = 0;
            for _ in 0..20 {
                let l = t.poll().unwrap();
                n += l.iter().filter(|x| x.text.starts_with("line ")).count();
                if l.last().is_some_and(|x| x.text == "after-rotate") {
                    break;
                }
            }
            n
        };
        append(&p, &text);
        let mut t = FileTailer::new(p.clone(), None, false);
        let first = t.poll().unwrap().len();
        assert!(first < total, "one poll does not read everything");
        rotate();
        assert_eq!(first + rest(&mut t), total, "running tailer");

        // The same with a restart after the rotation.
        std::fs::remove_file(&p).unwrap();
        append(&p, &text);
        let mut t = FileTailer::new(p.clone(), None, false);
        let first = t.poll().unwrap().len();
        let pos = t.position();
        rotate();
        let mut t = FileTailer::new(p.clone(), pos, true);
        assert_eq!(first + rest(&mut t), total, "restarted tailer");
        std::fs::remove_dir_all(&d).ok();
    }

    /// Lines whose events were not stored are read again after a crash, also
    /// those behind a filtered line and those before the first saved position.
    #[tokio::test]
    async fn unstored_lines_are_read_again() {
        use ilios_core::{DeliveryTracker, EventCategory, EventSink, HealthHandle};
        let d = tmpdir("unstored");
        let p = d.join("auth.log");
        append(&p, "Dec 17 10:00:00 h sshd[1]: before the first start\n");
        let run = |tracker: DeliveryTracker| {
            let (tx, rx) = tokio::sync::mpsc::channel(100);
            let cancel = tokio_util::sync::CancellationToken::new();
            let ctx = CollectorContext {
                settings: Default::default(),
                privacy: Default::default(),
                sink: EventSink::new(tx, "m.x", "h", HealthHandle::new()).tracked(tracker),
                health: HealthHandle::new(),
                cancel: cancel.clone(),
                host: Default::default(),
                privilege: Default::default(),
                state_dir: d.join("state"),
            };
            let files = [p.clone()];
            let task = tokio::spawn(async move {
                tail_files(&ctx, &files, "tail.json", true, |r| {
                    let ev = Event::new("", EventCategory::Log, "log_record").message(r.message.clone());
                    if r.message.contains("filtered") { vec![] } else { vec![ev] }
                })
                .await
            });
            (rx, cancel, task)
        };
        let state = StateFile::new(&d.join("state"), "tail.json");
        let offset = || state.load::<BTreeMap<String, TailPos>>().and_then(|m| m.into_values().next()).map(|p| p.offset);
        let len = || std::fs::metadata(&p).unwrap().len();
        let wait = Duration::from_secs(20);

        let (mut rx, _cancel, task) = run(DeliveryTracker::default());
        while offset().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let begin = len();
        append(&p, "Dec 17 10:00:01 h sshd[1]: one\nDec 17 10:00:02 h sshd[1]: filtered\nDec 17 10:00:03 h sshd[1]: two\n");
        for want in ["one", "two"] {
            assert_eq!(tokio::time::timeout(wait, rx.recv()).await.unwrap().unwrap().message, want);
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(offset(), Some(begin), "nothing is stored");
        task.abort();
        let _ = task.await;

        let tracker = DeliveryTracker::default();
        let (mut rx, cancel, task) = run(tracker.clone());
        for want in ["one", "two"] {
            let ev = tokio::time::timeout(wait, rx.recv()).await.unwrap().unwrap();
            assert_eq!(ev.message, want);
            tracker.stored([ev.id]);
        }
        append(&p, "Dec 17 10:00:04 h sshd[1]: filtered\n");
        tokio::time::timeout(wait, async {
            while offset() != Some(len()) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("filtered lines move the position");
        cancel.cancel();
        task.await.unwrap().unwrap();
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
