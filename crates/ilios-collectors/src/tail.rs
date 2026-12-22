//! Polling file tailer with rotation/truncation handling and persisted
//! cursors, shared by `agent.logfile` and `agent.database`.
//!
//! * File identity: inode/device on Unix; on Windows (std exposes no stable
//!   file id) a SHA-256 of the first bytes of the file ("head fingerprint")
//!   plus size checks.
//! * Rotation by rename (logrotate `create`): the old handle is drained to
//!   EOF, then the new file at the path is read from offset 0.
//! * Truncation (`copytruncate`): size below the read offset → restart at 0.
//! * Encodings: UTF-8 (BOM skipped) and UTF-16 LE/BE (BOM or heuristic),
//!   needed for SQL Server's ERRORLOG.
//! * Lines are capped at `max_line_bytes` (the rest of an oversized line is
//!   discarded) so memory stays bounded.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use globset::GlobMatcher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::logparse::Multiline;
use crate::util;

const HEAD_LEN: usize = 256;

/// Text encoding of a tailed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    #[default]
    Utf8,
    Utf16le,
    Utf16be,
}

/// Configured encoding (`auto` detects BOM / UTF-16 pattern at offset 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncodingSetting {
    #[default]
    Auto,
    Utf8,
    Utf16le,
    Utf16be,
}

/// Persisted read position of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub offset: u64,
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub head_hash: Option<String>,
    #[serde(default)]
    pub head_len: u64,
    #[serde(default)]
    pub encoding: Encoding,
}

/// A line read from a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub path: PathBuf,
    pub text: String,
    pub truncated: bool,
    /// Where the line starts, for a cursor that comes back to it ([`Groups`]).
    at: Position,
}

/// A place in one of the files a path has led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Position {
    /// Incremented whenever the path is read from the start again.
    generation: u64,
    offset: u64,
}

fn file_id(md: &std::fs::Metadata) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!("{}:{}", md.dev(), md.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        None
    }
}

fn head_of(path: &Path, len: usize) -> Option<(String, u64)> {
    let h = util::read_head(path, len).ok()?;
    if h.is_empty() {
        return None;
    }
    Some((hex::encode(Sha256::digest(&h)), h.len() as u64))
}

fn detect_encoding(head: &[u8]) -> (Encoding, u64) {
    if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (Encoding::Utf8, 3)
    } else if head.starts_with(&[0xFF, 0xFE]) {
        (Encoding::Utf16le, 2)
    } else if head.starts_with(&[0xFE, 0xFF]) {
        (Encoding::Utf16be, 2)
    } else if head.len() >= 4 && head[1] == 0 && head[3] == 0 && head[0] != 0 && head[2] != 0 {
        (Encoding::Utf16le, 0)
    } else if head.len() >= 4 && head[0] == 0 && head[2] == 0 && head[1] != 0 && head[3] != 0 {
        (Encoding::Utf16be, 0)
    } else {
        (Encoding::Utf8, 0)
    }
}

/// Tails one path.
pub struct Tailer {
    pub path: PathBuf,
    file: Option<File>,
    /// Bytes consumed from the current file (including the pending partial line).
    offset: u64,
    generation: u64,
    file_id: Option<String>,
    head: Option<(String, u64)>,
    enc: Encoding,
    enc_setting: EncodingSetting,
    partial: Vec<u8>,
    discarding: bool,
    max_line: usize,
    last_growth: Instant,
    /// Start new (never seen) files at the end instead of the beginning.
    start_at_end: bool,
    restored: Option<Cursor>,
    /// Where reading of this path began.
    began: Option<Cursor>,
}

impl Tailer {
    pub fn new(path: PathBuf, cursor: Option<Cursor>, start_at_end: bool, enc: EncodingSetting, max_line: usize) -> Self {
        Tailer {
            path,
            file: None,
            offset: 0,
            generation: 0,
            file_id: None,
            head: None,
            enc: Encoding::Utf8,
            enc_setting: enc,
            partial: Vec::new(),
            discarding: false,
            max_line: max_line.max(256),
            last_growth: Instant::now(),
            start_at_end,
            restored: cursor,
            began: None,
        }
    }

    /// Cursor to persist (only complete lines count as consumed).
    pub fn cursor(&self) -> Option<Cursor> {
        if self.file.is_none() {
            return self.restored.clone();
        }
        Some(Cursor {
            offset: self.offset.saturating_sub(self.partial.len() as u64),
            file_id: self.file_id.clone(),
            head_hash: self.head.as_ref().map(|h| h.0.clone()),
            head_len: self.head.as_ref().map(|h| h.1).unwrap_or(0),
            encoding: self.enc,
        })
    }

    /// Identity of the open file (Unix inode), for de-duplicating paths.
    pub fn identity(&self) -> Option<&str> {
        self.file_id.as_deref()
    }

    fn open(&mut self) -> std::io::Result<bool> {
        let f = match crate::protected::open_log(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let md = f.metadata()?;
        let id = file_id(&md);
        let head = head_of(&self.path, HEAD_LEN);
        let raw_head = util::read_head(&self.path, 4).unwrap_or_default();
        let (det_enc, bom) = detect_encoding(&raw_head);
        let mut offset = 0;
        let mut enc = match self.enc_setting {
            EncodingSetting::Auto => det_enc,
            EncodingSetting::Utf8 => Encoding::Utf8,
            EncodingSetting::Utf16le => Encoding::Utf16le,
            EncodingSetting::Utf16be => Encoding::Utf16be,
        };
        let mut resumed = false;
        let known = self.restored.is_some();
        if let Some(c) = self.restored.take() {
            let same = match (&c.file_id, &id) {
                (Some(a), Some(b)) => a == b,
                _ => match (&c.head_hash, c.head_len) {
                    (Some(h), n) if n > 0 => head_of(&self.path, n as usize).is_some_and(|(hh, _)| &hh == h),
                    _ => false,
                },
            };
            if same && md.len() >= c.offset {
                offset = c.offset;
                enc = c.encoding;
                resumed = true;
            }
        }
        if !resumed {
            // A path read before now leads to a new file: all of it is unread.
            if self.start_at_end && !known {
                offset = md.len();
            } else if enc == det_enc {
                offset = bom;
            }
        }
        // only the first open of a path honours start_at_end; later files are new
        self.start_at_end = false;
        let mut f = f;
        f.seek(SeekFrom::Start(offset))?;
        self.file = Some(f);
        self.offset = offset;
        self.generation += 1;
        self.file_id = id;
        self.head = head;
        self.enc = enc;
        self.partial.clear();
        self.discarding = false;
        self.last_growth = Instant::now();
        if self.began.is_none() {
            self.began = self.cursor();
        }
        Ok(true)
    }

    /// Read new complete lines (at most about `budget` bytes per call).
    pub fn poll(&mut self, out: &mut Vec<Line>, budget: usize) -> std::io::Result<()> {
        if self.file.is_none() && !self.open()? {
            return Ok(());
        }
        let mut read_total = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let Some(f) = self.file.as_mut() else { return Ok(()) };
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.offset += n as u64;
            read_total += n;
            self.last_growth = Instant::now();
            self.feed(&buf[..n], out);
            if read_total >= budget {
                return Ok(()); // more next time
            }
        }
        if self.head.as_ref().is_none_or(|h| (h.1 as usize) < HEAD_LEN) && self.offset > 0 {
            // from the open handle: the path may already point to a rotated-in file
            if let Some(f) = self.file.as_mut() {
                let mut h = Vec::with_capacity(HEAD_LEN);
                f.seek(SeekFrom::Start(0))?;
                (&mut *f).take(HEAD_LEN as u64).read_to_end(&mut h)?;
                f.seek(SeekFrom::Start(self.offset))?;
                if !h.is_empty() {
                    self.head = Some((hex::encode(Sha256::digest(&h)), h.len() as u64));
                }
            }
        }
        self.check_rotation(out)?;
        // flush a dangling partial line after a quiet period
        if !self.partial.is_empty() && self.last_growth.elapsed() > Duration::from_secs(5) {
            self.flush_partial(out);
        }
        Ok(())
    }

    fn check_rotation(&mut self, out: &mut Vec<Line>) -> std::io::Result<()> {
        let md = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return Ok(()), // gone: keep the handle until it reappears
        };
        let new_id = file_id(&md);
        let rotated = match (&self.file_id, &new_id) {
            (Some(a), Some(b)) => a != b,
            _ => match &self.head {
                Some((h, n)) => head_of(&self.path, *n as usize).is_none_or(|(hh, _)| &hh != h),
                None => false,
            },
        };
        if rotated {
            self.flush_partial(out);
            self.file = None;
            self.restored = None;
            self.start_at_end = false;
            self.open()?;
            return Ok(());
        }
        if md.len() < self.offset {
            // truncated in place
            self.partial.clear();
            self.discarding = false;
            if let Some(f) = self.file.as_mut() {
                f.seek(SeekFrom::Start(0))?;
            }
            self.offset = 0;
            self.generation += 1;
            self.head = None;
        }
        Ok(())
    }

    fn flush_partial(&mut self, out: &mut Vec<Line>) {
        if self.partial.is_empty() {
            return;
        }
        let at = self.at(0);
        let bytes = std::mem::take(&mut self.partial);
        let text = self.decode(&bytes);
        if !text.trim().is_empty() {
            out.push(Line { path: self.path.clone(), text, truncated: false, at });
        }
    }

    /// The position of byte `i` of the pending data.
    fn at(&self, i: usize) -> Position {
        Position { generation: self.generation, offset: self.offset.saturating_sub((self.partial.len() - i) as u64) }
    }

    fn decode(&self, bytes: &[u8]) -> String {
        match self.enc {
            Encoding::Utf8 => String::from_utf8_lossy(bytes).trim_end_matches(['\r', '\n']).to_string(),
            Encoding::Utf16le | Encoding::Utf16be => {
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(
                        |c| if self.enc == Encoding::Utf16le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) },
                    )
                    .collect();
                String::from_utf16_lossy(&units).trim_end_matches(['\r', '\n', '\u{feff}']).trim_start_matches('\u{feff}').to_string()
            }
        }
    }

    fn feed(&mut self, data: &[u8], out: &mut Vec<Line>) {
        let unit = if self.enc == Encoding::Utf8 { 1 } else { 2 };
        self.partial.extend_from_slice(data);
        let mut start = 0;
        let mut i = 0;
        while i + unit <= self.partial.len() {
            let is_nl = match self.enc {
                Encoding::Utf8 => self.partial[i] == b'\n',
                Encoding::Utf16le => self.partial[i] == b'\n' && self.partial[i + 1] == 0,
                Encoding::Utf16be => self.partial[i] == 0 && self.partial[i + 1] == b'\n',
            };
            if is_nl {
                if self.discarding {
                    self.discarding = false;
                } else {
                    let mut end = i;
                    let truncated = end - start > self.max_line;
                    if truncated {
                        end = start + self.max_line - self.max_line % unit;
                    }
                    let text = self.decode(&self.partial[start..end]);
                    out.push(Line { path: self.path.clone(), text, truncated, at: self.at(start) });
                }
                start = i + unit;
            }
            i += unit;
        }
        self.partial.drain(..start);
        if self.partial.len() > self.max_line {
            if !self.discarding {
                let mut cut = self.max_line;
                cut -= cut % unit;
                let text = self.decode(&self.partial[..cut]);
                out.push(Line { path: self.path.clone(), text, truncated: true, at: self.at(0) });
                self.discarding = true;
            }
            // keep alignment for UTF-16
            let keep = self.partial.len() % unit;
            let len = self.partial.len();
            self.partial.drain(..len - keep);
        }
    }
}

/// Split a glob into its literal base directory and the pattern.
fn glob_base(pattern: &str) -> PathBuf {
    let p = pattern.replace('\\', "/");
    let mut base = Vec::new();
    for comp in p.split('/') {
        if comp.contains(['*', '?', '[', '{']) {
            break;
        }
        base.push(comp);
    }
    let b = base.join("/");
    if b.is_empty() {
        PathBuf::from(".")
    } else if b.ends_with(':') {
        PathBuf::from(format!("{b}/"))
    } else {
        PathBuf::from(b)
    }
}

/// A set of tailed files defined by glob patterns.
pub struct FileSet {
    patterns: Vec<(PathBuf, GlobMatcher, usize)>,
    exclude: util::GlobFilter,
    pub tailers: BTreeMap<PathBuf, Tailer>,
    start_at_end: bool,
    enc: EncodingSetting,
    max_line: usize,
    first_refresh: bool,
    /// Errors from the last refresh/poll, by path.
    pub errors: BTreeMap<String, String>,
}

impl FileSet {
    pub fn new(patterns: &[String], exclude: &[String], start_at_end: bool, enc: EncodingSetting, max_line: usize) -> Result<Self, String> {
        let mut pats = Vec::new();
        let mut errors = BTreeMap::new();
        for p in patterns {
            let e = util::expand_env(p);
            if let Err(why) = util::check_local(&e) {
                errors.insert(p.clone(), why);
                continue;
            }
            let m = util::compile_glob(&e)?;
            let base = glob_base(&e);
            let rest = e.replace('\\', "/");
            let depth = if rest.contains("**") {
                16
            } else {
                let bc = base.components().count();
                Path::new(&rest).components().count().saturating_sub(bc).max(1)
            };
            pats.push((base, m, depth));
        }
        Ok(FileSet {
            patterns: pats,
            exclude: util::GlobFilter::new(&[], exclude)?,
            tailers: BTreeMap::new(),
            start_at_end,
            enc,
            max_line,
            first_refresh: true,
            errors,
        })
    }

    /// Paths currently matching the patterns.
    pub fn matching(&mut self) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        for (base, m, depth) in &self.patterns {
            if base.is_file() {
                if m.is_match(util::normalize_for_match(base)) {
                    found.insert(base.clone());
                }
                continue;
            }
            for e in walkdir::WalkDir::new(base).max_depth(*depth).follow_links(true).into_iter() {
                match e {
                    Ok(e) if e.file_type().is_file() => {
                        let p = e.path();
                        if m.is_match(util::normalize_for_match(p)) && !self.exclude.excludes(p) {
                            found.insert(p.to_path_buf());
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if let (Some(p), Some(io)) = (err.path(), err.io_error())
                            && io.kind() != std::io::ErrorKind::NotFound
                        {
                            self.errors.insert(util::path_key(p), io.to_string());
                        }
                    }
                }
            }
        }
        found
    }

    /// Re-expand the globs: start tailing new files, drop vanished ones.
    pub fn refresh(&mut self, cursors: &BTreeMap<String, Cursor>) {
        let found = self.matching();
        let at_end = self.start_at_end && self.first_refresh;
        self.first_refresh = false;
        for p in &found {
            if !self.tailers.contains_key(p) {
                let c = cursors.get(&util::path_key(p)).cloned();
                self.tailers.insert(p.clone(), Tailer::new(p.clone(), c, at_end, self.enc, self.max_line));
            }
        }
        self.tailers.retain(|p, t| found.contains(p) || t.file.is_some() && p.exists());
    }

    /// Poll every tailer; lines are appended to `out`.
    pub fn poll(&mut self, out: &mut Vec<Line>, budget_per_file: usize) {
        let mut ids: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (p, t) in self.tailers.iter_mut() {
            // the same file reachable through two paths (rotated name + live name) is read once
            if let Some(id) = t.identity()
                && let Some(other) = ids.get(id)
                && other != p
            {
                continue;
            }
            match t.poll(out, budget_per_file) {
                Ok(()) => {
                    self.errors.remove(&util::path_key(p));
                }
                Err(e) => {
                    self.errors.insert(util::path_key(p), e.to_string());
                }
            }
            if let Some(id) = t.identity() {
                ids.insert(id.to_string(), p.clone());
            }
        }
    }
}

/// Groups the lines of each file into records and remembers where a record
/// that is still open began, so that the persisted offset does not pass it.
#[derive(Default)]
pub struct Groups(BTreeMap<String, Group>);

struct Group {
    lines: Multiline,
    open: Option<Position>,
}

impl Groups {
    /// Feed one line; complete records are appended to `out` with their path.
    /// `new` makes the grouper of a file seen for the first time.
    pub fn push(&mut self, line: Line, new: impl FnOnce() -> Multiline, out: &mut Vec<(String, String)>) {
        let key = util::path_key(&line.path);
        let g = self.0.entry(key.clone()).or_insert_with(|| Group { lines: new(), open: None });
        let mut done = Vec::new();
        g.lines.push(line.text, &mut done);
        if !g.lines.is_open() {
            g.open = None;
        } else if g.open.is_none() || !done.is_empty() {
            g.open = Some(line.at);
        }
        out.extend(done.into_iter().map(|r| (key.clone(), r)));
    }

    /// Records that have been idle for the grouping timeout, or all with `force`.
    pub fn flush(&mut self, force: bool, out: &mut Vec<(String, String)>) {
        for (key, g) in &mut self.0 {
            let mut done = Vec::new();
            g.lines.flush(force, &mut done);
            if !done.is_empty() {
                g.open = None;
                out.extend(done.into_iter().map(|r| (key.clone(), r)));
            }
        }
    }

    /// Add where reading began for files that are not in `into` yet. Persisted
    /// before their first event: a crash must not move the beginning.
    pub fn began(files: &FileSet, into: &mut BTreeMap<String, Cursor>) {
        for (p, t) in &files.tailers {
            if let Some(c) = &t.began {
                into.entry(util::path_key(p)).or_insert_with(|| c.clone());
            }
        }
    }

    /// The cursors to persist: those of `files`, but not beyond an open record,
    /// whose lines would be lost if the agent ended now.
    pub fn cursors(&self, files: &FileSet, into: &mut BTreeMap<String, Cursor>) {
        for (p, t) in &files.tailers {
            let Some(mut c) = t.cursor() else { continue };
            let key = util::path_key(p);
            if let Some(open) = self.0.get(&key).and_then(|g| g.open)
                && open.generation == t.generation
            {
                c.offset = c.offset.min(open.offset);
            }
            into.insert(key, c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn texts(v: &[Line]) -> Vec<String> {
        v.iter().map(|l| l.text.clone()).collect()
    }

    #[test]
    fn reads_lines_and_partial() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.log");
        std::fs::write(&p, "one\r\ntwo\nthr").unwrap();
        let mut t = Tailer::new(p.clone(), None, false, EncodingSetting::Auto, 1024);
        let mut out = Vec::new();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["one", "two"]);
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"ee\nfour\n").unwrap();
        out.clear();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["three", "four"]);
        assert_eq!(t.cursor().unwrap().offset, std::fs::metadata(&p).unwrap().len());
    }

    #[test]
    fn start_at_end_and_resume_from_cursor() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.log");
        std::fs::write(&p, "old\n").unwrap();
        let mut t = Tailer::new(p.clone(), None, true, EncodingSetting::Auto, 1024);
        let mut out = Vec::new();
        t.poll(&mut out, 1 << 20).unwrap();
        assert!(out.is_empty());
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"new\n").unwrap();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["new"]);
        let c = t.cursor().unwrap();
        drop(t);
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"after restart\n").unwrap();
        let mut t = Tailer::new(p.clone(), Some(c), true, EncodingSetting::Auto, 1024);
        out.clear();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["after restart"]);
    }

    #[test]
    fn cursor_stays_before_an_open_record() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.log");
        std::fs::write(&p, "START a\n more\nSTART b\n trace 1\n").unwrap();
        let pattern = [d.path().join("*.log").to_string_lossy().into_owned()];
        let new = || Multiline::with_start(regex::Regex::new("^START").unwrap(), 4096);
        let start = |cursors: &BTreeMap<String, Cursor>| {
            let mut fs = FileSet::new(&pattern, &[], false, EncodingSetting::Auto, 1024).unwrap();
            fs.refresh(cursors);
            (fs, Groups::default())
        };
        let read = |fs: &mut FileSet, g: &mut Groups| {
            let (mut lines, mut recs) = (Vec::new(), Vec::new());
            fs.poll(&mut lines, 1 << 20);
            lines.into_iter().for_each(|l| g.push(l, new, &mut recs));
            recs.into_iter().map(|r| r.1).collect::<Vec<_>>()
        };
        let mut cursors = BTreeMap::new();
        let (mut fs, mut g) = start(&cursors);
        assert_eq!(read(&mut fs, &mut g), ["START a\n more"]);
        g.cursors(&fs, &mut cursors);
        assert_eq!(cursors.values().next().unwrap().offset, 14, "the start of record b");

        // The agent is killed here; the next one reads record b as a whole.
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b" trace 2\nSTART c\n").unwrap();
        let (mut fs, mut g) = start(&cursors);
        assert_eq!(read(&mut fs, &mut g), ["START b\n trace 1\n trace 2"]);
        let mut rest = Vec::new();
        g.flush(true, &mut rest);
        assert_eq!(rest[0].1, "START c");
        g.cursors(&fs, &mut cursors);
        assert_eq!(cursors.values().next().unwrap().offset, std::fs::metadata(&p).unwrap().len(), "nothing is open");
    }

    #[test]
    fn network_globs_are_refused() {
        let fs = FileSet::new(&["//host/share/*.log".into()], &[], false, EncodingSetting::Auto, 1024).unwrap();
        assert_eq!(fs.patterns.is_empty(), cfg!(windows));
        assert_eq!(fs.errors.contains_key("//host/share/*.log"), cfg!(windows));
    }

    #[test]
    fn truncation_restarts_at_zero() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.log");
        std::fs::write(&p, "aaaaaaaaaa\nbbbbbbbbbb\n").unwrap();
        let mut t = Tailer::new(p.clone(), None, false, EncodingSetting::Auto, 1024);
        let mut out = Vec::new();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(out.len(), 2);
        // copytruncate: same file, emptied, then new content
        std::fs::OpenOptions::new().write(true).truncate(true).open(&p).unwrap();
        t.poll(&mut out, 1 << 20).unwrap();
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"c\n").unwrap();
        out.clear();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["c"]);
    }

    #[test]
    fn rotation_by_rename_drains_old_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.log");
        std::fs::write(&p, "first\n").unwrap();
        let mut t = Tailer::new(p.clone(), None, false, EncodingSetting::Auto, 1024);
        let mut out = Vec::new();
        t.poll(&mut out, 1 << 20).unwrap();
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"last of old\n").unwrap();
        std::fs::rename(&p, d.path().join("a.log.1")).unwrap();
        std::fs::write(&p, "new file line\n").unwrap();
        out.clear();
        t.poll(&mut out, 1 << 20).unwrap();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["last of old", "new file line"]);
    }

    #[test]
    fn utf16_and_long_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ERRORLOG");
        let mut bytes = vec![0xFF, 0xFE];
        for u in "2026-12-17 Logon Login failed\r\nzażółć\r\n".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&p, &bytes).unwrap();
        let mut t = Tailer::new(p.clone(), None, false, EncodingSetting::Auto, 1024);
        let mut out = Vec::new();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(texts(&out), ["2026-12-17 Logon Login failed", "zażółć"]);

        let q = d.path().join("long.log");
        std::fs::write(&q, format!("{}\nok\n", "x".repeat(5000))).unwrap();
        let mut t = Tailer::new(q, None, false, EncodingSetting::Auto, 300);
        out.clear();
        t.poll(&mut out, 1 << 20).unwrap();
        assert_eq!(out.len(), 2);
        assert!(out[0].truncated && out[0].text.len() == 300);
        assert_eq!(out[1].text, "ok");
    }

    #[test]
    fn fileset_globs() {
        let d = tempfile::tempdir().unwrap();
        let root = util::canonical_or_same(d.path());
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.log"), "1\n").unwrap();
        std::fs::write(root.join("b.txt"), "1\n").unwrap();
        std::fs::write(root.join("old.log.gz"), "1\n").unwrap();
        std::fs::write(root.join("sub").join("c.log"), "1\n").unwrap();
        let pat = format!("{}/*.log", util::normalize_for_match(&root));
        let mut fs = FileSet::new(&[pat], &["**/*.gz".into()], false, EncodingSetting::Auto, 1024).unwrap();
        let m = fs.matching();
        assert_eq!(m.len(), 1, "{m:?}");
        let pat = format!("{}/**/*.log", util::normalize_for_match(&root));
        let mut fs = FileSet::new(&[pat], &[], false, EncodingSetting::Auto, 1024).unwrap();
        assert_eq!(fs.matching().len(), 2);
    }
}
