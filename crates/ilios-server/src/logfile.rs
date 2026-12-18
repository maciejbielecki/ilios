//! Size-rotated log file (`[logging] file`), used next to stdout so a server
//! running under a service manager that discards stdout (Windows SCM) still
//! has logs.
//!
//! Rotation: before a write would grow the file past [`MAX_BYTES`], the file
//! is closed and renamed to `<file>.1`, `<file>.1` to `<file>.2`, … up to
//! `<file>.<KEEP>`; the oldest is deleted and a new file is started. One
//! formatted log line is written per `write` call by `tracing-subscriber`,
//! so lines are never split across files.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use tracing_subscriber::fmt::MakeWriter;

/// Size at which the log file is rotated.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Number of rotated files kept (`<file>.1` … `<file>.KEEP`).
pub const KEEP: usize = 5;

/// Append-only, size-rotated log file shared by all threads.
pub struct RotatingFile {
    inner: Mutex<Inner>,
}

struct Inner {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    file: Option<File>,
    size: u64,
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o640);
    }
    o.open(path)
}

fn rotated(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

impl RotatingFile {
    /// Open (create) `path` for appending with the default limits; the
    /// parent directory is created when missing.
    pub fn open(path: &Path) -> io::Result<RotatingFile> {
        Self::with_limits(path, MAX_BYTES, KEEP)
    }

    /// Like [`RotatingFile::open`] with explicit limits (`keep` ≥ 1).
    pub fn with_limits(path: &Path, max_bytes: u64, keep: usize) -> io::Result<RotatingFile> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let file = open_append(path)?;
        let size = file.metadata()?.len();
        Ok(RotatingFile {
            inner: Mutex::new(Inner { path: path.to_path_buf(), max_bytes: max_bytes.max(1), keep: keep.max(1), file: Some(file), size }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Inner {
    fn rotate(&mut self) -> io::Result<()> {
        // close first: Windows cannot rename an open file
        self.file = None;
        let oldest = rotated(&self.path, self.keep);
        if oldest.exists() {
            std::fs::remove_file(&oldest)?;
        }
        for n in (1..self.keep).rev() {
            let from = rotated(&self.path, n);
            if from.exists() {
                std::fs::rename(&from, rotated(&self.path, n + 1))?;
            }
        }
        std::fs::rename(&self.path, rotated(&self.path, 1))
    }

    fn reopen(&mut self) -> io::Result<()> {
        let f = open_append(&self.path)?;
        self.size = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size + buf.len() as u64 > self.max_bytes {
            // a failed rotation (e.g. a reader holding the file on Windows)
            // keeps appending to the current file rather than losing lines
            let _ = self.rotate();
            self.reopen()?;
        }
        if self.file.is_none() {
            self.reopen()?;
        }
        let f = self.file.as_mut().ok_or_else(|| io::Error::other("log file not open"))?;
        f.write_all(buf)?;
        self.size += buf.len() as u64;
        Ok(buf.len())
    }
}

/// Writer handed to `tracing-subscriber` for one event.
pub struct RotatingWriter<'a>(MutexGuard<'a, Inner>);

impl Write for RotatingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.0.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

impl<'a> MakeWriter<'a> for RotatingFile {
    type Writer = RotatingWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingWriter(self.lock())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_rotates_and_keeps_a_fixed_number_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("server.log");
        let rf = RotatingFile::with_limits(&path, 100, 2).unwrap();
        for i in 0..20 {
            let mut w = rf.make_writer();
            w.write_all(format!("line {i:02} ........................\n").as_bytes()).unwrap();
        }
        drop(rf);
        let cur = std::fs::read_to_string(&path).unwrap();
        let one = std::fs::read_to_string(rotated(&path, 1)).unwrap();
        let two = std::fs::read_to_string(rotated(&path, 2)).unwrap();
        assert!(!rotated(&path, 3).exists(), "only `keep` rotated files");
        for f in [&cur, &one, &two] {
            assert!(f.len() as u64 <= 100, "{f}");
            assert!(f.lines().all(|l| l.starts_with("line ") && l.ends_with('.')), "whole lines only: {f:?}");
        }
        assert!(cur.contains("line 19"), "{cur}");
        assert!(two.lines().next().unwrap() < one.lines().next().unwrap(), "older lines in higher numbers");

        // appending to an existing file continues it
        let rf = RotatingFile::with_limits(&path, 1000, 2).unwrap();
        rf.make_writer().write_all(b"more\n").unwrap();
        drop(rf);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{cur}more\n"));
    }
}
