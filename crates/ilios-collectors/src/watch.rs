//! Thin wrapper around the `notify` crate (inotify on Linux,
//! ReadDirectoryChangesW on Windows) delivering path-level change hints into
//! a bounded channel, plus a debouncer.
//!
//! The watcher is only a *trigger*: consumers always re-stat the paths and
//! compare against their own state, and periodic rescans catch anything the
//! watcher missed (queue overflow, unwatched new roots, network shares).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use notify::event::{AccessKind, AccessMode, EventKind, ModifyKind, RenameMode};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// A change hint from the watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsChange {
    /// Something happened to these paths.
    Paths(Vec<PathBuf>),
    /// A rename with both ends known.
    Rename { from: PathBuf, to: PathBuf },
}

/// A running native watcher.
pub struct FsWatcher {
    watcher: RecommendedWatcher,
    rx: mpsc::Receiver<FsChange>,
    overflow: Arc<AtomicBool>,
    /// Roots that could not be watched, with the reason.
    pub failed: Vec<(PathBuf, String)>,
    /// Roots currently watched.
    pub watched: Vec<PathBuf>,
}

/// Name of the native mechanism used by `notify` on this OS.
pub const fn mechanism() -> &'static str {
    if cfg!(windows) {
        "ReadDirectoryChangesW"
    } else if cfg!(target_os = "linux") {
        "inotify"
    } else {
        "notify"
    }
}

impl FsWatcher {
    /// Start watching `roots`. Directories are watched recursively (when
    /// `recursive`), files through their parent directory.
    pub fn start(roots: &[PathBuf], recursive: bool) -> Result<FsWatcher, String> {
        let (tx, rx) = mpsc::channel(8192);
        let overflow = Arc::new(AtomicBool::new(false));
        let of = overflow.clone();
        let handler = move |res: notify::Result<notify::Event>| {
            let ev = match res {
                Ok(ev) => ev,
                Err(_) => {
                    of.store(true, Ordering::Relaxed);
                    return;
                }
            };
            if ev.need_rescan() {
                of.store(true, Ordering::Relaxed);
                return;
            }
            let msg = match ev.kind {
                EventKind::Access(AccessKind::Close(AccessMode::Write)) => FsChange::Paths(ev.paths),
                EventKind::Access(_) => return,
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if ev.paths.len() == 2 => {
                    FsChange::Rename { from: ev.paths[0].clone(), to: ev.paths[1].clone() }
                }
                _ => FsChange::Paths(ev.paths),
            };
            if tx.try_send(msg).is_err() {
                of.store(true, Ordering::Relaxed);
            }
        };
        let watcher = notify::recommended_watcher(handler).map_err(|e| e.to_string())?;
        let mut w = FsWatcher { watcher, rx, overflow, failed: Vec::new(), watched: Vec::new() };
        for r in roots {
            w.add(r, recursive);
        }
        Ok(w)
    }

    /// Try to watch one more root (no-op when already watched).
    pub fn add(&mut self, root: &Path, recursive: bool) -> bool {
        if self.watched.iter().any(|w| w == root) {
            return true;
        }
        let (target, mode) = match std::fs::metadata(root) {
            Ok(md) if md.is_dir() => (root.to_path_buf(), if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive }),
            Ok(_) => match root.parent() {
                Some(p) => (p.to_path_buf(), RecursiveMode::NonRecursive),
                None => (root.to_path_buf(), RecursiveMode::NonRecursive),
            },
            Err(e) => {
                self.set_failed(root, e.to_string());
                return false;
            }
        };
        match self.watcher.watch(&target, mode) {
            Ok(()) => {
                self.failed.retain(|(p, _)| p != root);
                self.watched.push(root.to_path_buf());
                true
            }
            Err(e) => {
                self.set_failed(root, e.to_string());
                false
            }
        }
    }

    fn set_failed(&mut self, root: &Path, why: String) {
        self.failed.retain(|(p, _)| p != root);
        self.failed.push((root.to_path_buf(), why));
    }

    /// Receive the next change (cancel-safe).
    pub async fn recv(&mut self) -> Option<FsChange> {
        self.rx.recv().await
    }

    /// True (once) when events were lost and a full rescan is needed.
    pub fn take_overflow(&self) -> bool {
        self.overflow.swap(false, Ordering::Relaxed)
    }
}

/// Collects changed paths and tells when to flush: `quiet` after the last
/// change, but at most `max_delay` after the first one.
#[derive(Debug)]
pub struct Debouncer {
    quiet: Duration,
    max_delay: Duration,
    first: Option<Instant>,
    last: Option<Instant>,
    pub paths: BTreeSet<PathBuf>,
    pub renames: Vec<(PathBuf, PathBuf)>,
}

impl Debouncer {
    pub fn new(quiet: Duration) -> Self {
        Debouncer { quiet, max_delay: quiet * 5, first: None, last: None, paths: BTreeSet::new(), renames: Vec::new() }
    }

    pub fn push(&mut self, c: FsChange) {
        let now = Instant::now();
        self.first.get_or_insert(now);
        self.last = Some(now);
        match c {
            FsChange::Paths(p) => self.paths.extend(p),
            FsChange::Rename { from, to } => self.renames.push((from, to)),
        }
        // bound memory: a flood degenerates into "rescan everything"
        if self.paths.len() > 50_000 {
            self.first = Some(now - self.max_delay);
        }
    }

    /// When the pending batch should be flushed (`None` = nothing pending).
    pub fn deadline(&self) -> Option<Instant> {
        let (first, last) = (self.first?, self.last?);
        Some((last + self.quiet).min(first + self.max_delay))
    }

    /// Take the pending batch.
    pub fn take(&mut self) -> (BTreeSet<PathBuf>, Vec<(PathBuf, PathBuf)>) {
        self.first = None;
        self.last = None;
        (std::mem::take(&mut self.paths), std::mem::take(&mut self.renames))
    }
}

/// Sleep until an optional deadline (pending forever when `None`).
pub async fn sleep_until_opt(d: Option<Instant>) {
    match d {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn debouncer_deadlines() {
        let mut d = Debouncer::new(Duration::from_millis(100));
        assert!(d.deadline().is_none());
        d.push(FsChange::Paths(vec!["/a".into()]));
        d.push(FsChange::Rename { from: "/b".into(), to: "/c".into() });
        let dl = d.deadline().unwrap();
        assert!(dl <= Instant::now() + Duration::from_millis(100));
        let (p, r) = d.take();
        assert_eq!(p.len(), 1);
        assert_eq!(r.len(), 1);
        assert!(d.deadline().is_none());
    }

    #[tokio::test]
    async fn watcher_reports_file_creation() {
        let dir = tempfile::tempdir().unwrap();
        let root = crate::util::canonical_or_same(dir.path());
        let mut w = FsWatcher::start(std::slice::from_ref(&root), true).unwrap();
        assert!(w.failed.is_empty(), "{:?}", w.failed);
        let f = root.join("x.txt");
        std::fs::write(&f, b"hi").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = false;
        while Instant::now() < deadline && !seen {
            if let Ok(Some(FsChange::Paths(p))) = tokio::time::timeout(Duration::from_millis(500), w.recv()).await {
                seen = p.iter().any(|p| p.file_name() == f.file_name());
            }
        }
        assert!(seen, "no watcher event for created file");
    }
}
