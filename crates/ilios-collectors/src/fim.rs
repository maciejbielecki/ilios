//! `agent.fim` — file integrity monitoring.
//!
//! * SHA-256 baseline of the configured paths, persisted in the state dir.
//! * Real-time triggers through `notify` (inotify / ReadDirectoryChangesW),
//!   debounced, plus periodic full rescans that catch anything missed.
//! * Temp/world-writable ("suspicious") and download directories are watched
//!   for executables appearing there.
//!
//! The watcher only says *where* to look; every decision is made by
//! re-reading the file and comparing it with the baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, FileInfo, ModuleKind, ModuleManifest,
    OsFamily, ProbeEnv, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::util::{self, FileMeta, GlobFilter};
use crate::watch::{self, Debouncer, FsWatcher};

/// Module id.
pub const ID: &str = "agent.fim";
const STATE_FILE: &str = "fim_baseline.json";

/// Typed settings of `agent.fim`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FimSettings {
    /// Files or directories under integrity monitoring (env vars expanded).
    pub paths: Vec<String>,
    /// Descend into sub-directories.
    pub recursive: bool,
    /// Only files matching one of these globs (empty = all).
    pub include: Vec<String>,
    /// Skip files/directories matching these globs.
    pub exclude: Vec<String>,
    /// Files larger than this are tracked by size/mtime only (no hash).
    pub max_file_size_bytes: u64,
    /// Full rescan period in seconds (catches anything the watcher missed).
    pub rescan_interval_secs: u64,
    /// Re-hash every file on rescans even when size and mtime are unchanged.
    pub full_hash_on_rescan: bool,
    /// Quiet period before a burst of watcher events is processed.
    pub debounce_ms: u64,
    /// Use native change notification (otherwise rescans only).
    pub realtime: bool,
    /// Temp / world-writable directories: only executables appearing or
    /// becoming executable there are reported.
    pub suspicious_dirs: Vec<String>,
    /// Download directories: every new file is reported; executables are flagged.
    pub download_dirs: Vec<String>,
    /// Upper bound of tracked files (memory bound).
    pub max_files: usize,
}

impl Default for FimSettings {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        if cfg!(windows) {
            FimSettings {
                paths: s(&[
                    r"%SystemRoot%\System32\drivers\etc",
                    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp",
                    r"%SystemRoot%\System32\Tasks",
                    r"%SystemRoot%\System32\GroupPolicy\Machine\Scripts",
                    r"%SystemRoot%\System32\WindowsPowerShell\v1.0\profile.ps1",
                ]),
                suspicious_dirs: s(&[r"%SystemRoot%\Temp", r"%PUBLIC%"]),
                download_dirs: s(&[r"%PUBLIC%\Downloads"]),
                ..Self::common()
            }
        } else {
            FimSettings {
                paths: s(&["/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/boot", "/root/.ssh", "/var/spool/cron"]),
                suspicious_dirs: s(&["/tmp", "/var/tmp", "/dev/shm"]),
                download_dirs: Vec::new(),
                exclude: s(&["**/*.swp", "**/*~", "/etc/mtab", "/etc/ld.so.cache", "/etc/adjtime"]),
                ..Self::common()
            }
        }
    }
}

impl FimSettings {
    fn common() -> Self {
        FimSettings {
            paths: Vec::new(),
            recursive: true,
            include: Vec::new(),
            exclude: vec!["**/*.swp".into(), "**/*~".into()],
            max_file_size_bytes: 50 * 1024 * 1024,
            rescan_interval_secs: 3600,
            full_hash_on_rescan: true,
            debounce_ms: 500,
            realtime: true,
            suspicious_dirs: Vec::new(),
            download_dirs: Vec::new(),
            max_files: 200_000,
        }
    }

    fn validate(&self) -> Result<GlobFilter, CollectorError> {
        if self.paths.is_empty() && self.suspicious_dirs.is_empty() && self.download_dirs.is_empty() {
            return Err(util::config_err(ID, "at least one of paths, suspicious_dirs, download_dirs is required"));
        }
        if self.rescan_interval_secs == 0 && !self.realtime {
            return Err(util::config_err(ID, "rescan_interval_secs = 0 requires realtime = true"));
        }
        if self.debounce_ms > 60_000 {
            return Err(util::config_err(ID, "debounce_ms must be <= 60000"));
        }
        if self.max_files == 0 {
            return Err(util::config_err(ID, "max_files must be > 0"));
        }
        for p in self.paths.iter().chain(&self.suspicious_dirs).chain(&self.download_dirs) {
            let e = util::expand_env(p);
            // paths with an undefined variable simply do not exist on this host
            let unexpanded = e.contains('%') || e.contains('$');
            if !unexpanded && !Path::new(&e).is_absolute() {
                return Err(util::config_err(ID, format!("path {p:?} must be absolute")));
            }
        }
        GlobFilter::new(&self.include, &self.exclude).map_err(|e| util::config_err(ID, e))
    }
}

/// What a root is monitored for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootKind {
    Integrity,
    Suspicious,
    Download,
}

#[derive(Debug, Clone)]
struct Root {
    path: PathBuf,
    kind: RootKind,
}

/// Baseline record of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub mtime: Option<DateTime<Utc>>,
    /// Looks executable (magic, exec bit or extension).
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub exec_bit: bool,
    #[serde(default)]
    pub magic: Option<String>,
    /// Symlink target, for symlinks.
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    version: u32,
    /// Roots whose initial baseline has been taken.
    baselined_roots: BTreeSet<String>,
    entries: BTreeMap<String, Entry>,
    /// Which files below the roots the entries cover (absent up to 0.1.3).
    #[serde(default)]
    coverage: Option<Coverage>,
}

/// The settings that select files below the roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Coverage {
    include: Vec<String>,
    exclude: Vec<String>,
    recursive: bool,
}

impl Coverage {
    fn covers(&self, filter: &GlobFilter, path: &Path, root: &Path) -> bool {
        filter.covers(root, path) && (self.recursive || path == root || path.parent() == Some(root))
    }
}

/// A detected change.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Created { path: PathBuf, new: Entry },
    Deleted { path: PathBuf, old: Entry },
    Modified { path: PathBuf, old: Entry, new: Entry },
    Renamed { from: PathBuf, to: PathBuf, old: Entry, new: Entry },
}

/// Why a scan/check happened (reported in `fields.fim.trigger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Realtime,
    Rescan,
    Startup,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Trigger::Realtime => "realtime",
            Trigger::Rescan => "rescan",
            Trigger::Startup => "startup",
        }
    }
}

/// The scanning engine (synchronous; run on a blocking thread).
pub struct Engine {
    cfg: FimSettings,
    filter: GlobFilter,
    roots: Vec<Root>,
    state: PersistedState,
    state_dir: PathBuf,
    /// Paths that could not be read in the last operation.
    pub denied: BTreeMap<String, String>,
    pub truncated: bool,
    /// Configured paths that are not monitored, with the reason.
    refused: BTreeMap<String, String>,
    /// What the baseline covered when the settings were different: other files
    /// are new to the baseline, not to the host. Until the next full scan.
    before: Option<(Coverage, GlobFilter)>,
}

impl Engine {
    pub fn new(cfg: FimSettings, state_dir: PathBuf) -> Result<Self, CollectorError> {
        let filter = cfg.validate()?;
        let mut roots = Vec::new();
        let mut refused = BTreeMap::new();
        let mut push = |list: &[String], kind| {
            for path in util::local_roots(list, &mut refused) {
                if !roots.iter().any(|r: &Root| r.path == path) {
                    roots.push(Root { path, kind });
                }
            }
        };
        push(&cfg.paths, RootKind::Integrity);
        push(&cfg.suspicious_dirs, RootKind::Suspicious);
        push(&cfg.download_dirs, RootKind::Download);
        let mut state: PersistedState = util::load_state(&state_dir, STATE_FILE).unwrap_or_default();
        // forget entries that no longer belong to any configured root
        let rp: Vec<PathBuf> = roots.iter().map(|r| r.path.clone()).collect();
        state.entries.retain(|k, _| rp.iter().any(|r| util::is_under(Path::new(k), r)));
        state.baselined_roots.retain(|k| rp.iter().any(|r| util::path_key(r) == *k));
        let coverage = Coverage { include: cfg.include.clone(), exclude: cfg.exclude.clone(), recursive: cfg.recursive };
        let before = state.coverage.replace(coverage.clone()).filter(|b| *b != coverage);
        let before = before.and_then(|b| GlobFilter::new(&b.include, &b.exclude).ok().map(|f| (b, f)));
        let mut e = Engine { cfg, filter, roots, state, state_dir, denied: BTreeMap::new(), truncated: false, refused, before };
        // ... nor files the settings leave out now: nobody deleted them
        let mut entries = std::mem::take(&mut e.state.entries);
        entries.retain(|k, _| {
            let p = Path::new(k);
            e.root_for(p).is_some_and(|r| coverage.covers(&e.filter, p, &r.path))
        });
        e.state.entries = entries;
        Ok(e)
    }

    /// Root paths (for the watcher).
    pub fn root_paths(&self) -> Vec<PathBuf> {
        self.roots.iter().map(|r| r.path.clone()).collect()
    }

    /// Whether a baseline of a configured root exists (stored, or taken by a scan).
    pub fn has_baseline(&self) -> bool {
        !self.state.baselined_roots.is_empty()
    }

    /// Number of tracked files.
    pub fn tracked(&self) -> usize {
        self.state.entries.len()
    }

    pub fn persist(&self) -> std::io::Result<()> {
        util::save_state(&self.state_dir, STATE_FILE, &self.state)
    }

    /// Most specific root containing `path`.
    fn root_for(&self, path: &Path) -> Option<&Root> {
        self.roots.iter().filter(|r| util::is_under(path, &r.path)).max_by_key(|r| r.path.as_os_str().len())
    }

    fn wanted(&self, path: &Path) -> bool {
        if util::is_under(path, &self.state_dir) {
            return false;
        }
        self.root_for(path).is_some_and(|r| self.filter.covers(&r.path, path))
    }

    fn compute(&mut self, path: &Path, meta: &FileMeta, kind: RootKind, prev: Option<&Entry>, force_hash: bool) -> Entry {
        let mut e = Entry {
            size: meta.size,
            sha256: None,
            mode: meta.mode.clone(),
            owner: meta.owner.clone(),
            mtime: meta.mtime,
            exec: false,
            exec_bit: meta.exec_bit,
            magic: None,
            target: None,
        };
        if meta.is_symlink {
            e.target = std::fs::read_link(path).ok().map(|t| t.to_string_lossy().into_owned());
            return e;
        }
        if meta.is_special {
            // sockets, FIFOs and devices have no content to hash (opening a
            // FIFO could block); only metadata is tracked
            return e;
        }
        let unchanged = prev.is_some_and(|p| p.size == e.size && p.mtime == e.mtime && p.target.is_none());
        if unchanged && !force_hash {
            if let Some(p) = prev {
                e.sha256 = p.sha256.clone();
                e.magic = p.magic.clone();
                e.exec = p.magic.is_some() || e.exec_bit || util::executable_extension(path);
            }
            return e;
        }
        match util::read_head(path, 4) {
            Ok(h) => e.magic = util::executable_magic(&h).map(str::to_string),
            Err(err) => {
                self.note_error(path, &err);
            }
        }
        e.exec = e.magic.is_some() || e.exec_bit || util::executable_extension(path);
        let want_hash = match kind {
            RootKind::Integrity => true,
            RootKind::Suspicious | RootKind::Download => e.exec,
        };
        if want_hash && e.size <= self.cfg.max_file_size_bytes {
            match util::sha256_file(path) {
                Ok(h) => e.sha256 = Some(h),
                Err(err) => self.note_error(path, &err),
            }
        }
        e
    }

    fn note_error(&mut self, path: &Path, err: &std::io::Error) {
        if self.denied.len() < 1000 {
            self.denied.insert(util::path_key(path), err.to_string());
        }
    }

    /// Walk all roots. With `report = false` (initial baseline) nothing is
    /// reported for the walked roots, they are only recorded.
    pub fn full_scan(&mut self, force_hash: bool) -> Vec<Change> {
        self.denied.clear();
        self.truncated = false;
        let mut changes = Vec::new();
        let roots = self.roots.clone();
        for root in &roots {
            let key = util::path_key(&root.path);
            let report = self.state.baselined_roots.contains(&key);
            let mut seen = BTreeSet::new();
            self.walk(&root.path, root.kind, force_hash, report, &mut seen, &mut changes);
            // deletions: baseline entries under this root (and owned by it) not seen
            let gone: Vec<String> = self
                .state
                .entries
                .keys()
                .filter(|k| {
                    !seen.contains(*k)
                        && util::is_under(Path::new(k.as_str()), &root.path)
                        && self.root_for(Path::new(k.as_str())).is_some_and(|r| r.path == root.path)
                })
                .cloned()
                .collect();
            for k in gone {
                // An unreadable parent is not a deletion.
                if self.denied.keys().any(|d| util::is_under(Path::new(&k), Path::new(d))) {
                    continue;
                }
                if let Some(old) = self.state.entries.remove(&k)
                    && report
                {
                    changes.push(Change::Deleted { path: PathBuf::from(k), old });
                }
            }
            self.state.baselined_roots.insert(key);
        }
        self.before = None;
        pair_renames(changes)
    }

    fn walk(
        &mut self,
        start: &Path,
        kind: RootKind,
        force_hash: bool,
        report: bool,
        seen: &mut BTreeSet<String>,
        changes: &mut Vec<Change>,
    ) {
        let recursive = self.cfg.recursive;
        let state_dir = self.state_dir.clone();
        let filter = self.filter.clone();
        let mut it = walkdir::WalkDir::new(start).follow_links(false);
        if !recursive {
            it = it.max_depth(1);
        }
        let it = it.into_iter().filter_entry(|e| {
            let p = e.path();
            e.depth() == 0 || (!filter.excludes(p) && !util::is_under(p, &state_dir))
        });
        for entry in it {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    let p = err.path().map(Path::to_path_buf).unwrap_or_else(|| start.to_path_buf());
                    if let Some(io) = err.io_error()
                        && io.kind() != ErrorKind::NotFound
                    {
                        self.note_error(&p, io);
                    }
                    continue;
                }
            };
            if entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            // Excluded directories were skipped by the walk itself.
            if util::is_under(path, &state_dir) || !self.filter.allows(path) {
                continue;
            }
            // Files under a nested root are handled by that root's own walk.
            if self.root_for(path).is_some_and(|r| r.kind != kind) {
                continue;
            }
            let key = util::path_key(path);
            seen.insert(key.clone());
            let meta = match util::file_meta(path) {
                Ok(m) => m,
                Err(err) => {
                    if err.kind() != ErrorKind::NotFound {
                        self.note_error(path, &err);
                    }
                    continue;
                }
            };
            let prev = self.state.entries.get(&key).cloned();
            if prev.is_none() && self.state.entries.len() >= self.cfg.max_files {
                self.truncated = true;
                continue;
            }
            let new = self.compute(path, &meta, kind, prev.as_ref(), force_hash);
            match prev {
                None => {
                    let covered = self.before.as_ref().is_none_or(|(c, f)| self.root_for(path).is_some_and(|r| c.covers(f, path, &r.path)));
                    if report && covered {
                        changes.push(Change::Created { path: path.to_path_buf(), new: new.clone() });
                    }
                    self.state.entries.insert(key, new);
                }
                Some(old) if old != new => {
                    if report {
                        changes.push(Change::Modified { path: path.to_path_buf(), old, new: new.clone() });
                    }
                    self.state.entries.insert(key, new);
                }
                Some(_) => {}
            }
        }
    }

    /// Re-check specific paths (watcher hints) and explicit renames.
    pub fn check_paths(&mut self, paths: &BTreeSet<PathBuf>, renames: &[(PathBuf, PathBuf)]) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut extra = BTreeSet::new();
        for (from, to) in renames {
            let fk = util::path_key(from);
            match self.state.entries.get(&fk).cloned() {
                Some(old) if self.wanted(to) && to.is_file() => {
                    self.state.entries.remove(&fk);
                    let kind = self.root_for(to).map(|r| r.kind).unwrap_or(RootKind::Integrity);
                    if let Ok(meta) = util::file_meta(to) {
                        let new = self.compute(to, &meta, kind, Some(&old), false);
                        self.state.entries.insert(util::path_key(to), new.clone());
                        changes.push(Change::Renamed { from: from.clone(), to: to.clone(), old, new });
                    }
                }
                _ => {
                    extra.insert(from.clone());
                    extra.insert(to.clone());
                }
            }
        }
        for p in paths.iter().chain(extra.iter()) {
            self.check_one(p, &mut changes);
        }
        pair_renames(changes)
    }

    fn check_one(&mut self, path: &Path, changes: &mut Vec<Change>) {
        let Some(root) = self.root_for(path).cloned() else { return };
        if util::is_under(path, &self.state_dir) {
            return;
        }
        let report = self.state.baselined_roots.contains(&util::path_key(&root.path));
        match util::file_meta(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // the path itself or a whole directory below it disappeared
                let gone: Vec<String> =
                    self.state.entries.keys().filter(|k| util::is_under(Path::new(k.as_str()), path)).cloned().collect();
                for k in gone {
                    if let Some(old) = self.state.entries.remove(&k)
                        && report
                    {
                        changes.push(Change::Deleted { path: PathBuf::from(k), old });
                    }
                }
            }
            Err(e) => self.note_error(path, &e),
            Ok(m) if m.is_dir => {
                if self.filter.excludes(path) || !self.filter.reaches(&root.path, path) {
                    return;
                }
                let mut seen = BTreeSet::new();
                self.walk(path, root.kind, false, report, &mut seen, changes);
            }
            Ok(_) => {
                if !self.wanted(path) {
                    return;
                }
                let mut seen = BTreeSet::new();
                self.walk(path, root.kind, false, report, &mut seen, changes);
            }
        }
    }

    /// Convert changes into events according to the root kind policy.
    pub fn to_events(&self, changes: &[Change], trigger: Trigger) -> Vec<Event> {
        changes.iter().filter_map(|c| self.event_for(c, trigger)).collect()
    }

    fn event_for(&self, c: &Change, trigger: Trigger) -> Option<Event> {
        let path = match c {
            Change::Created { path, .. } | Change::Deleted { path, .. } | Change::Modified { path, .. } => path,
            Change::Renamed { to, .. } => to,
        };
        let root = self.root_for(path)?;
        let kind = root.kind;
        let (action, sev, mut tags, msg): (&str, Severity, Vec<&str>, String);
        let mut info = FileInfo { path: util::path_key(path), ..Default::default() };
        let cur = match c {
            Change::Created { new, .. } => Some(new),
            Change::Modified { new, .. } => Some(new),
            Change::Renamed { new, .. } => Some(new),
            Change::Deleted { .. } => None,
        };
        let old = match c {
            Change::Deleted { old, .. } | Change::Modified { old, .. } | Change::Renamed { old, .. } => Some(old),
            Change::Created { .. } => None,
        };
        if let Some(n) = cur {
            info.size = Some(n.size);
            info.sha256 = n.sha256.clone();
            info.mode = n.mode.clone();
            info.owner = n.owner.clone();
            info.mtime = n.mtime;
            info.executable = Some(n.exec);
        }
        if let Some(o) = old {
            info.old_sha256 = o.sha256.clone();
            if cur.is_none() {
                info.size = Some(o.size);
                info.mode = o.mode.clone();
                info.owner = o.owner.clone();
                info.executable = Some(o.exec);
            }
        }
        let exec_now = cur.is_some_and(|n| n.exec);
        let parent_ww = path.parent().is_some_and(util::dir_world_writable);
        match c {
            Change::Created { .. } => {
                action = "file_create";
                match kind {
                    RootKind::Integrity => {
                        sev = if exec_now { Severity::Medium } else { Severity::Low };
                        tags = vec![];
                        msg = format!("file created: {}", path.display());
                    }
                    RootKind::Suspicious => {
                        if !exec_now {
                            return None;
                        }
                        sev = Severity::High;
                        tags = vec!["suspicious_executable", "temp_dir"];
                        msg = format!("executable created in temp/world-writable location: {}", path.display());
                    }
                    RootKind::Download => {
                        sev = if exec_now { Severity::Medium } else { Severity::Info };
                        tags = if exec_now { vec!["download", "suspicious_download"] } else { vec!["download"] };
                        msg = format!("new file in download directory: {}", path.display());
                    }
                }
            }
            Change::Deleted { .. } => {
                if kind != RootKind::Integrity {
                    return None;
                }
                action = "file_delete";
                sev = if old.is_some_and(|o| o.exec) { Severity::Medium } else { Severity::Low };
                tags = vec![];
                msg = format!("file deleted: {}", path.display());
            }
            Change::Renamed { from, .. } => {
                info.old_path = Some(util::path_key(from));
                if kind != RootKind::Integrity && !exec_now {
                    return None;
                }
                action = "file_rename";
                sev = if kind == RootKind::Suspicious { Severity::High } else { Severity::Low };
                tags = if kind == RootKind::Suspicious { vec!["suspicious_executable", "temp_dir"] } else { vec![] };
                msg = format!("file renamed: {} -> {}", from.display(), path.display());
            }
            Change::Modified { old, new, .. } => {
                let content = old.sha256.is_some() && new.sha256.is_some() && old.sha256 != new.sha256;
                let content_unknown = (old.sha256.is_none() || new.sha256.is_none()) && (old.size != new.size || old.mtime != new.mtime);
                let perm = old.mode != new.mode || old.owner != new.owner;
                let target = old.target != new.target;
                let exec_added = !old.exec_bit && new.exec_bit;
                if perm {
                    info.old_mode = old.mode.clone();
                }
                if kind != RootKind::Integrity {
                    // only executables matter outside integrity roots
                    let became_exec = !old.exec && new.exec;
                    if !(became_exec || (new.exec && (content || exec_added))) {
                        return None;
                    }
                }
                if content {
                    action = "integrity_violation";
                    sev = if kind == RootKind::Integrity && !new.exec { Severity::Medium } else { Severity::High };
                    tags = vec![];
                    msg = format!("content changed (sha256 differs from baseline): {}", path.display());
                } else if perm && !content_unknown && !target {
                    action = "file_permission_change";
                    sev = if exec_added { Severity::Medium } else { Severity::Low };
                    tags = vec![];
                    msg = format!(
                        "permissions/owner changed: {} ({} -> {})",
                        path.display(),
                        old.mode.as_deref().unwrap_or("?"),
                        new.mode.as_deref().unwrap_or("?")
                    );
                } else if content_unknown || target || perm {
                    action = "file_modify";
                    sev = Severity::Low;
                    tags = if target { vec!["symlink"] } else { vec![] };
                    msg = format!("file modified: {}", path.display());
                } else {
                    // mtime-only change with identical hash: not reported
                    return None;
                }
                if exec_added {
                    tags.push("exec_bit_added");
                }
                if kind == RootKind::Suspicious {
                    tags.extend(["suspicious_executable", "temp_dir"]);
                }
                if kind == RootKind::Download {
                    tags.extend(["download", "suspicious_download"]);
                }
                if target {
                    let mut ev = self.base_event(action, sev, msg, info, root, trigger, &tags, parent_ww);
                    ev = ev.field("fim.old_target", json!(old.target)).field("fim.target", json!(new.target));
                    return Some(ev);
                }
            }
        }
        let mut ev = self.base_event(action, sev, msg, info, root, trigger, &tags, parent_ww);
        if let Some(m) = cur.and_then(|n| n.magic.clone()) {
            ev = ev.field("fim.magic", m);
        }
        Some(ev)
    }

    #[allow(clippy::too_many_arguments)]
    fn base_event(
        &self,
        action: &str,
        sev: Severity,
        msg: String,
        info: FileInfo,
        root: &Root,
        trigger: Trigger,
        tags: &[&str],
        parent_ww: bool,
    ) -> Event {
        let mut ev = Event::new(ID, EventCategory::File, action)
            .severity(sev)
            .message(msg)
            .source(EventSource { kind: "fim".into(), name: Some(util::path_key(&root.path)), ..Default::default() })
            .field("fim.root", util::path_key(&root.path))
            .field(
                "fim.root_kind",
                match root.kind {
                    RootKind::Integrity => "integrity",
                    RootKind::Suspicious => "suspicious",
                    RootKind::Download => "download",
                },
            )
            .field("fim.trigger", trigger.as_str())
            .file(info);
        for t in tags {
            if !ev.tags.iter().any(|x| x == t) {
                ev.tags.push(t.to_string());
            }
        }
        if parent_ww && ev.file.as_ref().and_then(|f| f.executable) == Some(true) {
            ev.tags.push("world_writable_dir".into());
        }
        ev
    }
}

/// Turn a delete + create of identical content in one batch into a rename.
fn pair_renames(changes: Vec<Change>) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::with_capacity(changes.len());
    let mut deleted: Vec<(PathBuf, Entry)> = Vec::new();
    let mut created: Vec<(PathBuf, Entry)> = Vec::new();
    for c in changes {
        match c {
            Change::Deleted { path, old } if old.sha256.is_some() => deleted.push((path, old)),
            Change::Created { path, new } if new.sha256.is_some() => created.push((path, new)),
            other => out.push(other),
        }
    }
    for (dpath, old) in deleted {
        let matches: Vec<usize> =
            created.iter().enumerate().filter(|(_, (_, n))| n.sha256 == old.sha256 && n.size == old.size).map(|(i, _)| i).collect();
        if matches.len() == 1 {
            let (to, new) = created.remove(matches[0]);
            out.push(Change::Renamed { from: dpath, to, old, new });
        } else {
            out.push(Change::Deleted { path: dpath, old });
        }
    }
    out.extend(created.into_iter().map(|(path, new)| Change::Created { path, new }));
    out
}

/// The `agent.fim` collector.
#[derive(Debug, Default)]
pub struct FimCollector;

#[async_trait]
impl Collector for FimCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "File integrity monitoring",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "SHA-256 baseline of critical files with real-time change detection, periodic verification, and \
             detection of executables appearing in temp and download directories.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.enabled_by_default = true;
        m.capabilities = [
            "file.integrity",
            "file.realtime",
            "file.rescan",
            "file.permissions",
            "file.suspicious_executable",
            "file.download_monitoring",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        m.permissions = vec!["read:configured paths (root/Administrator for system directories)".into()];
        let strs = json!({"type": "array", "items": {"type": "string"}});
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Absolute files/directories under integrity monitoring; %VAR% and ${VAR} are expanded"},
                "recursive": {"type": "boolean", "default": true},
                "include": strs.clone(),
                "exclude": strs.clone(),
                "max_file_size_bytes": {"type": "integer", "minimum": 0, "default": 52428800},
                "rescan_interval_secs": {"type": "integer", "minimum": 0, "default": 3600, "description": "0 disables periodic rescans (requires realtime)"},
                "full_hash_on_rescan": {"type": "boolean", "default": true},
                "debounce_ms": {"type": "integer", "minimum": 0, "maximum": 60000, "default": 500},
                "realtime": {"type": "boolean", "default": true},
                "suspicious_dirs": strs.clone(),
                "download_dirs": strs,
                "max_files": {"type": "integer", "minimum": 1, "default": 200000}
            }
        });
        let d = FimSettings::default();
        m.default_settings = json!({
            "paths": d.paths, "recursive": d.recursive, "include": d.include, "exclude": d.exclude,
            "max_file_size_bytes": d.max_file_size_bytes, "rescan_interval_secs": d.rescan_interval_secs,
            "full_hash_on_rescan": d.full_hash_on_rescan, "debounce_ms": d.debounce_ms, "realtime": d.realtime,
            "suspicious_dirs": d.suspicious_dirs, "download_dirs": d.download_dirs, "max_files": d.max_files
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: FimSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("file.integrity", e.to_string())],
        };
        let paths: Vec<PathBuf> =
            cfg.paths.iter().chain(&cfg.suspicious_dirs).chain(&cfg.download_dirs).map(|p| PathBuf::from(util::expand_env(p))).collect();
        let (mut ok, mut missing, mut denied) = (0, Vec::new(), Vec::new());
        for p in &paths {
            match util::check_local(&p.to_string_lossy()).and_then(|()| util::probe_readable(p).map_err(|e| e.to_string())) {
                Ok(true) => ok += 1,
                Ok(false) => missing.push(p.display().to_string()),
                Err(e) => denied.push(format!("{} ({e})", p.display())),
            }
        }
        let mut caps = Vec::new();
        let integrity = if ok == 0 {
            Capability::unavailable(
                "file.integrity",
                format!("no configured path is readable; denied: [{}], missing: [{}]", denied.join(", "), missing.join(", ")),
            )
        } else if !denied.is_empty() {
            Capability::limited(
                "file.integrity",
                "sha256-baseline",
                format!("unreadable without elevated privileges: {}", denied.join(", ")),
            )
            .privileged()
        } else {
            Capability::supported("file.integrity", "sha256-baseline")
        };
        caps.push(integrity);
        caps.push(if !cfg.realtime {
            Capability::unavailable("file.realtime", "disabled by settings (realtime = false); rescans only")
        } else {
            match notify::recommended_watcher(|_res: notify::Result<notify::Event>| {}) {
                Ok(_) => Capability::supported("file.realtime", watch::mechanism()),
                Err(e) => Capability::limited("file.realtime", "rescan", format!("native watcher unavailable: {e}")),
            }
        });
        caps.push(if cfg.rescan_interval_secs > 0 {
            Capability::supported("file.rescan", "polling")
        } else {
            Capability::unavailable("file.rescan", "disabled by settings (rescan_interval_secs = 0)")
        });
        caps.push(if cfg!(unix) {
            Capability::supported("file.permissions", "stat")
        } else {
            Capability::limited(
                "file.permissions",
                "attributes",
                "only file attributes are compared on Windows; ACL/owner changes come from windows.filesystem",
            )
        });
        caps.push(if cfg!(unix) {
            Capability::supported("file.suspicious_executable", "magic+mode")
        } else {
            Capability::limited(
                "file.suspicious_executable",
                "magic+extension",
                "no exec bit on Windows: detection by PE/script magic and extension only",
            )
        });
        caps.push(if cfg.download_dirs.is_empty() {
            Capability::unavailable("file.download_monitoring", "no download_dirs configured")
        } else {
            Capability::supported("file.download_monitoring", "magic+mode")
        });
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: FimSettings = util::parse_settings(ID, &ctx.settings)?;
        let debounce = Duration::from_millis(cfg.debounce_ms);
        let rescan = (cfg.rescan_interval_secs > 0).then(|| Duration::from_secs(cfg.rescan_interval_secs));
        let realtime = cfg.realtime;
        let state_dir = ctx.state_dir.clone();
        let engine = Engine::new(cfg, state_dir)?;

        // Start the watcher before the initial scan so nothing slips through.
        let mut watcher = if realtime {
            match FsWatcher::start(&engine.root_paths(), engine.cfg.recursive) {
                Ok(w) => Some(w),
                Err(e) => {
                    ctx.health.error(format!("native watcher unavailable, rescans only: {e}"));
                    None
                }
            }
        } else {
            None
        };

        let stored_baseline = engine.has_baseline();
        let (mut engine, changes) = blocking(engine, |e| e.full_scan(false)).await?;
        emit_all(&ctx, &engine, &changes, Trigger::Startup).await?;
        persist(&ctx, &engine);
        report_health(&ctx, &engine, watcher.as_ref());
        tracing::info!(module = ID, files = engine.tracked(), stored_baseline, changes = changes.len(), "baseline ready");

        let mut deb = Debouncer::new(debounce);
        let mut next_rescan = rescan.map(|d| tokio::time::Instant::now() + d);
        loop {
            let overflow = watcher.as_ref().is_some_and(|w| w.take_overflow());
            if overflow {
                next_rescan = Some(tokio::time::Instant::now());
            }
            tokio::select! {
                _ = ctx.cancel.cancelled() => break,
                msg = async { match watcher.as_mut() { Some(w) => w.recv().await, None => std::future::pending().await } } => {
                    match msg {
                        Some(c) => deb.push(c),
                        None => { watcher = None; ctx.health.error("watcher stopped; continuing with rescans"); }
                    }
                }
                _ = watch::sleep_until_opt(deb.deadline()) => {
                    let (paths, renames) = deb.take();
                    let (e, changes) = blocking(engine, move |e| e.check_paths(&paths, &renames)).await?;
                    engine = e;
                    if !changes.is_empty() {
                        emit_all(&ctx, &engine, &changes, Trigger::Realtime).await?;
                        persist(&ctx, &engine);
                    }
                }
                _ = watch::sleep_until_opt(next_rescan) => {
                    let force = engine.cfg.full_hash_on_rescan;
                    let (e, changes) = blocking(engine, move |e| e.full_scan(force)).await?;
                    engine = e;
                    emit_all(&ctx, &engine, &changes, Trigger::Rescan).await?;
                    persist(&ctx, &engine);
                    if let Some(w) = watcher.as_mut() {
                        for r in engine.root_paths() {
                            w.add(&r, engine.cfg.recursive);
                        }
                    }
                    report_health(&ctx, &engine, watcher.as_ref());
                    next_rescan = rescan.map(|d| tokio::time::Instant::now() + d);
                }
            }
        }
        persist(&ctx, &engine);
        Ok(())
    }
}

async fn blocking<R: Send + 'static>(
    mut engine: Engine,
    f: impl FnOnce(&mut Engine) -> R + Send + 'static,
) -> Result<(Engine, R), CollectorError> {
    tokio::task::spawn_blocking(move || {
        let r = f(&mut engine);
        (engine, r)
    })
    .await
    .map_err(CollectorError::other)
}

async fn emit_all(ctx: &CollectorContext, engine: &Engine, changes: &[Change], t: Trigger) -> Result<(), CollectorError> {
    for ev in engine.to_events(changes, t) {
        ctx.sink.emit(ev).await?;
    }
    Ok(())
}

fn persist(ctx: &CollectorContext, engine: &Engine) {
    if let Err(e) = engine.persist() {
        ctx.health.error(format!("cannot persist baseline in {}: {e}", ctx.state_dir.display()));
    }
}

fn report_health(ctx: &CollectorContext, engine: &Engine, watcher: Option<&FsWatcher>) {
    let mut problems: Vec<String> = engine.refused.iter().map(|(p, e)| format!("{p}: {e}")).collect();
    if !engine.denied.is_empty() {
        let sample: Vec<String> = engine.denied.iter().take(3).map(|(p, e)| format!("{p}: {e}")).collect();
        problems.push(format!("{} path(s) unreadable (e.g. {})", engine.denied.len(), sample.join("; ")));
    }
    if engine.truncated {
        problems.push(format!("max_files ({}) reached; some files are not tracked", engine.cfg.max_files));
    }
    if let Some(w) = watcher {
        let failed: Vec<String> = w.failed.iter().filter(|(p, _)| p.exists()).map(|(p, e)| format!("{}: {e}", p.display())).collect();
        if !failed.is_empty() {
            problems.push(format!("not watched in real time (rescan only): {}", failed.join("; ")));
        }
    }
    if problems.is_empty() {
        ctx.health.healthy();
    } else {
        ctx.health.degraded(problems.join(" | "));
    }
}

const DOCS: &str = r#"# File integrity monitoring (`agent.fim`)

Keeps a SHA-256 baseline (size, mode, owner, mtime, executable magic) of
every file under `paths`, persisted in the module state directory. Changes
are detected in real time through the native watcher (inotify on Linux,
ReadDirectoryChangesW on Windows, debounced by `debounce_ms`) and by a full
rescan every `rescan_interval_secs` (re-hashing everything when
`full_hash_on_rescan`), so changes made while the agent was stopped or
missed by the watcher are still reported.

| action | when |
|---|---|
| `file_create` / `file_delete` | file appeared / disappeared under an integrity root |
| `file_rename` | rename seen by the watcher, or delete+create of identical content in one batch |
| `integrity_violation` | SHA-256 differs from the baseline (`file.old_sha256` / `file.sha256`) |
| `file_modify` | size/mtime changed for a file that is not hashed (larger than `max_file_size_bytes`), or a symlink target changed |
| `file_permission_change` | mode or owner changed (`file.old_mode` / `file.mode`); tag `exec_bit_added` |

The baseline is updated after each report, so one change is reported once.
The first run builds the baseline silently.

**Suspicious locations** (`suspicious_dirs`, default `/tmp`, `/var/tmp`,
`/dev/shm` / `%SystemRoot%\Temp`, `%PUBLIC%`): only files that look
executable (ELF/PE/Mach-O/`#!` magic, exec bit, executable extension) are
reported, with `file.executable = true` and tags `suspicious_executable`,
`temp_dir` (`world_writable_dir` when the parent is world-writable).

**Download directories** (`download_dirs`): every new file is reported
(tag `download`); executables additionally get `suspicious_download`.

Unreadable paths do not stop the module: they are listed in the health
detail (state `degraded`) and in the `file.integrity` capability (`limited`).
Raw native change streams are provided by `windows.filesystem` /
`linux.filesystem`; this module adds baselining and hashing on top.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(sha: &str, mode: &str) -> Entry {
        Entry {
            size: 3,
            sha256: Some(sha.into()),
            mode: Some(mode.into()),
            owner: None,
            mtime: None,
            exec: false,
            exec_bit: false,
            magic: None,
            target: None,
        }
    }

    #[test]
    fn rename_pairing() {
        let a = entry("aa", "0644");
        let changes = vec![
            Change::Deleted { path: "/r/a".into(), old: a.clone() },
            Change::Created { path: "/r/b".into(), new: a.clone() },
            Change::Created { path: "/r/c".into(), new: entry("cc", "0644") },
        ];
        let out = pair_renames(changes);
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|c| matches!(c, Change::Renamed { from, to, .. } if from == Path::new("/r/a") && to == Path::new("/r/b"))));
        // ambiguous match stays delete + create
        let out = pair_renames(vec![
            Change::Deleted { path: "/r/a".into(), old: a.clone() },
            Change::Created { path: "/r/b".into(), new: a.clone() },
            Change::Created { path: "/r/c".into(), new: a.clone() },
        ]);
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn modification_classification() {
        let dir = tempfile::tempdir().unwrap();
        let root = util::canonical_or_same(dir.path());
        let cfg =
            FimSettings { paths: vec![util::path_key(&root)], suspicious_dirs: vec![], download_dirs: vec![], ..FimSettings::default() };
        let state = tempfile::tempdir().unwrap();
        let eng = Engine::new(cfg, state.path().to_path_buf()).unwrap();
        let p = root.join("f");
        let table: Vec<(Entry, Entry, Option<&str>)> = vec![
            (entry("aa", "0644"), entry("bb", "0644"), Some("integrity_violation")),
            (entry("aa", "0644"), entry("aa", "0600"), Some("file_permission_change")),
            (entry("aa", "0644"), Entry { mtime: Some(Utc::now()), ..entry("aa", "0644") }, None),
            (Entry { sha256: None, ..entry("aa", "0644") }, Entry { sha256: None, size: 9, ..entry("aa", "0644") }, Some("file_modify")),
        ];
        for (old, new, want) in table {
            let evs = eng.to_events(&[Change::Modified { path: p.clone(), old, new }], Trigger::Realtime);
            assert_eq!(evs.first().map(|e| e.action.as_str()), want);
        }
    }

    #[test]
    fn changed_filters_report_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = util::canonical_or_same(dir.path()).join("r");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        for n in ["a.conf", "b.txt", "sub/c.conf"] {
            std::fs::write(root.join(n), n).unwrap();
        }
        let start = |include: &[&str], exclude: &[&str], recursive: bool| {
            let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
            let cfg = FimSettings {
                paths: vec![util::path_key(&root)],
                suspicious_dirs: vec![],
                download_dirs: vec![],
                include: v(include),
                exclude: v(exclude),
                recursive,
                ..FimSettings::default()
            };
            Engine::new(cfg, dir.path().join("state")).unwrap()
        };
        let mut e = start(&[], &[], true);
        assert!(e.full_scan(true).is_empty());
        e.persist().unwrap();
        for (include, exclude, recursive, tracked) in
            [(vec!["**/*.conf"], vec![], true, 2), (vec![], vec!["**/sub"], true, 2), (vec![], vec![], false, 2), (vec![], vec![], true, 3)]
        {
            let mut e = start(&include, &exclude, recursive);
            assert_eq!(e.full_scan(true), [], "{include:?} {exclude:?} {recursive}");
            assert_eq!(e.tracked(), tracked);
            e.persist().unwrap();
        }
        // With unchanged settings both are reported.
        std::fs::write(root.join("new.conf"), "n").unwrap();
        std::fs::remove_file(root.join("b.txt")).unwrap();
        assert_eq!(start(&[], &[], true).full_scan(true).len(), 2);
        // Wider settings hide only what they add.
        let mut e = start(&["**/*.conf"], &[], true);
        let c = e.full_scan(true);
        assert!(matches!(&c[..], [Change::Created { path, .. }] if path.ends_with("new.conf")), "{c:?}");
    }

    /// The file was a regular one when it was looked at.
    #[cfg(unix)]
    #[test]
    fn fifo_in_place_of_a_file_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let root = util::canonical_or_same(dir.path());
        let p = root.join("f");
        std::fs::write(&p, b"abc").unwrap();
        let cfg =
            FimSettings { paths: vec![util::path_key(&root)], suspicious_dirs: vec![], download_dirs: vec![], ..FimSettings::default() };
        let mut eng = Engine::new(cfg, root.join("state")).unwrap();
        let meta = util::file_meta(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(eng.compute(&p, &meta, RootKind::Integrity, None, true).sha256));
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).expect("blocked by the FIFO"), None);
    }

    #[test]
    fn settings_validation() {
        let m = FimCollector.manifest();
        m.validate().unwrap();
        let d: FimSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        let e = util::parse_settings::<FimSettings>(ID, &json!({"path": ["/etc"]})).unwrap_err();
        assert!(e.to_string().contains("unknown field `path`"));
        let rel: FimSettings = util::parse_settings(ID, &json!({"paths": ["etc"]})).unwrap();
        assert!(rel.validate().unwrap_err().to_string().contains("absolute"));
        let g: FimSettings = util::parse_settings(ID, &json!({"paths": ["/etc"], "exclude": ["["]})).unwrap();
        assert!(g.validate().is_err());
    }
}
