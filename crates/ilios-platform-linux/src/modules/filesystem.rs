//! `linux.filesystem` — file change events through native inotify.

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, FileInfo, FileSystemMonitor,
    ModuleManifest, Outcome, ProbeEnv, Severity,
};
use serde::Deserialize;
use serde_json::json;

use crate::util::{manifest, mode_str, parse_settings, read_trim, user_name};

pub const ID: &str = "linux.filesystem";

// ---------------------------------------------------------------------------
// inotify wrapper
// ---------------------------------------------------------------------------

/// One decoded `struct inotify_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: Option<Vec<u8>>,
}

/// Decode a buffer of inotify events.
pub fn parse_events(buf: &[u8]) -> Vec<RawEvent> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= buf.len() {
        let rd = |i: usize| -> [u8; 4] { buf[off + i..off + i + 4].try_into().unwrap_or([0; 4]) };
        let wd = i32::from_ne_bytes(rd(0));
        let mask = u32::from_ne_bytes(rd(4));
        let cookie = u32::from_ne_bytes(rd(8));
        let len = u32::from_ne_bytes(rd(12)) as usize;
        if off + 16 + len > buf.len() {
            break;
        }
        let name = (len > 0).then(|| {
            let raw = &buf[off + 16..off + 16 + len];
            raw[..raw.iter().position(|b| *b == 0).unwrap_or(raw.len())].to_vec()
        });
        out.push(RawEvent { wd, mask, cookie, name });
        off += 16 + len;
    }
    out
}

struct Inotify {
    fd: OwnedFd,
}

impl Inotify {
    fn new() -> io::Result<Self> {
        // SAFETY: inotify_init1 has no memory preconditions; result checked.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor we own.
        Ok(Inotify { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    fn add_watch(&self, path: &Path, mask: u32) -> io::Result<i32> {
        let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: valid fd and NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), mask) };
        if wd < 0 { Err(io::Error::last_os_error()) } else { Ok(wd) }
    }

    fn rm_watch(&self, wd: i32) {
        // SAFETY: valid fd; an invalid wd only yields EINVAL.
        unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
    }

    /// Wait up to `timeout_ms` and read all queued events.
    fn read(&self, buf: &mut [u8], timeout_ms: i32) -> io::Result<Vec<RawEvent>> {
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::EINTR) { Ok(Vec::new()) } else { Err(e) };
        }
        if r == 0 {
            return Ok(Vec::new());
        }
        let mut all = Vec::new();
        loop {
            // SAFETY: buffer valid for buf.len() bytes.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR)) {
                    break;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            all.extend(parse_events(&buf[..n as usize]));
            if all.len() > 50_000 {
                break;
            }
        }
        Ok(all)
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub paths: Vec<String>,
    pub recursive: bool,
    pub max_depth: usize,
    /// Glob patterns (`*`, `?`) matched against the file name and the full path.
    pub exclude: Vec<String>,
    /// Upper bound of files whose mode/owner is remembered for attribute diffs.
    pub max_tracked_files: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            paths: DEFAULT_PATHS.iter().map(|s| s.to_string()).collect(),
            recursive: true,
            max_depth: 16,
            exclude: vec!["*.swp".into(), "*.swx".into(), "*.swpx".into(), "4913".into()],
            max_tracked_files: 200_000,
        }
    }
}

const DEFAULT_PATHS: &[&str] = &["/etc", "/usr/local/bin", "/usr/local/sbin", "/root/.ssh", "/var/spool/cron"];

/// Minimal glob matcher supporting `*` and `?`.
pub fn glob_match(pat: &str, s: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn excluded(cfg: &Config, path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let full = path.display().to_string();
    cfg.exclude.iter().any(|p| glob_match(p, &name) || glob_match(p, &full))
}

// ---------------------------------------------------------------------------
// Watcher
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Meta {
    mode: u32,
    uid: u32,
    gid: u32,
    is_dir: bool,
}

fn lmeta(p: &Path) -> Option<(Meta, std::fs::Metadata)> {
    let m = std::fs::symlink_metadata(p).ok()?;
    Some((Meta { mode: m.mode(), uid: m.uid(), gid: m.gid(), is_dir: m.is_dir() }, m))
}

const WATCH_MASK: u32 = libc::IN_CREATE
    | libc::IN_CLOSE_WRITE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_DONT_FOLLOW
    | libc::IN_EXCL_UNLINK;

struct Watcher {
    ino: Inotify,
    cfg: Config,
    wd_path: HashMap<i32, PathBuf>,
    path_wd: HashMap<PathBuf, i32>,
    meta: HashMap<PathBuf, Meta>,
    pending_moves: HashMap<u32, (PathBuf, bool, Instant)>,
    fresh: HashMap<PathBuf, Instant>,
    limit_hit: bool,
    out: Vec<Event>,
}

impl Watcher {
    fn root_of(&self, p: &Path) -> Option<String> {
        self.cfg.paths.iter().find(|r| p.starts_with(r)).cloned()
    }

    fn file_event(&self, action: &str, path: &Path, old_path: Option<&Path>, sev: Severity) -> Event {
        let m = std::fs::symlink_metadata(path).ok();
        let mut fi =
            FileInfo { path: path.display().to_string(), old_path: old_path.map(|p| p.display().to_string()), ..Default::default() };
        if let Some(m) = &m {
            fi.size = m.is_file().then_some(m.len());
            fi.owner = user_name(m.uid()).or_else(|| Some(m.uid().to_string()));
            fi.mode = Some(mode_str(m.mode()));
            fi.executable = m.is_file().then_some(m.mode() & 0o111 != 0);
            fi.mtime = m.modified().ok().map(chrono::DateTime::<chrono::Utc>::from);
        }
        let mut ev = Event::new(ID, EventCategory::File, action)
            .severity(sev)
            .outcome(Outcome::Success)
            .message(match old_path {
                Some(o) => format!("{action} {} → {}", o.display(), path.display()),
                None => format!("{action} {}", path.display()),
            })
            .source(EventSource { kind: "inotify".into(), name: self.root_of(path), ..Default::default() });
        if m.as_ref().is_some_and(|m| m.is_dir()) {
            ev.fields.insert("is_dir".into(), true.into());
        }
        ev.file = Some(fi);
        ev
    }

    /// Watch `dir` (and below when recursive). `report` emits creates for
    /// entries found (used for directories created/moved in at runtime).
    fn add_tree(&mut self, dir: &Path, depth: usize, report: bool) {
        if self.limit_hit || excluded(&self.cfg, dir) {
            return;
        }
        match self.ino.add_watch(dir, WATCH_MASK | libc::IN_ONLYDIR) {
            Ok(wd) => {
                if let Some(old) = self.wd_path.insert(wd, dir.to_path_buf()) {
                    self.path_wd.remove(&old);
                }
                self.path_wd.insert(dir.to_path_buf(), wd);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                self.limit_hit = true;
                let max = read_trim("/proc/sys/fs/inotify/max_user_watches").unwrap_or_default();
                let mut ev = Event::new(ID, EventCategory::File, "watch_limit_reached")
                    .severity(Severity::Medium)
                    .outcome(Outcome::Failure)
                    .message(format!(
                        "inotify watch limit reached at {} ({} watches, fs.inotify.max_user_watches={max}); directories below are not monitored",
                        dir.display(),
                        self.wd_path.len()
                    ))
                    .source(EventSource { kind: "inotify".into(), ..Default::default() });
                ev.fields.insert("max_user_watches".into(), max.into());
                ev.fields.insert("watches".into(), self.wd_path.len().into());
                self.out.push(ev);
                return;
            }
            Err(_) => return,
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if excluded(&self.cfg, &p) {
                continue;
            }
            let Some((m, _)) = lmeta(&p) else { continue };
            if self.meta.len() < self.cfg.max_tracked_files {
                self.meta.insert(p.clone(), m);
            }
            if report {
                let mut ev = self.file_event("file_create", &p, None, Severity::Low);
                ev.fields.insert("detected_by".into(), "directory_scan".into());
                self.out.push(ev);
            }
            if m.is_dir && self.cfg.recursive && depth < self.cfg.max_depth {
                self.add_tree(&p, depth + 1, report);
            }
        }
    }

    fn remove_tree(&mut self, dir: &Path) {
        let wds: Vec<(i32, PathBuf)> = self.wd_path.iter().filter(|(_, p)| p.starts_with(dir)).map(|(w, p)| (*w, p.clone())).collect();
        for (wd, p) in wds {
            self.ino.rm_watch(wd);
            self.wd_path.remove(&wd);
            self.path_wd.remove(&p);
        }
        self.meta.retain(|p, _| !p.starts_with(dir));
    }

    fn rename_tree(&mut self, from: &Path, to: &Path) {
        for p in self.wd_path.values_mut() {
            if let Ok(rest) = p.strip_prefix(from) {
                *p = to.join(rest);
            }
        }
        self.path_wd = self.wd_path.iter().map(|(w, p)| (p.clone(), *w)).collect();
        let moved: Vec<(PathBuf, Meta)> = self.meta.iter().filter(|(p, _)| p.starts_with(from)).map(|(p, m)| (p.clone(), *m)).collect();
        for (p, m) in moved {
            self.meta.remove(&p);
            if let Ok(rest) = p.strip_prefix(from) {
                self.meta.insert(to.join(rest), m);
            }
        }
    }

    fn handle(&mut self, e: RawEvent) {
        if e.mask & libc::IN_Q_OVERFLOW != 0 {
            self.rescan("inotify queue overflow: events were lost");
            return;
        }
        if e.mask & libc::IN_IGNORED != 0 {
            if let Some(p) = self.wd_path.remove(&e.wd) {
                self.path_wd.remove(&p);
            }
            return;
        }
        let Some(dir) = self.wd_path.get(&e.wd).cloned() else { return };
        let Some(name) = e.name else {
            // Events on the watched directory itself.
            if e.mask & libc::IN_DELETE_SELF != 0 && self.cfg.paths.iter().any(|r| Path::new(r) == dir) {
                let ev = self.file_event("file_delete", &dir, None, Severity::High);
                self.out.push(ev);
            }
            return;
        };
        let path = dir.join(std::ffi::OsStr::from_bytes(&name));
        if excluded(&self.cfg, &path) {
            return;
        }
        let is_dir = e.mask & libc::IN_ISDIR != 0;
        if e.mask & libc::IN_CREATE != 0 {
            let ev = self.file_event("file_create", &path, None, Severity::Low);
            self.out.push(ev);
            if let Some((m, _)) = lmeta(&path)
                && self.meta.len() < self.cfg.max_tracked_files
            {
                self.meta.insert(path.clone(), m);
            }
            if is_dir && self.cfg.recursive {
                // Entries created before the watch existed are reported by the scan.
                self.add_tree(&path, 1, true);
            } else {
                self.fresh.insert(path, Instant::now());
            }
        } else if e.mask & libc::IN_CLOSE_WRITE != 0 {
            if self.fresh.remove(&path).is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                return;
            }
            let ev = self.file_event("file_modify", &path, None, Severity::Low);
            self.out.push(ev);
        } else if e.mask & libc::IN_DELETE != 0 {
            self.fresh.remove(&path);
            let mut ev = self.file_event("file_delete", &path, None, Severity::Low);
            if let Some(m) = self.meta.remove(&path)
                && let Some(f) = ev.file.as_mut()
            {
                f.mode = Some(mode_str(m.mode));
            }
            if is_dir {
                ev.fields.insert("is_dir".into(), true.into());
            }
            self.out.push(ev);
        } else if e.mask & libc::IN_MOVED_FROM != 0 {
            self.pending_moves.insert(e.cookie, (path, is_dir, Instant::now()));
        } else if e.mask & libc::IN_MOVED_TO != 0 {
            match self.pending_moves.remove(&e.cookie) {
                Some((old, was_dir, _)) => {
                    if was_dir {
                        self.rename_tree(&old, &path);
                    } else if let Some(m) = self.meta.remove(&old) {
                        self.meta.insert(path.clone(), m);
                    }
                    let ev = self.file_event("file_rename", &path, Some(&old), Severity::Low);
                    self.out.push(ev);
                }
                None => {
                    let mut ev = self.file_event("file_create", &path, None, Severity::Low);
                    ev.fields.insert("moved_in".into(), true.into());
                    self.out.push(ev);
                    if let Some((m, _)) = lmeta(&path) {
                        self.meta.insert(path.clone(), m);
                    }
                    if is_dir && self.cfg.recursive {
                        self.add_tree(&path, 1, true);
                    }
                }
            }
        } else if e.mask & libc::IN_ATTRIB != 0 {
            let Some((new, _)) = lmeta(&path) else { return };
            let old = self.meta.insert(path.clone(), new);
            if let Some(old) = old
                && (old.mode != new.mode || old.uid != new.uid || old.gid != new.gid)
            {
                let mut ev = self.file_event("file_permission_change", &path, None, Severity::Low);
                if let Some(f) = ev.file.as_mut() {
                    f.old_mode = Some(mode_str(old.mode));
                }
                if old.uid != new.uid {
                    ev.fields.insert("old_owner".into(), user_name(old.uid).unwrap_or_else(|| old.uid.to_string()).into());
                }
                if old.gid != new.gid {
                    ev.fields.insert("old_group".into(), old.gid.to_string().into());
                    ev.fields.insert("new_group".into(), new.gid.to_string().into());
                }
                // setuid/setgid bits or world-writable newly set → higher severity.
                let added = new.mode & !old.mode;
                if added & 0o6000 != 0 {
                    ev.severity = Severity::High;
                    ev.tags.push("setuid_setgid_added".into());
                } else if added & 0o002 != 0 {
                    ev.severity = Severity::Medium;
                    ev.tags.push("world_writable".into());
                }
                self.out.push(ev);
            }
        }
    }

    /// Unpaired IN_MOVED_FROM older than 300 ms: moved out of the watched tree.
    fn flush_moves(&mut self, force: bool) {
        let stale: Vec<u32> =
            self.pending_moves.iter().filter(|(_, (_, _, t))| force || t.elapsed() > Duration::from_millis(300)).map(|(c, _)| *c).collect();
        for c in stale {
            if let Some((p, is_dir, _)) = self.pending_moves.remove(&c) {
                let mut ev = self.file_event("file_delete", &p, None, Severity::Low);
                ev.fields.insert("moved_out".into(), true.into());
                if is_dir {
                    ev.fields.insert("is_dir".into(), true.into());
                    self.remove_tree(&p);
                } else {
                    self.meta.remove(&p);
                }
                self.out.push(ev);
            }
        }
        self.fresh.retain(|_, t| t.elapsed() < Duration::from_secs(2));
    }

    /// Re-walk all roots after lost events; report differences against the
    /// remembered state (creates, deletes, permission changes).
    fn rescan(&mut self, reason: &str) {
        let before = std::mem::take(&mut self.meta);
        for wd in self.wd_path.keys().copied().collect::<Vec<_>>() {
            self.ino.rm_watch(wd);
        }
        self.wd_path.clear();
        self.path_wd.clear();
        self.limit_hit = false;
        for root in self.cfg.paths.clone() {
            self.add_tree(Path::new(&root), 0, false);
        }
        let mut created = 0;
        let mut deleted = 0;
        let mut changed = 0;
        let now: Vec<(PathBuf, Meta)> = self.meta.iter().map(|(p, m)| (p.clone(), *m)).collect();
        for (p, m) in &now {
            match before.get(p) {
                None => {
                    created += 1;
                    let mut ev = self.file_event("file_create", p, None, Severity::Low);
                    ev.fields.insert("detected_by".into(), "rescan".into());
                    self.out.push(ev);
                }
                Some(o) if o.mode != m.mode || o.uid != m.uid || o.gid != m.gid => {
                    changed += 1;
                    let mut ev = self.file_event("file_permission_change", p, None, Severity::Low);
                    if let Some(f) = ev.file.as_mut() {
                        f.old_mode = Some(mode_str(o.mode));
                    }
                    ev.fields.insert("detected_by".into(), "rescan".into());
                    self.out.push(ev);
                }
                _ => {}
            }
        }
        for p in before.keys() {
            if !self.meta.contains_key(p) {
                deleted += 1;
                let mut ev = self.file_event("file_delete", p, None, Severity::Low);
                ev.fields.insert("detected_by".into(), "rescan".into());
                self.out.push(ev);
            }
        }
        let mut ev = Event::new(ID, EventCategory::File, "file_rescan")
            .severity(Severity::Medium)
            .outcome(Outcome::Success)
            .message(format!(
                "{reason}; rescanned {} directories: {created} created, {deleted} deleted, {changed} permission changes found (content changes during the gap cannot be detected without hashing)",
                self.wd_path.len()
            ))
            .source(EventSource { kind: "inotify".into(), ..Default::default() });
        ev.fields.insert("reason".into(), reason.into());
        self.out.push(ev);
    }
}

fn watch_loop(ctx: CollectorContext, cfg: Config) -> Result<(), CollectorError> {
    let ino = Inotify::new().map_err(CollectorError::Io)?;
    let mut w = Watcher {
        ino,
        cfg: cfg.clone(),
        wd_path: HashMap::new(),
        path_wd: HashMap::new(),
        meta: HashMap::new(),
        pending_moves: HashMap::new(),
        fresh: HashMap::new(),
        limit_hit: false,
        out: Vec::new(),
    };
    let mut missing = Vec::new();
    for root in &cfg.paths {
        if Path::new(root).is_dir() {
            w.add_tree(Path::new(root), 0, false);
        } else {
            missing.push(root.clone());
        }
    }
    if w.wd_path.is_empty() {
        return Err(CollectorError::Unavailable(format!("none of the configured directories exist: {:?}", cfg.paths)));
    }
    if w.limit_hit {
        ctx.health.degraded("inotify watch limit reached; part of the tree is not monitored (raise fs.inotify.max_user_watches)");
    } else if !missing.is_empty() {
        ctx.health.degraded(format!("not monitored (missing): {}", missing.join(", ")));
    } else {
        ctx.health.healthy();
    }
    let mut buf = vec![0u8; 256 * 1024];
    while !ctx.cancel.is_cancelled() {
        let events = w.ino.read(&mut buf, 250).map_err(CollectorError::Io)?;
        let idle = events.is_empty();
        for e in events {
            w.handle(e);
        }
        w.flush_moves(false);
        if idle {
            w.flush_moves(true);
        }
        for ev in std::mem::take(&mut w.out) {
            ctx.sink.blocking_emit(ev)?;
        }
        if w.limit_hit {
            ctx.health.degraded("inotify watch limit reached; part of the tree is not monitored (raise fs.inotify.max_user_watches)");
        }
    }
    Ok(())
}

pub struct FileSystem;

#[async_trait]
impl Collector for FileSystem {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "File system changes (inotify)",
            "Create / modify / delete / rename / permission and ownership changes in configured directories through \
             native inotify, with recursive watch management.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "default": DEFAULT_PATHS},
                "recursive": {"type": "boolean", "default": true},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": 64, "default": 16},
                "exclude": {"type": "array", "items": {"type": "string"}, "description": "glob patterns (* and ?) on name or full path"},
                "max_tracked_files": {"type": "integer", "minimum": 0, "default": 200000}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "paths": DEFAULT_PATHS, "recursive": true, "max_depth": 16,
            "exclude": ["*.swp", "*.swx", "*.swpx", "4913"], "max_tracked_files": 200000
        });
        m.enabled_by_default = true;
        m.capabilities = vec![
            "file.changes".into(),
            "file.permissions".into(),
            "file.rename".into(),
            "file.fanotify".into(),
            "file.process_attribution".into(),
        ];
        m.permissions = vec!["read access to the watched directories (root for /etc, /root)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let existing: Vec<&String> = cfg.paths.iter().filter(|p| Path::new(p).is_dir()).collect();
        let base = match Inotify::new() {
            Err(e) => Err(format!("inotify unavailable: {e}")),
            Ok(_) if existing.is_empty() => Err(format!("none of {:?} exists", cfg.paths)),
            Ok(_) => Ok(()),
        };
        let mut caps: Vec<Capability> = match base {
            Err(e) => ["file.changes", "file.permissions", "file.rename"].iter().map(|c| Capability::unavailable(*c, e.clone())).collect(),
            Ok(()) => {
                let missing: Vec<&String> = cfg.paths.iter().filter(|p| !Path::new(p).is_dir()).collect();
                ["file.changes", "file.permissions", "file.rename"]
                    .iter()
                    .map(|c| {
                        if missing.is_empty() {
                            Capability::supported(*c, "inotify")
                        } else {
                            Capability::limited(*c, "inotify", format!("not present, not monitored: {missing:?}"))
                        }
                    })
                    .collect()
            }
        };
        caps.push(Capability::not_implemented(
            "file.fanotify",
            "filesystem-wide fanotify monitoring is not implemented; only configured directory trees are watched",
        ));
        caps.push(Capability::not_implemented(
            "file.process_attribution",
            "inotify does not report which process changed a file (use linux.auditd watch rules for that)",
        ));
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        if cfg.paths.iter().any(|p| !p.starts_with('/')) {
            return Err(CollectorError::Config("paths must be absolute".into()));
        }
        let c = ctx.clone();
        tokio::task::spawn_blocking(move || watch_loop(c, cfg)).await.map_err(CollectorError::other)?
    }
}

impl FileSystemMonitor for FileSystem {
    fn mechanism(&self) -> &'static str {
        "inotify"
    }
}

const DOCS: &str = r#"# linux.filesystem

Watches the configured directory trees with **inotify** (recursive watch
management: new subdirectories are watched as they appear and their
pre-existing entries are reported; moved directories keep their watches with
updated paths).

| inotify | Event |
|---------|-------|
| IN_CREATE | `file_create` (the first close-after-write of a new file is folded into it) |
| IN_CLOSE_WRITE | `file_modify` |
| IN_DELETE | `file_delete` |
| IN_MOVED_FROM + IN_MOVED_TO (same cookie) | `file_rename` with `file.old_path` |
| unpaired IN_MOVED_TO / IN_MOVED_FROM | `file_create` (`fields.moved_in`) / `file_delete` (`fields.moved_out`) |
| IN_ATTRIB with mode/owner change | `file_permission_change` with `file.old_mode` / `file.mode` (`fields.old_owner`); setuid/setgid added = high, world-writable added = medium |

`file.size`, `file.owner`, `file.mode`, `file.executable` and `file.mtime`
are filled from `lstat`. **No hashing** — content integrity is the
cross-platform `agent.fim` module.

## Limits
* When `fs.inotify.max_user_watches` is exhausted a `watch_limit_reached`
  event is emitted, the module reports `degraded`, and the remaining
  directories are not watched.
* On queue overflow (`IN_Q_OVERFLOW`) all trees are rescanned and the
  differences against the remembered state are reported (`detected_by =
  rescan`), followed by a `file_rescan` notice. Content changes during the gap
  cannot be detected.
* inotify does not identify the changing process; fanotify is not implemented."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("*.swp", ".passwd.swp"));
        assert!(glob_match("/etc/*/x?", "/etc/a/b/xy"));
        assert!(!glob_match("*.swp", "passwd"));
        assert!(glob_match("4913", "4913"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn event_decoding() {
        let mut buf = Vec::new();
        for (wd, mask, cookie, name) in
            [(1i32, libc::IN_CREATE, 0u32, Some("a.txt")), (2, libc::IN_Q_OVERFLOW, 0, None), (1, libc::IN_MOVED_FROM, 7, Some("b"))]
        {
            buf.extend(wd.to_ne_bytes());
            buf.extend(mask.to_ne_bytes());
            buf.extend(cookie.to_ne_bytes());
            let padded = name.map(|n| {
                let mut v = n.as_bytes().to_vec();
                v.resize(16, 0);
                v
            });
            buf.extend((padded.as_ref().map(|p| p.len()).unwrap_or(0) as u32).to_ne_bytes());
            if let Some(p) = padded {
                buf.extend(p);
            }
        }
        let evs = parse_events(&buf);
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[0].name.as_deref(), Some(&b"a.txt"[..]));
        assert_eq!(evs[1].name, None);
        assert_eq!(evs[2].cookie, 7);
    }

    fn drain(w: &mut Watcher) -> Vec<Event> {
        let mut buf = vec![0u8; 65536];
        for _ in 0..20 {
            let evs = w.ino.read(&mut buf, 50).unwrap();
            if evs.is_empty() {
                break;
            }
            for e in evs {
                w.handle(e);
            }
        }
        w.flush_moves(true);
        std::mem::take(&mut w.out)
    }

    #[test]
    fn live_inotify_lifecycle() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("ilios-fs-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let cfg = Config { paths: vec![root.display().to_string()], ..Default::default() };
        let mut w = Watcher {
            ino: Inotify::new().unwrap(),
            cfg,
            wd_path: HashMap::new(),
            path_wd: HashMap::new(),
            meta: HashMap::new(),
            pending_moves: HashMap::new(),
            fresh: HashMap::new(),
            limit_hit: false,
            out: Vec::new(),
        };
        w.add_tree(&root, 0, false);
        let f = root.join("a.conf");
        std::fs::write(&f, "x").unwrap();
        let evs = drain(&mut w);
        assert_eq!(evs.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(), vec!["file_create"], "create + folded close_write");
        std::thread::sleep(Duration::from_millis(2100));
        w.fresh.clear();
        std::fs::write(&f, "yy").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        // ATTRIB is resolved with lstat, so drain before the file is renamed away.
        let mut evs = drain(&mut w);
        let g = root.join("b.conf");
        std::fs::rename(&f, &g).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("inner"), "z").unwrap();
        std::fs::remove_file(&g).unwrap();
        evs.extend(drain(&mut w));
        let acts: Vec<&str> = evs.iter().map(|e| e.action.as_str()).collect();
        assert!(acts.contains(&"file_modify"), "{acts:?}");
        let pc = evs.iter().find(|e| e.action == "file_permission_change").expect("perm change");
        assert_eq!(pc.file.as_ref().unwrap().old_mode.as_deref(), Some("0644"));
        assert_eq!(pc.file.as_ref().unwrap().mode.as_deref(), Some("4755"));
        assert_eq!(pc.severity, Severity::High);
        let rn = evs.iter().find(|e| e.action == "file_rename").expect("rename");
        assert_eq!(rn.file.as_ref().unwrap().old_path.as_deref(), Some(f.to_str().unwrap()));
        assert!(evs.iter().any(|e| e.action == "file_create" && e.file.as_ref().unwrap().path.ends_with("sub/inner")), "{acts:?}");
        assert!(acts.contains(&"file_delete"));
        std::fs::remove_dir_all(&root).ok();
    }
}
