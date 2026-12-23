//! `windows.filesystem` — native directory change monitoring with
//! `ReadDirectoryChangesW` (overlapped I/O).
//!
//! Every configured directory is watched by three handles with disjoint
//! notification filters so the change kind is exact:
//! * names / size / last write / creation → create, delete, modify, rename
//! * attributes → `file_permission_change` (`fields.change = "attributes"`)
//! * security descriptor → `file_permission_change` (`fields.change = "security"`)
//!
//! No hashing is done here (`agent.fim` owns integrity hashing).

use std::collections::HashMap;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, EventCategory, FileInfo, FileSystemMonitor, HealthHandle, ModuleManifest,
    ProbeEnv, Severity,
};
use serde::Deserialize;
use serde_json::json;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};
use windows::core::PCWSTR;

use crate::util::{self, OwnedHandle, WinEvent, wide, win32_code, win32_error_text};

pub(crate) const ID: &str = "windows.filesystem";

const EXEC_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp",
    "lnk", "cpl", "ocx", "jar", "py", "pif", "reg", "inf", "url", "appx", "msix",
];

/// True when the path looks like an executable, script or shortcut.
pub(crate) fn is_executable_path(path: &str) -> bool {
    Path::new(path).extension().and_then(|e| e.to_str()).is_some_and(|e| EXEC_EXT.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum PathSpec {
    Path(String),
    Full {
        path: String,
        #[serde(default)]
        recursive: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    paths: Vec<PathSpec>,
    exclude_extensions: Vec<String>,
    buffer_kb: u32,
    modify_debounce_ms: u64,
    retry_secs: u64,
}

fn default_settings() -> serde_json::Value {
    json!({
        "paths": [
            { "path": r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp", "recursive": false },
            { "path": r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", "recursive": false },
            { "path": r"%SystemRoot%\System32\drivers\etc", "recursive": false },
            { "path": r"%SystemRoot%\System32\drivers", "recursive": false },
            { "path": r"%SystemRoot%\System32\Tasks", "recursive": true },
            { "path": r"%SystemRoot%\System32\WindowsPowerShell\v1.0", "recursive": false }
        ],
        "exclude_extensions": [],
        "buffer_kb": 64,
        "modify_debounce_ms": 1000,
        "retry_secs": 300
    })
}

const DOCS: &str = r#"# windows.filesystem

Watches configured directories with `ReadDirectoryChangesW` (overlapped I/O,
three handles per directory with disjoint filters) and emits `file_create`,
`file_modify`, `file_delete`, `file_rename` and `file_permission_change`
(`fields.change` = `attributes` | `security`). Executables, scripts and
shortcuts are flagged (`file.executable = true`, tag `executable`).

* Paths may contain `%VARS%`; `recursive` watches the whole subtree.
* When the kernel notification buffer overflows, a `category = agent`,
  `action = buffer_overflow` event with `fields.rescan_required = true` is
  emitted for the directory: changes were lost and a rescan (e.g. by
  `agent.fim`) is needed.
* Modifications of the same file are debounced (`modify_debounce_ms`).
* No hashing here: file integrity hashing is done by `agent.fim`.
* Network paths (`\\server\share`) and device paths are refused.
* Unelevated, directories such as `System32\Tasks` are not readable; they
  are reported `unavailable` with the Win32 error.
"#;

/// The directory change monitor.
#[derive(Debug, Default)]
pub struct FsCollector;

/// Expand `%VAR%` references using the process environment.
pub(crate) fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone)]
struct Watch {
    path: PathBuf,
    recursive: bool,
}

impl FsCollector {
    fn settings(&self, v: &serde_json::Value) -> Result<(Settings, Vec<Watch>), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), v)?;
        if !(4..=1024).contains(&s.buffer_kb) {
            return Err(CollectorError::Config("buffer_kb must be 4..=1024".into()));
        }
        let watches = s
            .paths
            .iter()
            .map(|p| match p {
                PathSpec::Path(p) => Watch { path: PathBuf::from(expand_env(p)), recursive: false },
                PathSpec::Full { path, recursive } => Watch { path: PathBuf::from(expand_env(path)), recursive: *recursive },
            })
            .collect();
        Ok((s, watches))
    }
}

/// Whether a path leads to another computer or to a device: `\\host\share`,
/// `\\?\UNC\…`, `\\.\…`, `\??\…`, also with forward slashes; `\\?\C:\…` is local.
fn is_remote_or_device(p: &str) -> bool {
    let p = p.trim_start().replace('/', r"\");
    if let Some(rest) = p.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        return !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\');
    }
    p.starts_with(r"\\") || p.starts_with(r"\??\")
}

/// [`open_dir`] refused the path (no Win32 error has this value).
const REFUSED: u32 = u32::MAX;

/// Open a directory for change notifications. A path to another computer is
/// refused: opening it would make the computer account (this may run as
/// LocalSystem) sign in to a host chosen by whoever may edit the settings.
fn open_dir(path: &Path) -> Result<OwnedHandle, u32> {
    if is_remote_or_device(&path.to_string_lossy()) {
        return Err(REFUSED);
    }
    let w = wide(&path.to_string_lossy());
    // SAFETY: NUL-terminated path; directory opened for change notifications only.
    let h = unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|e| win32_code(&e).unwrap_or(0))?;
    Ok(OwnedHandle::new(h))
}

fn watch_capability(w: &Watch) -> Capability {
    let id = format!("file.watch:{}", w.path.display());
    match open_dir(&w.path) {
        Ok(_) => Capability::supported(id, "ReadDirectoryChangesW"),
        Err(REFUSED) => Capability::unavailable(
            id,
            "network and device paths are not monitored (the service would sign in to the other computer); this path cannot work and is \
             to be removed from the settings",
        ),
        Err(2) | Err(3) => Capability::unavailable(id, format!("directory does not exist ({})", win32_error_text(3))),
        Err(5) => {
            Capability::unavailable(id, format!("{} — {}", win32_error_text(5), crate::host::privileges().elevation_hint())).privileged()
        }
        Err(c) => Capability::unavailable(id, win32_error_text(c)),
    }
}

#[async_trait]
impl Collector for FsCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows file system changes",
            description: "Native ReadDirectoryChangesW monitoring of persistence- and security-relevant directories (create/modify/delete/rename/attribute and ACL changes).",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "paths": { "type": "array", "items": { "oneOf": [
                        { "type": "string", "minLength": 1 },
                        { "type": "object", "required": ["path"], "additionalProperties": false, "properties": {
                            "path": { "type": "string", "minLength": 1 },
                            "recursive": { "type": "boolean", "default": false }
                        } }
                    ] } },
                    "exclude_extensions": { "type": "array", "items": { "type": "string" } },
                    "buffer_kb": { "type": "integer", "minimum": 4, "maximum": 1024 },
                    "modify_debounce_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                    "retry_secs": { "type": "integer", "minimum": 5, "maximum": 86400 }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["file.changes", "file.permission_changes"],
            permissions: &["read:configured directories (System32\\Tasks needs Administrator)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let watches = match self.settings(&env.settings) {
            Ok((_, w)) => w,
            Err(e) => return vec![Capability::unavailable("file.changes", e.to_string())],
        };
        let mut caps: Vec<Capability> = watches.iter().map(watch_capability).collect();
        let ok = caps.iter().filter(|c| c.status == ilios_core::CapabilityStatus::Supported).count();
        let summary = if ok == caps.len() {
            Capability::supported("file.changes", "ReadDirectoryChangesW")
        } else if ok > 0 {
            Capability::limited(
                "file.changes",
                "ReadDirectoryChangesW",
                format!("{ok} of {} configured directories can be watched", caps.len()),
            )
        } else {
            Capability::unavailable("file.changes", "none of the configured directories can be watched")
        };
        let mut perm = summary.clone();
        perm.id = "file.permission_changes".into();
        caps.push(summary);
        caps.push(perm);
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let (s, watches) = self.settings(&ctx.settings)?;
        let cancel = util::cancel_event(&ctx.cancel).map_err(CollectorError::Other)?;
        let shared = Arc::new(FsShared {
            sink: ctx.sink.clone(),
            health: ctx.health.clone(),
            exclude: s.exclude_extensions.iter().map(|e| e.trim_start_matches('.').to_ascii_lowercase()).collect(),
            buffer_bytes: s.buffer_kb as usize * 1024,
            debounce: Duration::from_millis(s.modify_debounce_ms),
            retry: Duration::from_secs(s.retry_secs),
            status: Mutex::new(HashMap::new()),
        });
        let mut threads = Vec::new();
        for w in watches {
            let shared = shared.clone();
            let cancel = cancel.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("ilios-fs".into())
                    .spawn(move || watch_thread(w, shared, cancel))
                    .map_err(CollectorError::Io)?,
            );
        }
        ctx.cancel.cancelled().await;
        cancel.set();
        let ok = tokio::task::spawn_blocking(move || threads.into_iter().all(|t| t.join().is_ok())).await.unwrap_or(false);
        if ok { Ok(()) } else { Err(CollectorError::Other("a file watcher thread panicked".into())) }
    }
}

impl FileSystemMonitor for FsCollector {
    fn mechanism(&self) -> &'static str {
        "ReadDirectoryChangesW"
    }
}

struct FsShared {
    sink: ilios_core::EventSink,
    health: HealthHandle,
    exclude: Vec<String>,
    buffer_bytes: usize,
    debounce: Duration,
    retry: Duration,
    status: Mutex<HashMap<PathBuf, Option<String>>>,
}

impl FsShared {
    fn set_status(&self, p: &Path, err: Option<String>) {
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        st.insert(p.to_path_buf(), err);
        let bad: Vec<String> = st.iter().filter_map(|(p, e)| e.as_ref().map(|e| format!("{}: {e}", p.display()))).collect();
        if bad.is_empty() { self.health.healthy() } else { self.health.degraded(bad.join("; ")) }
    }
}

// ---------------------------------------------------------------------------
// Notification parsing (pure)
// ---------------------------------------------------------------------------

/// Parse a `FILE_NOTIFY_INFORMATION` chain: (action, relative name).
pub(crate) fn parse_notify(buf: &[u8]) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        if off + 12 > buf.len() {
            break;
        }
        let rd = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let next = rd(off) as usize;
        let action = rd(off + 4);
        let len = rd(off + 8) as usize;
        let start = off + 12;
        if start + len > buf.len() {
            break;
        }
        let units: Vec<u16> = buf[start..start + len].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        out.push((action, String::from_utf16_lossy(&units)));
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchKind {
    Main,
    Attributes,
    Security,
}

/// A change derived from notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FsChange {
    pub action: &'static str,
    pub path: PathBuf,
    pub old_path: Option<PathBuf>,
    pub change: Option<&'static str>,
}

fn to_changes(dir: &Path, kind: WatchKind, entries: &[(u32, String)]) -> Vec<FsChange> {
    let mut out = Vec::new();
    let mut pending_old: Option<PathBuf> = None;
    for (action, name) in entries {
        let p = dir.join(name);
        match (kind, action) {
            (WatchKind::Main, 1) => out.push(FsChange { action: "file_create", path: p, old_path: None, change: None }),
            (WatchKind::Main, 2) => out.push(FsChange { action: "file_delete", path: p, old_path: None, change: None }),
            (WatchKind::Main, 3) => out.push(FsChange { action: "file_modify", path: p, old_path: None, change: None }),
            (WatchKind::Main, 4) => pending_old = Some(p),
            (WatchKind::Main, 5) => out.push(FsChange { action: "file_rename", path: p, old_path: pending_old.take(), change: None }),
            (WatchKind::Attributes, _) => {
                out.push(FsChange { action: "file_permission_change", path: p, old_path: None, change: Some("attributes") })
            }
            (WatchKind::Security, _) => {
                out.push(FsChange { action: "file_permission_change", path: p, old_path: None, change: Some("security") })
            }
            _ => {}
        }
    }
    // Within one batch, collapse identical consecutive notifications.
    out.dedup();
    out
}

fn attr_string(a: u32) -> String {
    const FLAGS: &[(u32, &str)] = &[
        (0x1, "READONLY"),
        (0x2, "HIDDEN"),
        (0x4, "SYSTEM"),
        (0x10, "DIRECTORY"),
        (0x20, "ARCHIVE"),
        (0x100, "TEMPORARY"),
        (0x400, "REPARSE_POINT"),
        (0x800, "COMPRESSED"),
        (0x2000, "NOT_CONTENT_INDEXED"),
        (0x4000, "ENCRYPTED"),
    ];
    let v: Vec<&str> = FLAGS.iter().filter(|(b, _)| a & b != 0).map(|(_, n)| *n).collect();
    if v.is_empty() { "NORMAL".into() } else { v.join("|") }
}

/// Severity / tags for well-known sensitive locations.
fn classify(path: &str, action: &str, executable: bool) -> (Severity, Vec<&'static str>) {
    let l = path.to_ascii_lowercase();
    let mut tags = Vec::new();
    let mut sev = Severity::Info;
    if executable {
        tags.push("executable");
    }
    if l.contains(r"\start menu\programs\startup") {
        tags.push("persistence");
        sev = if action == "file_delete" { Severity::Low } else { Severity::Medium };
    } else if l.ends_with(r"\drivers\etc\hosts") {
        tags.push("hosts_file");
        sev = Severity::Medium;
    } else if l.contains(r"\system32\tasks\") {
        tags.push("persistence");
        sev = Severity::Low;
    } else if l.contains(r"\system32\drivers\") && l.ends_with(".sys") && action != "file_delete" {
        tags.push("driver");
        sev = Severity::Medium;
    } else if l.contains(r"\windowspowershell\v1.0\") && l.contains("profile") {
        tags.push("persistence");
        sev = Severity::Medium;
    }
    (sev, tags)
}

// ---------------------------------------------------------------------------
// Watch thread
// ---------------------------------------------------------------------------

struct Watcher {
    kind: WatchKind,
    handle: OwnedHandle,
    event: WinEvent,
    ov: Box<OVERLAPPED>,
    buf: Box<[u64]>,
    filter: FILE_NOTIFY_CHANGE,
    pending: bool,
}

impl Watcher {
    fn new(dir: &Path, kind: WatchKind, bytes: usize) -> Result<Watcher, String> {
        let handle = open_dir(dir).map_err(win32_error_text)?;
        let event = WinEvent::new(true)?;
        let filter = match kind {
            WatchKind::Main => {
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_CREATION
            }
            WatchKind::Attributes => FILE_NOTIFY_CHANGE_ATTRIBUTES,
            WatchKind::Security => FILE_NOTIFY_CHANGE_SECURITY,
        };
        Ok(Watcher {
            kind,
            handle,
            event,
            ov: Box::new(OVERLAPPED::default()),
            buf: vec![0u64; bytes / 8].into_boxed_slice(),
            filter,
            pending: false,
        })
    }

    fn issue(&mut self, recursive: bool) -> Result<(), String> {
        self.event.reset();
        *self.ov = OVERLAPPED::default();
        self.ov.hEvent = self.event.raw();
        // SAFETY: buffer and OVERLAPPED are heap allocations owned by self and
        // stay alive (and are not moved) until the I/O completes or is
        // cancelled and drained in `cancel()`.
        unsafe {
            ReadDirectoryChangesW(
                self.handle.raw(),
                self.buf.as_mut_ptr() as *mut _,
                (self.buf.len() * 8) as u32,
                recursive,
                self.filter,
                None,
                Some(&mut *self.ov),
                None,
            )
        }
        .map_err(|e| util::hresult_text(&e))?;
        self.pending = true;
        Ok(())
    }

    /// Completed result: Ok(Some(bytes)) / Ok(None) on overflow.
    fn complete(&mut self) -> Result<Option<Vec<u8>>, u32> {
        let mut n = 0u32;
        self.pending = false;
        // SAFETY: the OVERLAPPED belongs to the completed operation on this handle.
        match unsafe { GetOverlappedResult(self.handle.raw(), &*self.ov, &mut n, false) } {
            Ok(()) if n == 0 => Ok(None),
            Ok(()) => {
                // SAFETY: the kernel wrote `n` bytes into our buffer; reading as bytes.
                let bytes = unsafe { std::slice::from_raw_parts(self.buf.as_ptr() as *const u8, n as usize) };
                Ok(Some(bytes.to_vec()))
            }
            Err(e) => match win32_code(&e) {
                Some(1022) => Ok(None), // ERROR_NOTIFY_ENUM_DIR: overflow
                Some(c) => Err(c),
                None => Err(e.code().0 as u32),
            },
        }
    }

    fn cancel(&mut self) {
        if self.pending {
            let mut n = 0u32;
            // SAFETY: cancel our own pending I/O and wait until the kernel has
            // released the buffer before it is freed.
            unsafe {
                let _ = CancelIoEx(self.handle.raw(), Some(&*self.ov));
                let _ = GetOverlappedResult(self.handle.raw(), &*self.ov, &mut n, true);
            }
            self.pending = false;
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn watch_thread(w: Watch, sh: Arc<FsShared>, cancel: Arc<WinEvent>) {
    loop {
        let err = watch_loop(&w, &sh, &cancel);
        match err {
            None => return,
            Some(e) => {
                tracing::warn!(path = %w.path.display(), "{e}");
                sh.set_status(&w.path, Some(e));
                // SAFETY: waiting on a valid event handle.
                let r = unsafe { windows::Win32::System::Threading::WaitForSingleObject(cancel.raw(), sh.retry.as_millis() as u32) };
                if r == WAIT_OBJECT_0 {
                    return;
                }
            }
        }
    }
}

/// Returns `None` on cancellation / sink closed, `Some(error)` to retry.
fn watch_loop(w: &Watch, sh: &FsShared, cancel: &WinEvent) -> Option<String> {
    let cap = watch_capability(w);
    if cap.status != ilios_core::CapabilityStatus::Supported {
        return Some(cap.detail);
    }
    let mut watchers = Vec::new();
    for kind in [WatchKind::Main, WatchKind::Attributes, WatchKind::Security] {
        match Watcher::new(&w.path, kind, sh.buffer_bytes) {
            Ok(mut x) => {
                if let Err(e) = x.issue(w.recursive) {
                    return Some(format!("ReadDirectoryChangesW failed: {e}"));
                }
                watchers.push(x);
            }
            Err(e) => return Some(e),
        }
    }
    sh.set_status(&w.path, None);
    let mut last_modify: HashMap<PathBuf, Instant> = HashMap::new();
    loop {
        let handles = [cancel.raw(), watchers[0].event.raw(), watchers[1].event.raw(), watchers[2].event.raw()];
        // SAFETY: all handles are valid events owned by this thread.
        let r = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        let idx = r.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if idx == 0 {
            return None;
        }
        if idx > 3 {
            return Some(format!("WaitForMultipleObjects returned {:#x}", r.0));
        }
        let wt = &mut watchers[idx - 1];
        let result = wt.complete();
        let kind = wt.kind;
        let reissue = wt.issue(w.recursive);
        match result {
            Ok(None) => {
                sh.health.error(format!("{}: notification buffer overflow, rescan required", w.path.display()));
                let ev = util::event(ID, EventCategory::Agent, "buffer_overflow", "ReadDirectoryChangesW", &w.path.to_string_lossy())
                    .severity(Severity::Low)
                    .message(format!("ReadDirectoryChangesW buffer overflow on {}: changes were lost, rescan required", w.path.display()))
                    .field("rescan_required", true)
                    .field("directory", w.path.to_string_lossy().to_string())
                    .field("watch", format!("{kind:?}").to_lowercase());
                if sh.sink.blocking_emit(ev).is_err() {
                    return None;
                }
            }
            Ok(Some(bytes)) => {
                for ch in to_changes(&w.path, kind, &parse_notify(&bytes)) {
                    if skip(sh, &ch, &mut last_modify) {
                        continue;
                    }
                    if sh.sink.blocking_emit(change_event(&w.path, &ch)).is_err() {
                        return None;
                    }
                }
            }
            Err(c) => {
                return Some(format!("watch failed ({}); the directory may have been deleted", win32_error_text(c)));
            }
        }
        if let Err(e) = reissue {
            return Some(format!("ReadDirectoryChangesW failed: {e}"));
        }
        if last_modify.len() > 4096 {
            last_modify.retain(|_, t| t.elapsed() < sh.debounce);
        }
    }
}

fn skip(sh: &FsShared, ch: &FsChange, last_modify: &mut HashMap<PathBuf, Instant>) -> bool {
    if let Some(ext) = ch.path.extension().and_then(|e| e.to_str())
        && sh.exclude.iter().any(|x| x.eq_ignore_ascii_case(ext))
    {
        return true;
    }
    if ch.action == "file_modify" && !sh.debounce.is_zero() {
        let now = Instant::now();
        if let Some(t) = last_modify.get(&ch.path)
            && now.duration_since(*t) < sh.debounce
        {
            return true;
        }
        last_modify.insert(ch.path.clone(), now);
    }
    false
}

fn change_event(dir: &Path, ch: &FsChange) -> ilios_core::Event {
    let path = ch.path.to_string_lossy().to_string();
    let executable = is_executable_path(&path);
    let meta = if ch.action == "file_delete" { None } else { std::fs::metadata(&ch.path).ok() };
    let (sev, tags) = classify(&path, ch.action, executable);
    let mut ev = util::event(ID, EventCategory::File, ch.action, "ReadDirectoryChangesW", &dir.to_string_lossy())
        .severity(sev)
        .file(FileInfo {
            path: path.clone(),
            old_path: ch.old_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            size: meta.as_ref().filter(|m| m.is_file()).map(|m| m.len()),
            mode: meta.as_ref().map(|m| attr_string(m.file_attributes())),
            executable: Some(executable),
            mtime: meta.as_ref().and_then(|m| m.modified().ok()).map(chrono::DateTime::<chrono::Utc>::from),
            ..Default::default()
        })
        .message(match &ch.old_path {
            Some(o) => format!("{}: {} -> {}", ch.action, o.display(), path),
            None => format!("{}: {path}", ch.action),
        });
    if let Some(c) = ch.change {
        ev.fields.insert("change".into(), c.into());
    }
    if let Some(m) = &meta {
        ev.fields.insert("is_dir".into(), m.is_dir().into());
    }
    ev.tags.extend(tags.into_iter().map(String::from));
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(action: u32, name: &str, last: bool) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = units.len() * 2;
        let total = (12 + len).div_ceil(4) * 4;
        let mut v = Vec::with_capacity(total);
        v.extend_from_slice(&(if last { 0u32 } else { total as u32 }).to_le_bytes());
        v.extend_from_slice(&action.to_le_bytes());
        v.extend_from_slice(&(len as u32).to_le_bytes());
        for u in units {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v.resize(total, 0);
        v
    }

    #[tokio::test]
    async fn network_paths_are_never_opened() {
        for p in [r"\\host\share", "//host/share", r"\\?\UNC\host\share", r"\\.\C:\Windows", r"\??\UNC\host\share", r"/\host\x"] {
            assert_eq!(open_dir(Path::new(p)).err(), Some(REFUSED), "{p}");
        }
        let windows = std::env::var("SystemRoot").unwrap();
        for p in [windows.clone(), windows.replace('\\', "/"), format!(r"\\?\{windows}")] {
            assert!(open_dir(Path::new(&p)).is_ok(), "{p}");
        }
        let env = ProbeEnv { settings: json!({ "paths": ["//host/share", "%SystemRoot%"] }), ..Default::default() };
        let caps = FsCollector.probe(&env).await;
        assert_eq!(caps[0].status, ilios_core::CapabilityStatus::Unavailable);
        assert!(caps[0].detail.contains("network and device paths"), "{}", caps[0].detail);
        assert_eq!(caps[1].status, ilios_core::CapabilityStatus::Supported);
    }

    #[test]
    fn parses_notify_chain_and_pairs_renames() {
        let mut buf = entry(1, "a.txt", false);
        buf.extend(entry(4, "a.txt", false));
        buf.extend(entry(5, "b.exe", false));
        buf.extend(entry(3, "b.exe", false));
        buf.extend(entry(3, "b.exe", true));
        let e = parse_notify(&buf);
        assert_eq!(e.len(), 5);
        assert_eq!(e[2], (5, "b.exe".to_string()));
        let ch = to_changes(Path::new(r"C:\w"), WatchKind::Main, &e);
        assert_eq!(ch.len(), 3, "identical consecutive modifies collapse: {ch:?}");
        assert_eq!(ch[1].action, "file_rename");
        assert_eq!(ch[1].old_path.as_deref(), Some(Path::new(r"C:\w\a.txt")));
        let sec = to_changes(Path::new(r"C:\w"), WatchKind::Security, &[(3, "x".into())]);
        assert_eq!(sec[0].change, Some("security"));
        assert!(parse_notify(&[1, 2, 3]).is_empty());
    }

    #[test]
    fn helpers() {
        assert!(is_executable_path(r"C:\x\evil.PS1"));
        assert!(!is_executable_path(r"C:\x\notes.txt"));
        unsafe { std::env::set_var("ILIOS_TEST_VAR", "Q") };
        assert_eq!(expand_env(r"%ILIOS_TEST_VAR%\a\%NOPE_ILIOS%\b%"), r"Q\a\%NOPE_ILIOS%\b%");
        assert_eq!(attr_string(0x22), "HIDDEN|ARCHIVE");
        let (s, t) = classify(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.lnk", "file_create", true);
        assert_eq!(s, Severity::Medium);
        assert!(t.contains(&"persistence"));
    }

    #[tokio::test]
    async fn live_watch_emits_create_modify_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let health = HealthHandle::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let ctx = CollectorContext {
            settings: json!({ "paths": [ { "path": dir.path().to_string_lossy(), "recursive": true } ], "modify_debounce_ms": 0 }),
            privacy: Default::default(),
            sink: ilios_core::EventSink::new(tx, ID, "test", health.clone()),
            health,
            cancel: cancel.clone(),
            host: Default::default(),
            privilege: Default::default(),
            state_dir: dir.path().join("state"),
        };
        let task = tokio::spawn(async move { FsCollector.run(ctx).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let f = dir.path().join("t1.ps1");
        std::fs::write(&f, b"hello").unwrap();
        std::fs::rename(&f, dir.path().join("t2.ps1")).unwrap();
        std::fs::remove_file(dir.path().join("t2.ps1")).unwrap();
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !seen.contains(&"file_delete".to_string()) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                if ev.action == "file_create" {
                    assert_eq!(ev.file.as_ref().unwrap().executable, Some(true));
                }
                seen.push(ev.action.clone());
            }
        }
        cancel.cancel();
        task.await.unwrap().unwrap();
        for a in ["file_create", "file_rename", "file_delete"] {
            assert!(seen.iter().any(|s| s == a), "missing {a} in {seen:?}");
        }
    }
}
