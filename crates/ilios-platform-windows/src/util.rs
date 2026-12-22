//! Small shared helpers: wide strings, Win32 error text, RAII handles,
//! FILETIME conversion, state persistence, snapshot diffing and manifest
//! construction.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::{Event, EventCategory, EventSource, ModuleKind, ModuleManifest, OsFamily};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WIN32_ERROR};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent};
use windows::core::{PCWSTR, PWSTR};

/// Crate version used for every module manifest.
pub(crate) const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

/// UTF-16, NUL-terminated copy of `s`.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decode a UTF-16 buffer up to the first NUL (or the end).
pub(crate) fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Decode a NUL-terminated wide string pointer. Null → empty string.
///
/// # Safety
/// `p` must be null or point to a valid NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_pcwstr(p: PCWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { String::from_utf16_lossy(p.as_wide()) }
}

/// Same as [`from_pcwstr`] for mutable pointers.
///
/// # Safety
/// `p` must be null or point to a valid NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_pwstr(p: PWSTR) -> String {
    // SAFETY: guaranteed by the caller.
    unsafe { from_pcwstr(PCWSTR(p.0)) }
}

/// Truncate to `max` characters (appends `…` when cut).
pub(crate) fn cap(s: &str, max: usize) -> String {
    ilios_core::agent::truncate_chars(s.to_string(), max)
}

/// Last path component of a Windows path (`C:\x\y.exe` → `y.exe`).
pub(crate) fn basename(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Symbolic names of the Win32 errors that matter for remediation texts.
fn win32_error_name(code: u32) -> Option<&'static str> {
    Some(match code {
        2 => "ERROR_FILE_NOT_FOUND",
        3 => "ERROR_PATH_NOT_FOUND",
        5 => "ERROR_ACCESS_DENIED",
        6 => "ERROR_INVALID_HANDLE",
        87 => "ERROR_INVALID_PARAMETER",
        122 => "ERROR_INSUFFICIENT_BUFFER",
        183 => "ERROR_ALREADY_EXISTS",
        259 => "ERROR_NO_MORE_ITEMS",
        1314 => "ERROR_PRIVILEGE_NOT_HELD",
        1460 => "ERROR_TIMEOUT",
        4201 => "ERROR_WMI_INSTANCE_NOT_FOUND",
        15007 => "ERROR_EVT_CHANNEL_NOT_FOUND",
        15009 => "ERROR_EVT_INVALID_QUERY",
        15011 => "ERROR_EVT_QUERY_RESULT_STALE",
        _ => return None,
    })
}

/// `Win32 error 5 (ERROR_ACCESS_DENIED): <system message>`.
pub(crate) fn win32_error_text(code: u32) -> String {
    let msg = windows::core::Error::from(WIN32_ERROR(code).to_hresult()).message();
    let msg = msg.trim();
    match win32_error_name(code) {
        Some(name) => format!("Win32 error {code} ({name}): {msg}"),
        None => format!("Win32 error {code}: {msg}"),
    }
}

/// Text for a `windows::core::Error` (HRESULT), with the Win32 code when it
/// wraps one.
pub(crate) fn hresult_text(e: &windows::core::Error) -> String {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        return win32_error_text(hr & 0xFFFF);
    }
    format!("HRESULT 0x{hr:08X}: {}", e.message().trim())
}

/// Win32 code carried by a `windows::core::Error`, if any.
pub(crate) fn win32_code(e: &windows::core::Error) -> Option<u32> {
    let hr = e.code().0 as u32;
    (hr & 0xFFFF_0000 == 0x8007_0000).then_some(hr & 0xFFFF)
}

// ---------------------------------------------------------------------------
// Handles
// ---------------------------------------------------------------------------

/// Owned kernel handle, closed on drop.
#[derive(Debug)]
pub(crate) struct OwnedHandle(HANDLE);

// SAFETY: a kernel handle is a process-wide value; it can be used and closed
// from any thread.
unsafe impl Send for OwnedHandle {}
// SAFETY: see above; all operations we perform on shared handles (wait,
// SetEvent) are thread-safe kernel calls.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Take ownership of `h` (must be a valid, open handle).
    pub(crate) fn new(h: HANDLE) -> Self {
        OwnedHandle(h)
    }
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: we own the handle and close it exactly once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Win32 event object (used to wake worker threads and for overlapped I/O).
#[derive(Debug)]
pub(crate) struct WinEvent(OwnedHandle);

impl WinEvent {
    pub(crate) fn new(manual_reset: bool) -> Result<Self, String> {
        // SAFETY: plain object creation with default security, no name.
        let h = unsafe { CreateEventW(None, manual_reset, false, PCWSTR::null()) }.map_err(|e| hresult_text(&e))?;
        Ok(WinEvent(OwnedHandle::new(h)))
    }
    pub(crate) fn set(&self) {
        // SAFETY: the handle is a valid event owned by self.
        unsafe {
            let _ = SetEvent(self.0.raw());
        }
    }
    pub(crate) fn reset(&self) {
        // SAFETY: the handle is a valid event owned by self.
        unsafe {
            let _ = ResetEvent(self.0.raw());
        }
    }
    pub(crate) fn raw(&self) -> HANDLE {
        self.0.raw()
    }
}

/// Bridges a [`CancellationToken`] to a Win32 event so blocking worker threads
/// can include cancellation in `WaitForMultipleObjects`.
pub(crate) fn cancel_event(cancel: &CancellationToken) -> Result<std::sync::Arc<WinEvent>, String> {
    let ev = std::sync::Arc::new(WinEvent::new(true)?);
    let ev2 = ev.clone();
    let token = cancel.clone();
    tokio::spawn(async move {
        token.cancelled().await;
        ev2.set();
    });
    Ok(ev)
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// Convert a FILETIME value (100 ns ticks since 1601-01-01) to UTC.
pub(crate) fn filetime_to_utc(ticks: u64) -> Option<DateTime<Utc>> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ticks == 0 {
        return None;
    }
    let secs = (ticks / 10_000_000) as i64 - EPOCH_DIFF_SECS;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

/// Sleep for `d`, returning `true` when cancelled first.
pub(crate) async fn sleep_or_cancel(cancel: &CancellationToken, d: Duration) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(d) => false,
    }
}

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

/// Load a JSON document from the module state directory.
pub(crate) fn load_state<T: DeserializeOwned>(dir: &Path, name: &str) -> Option<T> {
    let data = std::fs::read(dir.join(name)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Atomically write a JSON document into the module state directory.
pub(crate) fn save_state<T: Serialize>(dir: &Path, name: &str, value: &T) -> std::io::Result<()> {
    let data = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    save_bytes(dir, name, &data)
}

/// Atomically write bytes (`<name>.tmp` + rename).
pub(crate) fn save_bytes(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp: PathBuf = dir.join(format!("{name}.tmp"));
    // Never write through something that is already there (a planted link).
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    // Or a power loss could leave an empty file under the new name.
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))
}

/// File-name-safe version of an arbitrary string (channel names, paths).
pub(crate) fn safe_file_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect()
}

// ---------------------------------------------------------------------------
// Snapshot diffing
// ---------------------------------------------------------------------------

/// One difference between two keyed snapshots.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Change<'a, V> {
    Added(&'a V),
    Removed(&'a V),
    Changed { old: &'a V, new: &'a V },
}

/// Compare two keyed snapshots. Output is ordered by key.
pub(crate) fn diff_maps<'a, K: Ord, V: PartialEq>(old: &'a BTreeMap<K, V>, new: &'a BTreeMap<K, V>) -> Vec<(&'a K, Change<'a, V>)> {
    let mut out = Vec::new();
    for (k, v) in new {
        match old.get(k) {
            None => out.push((k, Change::Added(v))),
            Some(o) if o != v => out.push((k, Change::Changed { old: o, new: v })),
            Some(_) => {}
        }
    }
    for (k, v) in old {
        if !new.contains_key(k) {
            out.push((k, Change::Removed(v)));
        }
    }
    out.sort_by(|a, b| a.0.cmp(b.0));
    out
}

// ---------------------------------------------------------------------------
// Events & manifests
// ---------------------------------------------------------------------------

/// Event with the Windows OS family and a `source` block.
pub(crate) fn event(module: &str, category: EventCategory, action: &str, kind: &str, name: &str) -> Event {
    let mut ev = Event::new(module, category, action);
    ev.os = OsFamily::Windows;
    ev.source = Some(EventSource { kind: kind.to_string(), name: Some(name.to_string()), ..Default::default() });
    ev
}

/// Parameters for [`manifest`].
pub(crate) struct ManifestSpec<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub schema: serde_json::Value,
    pub defaults: serde_json::Value,
    pub enabled_by_default: bool,
    pub capabilities: &'a [&'a str],
    pub permissions: &'a [&'a str],
    pub docs: &'a str,
}

pub(crate) fn manifest(spec: ManifestSpec<'_>) -> ModuleManifest {
    let mut m = ModuleManifest::new(spec.id, spec.name, MODULE_VERSION, ModuleKind::Windows, spec.description);
    m.platforms = vec![OsFamily::Windows];
    m.config_schema = spec.schema;
    m.default_settings = spec.defaults;
    m.enabled_by_default = spec.enabled_by_default;
    m.capabilities = spec.capabilities.iter().map(|s| s.to_string()).collect();
    m.permissions = spec.permissions.iter().map(|s| s.to_string()).collect();
    m.docs = spec.docs.to_string();
    m
}

/// Merge user settings over manifest defaults (shallow, per top-level key),
/// so a partial settings object still gets every default.
pub(crate) fn merged_settings(defaults: &serde_json::Value, settings: &serde_json::Value) -> serde_json::Value {
    let mut out = defaults.clone();
    if let (Some(o), Some(s)) = (out.as_object_mut(), settings.as_object()) {
        for (k, v) in s {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Parse settings for a collector, applying manifest defaults first.
pub(crate) fn parse_settings<T: DeserializeOwned>(
    defaults: &serde_json::Value,
    settings: &serde_json::Value,
) -> Result<T, ilios_core::CollectorError> {
    serde_json::from_value(merged_settings(defaults, settings)).map_err(|e| ilios_core::CollectorError::Config(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_roundtrip() {
        let w = wide("Zażółć");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(from_wide(&w), "Zażółć");
        assert_eq!(from_wide(&[0x41, 0x42]), "AB");
    }

    #[test]
    fn filetime_conversion() {
        // 2021-01-01T00:00:00Z
        let ft: u64 = (1_609_459_200 + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime_to_utc(ft).unwrap().to_rfc3339(), "2021-01-01T00:00:00+00:00");
        assert!(filetime_to_utc(0).is_none());
    }

    #[test]
    fn diff_maps_reports_all_kinds() {
        let old: BTreeMap<u32, &str> = [(1, "a"), (2, "b"), (3, "c")].into();
        let new: BTreeMap<u32, &str> = [(1, "a"), (2, "B"), (4, "d")].into();
        let d = diff_maps(&old, &new);
        assert_eq!(d.len(), 3);
        assert_eq!(d[0], (&2, Change::Changed { old: &"b", new: &"B" }));
        assert_eq!(d[1], (&3, Change::Removed(&"c")));
        assert_eq!(d[2], (&4, Change::Added(&"d")));
    }

    #[test]
    fn error_text_has_code_and_name() {
        let t = win32_error_text(5);
        assert!(t.starts_with("Win32 error 5 (ERROR_ACCESS_DENIED)"), "{t}");
    }

    #[test]
    fn settings_merge_keeps_defaults() {
        let d = serde_json::json!({"a": 1, "b": 2});
        let s = serde_json::json!({"b": 3});
        assert_eq!(merged_settings(&d, &s), serde_json::json!({"a": 1, "b": 3}));
    }

    #[test]
    fn misc_helpers() {
        assert_eq!(basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
        assert_eq!(safe_file_name("Microsoft-Windows-PowerShell/Operational"), "Microsoft-Windows-PowerShell_Operational");
        let dir = tempfile::tempdir().unwrap();
        save_state(dir.path(), "x.json", &vec![1, 2, 3]).unwrap();
        assert_eq!(load_state::<Vec<i32>>(dir.path(), "x.json").unwrap(), vec![1, 2, 3]);
    }
}
