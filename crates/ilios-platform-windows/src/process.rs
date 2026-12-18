//! `windows.process` — process snapshot (Toolhelp32 + per-process enrichment)
//! and start/stop detection by snapshot diffing.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, ProcessInfo, ProcessMonitor,
};
use serde::Deserialize;
use serde_json::json;
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::Security::TOKEN_QUERY;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::host::Token;
use crate::util::{self, OwnedHandle, from_wide};

pub(crate) const ID: &str = "windows.process";

/// One Toolhelp entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ThEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

/// All processes from a Toolhelp32 snapshot.
pub(crate) fn toolhelp() -> Result<Vec<ThEntry>, String> {
    // SAFETY: plain snapshot creation; handle closed by OwnedHandle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| util::hresult_text(&e))?;
    let snap = OwnedHandle::new(snap);
    let mut pe = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut out = Vec::new();
    // SAFETY: pe is a valid, size-initialised PROCESSENTRY32W.
    let mut ok = unsafe { Process32FirstW(snap.raw(), &mut pe) }.is_ok();
    while ok {
        out.push(ThEntry { pid: pe.th32ProcessID, ppid: pe.th32ParentProcessID, name: from_wide(&pe.szExeFile) });
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap.raw(), &mut pe) }.is_ok();
    }
    Ok(out)
}

/// Details readable through a process handle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Details {
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub user: Option<String>,
    pub elevated: Option<bool>,
    pub integrity: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub session: Option<u32>,
    /// The process could be opened at all.
    pub opened: bool,
}

fn open_limited(pid: u32) -> Option<OwnedHandle> {
    // SAFETY: requesting the minimal query right; handle closed by OwnedHandle.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok().map(OwnedHandle::new)
}

/// Full image path of a process (needs PROCESS_QUERY_LIMITED_INFORMATION).
pub(crate) fn image_path(pid: u32) -> Option<String> {
    let h = open_limited(pid)?;
    image_path_h(h.raw())
}

fn image_path_h(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: buffer valid for `len` u16s.
    unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn cmdline_h(h: HANDLE) -> Option<String> {
    let mut len = 0u32;
    // SAFETY: size query (expected to fail with STATUS_INFO_LENGTH_MISMATCH).
    let _ = unsafe { NtQueryInformationProcess(h, ProcessCommandLineInformation, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 || len > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: buffer (8-aligned) valid for `len` bytes.
    let st = unsafe { NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr() as _, len, &mut len) };
    if st.0 < 0 {
        return None;
    }
    // SAFETY: the buffer starts with a UNICODE_STRING whose Buffer points into `buf`.
    unsafe {
        let us = &*(buf.as_ptr() as *const windows::Win32::Foundation::UNICODE_STRING);
        if us.Buffer.is_null() || us.Length == 0 {
            return None;
        }
        let s = std::slice::from_raw_parts(us.Buffer.0, us.Length as usize / 2);
        Some(String::from_utf16_lossy(s))
    }
}

fn start_time_h(h: HANDLE) -> Option<DateTime<Utc>> {
    let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: valid out pointers.
    unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) }.ok()?;
    util::filetime_to_utc(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
}

/// SID → account name cache (LookupAccountSid is slow).
#[derive(Default)]
pub(crate) struct SidCache(HashMap<String, Option<String>>);

impl SidCache {
    fn name(&mut self, sid: &str) -> Option<String> {
        self.0.entry(sid.to_string()).or_insert_with(|| crate::host::lookup_sid_string(sid)).clone()
    }
}

/// Read everything available about `pid`.
pub(crate) fn details(pid: u32, sids: &mut SidCache) -> Details {
    let mut d = Details::default();
    let mut session = 0u32;
    // SAFETY: valid out pointer.
    if unsafe { ProcessIdToSessionId(pid, &mut session) }.is_ok() {
        d.session = Some(session);
    }
    let Some(h) = open_limited(pid) else { return d };
    d.opened = true;
    d.exe = image_path_h(h.raw());
    d.cmdline = cmdline_h(h.raw());
    d.start_time = start_time_h(h.raw());
    let mut tok = HANDLE::default();
    // SAFETY: valid process handle and out pointer.
    if unsafe { OpenProcessToken(h.raw(), TOKEN_QUERY, &mut tok) }.is_ok() {
        let tok = OwnedHandle::new(tok);
        let t = Token(tok.raw());
        d.user = t.user_sid().map(|s| sids.name(&s).unwrap_or(s));
        d.elevated = t.elevated();
        d.integrity = t.integrity();
    }
    d
}

/// Identity of a process across polls (pid reuse with identical parent and
/// image name between two polls is ignored).
type Key = (u32, u32, String);

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Proc {
    pub entry: ThEntry,
    pub d: Details,
}

impl Proc {
    fn info(&self) -> ProcessInfo {
        ProcessInfo {
            pid: Some(self.entry.pid),
            ppid: Some(self.entry.ppid).filter(|p| *p != 0 || self.entry.pid == 4),
            name: Some(self.entry.name.clone()),
            exe: self.d.exe.clone(),
            cmdline: self.d.cmdline.clone(),
            user: self.d.user.clone(),
            integrity: self.d.integrity.clone(),
            elevated: self.d.elevated,
            start_time: self.d.start_time,
            ..Default::default()
        }
    }
}

/// Snapshot with enrichment reuse: only new processes are opened.
pub(crate) fn snapshot_with(prev: &BTreeMap<Key, Proc>, sids: &mut SidCache) -> Result<BTreeMap<Key, Proc>, String> {
    let mut out = BTreeMap::new();
    for e in toolhelp()? {
        let key = (e.pid, e.ppid, e.name.clone());
        let p = match prev.get(&key) {
            Some(p) => p.clone(),
            None => Proc { d: details(e.pid, sids), entry: e },
        };
        out.insert(key, p);
    }
    Ok(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_ms: u64,
    emit_initial: bool,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_ms": 2000, "emit_initial": false })
}

const DOCS: &str = r#"# windows.process

Takes a Toolhelp32 process snapshot every `interval_ms` and emits
`process_start` / `process_stop` by diffing. New processes are enriched once:
full image path, command line (`NtQueryInformationProcess`), user, session,
elevation, integrity level and start time, plus parent name / path / command
line for process trees.

The snapshot is taken every `interval_ms` whether or not the agent is
elevated; elevation only changes how much of each process can be read.

**Limitations (reported as `limited`):** polling misses processes that live
shorter than the interval, and without elevation the command line, path and
token of other users' and protected processes are unreadable. To record
every process start, use one of these event sources through
`windows.eventlog`:
* Security 4688: needs the *Audit Process Creation* policy (plus
  command-line auditing for the command line) and an agent that may read the
  Security log (Administrator / LocalSystem).
* Sysmon event 1: only if Sysmon is installed.

Kernel ETW tracing (`windows.etw`) is not implemented in this version.
Command lines follow the agent privacy policy.
"#;

/// Capability detail for `process.creation` / `process.termination`. The
/// polling interval is the configured `interval_ms` whatever the privilege
/// level, so the text does not depend on elevation.
pub(crate) fn poll_detail(interval_ms: u64) -> String {
    format!(
        "polling every {interval_ms} ms (with or without elevation): processes living shorter than the interval are missed; \
         to record every start use Security 4688 via windows.eventlog (needs the Audit Process Creation policy and an Administrator/LocalSystem agent) \
         or Sysmon event 1 via windows.eventlog if Sysmon is installed; kernel ETW tracing is not implemented in this version"
    )
}

/// Polling process monitor.
#[derive(Debug, Default)]
pub struct ProcessCollector;

fn start_event(p: &Proc, parent: Option<&Proc>, ctx_cmd: &dyn Fn(Option<String>) -> Option<String>) -> Event {
    let mut info = p.info();
    info.cmdline = ctx_cmd(info.cmdline);
    if let Some(par) = parent {
        // Only a real parent if it started before the child (pid reuse guard).
        let plausible = match (par.d.start_time, p.d.start_time) {
            (Some(a), Some(b)) => a <= b,
            _ => true,
        };
        if plausible {
            info.parent_name = Some(par.entry.name.clone());
            info.parent_exe = par.d.exe.clone();
            info.parent_cmdline = ctx_cmd(par.d.cmdline.clone());
        }
    }
    let mut ev = util::event(ID, EventCategory::Process, "process_start", "polling", "toolhelp")
        .message(format!("Process started: {} (pid {})", p.entry.name, p.entry.pid))
        .process(info);
    if let Some(t) = p.d.start_time {
        ev.ts = t;
    }
    if let Some(s) = p.d.session {
        ev.fields.insert("session_id".into(), s.into());
    }
    if !p.d.opened {
        ev.fields.insert("details_unreadable".into(), true.into());
    }
    ev
}

fn stop_event(p: &Proc, ctx_cmd: &dyn Fn(Option<String>) -> Option<String>) -> Event {
    let mut info = p.info();
    info.cmdline = ctx_cmd(info.cmdline);
    let mut ev = util::event(ID, EventCategory::Process, "process_stop", "polling", "toolhelp")
        .message(format!("Process exited: {} (pid {})", p.entry.name, p.entry.pid))
        .process(info);
    if let Some(s) = p.d.session {
        ev.fields.insert("session_id".into(), s.into());
    }
    ev
}

/// Diff two snapshots into start/stop events.
pub(crate) fn diff_events(
    old: &BTreeMap<Key, Proc>,
    new: &BTreeMap<Key, Proc>,
    cmd: &dyn Fn(Option<String>) -> Option<String>,
) -> Vec<Event> {
    let by_pid: HashMap<u32, &Proc> = new.values().map(|p| (p.entry.pid, p)).chain(old.values().map(|p| (p.entry.pid, p))).collect();
    let mut evs = Vec::new();
    for (k, c) in util::diff_maps(old, new) {
        match c {
            util::Change::Added(p) => evs.push(start_event(p, by_pid.get(&k.1).copied(), cmd)),
            util::Change::Removed(p) => evs.push(stop_event(p, cmd)),
            util::Change::Changed { .. } => {}
        }
    }
    evs
}

#[async_trait]
impl Collector for ProcessCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows processes",
            description: "Process snapshot and start/stop detection by snapshot diffing, with parent enrichment for process trees.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_ms": { "type": "integer", "minimum": 250, "maximum": 600000, "description": "Polling interval." },
                    "emit_initial": { "type": "boolean", "description": "Emit process_start for every process found at start-up." }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["process.snapshot", "process.creation", "process.termination", "process.cmdline", "process.tree"],
            permissions: &["process:query_limited (all processes need Administrator)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("process.snapshot", e.to_string())],
        };
        let r = tokio::task::spawn_blocking(|| {
            let mut sids = SidCache::default();
            snapshot_with(&BTreeMap::new(), &mut sids)
        })
        .await;
        let snap = match r {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return vec![Capability::unavailable("process.snapshot", e)],
            Err(e) => return vec![Capability::unavailable("process.snapshot", e.to_string())],
        };
        let total = snap.len();
        let cmd = snap.values().filter(|p| p.d.cmdline.is_some()).count();
        let opened = snap.values().filter(|p| p.d.opened).count();
        let full = crate::host::privileges().is_full();
        let poll = poll_detail(s.interval_ms);
        let readable = format!(
            "{cmd} of {total} command lines and {opened} of {total} process handles readable now{}",
            if full { " (protected processes stay unreadable)" } else { "; other users' and protected processes need elevation" }
        );
        vec![
            Capability::supported("process.snapshot", "toolhelp"),
            Capability::limited("process.creation", "polling", poll.clone()),
            Capability::limited("process.termination", "polling", poll),
            if cmd == total {
                Capability::supported("process.cmdline", "NtQueryInformationProcess")
            } else {
                let c = Capability::limited("process.cmdline", "NtQueryInformationProcess", readable);
                if full { c } else { c.privileged() }
            },
            Capability::supported("process.tree", "toolhelp"),
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_millis(s.interval_ms.max(250));
        let mut prev: Option<BTreeMap<Key, Proc>> = None;
        let mut sids = Some(SidCache::default());
        let privacy = ctx.privacy.clone();
        let cmd = move |c: Option<String>| privacy.apply_cmdline(c);
        ctx.health.healthy();
        loop {
            let base = prev.clone().unwrap_or_default();
            let mut cache = sids.take().unwrap_or_default();
            let (res, cache) = tokio::task::spawn_blocking(move || {
                let r = snapshot_with(&base, &mut cache);
                (r, cache)
            })
            .await
            .map_err(CollectorError::other)?;
            sids = Some(cache);
            match res {
                Ok(snap) => {
                    let evs = match &prev {
                        Some(old) => diff_events(old, &snap, &cmd),
                        None if s.emit_initial => diff_events(&BTreeMap::new(), &snap, &cmd),
                        None => Vec::new(),
                    };
                    for ev in evs {
                        ctx.sink.emit(ev).await?;
                    }
                    prev = Some(snap);
                }
                Err(e) => ctx.health.error(format!("process snapshot failed: {e}")),
            }
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl ProcessMonitor for ProcessCollector {
    async fn snapshot(&self) -> Result<Vec<ProcessInfo>, CollectorError> {
        tokio::task::spawn_blocking(|| {
            let mut sids = SidCache::default();
            snapshot_with(&BTreeMap::new(), &mut sids).map(|m| m.values().map(Proc::info).collect())
        })
        .await
        .map_err(CollectorError::other)?
        .map_err(CollectorError::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, ppid: u32, name: &str) -> Proc {
        Proc { entry: ThEntry { pid, ppid, name: name.into() }, d: Details { cmdline: Some(format!("{name} --x")), ..Default::default() } }
    }

    #[test]
    fn poll_detail_names_real_alternatives_only() {
        let d = poll_detail(2000);
        assert!(d.starts_with("polling every 2000 ms (with or without elevation)"), "{d}");
        assert!(d.contains("Security 4688 via windows.eventlog") && d.contains("Sysmon event 1"), "{d}");
        assert!(d.contains("kernel ETW tracing is not implemented"), "{d}");
        assert!(!d.contains("use windows.etw") && !d.contains("run windows.etw"), "{d}");
        assert!(!DOCS.contains("run `windows.etw`") && DOCS.contains("is not implemented in this version"));
    }

    #[test]
    fn diff_produces_start_with_parent_and_stop() {
        let a = p(100, 4, "explorer.exe");
        let b = p(200, 100, "cmd.exe");
        let c = p(300, 100, "old.exe");
        let map = |xs: &[&Proc]| -> BTreeMap<Key, Proc> {
            xs.iter().map(|x| ((x.entry.pid, x.entry.ppid, x.entry.name.clone()), (*x).clone())).collect()
        };
        let old = map(&[&a, &c]);
        let new = map(&[&a, &b]);
        let id = |c: Option<String>| c;
        let evs = diff_events(&old, &new, &id);
        assert_eq!(evs.len(), 2);
        let start = evs.iter().find(|e| e.action == "process_start").unwrap();
        let pi = start.process.as_ref().unwrap();
        assert_eq!(pi.parent_name.as_deref(), Some("explorer.exe"));
        assert_eq!(pi.parent_cmdline.as_deref(), Some("explorer.exe --x"));
        assert!(evs.iter().any(|e| e.action == "process_stop" && e.process.as_ref().unwrap().pid == Some(300)));
        let none = |_: Option<String>| None;
        let evs = diff_events(&old, &new, &none);
        assert!(evs.iter().all(|e| e.process.as_ref().unwrap().cmdline.is_none()), "privacy applied");
    }

    #[test]
    fn live_snapshot_reads_own_process() {
        let mut sids = SidCache::default();
        let snap = snapshot_with(&BTreeMap::new(), &mut sids).unwrap();
        let me = std::process::id();
        let mine = snap.values().find(|p| p.entry.pid == me).expect("own process listed");
        assert!(mine.d.opened);
        assert!(mine.d.exe.as_deref().unwrap().to_ascii_lowercase().ends_with(".exe"));
        assert!(mine.d.cmdline.is_some());
        assert!(mine.d.start_time.is_some());
        assert!(mine.d.user.is_some());
        assert!(mine.d.integrity.is_some());
    }

    #[tokio::test]
    async fn live_detects_child_start_and_stop() {
        let mut sids = SidCache::default();
        let before = snapshot_with(&BTreeMap::new(), &mut sids).unwrap();
        let mut child = std::process::Command::new("cmd.exe").args(["/c", "ping -n 3 127.0.0.1 >NUL"]).spawn().unwrap();
        let during = snapshot_with(&before, &mut sids).unwrap();
        let id = |c: Option<String>| c;
        let evs = diff_events(&before, &during, &id);
        let start = evs.iter().find(|e| e.action == "process_start" && e.process.as_ref().unwrap().pid == Some(child.id()));
        let start = start.expect("child start detected");
        assert!(start.process.as_ref().unwrap().cmdline.as_deref().unwrap().contains("ping -n 3"));
        assert!(start.process.as_ref().unwrap().parent_name.is_some());
        child.wait().unwrap();
        let after = snapshot_with(&during, &mut sids).unwrap();
        let evs = diff_events(&during, &after, &id);
        assert!(evs.iter().any(|e| e.action == "process_stop" && e.process.as_ref().unwrap().pid == Some(child.id())));
    }
}
