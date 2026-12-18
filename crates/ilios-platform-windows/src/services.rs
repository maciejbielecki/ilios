//! `windows.services` — Service Control Manager enumeration and change
//! detection (install / delete / start / stop / configuration change).

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, ServiceInfo, ServiceMonitor,
    Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_DRIVER, SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32,
};
use windows::core::PCWSTR;

use crate::eventlog::normalize::suspicious_command;
use crate::util::{self, Change, from_pwstr, wide, win32_code};

pub(crate) const ID: &str = "windows.services";
const STATE_FILE: &str = "services_baseline.json";

/// Services whose stop / disable is security relevant.
const SECURITY_SERVICES: &[&str] = &[
    "windefend",
    "wdnissvc",
    "sense",
    "mpssvc",
    "bfe",
    "eventlog",
    "wscsvc",
    "securityhealthservice",
    "sysmon",
    "sysmon64",
    "ilios-agent",
    "wuauserv",
    "vss",
    "sgrmbroker",
];

struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

/// One service as tracked between polls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Svc {
    pub name: String,
    pub display_name: String,
    /// Stable state: running / stopped / paused (pending states keep the
    /// previous stable value).
    pub state: String,
    pub start_type: Option<String>,
    pub exe: Option<String>,
    pub account: Option<String>,
    pub pid: Option<u32>,
    pub driver: bool,
    pub config_readable: bool,
}

impl Svc {
    fn info(&self) -> ServiceInfo {
        ServiceInfo {
            name: self.name.clone(),
            display_name: Some(self.display_name.clone()),
            state: Some(self.state.clone()),
            previous_state: None,
            start_type: self.start_type.clone(),
            exe: self.exe.clone(),
            account: self.account.clone(),
            pid: self.pid,
        }
    }
    fn security_relevant(&self) -> bool {
        SECURITY_SERVICES.contains(&self.name.to_ascii_lowercase().as_str())
    }
}

fn state_name(s: u32) -> &'static str {
    match s {
        1 => "stopped",
        2 => "starting",
        3 => "stopping",
        4 => "running",
        5 => "continuing",
        6 => "pausing",
        7 => "paused",
        _ => "unknown",
    }
}

fn start_type_name(t: u32) -> &'static str {
    match t {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    }
}

/// Enumerate services (and drivers when asked). Returns (services, unreadable configs).
pub(crate) fn enumerate(drivers: bool, include_user_instances: bool) -> Result<BTreeMap<String, Svc>, String> {
    // SAFETY: local SCM, active database; handle owned by Scm.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) }
        .map_err(|e| format!("OpenSCManagerW: {}", util::hresult_text(&e)))?;
    let scm = Scm(scm);
    let ty = if drivers { ENUM_SERVICE_TYPE(SERVICE_WIN32.0 | SERVICE_DRIVER.0) } else { SERVICE_WIN32 };
    let mut out = BTreeMap::new();
    let mut resume = 0u32;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let mut needed = 0u32;
        let mut count = 0u32;
        // SAFETY: buffer valid; strings returned point into `buf`.
        let r = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                ty,
                SERVICE_STATE_ALL,
                Some(&mut buf),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        let more = match r {
            Ok(()) => false,
            Err(e) if win32_code(&e) == Some(234) => true, // ERROR_MORE_DATA
            Err(e) => return Err(format!("EnumServicesStatusExW: {}", util::hresult_text(&e))),
        };
        // SAFETY: the API wrote `count` ENUM_SERVICE_STATUS_PROCESSW records at the start of `buf`.
        let recs = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize) };
        for r in recs {
            // SAFETY: string pointers point into `buf`, which is still alive.
            let name = unsafe { from_pwstr(r.lpServiceName) };
            // SAFETY: as above.
            let display = unsafe { from_pwstr(r.lpDisplayName) };
            let st = r.ServiceStatusProcess;
            let raw_type = st.dwServiceType.0;
            if !include_user_instances && raw_type & 0x80 != 0 {
                continue; // SERVICE_USERSERVICE_INSTANCE (per-logon copies like CDPUserSvc_1a2b3)
            }
            let mut s = Svc {
                name: name.clone(),
                display_name: display,
                state: state_name(st.dwCurrentState.0).to_string(),
                start_type: None,
                exe: None,
                account: None,
                pid: Some(st.dwProcessId).filter(|p| *p != 0),
                driver: raw_type & 0x0B != 0 && raw_type & 0x30 == 0,
                config_readable: false,
            };
            read_config(&scm, &mut s);
            out.insert(name.to_ascii_lowercase(), s);
        }
        if !more {
            break;
        }
        if count == 0 {
            buf.resize((needed as usize).max(buf.len() * 2), 0);
        }
    }
    Ok(out)
}

fn read_config(scm: &Scm, s: &mut Svc) {
    let w = wide(&s.name);
    // SAFETY: NUL-terminated name; handle closed by Scm.
    let Ok(h) = (unsafe { OpenServiceW(scm.0, PCWSTR(w.as_ptr()), SERVICE_QUERY_CONFIG) }) else { return };
    let h = Scm(h);
    let mut needed = 0u32;
    // SAFETY: size query.
    let _ = unsafe { QueryServiceConfigW(h.0, None, 0, &mut needed) };
    if needed == 0 {
        return;
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: aligned buffer of `needed` bytes.
    if unsafe { QueryServiceConfigW(h.0, Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW), needed, &mut needed) }.is_err() {
        return;
    }
    // SAFETY: buffer holds a QUERY_SERVICE_CONFIGW with strings inside it.
    let c = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    s.start_type = Some(start_type_name(c.dwStartType.0).to_string());
    // SAFETY: strings point into `buf`.
    s.exe = Some(unsafe { from_pwstr(c.lpBinaryPathName) }).filter(|x| !x.is_empty());
    // SAFETY: as above.
    s.account = Some(unsafe { from_pwstr(c.lpServiceStartName) }).filter(|x| !x.is_empty());
    s.config_readable = true;
}

/// Keep the previous stable state while a service is in a pending state.
fn stabilize(prev: Option<&BTreeMap<String, Svc>>, mut new: BTreeMap<String, Svc>) -> BTreeMap<String, Svc> {
    if let Some(prev) = prev {
        for (k, s) in new.iter_mut() {
            if !matches!(s.state.as_str(), "running" | "stopped" | "paused")
                && let Some(p) = prev.get(k)
            {
                s.state = p.state.clone();
            }
            // Config may be transiently unreadable; keep the last known one.
            if !s.config_readable
                && let Some(p) = prev.get(k).filter(|p| p.config_readable)
            {
                s.start_type = p.start_type.clone();
                s.exe = p.exe.clone();
                s.account = p.account.clone();
                s.config_readable = true;
            }
        }
    }
    new
}

/// Turn snapshot differences into events.
pub(crate) fn diff_events(old: &BTreeMap<String, Svc>, new: &BTreeMap<String, Svc>, emit_install: bool, at_startup: bool) -> Vec<Event> {
    let mut out = Vec::new();
    for (_, c) in util::diff_maps(old, new) {
        match c {
            Change::Added(s) => {
                if !emit_install {
                    continue;
                }
                let susp = s.exe.as_deref().is_some_and(suspicious_command);
                let mut ev = base(s, "service_install", if susp { Severity::High } else { Severity::Medium })
                    .message(format!("{} installed: {} ({})", kind(s), s.name, s.exe.clone().unwrap_or_default()))
                    .tag("persistence");
                if susp {
                    ev = ev.tag("suspicious_service_path");
                }
                if at_startup {
                    ev = ev.field("detected_at_startup", true);
                }
                out.push(ev);
            }
            Change::Removed(s) => out.push(base(s, "service_delete", Severity::Low).message(format!("{} deleted: {}", kind(s), s.name))),
            Change::Changed { old: o, new: n } => {
                let mut changed = Vec::new();
                if o.exe != n.exe {
                    changed.push("exe");
                }
                if o.account != n.account {
                    changed.push("account");
                }
                if o.start_type != n.start_type {
                    changed.push("start_type");
                }
                if !changed.is_empty() && o.config_readable && n.config_readable {
                    let mut sev = if changed.contains(&"exe") || changed.contains(&"account") { Severity::Medium } else { Severity::Low };
                    if n.security_relevant() && n.start_type.as_deref() == Some("disabled") {
                        sev = Severity::High;
                    }
                    if n.exe.as_deref().is_some_and(suspicious_command) && changed.contains(&"exe") {
                        sev = Severity::High;
                    }
                    let mut ev = base(n, "service_config_change", sev)
                        .message(format!("Service {} configuration changed: {}", n.name, changed.join(", ")))
                        .field("changed", changed.clone())
                        .field("old_exe", o.exe.clone())
                        .field("old_account", o.account.clone())
                        .field("old_start_type", o.start_type.clone());
                    if changed.contains(&"exe") {
                        ev = ev.tag("persistence");
                    }
                    out.push(ev);
                }
                if o.state != n.state {
                    let action = match n.state.as_str() {
                        "running" => "service_start",
                        "stopped" => "service_stop",
                        _ => "service_state_change",
                    };
                    let sev = if action == "service_stop" && n.security_relevant() { Severity::High } else { Severity::Info };
                    let mut ev = base(n, action, sev).message(format!("Service {} {} -> {}", n.name, o.state, n.state));
                    if let Some(sv) = ev.service.as_mut() {
                        sv.previous_state = Some(o.state.clone());
                    }
                    out.push(ev);
                }
            }
        }
    }
    out
}

fn kind(s: &Svc) -> &'static str {
    if s.driver { "Driver" } else { "Service" }
}

fn base(s: &Svc, action: &str, sev: Severity) -> Event {
    let mut ev = util::event(ID, EventCategory::Service, action, "polling", "scm").severity(sev).service(s.info());
    if s.driver {
        ev = ev.tag("driver");
    }
    if s.security_relevant() {
        ev = ev.tag("security_service");
    }
    ev
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    include_drivers: bool,
    include_user_service_instances: bool,
    /// Do not report live service installs while the System channel is
    /// readable (System 7045 via windows.eventlog is authoritative).
    defer_to_eventlog: bool,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 10, "include_drivers": true, "include_user_service_instances": false, "defer_to_eventlog": true })
}

const DOCS: &str = r#"# windows.services

Enumerates services and drivers through the Service Control Manager
(`EnumServicesStatusExW` + `QueryServiceConfigW`) every `interval_secs` and
emits `service_install`, `service_delete`, `service_start`, `service_stop`
and `service_config_change` (binary path, account or start type; old values
in `fields.old_*`). The baseline is persisted, so changes made while the
agent was stopped are reported at the next start (`fields.detected_at_startup`).

* Stopping or disabling security services (Defender, firewall, event log,
  Sysmon, ...) is `high` severity.
* **Duplicates:** with `defer_to_eventlog = true` (default) live installs are
  not reported while the System channel is readable, because System 7045
  (`windows.eventlog`) records them with exact time — including services that
  exist only for a few seconds. If you disable `windows.eventlog`, set
  `defer_to_eventlog = false`.
* Unelevated, the configuration of a few protected services is unreadable;
  the count is reported by `probe()`. SCM change notifications
  (`NotifyServiceStatusChange`) are not used: changes are detected by polling.
"#;

/// SCM polling monitor.
#[derive(Debug, Default)]
pub struct ServicesCollector;

#[async_trait]
impl Collector for ServicesCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows services",
            description: "Service and driver inventory from the SCM with install/delete/start/stop/configuration change detection.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_secs": { "type": "integer", "minimum": 1, "maximum": 86400 },
                    "include_drivers": { "type": "boolean" },
                    "include_user_service_instances": { "type": "boolean", "description": "Report per-logon user service copies (e.g. CDPUserSvc_xxxx)." },
                    "defer_to_eventlog": { "type": "boolean", "description": "Leave live install events to System 7045 when that channel is readable." }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["service.inventory", "service.changes", "service.install"],
            permissions: &["scm:enumerate", "service:query_config"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("service.inventory", e.to_string())],
        };
        let r = tokio::task::spawn_blocking(move || enumerate(s.include_drivers, s.include_user_service_instances)).await;
        match r {
            Ok(Ok(m)) => {
                let unreadable = m.values().filter(|s| !s.config_readable).count();
                let poll = format!("polling every {} s (SCM change notifications not implemented)", s.interval_secs);
                vec![
                    Capability::supported("service.inventory", "scm"),
                    if unreadable == 0 {
                        Capability::limited("service.changes", "polling", poll)
                    } else {
                        Capability::limited(
                            "service.changes",
                            "polling",
                            format!(
                                "{poll}; configuration of {unreadable} of {} services is not readable by this account (needs elevation)",
                                m.len()
                            ),
                        )
                    },
                    Capability::limited(
                        "service.install",
                        "polling",
                        "services created and deleted between two polls are missed; System 7045 (windows.eventlog) records every SCM install",
                    ),
                ]
            }
            Ok(Err(e)) => vec![Capability::unavailable("service.inventory", e)],
            Err(e) => vec![Capability::unavailable("service.inventory", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(1));
        let mut prev: Option<BTreeMap<String, Svc>> = util::load_state(&ctx.state_dir, STATE_FILE);
        let mut startup = true;
        let mut defer = false;
        let mut defer_checked: Option<std::time::Instant> = None;
        loop {
            if s.defer_to_eventlog && defer_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
                defer = tokio::task::spawn_blocking(|| crate::eventlog::channel_readable("System")).await.unwrap_or(false);
                defer_checked = Some(std::time::Instant::now());
            }
            let (drivers, users) = (s.include_drivers, s.include_user_service_instances);
            match tokio::task::spawn_blocking(move || enumerate(drivers, users)).await.map_err(CollectorError::other)? {
                Ok(snap) => {
                    let snap = stabilize(prev.as_ref(), snap);
                    if let Some(old) = &prev {
                        for ev in diff_events(old, &snap, startup || !defer, startup) {
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    if prev.as_ref() != Some(&snap)
                        && let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &snap)
                    {
                        ctx.health.error(format!("cannot persist baseline: {e}"));
                    }
                    prev = Some(snap);
                    startup = false;
                    ctx.health.healthy();
                }
                Err(e) => ctx.health.degraded(e),
            }
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl ServiceMonitor for ServicesCollector {
    async fn list_services(&self) -> Result<Vec<ServiceInfo>, CollectorError> {
        tokio::task::spawn_blocking(|| enumerate(true, false))
            .await
            .map_err(CollectorError::other)?
            .map(|m| m.values().map(Svc::info).collect())
            .map_err(CollectorError::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(name: &str, state: &str, exe: &str) -> Svc {
        Svc {
            name: name.into(),
            display_name: name.into(),
            state: state.into(),
            start_type: Some("auto".into()),
            exe: Some(exe.into()),
            account: Some("LocalSystem".into()),
            pid: None,
            driver: false,
            config_readable: true,
        }
    }

    #[test]
    fn diff_install_delete_state_and_config() {
        let mut old = BTreeMap::new();
        old.insert("windefend".into(), svc("WinDefend", "running", r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"));
        old.insert("gone".into(), svc("Gone", "stopped", r"C:\gone.exe"));
        old.insert("app".into(), svc("App", "running", r#""C:\Program Files\App\app.exe""#));
        let mut new = old.clone();
        new.remove("gone");
        new.insert("evil".into(), svc("Evil", "running", r"cmd.exe /c C:\Users\Public\x.exe"));
        new.get_mut("windefend").unwrap().state = "stopped".into();
        new.get_mut("app").unwrap().exe = Some(r"C:\Users\Public\app.exe".into());
        let evs = diff_events(&old, &new, true, false);
        let find = |a: &str| evs.iter().find(|e| e.action == a).unwrap_or_else(|| panic!("{a} missing"));
        assert_eq!(find("service_install").severity, Severity::High);
        assert_eq!(find("service_delete").service.as_ref().unwrap().name, "Gone");
        let stop = find("service_stop");
        assert_eq!(stop.severity, Severity::High);
        assert_eq!(stop.service.as_ref().unwrap().previous_state.as_deref(), Some("running"));
        let cfg = find("service_config_change");
        assert_eq!(cfg.fields["changed"], json!(["exe"]));
        assert_eq!(cfg.severity, Severity::High);
        // install deferred to the event log
        assert!(diff_events(&old, &new, false, false).iter().all(|e| e.action != "service_install"));
    }

    #[test]
    fn pending_state_keeps_previous() {
        let mut old = BTreeMap::new();
        old.insert("a".into(), svc("A", "running", "a.exe"));
        let mut new = BTreeMap::new();
        new.insert("a".into(), svc("A", "stopping", "a.exe"));
        let st = stabilize(Some(&old), new);
        assert_eq!(st["a"].state, "running");
        assert!(diff_events(&old, &st, true, false).is_empty());
    }

    #[test]
    fn live_enumeration() {
        let m = enumerate(true, false).unwrap();
        assert!(m.len() > 50);
        let ev = m.get("eventlog").expect("EventLog service");
        assert_eq!(ev.state, "running");
        assert!(ev.config_readable);
        assert!(m.values().any(|s| s.driver));
    }
}
