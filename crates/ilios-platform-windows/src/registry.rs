//! `windows.registry` — `RegNotifyChangeKeyValue` on persistence- and
//! security-relevant keys combined with value snapshots, so every event says
//! exactly which value was added / changed / deleted (old and new data).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, CapabilityStatus, Collector, CollectorContext, CollectorError, Event, EventCategory, HealthHandle, ModuleManifest,
    PrivacyPolicy, ProbeEnv, RegistryInfo, Severity, redact,
};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::json;
use windows::Win32::Foundation::{ERROR_SUCCESS, WAIT_OBJECT_0};
use windows::Win32::System::Registry::{REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, RegNotifyChangeKeyValue};
use windows::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};

use crate::reg::{RegKey, RegValue, View};
use crate::util::{self, WinEvent, win32_error_text};

pub(crate) const ID: &str = "windows.registry";

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum KeySpec {
    Path(String),
    Full {
        path: String,
        #[serde(default)]
        depth: u32,
        /// Only track these value names (case-insensitive). Empty = all.
        #[serde(default)]
        values: Vec<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    keys: Vec<KeySpec>,
    max_value_len: usize,
    coalesce_ms: u64,
    retry_secs: u64,
}

fn default_settings() -> serde_json::Value {
    json!({
        "keys": [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            r"HKU\*\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKU\*\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Windows",
            r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            { "path": r"HKU\*\Environment", "values": ["UserInitMprLogonScript"] },
            { "path": r"HKU\*\Software\Classes\ms-settings\Shell\Open\command", "depth": 0 },
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            { "path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "depth": 1 },
            { "path": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "depth": 1 },
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
            r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
            { "path": r"HKLM\SYSTEM\CurrentControlSet\Services", "depth": 2, "values": ["ServiceDll", "FailureCommand"] },
            { "path": r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender", "depth": 3 },
            { "path": r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall", "depth": 2 },
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
            { "path": r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components", "depth": 1, "values": ["StubPath"] }
        ],
        "max_value_len": 1024,
        "coalesce_ms": 250,
        "retry_secs": 300
    })
}

const DOCS: &str = r#"# windows.registry

Watches registry keys with `RegNotifyChangeKeyValue` and keeps a value
snapshot per key (down to `depth` sub key levels), so events carry the exact
value: `registry_set` (`fields.change` = `added` | `modified`, with
`registry.old_value_data`), `registry_delete` (value or key) and
`registry_key_create` (direct sub keys of a watched key). Data is rendered as
text (`REG_DWORD` as `1 (0x1)`, binary as hex) and capped at `max_value_len`.

* `HKU\*\...` expands, at start, to every loaded user hive (`S-1-5-21-*`)
  and LocalSystem (`S-1-5-18`). Without elevation only the agent account's
  own hive is readable; the others are reported `unavailable`. Hives loaded
  later (a user logging on) are picked up at the next module restart.
* Service binaries and accounts (`ImagePath`, `ObjectName`) are owned by
  `windows.services`; this module watches only `ServiceDll` and
  `FailureCommand` below `Services`. PowerShell logging policy keys are owned
  by `windows.powershell`.
* Missing keys are retried every `retry_secs`; when they appear a
  `registry_key_create` event is emitted.
* Severity and tags (`persistence`, `defense_evasion`, `credential_access`,
  `uac_bypass`) are derived from the key (Run keys, IFEO Debugger, Winlogon,
  AppInit_DLLs, LSA, WDigest, Defender / firewall policy, ...).
"#;

/// A resolved key to watch.
#[derive(Debug, Clone)]
struct Target {
    path: String,
    depth: u32,
    values: Vec<String>,
}

fn expand_specs(specs: &[KeySpec]) -> Vec<Target> {
    let mut out = Vec::new();
    for s in specs {
        let (path, depth, values) = match s {
            KeySpec::Path(p) => (p.clone(), 0, Vec::new()),
            KeySpec::Full { path, depth, values } => (path.clone(), *depth, values.clone()),
        };
        if let Some(rest) = path.strip_prefix(r"HKU\*\").or_else(|| path.strip_prefix(r"HKEY_USERS\*\")) {
            for sid in loaded_user_hives() {
                out.push(Target { path: format!(r"HKU\{sid}\{rest}"), depth, values: values.clone() });
            }
        } else {
            out.push(Target { path, depth, values });
        }
    }
    out
}

/// Interactive-user hives (`S-1-5-21-*`) and LocalSystem (`S-1-5-18`);
/// LocalService / NetworkService hives and `_Classes` aliases are skipped.
pub(crate) fn is_user_hive(s: &str) -> bool {
    (s.starts_with("S-1-5-21-") || s == "S-1-5-18") && !s.ends_with("_Classes")
}

/// SIDs of the user hives currently loaded under HKEY_USERS.
pub(crate) fn loaded_user_hives() -> Vec<String> {
    RegKey::open("HKU", View::Native64)
        .and_then(|k| k.subkeys())
        .map(|v| v.into_iter().filter(|s| is_user_hive(s)).collect())
        .unwrap_or_default()
}

/// Values and sub keys below a key, relative paths (`""` = the key itself).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Snap {
    pub keys: BTreeSet<String>,
    pub values: BTreeMap<(String, String), RegValue>,
}

fn snapshot(key: &RegKey, depth: u32, filter: &[String]) -> Result<Snap, u32> {
    let mut s = Snap::default();
    walk(key, "", depth, filter, &mut s)?;
    Ok(s)
}

fn walk(key: &RegKey, rel: &str, depth: u32, filter: &[String], s: &mut Snap) -> Result<(), u32> {
    for (name, v) in key.values()? {
        if filter.is_empty() || filter.iter().any(|f| f.eq_ignore_ascii_case(&name)) {
            s.values.insert((rel.to_string(), name), v);
        }
    }
    if depth == 0 {
        return Ok(());
    }
    for sub in key.subkeys()? {
        let child = if rel.is_empty() { sub.clone() } else { format!(r"{rel}\{sub}") };
        s.keys.insert(child.clone());
        // Sub keys may be unreadable (ACL) or vanish; skip them individually.
        if let Ok(k) = key.open_sub(&sub, View::Native64) {
            let _ = walk(&k, &child, depth - 1, filter, s);
        }
    }
    Ok(())
}

fn join(base: &str, rel: &str) -> String {
    if rel.is_empty() { base.to_string() } else { format!(r"{base}\{rel}") }
}

/// Severity and tags for a change on `key` / `value`.
pub(crate) fn classify(key: &str, value: Option<&str>, data: Option<&str>) -> (Severity, Vec<&'static str>) {
    let k = key.to_ascii_lowercase();
    let v = value.unwrap_or_default().to_ascii_lowercase();
    let d = data.unwrap_or_default().to_ascii_lowercase();
    let zero = d.starts_with("0 ");
    let one = d.starts_with("1 ");
    if k.contains(r"\image file execution options") && (v == "debugger" || v == "globalflag") {
        return (Severity::High, vec!["persistence", "ifeo"]);
    }
    if k.contains(r"\silentprocessexit") {
        return (Severity::High, vec!["persistence", "ifeo"]);
    }
    if k.contains(r"\currentversion\run") || k.ends_with(r"\policies\explorer\run") {
        return (Severity::Medium, vec!["persistence", "run_key"]);
    }
    if k.ends_with(r"\winlogon") && matches!(v.as_str(), "shell" | "userinit" | "notify" | "taskman" | "appsetup") {
        return (Severity::High, vec!["persistence", "winlogon"]);
    }
    if k.ends_with(r"\currentversion\windows") && matches!(v.as_str(), "appinit_dlls" | "loadappinit_dlls" | "load" | "run") {
        return (Severity::High, vec!["persistence"]);
    }
    if k.ends_with(r"\control\lsa") {
        return (Severity::High, vec!["credential_access", "lsa"]);
    }
    if k.ends_with(r"\wdigest") && v == "uselogoncredential" {
        return (if one { Severity::High } else { Severity::Medium }, vec!["credential_access"]);
    }
    if k.contains(r"\policies\microsoft\windows defender") {
        return (if one && v.starts_with("disable") { Severity::High } else { Severity::Medium }, vec!["defense_evasion", "defender"]);
    }
    if k.contains("windowsfirewall") || k.contains(r"\firewallpolicy\") {
        return (if zero && v == "enablefirewall" { Severity::High } else { Severity::Medium }, vec!["defense_evasion", "firewall"]);
    }
    if k.contains(r"\policies\microsoft\windows\powershell") {
        return (if zero { Severity::Medium } else { Severity::Low }, vec!["defense_evasion", "powershell_logging"]);
    }
    if k.contains(r"ms-settings\shell\open\command") || k.contains(r"mscfile\shell\open\command") {
        return (Severity::High, vec!["uac_bypass", "persistence"]);
    }
    if k.ends_with(r"\environment") && v == "userinitmprlogonscript" {
        return (Severity::High, vec!["persistence"]);
    }
    if k.contains(r"\currentcontrolset\services") {
        return (if v == "servicedll" || v == "imagepath" { Severity::Medium } else { Severity::Low }, vec!["persistence", "service"]);
    }
    if k.contains(r"\active setup\installed components") {
        return (Severity::Medium, vec!["persistence"]);
    }
    (Severity::Low, Vec::new())
}

fn reg_event(action: &str, info: RegistryInfo, change: Option<&str>) -> Event {
    let (sev, tags) = classify(&info.key, info.value_name.as_deref(), info.value_data.as_deref());
    let msg = match (&info.value_name, change) {
        (Some(v), Some(c)) => format!("Registry value {c}: {}\\{v}", info.key),
        (Some(v), None) => format!("Registry value deleted: {}\\{v}", info.key),
        (None, _) if action == "registry_key_create" => format!("Registry key created: {}", info.key),
        (None, _) => format!("Registry key deleted: {}", info.key),
    };
    let mut ev =
        util::event(ID, EventCategory::Registry, action, "RegNotifyChangeKeyValue", &info.key).severity(sev).registry(info).message(msg);
    if let Some(c) = change {
        ev.fields.insert("change".into(), c.into());
    }
    ev.tags.extend(tags.into_iter().map(String::from));
    ev
}

/// Value names whose data is a secret as a whole (`DefaultPassword` of an
/// automatic logon, tokens of services).
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    Regex::new(r"(?i)passw(or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential").unwrap()
});

/// Removes secrets from registry data before it is put into an event.
struct Redactor(Vec<Regex>);

impl Redactor {
    /// The patterns of the policy. The agent validates it and reports a
    /// pattern that does not compile; here it is skipped. The built-in ones
    /// are [`redact::text`], which also covers those of earlier versions.
    fn new(privacy: &PrivacyPolicy) -> Self {
        let own = privacy.redact_patterns.iter().filter(|p| !p.is_empty() && !redact::SUPERSEDED.contains(&p.as_str()));
        Redactor(own.filter_map(|p| RegexBuilder::new(p).case_insensitive(true).build().ok()).collect())
    }

    fn apply(&self, info: &mut RegistryInfo) {
        // Numbers are switches such as `LimitBlankPasswordUse`, not secrets.
        let number = matches!(info.value_type.as_deref(), Some("REG_DWORD" | "REG_QWORD" | "REG_DWORD_BIG_ENDIAN"));
        let whole = !number && info.value_name.as_deref().is_some_and(|n| SECRET_NAME.is_match(n));
        for data in [&mut info.value_data, &mut info.old_value_data].into_iter().flatten() {
            if whole && !data.is_empty() {
                *data = redact::REDACTED.into();
                continue;
            }
            if let Cow::Owned(s) = redact::text(data) {
                *data = s;
            }
            for r in &self.0 {
                if let Cow::Owned(s) = r.replace_all(data, redact::REDACTED) {
                    *data = s;
                }
            }
        }
    }
}

/// Diff two snapshots of the key at `base`.
pub(crate) fn diff_snaps(base: &str, old: &Snap, new: &Snap, max: usize) -> Vec<Event> {
    let mut out = Vec::new();
    // Key creates/deletes: direct children only (deeper levels are for values).
    for k in new.keys.difference(&old.keys).filter(|k| !k.contains('\\')) {
        out.push(reg_event("registry_key_create", RegistryInfo { key: join(base, k), ..Default::default() }, None));
    }
    for k in old.keys.difference(&new.keys).filter(|k| !k.contains('\\')) {
        out.push(reg_event("registry_delete", RegistryInfo { key: join(base, k), ..Default::default() }, None));
    }
    let gone_keys: Vec<&String> = old.keys.difference(&new.keys).collect();
    for (c_key, change) in util::diff_maps(&old.values, &new.values) {
        let (rel, name) = c_key;
        let info = |v: Option<&RegValue>, o: Option<&RegValue>| RegistryInfo {
            key: join(base, rel),
            value_name: Some(name.clone()),
            value_type: v.or(o).map(|x| x.type_name().to_string()),
            value_data: v.map(|x| x.display(max)),
            old_value_data: o.map(|x| x.display(max)),
        };
        match change {
            util::Change::Added(v) => out.push(reg_event("registry_set", info(Some(v), None), Some("added"))),
            util::Change::Changed { old: o, new: v } => out.push(reg_event("registry_set", info(Some(v), Some(o)), Some("modified"))),
            util::Change::Removed(o) => {
                // Values of a deleted sub key are covered by the key delete event.
                if gone_keys.iter().any(|g| rel == *g || rel.starts_with(&format!(r"{g}\"))) {
                    continue;
                }
                out.push(reg_event("registry_delete", info(None, Some(o)), None));
            }
        }
    }
    out
}

/// The registry monitor.
#[derive(Debug, Default)]
pub struct RegistryCollector;

fn target_capability(t: &Target) -> Capability {
    let id = format!("registry.watch:{}", t.path);
    match RegKey::open_notify(&t.path, View::Native64) {
        Ok(_) => Capability::supported(id, "RegNotifyChangeKeyValue"),
        Err(2) => Capability::limited(id, "RegNotifyChangeKeyValue", "key does not exist yet; creation is detected by retrying"),
        Err(5) => {
            Capability::unavailable(id, format!("{} — {}", win32_error_text(5), crate::host::privileges().elevation_hint())).privileged()
        }
        Err(c) => Capability::unavailable(id, win32_error_text(c)),
    }
}

#[async_trait]
impl Collector for RegistryCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows registry persistence keys",
            description: "RegNotifyChangeKeyValue on persistence- and security-relevant keys with value snapshots (exact added/changed/deleted values, old and new data).",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "keys": { "type": "array", "items": { "oneOf": [
                        { "type": "string", "pattern": "^(HKLM|HKCU|HKU|HKCR|HKEY_[A-Z_]+)\\\\" },
                        { "type": "object", "required": ["path"], "additionalProperties": false, "properties": {
                            "path": { "type": "string" },
                            "depth": { "type": "integer", "minimum": 0, "maximum": 4 },
                            "values": { "type": "array", "items": { "type": "string" } }
                        } }
                    ] } },
                    "max_value_len": { "type": "integer", "minimum": 16, "maximum": 65536 },
                    "coalesce_ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "retry_secs": { "type": "integer", "minimum": 5, "maximum": 86400 }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["registry.changes", "registry.persistence"],
            permissions: &["registry:read+notify (other users' hives need Administrator)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("registry.changes", e.to_string())],
        };
        let caps = tokio::task::spawn_blocking(move || expand_specs(&s.keys).iter().map(target_capability).collect::<Vec<_>>())
            .await
            .unwrap_or_default();
        let total = caps.len();
        let unavailable = caps.iter().filter(|c| c.status == CapabilityStatus::Unavailable).count();
        let mut out = caps;
        let summary = if unavailable == 0 {
            Capability::supported("registry.changes", "RegNotifyChangeKeyValue")
        } else {
            Capability::limited(
                "registry.changes",
                "RegNotifyChangeKeyValue",
                format!("{unavailable} of {total} keys not readable by this account"),
            )
        };
        let mut p = summary.clone();
        p.id = "registry.persistence".into();
        out.push(summary);
        out.push(p);
        out
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let targets = expand_specs(&s.keys);
        let cancel = util::cancel_event(&ctx.cancel).map_err(CollectorError::Other)?;
        let shared = Arc::new(RegShared {
            sink: ctx.sink.clone(),
            health: ctx.health.clone(),
            redactor: Redactor::new(&ctx.privacy),
            max: s.max_value_len,
            coalesce: Duration::from_millis(s.coalesce_ms),
            retry: Duration::from_secs(s.retry_secs),
            status: Mutex::new(BTreeMap::new()),
        });
        let mut threads = Vec::new();
        for chunk in targets.chunks(60) {
            let chunk = chunk.to_vec();
            let sh = shared.clone();
            let c = cancel.clone();
            threads.push(
                std::thread::Builder::new().name("ilios-reg".into()).spawn(move || reg_thread(chunk, sh, c)).map_err(CollectorError::Io)?,
            );
        }
        ctx.cancel.cancelled().await;
        cancel.set();
        let ok = tokio::task::spawn_blocking(move || threads.into_iter().all(|t| t.join().is_ok())).await.unwrap_or(false);
        if ok { Ok(()) } else { Err(CollectorError::Other("a registry watcher thread panicked".into())) }
    }
}

struct RegShared {
    sink: ilios_core::EventSink,
    health: HealthHandle,
    redactor: Redactor,
    max: usize,
    coalesce: Duration,
    retry: Duration,
    status: Mutex<BTreeMap<String, Option<String>>>,
}

impl RegShared {
    fn set_status(&self, path: &str, err: Option<String>) {
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        st.insert(path.to_string(), err);
        let bad: Vec<String> = st.iter().filter_map(|(p, e)| e.as_ref().map(|e| format!("{p}: {e}"))).collect();
        if bad.is_empty() { self.health.healthy() } else { self.health.degraded(bad.join("; ")) }
    }
}

struct Watched {
    t: Target,
    key: Option<RegKey>,
    event: WinEvent,
    snap: Snap,
    next_retry: Instant,
}

impl Watched {
    fn arm(&self) -> Result<(), u32> {
        let Some(k) = &self.key else { return Ok(()) };
        self.event.reset();
        // SAFETY: valid key and event handles; asynchronous registration that
        // is tied to this (long-lived) thread.
        let rc = unsafe {
            RegNotifyChangeKeyValue(
                k.raw(),
                self.t.depth > 0,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                Some(self.event.raw()),
                true,
            )
        };
        if rc == ERROR_SUCCESS { Ok(()) } else { Err(rc.0) }
    }

    /// Try to open the key. Returns events when it appeared after start-up.
    fn try_open(&mut self, sh: &RegShared, initial: bool) -> Vec<Event> {
        match RegKey::open_notify(&self.t.path, View::Native64) {
            Ok(k) => match snapshot(&k, self.t.depth, &self.t.values) {
                Ok(snap) => {
                    self.key = Some(k);
                    let mut evs = Vec::new();
                    if !initial {
                        evs.push(reg_event("registry_key_create", RegistryInfo { key: self.t.path.clone(), ..Default::default() }, None));
                        evs.extend(diff_snaps(&self.t.path, &Snap::default(), &snap, sh.max));
                    }
                    self.snap = snap;
                    if let Err(c) = self.arm() {
                        sh.set_status(&self.t.path, Some(format!("RegNotifyChangeKeyValue: {}", win32_error_text(c))));
                        self.key = None;
                    } else {
                        sh.set_status(&self.t.path, None);
                    }
                    evs
                }
                Err(c) => {
                    sh.set_status(&self.t.path, Some(win32_error_text(c)));
                    Vec::new()
                }
            },
            Err(2) => {
                // Missing keys are expected (optional persistence locations).
                sh.set_status(&self.t.path, None);
                Vec::new()
            }
            Err(c) => {
                sh.set_status(&self.t.path, Some(win32_error_text(c)));
                Vec::new()
            }
        }
    }
}

fn reg_thread(targets: Vec<Target>, sh: Arc<RegShared>, cancel: Arc<WinEvent>) {
    let mut ws: Vec<Watched> = Vec::new();
    for t in targets {
        let event = match WinEvent::new(true) {
            Ok(e) => e,
            Err(e) => {
                sh.set_status(&t.path, Some(e));
                continue;
            }
        };
        let mut w = Watched { t, key: None, event, snap: Snap::default(), next_retry: Instant::now() + sh.retry };
        let _ = w.try_open(&sh, true);
        ws.push(w);
    }
    loop {
        let mut handles = vec![cancel.raw()];
        handles.extend(ws.iter().map(|w| w.event.raw()));
        let timeout = sh.retry.as_millis().min(60_000) as u32;
        // SAFETY: all handles are valid events owned by this thread (≤ 61).
        let r = unsafe { WaitForMultipleObjects(&handles, false, timeout) };
        let idx = r.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
        if idx == 0 {
            return;
        }
        let mut evs = Vec::new();
        if idx < handles.len() {
            // Coalesce bursts of changes (installers write many values).
            if !sh.coalesce.is_zero() {
                // SAFETY: valid event handle.
                if unsafe { WaitForSingleObject(cancel.raw(), sh.coalesce.as_millis() as u32) } == WAIT_OBJECT_0 {
                    return;
                }
            }
            let w = &mut ws[idx - 1];
            // Re-arm first so changes during the snapshot are not lost.
            let armed = w.arm();
            let res = w.key.as_ref().map(|k| snapshot(k, w.t.depth, &w.t.values));
            match res {
                Some(Ok(snap)) => {
                    evs.extend(diff_snaps(&w.t.path, &w.snap, &snap, sh.max));
                    w.snap = snap;
                    if let Err(c) = armed {
                        sh.set_status(&w.t.path, Some(format!("RegNotifyChangeKeyValue: {}", win32_error_text(c))));
                    }
                }
                Some(Err(c)) => {
                    // 1018 = ERROR_KEY_DELETED: the watched key itself went away.
                    if c == 1018 || c == 2 {
                        evs.push(reg_event("registry_delete", RegistryInfo { key: w.t.path.clone(), ..Default::default() }, None));
                        w.key = None;
                        w.snap = Snap::default();
                        w.event.reset();
                        w.next_retry = Instant::now() + Duration::from_secs(5);
                    } else {
                        sh.health.error(format!("{}: snapshot failed: {}", w.t.path, win32_error_text(c)));
                    }
                }
                None => w.event.reset(),
            }
        }
        let now = Instant::now();
        for w in ws.iter_mut().filter(|w| w.key.is_none() && now >= w.next_retry) {
            w.next_retry = now + sh.retry;
            evs.extend(w.try_open(&sh, false));
        }
        for mut ev in evs {
            // Only now: the severity depends on the data.
            if let Some(info) = ev.registry.as_mut() {
                sh.redactor.apply(info);
            }
            if sh.sink.blocking_emit(ev).is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> RegValue {
        RegValue { kind: 1, data: s.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()).collect() }
    }

    #[test]
    fn diff_values_and_keys() {
        let base = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        let mut old = Snap::default();
        old.values.insert((String::new(), "Keep".into()), v("a.exe"));
        old.values.insert((String::new(), "Change".into()), v("old.exe"));
        old.values.insert((String::new(), "Gone".into()), v("gone.exe"));
        let mut new = old.clone();
        new.values.remove(&(String::new(), "Gone".into()));
        new.values.insert((String::new(), "Change".into()), v("new.exe"));
        new.values.insert((String::new(), "Evil".into()), v(r"C:\Users\Public\evil.exe"));
        new.keys.insert("Sub".into());
        let evs = diff_snaps(base, &old, &new, 1024);
        assert_eq!(evs.len(), 4);
        let added = evs.iter().find(|e| e.fields.get("change") == Some(&json!("added"))).unwrap();
        assert_eq!(added.registry.as_ref().unwrap().value_name.as_deref(), Some("Evil"));
        assert_eq!(added.severity, Severity::Medium);
        assert!(added.tags.contains(&"persistence".to_string()));
        let m = evs.iter().find(|e| e.fields.get("change") == Some(&json!("modified"))).unwrap();
        assert_eq!(m.registry.as_ref().unwrap().old_value_data.as_deref(), Some("old.exe"));
        assert_eq!(m.registry.as_ref().unwrap().value_data.as_deref(), Some("new.exe"));
        let d = evs.iter().find(|e| e.action == "registry_delete").unwrap();
        assert_eq!(d.registry.as_ref().unwrap().old_value_data.as_deref(), Some("gone.exe"));
        assert!(evs.iter().any(|e| e.action == "registry_key_create" && e.registry.as_ref().unwrap().key.ends_with(r"Run\Sub")));
    }

    #[test]
    fn secrets_in_value_data_are_redacted() {
        let r = Redactor::new(&PrivacyPolicy { redact_patterns: vec!["internal-[0-9]+".into(), "(".into()], ..Default::default() });
        let apply = |name: &str, kind: &str, data: &str| {
            let mut i = RegistryInfo {
                value_name: Some(name.into()),
                value_type: Some(kind.into()),
                value_data: Some(data.into()),
                old_value_data: Some(data.into()),
                ..Default::default()
            };
            r.apply(&mut i);
            assert_eq!(i.value_data, i.old_value_data);
            i.value_data.unwrap()
        };
        assert_eq!(apply("DefaultPassword", "REG_SZ", "Correct horse"), "[REDACTED]");
        assert_eq!(apply("Updater", "REG_SZ", r"C:\u.exe --token abc123 --quiet"), r"C:\u.exe --[REDACTED] --quiet");
        assert_eq!(apply("Sync", "REG_SZ", "sync https://bob:hunter2@host/x"), "sync https[REDACTED]host/x");
        assert_eq!(apply("Sync", "REG_SZ", "run internal-42"), "run [REDACTED]");
        assert_eq!(apply("LimitBlankPasswordUse", "REG_DWORD", "0 (0x0)"), "0 (0x0)", "a switch, not a secret");
        assert_eq!(apply("Shell", "REG_SZ", "explorer.exe"), "explorer.exe");
    }

    #[test]
    fn hive_filter() {
        assert!(is_user_hive("S-1-5-21-1111111111-2222222222-3333333333-1001"));
        assert!(is_user_hive("S-1-5-18"));
        assert!(!is_user_hive("S-1-5-19"));
        assert!(!is_user_hive("S-1-5-21-1111111111-2222222222-3333333333-1001_Classes"));
    }

    #[test]
    fn classification() {
        let ifeo = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe";
        assert_eq!(classify(ifeo, Some("Debugger"), Some("cmd.exe")).0, Severity::High);
        assert_eq!(
            classify(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", Some("UseLogonCredential"), Some("1 (0x1)")).0,
            Severity::High
        );
        let fw = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
        assert_eq!(classify(fw, Some("EnableFirewall"), Some("0 (0x0)")).0, Severity::High);
        assert_eq!(classify(r"HKLM\SOFTWARE\Foo", Some("x"), None).0, Severity::Low);
    }

    #[tokio::test]
    async fn live_hkcu_value_set_and_delete() {
        let test_key = format!(r"Software\ILIOS-Test-{}", std::process::id());
        let path = format!(r"HKCU\{test_key}");
        let out = std::process::Command::new("reg").args(["add", &path, "/f"]).output().unwrap();
        assert!(out.status.success());
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let health = HealthHandle::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let dir = tempfile::tempdir().unwrap();
        let ctx = CollectorContext {
            settings: json!({ "keys": [ path.clone() ], "coalesce_ms": 50 }),
            privacy: Default::default(),
            sink: ilios_core::EventSink::new(tx, ID, "test", health.clone()),
            health,
            cancel: cancel.clone(),
            host: Default::default(),
            privilege: Default::default(),
            state_dir: dir.path().to_path_buf(),
        };
        let task = tokio::spawn(async move { RegistryCollector.run(ctx).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            std::process::Command::new("reg")
                .args(["add", &path, "/v", "Evil", "/d", "C:\\x.exe", "/f"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(ev.action, "registry_set");
        assert_eq!(ev.registry.as_ref().unwrap().value_data.as_deref(), Some(r"C:\x.exe"));
        assert!(std::process::Command::new("reg").args(["delete", &path, "/v", "Evil", "/f"]).output().unwrap().status.success());
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(ev.action, "registry_delete");
        assert_eq!(ev.registry.as_ref().unwrap().old_value_data.as_deref(), Some(r"C:\x.exe"));
        cancel.cancel();
        task.await.unwrap().unwrap();
        let _ = std::process::Command::new("reg").args(["delete", &path, "/f"]).output();
    }
}
