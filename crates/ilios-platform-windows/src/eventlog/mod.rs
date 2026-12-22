//! `windows.eventlog` — Windows Event Log collector (`EvtSubscribe` pull model).
//!
//! One worker thread per channel: a failing channel (missing, disabled,
//! access denied) is reported and retried without affecting the others.
//! Bookmarks are persisted per channel in the module state directory once the
//! events up to them are stored, so a restarted agent resumes exactly after the
//! last stored record.

pub(crate) mod api;
pub(crate) mod normalize;
pub(crate) mod xml;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    AuthenticationMonitor, Capability, Collector, CollectorContext, CollectorError, CursorKeeper, EventCollector, EventSink, HealthHandle,
    HostInfo, ModuleManifest, ProbeEnv, record_event_id,
};
use serde::Deserialize;
use serde_json::json;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::System::Threading::WaitForMultipleObjects;

use self::api::{EvtHandle, Start};
use self::normalize::{APP, DEF, DNS, FW, LSM, NormalizeOptions, PSOP, SEC, SYS, SYSMON, TASK, WINPS};
use crate::util::{self, WinEvent, win32_error_text};

pub(crate) const ID: &str = "windows.eventlog";

/// Channel configuration entry: a bare name or an object.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ChannelSpec {
    Name(String),
    Full {
        name: String,
        #[serde(default = "star")]
        query: String,
        /// Missing / disabled is expected (Sysmon, DNS client) — reported but not degrading.
        #[serde(default)]
        optional: bool,
    },
}

fn star() -> String {
    "*".into()
}

#[derive(Debug, Clone)]
struct Channel {
    name: String,
    query: String,
    optional: bool,
}

impl ChannelSpec {
    fn resolve(self) -> Channel {
        match self {
            ChannelSpec::Name(name) => Channel { name, query: star(), optional: false },
            ChannelSpec::Full { name, query, optional } => Channel { name, query, optional },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    channels: Vec<ChannelSpec>,
    /// `now` (only new events on first start) or `oldest`.
    start_at: String,
    /// `Channel:EventID` pairs that are dropped before normalization.
    suppress: Vec<String>,
    render_messages: bool,
    max_script_len: usize,
    max_value_len: usize,
    batch_size: usize,
    retry_secs: u64,
    bookmark_flush_secs: u64,
}

fn default_settings() -> serde_json::Value {
    json!({
        "channels": [
            SEC, SYS, APP, PSOP, WINPS, DEF,
            { "name": TASK, "optional": true },
            FW,
            { "name": SYSMON, "optional": true },
            LSM,
            { "name": DNS, "optional": true },
        ],
        "start_at": "now",
        "suppress": ["System:7036", "System:7040"],
        "render_messages": true,
        "max_script_len": 16384,
        "max_value_len": 2048,
        "batch_size": 64,
        "retry_secs": 300,
        "bookmark_flush_secs": 5,
    })
}

const DOCS: &str = r#"# windows.eventlog

Reads Windows Event Log channels with `EvtSubscribe` (pull model) and maps
known records to the ILIOS vocabulary (see the normalization table in
`docs/status/platform-windows.md`). Unmapped records become `category = log`,
`action = log_record` with the EventData in `fields`.

* **Gap-free resume:** a bookmark per channel is stored in the module state
  directory once the events up to it are stored; on restart the subscription
  continues after that record (`start_at` only applies to the very first
  start). Records read again after a crash give events with the same ids.
* **Isolation:** every channel runs on its own thread. A channel that is
  missing, disabled or not readable is reported as `unavailable` with the
  exact Win32 error and retried every `retry_secs`; the others keep running.
* **Privileges:** the `Security` channel needs Administrator / LocalSystem or
  membership in *Event Log Readers* (S-1-5-32-573). All other default
  channels are readable by standard users. Disabled channels (Task Scheduler,
  DNS client) must be enabled with `wevtutil sl "<channel>" /e:true`.
* **Privacy:** command lines (4688, Sysmon 1, PowerShell host application)
  and PowerShell script text / payload follow the agent privacy policy
  (`collect_cmdline`, `max_field_len`) and `max_script_len`. Raw XML is only
  attached when `collect_raw` is enabled.
* **Duplicates:** `System:7036` / `System:7040` are suppressed by default
  because `windows.services` is authoritative for service state and start
  type. Polling modules defer to this module for changes it records with
  attribution (see `defer_to_eventlog` in their settings).
"#;

/// The Windows Event Log collector.
#[derive(Debug, Default)]
pub struct EventLogCollector;

impl EventLogCollector {
    fn settings(&self, v: &serde_json::Value) -> Result<Settings, CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), v)?;
        if s.start_at != "now" && s.start_at != "oldest" {
            return Err(CollectorError::Config(format!("start_at must be \"now\" or \"oldest\", got {:?}", s.start_at)));
        }
        if s.batch_size == 0 || s.batch_size > 1024 {
            return Err(CollectorError::Config("batch_size must be 1..=1024".into()));
        }
        parse_suppress(&s.suppress)?;
        Ok(s)
    }
}

fn parse_suppress(list: &[String]) -> Result<HashSet<(String, u32)>, CollectorError> {
    list.iter()
        .map(|s| {
            let (ch, id) =
                s.rsplit_once(':').ok_or_else(|| CollectorError::Config(format!("suppress entry {s:?} must be \"Channel:EventID\"")))?;
            let id: u32 = id.trim().parse().map_err(|_| CollectorError::Config(format!("bad event id in {s:?}")))?;
            Ok((ch.trim().to_ascii_lowercase(), id))
        })
        .collect()
}

/// Remediation text for a channel that cannot be read.
fn remedy(channel: &str, code: u32) -> String {
    let err = win32_error_text(code);
    let hint = match code {
        api::ERROR_ACCESS_DENIED if channel.eq_ignore_ascii_case(SEC) => format!(
            "the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573): \
             `Add-LocalGroupMember -SID S-1-5-32-573 -Member <agent account>` and restart the agent; {}",
            crate::host::privileges().elevation_hint()
        ),
        api::ERROR_ACCESS_DENIED => {
            "the channel ACL does not allow this account to read it; run as LocalSystem or add the account to 'Event Log Readers'".into()
        }
        api::ERROR_EVT_CHANNEL_NOT_FOUND => "the channel does not exist on this host (component not installed)".into(),
        _ => "see the Win32 error".into(),
    };
    format!("{err} — {hint}")
}

/// Status of one channel, for probe and health.
fn channel_capability(ch: &Channel) -> Capability {
    let id = format!("eventlog.channel:{}", ch.name);
    let p = api::probe_channel(&ch.name);
    if !p.exists {
        let what = if ch.name.eq_ignore_ascii_case(SYSMON) { "Sysmon is not installed" } else { "channel not found" };
        return Capability::unavailable(id, format!("{what} ({})", win32_error_text(api::ERROR_EVT_CHANNEL_NOT_FOUND)));
    }
    if p.enabled == Some(false) {
        return Capability::unavailable(
            id,
            format!("channel is disabled; enable it from an elevated shell: wevtutil sl \"{}\" /e:true", ch.name),
        )
        .privileged();
    }
    match p.readable {
        Ok(()) => Capability::supported(id, "eventlog"),
        Err(c) => {
            let cap = Capability::unavailable(id, remedy(&ch.name, c));
            if c == api::ERROR_ACCESS_DENIED { cap.privileged() } else { cap }
        }
    }
}

/// Is `channel` enabled and readable by this process right now? Used by the
/// polling modules to defer to this module (`defer_to_eventlog`).
pub(crate) fn channel_readable(channel: &str) -> bool {
    let p = api::probe_channel(channel);
    p.exists && p.enabled != Some(false) && p.readable.is_ok()
}

/// Semantic capabilities derived from channel availability.
const DERIVED: &[(&str, &str, &str)] = &[
    ("auth.logon", SEC, "Security 4624/4625/4634/4647/4648/4672, Kerberos 4768/4769/4771, NTLM 4776"),
    ("account.changes", SEC, "Security 4720-4767 user and 4727-4758 group lifecycle/membership"),
    ("process.creation", SEC, "Security 4688/4689"),
    ("audit.log_cleared", SEC, "Security 1102"),
    ("service.install", SYS, "System 7045"),
    ("service.failure", SYS, "System 7031/7034"),
    ("powershell.script_block", PSOP, "PowerShell/Operational 4104/4103"),
    ("powershell.engine", WINPS, "Windows PowerShell 400/403/600"),
    ("malware.detection", DEF, "Defender 1116/1117/1006-1008, 5001/5004/5007"),
    ("scheduled_task.run", TASK, "TaskScheduler/Operational 106/140/141/200/201"),
    ("firewall.rule_change", FW, "Firewall 2004/2005/2006/2097/2099/2052"),
    ("auth.session", LSM, "LocalSessionManager 21/23/24/25"),
    ("dns.query", DNS, "DNS-Client 3008"),
    ("sysmon", SYSMON, "Sysmon 1/3/5/11/12/13/14/22/23/26"),
];

fn process_creation_policy_detail() -> String {
    let cmd = crate::reg::read_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
        "ProcessCreationIncludeCmdLine_Enabled",
    ) == Some(1);
    format!(
        "4688 is only written when the 'Audit Process Creation' policy is enabled (not by default; cannot be verified without elevation); \
         command lines are {} (policy 'Include command line in process creation events'{})",
        if cmd { "included" } else { "NOT included" },
        if cmd { "" } else { " is off" }
    )
}

#[async_trait]
impl Collector for EventLogCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows Event Log",
            description: "Windows Event Log channels (Security, System, Application, PowerShell, Defender, Task Scheduler, Firewall, Sysmon, RDP sessions, DNS client) normalized to the ILIOS event vocabulary.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "channels": {
                        "type": "array",
                        "description": "Channels to subscribe to: a channel name, or {name, query (XPath, default *), optional}.",
                        "items": {
                            "oneOf": [
                                { "type": "string", "minLength": 1 },
                                { "type": "object", "required": ["name"], "additionalProperties": false, "properties": {
                                    "name": { "type": "string", "minLength": 1 },
                                    "query": { "type": "string", "default": "*" },
                                    "optional": { "type": "boolean", "default": false }
                                } }
                            ]
                        }
                    },
                    "start_at": { "type": "string", "enum": ["now", "oldest"], "description": "Where to start when no bookmark exists yet." },
                    "suppress": { "type": "array", "items": { "type": "string", "pattern": "^.+:[0-9]+$" }, "description": "Channel:EventID pairs to drop." },
                    "render_messages": { "type": "boolean", "description": "Render the localized message (EvtFormatMessage) for unmapped records." },
                    "max_script_len": { "type": "integer", "minimum": 0, "maximum": 1048576 },
                    "max_value_len": { "type": "integer", "minimum": 16, "maximum": 65536 },
                    "batch_size": { "type": "integer", "minimum": 1, "maximum": 1024 },
                    "retry_secs": { "type": "integer", "minimum": 5, "maximum": 86400 },
                    "bookmark_flush_secs": { "type": "integer", "minimum": 1, "maximum": 3600 }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &[
                "auth.logon",
                "account.changes",
                "process.creation",
                "audit.log_cleared",
                "service.install",
                "service.failure",
                "powershell.script_block",
                "powershell.engine",
                "malware.detection",
                "scheduled_task.run",
                "firewall.rule_change",
                "auth.session",
                "dns.query",
                "sysmon",
            ],
            permissions: &["eventlog:Security (Administrator, LocalSystem or Event Log Readers)", "eventlog:read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let settings = match self.settings(&env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("eventlog", e.to_string())],
        };
        let channels: Vec<Channel> = settings.channels.into_iter().map(ChannelSpec::resolve).collect();
        tokio::task::spawn_blocking(move || {
            let mut caps: Vec<Capability> = channels.iter().map(channel_capability).collect();
            for (id, ch, what) in DERIVED {
                let Some(c) = channels.iter().position(|c| c.name.eq_ignore_ascii_case(ch)) else {
                    caps.push(Capability::unavailable(*id, format!("channel {ch} is not configured")));
                    continue;
                };
                let base = &caps[c];
                let mut cap = match base.status {
                    ilios_core::CapabilityStatus::Supported => Capability::supported(*id, "eventlog"),
                    _ => Capability { id: id.to_string(), detail: format!("{what}: {}", base.detail), ..base.clone() },
                };
                if *id == "process.creation" && cap.status == ilios_core::CapabilityStatus::Supported {
                    cap = Capability::limited(*id, "eventlog", process_creation_policy_detail());
                }
                caps.push(cap);
            }
            caps
        })
        .await
        .unwrap_or_else(|e| vec![Capability::unavailable("eventlog", format!("probe failed: {e}"))])
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s = self.settings(&ctx.settings)?;
        let suppress = parse_suppress(&s.suppress)?;
        let cancel_ev = util::cancel_event(&ctx.cancel).map_err(CollectorError::Other)?;
        let shared = Arc::new(Shared {
            sink: ctx.sink.clone(),
            health: ctx.health.clone(),
            host: ctx.host.clone(),
            opts: NormalizeOptions { privacy: ctx.privacy.clone(), max_script_len: s.max_script_len, max_value_len: s.max_value_len },
            suppress,
            render_messages: s.render_messages,
            state_dir: ctx.state_dir.clone(),
            batch: s.batch_size,
            start: if s.start_at == "oldest" { Start::Oldest } else { Start::Future },
            flush: Duration::from_secs(s.bookmark_flush_secs),
            retry: Duration::from_secs(s.retry_secs),
            status: Mutex::new(BTreeMap::new()),
        });
        ctx.health.set(ilios_core::HealthState::Starting, "subscribing to channels");
        let mut threads = Vec::new();
        for ch in s.channels.into_iter().map(ChannelSpec::resolve) {
            let shared = shared.clone();
            let cancel = cancel_ev.clone();
            let name = ch.name.clone();
            let t = std::thread::Builder::new()
                .name(format!("ilios-evt-{}", util::safe_file_name(&name)))
                .spawn(move || channel_worker(ch, shared, cancel))
                .map_err(CollectorError::Io)?;
            threads.push(t);
        }
        ctx.cancel.cancelled().await;
        cancel_ev.set();
        let joined = tokio::task::spawn_blocking(move || threads.into_iter().all(|t| t.join().is_ok())).await.unwrap_or(false);
        if !joined {
            return Err(CollectorError::Other("an event log worker thread panicked".into()));
        }
        Ok(())
    }
}

impl EventCollector for EventLogCollector {
    fn sources(&self) -> Vec<String> {
        default_settings()["channels"]
            .as_array()
            .map(|a| a.iter().filter_map(|c| c.as_str().or_else(|| c["name"].as_str()).map(str::to_string)).collect())
            .unwrap_or_default()
    }
}

impl AuthenticationMonitor for EventLogCollector {
    fn sources(&self) -> Vec<String> {
        [
            "Security/4624",
            "Security/4625",
            "Security/4634",
            "Security/4647",
            "Security/4648",
            "Security/4672",
            "Security/4740",
            "Security/4768",
            "Security/4769",
            "Security/4771",
            "Security/4776",
            "Security/4778",
            "Security/4779",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/23",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/25",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }
}

// ---------------------------------------------------------------------------
// Channel worker
// ---------------------------------------------------------------------------

struct Shared {
    sink: EventSink,
    health: HealthHandle,
    host: HostInfo,
    opts: NormalizeOptions,
    suppress: HashSet<(String, u32)>,
    render_messages: bool,
    state_dir: PathBuf,
    batch: usize,
    start: Start,
    flush: Duration,
    retry: Duration,
    /// channel → (ok, optional, detail)
    status: Mutex<BTreeMap<String, (bool, bool, String)>>,
}

impl Shared {
    fn set_status(&self, ch: &Channel, ok: bool, detail: String) {
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        st.insert(ch.name.clone(), (ok, ch.optional, detail));
        let bad: Vec<String> =
            st.iter().filter(|(_, (ok, optional, _))| !ok && !optional).map(|(n, (_, _, d))| format!("{n}: unavailable — {d}")).collect();
        if bad.is_empty() {
            self.health.healthy();
        } else {
            self.health.degraded(bad.join("; "));
        }
    }
}

enum Stop {
    Cancelled,
    SinkClosed,
    Retry(String, Duration),
}

fn channel_worker(ch: Channel, shared: Arc<Shared>, cancel: Arc<WinEvent>) {
    let (sh, file) = (shared.clone(), bookmark_file(&ch));
    let mut keeper = CursorKeeper::new(&shared.sink, shared.flush, move |xml: &String| {
        util::save_bytes(&sh.state_dir, &file, xml.as_bytes())
            .inspect_err(|e| sh.health.error(format!("{file}: cannot persist bookmark: {e}")))
            .is_ok()
    });
    loop {
        match subscription_loop(&ch, &shared, &cancel, &mut keeper) {
            Stop::Cancelled => return keeper.finish_blocking(),
            Stop::SinkClosed => return,
            Stop::Retry(detail, wait) => {
                tracing::warn!(channel = %ch.name, "{detail}");
                shared.set_status(&ch, false, detail);
                // SAFETY: waiting on a valid event handle owned by `cancel`.
                let r = unsafe { windows::Win32::System::Threading::WaitForSingleObject(cancel.raw(), wait.as_millis() as u32) };
                if r == WAIT_OBJECT_0 {
                    return keeper.finish_blocking();
                }
                keeper.tick();
            }
        }
    }
}

fn bookmark_file(ch: &Channel) -> String {
    format!("bookmark_{}.xml", util::safe_file_name(&ch.name))
}

fn subscription_loop(ch: &Channel, sh: &Shared, cancel: &WinEvent, keeper: &mut CursorKeeper<String>) -> Stop {
    let probe = channel_capability(ch);
    if probe.status != ilios_core::CapabilityStatus::Supported {
        return Stop::Retry(probe.detail, sh.retry);
    }
    // After a retry: behind the last record read, stored or not.
    let saved = keeper.last().cloned().or_else(|| std::fs::read_to_string(sh.state_dir.join(bookmark_file(ch))).ok());
    let (bookmark, start) = match saved.as_deref().map(|x| api::create_bookmark(Some(x))) {
        Some(Ok(b)) => (b, Start::AfterBookmark),
        // Start behind the newest record and save that before the first event:
        // a crash must not move the beginning.
        _ if sh.start == Start::Future
            && let Ok(Some(b)) = api::newest_bookmark(&ch.name) =>
        {
            if let Ok(x) = api::render_bookmark(&b) {
                keeper.push(x);
                keeper.save_now();
            }
            (b, Start::AfterBookmark)
        }
        _ => match api::create_bookmark(None) {
            Ok(b) => (b, sh.start),
            Err(c) => return Stop::Retry(format!("EvtCreateBookmark failed: {}", win32_error_text(c)), sh.retry),
        },
    };
    let signal = match WinEvent::new(true) {
        Ok(e) => e,
        Err(e) => return Stop::Retry(e, sh.retry),
    };
    let sub = match api::subscribe(&ch.name, &ch.query, signal.raw(), (start == Start::AfterBookmark).then_some(&bookmark), start) {
        Ok(s) => s,
        Err(c) => return Stop::Retry(format!("EvtSubscribe failed: {}", remedy(&ch.name, c)), sh.retry),
    };
    sh.set_status(ch, true, String::new());
    tracing::info!(channel = %ch.name, resumed = (start == Start::AfterBookmark), "event log subscription active");
    let mut pubs = api::Publishers::default();
    let reached = |keeper: &mut CursorKeeper<String>| match api::render_bookmark(&bookmark) {
        Ok(x) => keeper.push(x),
        Err(c) => sh.health.error(format!("{}: cannot render bookmark: {}", ch.name, win32_error_text(c))),
    };
    let mut first = true;
    loop {
        if !first {
            let handles = [cancel.raw(), signal.raw()];
            // SAFETY: both handles are valid events that outlive the wait.
            let w = unsafe { WaitForMultipleObjects(&handles, false, sh.flush.as_millis().max(500) as u32) };
            if w == WAIT_OBJECT_0 {
                return Stop::Cancelled;
            }
            keeper.tick();
            if w.0 != WAIT_OBJECT_0.0 + 1 {
                // Timeout: no new events. EvtNext must only be called when the
                // subscription signalled — on an idle subscription it fails
                // with ERROR_INVALID_OPERATION (4317), found in live testing.
                continue;
            }
        }
        first = false;
        signal.reset();
        loop {
            let batch = match api::next(&sub, sh.batch, 0) {
                Ok(b) => b,
                Err(c) => {
                    let wait = if c == api::ERROR_EVT_QUERY_RESULT_STALE { Duration::from_secs(1) } else { Duration::from_secs(10) };
                    return Stop::Retry(format!("EvtNext failed: {}", win32_error_text(c)), wait);
                }
            };
            if batch.is_empty() {
                break;
            }
            // Also while catching up with a long log: what is left is read after the restart.
            // SAFETY: a valid event handle; a zero timeout only looks at its state.
            if unsafe { windows::Win32::System::Threading::WaitForSingleObject(cancel.raw(), 0) } == WAIT_OBJECT_0 {
                return Stop::Cancelled;
            }
            for h in batch {
                match handle_event(ch, sh, &h, &mut pubs) {
                    Ok(()) => {}
                    Err(Stop::SinkClosed) => return Stop::SinkClosed,
                    Err(_) => {}
                }
                if let Err(c) = api::update_bookmark(&bookmark, &h) {
                    sh.health.error(format!("{}: EvtUpdateBookmark: {}", ch.name, win32_error_text(c)));
                }
            }
            reached(keeper);
            keeper.tick();
        }
    }
}

fn handle_event(ch: &Channel, sh: &Shared, h: &EvtHandle, pubs: &mut api::Publishers) -> Result<(), Stop> {
    let xml = match api::render_xml(h) {
        Ok(x) => x,
        Err(c) => {
            sh.health.error(format!("{}: EvtRender failed: {}", ch.name, win32_error_text(c)));
            return Ok(());
        }
    };
    let pe = match xml::parse_event_xml(&xml) {
        Ok(p) => p,
        Err(e) => {
            sh.health.error(format!("{}: {e}", ch.name));
            return Ok(());
        }
    };
    let chan = if pe.channel.is_empty() { ch.name.to_ascii_lowercase() } else { pe.channel.to_ascii_lowercase() };
    if sh.suppress.contains(&(chan, pe.event_id)) {
        return Ok(());
    }
    let message = if sh.render_messages && normalize::find_rule(&pe).is_none() { pubs.format(&pe.provider, h) } else { None };
    let mut ev = normalize::normalize(&pe, &sh.opts, message, Some(&xml));
    // The whole record, not its number: numbers start again when a log is
    // cleared, while time (100 ns), computer and content do not repeat with them.
    if pe.record_id.is_some()
        && pe.time_created.is_some()
        && let Some(id) = record_event_id(&sh.host, sh.sink.module_id(), &xml, &ev.action, 0)
    {
        ev.id = id;
    }
    sh.sink.blocking_emit(ev).map_err(|_| Stop::SinkClosed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_valid_and_defaults_parse() {
        let c = EventLogCollector;
        let m = c.manifest();
        m.validate().unwrap();
        let s = c.settings(&json!({})).unwrap();
        assert_eq!(s.channels.len(), 11);
        assert!(c.settings(&json!({"start_at": "yesterday"})).is_err());
        assert!(c.settings(&json!({"suppress": ["System"]})).is_err());
        assert!(c.settings(&json!({"bogus": 1})).is_err());
        let sup = parse_suppress(&["System:7036".into()]).unwrap();
        assert!(sup.contains(&("system".into(), 7036)));
    }

    #[tokio::test]
    async fn probe_reports_security_honestly() {
        let caps = EventLogCollector.probe(&ProbeEnv::default()).await;
        let sys = caps.iter().find(|c| c.id == "eventlog.channel:System").unwrap();
        assert_eq!(sys.status, ilios_core::CapabilityStatus::Supported);
        let sec = caps.iter().find(|c| c.id == "eventlog.channel:Security").unwrap();
        if !crate::host::privileges().can_read_security_log() {
            assert_eq!(sec.status, ilios_core::CapabilityStatus::Unavailable);
            assert!(sec.detail.contains("ERROR_ACCESS_DENIED"), "{}", sec.detail);
            let auth = caps.iter().find(|c| c.id == "auth.logon").unwrap();
            assert_eq!(auth.status, ilios_core::CapabilityStatus::Unavailable);
        }
    }

    /// Records whose events were not stored are read again with the same ids;
    /// the bookmark stays behind the stored ones. Reads the Application log.
    #[tokio::test(flavor = "multi_thread")]
    async fn bookmark_follows_the_stored_events() {
        let dir = tempfile::tempdir().unwrap();
        let start = |tracker: &ilios_core::DeliveryTracker| {
            // Room for one event: the worker cannot run ahead of the test.
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let health = HealthHandle::new();
            let cancel = tokio_util::sync::CancellationToken::new();
            let ctx = CollectorContext {
                settings: json!({
                    "channels": ["Application"], "start_at": "oldest", "batch_size": 5, "bookmark_flush_secs": 1, "render_messages": false
                }),
                privacy: Default::default(),
                sink: EventSink::new(tx, ID, "test", health.clone()).tracked(tracker.clone()),
                health,
                cancel: cancel.clone(),
                host: crate::host::host_info(),
                privilege: Default::default(),
                state_dir: dir.path().to_path_buf(),
            };
            (rx, cancel, tokio::spawn(async move { EventLogCollector.run(ctx).await }))
        };
        async fn take(rx: &mut tokio::sync::mpsc::Receiver<ilios_core::Event>, n: usize) -> Vec<ilios_core::Event> {
            let mut v = Vec::new();
            while v.len() < n {
                v.push(tokio::time::timeout(Duration::from_secs(20), rx.recv()).await.expect("an event").expect("sink open"));
            }
            v
        }
        let keys = |v: &[ilios_core::Event]| v.iter().map(|e| (e.id.to_string(), e.ts)).collect::<Vec<_>>();
        let bookmark = dir.path().join("bookmark_Application.xml");

        let (mut rx, cancel, task) = start(&Default::default());
        let first = take(&mut rx, 12).await;
        drop(rx);
        cancel.cancel();
        task.await.unwrap().unwrap();
        assert!(!bookmark.exists(), "nothing was stored");

        let tracker = ilios_core::DeliveryTracker::default();
        let (mut rx, cancel, task) = start(&tracker);
        let again = take(&mut rx, 5).await;
        assert_eq!(keys(&again), keys(&first[..5]));
        tracker.stored(again.iter().map(|e| e.id));
        tokio::time::sleep(Duration::from_millis(500)).await;
        take(&mut rx, 6).await;
        drop(rx);
        cancel.cancel();
        task.await.unwrap().unwrap();
        assert!(bookmark.exists());

        let (mut rx, cancel, task) = start(&Default::default());
        assert_eq!(keys(&take(&mut rx, 1).await), keys(&first[5..6]), "continues behind the stored ones");
        drop(rx);
        cancel.cancel();
        task.await.unwrap().unwrap();
    }

    /// Writes a real Application event (Windows PowerShell `Write-EventLog`
    /// with the existing "Windows Error Reporting" source) after the
    /// subscriptions have been idle for longer than one wait timeout
    /// (regression: EvtNext on an idle subscription returned 4317 and the
    /// worker gave up) and expects the live subscription to deliver it.
    #[tokio::test(flavor = "multi_thread")]
    async fn live_subscription_delivers_application_event() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let health = HealthHandle::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let dir = tempfile::tempdir().unwrap();
        let ctx = CollectorContext {
            settings: json!({ "bookmark_flush_secs": 1 }),
            privacy: Default::default(),
            sink: EventSink::new(tx, ID, "test", health.clone()),
            health: health.clone(),
            cancel: cancel.clone(),
            host: Default::default(),
            privilege: Default::default(),
            state_dir: dir.path().to_path_buf(),
        };
        let task = tokio::spawn(async move { EventLogCollector.run(ctx).await });
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let marker = format!("ILIOS live test {}", std::process::id());
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &format!("Write-EventLog -LogName Application -Source 'Windows Error Reporting' -EventId 1001 -EntryType Information -Message '{marker}'")])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(ev) = rx.recv().await {
                let app = ev.source.as_ref().and_then(|s| s.name.as_deref()) == Some("Application");
                if app && serde_json::to_string(&ev).unwrap().contains(&marker) {
                    return Some(ev);
                }
            }
            None
        })
        .await;
        cancel.cancel();
        task.await.unwrap().unwrap();
        assert!(!health.snapshot().detail.contains("4317"), "{:?}", health.snapshot());
        let ev = found.expect("event delivered within 15 s").expect("sink open");
        assert_eq!(ev.source.as_ref().and_then(|s| s.code.as_deref()), Some("1001"));
        assert!(dir.path().join("bookmark_Application.xml").exists(), "bookmark persisted");
    }
}
