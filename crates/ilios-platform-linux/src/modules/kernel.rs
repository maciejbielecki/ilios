//! `linux.kernel` — kernel log (`/dev/kmsg`, journal fallback), module
//! load/unload (`/proc/modules`) and taint changes (`/proc/sys/kernel/tainted`).

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, CursorKeeper, Event, EventCategory, EventSource, ModuleManifest, Outcome,
    PrivacyPolicy, ProbeEnv, Severity, record_event_id,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::messages::normalize;
use crate::record::LogRecord;
use crate::sources::{JournalSpec, SAVE_EVERY, follow_journal, journalctl};
use crate::util::{StateFile, manifest, parse_settings, read_trim, sleep_or_cancel};

pub const ID: &str = "linux.kernel";
const KMSG: &str = "/dev/kmsg";

// ---------------------------------------------------------------------------
// /dev/kmsg
// ---------------------------------------------------------------------------

/// One `/dev/kmsg` record: `pri,seq,ts_usec,flags[,..];message\n[ KEY=value\n]*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsgRecord {
    pub priority: u8,
    pub facility: u8,
    pub seq: u64,
    pub ts_usec: u64,
    pub continuation: bool,
    pub message: String,
    pub dict: Vec<(String, String)>,
}

/// Decode the `\xNN` escapes the kernel uses for non-printable bytes.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1] == b'x'
            && let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn parse_kmsg(rec: &str) -> Option<KmsgRecord> {
    let (head, rest) = rec.split_once(';')?;
    let mut h = head.split(',');
    let prefix: u32 = h.next()?.parse().ok()?;
    let seq = h.next()?.parse().ok()?;
    let ts_usec = h.next()?.parse().ok()?;
    let continuation = h.next().is_some_and(|f| f.starts_with('c'));
    let mut lines = rest.split('\n');
    let message = unescape(lines.next().unwrap_or(""));
    let dict =
        lines.filter_map(|l| l.strip_prefix(' ')).filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), unescape(v))).collect();
    Some(KmsgRecord { priority: (prefix & 7) as u8, facility: (prefix >> 3) as u8, seq, ts_usec, continuation, message, dict })
}

/// Turn a kmsg record into a [`LogRecord`] so the shared parsers apply.
pub fn kmsg_to_record(k: &KmsgRecord, boot_time: Option<i64>, boot_id: &str) -> LogRecord {
    let ts = boot_time
        .and_then(|b| DateTime::<Utc>::from_timestamp(b + (k.ts_usec / 1_000_000) as i64, ((k.ts_usec % 1_000_000) * 1000) as u32));
    // Userspace writes to /dev/kmsg (facility != kern) carry "ident[pid]: " like syslog.
    let (ident, pid, message) =
        if k.facility != 0 { crate::record::split_tag(&k.message) } else { ("kernel".to_string(), None, k.message.clone()) };
    LogRecord {
        ts,
        ident,
        pid,
        message,
        priority: Some(k.priority),
        facility: Some(k.facility),
        transport: Some(if k.facility == 0 { "kernel".into() } else { "kmsg".into() }),
        source_kind: "kmsg",
        source_name: Some(KMSG.into()),
        record_id: Some(format!("{boot_id}:{}", k.seq)),
        raw: Some(k.message.clone()),
        ..Default::default()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct KmsgState {
    boot_id: String,
    seq: u64,
}

fn boot_id() -> String {
    read_trim("/proc/sys/kernel/random/boot_id").unwrap_or_default()
}

/// Wait up to `ms` for the fd to become readable.
fn wait_readable(fd: i32, ms: i32) {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: `p` is a valid, initialised pollfd that lives for the duration
    // of the call, and we pass nfds = 1 matching the single element.
    unsafe {
        libc::poll(&mut p, 1, ms);
    }
}

/// Blocking reader loop (runs on a blocking thread).
fn kmsg_loop(ctx: &CollectorContext, cfg: &Config, state: StateFile) -> Result<(), CollectorError> {
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(KMSG).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            CollectorError::PermissionDenied(format!("{KMSG}: {e}"))
        } else {
            CollectorError::Io(e)
        }
    })?;
    let boot = boot_id();
    let saved: Option<KmsgState> = state.load();
    let resume = saved.filter(|s| s.boot_id == boot).map(|s| s.seq);
    if resume.is_none() && cfg.start_at_end {
        f.seek(SeekFrom::End(0))?;
    }
    let btime = crate::procfs::boot_time();
    let mut buf = vec![0u8; 16 * 1024];
    let mut expected: Option<u64> = resume.map(|s| s + 1);
    let health = ctx.health.clone();
    let mut keeper = CursorKeeper::new(&ctx.sink, SAVE_EVERY, move |s: &KmsgState| {
        state.save(s).inspect_err(|e| health.error(format!("cannot persist kmsg position: {e}"))).is_ok()
    });
    ctx.health.healthy();
    while !ctx.cancel.is_cancelled() {
        match f.read(&mut buf) {
            Ok(0) => wait_readable(f.as_raw_fd(), 500),
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                let Some(k) = parse_kmsg(text.trim_end_matches('\n')) else { continue };
                if resume.is_some_and(|r| k.seq <= r) {
                    continue;
                }
                if let Some(exp) = expected
                    && k.seq > exp
                {
                    ctx.health.degraded(format!("kernel ring buffer overwritten: {} records lost", k.seq - exp));
                }
                expected = Some(k.seq + 1);
                if resume.is_none() && keeper.last().is_none() && k.seq > 0 {
                    // Where reading began: a crash must not move the beginning.
                    keeper.push(KmsgState { boot_id: boot.clone(), seq: k.seq - 1 });
                    keeper.save_now();
                }
                let rec = kmsg_to_record(&k, btime, &boot);
                if let Some(mut ev) = to_event(&rec, cfg, &ctx.privacy) {
                    // Boot id and sequence number: unique for ever.
                    if let Some(r) = rec.record_id.filter(|_| !boot.is_empty())
                        && let Some(id) = record_event_id(&ctx.host, ctx.sink.module_id(), &r, &ev.action, 0)
                    {
                        ev.id = id;
                    }
                    ctx.sink.blocking_emit(ev)?;
                }
                keeper.push(KmsgState { boot_id: boot.clone(), seq: k.seq });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => wait_readable(f.as_raw_fd(), 500),
            // EPIPE: records were overwritten while we read; the next read continues.
            Err(e) if e.raw_os_error() == Some(libc::EPIPE) => {
                ctx.health.degraded("kernel ring buffer overwritten while reading (EPIPE)");
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(CollectorError::Io(e)),
        }
        keeper.tick();
    }
    keeper.finish_blocking();
    Ok(())
}

/// Normalize and filter one kernel record.
pub fn to_event(rec: &LogRecord, cfg: &Config, privacy: &PrivacyPolicy) -> Option<Event> {
    let ev = normalize(rec, ID, privacy);
    if ev.action == "kernel_message" || ev.action == "log_record" {
        let prio = rec.priority.unwrap_or(6);
        if prio > cfg.generic_max_priority {
            return None;
        }
    }
    Some(ev)
}

// ---------------------------------------------------------------------------
// /proc/modules and taint
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KModule {
    pub size: u64,
    pub deps: Vec<String>,
}

pub fn parse_modules(text: &str) -> BTreeMap<String, KModule> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            let deps = f[3].split(',').filter(|d| !d.is_empty() && *d != "-").map(str::to_string).collect();
            Some((f[0].to_string(), KModule { size: f[1].parse().unwrap_or(0), deps }))
        })
        .collect()
}

pub const TAINT_FLAGS: &[(char, &str)] = &[
    ('P', "proprietary module loaded"),
    ('F', "module force-loaded"),
    ('S', "SMP/out-of-spec kernel"),
    ('R', "module force-unloaded"),
    ('M', "machine check exception"),
    ('B', "bad page"),
    ('U', "taint requested by userspace"),
    ('D', "kernel died recently (OOPS/BUG)"),
    ('A', "ACPI table overridden"),
    ('W', "kernel warning"),
    ('C', "staging driver loaded"),
    ('I', "firmware bug workaround"),
    ('O', "out-of-tree module loaded"),
    ('E', "unsigned module loaded"),
    ('L', "soft lockup"),
    ('K', "kernel live-patched"),
    ('X', "auxiliary taint"),
    ('T', "struct randomization plugin"),
    ('N', "in-kernel test"),
];

/// Decode a taint bitmask into flag letters and descriptions.
pub fn decode_taint(mask: u64) -> Vec<(char, &'static str)> {
    TAINT_FLAGS.iter().enumerate().filter(|(i, _)| mask & (1u64 << i) != 0).map(|(_, f)| *f).collect()
}

fn read_taint() -> Option<u64> {
    read_trim("/proc/sys/kernel/tainted")?.parse().ok()
}

fn module_event(action: &str, name: &str, m: &KModule) -> Event {
    let taint = if action == "module_load" { read_trim(format!("/sys/module/{name}/taint")).filter(|t| !t.is_empty()) } else { None };
    let sev = match (action, &taint) {
        ("module_load", Some(_)) => Severity::High,
        ("module_load", None) => Severity::Medium,
        _ => Severity::Low,
    };
    let mut ev = Event::new(ID, EventCategory::Kernel, action)
        .severity(sev)
        .outcome(Outcome::Success)
        .message(format!(
            "kernel module {} {name}{}",
            if action == "module_load" { "loaded:" } else { "unloaded:" },
            taint.as_deref().map(|t| format!(" (taint {t})")).unwrap_or_default()
        ))
        .source(EventSource { kind: "procfs".into(), name: Some("/proc/modules".into()), ..Default::default() });
    ev.fields.insert("module".into(), name.into());
    ev.fields.insert("size".into(), m.size.into());
    if !m.deps.is_empty() {
        ev.fields.insert("used_by".into(), json!(m.deps));
    }
    if let Some(t) = taint {
        ev.fields.insert("module_taint".into(), t.into());
    }
    ev
}

pub fn diff_modules(old: &BTreeMap<String, KModule>, new: &BTreeMap<String, KModule>) -> Vec<Event> {
    let mut v: Vec<Event> = new.iter().filter(|(n, _)| !old.contains_key(*n)).map(|(n, m)| module_event("module_load", n, m)).collect();
    v.extend(old.iter().filter(|(n, _)| !new.contains_key(*n)).map(|(n, m)| module_event("module_unload", n, m)));
    v
}

pub fn taint_event(old: u64, new: u64) -> Event {
    let added: Vec<(char, &str)> = decode_taint(new & !old);
    let flags: String = decode_taint(new).iter().map(|(c, _)| *c).collect();
    let mut ev = Event::new(ID, EventCategory::Kernel, "kernel_taint")
        .severity(if added.iter().any(|(c, _)| matches!(c, 'D' | 'M' | 'B' | 'F' | 'R' | 'U')) { Severity::High } else { Severity::Medium })
        .outcome(Outcome::Success)
        .message(format!(
            "kernel taint changed {old} → {new} ({}){}",
            if flags.is_empty() { "-".into() } else { flags.clone() },
            if added.is_empty() { String::new() } else { format!(": {}", added.iter().map(|(_, d)| *d).collect::<Vec<_>>().join(", ")) }
        ))
        .source(EventSource { kind: "procfs".into(), name: Some("/proc/sys/kernel/tainted".into()), ..Default::default() });
    ev.fields.insert("old_taint".into(), old.into());
    ev.fields.insert("new_taint".into(), new.into());
    ev.fields.insert("taint_flags".into(), flags.into());
    ev.fields.insert(
        "added_flags".into(),
        json!(added.iter().map(|(c, d)| json!({"flag": c.to_string(), "description": d})).collect::<Vec<_>>()),
    );
    ev
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `auto` (kmsg, else journal), `kmsg`, `journal`, `off`.
    pub log_source: String,
    /// Unclassified kernel messages are emitted only up to this priority (3 = err).
    pub generic_max_priority: u8,
    pub start_at_end: bool,
    pub module_poll_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { log_source: "auto".into(), generic_max_priority: 3, start_at_end: true, module_poll_secs: 10 }
    }
}

fn kmsg_readable() -> Result<(), String> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(KMSG).map(|_| ()).map_err(|e| format!("{KMSG}: {e}"))
}

pub struct Kernel;

#[async_trait]
impl Collector for Kernel {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Kernel",
            "Kernel log from /dev/kmsg (journal fallback) normalized into OOM kills, segfaults, netfilter LOG, \
             AppArmor/SELinux denials and errors; kernel module load/unload and taint changes.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "log_source": {"type": "string", "enum": ["auto", "kmsg", "journal", "off"], "default": "auto"},
                "generic_max_priority": {"type": "integer", "minimum": 0, "maximum": 7, "default": 3},
                "start_at_end": {"type": "boolean", "default": true},
                "module_poll_secs": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 10}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"log_source": "auto", "generic_max_priority": 3, "start_at_end": true, "module_poll_secs": 10});
        m.enabled_by_default = true;
        m.capabilities = vec![
            "kernel.log".into(),
            "kernel.modules".into(),
            "kernel.taint".into(),
            "kernel.mac_denials".into(),
            "kernel.firewall_log".into(),
        ];
        m.permissions = vec!["read:/dev/kmsg (root or CAP_SYSLOG when kernel.dmesg_restrict=1)".into(), "read:/proc/modules".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let log = match cfg.log_source.as_str() {
            "off" => Capability::unavailable("kernel.log", "disabled by configuration"),
            src => match (kmsg_readable(), src) {
                (Ok(()), "auto" | "kmsg") => Capability::supported("kernel.log", "kmsg"),
                (r, _) if journalctl().is_ok() && src != "kmsg" => Capability::limited(
                    "kernel.log",
                    "journald",
                    format!("reading kernel records from the journal ({})", r.err().unwrap_or_else(|| "configured".into())),
                ),
                (Err(e), _) => Capability::unavailable("kernel.log", e).privileged(),
                (Ok(()), _) => Capability::unavailable("kernel.log", "journal not available"),
            },
        };
        let derived = |id: &str| {
            if log.status == ilios_core::CapabilityStatus::Unavailable {
                Capability::unavailable(id, format!("needs kernel.log: {}", log.detail))
            } else {
                Capability { id: id.into(), ..log.clone() }
            }
        };
        let mac = derived("kernel.mac_denials");
        let fw = derived("kernel.firewall_log");
        let modules = if std::path::Path::new("/proc/modules").exists() {
            Capability::limited(
                "kernel.modules",
                "procfs",
                format!("/proc/modules polled every {}s: a module loaded and unloaded in between is missed", cfg.module_poll_secs),
            )
        } else {
            Capability::unavailable("kernel.modules", "/proc/modules not present (kernel without module support)")
        };
        let taint = if read_taint().is_some() {
            Capability::supported("kernel.taint", "procfs")
        } else {
            Capability::unavailable("kernel.taint", "/proc/sys/kernel/tainted not readable")
        };
        vec![log, modules, taint, mac, fw]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let use_kmsg = matches!(cfg.log_source.as_str(), "auto" | "kmsg") && kmsg_readable().is_ok();
        let log_task = if cfg.log_source == "off" {
            None
        } else if use_kmsg {
            let c = ctx.clone();
            let cf = cfg.clone();
            Some(tokio::task::spawn_blocking(move || {
                let st = StateFile::new(&c.state_dir, "kernel-kmsg.json");
                kmsg_loop(&c, &cf, st)
            }))
        } else if cfg.log_source != "kmsg" && journalctl().is_ok() {
            let c = ctx.clone();
            let cf = cfg.clone();
            Some(tokio::spawn(async move {
                let privacy = c.privacy.clone();
                let spec = JournalSpec {
                    cursor_name: "kernel.cursor".into(),
                    matches: vec!["_TRANSPORT=kernel".into()],
                    priority: None,
                    replay_current_boot: false,
                };
                follow_journal(&c, &spec, move |rec| to_event(rec, &cf, &privacy).into_iter().collect()).await
            }))
        } else {
            ctx.health.degraded(format!("kernel log unavailable: {}", kmsg_readable().err().unwrap_or_default()));
            None
        };
        let mut modules: Option<BTreeMap<String, KModule>> = None;
        let mut taint = read_taint();
        let interval = Duration::from_secs(cfg.module_poll_secs.clamp(1, 3600));
        let result = loop {
            if let Ok(t) = std::fs::read_to_string("/proc/modules") {
                let now = parse_modules(&t);
                let evs = modules.as_ref().map(|old| diff_modules(old, &now)).unwrap_or_default();
                modules = Some(now);
                let mut err = None;
                for ev in evs {
                    if let Err(e) = ctx.sink.emit(ev).await {
                        err = Some(e);
                        break;
                    }
                }
                if let Some(e) = err {
                    break Err(e);
                }
            }
            let t = read_taint();
            if let (Some(old), Some(new)) = (taint, t)
                && old != new
                && let Err(e) = ctx.sink.emit(taint_event(old, new)).await
            {
                break Err(e);
            }
            taint = t.or(taint);
            if let Some(task) = &log_task
                && task.is_finished()
            {
                ctx.health.error("kernel log reader stopped");
            }
            if !sleep_or_cancel(&ctx.cancel, interval).await {
                break Ok(());
            }
        };
        if let Some(t) = log_task {
            // The blocking reader observes the cancellation token within 500 ms
            // and then waits for the confirmation of its last events.
            if ctx.cancel.is_cancelled() {
                let _ = tokio::time::timeout(Duration::from_secs(4), t).await;
            } else {
                t.abort();
            }
        }
        result
    }
}

const DOCS: &str = r#"# linux.kernel

**Kernel log.** Reads `/dev/kmsg` directly (structured records with
sequence numbers; position `(boot_id, seq)` is persisted, so a restart in the
same boot resumes without loss or duplicates (after a crash the records that
were not stored yet are read again, with the same event ids); first start begins at the end
unless `start_at_end=false`). Ring-buffer overruns (EPIPE / sequence gaps) set
the health to degraded. If `/dev/kmsg` is not readable (needs root or
CAP_SYSLOG with `kernel.dmesg_restrict=1`) the journal's kernel transport is
followed instead. `linux.journald` and `linux.syslog` leave kernel records to
this module by default.

Messages go through the shared kernel parser:

| Message | Event |
|---------|-------|
| `Out of memory: Killed process …` / memcg OOM | `oom_kill` (high, `process.pid/name`) |
| `… segfault at …`, `traps: …` | `segfault` |
| netfilter LOG (`IN= OUT= SRC= …`, e.g. `[UFW BLOCK]`) | `firewall_block` / `firewall_log` with `network.*` |
| `apparmor="DENIED"`, SELinux `avc: denied` | `mac_denial` |
| taint / lockdown / BUG / Oops / call traces | `kernel_message` with severity by priority |

Unclassified messages are emitted only when their priority is at most
`generic_max_priority` (default 3 = err).

**Modules.** `/proc/modules` is diffed every `module_poll_secs`:
`module_load` (medium; high when `/sys/module/<m>/taint` is set, i.e.
out-of-tree/unsigned/proprietary) and `module_unload` (low).

**Taint.** `/proc/sys/kernel/tainted` changes produce `kernel_taint` with the
decoded flags (`fields.taint_flags`, `fields.added_flags`)."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmsg_records() {
        let k = parse_kmsg("6,1234,5678901,-,caller=T1;usb 1-1: new high-speed USB device\n SUBSYSTEM=usb\n DEVICE=c189:1").unwrap();
        assert_eq!((k.priority, k.facility, k.seq, k.ts_usec), (6, 0, 1234, 5678901));
        assert_eq!(k.message, "usb 1-1: new high-speed USB device");
        assert_eq!(k.dict, vec![("SUBSYSTEM".into(), "usb".into()), ("DEVICE".into(), "c189:1".into())]);
        let k = parse_kmsg("3,7,100,c;bad\\x0abyte").unwrap();
        assert!(k.continuation);
        assert_eq!(k.message, "bad\nbyte");
        let u = parse_kmsg("14,8,200,-;systemd[1]: Started foo.").unwrap();
        let r = kmsg_to_record(&u, Some(1_700_000_000), "b");
        assert_eq!((r.ident.as_str(), r.pid, r.message.as_str()), ("systemd", Some(1), "Started foo."));
        assert!(parse_kmsg("garbage").is_none());
    }

    #[test]
    fn kernel_events_and_filter() {
        let cfg = Config::default();
        let p = PrivacyPolicy::default();
        let mk = |pri: u8, msg: &str| kmsg_to_record(&parse_kmsg(&format!("{pri},1,1000000,-;{msg}")).unwrap(), Some(1_700_000_000), "b");
        let oom = to_event(&mk(3, "Out of memory: Killed process 4242 (stress) total-vm:1234kB, anon-rss:1000kB"), &cfg, &p).unwrap();
        assert_eq!(oom.action, "oom_kill");
        assert_eq!(oom.process.as_ref().unwrap().pid, Some(4242));
        assert_eq!(oom.source.as_ref().unwrap().kind, "kmsg");
        assert_eq!(oom.ts.timestamp(), 1_700_000_001);
        let fw =
            to_event(&mk(4, "[UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=10.0.0.5 DST=10.0.0.1 LEN=60 PROTO=TCP SPT=40000 DPT=23 SYN"), &cfg, &p)
                .unwrap();
        assert_eq!(fw.action, "firewall_block");
        assert!(to_event(&mk(6, "usb 1-1: new device"), &cfg, &p).is_none(), "info noise dropped");
        assert!(to_event(&mk(3, "EXT4-fs error (device sda1): bad block"), &cfg, &p).is_some());
    }

    #[test]
    fn modules_and_taint() {
        let a = parse_modules("nf_tables 3 0 - Live 0x0\nvfat 20480 1 - Live 0x0\nfat 86016 1 vfat, Live 0x0\n");
        assert_eq!(a["fat"].deps, vec!["vfat"]);
        let b = parse_modules("nf_tables 3 0 - Live 0x0\nevil 1000 0 - Live 0x0 (OE)\n");
        let evs = diff_modules(&a, &b);
        let acts: Vec<String> = evs.iter().map(|e| format!("{}:{}", e.action, e.fields["module"].as_str().unwrap())).collect();
        assert_eq!(acts, vec!["module_load:evil", "module_unload:fat", "module_unload:vfat"]);
        assert_eq!(decode_taint(4096 | 8192).iter().map(|f| f.0).collect::<String>(), "OE");
        let e = taint_event(0, 4096 | 128);
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.fields["taint_flags"], "DO");
    }
}
