//! `linux.process` — process creation/termination and privilege changes.
//!
//! Mechanism chain (`mechanism: auto`): netlink process connector →
//! auditd exec records (+ `/proc` diffing for exits) → `/proc` snapshot
//! diffing. eBPF is not implemented (see `linux.ebpf`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Actor, Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleManifest, Outcome,
    PrivacyPolicy, ProbeEnv, ProcessInfo, ProcessMonitor, Severity,
};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{MapOptions, shell_kind, to_event};
use crate::modules::auditd::{DEFAULT_LOG, audit_ready, audit_rules, rules_have_execve, tail_audit};
use crate::netlink::{ProcConnector, ProcEvent, connector_available};
use crate::procfs::{Proc, boot_time, clk_tck, read_process, snapshot};
use crate::util::{manifest, parse_settings, sleep_or_cancel};

pub const ID: &str = "linux.process";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `auto`, `proc_connector`, `auditd` or `polling`.
    pub mechanism: String,
    /// Snapshot interval for polling / exit detection.
    pub poll_interval_secs: u64,
    /// Ignore processes started by the agent itself (journalctl, systemctl, …).
    pub ignore_own_children: bool,
    pub audit_log: String,
}

impl Default for Config {
    fn default() -> Self {
        Config { mechanism: "auto".into(), poll_interval_secs: 2, ignore_own_children: true, audit_log: DEFAULT_LOG.into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    ProcConnector,
    Auditd,
    Polling,
}

impl Mechanism {
    fn source_kind(self) -> &'static str {
        match self {
            Mechanism::ProcConnector => "netlink",
            Mechanism::Auditd => "auditd",
            Mechanism::Polling => "procfs",
        }
    }
}

async fn audit_exec_ready(log: &Path) -> Result<(), String> {
    audit_ready(log)?;
    match audit_rules().await {
        Some(r) if rules_have_execve(&r) => Ok(()),
        Some(_) => Err("auditd runs but no execve rule is loaded".into()),
        None => Err("cannot list audit rules (auditctl missing or not permitted)".into()),
    }
}

/// Resolve the mechanism; the string lists why better ones were skipped.
pub async fn select_mechanism(cfg: &Config) -> Result<(Mechanism, Vec<String>), String> {
    let log = PathBuf::from(&cfg.audit_log);
    match cfg.mechanism.as_str() {
        "proc_connector" => connector_available().map(|_| (Mechanism::ProcConnector, vec![])),
        "auditd" => audit_exec_ready(&log).await.map(|_| (Mechanism::Auditd, vec![])),
        "polling" => Ok((Mechanism::Polling, vec![])),
        "auto" => {
            let mut why = Vec::new();
            match connector_available() {
                Ok(()) => return Ok((Mechanism::ProcConnector, why)),
                Err(e) => why.push(e),
            }
            match audit_exec_ready(&log).await {
                Ok(()) => return Ok((Mechanism::Auditd, why)),
                Err(e) => why.push(format!("auditd fallback: {e}")),
            }
            Ok((Mechanism::Polling, why))
        }
        other => Err(format!("unknown mechanism {other:?}")),
    }
}

#[derive(Debug, Clone)]
struct Tracked {
    info: ProcessInfo,
    start_ticks: u64,
    uid: u32,
    euid: u32,
    /// Exec'd or present at start: its exit is reported.
    announced: bool,
}

impl From<Proc> for Tracked {
    fn from(p: Proc) -> Self {
        Tracked { info: p.info, start_ticks: p.start_ticks, uid: p.uid, euid: p.euid, announced: true }
    }
}

/// setuid helpers whose transition to euid 0 is expected.
const SETUID_EXPECTED: &[&str] = &[
    "sudo",
    "su",
    "pkexec",
    "passwd",
    "chsh",
    "chfn",
    "newgrp",
    "gpasswd",
    "mount",
    "umount",
    "fusermount",
    "fusermount3",
    "unix_chkpwd",
    "polkit-agent-helper-1",
    "ssh-keysign",
    "chage",
    "expiry",
    "crontab",
    "at",
    "sg",
];

struct Builder {
    privacy: PrivacyPolicy,
    mech: Mechanism,
}

impl Builder {
    fn base(&self, action: &str, t: &Tracked, parent: Option<&Tracked>) -> Event {
        let mut p = t.info.clone();
        p.cmdline = self.privacy.apply_cmdline(p.cmdline.take());
        if let Some(par) = parent {
            p.parent_name = par.info.name.clone();
            p.parent_exe = par.info.exe.clone();
            p.parent_cmdline = self.privacy.apply_cmdline(par.info.cmdline.clone());
        }
        let label = p.exe.clone().or(p.name.clone()).unwrap_or_default();
        let mut ev = Event::new(ID, EventCategory::Process, action)
            .severity(Severity::Info)
            .outcome(Outcome::Success)
            .message(format!("{action} {label} (pid {})", p.pid.unwrap_or(0)))
            .source(EventSource {
                kind: self.mech.source_kind().into(),
                name: Some(match self.mech {
                    Mechanism::ProcConnector => "proc_connector".into(),
                    Mechanism::Auditd => "audit.log".into(),
                    Mechanism::Polling => "/proc".into(),
                }),
                ..Default::default()
            });
        ev.actor = Some(Actor {
            user: p.user.clone(),
            id: (t.uid != u32::MAX).then(|| t.uid.to_string()),
            effective_id: (t.euid != u32::MAX && t.euid != t.uid).then(|| t.euid.to_string()),
            ..Default::default()
        });
        if let Some(kind) = shell_kind(p.exe.as_deref().or(p.name.as_deref()).unwrap_or("")) {
            ev.tags.push("shell_execution_candidate".into());
            ev.tags.push(kind.into());
        }
        if let Some(c) = &p.container_id {
            ev.tags.push("container".into());
            ev.fields.insert("container_id".into(), c.clone().into());
        }
        ev.process = Some(p);
        ev
    }

    fn start(&self, t: &Tracked, parent: Option<&Tracked>) -> Event {
        self.base("process_start", t, parent)
    }

    fn stop(&self, t: &Tracked, parent: Option<&Tracked>, exit_code: Option<u32>) -> Event {
        let mut ev = self.base("process_stop", t, parent);
        if let (Some(code), Some(p)) = (exit_code, ev.process.as_mut()) {
            let sig = code & 0x7f;
            if sig == 0 {
                p.exit_code = Some(i64::from((code >> 8) & 0xff));
            } else {
                p.exit_code = Some(128 + i64::from(sig));
                ev.fields.insert("signal".into(), sig.into());
            }
        }
        if let Some(st) = t.info.start_time {
            ev.fields.insert("runtime_secs".into(), (chrono::Utc::now() - st).num_seconds().max(0).into());
        }
        ev
    }

    fn privilege(&self, t: &Tracked, parent: Option<&Tracked>, old_euid: u32, new_euid: u32, via: &str) -> Event {
        let mut ev = self.base("privilege_change", t, parent);
        let name = t.info.name.clone().unwrap_or_default();
        let expected = SETUID_EXPECTED.contains(&name.as_str());
        ev.severity = if expected { Severity::Low } else { Severity::Medium };
        if expected {
            ev.tags.push("setuid_expected".into());
        }
        ev.fields.insert("old_euid".into(), old_euid.into());
        ev.fields.insert("new_euid".into(), new_euid.into());
        ev.fields.insert("via".into(), via.into());
        ev.message = format!("{name} (pid {}) gained euid {new_euid} (was {old_euid}) via {via}", t.info.pid.unwrap_or(0));
        ev
    }
}

/// Diff a new snapshot against the tracked table. Returns events and updates the table.
fn diff_snapshot(
    table: &mut HashMap<u32, Tracked>,
    snap: Vec<Proc>,
    b: &Builder,
    emit_starts: bool,
    self_pid: u32,
    ignore_own: bool,
) -> Vec<Event> {
    let mut out = Vec::new();
    let mut seen: HashMap<u32, Tracked> = HashMap::with_capacity(snap.len());
    for p in snap {
        let pid = p.info.pid.unwrap_or(0);
        seen.insert(pid, Tracked::from(p));
    }
    // Stops: gone, or pid reused (different start time).
    let gone: Vec<u32> =
        table.iter().filter(|(pid, t)| seen.get(pid).is_none_or(|n| n.start_ticks != t.start_ticks)).map(|(pid, _)| *pid).collect();
    for pid in gone {
        if let Some(t) = table.remove(&pid)
            && t.announced
            && !(ignore_own && t.info.ppid == Some(self_pid))
        {
            let parent = t.info.ppid.and_then(|pp| table.get(&pp).or(seen.get(&pp)));
            out.push(b.stop(&t, parent, None));
        }
    }
    for (pid, n) in seen.iter() {
        match table.get_mut(pid) {
            Some(old) => {
                if old.euid != 0 && old.euid != u32::MAX && n.euid == 0 {
                    let (oe, ne) = (old.euid, n.euid);
                    old.euid = n.euid;
                    let t = old.clone();
                    out.push(b.privilege(&t, None, oe, ne, "uid_change"));
                }
            }
            None => {
                let own = ignore_own && n.info.ppid == Some(self_pid);
                if emit_starts && !own {
                    let parent = n.info.ppid.and_then(|pp| table.get(&pp).or(seen.get(&pp)));
                    let mut ev = b.start(n, parent);
                    ev.fields.insert("detected_by".into(), "snapshot_diff".into());
                    out.push(ev);
                }
                table.insert(*pid, n.clone());
            }
        }
    }
    out
}

fn connector_loop(
    conn: ProcConnector,
    ctx: CollectorContext,
    mut table: HashMap<u32, Tracked>,
    b: Builder,
    ignore_own: bool,
) -> Result<(), CollectorError> {
    let self_pid = std::process::id();
    let boot = boot_time();
    let tck = clk_tck();
    let mut buf = vec![0u8; 64 * 1024];
    let mut overflows = 0u64;
    while !ctx.cancel.is_cancelled() {
        let events = match conn.recv(&mut buf) {
            Ok(e) => e,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                overflows += 1;
                ctx.health.degraded(format!("netlink receive buffer overflowed {overflows}x: events lost, resynchronised from /proc"));
                for ev in diff_snapshot(&mut table, snapshot(), &b, true, self_pid, ignore_own) {
                    ctx.sink.blocking_emit(ev)?;
                }
                continue;
            }
            Err(e) => return Err(CollectorError::Io(e)),
        };
        for e in events {
            match e {
                ProcEvent::Fork { parent_tgid, child_pid, child_tgid, .. } if child_pid == child_tgid => {
                    if let Some(parent) = table.get(&parent_tgid) {
                        let mut t = parent.clone();
                        t.info.pid = Some(child_pid);
                        t.info.ppid = Some(parent_tgid);
                        t.announced = false;
                        table.insert(child_pid, t);
                    }
                }
                ProcEvent::Exec { tgid, .. } => {
                    let fresh = read_process(tgid, boot, tck);
                    let partial = fresh.is_none();
                    let mut t = match fresh {
                        Some(p) => Tracked::from(p),
                        None => match table.get(&tgid) {
                            Some(old) => Tracked { announced: true, ..old.clone() },
                            None => Tracked {
                                info: ProcessInfo { pid: Some(tgid), ..Default::default() },
                                start_ticks: 0,
                                uid: u32::MAX,
                                euid: u32::MAX,
                                announced: true,
                            },
                        },
                    };
                    t.announced = true;
                    let prev_euid = table.get(&tgid).map(|o| o.euid);
                    table.insert(tgid, t.clone());
                    if ignore_own && t.info.ppid == Some(self_pid) {
                        continue;
                    }
                    let parent = t.info.ppid.and_then(|pp| table.get(&pp));
                    let mut ev = b.start(&t, parent);
                    if partial {
                        ev.fields.insert("enrichment".into(), "partial: process exited before /proc could be read".into());
                    }
                    ctx.sink.blocking_emit(ev)?;
                    // setuid-root exec: euid 0 while the real uid is not.
                    let before = prev_euid.unwrap_or(t.uid);
                    if t.euid == 0 && t.uid != 0 && t.uid != u32::MAX && before != 0 {
                        ctx.sink.blocking_emit(b.privilege(&t, parent, before, 0, "setuid_exec"))?;
                    }
                }
                ProcEvent::Uid { pid, tgid, euid, ruid } if pid == tgid => {
                    let known = table.get(&tgid).cloned();
                    let old = known.as_ref().map(|t| t.euid).unwrap_or(u32::MAX);
                    if let Some(t) = table.get_mut(&tgid) {
                        t.euid = euid;
                        t.uid = ruid;
                    }
                    if euid == 0 && old != 0 && old != u32::MAX {
                        // Refresh from /proc: forked-but-not-exec'd entries may lack name/exe.
                        let fresh = read_process(tgid, boot, tck).map(Tracked::from);
                        let t = match (table.get(&tgid).cloned(), fresh) {
                            (Some(mut t), Some(f)) => {
                                if t.info.name.is_none() {
                                    t.info.name = f.info.name;
                                }
                                if t.info.exe.is_none() {
                                    t.info.exe = f.info.exe;
                                }
                                if t.info.cmdline.is_none() {
                                    t.info.cmdline = f.info.cmdline;
                                }
                                Some(t)
                            }
                            (t, f) => t.or(f),
                        };
                        if let Some(t) = t {
                            let parent = t.info.ppid.and_then(|pp| table.get(&pp));
                            ctx.sink.blocking_emit(b.privilege(&t, parent, old, euid, "uid_change"))?;
                        }
                    }
                }
                ProcEvent::Exit { pid, tgid, exit_code } if pid == tgid => {
                    if let Some(t) = table.remove(&tgid)
                        && t.announced
                        && !(ignore_own && t.info.ppid == Some(self_pid))
                    {
                        let parent = t.info.ppid.and_then(|pp| table.get(&pp));
                        ctx.sink.blocking_emit(b.stop(&t, parent, Some(exit_code)))?;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub struct Process;

#[async_trait]
impl Collector for Process {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Processes",
            "Process start/stop and privilege changes via the netlink process connector, with /proc enrichment and \
             parent information; falls back to auditd exec records or /proc snapshot diffing.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "mechanism": {"type": "string", "enum": ["auto", "proc_connector", "auditd", "polling"], "default": "auto"},
                "poll_interval_secs": {"type": "integer", "minimum": 1, "maximum": 300, "default": 2},
                "ignore_own_children": {"type": "boolean", "default": true},
                "audit_log": {"type": "string", "default": DEFAULT_LOG}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"mechanism": "auto", "poll_interval_secs": 2, "ignore_own_children": true, "audit_log": DEFAULT_LOG});
        m.enabled_by_default = true;
        m.capabilities = vec![
            "process.creation".into(),
            "process.termination".into(),
            "process.privilege_change".into(),
            "process.snapshot".into(),
            "process.tree".into(),
        ];
        m.permissions = vec!["root or CAP_NET_ADMIN (netlink connector)".into(), "read:/proc".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let snap = Capability::supported("process.snapshot", "procfs");
        match select_mechanism(&cfg).await {
            Err(e) => {
                let mut v: Vec<Capability> = ["process.creation", "process.termination", "process.privilege_change", "process.tree"]
                    .iter()
                    .map(|c| Capability::unavailable(*c, e.clone()).privileged())
                    .collect();
                v.push(snap);
                v
            }
            Ok((Mechanism::ProcConnector, _)) => vec![
                Capability::supported("process.creation", "netlink"),
                Capability::supported("process.termination", "netlink"),
                Capability::supported("process.privilege_change", "netlink"),
                Capability::supported("process.tree", "netlink"),
                snap,
            ],
            Ok((Mechanism::Auditd, why)) => {
                let w = why.join("; ");
                vec![
                    Capability::limited(
                        "process.creation",
                        "auditd",
                        format!("netlink connector unavailable ({w}); using auditd exec records"),
                    )
                    .privileged(),
                    Capability::limited(
                        "process.termination",
                        "procfs",
                        format!(
                            "exits detected by /proc diffing every {}s; short-lived processes' exits can be missed",
                            cfg.poll_interval_secs
                        ),
                    )
                    .privileged(),
                    Capability::limited("process.privilege_change", "procfs", "euid changes detected by /proc diffing").privileged(),
                    Capability::limited("process.tree", "auditd", "parent info from /proc when the parent is still running"),
                    snap,
                ]
            }
            Ok((Mechanism::Polling, why)) => {
                let w = if why.is_empty() { "configured".to_string() } else { why.join("; ") };
                let d = format!("polling /proc every {}s: short-lived processes can be missed ({w})", cfg.poll_interval_secs);
                vec![
                    Capability::limited("process.creation", "procfs", d.clone()).privileged(),
                    Capability::limited("process.termination", "procfs", d.clone()).privileged(),
                    Capability::limited("process.privilege_change", "procfs", d.clone()).privileged(),
                    Capability::limited("process.tree", "procfs", d),
                    snap,
                ]
            }
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let (mech, why) = select_mechanism(&cfg).await.map_err(CollectorError::Unavailable)?;
        let interval = Duration::from_secs(cfg.poll_interval_secs.clamp(1, 300));
        let b = Builder { privacy: ctx.privacy.clone(), mech };
        let ignore_own = cfg.ignore_own_children;
        let self_pid = std::process::id();
        let mut table: HashMap<u32, Tracked> = tokio::task::spawn_blocking(snapshot)
            .await
            .map_err(CollectorError::other)?
            .into_iter()
            .map(|p| (p.info.pid.unwrap_or(0), Tracked::from(p)))
            .collect();
        match mech {
            Mechanism::ProcConnector => {
                ctx.health.healthy();
                let conn = ProcConnector::open().map_err(CollectorError::Io)?;
                let c2 = ctx.clone();
                tokio::task::spawn_blocking(move || connector_loop(conn, c2, table, b, ignore_own)).await.map_err(CollectorError::other)?
            }
            Mechanism::Auditd => {
                ctx.health.degraded(format!("using auditd exec records + /proc exit detection ({})", why.join("; ")));
                let log = PathBuf::from(&cfg.audit_log);
                let privacy = ctx.privacy.clone();
                let audit_ctx = ctx.clone();
                let audit_task = tokio::spawn(async move {
                    tail_audit(&audit_ctx, &log, "process-audit.json", true, move |ae| {
                        let mut ev = to_event(ae, ID, &privacy, MapOptions { emit_execve: true })?;
                        if ev.action != "process_start" {
                            return None;
                        }
                        if ignore_own && ev.process.as_ref().and_then(|p| p.ppid) == Some(self_pid) {
                            return None;
                        }
                        ev.fields.insert("detected_by".into(), "auditd".into());
                        Some(ev)
                    })
                    .await
                });
                loop {
                    if !sleep_or_cancel(&ctx.cancel, interval).await {
                        break;
                    }
                    if audit_task.is_finished() {
                        return match audit_task.await {
                            Ok(r) => r,
                            Err(e) => Err(CollectorError::other(e)),
                        };
                    }
                    let snap = tokio::task::spawn_blocking(snapshot).await.map_err(CollectorError::other)?;
                    for ev in diff_snapshot(&mut table, snap, &b, false, self_pid, ignore_own) {
                        ctx.sink.emit(ev).await?;
                    }
                }
                audit_task.await.map_err(CollectorError::other)?
            }
            Mechanism::Polling => {
                ctx.health.degraded(format!("polling /proc every {}s; short-lived processes can be missed", interval.as_secs()));
                loop {
                    if !sleep_or_cancel(&ctx.cancel, interval).await {
                        return Ok(());
                    }
                    let snap = tokio::task::spawn_blocking(snapshot).await.map_err(CollectorError::other)?;
                    for ev in diff_snapshot(&mut table, snap, &b, true, self_pid, ignore_own) {
                        ctx.sink.emit(ev).await?;
                    }
                }
            }
        }
    }
}

#[async_trait]
impl ProcessMonitor for Process {
    async fn snapshot(&self) -> Result<Vec<ProcessInfo>, CollectorError> {
        let snap = tokio::task::spawn_blocking(snapshot).await.map_err(CollectorError::other)?;
        Ok(snap.into_iter().map(|p| p.info).collect())
    }
}

const DOCS: &str = r#"# linux.process

Real-time process visibility through the **netlink process connector**
(`PROC_EVENT_FORK/EXEC/UID/EXIT`, needs root or CAP_NET_ADMIN). Every exec is
enriched from `/proc/<pid>` (exe, cmdline, cwd, uid → user, euid, start time,
cgroup → container id) and the parent's name/exe/cmdline from an in-memory
process table seeded from a `/proc` snapshot at start (so process trees can be
built from `process.pid` / `process.ppid`).

Events: `process_start`, `process_stop` (exit code; `fields.signal` when
killed by a signal; `fields.runtime_secs`), `privilege_change` (euid becomes 0
— via `setuid()`/`setresuid()` (`fields.via=uid_change`) or by executing a
setuid-root binary (`setuid_exec`); expected helpers such as sudo/su/passwd
are `low` and tagged `setuid_expected`, others `medium`). Shells and
interpreters are tagged `shell_execution_candidate` plus `shell` or
`interpreter`. Processes in containers carry `fields.container_id`.

## Fallback chain (`mechanism: auto`)
1. netlink process connector (`source.kind = netlink`) — complete.
2. auditd exec records (`source.kind = auditd`), when the connector is not
   available but auditd runs with an execve rule; exits and euid changes come
   from `/proc` diffing → reported `limited`.
3. `/proc` snapshot diffing every `poll_interval_secs` → `limited`:
   short-lived processes can be missed entirely.

eBPF is not used (see `linux.ebpf`). When the kernel drops connector messages
(socket buffer overflow) the module reports `degraded` and re-synchronises
from `/proc`. If a process exits before `/proc` can be read, the start event is
emitted with whatever is known and `fields.enrichment` explains it. Children
that fork without exec are not reported. Children of the agent itself are
ignored by default (`ignore_own_children`).

Command lines follow the `collect_cmdline` privacy switch."#;

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_(pid: u32, ppid: u32, name: &str, ticks: u64, euid: u32) -> Proc {
        Proc {
            info: ProcessInfo {
                pid: Some(pid),
                ppid: Some(ppid),
                name: Some(name.into()),
                cmdline: Some(format!("{name} --secret-arg")),
                ..Default::default()
            },
            start_ticks: ticks,
            uid: 1000,
            euid,
        }
    }

    #[test]
    fn snapshot_diffing() {
        let b = Builder { privacy: PrivacyPolicy::default(), mech: Mechanism::Polling };
        let mut table: HashMap<u32, Tracked> =
            [proc_(1, 0, "init", 1, 0), proc_(10, 1, "bash", 5, 1000)].into_iter().map(|p| (p.info.pid.unwrap(), p.into())).collect();
        // bash runs python; pid 10 escalates; pid 1 unchanged.
        let evs = diff_snapshot(
            &mut table,
            vec![proc_(1, 0, "init", 1, 0), proc_(10, 1, "bash", 5, 0), proc_(11, 10, "python3", 9, 1000)],
            &b,
            true,
            999,
            true,
        );
        let acts: Vec<&str> = evs.iter().map(|e| e.action.as_str()).collect();
        assert!(acts.contains(&"process_start"));
        assert!(acts.contains(&"privilege_change"));
        let start = evs.iter().find(|e| e.action == "process_start").unwrap();
        let p = start.process.as_ref().unwrap();
        assert_eq!(p.parent_name.as_deref(), Some("bash"));
        assert!(start.tags.contains(&"interpreter".to_string()));
        // pid reuse: same pid, different start time → stop + start.
        let evs = diff_snapshot(
            &mut table,
            vec![proc_(1, 0, "init", 1, 0), proc_(10, 1, "bash", 5, 0), proc_(11, 1, "sleep", 99, 1000)],
            &b,
            true,
            999,
            true,
        );
        let acts: Vec<&str> = evs.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(acts.iter().filter(|a| **a == "process_stop").count(), 1);
        assert_eq!(acts.iter().filter(|a| **a == "process_start").count(), 1);
        // own children ignored, starts suppressed when emit_starts=false.
        let evs = diff_snapshot(
            &mut table,
            vec![
                proc_(1, 0, "init", 1, 0),
                proc_(10, 1, "bash", 5, 0),
                proc_(11, 1, "sleep", 99, 1000),
                proc_(12, 999, "journalctl", 3, 0),
            ],
            &b,
            true,
            999,
            true,
        );
        assert!(evs.is_empty());
        let evs = diff_snapshot(&mut table, vec![proc_(1, 0, "init", 1, 0), proc_(13, 1, "x", 4, 0)], &b, false, 999, true);
        assert!(evs.iter().all(|e| e.action == "process_stop"));
    }

    #[test]
    fn privacy_and_exit_codes() {
        let b = Builder { privacy: PrivacyPolicy { collect_cmdline: false, ..Default::default() }, mech: Mechanism::ProcConnector };
        let t: Tracked = proc_(5, 1, "sh", 1, 1000).into();
        let ev = b.stop(&t, None, Some(256 * 3));
        assert_eq!(ev.process.as_ref().unwrap().exit_code, Some(3));
        assert!(ev.process.as_ref().unwrap().cmdline.is_none());
        let ev = b.stop(&t, None, Some(9));
        assert_eq!(ev.process.as_ref().unwrap().exit_code, Some(137));
        assert_eq!(ev.fields["signal"], 9);
        let ev = b.privilege(
            &Tracked { info: ProcessInfo { name: Some("sudo".into()), ..Default::default() }, ..t.clone() },
            None,
            1000,
            0,
            "setuid_exec",
        );
        assert_eq!(ev.severity, Severity::Low);
        let ev = b.privilege(&t, None, 1000, 0, "uid_change");
        assert_eq!(ev.severity, Severity::Medium);
    }
}
