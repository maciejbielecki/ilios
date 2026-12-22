//! `linux.auditd` — parses the Linux audit log written by auditd.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, CursorKeeper, Event, EventCollector, ModuleManifest, ProbeEnv, record_event_id,
};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{Assembler, AuditEvent, MapOptions, audit_status, parse_record, to_event};
use crate::netlink::connector_available;
use crate::sources::{FileTailer, SAVE_EVERY, TailPos, save_positions};
use crate::util::{StateFile, manifest, parse_settings, readable, sleep_or_cancel, which};

pub const ID: &str = "linux.auditd";
pub const DEFAULT_LOG: &str = "/var/log/audit/audit.log";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub log_file: String,
    /// `auto`: emit `process_start` from EXECVE records unless `linux.process`
    /// consumes them itself (its audit fallback when the netlink connector is
    /// unavailable). `always` / `never`.
    pub execve_events: String,
    /// Record types to drop entirely (e.g. `CRED_REFR`).
    pub exclude_types: Vec<String>,
    pub start_at_end: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            log_file: DEFAULT_LOG.into(),
            execve_events: "auto".into(),
            exclude_types: vec!["CRED_REFR".into(), "CRED_DISP".into(), "PROCTITLE_ONLY".into()],
            start_at_end: true,
        }
    }
}

/// Current audit rules (`auditctl -l`), if auditctl is installed and permitted.
pub async fn audit_rules() -> Option<String> {
    let bin = which("auditctl")?;
    let out = tokio::time::timeout(Duration::from_secs(5), tokio::process::Command::new(bin).arg("-l").kill_on_drop(true).output())
        .await
        .ok()?
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn rules_have_execve(rules: &str) -> bool {
    rules.lines().any(|l| l.contains("-S execve") || l.contains(",execve") || l.contains("execve,"))
}

pub fn rules_have_watches(rules: &str) -> bool {
    rules.lines().any(|l| l.starts_with("-w ") || l.contains("-F path=") || l.contains("-F dir="))
}

/// Ready to deliver audit records: kernel audit enabled, auditd registered,
/// log readable. Error = human-readable reason.
pub fn audit_ready(log: &Path) -> Result<(), String> {
    let st = audit_status()?;
    if st.enabled == 0 {
        return Err("kernel auditing is disabled (audit=0 on the kernel command line, or auditctl -e 0)".into());
    }
    if st.pid == 0 {
        return Err("no audit daemon is registered with the kernel (install and start auditd)".into());
    }
    if !log.exists() {
        return Err(format!("{} does not exist", log.display()));
    }
    if !readable(log) {
        return Err(format!("{} is not readable (needs root)", log.display()));
    }
    Ok(())
}

/// Tail the audit log, assemble events and hand them to `handle`.
pub async fn tail_audit<F>(
    ctx: &CollectorContext,
    log: &Path,
    state_name: &str,
    start_at_end: bool,
    mut handle: F,
) -> Result<(), CollectorError>
where
    F: FnMut(&AuditEvent) -> Option<Event> + Send,
{
    let state = StateFile::new(&ctx.state_dir, state_name);
    let saved: Option<TailPos> = state.load::<BTreeMap<String, TailPos>>().and_then(|m| m.get("audit").copied());
    let mut tailer = FileTailer::new(log.to_path_buf(), saved, start_at_end);
    let mut keeper = CursorKeeper::new(&ctx.sink, SAVE_EVERY, save_positions(ctx, state));
    let at = |p: TailPos| BTreeMap::from([("audit".to_string(), p)]);
    let mut asm = Assembler::default();
    loop {
        // Read before the poll: what arrives later is left for the next start.
        let stop = ctx.cancel.is_cancelled();
        let lines = match tailer.poll() {
            Ok(l) => l,
            Err(e) => {
                ctx.health.error(format!("{}: {e}", log.display()));
                Vec::new()
            }
        };
        if keeper.last().is_none()
            && let Some(p) = tailer.began()
        {
            keeper.push(at(p));
            keeper.save_now();
        }
        let mut events = Vec::new();
        for l in lines {
            if let Some(r) = parse_record(&l.text) {
                events.extend(asm.push(r));
            }
        }
        events.extend(asm.flush_stale(if stop { Duration::ZERO } else { Duration::from_secs(2) }));
        for ae in &events {
            if let Some(mut ev) = handle(ae) {
                if let Some(id) = record_event_id(&ctx.host, ctx.sink.module_id(), &record_key(ae), &ev.action, 0) {
                    ev.id = id;
                }
                ctx.sink.emit(ev).await?;
            }
        }
        // Not while records are held back: their lines are behind the position
        // and would be lost if the agent ended now.
        if !asm.is_pending()
            && let Some(p) = tailer.position()
        {
            keeper.push(at(p));
        }
        keeper.tick();
        if stop {
            keeper.finish().await;
            return Ok(());
        }
        sleep_or_cancel(&ctx.cancel, Duration::from_millis(500)).await;
    }
}

/// What identifies an audit event. The serial alone starts again with each
/// boot; the text tells an incomplete event from the complete one.
fn record_key(ae: &AuditEvent) -> String {
    let mut s = format!("{}:{}", ae.ts.timestamp_millis(), ae.serial);
    for r in &ae.records {
        s.push('\n');
        s.push_str(&r.raw);
    }
    s
}

pub struct Auditd;

const CAPS: &[&str] = &["audit.log", "audit.exec", "audit.auth", "audit.account", "audit.config", "audit.mac", "audit.file_watch"];

#[async_trait]
impl Collector for Auditd {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Linux audit (auditd)",
            "Parses /var/log/audit/audit.log: reassembles multi-record events and maps exec, authentication, account, \
             audit-rule, MAC denial, anomaly, service and watched-file records.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "log_file": {"type": "string", "default": DEFAULT_LOG},
                "execve_events": {"type": "string", "enum": ["auto", "always", "never"], "default": "auto"},
                "exclude_types": {"type": "array", "items": {"type": "string"}},
                "start_at_end": {"type": "boolean", "default": true}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "log_file": DEFAULT_LOG, "execve_events": "auto", "exclude_types": ["CRED_REFR", "CRED_DISP", "PROCTITLE_ONLY"], "start_at_end": true
        });
        m.enabled_by_default = true;
        m.capabilities = CAPS.iter().map(|s| s.to_string()).chain(["audit.netlink_multicast".to_string()]).collect();
        m.permissions = vec!["root".into(), "read:/var/log/audit/audit.log".into(), "auditd running".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let log = PathBuf::from(&cfg.log_file);
        let mut caps: Vec<Capability> = match audit_ready(&log) {
            Err(reason) => {
                // Only flag "needs root" when root would actually help.
                let root_helps = crate::util::euid() != 0;
                CAPS.iter()
                    .map(|c| {
                        let cap = Capability::unavailable(*c, reason.clone());
                        if root_helps { cap.privileged() } else { cap }
                    })
                    .collect()
            }
            Ok(()) => {
                let rules = audit_rules().await.unwrap_or_default();
                CAPS.iter()
                    .map(|c| {
                        match *c {
                            "audit.exec" if !rules_have_execve(&rules) => Capability::limited(
                                *c,
                                "auditd",
                                "no execve audit rule loaded (e.g. -a always,exit -F arch=b64 -S execve -k exec)",
                            ),
                            "audit.exec" if cfg.execve_events == "never" => {
                                Capability::limited(*c, "auditd", "execve_events=never: exec records are not emitted by this module")
                            }
                            "audit.file_watch" if !rules_have_watches(&rules) => {
                                Capability::limited(*c, "auditd", "no file watch rules loaded (-w <path> -p wa -k <key>)")
                            }
                            _ => Capability::supported(*c, "auditd"),
                        }
                        .privileged()
                    })
                    .collect()
            }
        };
        caps.push(Capability::not_implemented(
            "audit.netlink_multicast",
            "records are read from the auditd log file; the audit netlink multicast group (AUDIT_NLGRP_READLOG) is not used",
        ));
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let log = PathBuf::from(&cfg.log_file);
        audit_ready(&log).map_err(CollectorError::Unavailable)?;
        let emit_execve = match cfg.execve_events.as_str() {
            "always" => true,
            "never" => false,
            "auto" => connector_available().is_ok(),
            other => return Err(CollectorError::Config(format!("execve_events: unknown value {other:?}"))),
        };
        ctx.health.healthy();
        let privacy = ctx.privacy.clone();
        let exclude = cfg.exclude_types.clone();
        tail_audit(&ctx, &log, "auditd.json", cfg.start_at_end, move |ae| {
            if ae.records.iter().all(|r| exclude.contains(&r.rtype) || r.rtype == "EOE") {
                return None;
            }
            to_event(ae, ID, &privacy, MapOptions { emit_execve })
        })
        .await
    }
}

impl EventCollector for Auditd {
    fn sources(&self) -> Vec<String> {
        vec![format!("file:{DEFAULT_LOG}")]
    }
}

const DOCS: &str = r#"# linux.auditd

Reads the audit log written by `auditd` (`/var/log/audit/audit.log`,
rotation-aware with persisted offsets) and reassembles multi-record events by
`msg=audit(<time>:<serial>)` (kernel events end with `EOE`, user-space records
stand alone; incomplete events are flushed after 2 s). Hex-encoded values
(`a0=…`, `proctitle=`, `acct=`, `cmd=`, `name=` …) are decoded.

| Records | Event |
|---------|-------|
| SYSCALL + EXECVE + CWD + PATH + PROCTITLE | `process/process_start` with the complete argv (split arguments re-joined), cwd, auid/session |
| USER_AUTH / USER_ACCT / USER_LOGIN / USER_LOGOUT / USER_START / USER_END / CRED_* / USER_CMD | `authentication/*` (`login_success`, `login_failed`, `session_open`, `sudo` …) |
| ADD_USER / DEL_USER / ADD_GROUP / DEL_GROUP / USER_MGMT / GRP_MGMT / USER_CHAUTHTOK | `account/*` (new uid 0 account = critical) |
| CONFIG_CHANGE | `configuration/audit_policy_change` (rule removal / audit disabled = high) |
| AVC / APPARMOR_* / USER_AVC | `kernel/mac_denial` |
| ANOM_ABEND / ANOM_PROMISCUOUS / ANOM_LOGIN_FAILURES / ANOM_* | `process_crash`, `promiscuous_mode`, `account_locked`, `anomaly` |
| SERVICE_START / SERVICE_STOP | `service_start` / `service_stop` / `service_failed` |
| NETFILTER_CFG | `network/firewall_rule_change` |
| SYSCALL with a rule key + PATH | `file/*` (`file_modify`, `file_rename`, `file_delete`, …) tagged `audit_key:<key>` |
| DAEMON_* | `configuration/audit_daemon_*` |

## Process events and linux.process
`execve_events: auto` (default) emits exec events only while `linux.process`
uses the netlink connector; when the connector is unavailable `linux.process`
consumes the audit exec records itself (its fallback chain is netlink
connector → auditd → /proc polling), so they are not emitted twice. With both
modules active, an exec matched by an audit rule is observed by both
mechanisms (`source.kind` `netlink` vs `auditd`); set `never` to suppress the
audit copy.

## Requirements
root, kernel audit support, `auditd` running. Probing asks the kernel directly
(`AUDIT_GET` over `NETLINK_AUDIT`) and reports `unavailable` with the precise
reason (no kernel support, audit disabled, no daemon, log unreadable).
`audit.exec` / `audit.file_watch` are `limited` until matching rules are
loaded."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_detection() {
        let rules = "-a always,exit -F arch=b64 -S execve -F key=exec\n-w /etc/passwd -p wa -k identity\n";
        assert!(rules_have_execve(rules));
        assert!(rules_have_watches(rules));
        assert!(!rules_have_execve("No rules\n"));
        assert!(rules_have_execve("-a always,exit -F arch=b64 -S execve,execveat -F key=exec"));
    }
}
